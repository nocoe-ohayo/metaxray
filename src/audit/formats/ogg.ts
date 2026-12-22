import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment, previewText,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// OGG audit + scrub plan. Vorbis, Opus, Theora, Speex, FLAC-in-Ogg.
//
// Ogg is pages, pages hold packets, packets are where the codec
// lives. The tags are one whole packet (vorbis comment / OpusTags),
// so scrub swaps that packet for an empty one and re-pages the
// stream: same serial, sequence renumbered, page CRCs recomputed,
// granule positions kept per packet, every other packet byte for
// byte. Audio packets dont change, it still plays, seeking still
// lands where it landed.
//
// Things i refuse instead of guessing: multiplexed streams (two
// codecs interleaved, re-paging one would desync the other), a
// codec i dont know (dont know where its tags live), and pages
// whose CRC doesnt match (data is corrupt, fresh CRC on top
// would just launder it). Chained streams (one song after
// another, EOS then BOS) are fine, each chain gets re-paged.

const MAX_PAGES = 200_000;
const MAX_PACKETS = 500_000;
const MAX_COMMENTS = 1024;

// Ogg CRC: poly 0x04c11db7, not reflected, init 0. Not the zip one.
const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let r = i << 24;
    for (let k = 0; k < 8; k++) r = (r & 0x80000000) ? ((r << 1) ^ 0x04c11db7) : (r << 1);
    t[i] = r >>> 0;
  }
  return t;
})();
export function oggCrc(b: Uint8Array, start = 0, end = b.byteLength): number {
  let crc = 0;
  for (let i = start; i < end; i++) {
    crc = (((crc << 8) >>> 0) ^ CRC_TABLE[((crc >>> 24) ^ b[i]!) & 0xff]!) >>> 0;
  }
  return crc;
}

export function sniffOgg(b: Uint8Array): boolean {
  return b.byteLength >= 5 && b[0] === 0x4f && b[1] === 0x67
    && b[2] === 0x67 && b[3] === 0x53 && b[4] === 0; // OggS, version 0
}

interface Page {
  offset: number; length: number; flags: number; granule: bigint;
  serial: number; seq: number; crcOk: boolean;
  payloadOffset: number; segments: number[];
}
interface Packet {
  parts: Array<{ offset: number; length: number }>;
  length: number; complete: boolean;
  // Page granule belongs to the LAST packet ending on that page
  // only. Giving it to every packet on the page makes decoders
  // trim real samples (learned that one the hard way, pcm hash
  // moved). Others stay -1, unknown.
  granule: bigint;
  pageEnd: boolean; // was the last packet ending on its page
  startPage: number; endPage: number;
}
type Codec = 'vorbis' | 'opus' | 'theora' | 'speex' | 'flac' | 'unknown';
interface Stream {
  serial: number; packets: Packet[]; codec: Codec;
  headerPackets: number; eos: boolean; lastSeq: number;
}

const u32le = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
const startsWith = (b: Uint8Array, magic: Array<number | string>): boolean => {
  if (b.byteLength < magic.length) return false;
  for (let i = 0; i < magic.length; i++) {
    const m = magic[i]!;
    if (b[i] !== (typeof m === 'string' ? m.charCodeAt(0) : m)) return false;
  }
  return true;
};
const ascii = (s: string): number[] => [...s].map((c) => c.charCodeAt(0));

function walkPages(b: Uint8Array, warnings: string[]): { pages: Page[]; gaps: number } {
  const pages: Page[] = [];
  let gaps = 0;
  let o = 0;
  while (o + 27 <= b.byteLength && pages.length < MAX_PAGES) {
    if (!sniffOgg(b.subarray(o))) {
      // Garbage between pages. Real demuxers resync on the next
      // capture pattern, so do that, but the skipped bytes stay
      // unaccounted in coverage and get flagged. They are exactly
      // where somebody would stash something.
      let next = -1;
      for (let i = o + 1; i + 27 <= b.byteLength; i++) {
        if (b[i] === 0x4f && b[i + 1] === 0x67 && b[i + 2] === 0x67
            && b[i + 3] === 0x53 && b[i + 4] === 0) { next = i; break; }
      }
      const skipped = (next === -1 ? b.byteLength : next) - o;
      gaps += skipped;
      warnings.push(`OGG: ${skipped} byte(s) of garbage ${pages.length === 0 ? 'before first page' : 'between/after pages'} at ${o}`);
      if (next === -1) return { pages, gaps };
      o = next;
      continue;
    }
    const nsegs = b[o + 26]!;
    const headerLen = 27 + nsegs;
    if (o + headerLen > b.byteLength) {
      warnings.push('OGG: last page header overruns file (truncated)');
      gaps += b.byteLength - o;
      return { pages, gaps };
    }
    const segments = [...b.subarray(o + 27, o + headerLen)];
    const payloadLen = segments.reduce((a, s) => a + s, 0);
    if (o + headerLen + payloadLen > b.byteLength) {
      warnings.push('OGG: last page payload overruns file (truncated)');
      gaps += b.byteLength - o;
      return { pages, gaps };
    }
    const dv = new DataView(b.buffer, b.byteOffset + o, headerLen + payloadLen);
    const storedCrc = dv.getUint32(22, true);
    // CRC is over the whole page with the crc field zeroed. Copy
    // just the header, run the payload in place.
    const head = new Uint8Array(b.subarray(o, o + headerLen));
    head.fill(0, 22, 26);
    let crc = oggCrc(head);
    for (let i = o + headerLen; i < o + headerLen + payloadLen; i++) {
      crc = (((crc << 8) >>> 0) ^ CRC_TABLE[((crc >>> 24) ^ b[i]!) & 0xff]!) >>> 0;
    }
    pages.push({
      offset: o, length: headerLen + payloadLen, flags: b[o + 5]!,
      granule: dv.getBigInt64(6, true), serial: dv.getUint32(14, true),
      seq: dv.getUint32(18, true), crcOk: crc === storedCrc,
      payloadOffset: o + headerLen, segments,
    });
    o += headerLen + payloadLen;
  }
  if (o < b.byteLength) {
    gaps += b.byteLength - o;
    warnings.push(`OGG: ${b.byteLength - o} trailing byte(s) after last page`);
  }
  return { pages, gaps };
}

function assemble(pages: Page[], warnings: string[]):
  { streams: Stream[]; multiplexed: boolean } {
  const streams: Stream[] = [];
  const active = new Map<number, number>(); // serial -> stream index, not yet EOS
  let multiplexed = false;
  let packetCount = 0;
  // packet currently being laced together, per stream index
  const open = new Map<number, Packet>();

  pages.forEach((page, pi) => {
    let si = active.get(page.serial);
    if (si === undefined) {
      si = streams.length;
      streams.push({
        serial: page.serial, packets: [], codec: 'unknown',
        headerPackets: 0, eos: false, lastSeq: -1,
      });
      active.set(page.serial, si);
      if (!(page.flags & 0x02)) warnings.push('OGG: stream page without BOS flag');
      if (active.size > 1) multiplexed = true;
    }
    const st = streams[si]!;
    if (st.lastSeq >= 0 && page.seq !== st.lastSeq + 1) {
      warnings.push(`OGG: page sequence jump ${st.lastSeq} -> ${page.seq} (pages missing?)`);
    }
    st.lastSeq = page.seq;
    if (!page.crcOk) warnings.push(`OGG: page CRC mismatch at offset ${page.offset}`);

    let cur = open.get(si);
    const continued = (page.flags & 0x01) !== 0;
    if (continued && !cur) warnings.push('OGG: continued page but no packet was open');
    if (!continued && cur) {
      warnings.push('OGG: packet left unfinished by a non-continued page');
      cur.complete = false;
      st.packets.push(cur);
      open.delete(si);
      cur = undefined;
    }
    let pos = page.payloadOffset;
    const endedHere: Packet[] = [];
    for (const segLen of page.segments) {
      if (!cur) {
        cur = { parts: [], length: 0, complete: false, granule: -1n, pageEnd: false, startPage: pi, endPage: pi };
        if (++packetCount > MAX_PACKETS) warnings.push('OGG: too many packets, stopped assembling');
      }
      if (segLen > 0) cur.parts.push({ offset: pos, length: segLen });
      cur.length += segLen;
      cur.endPage = pi;
      pos += segLen;
      if (segLen < 255) {
        cur.complete = true;
        endedHere.push(cur);
        st.packets.push(cur);
        open.delete(si);
        cur = undefined;
      } else {
        open.set(si, cur);
      }
    }
    const lastEnded = endedHere[endedHere.length - 1];
    if (lastEnded) { lastEnded.granule = page.granule; lastEnded.pageEnd = true; }
    if (page.flags & 0x04) {
      st.eos = true;
      active.delete(page.serial);
      const dangling = open.get(si);
      if (dangling) {
        warnings.push('OGG: EOS page ends mid-packet');
        st.packets.push(dangling);
        open.delete(si);
      }
    }
  });
  for (const [si, pkt] of open) {
    warnings.push('OGG: file ends mid-packet (truncated, no EOS)');
    streams[si]!.packets.push(pkt);
  }
  for (const st of streams) {
    if (!st.eos) warnings.push('OGG: stream has no EOS page (truncated?)');
  }
  return { streams, multiplexed };
}

function packetBytes(b: Uint8Array, p: Packet): Uint8Array {
  if (p.parts.length === 1) return b.subarray(p.parts[0]!.offset, p.parts[0]!.offset + p.parts[0]!.length);
  const out = new Uint8Array(p.length);
  let o = 0;
  for (const part of p.parts) { out.set(b.subarray(part.offset, part.offset + part.length), o); o += part.length; }
  return out;
}
const packetOffset = (p: Packet): number => p.parts[0]?.offset ?? 0;

function detectCodec(first: Uint8Array): { codec: Codec; headerPackets: number } {
  if (startsWith(first, [0x01, ...ascii('vorbis')])) return { codec: 'vorbis', headerPackets: 3 };
  if (startsWith(first, ascii('OpusHead'))) return { codec: 'opus', headerPackets: 2 };
  if (startsWith(first, [0x80, ...ascii('theora')])) return { codec: 'theora', headerPackets: 3 };
  if (startsWith(first, ascii('Speex   '))) return { codec: 'speex', headerPackets: 2 };
  if (startsWith(first, [0x7f, ...ascii('FLAC')]) && first.byteLength >= 9) {
    // \x7fFLAC, version(2), then how many header packets follow (BE)
    const extra = (first[7]! << 8) | first[8]!;
    return { codec: 'flac', headerPackets: 1 + extra };
  }
  return { codec: 'unknown', headerPackets: 1 };
}

// Same key mapping idea as flac.ts, plus the gps-ish keys people
// actually write into ogg comments.
const KEY_MAP: Record<string, string> = {
  TITLE: 'Title', ARTIST: 'Artist', ALBUMARTIST: 'Artist',
  COMPOSER: 'Composer', PERFORMER: 'Artist', COPYRIGHT: 'Copyright',
  COMMENT: 'Comment', DESCRIPTION: 'Description', ALBUM: 'Album',
  GENRE: 'Genre', DATE: 'CreateDate', YEAR: 'CreateDate',
  ENCODER: 'Software', ENCODED_BY: 'Software', ISRC: 'SerialNumber',
  CONTACT: 'Comment', LICENSE: 'Copyright', ORGANIZATION: 'Owner',
  VERSION: 'Comment', TRACKNUMBER: 'Comment', LOCATION: 'Comment',
};

function pictureTag(value: string, offset: number, length: number,
  sink: ReturnType<typeof newTagSink>): void {
  // METADATA_BLOCK_PICTURE is base64 of a FLAC picture block:
  // type(4) mime-len(4) mime desc-len(4) desc ... image bytes.
  // Report mime + description, the description is free text and
  // sometimes says more than the cover does.
  let detail = 'cover art';
  try {
    const bin = atob(value.replace(/\s/g, ''));
    const raw = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    const be32 = (o: number) => ((raw[o]! << 24) | (raw[o + 1]! << 16)
      | (raw[o + 2]! << 8) | raw[o + 3]!) >>> 0;
    if (raw.byteLength >= 8) {
      const mimeLen = be32(4);
      if (8 + mimeLen + 4 <= raw.byteLength) {
        const mime = new TextDecoder().decode(raw.subarray(8, 8 + mimeLen));
        const descLen = be32(8 + mimeLen);
        const descAt = 12 + mimeLen;
        const desc = descAt + descLen <= raw.byteLength
          ? new TextDecoder().decode(raw.subarray(descAt, descAt + descLen)) : '';
        detail = `cover art (${mime || 'unknown type'}, ${raw.byteLength} bytes)`
          + (desc ? `: ${desc}` : '');
      }
    }
  } catch { /* not valid base64, still cover art as far as anyone can tell */ }
  addTag(sink, { key: 'EmbeddedObject', value: detail, offset, length });
}

/** Vorbis comment body: vendor, count, key=value entries.
 *  Returns bytes consumed, or -1 when it overruns. */
function parseComment(data: Uint8Array, baseOffset: number,
  sink: ReturnType<typeof newTagSink>, warnings: string[]): number {
  const dec = new TextDecoder('utf-8', { fatal: false });
  let o = 0;
  if (o + 4 > data.byteLength) { warnings.push('OGG: comment packet truncated'); return -1; }
  const vendorLen = u32le(data, o); o += 4;
  if (o + vendorLen + 4 > data.byteLength) {
    warnings.push('OGG: comment vendor string overruns packet'); return -1;
  }
  const vendor = dec.decode(data.subarray(o, o + Math.min(vendorLen, 512)));
  if (vendor) addTag(sink, { key: 'Software', value: vendor, offset: baseOffset + o, length: vendorLen });
  o += vendorLen;
  const count = u32le(data, o); o += 4;
  if (count > MAX_COMMENTS) warnings.push(`OGG: ${count} comments, reading first ${MAX_COMMENTS}`);
  for (let i = 0; i < Math.min(count, MAX_COMMENTS); i++) {
    if (o + 4 > data.byteLength) { warnings.push('OGG: comment list truncated'); return -1; }
    const len = u32le(data, o); o += 4;
    if (o + len > data.byteLength) { warnings.push('OGG: comment entry overruns packet'); return -1; }
    const text = dec.decode(data.subarray(o, o + Math.min(len, 8192)));
    const eq = text.indexOf('=');
    if (eq > 0) {
      const rawKey = text.slice(0, eq).toUpperCase();
      const val = text.slice(eq + 1);
      if (rawKey === 'METADATA_BLOCK_PICTURE' || rawKey === 'COVERART') {
        pictureTag(val, baseOffset + o, len, sink);
      } else if (/GPS|GEO[_-]?POSITION/.test(rawKey)) {
        addTag(sink, { key: 'GPSPosition', value: val, offset: baseOffset + o, length: len });
      } else {
        const key = KEY_MAP[rawKey];
        addTag(sink, key
          ? { key, value: val, offset: baseOffset + o, length: len }
          : { key: 'UserText', value: text, offset: baseOffset + o, length: len });
      }
    } else if (text) {
      addTag(sink, { key: 'UserText', value: text, offset: baseOffset + o, length: len });
    }
    o += len;
  }
  // Entries past the cap still get walked over for the consumed
  // count, just not reported one by one.
  for (let i = MAX_COMMENTS; i < count; i++) {
    if (o + 4 > data.byteLength) return -1;
    const len = u32le(data, o); o += 4 + len;
    if (o > data.byteLength) return -1;
  }
  return o;
}

interface OggInfo {
  pages: Page[]; streams: Stream[]; multiplexed: boolean;
  gaps: number; warnings: string[];
}

function analyze(b: Uint8Array): OggInfo {
  const warnings: string[] = [];
  const { pages, gaps } = walkPages(b, warnings);
  const { streams, multiplexed } = assemble(pages, warnings);
  for (const st of streams) {
    if (st.packets.length > 0) {
      const d = detectCodec(packetBytes(b, st.packets[0]!));
      st.codec = d.codec;
      st.headerPackets = d.headerPackets;
    }
  }
  if (multiplexed) {
    warnings.push('OGG: multiplexed streams (interleaved codecs), scrub will refuse');
  }
  return { pages, streams, multiplexed, gaps, warnings };
}

/** Is this packet a tags/metadata packet scrub replaces or drops? */
function isMetadataPacket(st: Stream, idx: number, data: Uint8Array): boolean {
  if (st.codec === 'flac') {
    if (idx === 0 || idx >= st.headerPackets) return false;
    const type = data[0]! & 0x7f;
    return type !== 3; // seektable is structural, rest is metadata
  }
  return idx === 1 && st.codec !== 'unknown';
}

export function parseOgg(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffOgg(b)) return err('UNKNOWN_FORMAT', 'not OGG');
  const info = analyze(b);
  const { pages, streams } = info;
  const warnings = [...info.warnings];
  const sink = newTagSink();
  if (pages.length === 0) warnings.push('OGG: no complete pages');

  // Which pages carry metadata / header / audio, for segments.
  const pageClass: Array<'metadata' | 'structural' | 'image'> =
    pages.map(() => 'image');
  let dimensions: { width: number; height: number } | undefined;

  for (const st of streams) {
    if (st.codec === 'unknown' && st.packets.length > 0) {
      addTag(sink, {
        key: 'UnknownFrame', offset: packetOffset(st.packets[0]!),
        length: st.packets[0]!.length,
        value: `unknown ogg codec, first packet ${previewText(new TextDecoder('latin1').decode(packetBytes(b, st.packets[0]!).subarray(0, 16)))}`,
      });
      warnings.push('OGG: unknown codec, dont know where its tags live, scrub will refuse');
    }
    if (st.codec === 'theora' && st.packets.length > 0) {
      const id = packetBytes(b, st.packets[0]!);
      if (id.byteLength >= 17) {
        const w = (id[14]! << 16) | (id[15]! << 8) | id[16]!;
        const h = id.byteLength >= 20 ? (id[17]! << 16) | (id[18]! << 8) | id[19]! : 0;
        if (w > 0 && h > 0) dimensions = { width: w, height: h };
      }
    }
    st.packets.forEach((pkt, idx) => {
      const data = packetBytes(b, pkt);
      const meta = isMetadataPacket(st, idx, data);
      for (let pi = pkt.startPage; pi <= pkt.endPage && pi < pages.length; pi++) {
        if (meta) pageClass[pi] = 'metadata';
        else if (idx < st.headerPackets && pageClass[pi] === 'image') pageClass[pi] = 'structural';
      }
      if (!meta) return;
      const base = packetOffset(pkt);
      if (st.codec === 'flac') {
        const type = data[0]! & 0x7f;
        if (type === 4) {
          parseComment(data.subarray(4), base + 4, sink, warnings);
        } else if (type === 6) {
          addTag(sink, { key: 'EmbeddedObject', value: `cover art, ${data.byteLength - 4} bytes`, offset: base, length: pkt.length });
        } else if (type === 1) {
          let nonzero = 0;
          for (let j = 4; j < data.byteLength; j++) if (data[j] !== 0) nonzero++;
          if (nonzero > 0) {
            addTag(sink, { key: 'JunkBytes', value: `${nonzero} non-zero bytes hiding in flac padding`, offset: base, length: pkt.length });
          }
        } else {
          addTag(sink, { key: 'UnknownFrame', value: `flac metadata block type ${type}, ${data.byteLength - 4} bytes`, offset: base, length: pkt.length });
        }
        return;
      }
      // vorbis / opus / theora / speex tags packet
      const magicLen = st.codec === 'vorbis' || st.codec === 'theora' ? 7
        : st.codec === 'opus' ? 8 : 0;
      const magicOk = st.codec === 'vorbis' ? startsWith(data, [0x03, ...ascii('vorbis')])
        : st.codec === 'theora' ? startsWith(data, [0x81, ...ascii('theora')])
        : st.codec === 'opus' ? startsWith(data, ascii('OpusTags')) : true;
      if (!magicOk) {
        warnings.push(`OGG: ${st.codec} tags packet has wrong magic, scrub will refuse`);
        addTag(sink, { key: 'UnknownFrame', value: `${st.codec} header packet 2 is not a tags packet`, offset: base, length: pkt.length });
        return;
      }
      const consumed = parseComment(data.subarray(magicLen), base + magicLen, sink, warnings);
      if (consumed >= 0) {
        // Vorbis has a framing bit after the entries. Anything
        // past that (or past the entries, for opus) is padding,
        // and padding that isnt zeros is a stash.
        const tailAt = magicLen + consumed + (st.codec === 'vorbis' ? 1 : 0);
        let nonzero = 0;
        for (let j = tailAt; j < data.byteLength; j++) if (data[j] !== 0) nonzero++;
        if (nonzero > 0) {
          addTag(sink, {
            key: 'JunkBytes', offset: base + tailAt, length: data.byteLength - tailAt,
            value: `${nonzero} non-zero byte(s) hiding after the comments`,
          });
        }
      }
    });
    const audio = st.packets.length - st.headerPackets;
    if (audio <= 0) warnings.push(`OGG: ${st.codec} stream has no audio packets`);
  }

  for (const page of pages) {
    if (!page.crcOk) {
      addTag(sink, {
        key: 'CrcMismatch', offset: page.offset, length: page.length,
        value: `ogg page at ${page.offset} crc mismatch`,
      });
    }
  }

  const segments: Segment[] = [];
  pages.forEach((page, pi) => {
    const cls = pageClass[pi]!;
    const kind = cls === 'metadata' ? 'OGG-TAGS'
      : cls === 'structural' ? 'OGG-HEADER' : 'OGG-AUDIO';
    pushSegment(segments, {
      offset: page.offset, length: page.length, kind,
      label: cls === 'metadata' ? 'ogg page carrying tags'
        : cls === 'structural' ? 'ogg header page' : 'ogg audio page',
      classification: cls,
    });
  });

  const tags = finishTags(sink);
  const coverage = computeCoverage(b, segmentIntervals(segments));
  const findings = classifyTags(tags);
  const unaccounted = unaccountedFinding(coverage);
  if (unaccounted) findings.push(unaccounted);
  return ok({
    format: 'ogg', segments, tags, findings,
    ...(dimensions ? { dimensions } : {}),
    warnings: capWarnings(warnings), coverage,
  });
}

// ---- scrub: re-page with an empty tags packet --------------------------

const emptyComment = (): Uint8Array => new Uint8Array(8); // vendor 0, count 0
function emptyTagsPacket(codec: Codec): Uint8Array {
  if (codec === 'vorbis') {
    const out = new Uint8Array(7 + 8 + 1);
    out.set([0x03, ...ascii('vorbis')], 0);
    out[15] = 1; // framing bit
    return out;
  }
  if (codec === 'theora') {
    const out = new Uint8Array(7 + 8);
    out.set([0x81, ...ascii('theora')], 0);
    return out;
  }
  if (codec === 'opus') {
    const out = new Uint8Array(8 + 8);
    out.set(ascii('OpusTags'), 0);
    return out;
  }
  return emptyComment(); // speex: bare comment body
}

interface OutPacket { data: Uint8Array; granule: bigint; header: boolean; pageEnd?: boolean }

function writeStream(serial: number, packets: OutPacket[]): Uint8Array {
  const pages: Uint8Array[] = [];
  let seq = 0;
  let segs: Uint8Array[] = [];
  let payload = 0;
  let granule = -1n;
  let continued = false;
  let first = true;

  const flush = (eos: boolean): void => {
    if (segs.length === 0) return; // eos already rode the last real page
    const head = new Uint8Array(27 + segs.length);
    head.set(ascii('OggS'), 0);
    head[5] = (continued ? 0x01 : 0) | (first ? 0x02 : 0) | (eos ? 0x04 : 0);
    const dv = new DataView(head.buffer);
    dv.setBigInt64(6, granule, true);
    dv.setUint32(14, serial, true);
    dv.setUint32(18, seq++, true);
    head[26] = segs.length;
    segs.forEach((s, i) => { head[27 + i] = s.byteLength; });
    const page = new Uint8Array(head.byteLength + payload);
    page.set(head, 0);
    let o = head.byteLength;
    for (const s of segs) { page.set(s, o); o += s.byteLength; }
    new DataView(page.buffer).setUint32(22, oggCrc(page), true);
    pages.push(page);
    segs = []; payload = 0; granule = -1n; continued = false; first = false;
  };

  packets.forEach((pkt, idx) => {
    // Lacing: 255-byte segments, final segment < 255 (0 when the
    // packet length is an exact multiple of 255, empty packet too).
    let pos = 0;
    for (;;) {
      const remaining = pkt.data.byteLength - pos;
      const take = Math.min(255, remaining);
      if (segs.length === 255) {
        flush(false);
        continued = true; // this packet carries onto the next page
      }
      segs.push(pkt.data.subarray(pos, pos + take));
      payload += take;
      pos += take;
      if (take < 255) break;
      if (pos === pkt.data.byteLength) {
        // exact multiple: needs a terminating zero segment
        if (segs.length === 255) { flush(false); continued = true; }
        segs.push(new Uint8Array(0));
        break;
      }
    }
    if (pkt.granule >= 0n) granule = pkt.granule;
    const lastHeader = pkt.header
      && (idx + 1 >= packets.length || !packets[idx + 1]!.header);
    // First packet alone on its page (vorbis/opus spec), headers
    // dont share a page with audio. Audio pages flush only at the
    // original page boundaries: flushing anywhere else would put
    // a -1 granule on a page where packets do end, and ffmpeg's
    // opus demuxer just rejects that outright.
    if (idx === 0 || lastHeader || pkt.pageEnd) {
      flush(idx === packets.length - 1);
    }
  });
  flush(true);
  const total = pages.reduce((a, p) => a + p.byteLength, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of pages) { out.set(p, o); o += p.byteLength; }
  return out;
}

export function planOggScrub(b: Uint8Array):
  Result<{ bytes: Uint8Array; removed: string[]; warnings: string[] }> {
  const info = analyze(b);
  const warnings: string[] = [];
  const removed: string[] = [];
  if (info.pages.length === 0) return err('MALFORMED', 'OGG: no complete pages, refusing to scrub');
  if (info.multiplexed) {
    return err('MALFORMED', 'OGG: multiplexed streams, refusing to scrub (re-paging would desync the other codec)');
  }
  if (info.pages.some((p) => !p.crcOk)) {
    return err('MALFORMED', 'OGG: page CRC mismatch, refusing to scrub corrupt data into a clean-looking file');
  }
  if (info.gaps > 0) {
    removed.push('GAP');
    warnings.push(`OGG: dropped ${info.gaps} garbage byte(s) between/after pages`);
  }

  const outStreams: Uint8Array[] = [];
  for (const st of info.streams) {
    if (st.codec === 'unknown') {
      return err('MALFORMED', 'OGG: unknown codec, refusing to scrub (dont know where its tags live)');
    }
    if (st.packets.length < st.headerPackets) {
      return err('MALFORMED', `OGG: ${st.codec} header packets missing, refusing to scrub`);
    }
    const out: OutPacket[] = [];
    let flacHeaderCount = 0;
    for (let idx = 0; idx < st.packets.length; idx++) {
      const pkt = st.packets[idx]!;
      if (!pkt.complete) {
        if (idx < st.headerPackets) {
          return err('MALFORMED', 'OGG: header packet is incomplete, refusing to scrub');
        }
        removed.push('INCOMPLETE-PACKET');
        warnings.push('OGG: dropped incomplete final packet (file was truncated)');
        continue;
      }
      const data = packetBytes(b, pkt);
      const header = idx < st.headerPackets;
      if (st.codec === 'flac' && header && idx > 0) {
        const type = data[0]! & 0x7f;
        if (type === 3) { // seektable stays
          out.push({ data: new Uint8Array(data), granule: 0n, header, pageEnd: pkt.pageEnd });
          flacHeaderCount++;
        } else if (type === 4) {
          const empty = new Uint8Array(4 + 8);
          empty[0] = 4;
          empty[3] = 8; // block length, BE
          out.push({ data: empty, granule: 0n, header, pageEnd: pkt.pageEnd });
          flacHeaderCount++;
          if (data.byteLength > 12) removed.push('VORBIS_COMMENT');
        } else {
          removed.push(type === 6 ? 'PICTURE' : `FLAC-BLOCK-${type}`);
        }
        continue;
      }
      if (idx === 1 && st.codec !== 'flac') {
        const magicOk = st.codec === 'vorbis' ? startsWith(data, [0x03, ...ascii('vorbis')])
          : st.codec === 'theora' ? startsWith(data, [0x81, ...ascii('theora')])
          : st.codec === 'opus' ? startsWith(data, ascii('OpusTags')) : true;
        if (!magicOk) {
          return err('MALFORMED', `OGG: ${st.codec} tags packet has wrong magic, refusing to scrub`);
        }
        const empty = emptyTagsPacket(st.codec);
        out.push({ data: empty, granule: 0n, header, pageEnd: pkt.pageEnd });
        if (data.byteLength > empty.byteLength) {
          removed.push(st.codec === 'opus' ? 'OPUSTAGS' : 'VORBIS_COMMENT');
        }
        continue;
      }
      out.push({
        data: idx === 0 ? new Uint8Array(data) : data,
        granule: header ? 0n : pkt.granule, header, pageEnd: pkt.pageEnd,
      });
    }
    if (st.codec === 'flac' && out.length > 0) {
      // First packet carries the header-packet count, and the last
      // kept metadata block needs its last-block flag. Fix both.
      const first = out[0]!.data;
      first[7] = (flacHeaderCount >> 8) & 0xff;
      first[8] = flacHeaderCount & 0xff;
      for (let i = 1; i < out.length && out[i]!.header; i++) {
        const blk = out[i]!.data;
        const isLast = i + 1 >= out.length || !out[i + 1]!.header;
        blk[0] = (blk[0]! & 0x7f) | (isLast ? 0x80 : 0);
      }
    }
    if (!st.eos) warnings.push('OGG: input had no EOS page, scrub added one');
    outStreams.push(writeStream(st.serial, out));
  }
  const total = outStreams.reduce((a, s) => a + s.byteLength, 0);
  const bytes = new Uint8Array(total);
  let o = 0;
  for (const s of outStreams) { bytes.set(s, o); o += s.byteLength; }
  return ok({ bytes, removed, warnings });
}
