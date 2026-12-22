import type { Finding, ParsedMedia, Result, Segment, TagSink } from '../../types.js';
import {
  ok, err, asciiAt, bytesPreview, newTagSink, addTag, finishTags,
  capWarnings, pushSegment, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals } from '../coverage.js';

// MP3 audit + scrub plan.
//
// The metadata lives around the audio, not in it: an ID3v2 tag at
// the head (title/artist/composer/comments/lyrics/cover art, plus
// the opaque PRIV/UFID frames nobody looks at), an ID3v1 tag in
// the last 128 bytes, sometimes an APEv2 tag or a TAG+ block in
// front of that, and whatever junk got glued between frames
// (concatenated files carry a second ID3 tag mid-stream).
//
// Scrub is the easy direction for once: MPEG audio frames are
// self-contained, no absolute offsets point into them, so the
// tags and junk are simply cut and the frame bytes concatenated
// byte-for-byte. It still plays. The Xing/LAME header frame is an
// audio frame and stays — it can name the encoder, and the audit
// says so instead of pretending otherwise.
//
// Malformed input must not crash or, worse, launder tag bytes into
// "audio": a declared tag size that lies, a frame that overruns
// the tag, non-synchsafe size bytes — all become warnings, the
// bytes stay classified metadata, and scrub still cuts them. The
// audio region is found by walking real MPEG frame headers, so
// anything that is not a frame is a gap, and gaps get cut.

const MAX_ID3_FRAMES = 2048;
const MAX_GAPS = 1024;
const MAX_HEAD_TAGS = 8;
const MAX_DECODE_BYTES = 64 * 1024;

// ---- MPEG audio frame headers ---------------------------------------------

const BITRATES: Record<string, number[]> = {
  // [version group][layer] -> kbps by index (0 = free format, 15 = bad)
  '1-1': [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
  '1-2': [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
  '1-3': [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
  '2-1': [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
  '2-2': [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
  '2-3': [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
};
const SAMPLE_RATES: Record<number, number[]> = {
  3: [44100, 48000, 32000], // MPEG1
  2: [22050, 24000, 16000], // MPEG2
  0: [11025, 12000, 8000], // MPEG2.5
};

interface FrameHeader { length: number; version: number; layer: number }

function frameHeader(b: Uint8Array, o: number, end: number): FrameHeader | null {
  if (o + 4 > end || b[o] !== 0xff || (b[o + 1]! & 0xe0) !== 0xe0) return null;
  const version = (b[o + 1]! >> 3) & 3;
  const layerBits = (b[o + 1]! >> 1) & 3;
  if (version === 1 || layerBits === 0) return null; // reserved
  const layer = 4 - layerBits; // 3=I, 2=II, 1=III
  const bitrateIdx = b[o + 2]! >> 4;
  const sampleIdx = (b[o + 2]! >> 2) & 3;
  if (bitrateIdx === 0 || bitrateIdx === 15 || sampleIdx === 3) return null;
  const padding = (b[o + 2]! >> 1) & 1;
  const kbps = BITRATES[`${version === 3 ? 1 : 2}-${layer}`]![bitrateIdx]!;
  const sampleRate = SAMPLE_RATES[version]![sampleIdx]!;
  const bps = kbps * 1000;
  let length: number;
  if (layer === 1) length = (Math.floor((12 * bps) / sampleRate) + padding) * 4;
  else if (layer === 2 || version === 3) {
    length = Math.floor((144 * bps) / sampleRate) + padding;
  } else length = Math.floor((72 * bps) / sampleRate) + padding;
  if (length < 4) return null;
  return { length, version, layer };
}

/** A sync worth trusting when searching through junk: the frame it
 *  claims is followed by another frame header, or ends exactly at
 *  the end of the audio region. A lone FF FB inside tag junk does
 *  not get to declare itself audio. */
function confirmedSync(b: Uint8Array, o: number, end: number): FrameHeader | null {
  const h = frameHeader(b, o, end);
  if (!h) return null;
  if (o + h.length === end) return h;
  if (o + h.length < end && frameHeader(b, o + h.length, end)) return h;
  return null;
}

function findSync(b: Uint8Array, from: number, end: number): number {
  for (let i = Math.max(0, from); i + 4 <= end; i++) {
    if (b[i] === 0xff && confirmedSync(b, i, end)) return i;
  }
  return -1;
}

// ---- ID3v2 ------------------------------------------------------------------

const synchsafe = (b: Uint8Array, o: number): number =>
  ((b[o]! & 0x7f) << 21) | ((b[o + 1]! & 0x7f) << 14)
  | ((b[o + 2]! & 0x7f) << 7) | (b[o + 3]! & 0x7f);
const u32be = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
const u32le = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;

function isId3Header(b: Uint8Array, o: number, end: number): boolean {
  return o + 10 <= end
    && b[o] === 0x49 && b[o + 1] === 0x44 && b[o + 2] === 0x33 // ID3
    && b[o + 3]! >= 2 && b[o + 3]! <= 4 && b[o + 4] !== 0xff;
}

export function sniffMp3(b: Uint8Array): boolean {
  if (isId3Header(b, 0, b.byteLength)) return true;
  // Bare frames, no tag. Strict header validation (version/layer/
  // bitrate/sample-rate all legal) keeps random FF bytes out.
  return frameHeader(b, 0, b.byteLength) !== null;
}

/** Decode ID3 text bytes. Encoding byte: 0 latin1, 1 UTF-16 w/ BOM,
 *  2 UTF-16BE, 3 UTF-8. Bounded: a multi-MB lyrics frame does not
 *  need decoding whole to report it (raw bytes still get scanned). */
function decodeId3Text(bytes: Uint8Array, enc: number): string {
  const capped = bytes.byteLength > MAX_DECODE_BYTES
    ? bytes.subarray(0, MAX_DECODE_BYTES) : bytes;
  try {
    if (enc === 1 || enc === 2) {
      let label = 'utf-16be';
      let body = capped;
      if (capped.byteLength >= 2 && capped[0] === 0xff && capped[1] === 0xfe) {
        label = 'utf-16le'; body = capped.subarray(2);
      } else if (capped.byteLength >= 2 && capped[0] === 0xfe && capped[1] === 0xff) {
        body = capped.subarray(2);
      } else if (enc === 1) {
        // No BOM: COMM/USLT/TXXX put the BOM on the description
        // only and the text after it inherits the byte order.
        // ASCII-ish text gives it away: zero bytes sit on the
        // odd positions for LE, even for BE.
        let evenZero = 0; let oddZero = 0;
        for (let i = 0; i + 1 < capped.byteLength && i < 512; i += 2) {
          if (capped[i] === 0) evenZero++;
          if (capped[i + 1] === 0) oddZero++;
        }
        if (oddZero > evenZero) label = 'utf-16le';
      }
      return new TextDecoder(label).decode(body);
    }
    if (enc === 3) return new TextDecoder('utf-8').decode(capped);
    return LATIN1.decode(capped);
  } catch {
    return bytesPreview(capped, 120);
  }
}

/** Split "desc<term>rest" where term matches the text encoding. */
function splitTerminated(p: Uint8Array, enc: number):
    { head: Uint8Array; rest: Uint8Array } {
  if (enc === 1 || enc === 2) {
    for (let i = 0; i + 1 < p.byteLength; i += 2) {
      if (p[i] === 0 && p[i + 1] === 0) {
        return { head: p.subarray(0, i), rest: p.subarray(i + 2) };
      }
    }
    return { head: p, rest: new Uint8Array(0) };
  }
  const at = p.indexOf(0);
  if (at < 0) return { head: p, rest: new Uint8Array(0) };
  return { head: p.subarray(0, at), rest: p.subarray(at + 1) };
}

const cleanText = (s: string): string =>
  s.split('\0').map((x) => x.trim()).filter(Boolean).join(' / ');

const TEXT_KEYS: Record<string, string> = {
  TIT2: 'Title', TIT1: 'Title', TIT3: 'Title', TALB: 'Album',
  TPE1: 'Artist', TPE2: 'AlbumArtist', TPE3: 'Artist', TPE4: 'Artist',
  TCOM: 'Composer', TEXT: 'Author', TOLY: 'Author', TCOP: 'Copyright',
  TENC: 'Software', TSSE: 'Software',
  TYER: 'CreateDate', TDAT: 'CreateDate', TIME: 'CreateDate',
  TDRC: 'CreateDate', TDOR: 'CreateDate',
  TCON: 'Genre', TRCK: 'Track', TPOS: 'Disc', TBPM: 'Bpm',
  // ID3v2.2 three-letter ids
  TT2: 'Title', TT1: 'Title', TT3: 'Title', TAL: 'Album',
  TP1: 'Artist', TP2: 'AlbumArtist', TP3: 'Artist', TP4: 'Artist',
  TCM: 'Composer', TXT: 'Author', TCR: 'Copyright',
  TEN: 'Software', TSS: 'Software', TYE: 'CreateDate',
  TCO: 'Genre', TRK: 'Track', TPA: 'Disc', TBP: 'Bpm',
};

interface Ctx {
  segments: Segment[];
  sink: TagSink;
  warnings: string[];
  removed: string[];
}
const tag = (ctx: Ctx, key: string, value: string,
             offset: number, length: number): void => {
  if (value.trim() !== '') addTag(ctx.sink, { key, value, offset, length });
};

/** One ID3v2 frame -> tag(s). Presence is reported even for binary
 *  frames (APIC/PRIV/UFID): "there is a private frame, 412 bytes,
 *  owner X" is the audit finding, the bytes themselves stay out. */
function frameTag(ctx: Ctx, id: string, p: Uint8Array,
                  offset: number, length: number): void {
  const enc = p.byteLength > 0 ? p[0]! : 0;
  if (id === 'COMM' || id === 'COM' || id === 'USLT' || id === 'ULT') {
    if (p.byteLength < 4) return;
    const lang = asciiAt(p, 1, 3);
    const { head, rest } = splitTerminated(p.subarray(4), enc);
    const desc = cleanText(decodeId3Text(head, enc));
    const text = cleanText(decodeId3Text(rest, enc));
    const key = id.startsWith('C') ? 'Comment' : 'Lyrics';
    tag(ctx, key, desc && desc !== 'xxx' ? `${desc}: ${text}` : text, offset, length);
    if (!text && desc) tag(ctx, key, `${desc} (${lang})`, offset, length);
    return;
  }
  if (id === 'SYLT') {
    tag(ctx, 'Lyrics', `synchronised lyrics, ${p.byteLength} bytes`, offset, length);
    return;
  }
  if (id === 'APIC' || id === 'PIC') {
    // enc, mime/format, picture type, description, image bytes.
    let mime = 'image';
    let desc = '';
    let imageBytes = p.byteLength;
    if (id === 'APIC' && p.byteLength > 1) {
      const { head, rest } = splitTerminated(p.subarray(1), 0);
      mime = LATIN1.decode(head) || mime;
      if (rest.byteLength > 0) {
        const d = splitTerminated(rest.subarray(1), enc);
        desc = cleanText(decodeId3Text(d.head, enc));
        imageBytes = d.rest.byteLength;
      }
    } else if (id === 'PIC' && p.byteLength > 4) {
      mime = `image/${asciiAt(p, 1, 3).toLowerCase()}`;
      const d = splitTerminated(p.subarray(5), enc);
      desc = cleanText(decodeId3Text(d.head, enc));
      imageBytes = d.rest.byteLength;
    }
    tag(ctx, 'Thumbnail',
      `embedded picture (${mime}, ${imageBytes} bytes${desc ? `, "${desc}"` : ''})`,
      offset, length);
    return;
  }
  if (id === 'TXXX' || id === 'TXX' || id === 'WXXX' || id === 'WXX') {
    if (p.byteLength < 1) return;
    const { head, rest } = splitTerminated(p.subarray(1), enc);
    const desc = cleanText(decodeId3Text(head, enc));
    const value = cleanText(decodeId3Text(rest, enc));
    tag(ctx, id.startsWith('T') ? 'UserText' : 'Url',
      desc ? `${desc}=${value}` : value, offset, length);
    return;
  }
  if (id === 'UFID' || id === 'UFI') {
    const { head, rest } = splitTerminated(p, 0);
    const owner = LATIN1.decode(head);
    const hex = [...rest.subarray(0, 32)]
      .map((x) => x.toString(16).padStart(2, '0')).join('');
    tag(ctx, 'UniqueFileID',
      `${owner || 'unknown owner'}: ${hex}${rest.byteLength > 32 ? '…' : ''} (${rest.byteLength} bytes)`,
      offset, length);
    return;
  }
  if (id === 'PRIV') {
    const { head, rest } = splitTerminated(p, 0);
    const owner = LATIN1.decode(head);
    tag(ctx, 'PrivateFrame',
      `${owner || 'unknown owner'}: ${rest.byteLength} private bytes: ${bytesPreview(rest, 48)}`,
      offset, length);
    return;
  }
  if (id === 'POPM') {
    const { head, rest } = splitTerminated(p, 0);
    const email = LATIN1.decode(head);
    tag(ctx, 'Popularimeter',
      `${email || 'no email'} rating ${rest[0] ?? 0}`, offset, length);
    return;
  }
  if (id === 'GEOB') {
    tag(ctx, 'EmbeddedObject',
      `encapsulated object, ${p.byteLength} bytes: ${bytesPreview(p, 48)}`,
      offset, length);
    return;
  }
  if (id === 'OWNE') {
    tag(ctx, 'Owner', bytesPreview(p, 64), offset, length);
    return;
  }
  if (id.startsWith('T')) {
    if (p.byteLength < 1) return;
    tag(ctx, TEXT_KEYS[id] ?? id,
      cleanText(decodeId3Text(p.subarray(1), enc)), offset, length);
    return;
  }
  if (id.startsWith('W')) {
    tag(ctx, 'Url', cleanText(LATIN1.decode(p.subarray(0, MAX_DECODE_BYTES))),
      offset, length);
    return;
  }
  tag(ctx, 'UnknownFrame', `${id}: ${bytesPreview(p, 64)}`, offset, length);
}

interface Id3TagResult {
  /** End of the whole tag (header + declared size + footer), clamped. */
  end: number;
  /** Where frame parsing stopped (padding/junk start), for recovery
   *  when the declared size lies and swallows the audio. */
  framesEnd: number;
  declaredEnd: number;
}

/** Parse one ID3v2 tag at `offset`, bounded by `limit`. Adds the
 *  ID3V2 segment, per-frame segments and tags to ctx. Never throws
 *  on malformed sizes; the whole span stays metadata either way. */
function parseId3Tag(b: Uint8Array, offset: number, limit: number,
                     ctx: Ctx): Id3TagResult {
  const major = b[offset + 3]!;
  const flags = b[offset + 5]!;
  const sizeBytes = b.subarray(offset + 6, offset + 10);
  const nonSynchsafe = sizeBytes.some((x) => (x & 0x80) !== 0);
  let declared = synchsafe(b, offset + 6);
  if (nonSynchsafe) {
    // Some broken taggers write a plain u32. Take whichever reading
    // lands inside the file; the frame walk + junk cutting is the
    // safety net if both are wrong.
    const plain = u32be(b, offset + 6);
    if (offset + 10 + plain <= limit) declared = plain;
    ctx.warnings.push(`MP3: ID3v2.${major} tag size is not synchsafe; `
      + 'recovered as best as possible, scrub cuts the whole tag');
  }
  const footer = major === 4 && (flags & 0x10) !== 0 ? 10 : 0;
  const declaredEnd = offset + 10 + declared + footer;
  const end = Math.min(declaredEnd, limit);
  if (declaredEnd > limit) {
    ctx.warnings.push(`MP3: ID3v2.${major} tag declares ${declared} bytes `
      + 'but the file ends sooner (truncated or lying size)');
  }
  const bodyEnd = Math.min(offset + 10 + declared, limit);
  pushSegment(ctx.segments, {
    offset, length: end - offset, kind: 'ID3V2',
    label: `ID3v2.${major} tag`, classification: 'metadata',
  });
  ctx.removed.push('ID3V2');

  let pos = offset + 10;
  // Extended header: v2.3 size excludes its own 4 bytes, v2.4
  // synchsafe size includes them.
  if (major >= 3 && (flags & 0x40) !== 0 && pos + 4 <= bodyEnd) {
    const ext = major === 4 ? synchsafe(b, pos) : u32be(b, pos) + 4;
    if (ext >= 4 && pos + ext <= bodyEnd) pos += ext;
    else ctx.warnings.push('MP3: ID3v2 extended header size is bogus; frames may be missed');
  }
  const tagsBefore = ctx.sink.tags.length;
  const tagUnsync = (flags & 0x80) !== 0;
  const idLen = major === 2 ? 3 : 4;
  const headerLen = major === 2 ? 6 : 10;
  const idOk = (s: string): boolean => /^[A-Z0-9]+$/.test(s);
  let frames = 0;
  let framesEnd = pos;
  let junkTagged = false;
  while (pos + headerLen <= bodyEnd) {
    const id = asciiAt(b, pos, idLen);
    if (b.subarray(pos, pos + headerLen).every((x) => x === 0)) break; // padding
    if (!idOk(id)) {
      // Audio frames where a frame id should be: declared size
      // swallowed the song. Caller recovers from framesEnd.
      if (confirmedSync(b, pos, bodyEnd)) break;
      ctx.warnings.push(`MP3: garbage where an ID3v2 frame id should be @${pos}; `
        + 'rest of the tag treated as junk');
      tag(ctx, 'UnknownFrame',
        `unparseable tag bytes @${pos}: ${bytesPreview(b.subarray(pos, bodyEnd), 48)}`,
        pos, bodyEnd - pos);
      junkTagged = true;
      pos = bodyEnd;
      break;
    }
    let size: number;
    if (major === 2) {
      size = (b[pos + 3]! << 16) | (b[pos + 4]! << 8) | b[pos + 5]!;
    } else if (major === 4) {
      if (b.subarray(pos + 4, pos + 8).some((x) => (x & 0x80) !== 0)) {
        ctx.warnings.push(`MP3: frame ${id} size is not synchsafe (v2.4); masked reading used`);
      }
      size = synchsafe(b, pos + 4);
    } else size = u32be(b, pos + 4);
    const frameFlags = major >= 3 && pos + 10 <= bodyEnd
      ? (b[pos + 8]! << 8) | b[pos + 9]! : 0;
    const payloadStart = pos + headerLen;
    if (size > bodyEnd - payloadStart) {
      ctx.warnings.push(`MP3: frame ${id} declares ${size} bytes, `
        + `only ${Math.max(0, bodyEnd - payloadStart)} left in tag (truncated/lying)`);
      tag(ctx, 'UnknownFrame',
        `${id} truncated: ${bytesPreview(b.subarray(payloadStart, bodyEnd), 48)}`,
        pos, bodyEnd - pos);
      pushSegment(ctx.segments, {
        offset: pos, length: bodyEnd - pos, kind: id,
        label: `ID3v2.${major} ${id} (truncated)`, classification: 'metadata',
      });
      pos = bodyEnd;
      break;
    }
    if (++frames > MAX_ID3_FRAMES) {
      ctx.warnings.push(`MP3: more than ${MAX_ID3_FRAMES} ID3v2 frames; `
        + 'rest aggregated (whole tag is cut by scrub anyway)');
      tag(ctx, 'AggregatedTags',
        `+more ID3v2 frames past ${MAX_ID3_FRAMES} aggregated`, pos, bodyEnd - pos);
      pos = bodyEnd;
      break;
    }
    let payload: Uint8Array = b.subarray(payloadStart, payloadStart + size);
    // Unsynchronisation: FF 00 in the file is a stuffed FF. Decode
    // a de-stuffed copy; scrub drops the tag whole either way.
    const frameUnsync = major === 4 && (frameFlags & 0x0002) !== 0;
    if ((tagUnsync || frameUnsync) && payload.includes(0xff)) {
      const out: number[] = [];
      for (let i = 0; i < payload.byteLength; i++) {
        out.push(payload[i]!);
        if (payload[i] === 0xff && payload[i + 1] === 0x00) i++;
      }
      payload = new Uint8Array(out);
    }
    pushSegment(ctx.segments, {
      offset: pos, length: headerLen + size, kind: id,
      label: `ID3v2.${major} ${id}`, classification: 'metadata',
    });
    frameTag(ctx, id, payload, pos, headerLen + size);
    pos = payloadStart + size;
    framesEnd = pos;
  }
  // Nonzero padding/junk after the last frame, inside the tag.
  // (Not when it starts with a confirmed audio sync: that is the
  // declared-size-swallowed-the-audio case, recovered by caller.)
  if (!junkTagged && framesEnd < bodyEnd
      && !confirmedSync(b, framesEnd, bodyEnd)
      && !b.subarray(framesEnd, bodyEnd).every((x) => x === 0)) {
    tag(ctx, 'UnknownFrame',
      `junk inside ID3v2 tag after last frame: ${bytesPreview(b.subarray(framesEnd, bodyEnd), 48)}`,
      framesEnd, bodyEnd - framesEnd);
  }
  if (ctx.sink.tags.length === tagsBefore) {
    tag(ctx, 'ID3v2Tag', `ID3v2.${major} tag, ${end - offset} bytes, no readable frames`,
      offset, end - offset);
  }
  return { end, framesEnd, declaredEnd };
}

// ---- ID3v1 / TAG+ / APEv2 tails ----------------------------------------------

const latin1Field = (b: Uint8Array, o: number, len: number): string =>
  LATIN1.decode(b.subarray(o, o + len)).replace(/\0.*$/, '').trim();

function isId3v1(b: Uint8Array, o: number, end: number): boolean {
  if (o + 128 !== end || asciiAt(b, o, 3) !== 'TAG') return false;
  // "TAG" at the end of compressed audio happens by chance; a real
  // ID3v1 is printable/zero padded fields. Require mostly that
  // before cutting 128 bytes of somebody's song.
  let printable = 0;
  for (let i = o + 3; i < end; i++) {
    const c = b[i]!;
    if (c === 0 || (c >= 0x20 && c <= 0x7e) || c >= 0xa0) printable++;
  }
  return printable >= 110;
}

function parseId3v1(b: Uint8Array, o: number, ctx: Ctx): void {
  pushSegment(ctx.segments, {
    offset: o, length: 128, kind: 'ID3V1',
    label: 'ID3v1 tag', classification: 'metadata',
  });
  ctx.removed.push('ID3V1');
  const before = ctx.sink.tags.length;
  tag(ctx, 'Title', latin1Field(b, o + 3, 30), o, 128);
  tag(ctx, 'Artist', latin1Field(b, o + 33, 30), o, 128);
  tag(ctx, 'Album', latin1Field(b, o + 63, 30), o, 128);
  tag(ctx, 'CreateDate', latin1Field(b, o + 93, 4), o, 128);
  // v1.1: comment is 28 bytes, then a zero byte, then track number.
  if (b[o + 125] === 0 && b[o + 126] !== 0) {
    tag(ctx, 'Comment', latin1Field(b, o + 97, 28), o, 128);
    tag(ctx, 'Track', String(b[o + 126]), o, 128);
  } else {
    tag(ctx, 'Comment', latin1Field(b, o + 97, 30), o, 128);
  }
  if (b[o + 127] !== 255) tag(ctx, 'Genre', `#${b[o + 127]}`, o, 128);
  if (ctx.sink.tags.length === before) {
    tag(ctx, 'ID3v1Tag', 'ID3v1 tag (empty fields)', o, 128);
  }
}

function parseTagPlus(b: Uint8Array, o: number, ctx: Ctx): void {
  // "TAG+" extended block, 227 bytes directly before the ID3v1.
  pushSegment(ctx.segments, {
    offset: o, length: 227, kind: 'ID3V1EXT',
    label: 'ID3v1 extended (TAG+)', classification: 'metadata',
  });
  ctx.removed.push('ID3V1EXT');
  tag(ctx, 'Title', latin1Field(b, o + 4, 60), o, 227);
  tag(ctx, 'Artist', latin1Field(b, o + 64, 60), o, 227);
  tag(ctx, 'Album', latin1Field(b, o + 124, 60), o, 227);
  tag(ctx, 'Genre', latin1Field(b, o + 185, 30), o, 227);
}

/** APEv2 footer at end-32. Returns tag start or -1. */
function apeTagStart(b: Uint8Array, end: number): number {
  if (end < 32 || asciiAt(b, end - 32, 8) !== 'APETAGEX') return -1;
  const tagSize = u32le(b, end - 32 + 12); // items + footer, no header
  const flags = u32le(b, end - 32 + 20);
  if (tagSize < 32) return -1;
  const total = tagSize + ((flags & (1 << 29)) !== 0 ? 32 : 0);
  const start = end - total;
  return start >= 0 ? start : -1;
}

function parseApe(b: Uint8Array, start: number, end: number, ctx: Ctx): void {
  pushSegment(ctx.segments, {
    offset: start, length: end - start, kind: 'APEV2',
    label: 'APEv2 tag', classification: 'metadata',
  });
  ctx.removed.push('APEV2');
  let pos = start;
  if (asciiAt(b, pos, 8) === 'APETAGEX') pos += 32; // header
  const itemsEnd = end - 32;
  const before = ctx.sink.tags.length;
  for (let n = 0; n < 256 && pos + 8 <= itemsEnd; n++) {
    const size = u32le(b, pos);
    const keyEnd = b.indexOf(0, pos + 8);
    if (keyEnd < 0 || keyEnd >= itemsEnd || keyEnd + 1 + size > itemsEnd) {
      ctx.warnings.push('MP3: APEv2 item size is bogus; rest of the tag not decoded');
      break;
    }
    const key = LATIN1.decode(b.subarray(pos + 8, keyEnd));
    const value = b.subarray(keyEnd + 1, keyEnd + 1 + size);
    tag(ctx, 'ApeTag',
      `${key}=${cleanText(decodeId3Text(value.subarray(0, MAX_DECODE_BYTES), 3))}`,
      pos, keyEnd + 1 + size - pos);
    pos = keyEnd + 1 + size;
  }
  if (ctx.sink.tags.length === before) {
    tag(ctx, 'ApeTag', `APEv2 tag, ${end - start} bytes`, start, end - start);
  }
}

// ---- whole-file analysis ------------------------------------------------------

interface Analysis {
  segments: Segment[];
  tags: ReturnType<typeof finishTags>;
  findings: Finding[];
  warnings: string[];
  keepRanges: Array<{ offset: number; length: number }>;
  removed: string[];
  frameCount: number;
}

function analyze(b: Uint8Array): Analysis {
  const ctx: Ctx = {
    segments: [], sink: newTagSink(), warnings: [], removed: [],
  };
  const len = b.byteLength;

  // Head: stacked ID3v2 tags (it happens).
  let headEnd = 0;
  let lastTag: Id3TagResult | null = null;
  for (let n = 0; n < MAX_HEAD_TAGS && isId3Header(b, headEnd, len); n++) {
    lastTag = parseId3Tag(b, headEnd, len, ctx);
    if (lastTag.end <= headEnd) break;
    headEnd = lastTag.end;
  }

  // Tail: peel ID3v1 / TAG+ / APEv2 in whatever order they stacked.
  let audioEnd = len;
  for (let n = 0; n < 4; n++) {
    if (isId3v1(b, audioEnd - 128, audioEnd)) {
      parseId3v1(b, audioEnd - 128, ctx);
      audioEnd -= 128;
      if (audioEnd >= 227 && asciiAt(b, audioEnd - 227, 4) === 'TAG+') {
        parseTagPlus(b, audioEnd - 227, ctx);
        audioEnd -= 227;
      }
      continue;
    }
    const apeStart = apeTagStart(b, audioEnd);
    if (apeStart >= headEnd && apeStart < audioEnd) {
      parseApe(b, apeStart, audioEnd, ctx);
      audioEnd = apeStart;
      continue;
    }
    break;
  }
  if (audioEnd < headEnd) audioEnd = headEnd;

  // Audio: walk MPEG frames. Anything that is not a frame is a gap
  // (junk, a mid-stream ID3 tag, appended payload) and gets cut.
  const keepRanges: Analysis['keepRanges'] = [];
  let frameCount = 0;
  let gaps = 0;
  let pos = headEnd;
  let firstFrameAt = -1;
  let truncatedTail = false;

  const addGap = (from: number, to: number): void => {
    if (to <= from) return;
    if (isId3Header(b, from, to)) {
      parseId3Tag(b, from, to, ctx);
      // Declared size may not fill the gap; the rest is still junk.
      const covered = ctx.segments
        .filter((s) => s.kind === 'ID3V2' && s.offset === from)
        .reduce((a, s) => Math.max(a, s.offset + s.length), from);
      if (covered < to) addGapPlain(covered, to);
      return;
    }
    addGapPlain(from, to);
  };
  const addGapPlain = (from: number, to: number): void => {
    pushSegment(ctx.segments, {
      offset: from, length: to - from, kind: 'GAP',
      label: 'junk between audio frames', classification: 'metadata',
    });
    ctx.removed.push('GAP');
    tag(ctx, 'JunkBytes',
      `${to - from} byte(s) that are not audio frames: ${bytesPreview(b.subarray(from, to), 48)}`,
      from, to - from);
  };

  // Declared tag size lied big and swallowed the audio: the frames
  // are sitting in what the tag calls padding. Recover from the
  // first confirmed sync after the last parsed frame, and shrink
  // the ID3 segment so the partition stays honest.
  if (pos >= audioEnd && lastTag && lastTag.framesEnd < audioEnd) {
    const sync = findSync(b, lastTag.framesEnd, audioEnd);
    if (sync >= 0) {
      ctx.warnings.push('MP3: ID3v2 declared size covers the audio; '
        + 'recovered the frames after the last tag frame');
      for (const s of ctx.segments) {
        if (s.offset < sync && s.offset + s.length > sync
            && (s.kind === 'ID3V2')) s.length = sync - s.offset;
      }
      pos = sync;
    }
  }

  while (pos < audioEnd) {
    // pos is always frame-aligned here (file/tag start, previous
    // frame end, or a confirmed resync), so a valid header at pos
    // is a frame. Searching through junk is where confirmation
    // matters, and findSync does that.
    const h = frameHeader(b, pos, audioEnd);
    if (h) {
      const frameEnd = Math.min(pos + h.length, audioEnd);
      if (pos + h.length > audioEnd) {
        truncatedTail = true;
        ctx.warnings.push('MP3: last audio frame is truncated '
          + `(declares ${h.length} bytes, ${audioEnd - pos} left)`);
      }
      if (firstFrameAt < 0) firstFrameAt = pos;
      frameCount++;
      const last = keepRanges[keepRanges.length - 1];
      if (last && last.offset + last.length === pos) last.length += frameEnd - pos;
      else keepRanges.push({ offset: pos, length: frameEnd - pos });
      pushSegment(ctx.segments, {
        offset: pos, length: frameEnd - pos, kind: 'AUDIO',
        label: 'MPEG audio frames', classification: 'image',
      });
      pos = frameEnd;
      continue;
    }
    // Not a frame here: resync at the next confirmed sync.
    if (++gaps > MAX_GAPS) {
      ctx.warnings.push(`MP3: more than ${MAX_GAPS} junk gaps between frames; `
        + 'the rest is kept as-is and may still carry tags');
      keepRanges.push({ offset: pos, length: audioEnd - pos });
      pushSegment(ctx.segments, {
        offset: pos, length: audioEnd - pos, kind: 'AUDIO',
        label: 'MPEG audio (unwalked tail)', classification: 'image',
      });
      pos = audioEnd;
      break;
    }
    const sync = findSync(b, pos + 1, audioEnd);
    if (sync < 0) {
      // No more frames. Remainder is trailing junk, unless we never
      // found a frame at all — then it is the whole "audio" region
      // and gets reported as junk next to MissingAudio.
      if (frameCount === 0) addGap(pos, audioEnd);
      else {
        pushSegment(ctx.segments, {
          offset: pos, length: audioEnd - pos, kind: 'TRAILING',
          label: 'bytes after last audio frame', classification: 'trailing',
        });
        ctx.removed.push('TRAILING');
        tag(ctx, 'TrailingData',
          `${audioEnd - pos} byte(s) after the last audio frame: ${bytesPreview(b.subarray(pos, audioEnd), 48)}`,
          pos, audioEnd - pos);
      }
      pos = audioEnd;
      break;
    }
    addGap(pos, sync);
    pos = sync;
  }

  // Xing/Info/LAME header frame: kept (it is an audio frame), but
  // say so — it names the encoder and scrub does not touch it.
  if (firstFrameAt >= 0) {
    const first = keepRanges[0]!;
    const head = LATIN1.decode(
      b.subarray(firstFrameAt, Math.min(first.offset + first.length, firstFrameAt + 1024)));
    if (head.includes('Xing') || head.includes('Info') || /LAME\d/.test(head)) {
      ctx.warnings.push('MP3: Xing/LAME header frame present; scrub keeps '
        + 'audio frames byte-for-byte, so the encoder name in that frame stays');
    }
  }
  void truncatedTail;

  const tags = finishTags(ctx.sink);
  const findings = classifyTags(tags);
  if (frameCount === 0) {
    findings.push({
      ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingAudio',
      preview: 'no MPEG audio frames found: not a playable MP3',
      remediation: 'File is truncated, tag-only, or not really MP3',
    });
  }
  ctx.segments.sort((a, c) => a.offset - c.offset);
  return {
    segments: ctx.segments, tags, findings,
    warnings: capWarnings(ctx.warnings),
    keepRanges, removed: [...new Set(ctx.removed)], frameCount,
  };
}

export function parseMp3(b: Uint8Array): Result<ParsedMedia> {
  const a = analyze(b);
  return ok({
    format: 'mp3',
    segments: a.segments,
    tags: a.tags,
    findings: a.findings,
    warnings: a.warnings,
    coverage: computeCoverage(b, segmentIntervals(a.segments)),
  });
}

export interface Mp3ScrubPlan {
  keepRanges: Array<{ offset: number; length: number }>;
  removed: string[];
  warnings: string[];
}

export function planMp3Scrub(b: Uint8Array): Result<Mp3ScrubPlan> {
  const a = analyze(b);
  if (a.frameCount === 0 || a.keepRanges.length === 0) {
    return err('MALFORMED',
      'MP3: no audio frames to keep (tag-only or truncated file); scrub refuses a husk');
  }
  return ok({
    keepRanges: a.keepRanges,
    removed: a.removed,
    warnings: capWarnings([...a.warnings,
      'MP3 scrub cuts the ID3v2 head, ID3v1/APE tail and junk between '
      + 'frames; audio frame bytes are kept byte-for-byte, so it still plays.']),
  });
}
