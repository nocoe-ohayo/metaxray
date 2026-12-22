import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  asciiAt, bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { xmpTags } from '../xmp.js';

// AVI audit + scrub plan.
//
// RIFF 'AVI ' (plus 'AVIX' continuation segments for OpenDML files
// over the old size limit). LIST hdrl holds avih + one LIST strl
// per stream (strh/strf, plus strn stream name and strd codec
// data nobody needs). LIST INFO is the RIFF tag block: title,
// artist, engineer, software, date, copyright, comments. LIST
// movi holds the actual frames, idx1 indexes them, LIST odml
// carries the extended header. JUNK is supposed to be padding.
// id3 / XMP_ chunks show up in the wild too.
//
// Scrub does NOT rebuild the file. idx1 offsets and OpenDML super
// index offsets are absolute-ish and every muxer counts them
// slightly differently, so moving movi by even one byte can break
// seeking in somebody's player. Instead metadata chunks are
// renamed JUNK and zeroed in place, same length, so no offset in
// the file moves and movi bytes never change. Same trick as mp4
// free boxes, RIFF flavour. Trailing junk after the last RIFF
// segment is truncated.
//
// A chunk whose declared size runs past its parent (or the file)
// means the walk cannot be trusted: audit says so, scrub refuses
// instead of zeroing the wrong bytes and calling it clean.

const MAX_CHUNKS = 8192;

const INFO_KEYS: Record<string, string> = {
  INAM: 'Title', IART: 'Artist', IPRD: 'Album', ICMT: 'Comment',
  ICOP: 'Copyright', ICRD: 'CreateDate', IYER: 'CreateDate',
  ISFT: 'Software', IENG: 'Artist', ICMS: 'Owner', ISRC: 'SerialNumber',
  IKEY: 'Keywords', ISBJ: 'Subject', IGNR: 'Genre', IARL: 'Comment',
  IMED: 'Comment', ITCH: 'Artist', IMUS: 'Artist', IPRO: 'Artist',
  IWRI: 'Artist', IEDT: 'Artist', ITRK: 'Comment', ICNT: 'Comment',
  ILNG: 'Comment', IPRT: 'Comment', ITRC: 'Comment',
};

const u32le = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;

export function sniffAvi(b: Uint8Array): boolean {
  return b.byteLength >= 12 && asciiAt(b, 0) === 'RIFF'
    && (asciiAt(b, 8) === 'AVI ' || asciiAt(b, 8) === 'AVIX');
}

interface Chunk { id: string; offset: number; size: number; end: number }

interface Walk {
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  /** Chunks to rename JUNK + zero in place (offset, total length). */
  junk: Array<{ offset: number; length: number; kind: string }>;
  /** Zero ranges inside kept chunks (strh name area, avih reserved). */
  zeroRanges: Array<{ offset: number; length: number; kind: string }>;
  truncateTo: number;
  dimensions?: { width: number; height: number };
  hasMovi: boolean;
  hasHdrl: boolean;
  /** Structure lied somewhere; scrub must refuse. */
  broken: string | null;
}

const text = (b: Uint8Array, o: number, len: number): string => {
  const raw = b.subarray(o, o + len);
  const z = raw.indexOf(0);
  return LATIN1.decode(z < 0 ? raw : raw.subarray(0, z)).trim();
};

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    segments: [], sink: newTagSink(), warnings: [], junk: [],
    zeroRanges: [], truncateTo: b.byteLength,
    hasMovi: false, hasHdrl: false, broken: null,
  };
  let chunkCount = 0;

  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    pushSegment(w.segments, { offset, length, kind, label, classification });
  };

  // Walk one level of RIFF chunks in [start, end). `ctx` says what
  // the parent is, which decides what counts as metadata here.
  const walkLevel = (start: number, end: number, ctx: string): void => {
    let o = start;
    while (o + 8 <= end) {
      if (++chunkCount > MAX_CHUNKS) {
        w.warnings.push('AVI: too many chunks, stopped walking');
        w.broken ??= 'too many chunks to walk safely';
        return;
      }
      const id = asciiAt(b, o);
      const size = u32le(b, o + 4);
      const total = 8 + size + (size % 2);
      if (o + 8 + size > end) {
        w.warnings.push(`AVI: chunk ${id.trim()} at ${o} overruns its parent`);
        w.broken ??= `chunk ${id.trim()} size overruns its parent`;
        seg(o, end - o, id.trim() || 'CHUNK', 'metadata',
          `AVI ${id.trim()} chunk (overruns parent)`);
        addTag(w.sink, { key: 'UnknownChunk', offset: o, length: end - o,
          value: `${id.trim()} chunk declares ${size} bytes, only ${end - o - 8} left` });
        return;
      }
      const c: Chunk = { id, offset: o, size, end: o + 8 + size };
      const padByte = size % 2 === 1 && o + total <= b.byteLength
        ? b[o + 8 + size]! : 0;
      if (padByte !== 0) {
        addTag(w.sink, { key: 'NonZeroPad', offset: o + 8 + size, length: 1,
          value: `pad byte after ${id.trim()} is 0x${padByte.toString(16)}, not zero` });
        w.zeroRanges.push({ offset: o + 8 + size, length: 1, kind: 'pad' });
      }
      handle(c, ctx);
      o += total;
    }
    if (o < end) {
      // Leftover bytes too small for a chunk header: a stash slot.
      const nonzero = b.subarray(o, end).some((x) => x !== 0);
      seg(o, end - o, 'GAP', nonzero ? 'metadata' : 'structural',
        'AVI leftover bytes between chunks');
      if (nonzero) {
        addTag(w.sink, { key: 'JunkBytes', offset: o, length: end - o,
          value: `${end - o} unexplained bytes between chunks: ${bytesPreview(b.subarray(o, end), 48)}` });
        w.zeroRanges.push({ offset: o, length: end - o, kind: 'GAP' });
      }
    }
  };

  const junkIt = (c: Chunk, kind: string, label: string): void => {
    seg(c.offset, 8 + c.size + (c.size % 2), kind, 'metadata', label);
    w.junk.push({ offset: c.offset, length: 8 + c.size, kind });
  };

  const handle = (c: Chunk, ctx: string): void => {
    const { id } = c;
    const data = c.offset + 8;

    if (ctx === 'INFO') {
      const value = text(b, data, Math.min(c.size, 4096));
      seg(c.offset, 8 + c.size + (c.size % 2), `INFO/${id.trim()}`,
        'metadata', `AVI INFO ${id.trim()}`);
      if (value) {
        const key = INFO_KEYS[id];
        addTag(w.sink, key
          ? { key, value, offset: c.offset, length: 8 + c.size }
          : { key: 'UserText', value: `${id.trim()}=${value}`, offset: c.offset, length: 8 + c.size });
      }
      return;
    }

    if (id === 'LIST' && c.size >= 4) {
      const listType = asciiAt(b, data);
      if (listType === 'hdrl' || listType === 'strl' || listType === 'odml'
          || listType === 'rec ') {
        if (listType === 'hdrl') w.hasHdrl = true;
        seg(c.offset, 12, `LIST-${listType.trim()}`, 'structural',
          `AVI ${listType.trim()} list header`);
        walkLevel(data + 4, c.end, listType.trim());
        return;
      }
      if (listType === 'movi') {
        w.hasMovi = true;
        // Frames stay byte for byte and are not walked: frame
        // chunks inside are picture/sound, and walking them only
        // risks mistaking compressed data for metadata.
        seg(c.offset, 8 + c.size + (c.size % 2), 'movi', 'image',
          'AVI movie data (frames)');
        return;
      }
      if (listType === 'INFO') {
        // Parse the tags, then junk the whole list in place.
        seg(c.offset, 12, 'LIST-INFO', 'metadata', 'AVI INFO list header');
        walkLevel(data + 4, c.end, 'INFO');
        w.junk.push({ offset: c.offset, length: 8 + c.size, kind: 'LIST-INFO' });
        return;
      }
      // Unknown list type: could carry anything. Report + junk.
      addTag(w.sink, { key: 'UnknownChunk', offset: c.offset, length: 8 + c.size,
        value: `LIST/${listType.trim()} chunk, ${c.size} bytes: ${bytesPreview(b.subarray(data, Math.min(c.end, data + 64)), 64)}` });
      junkIt(c, `LIST-${listType.trim() || '????'}`, `AVI unknown LIST/${listType.trim()}`);
      return;
    }

    if (ctx === 'hdrl' && id === 'avih') {
      seg(c.offset, 8 + c.size + (c.size % 2), 'avih', 'structural',
        'AVI main header');
      if (c.size >= 40) {
        const width = u32le(b, data + 32);
        const height = u32le(b, data + 36);
        if (width > 0 && height > 0 && !w.dimensions) w.dimensions = { width, height };
      }
      // avih reserved dwords after width/height (40..56) are
      // supposed to be zero.
      if (c.size >= 56 && b.subarray(data + 40, data + 56).some((x) => x !== 0)) {
        addTag(w.sink, { key: 'ReservedBytes', offset: data + 40, length: 16,
          value: 'avih reserved fields are not zero' });
        w.zeroRanges.push({ offset: data + 40, length: 16, kind: 'avih-reserved' });
      }
      return;
    }

    if (ctx === 'strl') {
      if (id === 'strh' || id === 'strf' || id === 'indx' || id === 'vprp') {
        // Stream header/format/super-index: structural, kept.
        // strf for video is a BITMAPINFOHEADER: codec FourCC at
        // +16 names the encoder family, that is rendering data.
        seg(c.offset, 8 + c.size + (c.size % 2), id, 'structural',
          `AVI stream ${id}`);
        return;
      }
      if (id === 'strn') {
        const value = text(b, data, Math.min(c.size, 1024));
        if (value) addTag(w.sink, { key: 'TrackName', value, offset: c.offset, length: 8 + c.size });
        junkIt(c, 'strn', 'AVI stream name');
        return;
      }
      if (id === 'strd' || id === 'strc') {
        addTag(w.sink, { key: 'UnknownChunk', offset: c.offset, length: 8 + c.size,
          value: `${id} codec-private data, ${c.size} bytes` });
        junkIt(c, id, `AVI ${id} codec data`);
        return;
      }
    }

    if (ctx === 'odml' && id === 'dmlh') {
      seg(c.offset, 8 + c.size + (c.size % 2), 'dmlh', 'structural',
        'AVI OpenDML extended header');
      return;
    }

    if (id === 'idx1' || id === 'ix00' || /^ix\d\d$/.test(id)) {
      seg(c.offset, 8 + c.size + (c.size % 2), id, 'structural', 'AVI index');
      return;
    }

    if (id === 'JUNK' || id === 'junk' || id === 'PAD ') {
      // ffmpeg reserves index space as JUNK with a template in the
      // first bytes (indx entry size + stream id, or an odml/dmlh
      // header it may convert later) and zeros after. That is
      // muxer scaffolding, not a stash: every ffmpeg AVI has it.
      // Non-zero past the template still counts.
      const head = b.subarray(data, Math.min(c.end, data + 16));
      const template = (c.size >= 16
          && head[0] === 4 && head[1] === 0 && head[2] === 0 && head[3] === 0
          && /^\d\d(dc|wb|db|pc|tx)$/.test(asciiAt(b, data + 8)))
        || asciiAt(b, data) === 'odml';
      const bodyFrom = template ? Math.min(c.end, data + 16) : data;
      const nonzero = b.subarray(bodyFrom, c.end).some((x) => x !== 0);
      if (nonzero) {
        addTag(w.sink, { key: 'JunkBytes', offset: c.offset, length: 8 + c.size,
          value: `non-zero bytes hiding in ${id.trim()} padding: ${bytesPreview(b.subarray(data, c.end), 64)}` });
        seg(c.offset, 8 + c.size + (c.size % 2), 'JUNK', 'metadata',
          'AVI JUNK padding (not zero)');
        w.junk.push({ offset: c.offset, length: 8 + c.size, kind: 'JUNK' });
      } else {
        seg(c.offset, 8 + c.size + (c.size % 2), 'JUNK', 'structural',
          'AVI JUNK padding');
      }
      return;
    }

    if (id === 'id3 ' || id === 'ID3 ' || id === 'id3') {
      addTag(w.sink, { key: 'UnknownChunk', offset: c.offset, length: 8 + c.size,
        value: `ID3 tag chunk inside AVI, ${c.size} bytes: ${bytesPreview(b.subarray(data, Math.min(c.end, data + 64)), 64)}` });
      junkIt(c, 'ID3', 'AVI embedded ID3');
      return;
    }

    if (id === 'XMP_' || id === '_PMX') {
      for (const t of xmpTags(b.subarray(data, c.end), c.offset, 8 + c.size)) addTag(w.sink, t);
      addTag(w.sink, { key: 'XMP', offset: c.offset, length: 8 + c.size,
        value: `XMP packet in AVI, ${c.size} bytes` });
      junkIt(c, 'XMP_', 'AVI XMP packet');
      return;
    }

    if (id === 'CSET' || id === 'IIDV') {
      // Character-set / DV timecode-ish carriers: text, not frames.
      const value = text(b, data, Math.min(c.size, 512));
      addTag(w.sink, { key: 'Comment', offset: c.offset, length: 8 + c.size,
        value: `${id.trim()} ${value || `${c.size} bytes`}` });
      junkIt(c, id.trim(), `AVI ${id.trim()}`);
      return;
    }

    // Anything else at top level (or in a list we keep) is a
    // carrier nobody vouched for.
    addTag(w.sink, { key: 'UnknownChunk', offset: c.offset, length: 8 + c.size,
      value: `${id.trim()} chunk, ${c.size} bytes: ${bytesPreview(b.subarray(data, Math.min(c.end, data + 64)), 64)}` });
    junkIt(c, id.trim() || 'CHUNK', `AVI unknown ${id.trim()} chunk`);
  };

  // One or more RIFF segments: 'AVI ' first, 'AVIX' continuations.
  let o = 0;
  let first = true;
  while (o + 12 <= b.byteLength && asciiAt(b, o) === 'RIFF'
      && (asciiAt(b, o + 8) === 'AVI ' || asciiAt(b, o + 8) === 'AVIX')) {
    const riffSize = u32le(b, o + 4);
    const riffEnd = Math.min(b.byteLength, o + 8 + riffSize);
    if (o + 8 + riffSize > b.byteLength) {
      w.warnings.push('AVI: RIFF size exceeds file (truncated?)');
      w.broken ??= 'RIFF size exceeds file';
    }
    seg(o, 12, first ? 'RIFF-AVI' : 'RIFF-AVIX', 'structural',
      first ? 'AVI RIFF header' : 'AVI OpenDML continuation header');
    walkLevel(o + 12, riffEnd, 'top');
    first = false;
    o = o + 8 + riffSize + (riffSize % 2);
    if (riffSize === 0) break;
  }
  if (first) w.broken ??= 'no RIFF AVI header';
  w.truncateTo = Math.min(o, b.byteLength);
  if (o < b.byteLength) {
    const nonzero = b.subarray(o).some((x) => x !== 0);
    seg(o, b.byteLength - o, 'TRAILING', 'trailing', 'bytes after AVI data');
    if (nonzero) {
      addTag(w.sink, { key: 'JunkBytes', offset: o, length: b.byteLength - o,
        value: `trailing bytes after AVI: ${bytesPreview(b.subarray(o), 64)}` });
    }
  }
  if (!w.hasHdrl) w.warnings.push('AVI: no hdrl list');
  if (!w.hasMovi) w.warnings.push('AVI: no movi list');
  return w;
}

export function parseAvi(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffAvi(b)) return err('UNKNOWN_FORMAT', 'not AVI');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'avi', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
    ...(w.dimensions ? { dimensions: w.dimensions } : {}),
  });
}

export function planAviScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `AVI: ${w.broken}; scrub refuses instead of guessing which bytes are frames`);
  }
  if (!w.hasMovi) return err('MALFORMED', 'AVI: no movi list, refusing to scrub');
  const out = new Uint8Array(b.subarray(0, w.truncateTo));
  const removed: string[] = [];
  for (const j of w.junk) {
    // Rename to JUNK, zero the payload, keep the size: every
    // offset in idx1 / indx stays exactly where it was.
    out.set([0x4a, 0x55, 0x4e, 0x4b], j.offset); // JUNK
    out.fill(0, j.offset + 8, Math.min(out.byteLength, j.offset + j.length));
    removed.push(j.kind);
  }
  for (const z of w.zeroRanges) {
    out.fill(0, z.offset, Math.min(out.byteLength, z.offset + z.length));
    removed.push(z.kind);
  }
  if (w.truncateTo < b.byteLength) removed.push('TRAILING');
  return ok({ bytes: out, removed, warnings: w.warnings });
}
