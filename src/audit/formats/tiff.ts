import type {
  ParsedMedia, Result, Segment, Finding, TagSink,
} from '../../types.js';
import {
  ok, err, bytesPreview, pushSegment, newTagSink, addTag, addTags,
  finishTags, capWarnings, maxDims, MAX_SEGMENTS, LATIN1,
} from '../../types.js';
import { TAG_NAMES, GPS_NAMES, TIFF_TYPE_SIZE } from '../exif.js';
import { isIccProfile } from '../icc.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
} from '../provenance.js';
import {
  computeCoverage, segmentIntervals, unaccountedFinding,
  type CoverageInterval,
} from '../coverage.js';

// TIFF is the EXIF container with the photo still attached: IFDs mix
// rendering tags (strip offsets, compression, colour map) with the
// metadata tags (make/model/software/dates/artist, XMLPacket, IPTC,
// Photoshop IRB, ICC, Exif/GPS sub-IFDs, thumbnail pages/SubIFDs).
// The walker below classifies every entry, accounts for every byte
// (header / IFD blocks / tag values / strip+tile data; gaps are
// unaccounted and nonzero gaps are a HIGH finding — edited TIFFs
// love leaving the old IFD behind in a gap), and Mode A rebuilds a
// fresh classic TIFF keeping only rendering tags, copying strip/tile
// payloads byte-for-byte and recomputing every offset. BigTIFF
// (magic 43, 64-bit offsets) audits the same way and scrubs down to
// classic TIFF, which always fits: the file cap is 50 MiB.
//
// Unknown tags are dropped and reported, like unknown carriers in
// every other format. That can break exotic codec-private tags; the
// alternative (keep what we cannot classify) is the laundering hole
// this tool exists to close.

/** Tags that describe how to render the pixels. Kept by Mode A. */
const RENDERING = new Set([
  254, 255, // NewSubfileType, SubfileType
  256, 257, 258, 259, 262, 266, // size, bits, compression, photometric, fill order
  273, 274, 277, 278, 279, 284, // strips, orientation, samples, planar
  286, 287, 292, 293, 297, // position, fax options, page number
  301, 317, 318, 319, 320, 321, // transfer, predictor, white point, primaries, colour map, halftone
  322, 323, 324, 325, // tiles
  332, 334, 336, 338, 339, 340, 341, 342, // inks, dot range, extra samples, sample format/range
  347, // JPEGTables
  512, 515, 517, 518, // JPEG proc/restart/predictors (519 QTables is a pointer array: dropped)
  529, 530, 531, 532, // YCbCr coefficients/subsampling/positioning, reference B/W
]);
const RESOLUTION = new Set([282, 283, 296]); // DPI: reported LOW, dropped
const ICC_TAG = 34675;
const MAX_PAGES = 512;
const MAX_STRIPS = 100_000;
const MAX_IFD_ENTRIES = 4096;

const typeSize = (type: number): number =>
  type >= 16 && type <= 18 ? 8 : (TIFF_TYPE_SIZE[type] ?? 0);

// A rendering tag is only rendering data in its spec type/count.
// ImageWidth as a 30-byte ASCII string, or BitsPerSample with 500
// values, is a stash wearing a trusted tag number: it used to audit
// clean and survive the rebuild verbatim. Scalars must be one
// numeric value; per-sample arrays are capped at a generous sample
// count; palette/transfer tables at their spec maximums.
const SCALAR_TAGS = new Set([
  254, 255, 256, 257, 259, 262, 266, 274, 277, 278, 284, 292, 293,
  317, 322, 323, 332, 334, 512, 515, 531,
]);
const PER_SAMPLE_TAGS = new Set([258, 336, 338, 339, 340, 341, 517, 518, 530]);
function renderingEntryOk(tag: number, type: number, count: number): boolean {
  if (type === 2 || type === 7) {
    // ASCII/UNDEFINED rendering values: only JPEGTables (347) is a
    // byte blob, and it is capped below.
    return tag === 347 && count <= 65536;
  }
  if (SCALAR_TAGS.has(tag)) return count === 1;
  if (PER_SAMPLE_TAGS.has(tag)) return count >= 1 && count <= 64;
  switch (tag) {
    case 273: case 279: case 324: case 325: // strip/tile arrays
      return count >= 1 && count <= MAX_STRIPS;
    case 286: case 287: return count === 1; // X/Y position rational
    case 318: return count === 2; // white point
    case 297: return count === 2; // page number
    case 301: return count <= 3 * 65536; // transfer function
    case 319: return count === 6; // primary chromaticities
    case 320: return count <= 3 * 65536; // colour map
    case 321: return count === 2; // halftone hints
    case 342: return count <= 64; // ink names are ASCII; numeric here is odd but bounded
    case 529: return count === 3; // YCbCr coefficients
    case 532: return count === 6; // reference black/white
    default: return count <= 4096;
  }
}

// JPEGTables (347) is an abbreviated JPEG table stream: SOI, then
// DQT/DHT/DAC/DRI segments, EOI. An APPn/COM segment inside it is a
// metadata carrier wearing a rendering tag.
function jpegTablesSuspicious(data: Uint8Array): boolean {
  if (data.byteLength < 4 || data[0] !== 0xff || data[1] !== 0xd8) return true;
  let i = 2;
  while (i + 1 < data.byteLength) {
    if (data[i] !== 0xff) return true;
    const m = data[i + 1]!;
    if (m === 0xd9) return i + 2 !== data.byteLength;
    if (![0xdb, 0xc4, 0xcc, 0xdd].includes(m)) return true;
    if (i + 4 > data.byteLength) return true;
    const len = (data[i + 2]! << 8) | data[i + 3]!;
    if (len < 2 || i + 2 + len > data.byteLength) return true;
    i += 2 + len;
  }
  return true; // no EOI
}

/** APPn/COM/unknown segment payload ranges inside a JPEG stream
 *  riding in a TIFF strip/tile (Compression 6/7). The strip is
 *  copied byte-for-byte by the rebuild, so an EXIF APP1 in there
 *  used to audit clean and survive scrub as "pixels". Ranges are
 *  relative to the strip start; marker + length stay, payload is
 *  what gets reported / zeroed. */
const JPEG_RENDERING_MARKERS = new Set([
  0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb,
  0xcd, 0xce, 0xcf, 0xc4, 0xcc, 0xda, 0xdb, 0xdc, 0xdd, 0xde, 0xdf,
]);
function jpegCarrierRanges(
  data: Uint8Array,
): Array<{ offset: number; length: number; marker: number }> {
  const out: Array<{ offset: number; length: number; marker: number }> = [];
  if (data.byteLength < 4 || data[0] !== 0xff || data[1] !== 0xd8) return out;
  let i = 2;
  while (i + 1 < data.byteLength && out.length < 64) {
    if (data[i] !== 0xff) break;
    let m = data[i + 1]!;
    while (m === 0xff && i + 2 < data.byteLength) { i++; m = data[i + 1]!; }
    if (m === 0xd9) break;
    if (m === 0x01 || (m >= 0xd0 && m <= 0xd8)) { i += 2; continue; }
    if (i + 4 > data.byteLength) break;
    const len = (data[i + 2]! << 8) | data[i + 3]!;
    if (len < 2 || i + 2 + len > data.byteLength) break;
    if (!JPEG_RENDERING_MARKERS.has(m)) {
      out.push({ offset: i + 4, length: len - 2, marker: m });
    }
    i += 2 + len;
    if (m === 0xda) {
      // Entropy data: skip to the next real marker (inter-scan
      // APPn/COM segments are carriers too).
      let j = i;
      while (j + 1 < data.byteLength) {
        j = data.indexOf(0xff, j);
        if (j < 0 || j + 1 >= data.byteLength) { j = data.byteLength; break; }
        const n = data[j + 1]!;
        if (n === 0x00 || (n >= 0xd0 && n <= 0xd7)) { j += 2; continue; }
        if (n === 0xff) { j += 1; continue; }
        break;
      }
      i = j;
    }
  }
  return out;
}

interface TiffEntry {
  tag: number; type: number; count: number;
  entryOffset: number;
  /** Value extent start, or -1 when the value is inline in the entry. */
  valueOffset: number;
  valueSize: number;
  /** Inline value bytes live here (classic +8, BigTIFF +12). */
  inlineOffset: number;
  duplicate: boolean;
  /** Value extent points outside the file / implausible count. */
  broken: boolean;
}
interface TiffPage {
  ifdOffset: number;
  entries: TiffEntry[];
  reduced: boolean;
}
interface TiffWalk {
  le: boolean; big: boolean;
  pages: TiffPage[];
  segments: Segment[];
  sink: TagSink;
  warnings: string[];
  extra: Finding[];
  intervals: CoverageInterval[];
  dimensions: { width: number; height: number } | undefined;
  upper: { width: number; height: number } | undefined;
  sawImageData: boolean;
  droppedNames: string[];
}

type IfdKind = 'page' | 'exif' | 'gps' | 'interop' | 'subifd';

function walkTiff(b: Uint8Array): Result<TiffWalk> {
  if (b.byteLength < 8) return err('TRUNCATED', 'TIFF: truncated header', b.byteLength);
  const le = b[0] === 0x49 && b[1] === 0x49;
  const be = b[0] === 0x4d && b[1] === 0x4d;
  if (!le && !be) return err('MALFORMED', 'TIFF: bad byte-order mark');
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u16 = (o: number): number => (o + 2 > b.byteLength ? 0 : dv.getUint16(o, le));
  const u32 = (o: number): number => (o + 4 > b.byteLength ? 0 : dv.getUint32(o, le));
  // 64-bit fields: anything past the file size is broken anyway, so
  // saturate instead of carrying BigInt through the whole walker.
  const u64 = (o: number): number => {
    if (o + 8 > b.byteLength) return 0;
    const v = dv.getBigUint64(o, le);
    return v > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(v);
  };
  const magic = u16(2);
  if (magic !== 42 && magic !== 43) return err('MALFORMED', 'TIFF: bad magic');
  const big = magic === 43;
  if (big && (u16(4) !== 8 || u16(6) !== 0)) {
    return err('MALFORMED', 'BigTIFF: unsupported offset size');
  }
  const headerSize = big ? 16 : 8;
  const entrySize = big ? 20 : 12;
  const inlineCap = big ? 8 : 4;

  const w: TiffWalk = {
    le, big, pages: [], segments: [], sink: newTagSink(), warnings: [],
    extra: [], intervals: [], sawImageData: false, droppedNames: [],
    dimensions: undefined, upper: undefined,
  };
  const warn = (s: string): void => { if (w.warnings.length < 256) w.warnings.push(s); };
  if (big) warn('BigTIFF (64-bit offsets); Mode A scrub rewrites it as classic TIFF');
  if (!pushSegment(w.segments, { offset: 0, length: headerSize, kind: 'HEADER',
    label: big ? 'BigTIFF header' : 'TIFF header', classification: 'structural' })) {
    return err('MALFORMED', `TIFF: more than ${MAX_SEGMENTS} segments`, 0);
  }
  const visited = new Set<number>();
  let segmentOverflow = false;
  const push = (seg: Segment): void => {
    if (!pushSegment(w.segments, seg)) segmentOverflow = true;
  };

  const entryBytes = (e: TiffEntry): Uint8Array => {
    if (e.broken) return new Uint8Array(0);
    const start = e.valueOffset >= 0 ? e.valueOffset : e.inlineOffset;
    return b.subarray(start, start + Math.min(e.valueSize, b.byteLength - start));
  };
  const readNums = (e: TiffEntry, cap = 64): number[] => {
    const out: number[] = [];
    if (typeSize(e.type) === 0) return out; // unknown type: no numbers
    const data = entryBytes(e);
    const n = Math.min(e.count, cap);
    for (let k = 0; k < n; k++) {
      const o = k * typeSize(e.type);
      if (o + typeSize(e.type) > data.byteLength) break;
      switch (e.type) {
        case 3: case 8: {
          const v = le ? data[o]! | (data[o + 1]! << 8) : (data[o]! << 8) | data[o + 1]!;
          out.push(e.type === 8 && v >= 0x8000 ? v - 0x10000 : v);
          break;
        }
        case 4: case 9: case 13: {
          const v = new DataView(data.buffer, data.byteOffset + o, 4).getUint32(0, le);
          out.push(e.type === 9 && v >= 0x80000000 ? v - 0x100000000 : v);
          break;
        }
        case 5: case 10: {
          const d = new DataView(data.buffer, data.byteOffset + o, 8);
          const sgn = (v: number): number =>
            (e.type === 10 && v >= 0x80000000 ? v - 0x100000000 : v);
          const den = sgn(d.getUint32(4, le));
          out.push(den === 0 ? 0 : sgn(d.getUint32(0, le)) / den);
          break;
        }
        case 11: out.push(new DataView(data.buffer, data.byteOffset + o, 4).getFloat32(0, le)); break;
        case 12: out.push(new DataView(data.buffer, data.byteOffset + o, 8).getFloat64(0, le)); break;
        case 16: case 17: case 18: {
          const v = new DataView(data.buffer, data.byteOffset + o, 8).getBigUint64(0, le);
          out.push(v > BigInt(Number.MAX_SAFE_INTEGER)
            ? Number.MAX_SAFE_INTEGER : Number(v));
          break;
        }
        case 6: { const v = data[o]!; out.push(v >= 0x80 ? v - 0x100 : v); break; }
        default: out.push(data[o]!);
      }
    }
    return out;
  };
  const valueString = (e: TiffEntry, name: string): string => {
    if (e.broken) return '<out-of-bounds>';
    const data = entryBytes(e);
    if (e.type === 2) {
      const capped = Math.min(data.byteLength, 512);
      const s = LATIN1.decode(data.subarray(0, capped)).replace(/\0+$/, '').trim();
      return data.byteLength > capped ? `${s}…<${data.byteLength} bytes total>` : s;
    }
    if (name.startsWith('XP') && e.type === 1) {
      // XP* tags are UCS-2LE byte arrays.
      let s = '';
      for (let k = 0; k + 1 < Math.min(data.byteLength, 1024); k += 2) {
        const c = data[k]! | (data[k + 1]! << 8);
        if (c === 0) break;
        s += String.fromCharCode(c);
      }
      return s.trim();
    }
    const nums = readNums(e, 8);
    const text = nums.map((n) => (Number.isInteger(n) ? String(n) : n.toFixed(6))).join(',');
    return e.count > nums.length ? `${text},…<${e.count} values>` : text;
  };

  const nameOf = (tag: number, kind: IfdKind): string => {
    if (kind === 'gps') return GPS_NAMES[tag] ?? `GPS${tag}`;
    const known = TAG_NAMES[tag];
    if (known) return known;
    return kind === 'page' || kind === 'subifd'
      ? `UnknownTiffTag0x${tag.toString(16)}`
      : `${kind === 'exif' ? 'Exif' : 'Interop'}0x${tag.toString(16)}`;
  };

  // Strip/tile extents for one IFD. Page image data is 'image';
  // SubIFD image data is metadata (scrub drops the whole SubIFD).
  const accountImageData = (entries: TiffEntry[], kind: IfdKind): void => {
    const pairs: Array<[number, number, string]> = [
      [273, 279, 'STRIP'], [324, 325, 'TILE'],
    ];
    for (const [offTag, countTag, segKind] of pairs) {
      const offEntry = entries.find((e) => e.tag === offTag && !e.duplicate);
      if (!offEntry) continue;
      const countEntry = entries.find((e) => e.tag === countTag && !e.duplicate);
      if (!countEntry) {
        warn(`TIFF: ${nameOf(offTag, kind)} without ${nameOf(countTag, kind)}; image extents unknown`);
        continue;
      }
      const offsets = readNums(offEntry, MAX_STRIPS);
      const counts = readNums(countEntry, MAX_STRIPS);
      if (offEntry.count > MAX_STRIPS || countEntry.count > MAX_STRIPS) {
        warn(`TIFF: more than ${MAX_STRIPS} strips/tiles; extents past the cap are unaccounted`);
      }
      const n = Math.min(offsets.length, counts.length);
      for (let k = 0; k < n; k++) {
        const off = offsets[k]!; const len = counts[k]!;
        if (!Number.isFinite(off) || !Number.isFinite(len)
            || off < 0 || len < 0 || off + len > b.byteLength) {
          warn(`TIFF: ${segKind.toLowerCase()} ${k} extent [${off}, +${len}) out of bounds`);
          continue;
        }
        if (len === 0) continue;
        if (kind === 'page') w.sawImageData = true;
        push({ offset: off, length: len, kind: kind === 'page' ? segKind : 'SUBIFD-DATA',
          label: kind === 'page' ? `${segKind.toLowerCase()} data` : 'SubIFD image data',
          classification: kind === 'page' ? 'image' : 'metadata' });
        // JPEG-compressed strip/tile: APPn/COM segments inside the
        // JPEG stream are metadata, not pixels.
        const compEntry = entries.find((e) => e.tag === 259 && !e.duplicate);
        const compression = compEntry ? (readNums(compEntry, 1)[0] ?? 0) : 0;
        if (kind === 'page' && (compression === 6 || compression === 7)) {
          const blob = b.subarray(off, off + len);
          for (const r of jpegCarrierRanges(blob)) {
            const payload = blob.subarray(r.offset, r.offset + r.length);
            if (payload.every((x) => x === 0)) continue; // scrubbed already
            const isExif = r.marker === 0xe1 && payload.byteLength >= 6
              && payload[0] === 0x45 && payload[1] === 0x78
              && payload[2] === 0x69 && payload[3] === 0x66;
            if (isExif) {
              const ex = parseExif(payload.subarray(6), off + r.offset + 6);
              addTags(w.sink, ex.tags);
              if (ex.tags.length === 0) {
                addTag(w.sink, { key: 'MakerNote',
                  value: `EXIF in JPEG ${segKind.toLowerCase()}: ${bytesPreview(payload, 80)}`,
                  offset: off + r.offset, length: r.length });
              }
            } else {
              addTag(w.sink, {
                key: r.marker >= 0xe0 && r.marker <= 0xef
                  ? `AppSegmentAPP${r.marker - 0xe0}` : 'Comment',
                value: `JPEG segment in TIFF ${segKind.toLowerCase()}: ${bytesPreview(payload, 100)}`,
                offset: off + r.offset, length: r.length });
            }
          }
        }
      }
    }
    // Embedded JPEG thumbnail (JPEGInterchangeFormat + length).
    const thumbOff = entries.find((e) => e.tag === 513 && !e.duplicate);
    const thumbLen = entries.find((e) => e.tag === 514 && !e.duplicate);
    if (thumbOff && thumbLen) {
      const off = readNums(thumbOff, 1)[0] ?? 0;
      const len = readNums(thumbLen, 1)[0] ?? 0;
      if (off > 0 && len > 0 && off + len <= b.byteLength) {
        push({ offset: off, length: len, kind: 'THUMBNAIL',
          label: 'embedded JPEG thumbnail', classification: 'metadata' });
      } else if (len > 0) {
        warn('TIFF: thumbnail extent out of bounds');
      }
    }
  };

  const walkIfd = (offset: number, kind: IfdKind, depth: number): TiffEntry[] | null => {
    const unwalked = (why: string): null => {
      warn(`TIFF: ${why}`);
      // A sub-IFD we refuse to walk (huge count, too deep) still
      // holds its contents; warning-only audited it clean.
      if (kind !== 'page') {
        addTag(w.sink, { key: 'UnknownExifIFD',
          value: `${kind} IFD not parsed: ${why}`,
          offset: Math.max(0, offset), length: 2 });
      }
      return null;
    };
    if (depth > 4) return unwalked('IFD nesting depth limit hit');
    const countSize = big ? 8 : 2;
    if (offset <= 0 || offset + countSize > b.byteLength) {
      warn(`TIFF: IFD offset ${offset} out of bounds`);
      return null;
    }
    if (visited.has(offset)) { warn('TIFF: cyclic IFD pointer ignored'); return null; }
    visited.add(offset);
    const rawCount = big ? u64(offset) : u16(offset);
    if (rawCount > MAX_IFD_ENTRIES) {
      return unwalked(`IFD at ${offset} declares ${rawCount} entries (cap ${MAX_IFD_ENTRIES}); not walked`);
    }
    const count = rawCount;
    const entriesStart = offset + countSize;
    const ifdSize = countSize + count * entrySize + (big ? 8 : 4);
    if (offset + ifdSize > b.byteLength) {
      warn(`TIFF: IFD at ${offset} truncated`);
      push({ offset, length: b.byteLength - offset,
        kind: kind === 'page' ? 'IFD' : `${kind.toUpperCase()}-IFD`,
        label: 'IFD (truncated)', classification: kind === 'page' ? 'structural' : 'metadata' });
      return null;
    }
    push({ offset, length: ifdSize,
      kind: kind === 'page' ? `IFD${w.pages.length}` : `${kind.toUpperCase()}-IFD`,
      label: kind === 'page' ? `page IFD at ${offset}` : `${kind} IFD`,
      classification: kind === 'page' ? 'structural' : 'metadata' });

    const entries: TiffEntry[] = [];
    const seenTags = new Set<number>();
    for (let k = 0; k < count; k++) {
      const eOff = entriesStart + k * entrySize;
      const tag = u16(eOff); const type = u16(eOff + 2);
      const cnt = big ? u64(eOff + 4) : u32(eOff + 4);
      const inlineOffset = eOff + (big ? 12 : 8);
      const size = typeSize(type) * cnt;
      const duplicate = seenTags.has(tag);
      seenTags.add(tag);
      let valueOffset = -1;
      let broken = typeSize(type) === 0 || cnt > 100_000_000;
      if (!broken && size > inlineCap) {
        valueOffset = big ? u64(inlineOffset) : u32(inlineOffset);
        if (valueOffset + size > b.byteLength) broken = true;
      }
      const entry: TiffEntry = {
        tag, type, count: cnt, entryOffset: eOff, valueOffset,
        valueSize: size, inlineOffset, duplicate, broken,
      };
      entries.push(entry);
      if (broken) warn(`TIFF: tag 0x${tag.toString(16)} value extent out of bounds or implausible`);
      if (duplicate) {
        addTag(w.sink, { key: `DuplicateTiffTag0x${tag.toString(16)}`,
          value: valueString(entry, nameOf(tag, kind)), offset: eOff, length: entrySize });
      }
    }

    // Dimensions from any page-like IFD feed the pixel upper bound.
    if (kind === 'page' || kind === 'subifd') {
      const wEntry = entries.find((e) => e.tag === 256 && !e.duplicate);
      const hEntry = entries.find((e) => e.tag === 257 && !e.duplicate);
      const ew = wEntry ? (readNums(wEntry, 1)[0] ?? 0) : 0;
      const eh = hEntry ? (readNums(hEntry, 1)[0] ?? 0) : 0;
      w.upper = maxDims(w.upper, ew, eh);
      if (kind === 'page' && !w.dimensions && ew > 0 && eh > 0) {
        w.dimensions = { width: ew, height: eh };
      }
    }

    for (const e of entries) {
      const name = nameOf(e.tag, kind);
      const renderingShapeOk = renderingEntryOk(e.tag, e.type, e.count)
        && !(e.tag === 347 && !e.broken && jpegTablesSuspicious(entryBytes(e)));
      const isRendering = (kind === 'page') && RENDERING.has(e.tag)
        && !e.duplicate && renderingShapeOk;
      const isIcc = e.tag === ICC_TAG && (kind === 'page' || kind === 'subifd');
      // Value-extent accounting. Inline values live inside the IFD
      // block segment already; external values get their own claim.
      if (e.valueOffset >= 0 && !e.broken && e.valueSize > 0) {
        if (isRendering && e.tag !== 273 && e.tag !== 324) {
          // Strip/tile offset arrays are structural too; the data
          // extents they point at get image segments below.
          w.intervals.push({ offset: e.valueOffset, length: e.valueSize,
            classification: 'structural' });
        } else if (e.tag === 273 || e.tag === 324) {
          w.intervals.push({ offset: e.valueOffset, length: e.valueSize,
            classification: kind === 'page' ? 'structural' : 'metadata' });
        } else {
          const iccValid = isIcc && isIccProfile(entryBytes(e));
          push({ offset: e.valueOffset, length: e.valueSize, kind: name,
            label: `${name} value`, classification: 'metadata',
            preview: bytesPreview(entryBytes(e)),
            ...(iccValid ? { icc: true } : {}) });
        }
      }
      if (e.duplicate) continue;
      if (isRendering && e.tag !== 274) continue; // orientation is reported (benign)
      if (kind === 'page' && RENDERING.has(e.tag) && e.tag !== 274
          && renderingShapeOk) continue;
      if (kind === 'page' && RENDERING.has(e.tag) && !renderingShapeOk) {
        addTag(w.sink, { key: `UnknownTiffTag0x${e.tag.toString(16)}`,
          value: `${name} with non-spec type ${e.type} count ${e.count}: `
            + bytesPreview(entryBytes(e), 80),
          offset: e.entryOffset, length: entrySize });
        w.droppedNames.push(name);
        continue;
      }

      // Everything below is reported as a tag.
      if (isIcc) {
        const valid = !e.broken && isIccProfile(entryBytes(e));
        addTag(w.sink, valid
          ? { key: 'ICCProfile', value: `${e.valueSize} bytes`, offset: e.entryOffset, length: entrySize }
          : { key: 'UnknownTiffTag0x8773',
              value: `fake/invalid ICC profile (${e.valueSize} bytes)`,
              offset: e.entryOffset, length: entrySize });
        if (!valid) w.droppedNames.push('ICCProfile');
        continue;
      }
      addTag(w.sink, { key: name, value: valueString(e, name),
        offset: e.entryOffset, length: entrySize });
      if (!(kind === 'page' && e.tag === 274)) w.droppedNames.push(name);
      if (e.broken) continue;
      const payload = entryBytes(e);
      if (e.tag === 0x02bc) { // XMLPacket: XMP riding in a TIFF tag
        addTags(w.sink, xmpTags(payload, e.valueOffset >= 0 ? e.valueOffset : e.inlineOffset, e.valueSize));
      }
      if (e.tag === 0x83bb || e.tag === 0x8649
          || name === 'ImageDescription' || name === 'UserComment'
          || name === 'XPComment') {
        for (const hit of scanProvenance(payload)) {
          addTag(w.sink, { key: provenanceTagKey(hit),
            value: provenanceTagValue(hit), offset: e.entryOffset, length: entrySize });
        }
      }
    }

    accountImageData(entries, kind);

    // Sub-IFD pointers. Walked after the entries so segment order
    // stays roughly file order for the common layouts.
    for (const e of entries) {
      if (e.duplicate || e.broken) continue;
      if (e.tag === 0x8769) walkIfd(readNums(e, 1)[0] ?? 0, 'exif', depth + 1);
      else if (e.tag === 0x8825) walkIfd(readNums(e, 1)[0] ?? 0, 'gps', depth + 1);
      else if (e.tag === 0xa005) walkIfd(readNums(e, 1)[0] ?? 0, 'interop', depth + 1);
      else if (e.tag === 0x014a) {
        const children = readNums(e, 16);
        if (e.count > 16) warn(`TIFF: SubIFDs count ${e.count} capped at 16`);
        w.extra.push({ ruleId: 'META-THUMB-006', severity: 'MEDIUM',
          offset: e.entryOffset, length: entrySize, key: 'SubIFDImageData',
          preview: `${e.count} SubIFD(s): extra image data (reduced-resolution or mask) not shown as the main image`,
          remediation: 'Scrub drops SubIFDs (a transparency mask SubIFD would be lost)' });
        for (const child of children) {
          if (child !== 0) walkIfd(child, 'subifd', depth + 1);
        }
      }
    }
    return entries;
  };

  // Page chain.
  let pageOffset = big ? u64(8) : u32(4);
  while (pageOffset !== 0 && w.pages.length < MAX_PAGES) {
    const entries = walkIfd(pageOffset, 'page', 0);
    // null = refused (cycle/implausible/truncated): stop the chain.
    // A legitimately empty IFD just has no page to contribute.
    if (entries === null) break;
    const subType = entries.find((e) => e.tag === 254 && !e.duplicate);
    const reduced = subType !== undefined
      && ((readNums(subType, 1)[0] ?? 0) & 1) !== 0;
    if (entries.length > 0) w.pages.push({ ifdOffset: pageOffset, entries, reduced });
    const countSize = big ? 8 : 2;
    const nextAt = pageOffset + countSize + entries.length * entrySize;
    pageOffset = nextAt + (big ? 8 : 4) <= b.byteLength
      ? (big ? u64(nextAt) : u32(nextAt)) : 0;
    if (segmentOverflow) break;
  }
  if (pageOffset !== 0 && w.pages.length >= MAX_PAGES) {
    warn(`TIFF: more than ${MAX_PAGES} pages; chain not fully walked`);
  }
  if (segmentOverflow) {
    return err('MALFORMED', `TIFF: more than ${MAX_SEGMENTS} segments`);
  }
  const reducedPages = w.pages.filter((p) => p.reduced);
  if (reducedPages.length > 0 && reducedPages.length < w.pages.length) {
    for (const p of reducedPages) {
      w.extra.push({ ruleId: 'META-THUMB-006', severity: 'MEDIUM',
        offset: p.ifdOffset, length: 0, key: 'ThumbnailPage',
        preview: 'reduced-resolution page (NewSubfileType bit 0) alongside full pages — a thumbnail that can show what was cropped out',
        remediation: 'Scrub drops reduced-resolution pages when full pages remain' });
    }
  }
  if (!w.sawImageData || w.pages.length === 0) {
    w.extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingImageData',
      preview: w.pages.length === 0
        ? 'no readable page IFD' : 'no strip/tile image data',
      remediation: 'Not a complete TIFF; do not share as a photo' });
  }
  // DMS -> decimal convenience tags, same as the EXIF parser.
  const tagsSoFar = w.sink.tags;
  const dms = (key: string, refKey: string, out: string): void => {
    const t = tagsSoFar.find((x) => x.key === key);
    const r = tagsSoFar.find((x) => x.key === refKey);
    if (!t) return;
    const p = t.value.split(',').map(Number);
    if (p.length === 3 && p.every(Number.isFinite)) {
      let dec = p[0]! + p[1]! / 60 + p[2]! / 3600;
      const ref = r?.value.trim().toUpperCase();
      if (ref === 'S' || ref === 'W') dec = -dec;
      addTag(w.sink, { key: out, value: dec.toFixed(6), offset: t.offset, length: t.length });
    }
  };
  dms('GPSLatitude', 'GPSLatitudeRef', 'GPSLatitudeDecimal');
  dms('GPSLongitude', 'GPSLongitudeRef', 'GPSLongitudeDecimal');
  return ok(w);
}

export function parseTiff(b: Uint8Array): Result<ParsedMedia> {
  const r = walkTiff(b);
  if (!r.ok) return r;
  const w = r.value;
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b,
    [...segmentIntervals(w.segments), ...w.intervals]);
  const unaccounted = unaccountedFinding(coverage);
  const findings = [...classifyTags(tags), ...w.extra,
    ...(unaccounted ? [unaccounted] : [])];
  return ok({ format: 'tiff', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
    ...(w.dimensions ? { dimensions: w.dimensions } : {}),
    ...(w.upper ? { pixelUpperBound: w.upper } : {}) });
}

export interface TiffRebuild {
  bytes: Uint8Array; removed: string[]; warnings: string[];
}

/**
 * Mode A for TIFF: rebuild a classic TIFF from rendering tags only.
 * Strip/tile payloads are copied byte-for-byte; every offset is
 * recomputed, so dropped metadata and unaccounted gaps simply have
 * nowhere to hide. Refuses (structured error) when image data cannot
 * be located faithfully — a scrub that guesses at strip extents
 * would corrupt the photo and call it clean.
 */
export function rebuildTiff(b: Uint8Array, keepIcc: boolean): Result<TiffRebuild> {
  const r = walkTiff(b);
  if (!r.ok) return r;
  const w = r.value;
  const warnings: string[] = [];
  if (w.big) warnings.push('BigTIFF rewritten as classic TIFF (offsets fit: 50 MiB cap).');
  const hasFullPage = w.pages.some((p) => !p.reduced);
  const keptPages = w.pages.filter((p) => !p.reduced || !hasFullPage);
  if (keptPages.length < w.pages.length) {
    warnings.push(`Dropped ${w.pages.length - keptPages.length} reduced-resolution thumbnail page(s).`);
  }
  if (keptPages.length === 0) {
    return err('MALFORMED', 'TIFF: no readable page IFD to rebuild');
  }
  if (w.extra.some((f) => f.key === 'SubIFDImageData')) {
    warnings.push('SubIFDs dropped; if one was a transparency mask, it is gone.');
  }

  interface OutEntry {
    tag: number; type: number; count: number;
    /** Raw value bytes (already classic-TIFF shaped), or a strip/tile
     *  offset array to be filled in during layout. */
    value: Uint8Array;
    offsetsFor?: 'strip' | 'tile';
  }
  interface OutPage {
    entries: OutEntry[];
    blobs: Uint8Array[]; // strip/tile payloads in offset order
    blobKinds: Array<'strip' | 'tile'>;
  }
  const outPages: OutPage[] = [];
  const removed = [...w.droppedNames];
  if (keptPages.length < w.pages.length) removed.push('ThumbnailPage');

  const entryRaw = (e: TiffEntry): Uint8Array => {
    const start = e.valueOffset >= 0 ? e.valueOffset : e.inlineOffset;
    return b.subarray(start, start + e.valueSize);
  };
  const numsOf = (e: TiffEntry, cap: number): number[] => {
    // Re-derive via a tiny local reader (walkTiff's is not exported).
    const data = entryRaw(e);
    const dv = new DataView(data.buffer, data.byteOffset, data.byteLength);
    const out: number[] = [];
    if (typeSize(e.type) === 0) return out;
    for (let k = 0; k < Math.min(e.count, cap); k++) {
      const o = k * typeSize(e.type);
      if (o + typeSize(e.type) > data.byteLength) break;
      if (e.type === 3 || e.type === 8) out.push(dv.getUint16(o, w.le));
      else if (e.type === 16 || e.type === 17 || e.type === 18) {
        const v = dv.getBigUint64(o, w.le);
        out.push(v > BigInt(Number.MAX_SAFE_INTEGER)
          ? Number.MAX_SAFE_INTEGER : Number(v));
      } else if (typeSize(e.type) === 4) out.push(dv.getUint32(o, w.le));
      else out.push(data[o]!);
    }
    return out;
  };
  const longArray = (nums: number[]): Uint8Array => {
    const out = new Uint8Array(nums.length * 4);
    const dv = new DataView(out.buffer);
    nums.forEach((n, k) => dv.setUint32(k * 4, n >>> 0, w.le));
    return out;
  };

  for (const page of keptPages) {
    const entries: OutEntry[] = [];
    const blobs: Uint8Array[] = [];
    const blobKinds: Array<'strip' | 'tile'> = [];
    let sawData = false;
    for (const e of page.entries) {
      if (e.duplicate) continue;
      const isIcc = e.tag === ICC_TAG;
      const keep = (RENDERING.has(e.tag) && !RESOLUTION.has(e.tag)
          && renderingEntryOk(e.tag, e.type, e.count)
          && !(e.tag === 347 && !e.broken && jpegTablesSuspicious(entryRaw(e))))
        || (isIcc && keepIcc && !e.broken
          && isIccProfile(entryRaw(e)));
      if (!keep) {
        if (isIcc && !removed.includes('ICCProfile')) removed.push('ICCProfile');
        continue;
      }
      if (e.broken) {
        return err('MALFORMED',
          `TIFF: rendering tag 0x${e.tag.toString(16)} value is out of bounds; cannot rebuild faithfully`,
          e.entryOffset);
      }
      if (e.tag === 273 || e.tag === 324) {
        const kind = e.tag === 273 ? 'strip' : 'tile';
        const countEntry = page.entries.find(
          (x) => x.tag === (kind === 'strip' ? 279 : 325) && !x.duplicate);
        if (!countEntry || countEntry.broken) {
          return err('MALFORMED',
            `TIFF: ${kind} offsets without usable byte counts; cannot rebuild faithfully`,
            e.entryOffset);
        }
        if (e.count > MAX_STRIPS || countEntry.count !== e.count) {
          return err('MALFORMED',
            `TIFF: ${kind} offset/count mismatch (${e.count} vs ${countEntry.count}); cannot rebuild faithfully`,
            e.entryOffset);
        }
        const offsets = numsOf(e, MAX_STRIPS);
        const counts = numsOf(countEntry, MAX_STRIPS);
        for (let k = 0; k < offsets.length; k++) {
          const off = offsets[k]!; const len = counts[k]!;
          if (off + len > b.byteLength) {
            return err('MALFORMED',
              `TIFF: ${kind} ${k} extent out of bounds; cannot rebuild faithfully`, off);
          }
          // A strip extent overlapping a metadata value / IFD / header
          // would copy those bytes into the output as "pixels" and
          // re-audit clean. Refuse rather than launder them.
          const clash = w.segments.find((seg) =>
            seg.classification !== 'image'
            && off < seg.offset + seg.length && seg.offset < off + len);
          if (clash) {
            return err('MALFORMED',
              `TIFF: ${kind} ${k} extent overlaps ${clash.kind} `
              + `(${clash.classification}) at ${clash.offset}; cannot rebuild faithfully`, off);
          }
          const compEntry = page.entries.find(
            (x) => x.tag === 259 && !x.duplicate);
          const compression = compEntry ? (numsOf(compEntry, 1)[0] ?? 0) : 0;
          let blob = b.subarray(off, off + len);
          if (compression === 6 || compression === 7) {
            const ranges = jpegCarrierRanges(blob);
            if (ranges.length > 0) {
              blob = new Uint8Array(blob);
              for (const r of ranges) blob.fill(0, r.offset, r.offset + r.length);
              if (!removed.includes('strip-jpeg-app')) {
                removed.push('strip-jpeg-app');
              }
            }
          }
          blobs.push(blob);
          blobKinds.push(kind);
        }
        sawData = true;
        entries.push({ tag: e.tag, type: 4, count: e.count,
          value: new Uint8Array(e.count * 4), offsetsFor: kind });
        continue;
      }
      if (e.tag === 279 || e.tag === 325) {
        // Normalised to LONG so BigTIFF LONG8 counts stay valid.
        const nums = numsOf(e, MAX_STRIPS);
        if (nums.length !== e.count) {
          return err('MALFORMED', 'TIFF: byte-count array truncated; cannot rebuild', e.entryOffset);
        }
        entries.push({ tag: e.tag, type: 4, count: e.count, value: longArray(nums) });
        continue;
      }
      if (e.type >= 16 && e.type <= 18) {
        const nums = numsOf(e, 4096);
        if (nums.some((n) => n > 0xffffffff)) {
          return err('MALFORMED',
            `TIFF: tag 0x${e.tag.toString(16)} value does not fit classic TIFF`, e.entryOffset);
        }
        entries.push({ tag: e.tag, type: 4, count: e.count, value: longArray(nums) });
        continue;
      }
      entries.push({ tag: e.tag, type: e.type, count: e.count, value: entryRaw(e) });
    }
    if (!sawData) {
      return err('MALFORMED', 'TIFF: page has no strip/tile data; cannot rebuild');
    }
    entries.sort((a, c) => a.tag - c.tag);
    outPages.push({ entries, blobs, blobKinds });
  }

  // Layout: header, then per page IFD + external values + blobs.
  // Values and blobs are word-aligned, padding is zero.
  const align = (n: number): number => n + (n % 2);
  let cursor = 8;
  const pageLayout = outPages.map((page) => {
    const ifdOffset = cursor;
    cursor += 2 + page.entries.length * 12 + 4;
    const valueOffsets = page.entries.map((e) => {
      if (e.value.byteLength <= 4) return -1;
      const at = cursor;
      cursor = align(cursor + e.value.byteLength);
      return at;
    });
    const blobOffsets = page.blobs.map((blob) => {
      const at = cursor;
      cursor = align(cursor + blob.byteLength);
      return at;
    });
    return { ifdOffset, valueOffsets, blobOffsets };
  });
  const out = new Uint8Array(cursor);
  const dv = new DataView(out.buffer);
  out.set(w.le ? [0x49, 0x49] : [0x4d, 0x4d], 0);
  dv.setUint16(2, 42, w.le);
  dv.setUint32(4, pageLayout[0]!.ifdOffset, w.le);
  outPages.forEach((page, pi) => {
    const layout = pageLayout[pi]!;
    dv.setUint16(layout.ifdOffset, page.entries.length, w.le);
    // Fill strip/tile offset arrays now that blob positions are known.
    for (const e of page.entries) {
      if (!e.offsetsFor) continue;
      const offs = layout.blobOffsets.filter(
        (_, k) => page.blobKinds[k] === e.offsetsFor);
      e.value = longArray(offs);
    }
    page.entries.forEach((e, k) => {
      const at = layout.ifdOffset + 2 + k * 12;
      dv.setUint16(at, e.tag, w.le);
      dv.setUint16(at + 2, e.type, w.le);
      dv.setUint32(at + 4, e.count, w.le);
      if (e.value.byteLength <= 4) {
        out.set(e.value, at + 8);
      } else {
        dv.setUint32(at + 8, layout.valueOffsets[k]!, w.le);
        out.set(e.value, layout.valueOffsets[k]!);
      }
    });
    const next = pi + 1 < outPages.length
      ? pageLayout[pi + 1]!.ifdOffset : 0;
    dv.setUint32(layout.ifdOffset + 2 + page.entries.length * 12, next, w.le);
    page.blobs.forEach((blob, k) => out.set(blob, layout.blobOffsets[k]!));
  });

  const coverage = computeCoverage(b,
    [...segmentIntervals(w.segments), ...w.intervals]);
  if (coverage.unaccounted_nonzero_bytes > 0) removed.push('UNACCOUNTED');
  return ok({ bytes: out, removed: [...new Set(removed)], warnings });
}
