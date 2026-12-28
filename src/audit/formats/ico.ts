import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { parsePng, crc32 } from './png.js';

// ICO/CUR audit + scrub plan.
//
// An icon is a directory of images, and each image is either a
// PNG (full metadata rules apply: text chunks, EXIF, the lot,
// tokens included) or a BMP DIB with an AND mask. People ship
// favicons generated from a photo and never look inside. The
// PNG inside gets parsed with the real PNG parser, tags keep
// their file offsets, secret scan sees them.
//
// Scrub rebuilds the directory: PNG entries get their metadata
// chunks cut (same classification as PNG Mode A, provenance/ICC
// per the usual options), DIB entries get ppm zeroed and truncated
// to header+palette+XOR+AND, reserved bytes zeroed, offsets
// rewritten. Entry pointing inside the directory, overlapping
// entries, or a DIB shorter than its header promises: scrub
// refuses instead of rebuilding a broken icon.

const MAX_ENTRIES = 256;

const u16le = (b: Uint8Array, o: number): number => b[o]! | (b[o + 1]! << 8);
const u32le = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
const i32le = (b: Uint8Array, o: number): number => u32le(b, o) | 0;

export function sniffIco(b: Uint8Array): boolean {
  if (b.byteLength < 6 || u16le(b, 0) !== 0) return false;
  const type = u16le(b, 2);
  const count = u16le(b, 4);
  return (type === 1 || type === 2) && count >= 1 && count <= MAX_ENTRIES
    && 6 + count * 16 <= b.byteLength;
}

interface Entry {
  index: number;
  dirOffset: number;
  width: number;
  height: number;
  size: number;
  offset: number;
  kind: 'png' | 'dib' | 'unknown';
}

interface Walk {
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  type: number;
  entries: Entry[];
  broken: string | null;
}

const isPng = (b: Uint8Array, o: number): boolean =>
  o + 8 <= b.byteLength && b[o] === 0x89 && b[o + 1] === 0x50
  && b[o + 2] === 0x4e && b[o + 3] === 0x47;

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    segments: [], sink: newTagSink(), warnings: [],
    type: u16le(b, 2), entries: [], broken: null,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    pushSegment(w.segments, { offset, length, kind, label, classification });
  };
  const count = u16le(b, 4);
  seg(0, 6 + count * 16, 'DIRECTORY', 'structural',
    `ICO directory (${count} image${count === 1 ? '' : 's'})`);

  for (let i = 0; i < count; i++) {
    const d = 6 + i * 16;
    const width = b[d] === 0 ? 256 : b[d]!;
    const height = b[d + 1] === 0 ? 256 : b[d + 1]!;
    const size = u32le(b, d + 8);
    const offset = u32le(b, d + 12);
    if (b[d + 3] !== 0) {
      addTag(w.sink, { key: 'ReservedBytes', offset: d + 3, length: 1,
        value: `icon entry ${i} reserved byte is not zero` });
    }
    const entry: Entry = { index: i, dirOffset: d, width, height, size, offset, kind: 'unknown' };
    w.entries.push(entry);
    if (offset < 6 + count * 16 || offset + size > b.byteLength || size === 0) {
      w.warnings.push(`ICO: entry ${i} points outside the file or into the directory`);
      w.broken ??= `entry ${i} out of bounds`;
      continue;
    }
    if (isPng(b, offset)) {
      entry.kind = 'png';
      seg(offset, size, 'ICON-PNG', 'image', `icon ${i} PNG ${width}x${height}`);
      const inner = parsePng(b.subarray(offset, offset + size));
      if (inner.ok) {
        for (const t of inner.value.tags) {
          addTag(w.sink, { ...t, offset: t.offset + offset });
        }
        // Metadata chunks inside the icon PNG are carriers the
        // secret scan must see: mark them as their own segments.
        for (const s of inner.value.segments) {
          if (s.classification === 'metadata' || s.classification === 'trailing') {
            seg(offset + s.offset, s.length, `ICON/${s.kind}`, s.classification,
              `icon ${i} PNG ${s.kind}`);
          }
        }
      } else {
        w.warnings.push(`ICO: entry ${i} PNG does not parse: ${inner.error.message}`);
        w.broken ??= `entry ${i} PNG broken`;
      }
    } else if (size >= 40 && u32le(b, offset) >= 40) {
      entry.kind = 'dib';
      seg(offset, size, 'ICON-DIB', 'image', `icon ${i} DIB ${width}x${height}`);
      const xPpm = i32le(b, offset + 24);
      const yPpm = i32le(b, offset + 28);
      if (xPpm !== 0 || yPpm !== 0) {
        addTag(w.sink, { key: 'XResolution', offset: offset + 24, length: 8,
          value: `icon ${i}: ${xPpm} x ${yPpm} pixels/metre` });
      }
    } else {
      addTag(w.sink, { key: 'UnknownChunk', offset, length: size,
        value: `icon entry ${i} is neither PNG nor DIB: ${bytesPreview(b.subarray(offset, offset + size), 48)}` });
      seg(offset, size, 'ICON-UNKNOWN', 'metadata', `icon ${i} unknown image`);
      w.broken ??= `entry ${i} unknown image format`;
    }
  }
  // Overlap / trailing accounting.
  const sorted = [...w.entries]
    .filter((e) => e.offset + e.size <= b.byteLength)
    .sort((a, c) => a.offset - c.offset);
  let cursor = 6 + count * 16;
  for (const e of sorted) {
    if (e.offset < cursor) {
      w.warnings.push('ICO: entries overlap');
      w.broken ??= 'entries overlap';
    } else if (e.offset > cursor) {
      const nonzero = b.subarray(cursor, e.offset).some((x) => x !== 0);
      seg(cursor, e.offset - cursor, 'GAP', nonzero ? 'metadata' : 'structural',
        'ICO gap between images');
      if (nonzero) {
        addTag(w.sink, { key: 'JunkBytes', offset: cursor,
          length: e.offset - cursor,
          value: `bytes hiding between icon images: ${bytesPreview(b.subarray(cursor, e.offset), 64)}` });
      }
    }
    cursor = Math.max(cursor, e.offset + e.size);
  }
  if (cursor < b.byteLength) {
    seg(cursor, b.byteLength - cursor, 'TRAILING', 'trailing',
      'bytes after last icon image');
    if (b.subarray(cursor).some((x) => x !== 0)) {
      addTag(w.sink, { key: 'JunkBytes', offset: cursor,
        length: b.byteLength - cursor,
        value: `trailing bytes after icon images: ${bytesPreview(b.subarray(cursor), 64)}` });
    }
  }
  return w;
}

export function parseIco(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffIco(b)) return err('UNKNOWN_FORMAT', 'not ICO');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  const biggest = w.entries.reduce<Entry | undefined>(
    (a, e) => (!a || e.width * e.height > a.width * a.height ? e : a), undefined);
  return ok({
    format: 'ico', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
    ...(biggest ? { dimensions: { width: biggest.width, height: biggest.height } } : {}),
  });
}

// PNG Mode A chunk cut, icon-sized: same rules as standalone PNG,
// CRCs redone. This used to be a short drop list (tEXt/eXIf/...),
// so an unknown ancillary chunk inside an icon PNG — a carrier
// standalone PNG scrub drops — survived icon scrub verbatim.
// Classify with the real PNG parser instead: metadata/trailing/
// duplicate chunks go, image chunks stay, ICC/provenance follow
// the same options as PNG Mode A.
function scrubIconPng(data: Uint8Array, keepIcc: boolean,
  keepProvenance: boolean): Uint8Array | null {
  const inner = parsePng(data);
  if (!inner.ok) return null;
  const parts: Uint8Array[] = [data.subarray(0, 8)];
  let sawIend = false;
  // Walk chunks, not segments: same-kind chunks coalesce into one
  // segment (IDAT above all), and each chunk needs its own CRC.
  let o = 8;
  while (o + 8 <= data.byteLength) {
    const len = ((data[o]! << 24) | (data[o + 1]! << 16)
      | (data[o + 2]! << 8) | data[o + 3]!) >>> 0;
    if (o + 12 + len > data.byteLength) return null;
    const type = String.fromCharCode(data[o + 4]!, data[o + 5]!, data[o + 6]!, data[o + 7]!);
    const s = inner.value.segments.find(
      (x) => o >= x.offset && o < x.offset + x.length);
    if (!s) return null;
    if (type === 'IEND') sawIend = true;
    const keep = !s.duplicate && (s.classification === 'image'
      // Malformed critical chunks stay (standalone PNG rebuilds
      // them canonical; an icon entry is not the place to guess,
      // and dropping IHDR would break the icon outright).
      || type === 'IHDR' || type === 'PLTE' || type === 'IEND'
      || (keepIcc && type === 'iCCP' && s.icc === true)
      || (keepProvenance && s.provenance === true));
    if (keep) {
      const chunk = new Uint8Array(12 + len);
      chunk.set(data.subarray(o, o + 12 + len));
      new DataView(chunk.buffer).setUint32(8 + len,
        crc32(chunk.subarray(4, 8 + len)), false);
      parts.push(chunk);
    }
    o += 12 + len;
    if (type === 'IEND') break;
  }
  if (!sawIend) return null;
  const total = parts.reduce((a, p) => a + p.byteLength, 0);
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.byteLength; }
  return out;
}

// DIB entry: header + palette + XOR mask + AND mask. Height in
// the header counts both masks (2x icon height).
function scrubIconDib(data: Uint8Array): Uint8Array | null {
  if (data.byteLength < 40) return null;
  const dibSize = u32le(data, 0);
  const width = Math.abs(i32le(data, 4));
  const height2 = Math.abs(i32le(data, 8));
  const bpp = u16le(data, 14);
  const compression = u32le(data, 16);
  const colorsUsed = u32le(data, 32);
  if (width === 0 || height2 === 0 || bpp === 0 || compression !== 0) return null;
  const height = Math.floor(height2 / 2);
  const paletteColors = bpp <= 8 ? (colorsUsed > 0 ? colorsUsed : 1 << bpp) : 0;
  const xorStride = Math.floor((bpp * width + 31) / 32) * 4;
  const andStride = Math.floor((width + 31) / 32) * 4;
  const expected = dibSize + paletteColors * 4
    + xorStride * height + andStride * height;
  if (expected > data.byteLength) return null;
  const out = new Uint8Array(data.subarray(0, expected));
  const dv = new DataView(out.buffer);
  dv.setInt32(24, 0, true); // ppm x
  dv.setInt32(28, 0, true); // ppm y
  return out;
}

export function planIcoScrub(b: Uint8Array, keepIcc = false,
  keepProvenance = true): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `ICO: ${w.broken}; scrub refuses instead of rebuilding a broken icon`);
  }
  const removed: string[] = [];
  const images: Uint8Array[] = [];
  for (const e of w.entries) {
    const data = b.subarray(e.offset, e.offset + e.size);
    const clean = e.kind === 'png'
      ? scrubIconPng(data, keepIcc, keepProvenance)
      : scrubIconDib(data);
    if (!clean) {
      return err('MALFORMED',
        `ICO: entry ${e.index} does not scrub cleanly; refusing`);
    }
    if (clean.byteLength < data.byteLength) removed.push(`icon-${e.index}-metadata`);
    images.push(clean);
  }
  const dirSize = 6 + w.entries.length * 16;
  const total = dirSize + images.reduce((a, p) => a + p.byteLength, 0);
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint16(2, w.type, true);
  dv.setUint16(4, w.entries.length, true);
  let at = dirSize;
  w.entries.forEach((e, i) => {
    const d = 6 + i * 16;
    out.set(b.subarray(e.dirOffset, e.dirOffset + 16), d);
    out[d + 3] = 0; // reserved
    dv.setUint32(d + 8, images[i]!.byteLength, true);
    dv.setUint32(d + 12, at, true);
    out.set(images[i]!, at);
    at += images[i]!.byteLength;
  });
  if (total < b.byteLength && removed.length === 0) removed.push('GAP/TRAILING');
  return ok({ bytes: out, removed, warnings: w.warnings });
}
