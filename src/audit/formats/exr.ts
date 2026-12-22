import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview, LATIN1, maxDims,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// OpenEXR (.exr) audit + scrub plan.
//
// Render files leak like photos, just in header attributes
// instead of EXIF: owner, comments, capDate, and the standard
// longitude/latitude/altitude attributes are literally GPS with
// float32 spelling. preview is a thumbnail, idManifest is an id,
// worldToCamera is where the camera stood. Plus whatever custom
// attributes the pipeline felt like writing (writer, render
// farm paths, that one token in a comment).
//
// Scrub keeps a rendering whitelist verbatim (channels,
// compression, windows, lineOrder, pixel aspect, screen
// window, tiles, chromaticities, adoptedNeutral,
// whiteLuminance, envmap, gamma) and drops every other
// attribute, known or not. Then the chunk offset table is
// rewritten and chunks are copied byte for byte in table
// order, so gaps between chunks and trailing bytes have
// nowhere to ride along. Channel/layer names stay: they are
// structure, renaming them breaks compositing, said out loud.
//
// Multi-part and deep files: audit reads the first part header
// only and says so, scrub refuses. Chunk offsets pointing
// into the header/table, overlapping chunks, a chunk size
// lying past eof, duplicate attributes, unknown compression:
// scrub refuses instead of guessing which bytes are pixels.

const LINES_PER_CHUNK: Record<number, number> = {
  0: 1, // none
  1: 1, // rle
  2: 1, // zips
  3: 16, // zip
  4: 32, // piz
  5: 16, // pxr24
  6: 32, // b44
  7: 32, // b44a
  8: 32, // dwaa
  9: 32, // dwab
};

// Attribute name -> expected value size for the keepers. A
// keeper with the wrong size is not rendering data i can
// vouch for, scrub refuses rather than copying it blind.
const KEEP: Record<string, number> = {
  compression: 1,
  dataWindow: 16,
  displayWindow: 16,
  lineOrder: 1,
  pixelAspectRatio: 4,
  screenWindowCenter: 8,
  screenWindowWidth: 4,
  tiles: 9,
  chromaticities: 32,
  adoptedNeutral: 8,
  whiteLuminance: 4,
  envmap: 1,
  gamma: 4,
};
const REQUIRED = [
  'channels', 'compression', 'dataWindow', 'displayWindow',
  'lineOrder', 'pixelAspectRatio', 'screenWindowCenter',
  'screenWindowWidth',
];

export function sniffExr(b: Uint8Array): boolean {
  return b.byteLength >= 8
    && b[0] === 0x76 && b[1] === 0x2f && b[2] === 0x31 && b[3] === 0x01;
}

interface Attr {
  name: string; type: string;
  offset: number; length: number; // whole attribute record
  valueOffset: number; valueLength: number;
  keep: boolean;
}

interface Walk {
  flags: number;
  attrs: Attr[];
  headerEnd: number; // first byte after the terminator
  chunkCount: number | null;
  chunks: Array<{ offset: number; length: number }>; // table order
  width: number; height: number;
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  broken: string | null;
}

const isPrintable = (s: string): boolean => /^[\x20-\x7e\r\n\t]*$/.test(s);

function attrTagValue(b: Uint8Array, a: Attr): string {
  const v = b.subarray(a.valueOffset, a.valueOffset + a.valueLength);
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  if (a.type === 'string' || a.type === 'stringvector') {
    const text = LATIN1.decode(v).replace(/\0/g, ' ').trim();
    if (isPrintable(text)) return text;
  }
  if ((a.name === 'longitude' || a.name === 'latitude' || a.name === 'altitude')
      && a.valueLength === 4) {
    return String(dv.getFloat32(a.valueOffset, true));
  }
  if (a.type === 'float' && a.valueLength === 4) {
    return String(dv.getFloat32(a.valueOffset, true));
  }
  if ((a.type === 'int' || a.type === 'rational') && a.valueLength >= 4) {
    return a.valueLength === 8
      ? `${dv.getInt32(a.valueOffset, true)}/${dv.getInt32(a.valueOffset + 4, true)}`
      : String(dv.getInt32(a.valueOffset, true));
  }
  const text = LATIN1.decode(v).replace(/\0+$/g, '');
  if (text.length > 0 && isPrintable(text)) return text.trim();
  return `${a.type} ${a.valueLength} bytes: ${bytesPreview(v, 48)}`;
}

// Tag key per dropped attribute, so the classifier scores it
// like the same leak in any other format.
function tagKeyFor(name: string): string {
  switch (name) {
    case 'owner': return 'Author';
    case 'comments': return 'Comment';
    case 'capDate': return 'CreateDate';
    case 'utcOffset': return 'OffsetTime';
    case 'latitude': return 'GPSLatitudeDecimal';
    case 'longitude': return 'GPSLongitudeDecimal';
    case 'altitude': return 'GPSAltitude';
    case 'preview': return 'Thumbnail';
    case 'worldToCamera': case 'worldToNDC': return 'CameraPosition';
    case 'writer': case 'software': case 'creator': return 'Software';
    case 'name': return 'DocumentName';
    default: return `ExrAttr:${name}`;
  }
}

function walk(b: Uint8Array): Walk | { error: string } {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const flags = b[5]!;
  const w: Walk = {
    flags, attrs: [], headerEnd: 0, chunkCount: null, chunks: [],
    width: 0, height: 0, segments: [], sink: newTagSink(),
    warnings: [], broken: null,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    if (length > 0) {
      pushSegment(w.segments, { offset, length, kind, label, classification });
    }
  };
  seg(0, 8, 'HEADER', 'structural', 'EXR magic + version');
  if (b[4] !== 2) {
    w.broken = `version byte ${b[4]}, not 2`;
    w.warnings.push(`EXR: version byte ${b[4]}, expected 2`);
  }
  if (flags & ~0x1e) {
    w.broken = `unknown version flags 0x${flags.toString(16)}`;
    w.warnings.push(`EXR: unknown version flags 0x${flags.toString(16)}`);
  }
  const tiled = (flags & 0x02) !== 0;
  const deep = (flags & 0x08) !== 0;
  const multipart = (flags & 0x10) !== 0;
  if (multipart || deep) {
    w.broken = multipart ? 'multi-part file' : 'deep file';
    w.warnings.push(multipart
      ? 'EXR: multi-part file, only the first part header is audited; scrub refuses'
      : 'EXR: deep file, header audited only; scrub refuses');
  }

  // Header attributes until the empty-name terminator.
  let o = 8;
  const seen = new Set<string>();
  for (;;) {
    if (o >= b.byteLength) return { error: 'EXR header has no terminator (truncated)' };
    if (b[o] === 0) { o++; break; }
    if (w.attrs.length >= 4096) return { error: 'EXR header has over 4096 attributes' };
    const nameEnd = b.indexOf(0, o);
    if (nameEnd < 0 || nameEnd - o > 255) {
      return { error: 'EXR attribute name is unterminated or over 255 bytes' };
    }
    const name = LATIN1.decode(b.subarray(o, nameEnd));
    const typeEnd = b.indexOf(0, nameEnd + 1);
    if (typeEnd < 0 || typeEnd - nameEnd > 256) {
      return { error: `EXR attribute ${name} has an unterminated type` };
    }
    const type = LATIN1.decode(b.subarray(nameEnd + 1, typeEnd));
    if (typeEnd + 5 > b.byteLength) {
      return { error: `EXR attribute ${name} is truncated` };
    }
    const size = dv.getInt32(typeEnd + 1, true);
    const valueOffset = typeEnd + 5;
    if (size < 0 || valueOffset + size > b.byteLength) {
      return { error: `EXR attribute ${name} size ${size} runs past end of file` };
    }
    const keep = name === 'channels' || name in KEEP;
    const attr: Attr = {
      name, type, offset: o, length: valueOffset + size - o,
      valueOffset, valueLength: size, keep,
    };
    if (seen.has(name)) {
      w.broken = `duplicate attribute ${name}`;
      w.warnings.push(`EXR: duplicate attribute ${name}, which one wins is ambiguous`);
      attr.keep = false;
    }
    seen.add(name);
    w.attrs.push(attr);
    seg(attr.offset, attr.length, `ATTR-${name}`,
      attr.keep ? 'structural' : 'metadata',
      `EXR attribute ${name} (${type})`);
    if (!keep) {
      addTag(w.sink, {
        key: tagKeyFor(name), offset: attr.offset, length: attr.length,
        ...(name === 'latitude' || name === 'longitude'
          ? { source: 'EXR' } : {}),
        value: name === 'preview'
          ? `embedded preview thumbnail, ${size} bytes`
          : attrTagValue(b, attr),
      });
    }
    o = valueOffset + size;
  }
  w.headerEnd = o;
  seg(o - 1, 1, 'HEADER-END', 'structural', 'EXR header terminator');

  const byName = new Map(w.attrs.map((a) => [a.name, a]));
  for (const req of REQUIRED) {
    if (!byName.has(req)) {
      w.broken = `missing required attribute ${req}`;
      w.warnings.push(`EXR: missing required attribute ${req}`);
    }
  }
  if (tiled && !byName.has('tiles')) {
    w.broken = 'tiled flag set but no tiles attribute';
    w.warnings.push('EXR: tiled flag set but no tiles attribute');
  }
  if (!tiled && byName.has('tiles')) {
    w.warnings.push('EXR: tiles attribute in a scanline file, dropped on scrub');
    const t = byName.get('tiles')!;
    t.keep = false;
    const tSeg = w.segments.find((s) => s.kind === 'ATTR-tiles');
    if (tSeg) tSeg.classification = 'metadata';
  }
  for (const a of w.attrs) {
    const want = KEEP[a.name];
    if (a.keep && want !== undefined && a.valueLength !== want) {
      w.broken = `attribute ${a.name} is ${a.valueLength} bytes, expected ${want}`;
      w.warnings.push(`EXR: ${w.broken}`);
    }
  }

  // dataWindow drives dimensions and the chunk count.
  let minY = 0;
  const dw = byName.get('dataWindow');
  if (dw && dw.valueLength === 16) {
    const minX = dv.getInt32(dw.valueOffset, true);
    minY = dv.getInt32(dw.valueOffset + 4, true);
    const maxX = dv.getInt32(dw.valueOffset + 8, true);
    const maxY = dv.getInt32(dw.valueOffset + 12, true);
    w.width = maxX - minX + 1;
    w.height = maxY - minY + 1;
    if (w.width <= 0 || w.height <= 0) {
      w.broken = `dataWindow is empty (${w.width}x${w.height})`;
      w.warnings.push(`EXR: ${w.broken}`);
      w.width = 0; w.height = 0;
    }
  }

  // channels: parse the chlist so a lying one is caught, and
  // reserved bytes (a 3-byte stash per channel) get reported.
  const ch = byName.get('channels');
  if (ch) {
    let p = ch.valueOffset;
    const end = ch.valueOffset + ch.valueLength;
    const names = new Set<string>();
    let channelCount = 0;
    for (;;) {
      if (p >= end) { w.broken = 'channels list has no terminator'; break; }
      if (b[p] === 0) { p++; break; }
      const nameEnd = b.indexOf(0, p);
      if (nameEnd < 0 || nameEnd >= end || nameEnd + 17 > end) {
        w.broken = 'channels list entry is truncated'; break;
      }
      const cname = LATIN1.decode(b.subarray(p, nameEnd));
      if (names.has(cname)) {
        w.broken = `duplicate channel ${cname}`;
        w.warnings.push(`EXR: duplicate channel ${cname}`);
      }
      names.add(cname);
      const pixelType = dv.getInt32(nameEnd + 1, true);
      const xSampling = dv.getInt32(nameEnd + 9, true);
      const ySampling = dv.getInt32(nameEnd + 13, true);
      if (pixelType < 0 || pixelType > 2 || xSampling <= 0 || ySampling <= 0) {
        w.broken = `channel ${cname} has pixelType ${pixelType}, sampling ${xSampling}x${ySampling}`;
        w.warnings.push(`EXR: ${w.broken}`);
      }
      const reservedAt = nameEnd + 6;
      if (b[reservedAt] !== 0 || b[reservedAt + 1] !== 0 || b[reservedAt + 2] !== 0) {
        addTag(w.sink, {
          key: 'ReservedBytes', offset: reservedAt, length: 3,
          value: `channel ${cname} reserved bytes are not zero: `
            + bytesPreview(b.subarray(reservedAt, reservedAt + 3), 3),
        });
      }
      channelCount++;
      p = nameEnd + 17;
    }
    if (!w.broken && p !== end) {
      w.broken = 'channels list does not fill its attribute';
      w.warnings.push('EXR: channels list does not fill its attribute');
    }
    if (channelCount === 0 && !w.broken) {
      w.broken = 'channels list is empty';
      w.warnings.push('EXR: channels list is empty');
    }
  }

  if (multipart || deep || w.width === 0) {
    // No trustworthy chunk map: the rest is image data we do
    // not segment further (and do not secret-scan).
    seg(w.headerEnd, b.byteLength - w.headerEnd, 'CHUNKS', 'image',
      'EXR chunk data (not segmented further)');
    return w;
  }

  // Chunk count from geometry + compression (scanline) or the
  // tile grid incl. mipmap/ripmap levels (tiled).
  const compAttr = byName.get('compression');
  const compression = compAttr && compAttr.valueLength === 1
    ? b[compAttr.valueOffset]! : -1;
  let chunkCount: number | null = null;
  const expected: Array<{ x: number; y: number; lx: number; ly: number }> = [];
  if (tiled) {
    const t = byName.get('tiles');
    if (t && t.valueLength === 9) {
      const tileW = dv.getUint32(t.valueOffset, true);
      const tileH = dv.getUint32(t.valueOffset + 4, true);
      const mode = b[t.valueOffset + 8]! & 0x0f;
      if (tileW === 0 || tileH === 0 || mode > 2) {
        w.broken = `tiles attribute is nonsense (${tileW}x${tileH}, mode ${mode})`;
        w.warnings.push(`EXR: ${w.broken}`);
      } else {
        // Level sizes halve (rounding up) until 1x1.
        const levels = (n: number): number[] => {
          const out = [n];
          while (out[out.length - 1]! > 1) {
            out.push(Math.ceil(out[out.length - 1]! / 2));
          }
          return out;
        };
        const xs = mode === 0 ? [w.width] : levels(w.width);
        const ys = mode === 0 ? [w.height] : levels(w.height);
        const pairs: Array<[number, number]> = mode === 1
          ? xs.map((_, i) => [i, i] as [number, number])
          : xs.flatMap((_, lx) => ys.map((_, ly) => [lx, ly] as [number, number]));
        chunkCount = 0;
        for (const [lx, ly] of pairs) {
          const nx = Math.ceil(xs[lx]! / tileW);
          const ny = Math.ceil(ys[ly]! / tileH);
          chunkCount += nx * ny;
          if (expected.length + nx * ny <= 1_000_000) {
            for (let ty = 0; ty < ny; ty++) {
              for (let tx = 0; tx < nx; tx++) {
                expected.push({ x: tx, y: ty, lx, ly });
              }
            }
          }
        }
      }
    }
  } else if (compression in LINES_PER_CHUNK) {
    chunkCount = Math.ceil(w.height / LINES_PER_CHUNK[compression]!);
  } else {
    w.broken = `compression ${compression} is not one i can chunk-count`;
    w.warnings.push(`EXR: ${w.broken}; chunk table not segmented`);
  }
  if (chunkCount === null) {
    seg(w.headerEnd, b.byteLength - w.headerEnd, 'CHUNKS', 'image',
      'EXR chunk data (not segmented further)');
    return w;
  }
  w.chunkCount = chunkCount;
  const tableEnd = w.headerEnd + chunkCount * 8;
  if (tableEnd > b.byteLength) {
    w.broken = `chunk offset table (${chunkCount} chunks) runs past end of file`;
    w.warnings.push(`EXR: ${w.broken}`);
    seg(w.headerEnd, b.byteLength - w.headerEnd, 'CHUNKS', 'image',
      'EXR chunk data (table truncated)');
    return w;
  }
  seg(w.headerEnd, chunkCount * 8, 'OFFSET-TABLE', 'structural',
    'EXR chunk offset table');

  const lineOrderAttr = byName.get('lineOrder');
  const lineOrder = lineOrderAttr && lineOrderAttr.valueLength === 1
    ? b[lineOrderAttr.valueOffset]! : 0;
  const lines = LINES_PER_CHUNK[compression] ?? 1;
  const chunkHeader = tiled ? 20 : 8;
  let maxEnd = tableEnd;
  const ranges: Array<{ start: number; end: number }> = [];
  for (let i = 0; i < chunkCount; i++) {
    const offBig = dv.getBigUint64(w.headerEnd + i * 8, true);
    if (offBig > BigInt(b.byteLength)) {
      w.broken = `chunk ${i} offset is past end of file`;
      w.warnings.push(`EXR: ${w.broken}`);
      break;
    }
    const off = Number(offBig);
    if (off < tableEnd || off + chunkHeader > b.byteLength) {
      w.broken = `chunk ${i} offset ${off} points into the header/table or past eof`;
      w.warnings.push(`EXR: ${w.broken}`);
      break;
    }
    const dataSize = dv.getUint32(off + chunkHeader - 4, true);
    const length = chunkHeader + dataSize;
    if (off + length > b.byteLength) {
      w.broken = `chunk ${i} size lies past end of file`;
      w.warnings.push(`EXR: ${w.broken}`);
      break;
    }
    if (tiled) {
      const e = expected[i];
      if (e) {
        const tx = dv.getInt32(off, true);
        const ty = dv.getInt32(off + 4, true);
        const lx = dv.getInt32(off + 8, true);
        const ly = dv.getInt32(off + 12, true);
        if (tx !== e.x || ty !== e.y || lx !== e.lx || ly !== e.ly) {
          w.broken = `tile chunk ${i} claims tile ${tx},${ty} level ${lx},${ly}, expected ${e.x},${e.y} level ${e.lx},${e.ly}`;
          w.warnings.push(`EXR: ${w.broken}`);
          break;
        }
      }
    } else if (lineOrder === 0 || lineOrder === 1) {
      const y = dv.getInt32(off, true);
      const wantY = lineOrder === 0
        ? minY + i * lines
        : minY + w.height - 1 - i * lines
          - Math.min(lines, w.height - i * lines) + 1;
      if (y !== wantY) {
        w.broken = `chunk ${i} claims y=${y}, expected ${wantY}`;
        w.warnings.push(`EXR: ${w.broken}`);
        break;
      }
    }
    w.chunks.push({ offset: off, length });
    ranges.push({ start: off, end: off + length });
    if (off + length > maxEnd) maxEnd = off + length;
  }
  if (!w.broken && w.chunks.length === chunkCount) {
    // Overlap check on file order: two chunks claiming the
    // same bytes means one of them is a stash with a header.
    const sorted = [...ranges].sort((a, c) => a.start - c.start);
    for (let i = 1; i < sorted.length; i++) {
      if (sorted[i]!.start < sorted[i - 1]!.end) {
        w.broken = 'chunks overlap each other';
        w.warnings.push('EXR: chunks overlap each other');
        break;
      }
    }
  }
  for (const c of w.chunks) {
    seg(c.offset, c.length, 'CHUNKS', 'image', 'EXR pixel chunk');
  }
  if (w.chunks.length > 0 && maxEnd < b.byteLength) {
    const tail = b.subarray(maxEnd);
    seg(maxEnd, tail.byteLength, 'TRAILING', 'trailing',
      'bytes after EXR chunks');
    if (tail.some((x) => x !== 0)) {
      addTag(w.sink, {
        key: 'JunkBytes', offset: maxEnd, length: tail.byteLength,
        value: `trailing bytes: ${bytesPreview(tail, 48)}`,
      });
    }
  }
  w.segments.sort((a, c) => a.offset - c.offset);
  return w;
}

export function parseExr(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffExr(b)) return err('UNKNOWN_FORMAT', 'not EXR');
  const w = walk(b);
  if ('error' in w) return err('MALFORMED', w.error);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'exr',
    ...(w.width > 0 ? { dimensions: { width: w.width, height: w.height } } : {}),
    ...(maxDims(undefined, w.width, w.height)
      ? { pixelUpperBound: maxDims(undefined, w.width, w.height)! } : {}),
    segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

export function planExrScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if ('error' in w) return err('MALFORMED', w.error);
  if (w.broken || w.chunkCount === null || w.chunks.length !== w.chunkCount) {
    return err('MALFORMED',
      `EXR: ${w.broken ?? 'chunk map incomplete'}; scrub refuses instead of guessing which bytes are pixels`);
  }
  const removed: string[] = [];
  const warnings = [...w.warnings];
  const droppedNames: string[] = [];
  const headParts: Uint8Array[] = [b.subarray(0, 8)];
  for (const a of w.attrs) {
    if (!a.keep) {
      removed.push(`ATTR-${a.name}`);
      droppedNames.push(a.name);
      continue;
    }
    if (a.name === 'channels') {
      // Copy verbatim except the per-channel reserved bytes,
      // which are supposed to be zero and get zeroed.
      const copy = new Uint8Array(b.subarray(a.offset, a.offset + a.length));
      let p = a.valueOffset - a.offset;
      const end = copy.byteLength;
      while (p < end && copy[p] !== 0) {
        const nameEnd = copy.indexOf(0, p);
        copy.fill(0, nameEnd + 6, nameEnd + 9);
        p = nameEnd + 17;
      }
      headParts.push(copy);
    } else {
      headParts.push(b.subarray(a.offset, a.offset + a.length));
    }
  }
  headParts.push(new Uint8Array([0]));
  const headerLength = headParts.reduce((n, p) => n + p.byteLength, 0);
  const tableLength = w.chunkCount * 8;
  const total = headerLength + tableLength
    + w.chunks.reduce((n, c) => n + c.length, 0);
  const out = new Uint8Array(total);
  let o = 0;
  for (const p of headParts) { out.set(p, o); o += p.byteLength; }
  const dv = new DataView(out.buffer);
  let chunkAt = headerLength + tableLength;
  w.chunks.forEach((c, i) => {
    dv.setBigUint64(headerLength + i * 8, BigInt(chunkAt), true);
    out.set(b.subarray(c.offset, c.offset + c.length), chunkAt);
    chunkAt += c.length;
  });
  const accounted = w.segments.reduce(
    (n, s) => n + (s.classification === 'trailing' ? s.length : 0), 0);
  if (accounted > 0) removed.push('TRAILING');
  if (droppedNames.length > 0) {
    warnings.push(
      `EXR: dropped header attribute(s): ${droppedNames.slice(0, 12).join(', ')}`
      + `${droppedNames.length > 12 ? `, +${droppedNames.length - 12} more` : ''}`
      + '. Channel/layer names stay (structure).');
  }
  return ok({ bytes: out, removed, warnings });
}
