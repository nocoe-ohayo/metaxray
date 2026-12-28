import type { Finding, ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, asciiAt, bytesPreview, newTagSink, addTag, addTags, finishTags,
  capWarnings, MAX_SEGMENTS,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import {
  computeCoverage, unaccountedFinding, type CoverageInterval,
} from '../coverage.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
} from '../provenance.js';

// MP4 / MOV (QuickTime) metadata audit + scrub plan.
//
// Same ISO-BMFF box grammar as HEIC/AVIF, different metadata homes:
// moov/udta (©xyz GPS, ©too encoder, ©day, ...), moov/meta with
// keys+ilst (com.apple.quicktime.location.ISO6709 and friends),
// mvhd/tkhd/mdhd creation timestamps, uuid boxes (XMP / C2PA),
// and free/skip padding that is not actually empty.
//
// Scrub never moves a byte: stco/co64 chunk offsets are absolute file
// offsets into mdat, so dropping a box before mdat would make the
// video unplayable. Instead metadata boxes are renamed to 'free'
// (players skip free boxes by design) and their payloads zeroed,
// timestamps zeroed in place, trailing bytes truncated. File length
// and every media offset stay exactly where they were.

export const MP4_BRANDS = new Set([
  'isom', 'iso2', 'iso3', 'iso4', 'iso5', 'iso6', 'iso8', 'mp41', 'mp42',
  'avc1', 'dash', 'mp4v', 'mp4s', 'M4V ', 'M4A ', 'M4P ', 'M4B ',
  '3gp4', '3gp5', '3gp6', '3g2a', '3g2b', 'msdh', 'msix',
]);
export const MOV_BRANDS = new Set(['qt  ']);

const fourcc = (b: Uint8Array, o: number): string => asciiAt(b, o);
const u32be = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
const u16be = (b: Uint8Array, o: number): number => (b[o]! << 8) | b[o + 1]!;

function brands(b: Uint8Array): string[] {
  if (b.byteLength < 12 || fourcc(b, 4) !== 'ftyp') return [];
  const declared = u32be(b, 0);
  const end = declared >= 8 ? Math.min(b.byteLength, declared) : b.byteLength;
  const out: string[] = [];
  for (let o = 8; o + 4 <= Math.min(end, 8 + 64); o += 4) {
    if (o === 12) continue; // minor version
    out.push(fourcc(b, o));
  }
  return out;
}

/** MP4 vs MOV from ftyp brands; old QuickTime files have no ftyp at
 *  all and start straight with wide/mdat/moov — those are MOV. */
export function mp4Format(b: Uint8Array): 'mp4' | 'mov' | null {
  const list = brands(b);
  if (list.length > 0) {
    if (MOV_BRANDS.has(list[0]!)) return 'mov';
    if (MP4_BRANDS.has(list[0]!)) return 'mp4';
    if (list.some((x) => MOV_BRANDS.has(x))) return 'mov';
    if (list.some((x) => MP4_BRANDS.has(x))) return 'mp4';
    return null;
  }
  if (b.byteLength >= 8) {
    const type = fourcc(b, 4);
    const size = u32be(b, 0);
    if (['moov', 'mdat', 'wide', 'free', 'skip', 'pnot'].includes(type)
        && (size === 0 || (size >= 8 && size <= b.byteLength))) return 'mov';
  }
  return null;
}

export interface Mp4Box {
  type: string; offset: number; size: number; headerSize: number;
  path: string; children: Mp4Box[]; depthLimited?: boolean;
}
const payload = (b: Uint8Array, n: Mp4Box): Uint8Array =>
  b.subarray(n.offset + n.headerSize, n.offset + n.size);

const MAX_DEPTH = 10;
const MAX_BOXES = 8192;
// Plain containers: payload is exactly child boxes. stsd/dref are
// deliberately absent: sample-entry interiors are codec config, and
// walking them as boxes misreads avcC/hvcC payloads.
const CONTAINERS = new Set([
  'moov', 'trak', 'mdia', 'minf', 'stbl', 'edts', 'dinf', 'mvex',
  'moof', 'traf', 'mfra', 'udta', 'ilst', 'tref', 'matt', 'clip',
]);

interface WalkState { count: number; warnings: string[]; seenTop: Set<string> }

function walk(b: Uint8Array, start: number, end: number, depth: number,
              parentPath: string, st: WalkState): Result<Mp4Box[]> {
  const nodes: Mp4Box[] = [];
  let i = start;
  while (i < end) {
    if (end - i < 8) {
      nodes.push({ type: 'TRAILING', offset: i, size: end - i, headerSize: 0,
        path: parentPath ? `${parentPath}/TRAILING` : 'TRAILING', children: [] });
      break;
    }
    if (++st.count > MAX_BOXES) {
      return err('MALFORMED', `MP4: more than ${MAX_BOXES} boxes`, i);
    }
    const size32 = u32be(b, i);
    const type = fourcc(b, i + 4);
    let headerSize = 8;
    let size: number;
    if (size32 === 1) {
      if (i + 16 > end) return err('TRUNCATED', `MP4: largesize box ${type} truncated`, i);
      const hi = u32be(b, i + 8); const lo = u32be(b, i + 12);
      if (hi > 0x1fffff) return err('MALFORMED', `MP4: box ${type} largesize overflow`, i);
      size = hi * 2 ** 32 + lo; headerSize = 16;
    } else if (size32 === 0) {
      size = end - i; // extends to end of parent (legal for top mdat)
      if (depth > 0) st.warnings.push(`MP4: nested box ${type} has size 0 (extends to parent end)`);
    } else size = size32;
    if (type === 'uuid') headerSize += 16;
    if (size < headerSize || i + size > end) {
      // Appended payload after a complete file parses as a bogus box
      // header: trailing bytes, not necessarily truncation.
      if (depth === 0 && st.seenTop.has('moov') && st.seenTop.has('mdat')) {
        st.warnings.push(`MP4: ${end - i} trailing bytes after last box (or truncated final box)`);
        nodes.push({ type: 'TRAILING', offset: i, size: end - i, headerSize: 0,
          path: 'TRAILING', children: [] });
        break;
      }
      if (size < headerSize) {
        return err('MALFORMED', `MP4: box ${type} size ${size} < header`, i);
      }
      return err('TRUNCATED', `MP4: box ${type} overruns ${parentPath || 'file'}`, i);
    }
    const path = parentPath ? `${parentPath}/${type}` : type;
    const node: Mp4Box = { type, offset: i, size, headerSize, path, children: [] };
    const pStart = i + headerSize;
    const pEnd = i + size;
    // ilst items (©too, or a u32 keys index as the "type") contain
    // data/mean/name child boxes.
    const isIlstItem = parentPath.endsWith('ilst');
    if (depth >= MAX_DEPTH
        && (CONTAINERS.has(type) || type === 'meta' || isIlstItem)) {
      node.depthLimited = true;
      st.warnings.push(`MP4: depth limit at ${path}; children not walked`);
    } else if (CONTAINERS.has(type) || isIlstItem) {
      const kids = walk(b, pStart, pEnd, depth + 1, path, st);
      if (!kids.ok) return kids;
      node.children = kids.value;
    } else if (type === 'meta') {
      // ISO meta is a FullBox (4 bytes version/flags, then children);
      // old QuickTime meta has no version/flags and starts straight
      // with hdlr. Guess wrong and the keys/ilst inside vanish.
      let kidsStart = pStart + 4;
      if (pEnd - pStart >= 8 && fourcc(b, pStart + 4) === 'hdlr'
          && u32be(b, pStart) >= 8 && pStart + u32be(b, pStart) <= pEnd) {
        kidsStart = pStart; // QuickTime style
      }
      if (kidsStart > pEnd) return err('TRUNCATED', 'MP4: meta truncated', i);
      const kids = walk(b, kidsStart, pEnd, depth + 1, path, st);
      if (!kids.ok) return kids;
      node.children = kids.value;
    }
    nodes.push(node);
    if (depth === 0) st.seenTop.add(type);
    i += size;
  }
  return ok(nodes);
}

function* flatten(nodes: Mp4Box[]): Generator<Mp4Box> {
  for (const n of nodes) { yield n; yield* flatten(n.children); }
}

const XMP_UUID = 'be7acfcb97a942e89c71999491e3afac';
const C2PA_UUID = 'd8fec3d61b0e483c929758287e7ec481';
const uuidHex = (b: Uint8Array, n: Mp4Box): string =>
  [...b.subarray(n.offset + 8, n.offset + 24)]
    .map((x) => x.toString(16).padStart(2, '0')).join('');

// Boxes with a known structural/rendering role. Anything else at top
// level or directly in moov/trak is an unknown carrier: reported,
// and scrub renames it to free + zeroes it. (Unknown boxes deep in
// stbl are left alone — that is codec-config territory, e.g. colr,
// pasp, btrt variants we may not know; see README limits.)
const KNOWN = new Set([
  'ftyp', 'styp', 'free', 'skip', 'wide', 'mdat', 'moov', 'moof', 'mfra',
  'sidx', 'ssix', 'prft', 'emsg', 'mvhd', 'trak', 'tkhd', 'edts', 'elst',
  'mdia', 'mdhd', 'hdlr', 'minf', 'vmhd', 'smhd', 'hmhd', 'nmhd', 'dinf',
  'dref', 'stbl', 'stsd', 'stts', 'ctts', 'cslg', 'stsc', 'stsz', 'stz2',
  'stco', 'co64', 'stss', 'stsh', 'stdp', 'sdtp', 'sbgp', 'sgpd', 'subs',
  'mvex', 'mehd', 'trex', 'mfhd', 'traf', 'tfhd', 'tfdt', 'trun', 'udta',
  'meta', 'keys', 'ilst', 'uuid', 'XMP_', 'xml ', 'bxml', 'tref', 'matt',
  'clip', 'load', 'imap', 'pnot', 'junk', 'colr', 'pasp', 'btrt', 'fiel',
  'chan', 'wave', 'esds', 'avcC', 'hvcC', 'hevC', 'av1C', 'vpcC', 'dOps',
  'fLaC', 'alac', 'sinf', 'schm', 'schi', 'tenc', 'pssh', 'senc', 'saiz',
  'saio', 'tfra', 'mfro', 'leva', 'sdtp', 'stss', 'ctts', 'iods', 'mp4a',
  'mp4v', 'avc1', 'hvc1', 'hev1', 'av01', 'vp09', 'tx3g', 'text', 'sbtl',
  'hint', 'meta', 'data', 'mean', 'name', 'hdlr', 'infe', 'iinf', 'iloc',
  'pitm', 'iprp', 'ipco', 'ipma', 'iref', 'idat', 'ispe', 'irot', 'imir',
]);
const UDTA_TAGS: Record<string, string> = {
  '©xyz': 'GPSPosition', '©day': 'CreateDate', '©too': 'Software',
  '©nam': 'Title', '©cmt': 'Comment', '©cpy': 'Copyright',
  '©aut': 'Author', '©ART': 'Author', 'aART': 'Author',
  '©gen': 'Comment', '©alb': 'Title', 'desc': 'Description',
  'ldes': 'Description', '©des': 'Description', '©enc': 'Software',
  '©mak': 'Make', '©mod': 'Model', '©swr': 'Software',
};
const KEY_TAGS: Record<string, string> = {
  'com.apple.quicktime.location.ISO6709': 'GPSPosition',
  'com.apple.quicktime.location.accuracy.horizontal': 'GPSPosition',
  'com.apple.quicktime.creationdate': 'CreateDate',
  'com.apple.quicktime.make': 'Make',
  'com.apple.quicktime.model': 'Model',
  'com.apple.quicktime.software': 'Software',
  'com.apple.quicktime.author': 'Author',
  'com.apple.quicktime.title': 'Title',
  'com.apple.quicktime.description': 'Description',
  'com.apple.quicktime.copyright': 'Copyright',
  'com.apple.quicktime.encoder': 'Software',
  'com.apple.quicktime.displayname': 'Title',
  'com.apple.quicktime.full-frame-rate-playback-intent': 'QuickTimeKey',
};
const allZero = (b: Uint8Array): boolean => b.every((x) => x === 0);

function decodeText(b: Uint8Array, typeIndicator = 1): string {
  try {
    if (typeIndicator === 2) return new TextDecoder('utf-16be').decode(b);
    return new TextDecoder('utf-8', { fatal: false }).decode(b);
  } catch { return bytesPreview(b, 120); }
}
/** QuickTime text entry: optional u16 length + u16 language prefix. */
function qtText(p: Uint8Array): string {
  if (p.byteLength >= 4) {
    const len = u16be(p, 0);
    if (len > 0 && len <= p.byteLength - 4) return decodeText(p.subarray(4, 4 + len));
  }
  return decodeText(p);
}

interface Analysis {
  roots: Mp4Box[]; warnings: string[];
  /** Boxes scrub renames to 'free' + zeroes (metadata carriers). */
  freeBoxes: Mp4Box[];
  /** Payload ranges scrub zeroes without renaming. */
  zeroRanges: Array<{ offset: number; length: number; label: string }>;
  truncateTo: number;
}

function analyze(b: Uint8Array): Result<Analysis> {
  const st: WalkState = { count: 0, warnings: [], seenTop: new Set() };
  const walked = walk(b, 0, b.byteLength, 0, '', st);
  if (!walked.ok) return walked;
  const roots = walked.value;
  const freeBoxes: Mp4Box[] = [];
  const zeroRanges: Analysis['zeroRanges'] = [];
  let truncateTo = b.byteLength;
  const moovs = roots.filter((n) => n.type === 'moov');

  const isFreeBox = (n: Mp4Box): boolean => freeBoxes.includes(n);
  const hasFreeAncestor = (n: Mp4Box): boolean => {
    // path-based: an ancestor already slated for free+zero covers it
    return freeBoxes.some((f) => n.offset > f.offset
      && n.offset + n.size <= f.offset + f.size);
  };

  for (const n of flatten(roots)) {
    if (n.type === 'TRAILING') {
      if (n.path === 'TRAILING') truncateTo = Math.min(truncateTo, n.offset);
      else if (!allZero(b.subarray(n.offset, n.offset + n.size))) {
        zeroRanges.push({ offset: n.offset, length: n.size, label: 'box-gap' });
      }
      continue;
    }
    if (hasFreeAncestor(n)) continue;
    const depth = n.path.split('/').length - 1;
    const parent = n.path.split('/').slice(0, -1).join('/');
    // A meta that carries HEIF-style items (iinf/iloc) is load-bearing
    // for the picture; only its keys/ilst/udta children are metadata.
    const metaHasItems = n.type === 'meta'
      && n.children.some((c) => c.type === 'iinf' || c.type === 'iloc');
    // Unwalked children are an unproven carrier, not a free pass:
    // a metadata box buried past the depth cap still gets zeroed.
    if (n.depthLimited) { if (!isFreeBox(n)) freeBoxes.push(n); continue; }
    if (n.type === 'udta' || (n.type === 'meta' && !metaHasItems)
        || n.type === 'XMP_' || n.type === 'xml ' || n.type === 'bxml'
        || (n.type === 'keys' || n.type === 'ilst')
        || moovs.slice(1).includes(n) // duplicate moov: players use the first
        || n.type === 'emsg' || n.type === 'prft'
        || (depth <= 2 && !KNOWN.has(n.type) && !UDTA_TAGS[n.type]
            && !parent.endsWith('udta') && !parent.endsWith('ilst'))) {
      if (!isFreeBox(n)) freeBoxes.push(n);
      continue;
    }
    if (n.type === 'uuid') {
      // C2PA uuid is provenance: handled by caller via segment flag;
      // analyze() frees it too and planMp4Scrub un-frees it when kept.
      if (!isFreeBox(n)) freeBoxes.push(n);
      continue;
    }
    if ((n.type === 'free' || n.type === 'skip' || n.type === 'junk'
        || n.type === 'wide') && !allZero(payload(b, n))) {
      zeroRanges.push({ offset: n.offset + n.headerSize,
        length: n.size - n.headerSize, label: n.type });
      continue;
    }
    if (n.type === 'mvhd' || n.type === 'tkhd' || n.type === 'mdhd') {
      const p = n.offset + n.headerSize;
      const version = b[p]!;
      const stampLen = version === 1 ? 16 : 8;
      if (p + 4 + stampLen <= n.offset + n.size
          && !allZero(b.subarray(p + 4, p + 4 + stampLen))) {
        zeroRanges.push({ offset: p + 4, length: stampLen,
          label: `${n.type}-timestamps` });
      }
      continue;
    }
    if (n.type === 'hdlr') {
      // Handler name string past the fixed 24-byte payload: free text.
      const tailAt = n.offset + n.headerSize + 24;
      if (tailAt < n.offset + n.size
          && !allZero(b.subarray(tailAt, n.offset + n.size))) {
        zeroRanges.push({ offset: tailAt, length: n.offset + n.size - tailAt,
          label: 'hdlr-name' });
      }
    }
  }
  return ok({ roots, warnings: st.warnings, freeBoxes, zeroRanges, truncateTo });
}

function macTimeTag(b: Uint8Array, n: Mp4Box,
                    sink: ReturnType<typeof newTagSink>): void {
  const p = payload(b, n);
  if (p.byteLength < 12) return;
  const version = p[0]!;
  const read = (o: number): number => version === 1
    ? (u32be(p, o) > 0x1fffff ? 0 : u32be(p, o) * 2 ** 32 + u32be(p, o + 4))
    : u32be(p, o);
  const created = read(4);
  const modified = read(version === 1 ? 12 : 8);
  const secs = created || modified;
  if (!secs) return;
  const ms = (secs - 2082844800) * 1000;
  const iso = ms > -62135596800000 && ms < 8640000000000000
    ? new Date(ms).toISOString() : String(secs);
  addTag(sink, { key: 'CreateDate', offset: n.offset, length: n.size,
    value: `${n.type} ${created ? 'creation' : 'modification'} ${iso}` });
}

/** keys box: version/flags, entry_count, then [size][namespace][name]. */
function parseKeys(b: Uint8Array, n: Mp4Box): string[] {
  const p = payload(b, n);
  if (p.byteLength < 8) return [];
  const count = Math.min(u32be(p, 4), 1024);
  const names: string[] = [];
  let o = 8;
  for (let k = 0; k < count && o + 8 <= p.byteLength; k++) {
    const size = u32be(p, o);
    if (size < 8 || o + size > p.byteLength) break;
    names.push(decodeText(p.subarray(o + 8, o + size)));
    o += size;
  }
  return names;
}

/** Value of an ilst item: its 'data' child (type+locale+value), or
 *  mean/name + data for custom com.apple.* keys. */
function ilstValue(b: Uint8Array, item: Mp4Box):
    { value: string; customName?: string } | null {
  let value: string | null = null;
  let customName: string | undefined;
  for (const c of item.children) {
    const p = payload(b, c);
    if (c.type === 'data' && p.byteLength >= 8) {
      value = decodeText(p.subarray(8), u32be(p, 0));
    } else if (c.type === 'name' && p.byteLength >= 4) {
      customName = decodeText(p.subarray(4));
    }
  }
  if (value === null && item.children.length === 0) {
    // Some writers put raw text straight in the item box.
    value = qtText(payload(b, item));
  }
  return value === null ? null : { value, ...(customName ? { customName } : {}) };
}

export function parseMp4(b: Uint8Array, format: 'mp4' | 'mov'): Result<ParsedMedia> {
  const analyzed = analyze(b);
  if (!analyzed.ok) return analyzed;
  const { roots, warnings, freeBoxes } = analyzed.value;
  const sink = newTagSink();
  const segments: Segment[] = [];
  const intervals: CoverageInterval[] = [];
  let dimensions: { width: number; height: number } | undefined;
  const extraFindings: Finding[] = [];

  const list = brands(b);
  if (list.length > 0) {
    addTag(sink, { key: 'Brand', value: list.join(','), offset: 0, length: 16 });
  }
  const moovs = roots.filter((n) => n.type === 'moov');
  if (moovs.length === 0) {
    extraFindings.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingMoov',
      preview: 'no moov box: not a playable movie',
      remediation: 'File is truncated or not really MP4/MOV' });
  }
  if (moovs.length > 1) {
    addTag(sink, { key: 'UnknownBox', offset: moovs[1]!.offset,
      length: moovs[1]!.size, value: 'duplicate moov box (players use the first)' });
  }
  if (!roots.some((n) => n.type === 'mdat' || n.type === 'moof')) {
    extraFindings.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingMdat',
      preview: 'no mdat/moof box: no media data',
      remediation: 'File is truncated or not really MP4/MOV' });
  }

  // keys names per meta box, for ilst index resolution.
  const keysByMeta = new Map<Mp4Box, string[]>();
  for (const n of flatten(roots)) {
    if (n.type !== 'meta') continue;
    const keys = n.children.find((c) => c.type === 'keys');
    if (keys) keysByMeta.set(n, parseKeys(b, keys));
  }

  for (const n of flatten(roots)) {
    const depth = n.path.split('/').length - 1;
    const parentPath = n.path.split('/').slice(0, -1).join('/');
    const isFree = freeBoxes.includes(n);
    const c2pa = n.type === 'uuid' && uuidHex(b, n) === C2PA_UUID;
    if (depth === 0 || isFree) {
      segments.push({
        offset: n.offset, length: n.size, kind: n.type,
        label: n.path,
        classification: n.type === 'TRAILING' ? 'trailing'
          : isFree ? 'metadata'
          : n.type === 'mdat' ? 'image' : 'structural',
        ...(c2pa ? { provenance: true } : {}),
      });
    }
    intervals.push({
      offset: n.offset, length: n.size, priority: depth,
      classification: n.type === 'TRAILING' ? 'trailing'
        : isFree ? 'metadata'
        : n.type === 'mdat' ? 'image' : 'structural',
    });

    if (n.type === 'mvhd' || n.type === 'tkhd' || n.type === 'mdhd') {
      macTimeTag(b, n, sink);
      if (n.type === 'tkhd' && n.size >= 8) {
        const w = u32be(b, n.offset + n.size - 8) >> 16;
        const h = u32be(b, n.offset + n.size - 4) >> 16;
        if (w > 0 && h > 0 && (!dimensions
            || w * h > dimensions.width * dimensions.height)) {
          dimensions = { width: w, height: h };
        }
      }
    } else if (n.type === 'loci') {
      // ISO location box (what ffmpeg writes for -metadata location):
      // version/flags + reserved/language, then longitude/latitude/
      // altitude as s32 fixed-point 16.16, then a body name ("earth").
      const p = payload(b, n);
      if (p.byteLength >= 20) {
        const s32 = (o: number): number => {
          const v = u32be(p, o);
          return (v > 0x7fffffff ? v - 2 ** 32 : v) / 65536;
        };
        const lon = s32(8); const lat = s32(12);
        if (Math.abs(lat) <= 90 && Math.abs(lon) <= 180 && (lat !== 0 || lon !== 0)) {
          addTag(sink, { key: 'GPSPosition', offset: n.offset, length: n.size,
            value: `${lat.toFixed(6)}, ${lon.toFixed(6)}` });
        } else {
          addTag(sink, { key: 'UnknownBox', offset: n.offset, length: n.size,
            value: `loci: ${bytesPreview(p, 80)}` });
        }
      }
    } else if (parentPath.endsWith('udta') && UDTA_TAGS[n.type]) {
      const value = qtText(payload(b, n));
      if (value.replace(/[.\s]/g, '') !== '') {
        addTag(sink, { key: UDTA_TAGS[n.type]!, value,
          offset: n.offset, length: n.size });
      }
    } else if (parentPath.endsWith('udta') && n.type !== 'meta'
        && n.type !== 'TRAILING' && !allZero(payload(b, n))) {
      addTag(sink, { key: 'UnknownBox', offset: n.offset, length: n.size,
        value: `udta/${n.type}: ${bytesPreview(payload(b, n), 80)}` });
    } else if (n.type === 'ilst') {
      const meta = [...flatten(roots)].find(
        (x) => x.type === 'meta' && x.children.includes(n));
      const keyNames = meta ? keysByMeta.get(meta) ?? [] : [];
      for (const item of n.children) {
        const got = ilstValue(b, item);
        if (!got || got.value.replace(/[.\s]/g, '') === '') continue;
        // Item type is either a ©xxx fourcc or a 1-based keys index
        // stored as the fourcc bytes.
        const index = u32be(b, item.offset + 4);
        const keyName = got.customName
          ?? (index >= 1 && index <= keyNames.length
            ? keyNames[index - 1]! : item.type);
        const key = KEY_TAGS[keyName] ?? UDTA_TAGS[item.type] ?? 'QuickTimeKey';
        addTag(sink, { key, offset: item.offset, length: item.size,
          value: key === 'QuickTimeKey' ? `${keyName}=${got.value}` : got.value });
      }
    } else if (n.type === 'uuid') {
      const hex = uuidHex(b, n);
      const body = payload(b, n);
      if (hex === XMP_UUID) {
        addTag(sink, { key: 'XMPPacket', offset: n.offset, length: n.size,
          value: bytesPreview(body, 80) });
        addTags(sink, xmpTags(body, n.offset, n.size));
      } else if (hex === C2PA_UUID) {
        for (const hit of scanProvenance(body)) {
          addTag(sink, { key: provenanceTagKey(hit),
            value: provenanceTagValue(hit), offset: n.offset, length: n.size });
        }
        if (!scanProvenance(body).length) {
          addTag(sink, { key: 'C2PAManifest', offset: n.offset, length: n.size,
            value: 'C2PA manifest store (uuid)' });
        }
      } else if (!allZero(body)) {
        addTag(sink, { key: 'UnknownBox', offset: n.offset, length: n.size,
          value: `uuid ${hex}: ${bytesPreview(body, 80)}` });
      }
    } else if (n.type === 'XMP_' || n.type === 'xml ') {
      addTag(sink, { key: 'XMPPacket', offset: n.offset, length: n.size,
        value: bytesPreview(payload(b, n), 80) });
      addTags(sink, xmpTags(payload(b, n), n.offset, n.size));
    } else if ((n.type === 'free' || n.type === 'skip' || n.type === 'junk')
        && !allZero(payload(b, n))) {
      addTag(sink, { key: 'FreeBox', offset: n.offset, length: n.size,
        value: `${n.type} box with nonzero payload: ${bytesPreview(payload(b, n), 80)}` });
    } else if (n.type === 'emsg' || n.type === 'prft') {
      addTag(sink, { key: n.type === 'prft' ? 'CreateDate' : 'UnknownBox',
        offset: n.offset, length: n.size,
        value: `${n.path}: ${bytesPreview(payload(b, n), 80)}` });
    } else if (depth <= 2 && !KNOWN.has(n.type) && !UDTA_TAGS[n.type]
        && n.type !== 'TRAILING' && !parentPath.endsWith('udta')) {
      addTag(sink, { key: 'UnknownBox', offset: n.offset, length: n.size,
        value: `${n.path}: ${bytesPreview(payload(b, n), 80)}` });
    } else if (n.type === 'hdlr') {
      const tailAt = n.offset + n.headerSize + 24;
      if (tailAt < n.offset + n.size) {
        // QuickTime writes the name as a Pascal string (length byte
        // first); ISO writes it null-terminated. Strip either.
        let name = decodeText(b.subarray(tailAt, n.offset + n.size))
          .replace(/\0+$/, '');
        if (name.length > 1 && name.charCodeAt(0) === name.length - 1) {
          name = name.slice(1);
        }
        name = name.replace(/^[^A-Za-z]+/, '');
        if (name && !/^(VideoHandler|SoundHandler|SubtitleHandler|TextHandler|HintHandler|MetadataHandler|DataHandler|AliasHandler)$/.test(name)) {
          addTag(sink, { key: 'HandlerName', offset: tailAt,
            length: n.offset + n.size - tailAt, value: name });
        }
      }
    }
    if (n.type === 'TRAILING'
        && !allZero(b.subarray(n.offset, n.offset + n.size))) {
      addTag(sink, { key: 'TrailingData', offset: n.offset, length: n.size,
        value: `${n.size} byte(s) no box explains at ${n.path}` });
    }
    if (n.depthLimited && isFree) {
      addTag(sink, { key: 'UnknownBox', offset: n.offset, length: n.size,
        value: `${n.path}: nesting too deep to walk, treated as carrier` });
    }
  }

  if (segments.length > MAX_SEGMENTS) {
    return err('MALFORMED', `MP4: more than ${MAX_SEGMENTS} segments`);
  }
  const tags = finishTags(sink);
  const coverage = computeCoverage(b, intervals);
  const findings = [...classifyTags(tags), ...extraFindings];
  const unacc = unaccountedFinding(coverage);
  if (unacc) findings.push(unacc);
  return ok({
    format, ...(dimensions ? { dimensions } : {}),
    segments, tags, findings, warnings: capWarnings(warnings), coverage,
  });
}

export interface Mp4ScrubPlan {
  /** Box type offsets to rename to 'free' (payload zeroed too). */
  freeAt: Array<{ offset: number; size: number; headerSize: number; type: string }>;
  zeroRanges: Array<{ offset: number; length: number; label: string }>;
  truncateTo: number;
  removed: string[];
  warnings: string[];
}

export function planMp4Scrub(b: Uint8Array, keepProvenance: boolean):
    Result<Mp4ScrubPlan> {
  const analyzed = analyze(b);
  if (!analyzed.ok) return analyzed;
  const { freeBoxes, zeroRanges, truncateTo, warnings } = analyzed.value;
  const freeAt: Mp4ScrubPlan['freeAt'] = [];
  const removed: string[] = [];
  for (const n of freeBoxes) {
    if (keepProvenance && n.type === 'uuid' && uuidHex(b, n) === C2PA_UUID) {
      continue; // provenance is the user's call, kept by default
    }
    // headerSize here is where zeroing starts: the box header proper.
    // A uuid box's 16-byte usertype is payload once the box is renamed
    // to free — counting it as header left the identifier bytes in
    // the scrubbed file (re-audit flagged the nonzero free box, and
    // only a second scrub pass actually removed them).
    freeAt.push({ offset: n.offset, size: n.size,
      headerSize: n.headerSize - (n.type === 'uuid' ? 16 : 0),
      type: n.type });
    removed.push(n.path);
  }
  for (const z of zeroRanges) removed.push(z.label);
  if (truncateTo < b.byteLength) removed.push('TRAILING');
  warnings.push('MP4/MOV scrub renames metadata boxes to free and zeroes '
    + 'their payloads in place; media bytes and chunk offsets do not move, '
    + 'so the file stays playable. Unknown boxes deep inside stbl (codec '
    + 'config territory) are left alone.');
  return ok({ freeAt, zeroRanges, truncateTo, removed,
    warnings: capWarnings(warnings) });
}
