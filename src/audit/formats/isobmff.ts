import type { Format, ParsedMedia, Result, Segment, Finding } from '../../types.js';
import { ok, err, bytesPreview, asciiAt, LATIN1, newTagSink, addTag, addTags, finishTags, capWarnings, maxDims } from '../../types.js';
import { isIccProfile } from '../icc.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
  type ProvenanceHit,
} from '../provenance.js';
import {
  computeCoverage, unaccountedFinding, type CoverageInterval,
} from '../coverage.js';

// ISO-BMFF / HEIF box walker: HEIC (HEVC) and AVIF (AV1) share the
// container, but they are different formats with different extensions
// and MIME types — an AVIF must never be reported or exported as HEIC.
// Boxes: [size:u32][type:4cc][payload]; size==1 => 64-bit largesize follows,
// size==0 => box extends to end of its parent. All offset arithmetic is
// bounds-checked; depth and box-count caps stop hostile nesting (I3).
// Metadata lives in three places here, unlike JPEG APPn:
//   1. items referenced from meta/iinf+iloc (Exif item, XMP 'mime' item),
//      whose bytes sit inside mdat at absolute file offsets;
//   2. udta / uuid / QuickTime keys+ilst boxes;
//   3. mvhd/tkhd/mdhd creation timestamps and ipco/colr ICC profiles.
// Because iloc uses absolute offsets, lossless scrubbing cannot drop boxes
// (that would shift mdat); sanitize/lossless.ts zeroes payloads in place.

/** HEVC-coded HEIF brands -> HEIC. */
export const HEIC_BRANDS = new Set([
  'heic', 'heix', 'hevc', 'hevx', 'heim', 'heis', 'hevm', 'hevs',
]);
/** AV1-coded brands -> AVIF ('avis' = AVIF image sequence, MA1A/MA1B
 *  are the AVIF profile brands). */
export const AVIF_BRANDS = new Set(['avif', 'avis', 'MA1A', 'MA1B']);
/** Codec-neutral HEIF brands: the codec brand in the compatible list
 *  (or the image item type) decides HEIC vs AVIF. */
export const GENERIC_HEIF_BRANDS = new Set(['mif1', 'mif2', 'msf1', 'miaf']);
export const HEIF_BRANDS = new Set([
  ...HEIC_BRANDS, ...AVIF_BRANDS, ...GENERIC_HEIF_BRANDS,
]);

const MAX_DEPTH = 8;
const MAX_BOXES = 4096;
// Container boxes whose payload is exactly child boxes.
const CONTAINERS = new Set([
  'moov', 'trak', 'mdia', 'minf', 'stbl', 'edts', 'dinf', 'mvex', 'moof',
  'traf', 'mfra', 'udta', 'iprp', 'ipco', 'grpl', 'strk',
]);
// FullBox containers: 4 bytes version/flags before children.
const FULL_CONTAINERS = new Set(['meta', 'iref']);
const XMP_UUID = 'be7acfcb97a942e89c71999491e3afac';
/** C2PA manifest store in ISO-BMFF rides in a uuid box with this
 *  usertype (Content Credentials), JUMBF boxes inside. */
const C2PA_UUID = 'd8fec3d61b0e483c929758287e7ec481';

export interface BoxNode {
  type: string;
  offset: number;      // start of box header
  size: number;        // total box size including header
  headerSize: number;  // 8, or 16 with largesize, +16 for uuid usertype
  path: string;        // e.g. meta/iprp/ipco/ispe
  children: BoxNode[];
  /** size field was 0: box extends to end of parent/file. */
  sizeZero?: boolean;
  /** Container at the depth cap: children were not walked. */
  depthLimited?: boolean;
}
export const boxPayload = (b: Uint8Array, n: BoxNode): Uint8Array =>
  b.subarray(n.offset + n.headerSize, n.offset + n.size);
/** Box header proper, without the uuid usertype: those 16 bytes are
 *  an identifier the user chose, i.e. metadata, not structure.
 *  Zeroing/coverage/protection that used headerSize wholesale left
 *  the usertype in scrubbed files while re-audit reported clean. */
const boxHeaderLen = (n: BoxNode): number =>
  n.headerSize - (n.type === 'uuid' ? 16 : 0);
/** Tag range clamped into the file: an iloc extent can declare
 *  offsets billions of bytes past EOF, and report consumers slice
 *  [offset, offset+length]. The declared numbers stay in the tag
 *  text; the range itself must be real. */
const clampRange = (total: number, offset: number, length: number):
    { offset: number; length: number } => {
  const o = Math.min(Math.max(0, offset), total);
  return { offset: o, length: Math.min(Math.max(0, length), total - o) };
};

const fourcc = (b: Uint8Array, o: number): string => asciiAt(b, o);
const u32be = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
const u16be = (b: Uint8Array, o: number): number => (b[o]! << 8) | b[o + 1]!;

interface WalkState { count: number; warnings: string[]; seenTop: Set<string> }

function walk(b: Uint8Array, start: number, end: number, depth: number,
              parentPath: string, st: WalkState): Result<BoxNode[]> {
  const nodes: BoxNode[] = [];
  let i = start;
  while (i < end) {
    if (end - i < 8) {
      // Leftover bytes that cannot hold a box header: trailing payload.
      nodes.push({ type: 'TRAILING', offset: i, size: end - i, headerSize: 0,
                   path: parentPath ? `${parentPath}/TRAILING` : 'TRAILING', children: [] });
      break;
    }
    if (++st.count > MAX_BOXES) return err('MALFORMED', `ISO-BMFF: more than ${MAX_BOXES} boxes`, i);
    const size32 = u32be(b, i);
    const type = fourcc(b, i + 4);
    let headerSize = 8;
    let size: number;
    if (size32 === 1) {
      if (i + 16 > end) return err('TRUNCATED', `ISO-BMFF: largesize box ${type} truncated`, i);
      const hi = u32be(b, i + 8); const lo = u32be(b, i + 12);
      if (hi > 0x1fffff) return err('MALFORMED', `ISO-BMFF: box ${type} largesize overflow`, i);
      size = hi * 2 ** 32 + lo; headerSize = 16;
    } else if (size32 === 0) {
      size = end - i; // extends to end of parent (only legal at top level / mdat)
    } else {
      size = size32;
    }
    if (type === 'uuid') headerSize += 16;
    if (size < headerSize || i + size > end) {
      // ISO-BMFF has no EOF marker: appended payload after a complete file
      // (ftyp+mdat seen) parses as a bogus box header. That is trailing
      // bytes (META-TRAIL-008), not necessarily truncation — flag both.
      if (depth === 0 && st.seenTop.has('ftyp') && st.seenTop.has('mdat')) {
        st.warnings.push(`ISO-BMFF: ${end - i} trailing bytes after last box (or truncated final box)`);
        nodes.push({ type: 'TRAILING', offset: i, size: end - i, headerSize: 0,
                     path: 'TRAILING', children: [] });
        break;
      }
      if (size < headerSize) return err('MALFORMED', `ISO-BMFF: box ${type} size ${size} < header`, i);
      return err('TRUNCATED', `ISO-BMFF: box ${type} overruns ${parentPath || 'file'}`, i);
    }
    const path = parentPath ? `${parentPath}/${type}` : type;
    const node: BoxNode = { type, offset: i, size, headerSize, path, children: [],
      ...(size32 === 0 ? { sizeZero: true } : {}) };
    const payloadStart = i + headerSize;
    const payloadEnd = i + size;
    if (depth < MAX_DEPTH && CONTAINERS.has(type)) {
      const kids = walk(b, payloadStart, payloadEnd, depth + 1, path, st);
      if (!kids.ok) return kids;
      node.children = kids.value;
    } else if (depth < MAX_DEPTH && FULL_CONTAINERS.has(type)) {
      if (payloadEnd - payloadStart < 4) return err('TRUNCATED', `ISO-BMFF: ${type} missing version/flags`, i);
      const kids = walk(b, payloadStart + 4, payloadEnd, depth + 1, path, st);
      if (!kids.ok) return kids;
      node.children = kids.value;
    } else if (depth < MAX_DEPTH && type === 'dref') {
      // fullbox + entry_count, then url/urn child boxes. 以前不走
      // 进去，url 里的路径字符串就这么藏着，没 finding 还不删。
      if (payloadEnd - payloadStart < 8) return err('TRUNCATED', 'ISO-BMFF: dref truncated', i);
      const kids = walk(b, payloadStart + 8, payloadEnd, depth + 1, path, st);
      if (!kids.ok) return kids;
      node.children = kids.value;
    } else if (depth < MAX_DEPTH && type === 'iinf') {
      // FullBox + entry_count (u16 in v0, u32 otherwise), then infe children.
      if (payloadEnd - payloadStart < 6) return err('TRUNCATED', 'ISO-BMFF: iinf truncated', i);
      const version = b[payloadStart]!;
      const kidsStart = payloadStart + 4 + (version === 0 ? 2 : 4);
      if (kidsStart > payloadEnd) return err('TRUNCATED', 'ISO-BMFF: iinf entry_count truncated', i);
      const kids = walk(b, kidsStart, payloadEnd, depth + 1, path, st);
      if (!kids.ok) return kids;
      node.children = kids.value;
    } else if ((CONTAINERS.has(type) || FULL_CONTAINERS.has(type) || type === 'iinf') && depth >= MAX_DEPTH) {
      // Unwalked children are an unproven carrier, not a free pass:
      // audit reports it and scrub zeroes the payload.
      node.depthLimited = true;
      st.warnings.push(`ISO-BMFF: depth limit at ${path}; children not walked`);
    }
    nodes.push(node);
    if (depth === 0) st.seenTop.add(type);
    i += size;
  }
  return ok(nodes);
}

export function walkBoxes(b: Uint8Array): Result<{ roots: BoxNode[]; warnings: string[] }> {
  const st: WalkState = { count: 0, warnings: [], seenTop: new Set() };
  const r = walk(b, 0, b.byteLength, 0, '', st);
  if (!r.ok) return r;
  return ok({ roots: r.value, warnings: st.warnings });
}

export function* flatten(nodes: BoxNode[]): Generator<BoxNode> {
  for (const n of nodes) { yield n; yield* flatten(n.children); }
}

/** Major brand from ftyp, or null if this is not an ISO-BMFF file at all. */
export function isobmffBrand(b: Uint8Array): string | null {
  if (b.byteLength < 12 || fourcc(b, 4) !== 'ftyp') return null;
  return fourcc(b, 8);
}

/** All ftyp brands (major first, then compatible), bounded. The box
 *  size is honoured but never trusted past the buffer or 64 bytes of
 *  brands — a longer brand list is a carrier, not compatibility. */
export function isobmffBrands(b: Uint8Array): string[] {
  if (b.byteLength < 12 || fourcc(b, 4) !== 'ftyp') return [];
  const declared = u32be(b, 0);
  const boxEnd = declared >= 8 ? Math.min(b.byteLength, declared) : b.byteLength;
  const brands: string[] = [];
  // payload: major(4) minor(4) compatible(4 each)
  for (let o = 8; o + 4 <= Math.min(boxEnd, 8 + 64); o += 4) {
    if (o === 12) continue; // minor version, not a brand
    brands.push(fourcc(b, o));
  }
  return brands;
}

/**
 * HEIC vs AVIF from ftyp brands, or null for non-HEIF ISO-BMFF
 * (mp4/mov/...). Major brand decides when it names a codec; for the
 * codec-neutral mif1/mif2/msf1/miaf majors the compatible brands
 * decide, and a file claiming both codecs falls back to 'heic' here
 * (parseIsobmff re-checks against the actual image item type).
 */
export function isobmffFormat(b: Uint8Array): 'heic' | 'avif' | null {
  const brands = isobmffBrands(b);
  const major = brands[0];
  if (!major) return null;
  if (AVIF_BRANDS.has(major)) return 'avif';
  if (HEIC_BRANDS.has(major)) return 'heic';
  if (!GENERIC_HEIF_BRANDS.has(major)) return null;
  const compat = brands.slice(1);
  const avif = compat.some((x) => AVIF_BRANDS.has(x));
  const heic = compat.some((x) => HEIC_BRANDS.has(x));
  if (avif && !heic) return 'avif';
  return 'heic';
}

// ---- item location (iinf/infe + iloc) -------------------------------------

export interface ItemExtent { offset: number; length: number; source?: 'file' | 'idat' }
export interface HeifItem {
  id: number; type: string; extents: ItemExtent[]; contentType?: string;
  /** iloc data_reference_index/construction_method point outside this file. */
  external?: boolean;
  /** infe item_name (free text, often a filename) + where its bytes live. */
  itemName?: string; nameOffset?: number; nameLength?: number;
  /** infe content_type bytes (free text; scrubbed for non-image items). */
  contentTypeOffset?: number; contentTypeLength?: number;
  /** Unparsed tail bytes inside the infe box. */
  tailOffset?: number; tailLength?: number;
  /** Referenced as a thumbnail via iref/thmb (from_item_ID). */
  thumbnail?: boolean;
}

interface InfeInfo {
  id: number; type: string; contentType?: string;
  itemName?: string; nameOffset?: number; nameLength?: number;
  contentTypeOffset?: number; contentTypeLength?: number;
  tailOffset?: number; tailLength?: number;
}
const capStr = (b: Uint8Array): string => LATIN1.decode(b.subarray(0, 512));
function parseInfe(b: Uint8Array, n: BoxNode): InfeInfo | null {
  const p = boxPayload(b, n);
  const base = n.offset + n.headerSize;
  if (p.byteLength < 4) return null;
  const version = p[0]!;
  if (version >= 2) {
    if (p.byteLength < 12) return null;
    const id = version === 2 ? u16be(p, 4) : u32be(p, 4);
    const typeOff = version === 2 ? 8 : 10;
    if (p.byteLength < typeOff + 4) return null;
    const type = fourcc(p, typeOff);
    // item_name\0 follows the type for every item, not just mime.
    const rest = p.subarray(typeOff + 4);
    const nameEnd = rest.indexOf(0);
    if (nameEnd < 0) {
      // No terminator: the whole rest is an unparsed carrier.
      return { id, type, tailOffset: base + typeOff + 4, tailLength: rest.byteLength };
    }
    const name: Partial<InfeInfo> = nameEnd > 0 ? {
      itemName: capStr(rest.subarray(0, nameEnd)),
      nameOffset: base + typeOff + 4,
      nameLength: nameEnd,
    } : {};
    let cursor = nameEnd + 1;
    let contentType: Partial<InfeInfo> = {};
    if (type === 'mime' || type === 'uri ') {
      const ct = rest.subarray(cursor);
      const ctEnd = ct.indexOf(0);
      const ctBytes = ctEnd >= 0 ? ct.subarray(0, ctEnd) : ct;
      if (ctBytes.byteLength > 0 && !ctBytes.every((x) => x === 0)) {
        contentType = { contentType: capStr(ctBytes),
          contentTypeOffset: base + typeOff + 4 + cursor,
          contentTypeLength: ctBytes.byteLength };
      }
      cursor += (ctEnd >= 0 ? ctEnd + 1 : ct.byteLength);
      // mime may carry one more string (content_encoding): it is free
      // text too, so everything from here is tail (reported + zeroed).
      void 0;
    }
    const tail = cursor < rest.byteLength
      ? { tailOffset: base + typeOff + 4 + cursor, tailLength: rest.byteLength - cursor }
      : {};
    return { id, type, ...name, ...contentType, ...tail };
  }
  // v0/v1: item_ID u16, protection u16, item_name\0 content_type\0
  // [content_encoding\0]
  if (p.byteLength < 8) return null;
  const rest = p.subarray(8);
  const nameEnd = rest.indexOf(0);
  if (nameEnd < 0) return null;
  const ct = rest.subarray(nameEnd + 1);
  const ctEnd = ct.indexOf(0);
  const ctBytes = ctEnd >= 0 ? ct.subarray(0, ctEnd) : ct;
  const contentType = capStr(ctBytes);
  const type = contentType === 'application/rdf+xml' ? 'mime'
    : contentType.startsWith('image/') ? contentType.slice(6) : 'mime';
  // content_encoding and anything after it is tail (free text).
  const cursor = nameEnd + 1 + (ctEnd >= 0 ? ctEnd + 1 : ct.byteLength);
  return { id: u16be(p, 4), type,
    ...(ctBytes.byteLength > 0 && !ctBytes.every((x) => x === 0)
      ? { contentType, contentTypeOffset: base + 8 + nameEnd + 1,
          contentTypeLength: ctBytes.byteLength } : {}),
    ...(nameEnd > 0 ? { itemName: capStr(rest.subarray(0, nameEnd)),
      nameOffset: base + 8, nameLength: nameEnd } : {}),
    ...(cursor < rest.byteLength
      ? { tailOffset: base + 8 + cursor, tailLength: rest.byteLength - cursor } : {}) };
}

interface IlocEntry { file: ItemExtent[]; idat: ItemExtent[]; external: boolean }
interface IlocResult {
  entries: Map<number, IlocEntry>;
  tailOffset?: number; tailLength?: number;
}
const MAX_TOTAL_EXTENTS = 8192;
function parseIloc(b: Uint8Array, n: BoxNode, warnings: string[]): IlocResult {
  const out = new Map<number, IlocEntry>();
  const p = boxPayload(b, n);
  let o = 0;
  let totalExtents = 0;
  const need = (k: number): boolean => o + k <= p.byteLength;
  if (!need(6)) { warnings.push('iloc: truncated'); return { entries: out }; }
  const version = p[0]!; o += 4;
  const offsetSize = p[o]! >> 4; const lengthSize = p[o]! & 0x0f; o += 1;
  const baseOffsetSize = p[o]! >> 4; const indexSize = version === 1 || version === 2 ? p[o]! & 0x0f : 0; o += 1;
  const readInt = (size: number): number | null => {
    if (size === 0) return 0;
    if (size !== 4 && size !== 8) return null;
    if (!need(size)) return null;
    if (size === 4) { const v = u32be(p, o); o += 4; return v; }
    const hi = u32be(p, o); const lo = u32be(p, o + 4); o += 8;
    return hi > 0x1fffff ? null : hi * 2 ** 32 + lo;
  };
  let itemCount: number;
  if (version < 2) { if (!need(2)) { warnings.push('iloc: truncated'); return { entries: out }; } itemCount = u16be(p, o); o += 2; }
  else { if (!need(4)) { warnings.push('iloc: truncated'); return { entries: out }; } itemCount = u32be(p, o); o += 4; }
  if (itemCount > 4096) { warnings.push('iloc: implausible item count'); return { entries: out }; }
  for (let i = 0; i < itemCount; i++) {
    let id: number;
    if (version < 2) { if (!need(2)) break; id = u16be(p, o); o += 2; }
    else { if (!need(4)) break; id = u32be(p, o); o += 4; }
    let construction = 0;
    if (version === 1 || version === 2) { if (!need(2)) break; construction = u16be(p, o); o += 2; }
    if (!need(2)) break;
    const dref = u16be(p, o); o += 2; // data_reference_index: 0 = this file
    const baseOffset = readInt(baseOffsetSize);
    if (baseOffset === null || !need(2)) { warnings.push('iloc: bad base_offset'); break; }
    const extentCount = u16be(p, o); o += 2;
    if (extentCount > 1024) { warnings.push('iloc: implausible extent count'); break; }
    totalExtents += extentCount;
    if (totalExtents > MAX_TOTAL_EXTENTS) {
      warnings.push(`iloc: more than ${MAX_TOTAL_EXTENTS} total extents; rest ignored`);
      break;
    }
    const extents: ItemExtent[] = [];
    let bad = false;
    for (let e = 0; e < extentCount; e++) {
      if (indexSize > 0 && readInt(indexSize) === null) { bad = true; break; }
      const off = readInt(offsetSize); const len = readInt(lengthSize);
      if (off === null || len === null) { bad = true; break; }
      extents.push({ offset: baseOffset + off, length: len });
    }
    if (bad) { warnings.push(`iloc: bad extent for item ${id}`); break; }
    // Merge, never overwrite: a second iloc box (or a repeated entry)
    // must not make the first entry's extents invisible to scrub.
    const entry = out.get(id) ?? { file: [], idat: [], external: false };
    if (construction === 1 && dref === 0) {
      // Offsets are into the 'idat' box payload; resolved by caller.
      entry.idat.push(...extents.map((e) => ({ ...e, source: 'idat' as const })));
    } else if (construction !== 0 || dref !== 0) {
      // construction_method 2 (item-relative) or a non-zero dref points
      // outside plain file offsets: never parse/zero as absolute.
      entry.external = true;
    } else {
      entry.file.push(...extents.map((e) => ({ ...e, source: 'file' as const })));
    }
    out.set(id, entry);
  }
  const tail = o < p.byteLength
    ? { tailOffset: n.offset + n.headerSize + o, tailLength: p.byteLength - o }
    : {};
  return { entries: out, ...tail };
}

export function collectItems(b: Uint8Array, roots: BoxNode[], warnings: string[]): HeifItem[] {
  // Duplicate infe IDs are kept as separate items: a second infe must
  // not overwrite the first one's type and launder its extents.
  const items: HeifItem[] = [];
  const merged = new Map<number, IlocEntry>();
  let idatPayloadStart = -1;
  for (const n of flatten(roots)) {
    if (n.type === 'infe') {
      const info = parseInfe(b, n);
      if (info) items.push({ ...info, extents: [] });
    } else if (n.type === 'iloc') {
      const { entries } = parseIloc(b, n, warnings);
      for (const [id, e] of entries) {
        const cur = merged.get(id) ?? { file: [], idat: [], external: false };
        cur.file.push(...e.file); cur.idat.push(...e.idat);
        cur.external = cur.external || e.external;
        merged.set(id, cur);
      }
    } else if (n.type === 'idat' && idatPayloadStart < 0) {
      idatPayloadStart = n.offset + n.headerSize;
    }
  }
  const thumbIds = new Set<number>();
  for (const n of flatten(roots)) {
    if (n.type !== 'iref') continue;
    const version = b[n.offset + n.headerSize] ?? 0;
    for (const ref of n.children) {
      if (ref.type !== 'thmb') continue;
      const p = boxPayload(b, ref);
      if (version === 0 && p.byteLength >= 2) thumbIds.add(u16be(p, 0));
      else if (version >= 1 && p.byteLength >= 4) thumbIds.add(u32be(p, 0));
    }
  }
  for (const item of items) {
    const entry = merged.get(item.id);
    if (entry) {
      const resolved: ItemExtent[] = [...entry.file];
      for (const e of entry.idat) {
        if (idatPayloadStart >= 0) {
          resolved.push({ offset: idatPayloadStart + e.offset, length: e.length, source: 'idat' });
        } else {
          item.external = true;
          warnings.push(`HEIF item ${item.id}: idat-referenced but no idat box`);
        }
      }
      item.extents = resolved;
      if (entry.external) item.external = true;
    }
    if (thumbIds.has(item.id)) item.thumbnail = true;
  }
  return items;
}

const MAX_ITEM_ASSEMBLE = 4 * 1024 * 1024;
const itemBytes = (b: Uint8Array, item: HeifItem): Uint8Array | null => {
  // Assemble multi-extent items (capped) for content parsing: an
  // Exif item split across two extents used to report only a generic
  // "content not parsed" instead of the GPS inside it.
  if (item.extents.length === 0) return null;
  let total = 0;
  for (const e of item.extents) {
    if (e.offset < 0 || e.offset + e.length > b.byteLength) return null;
    total += e.length;
    if (total > MAX_ITEM_ASSEMBLE) return null;
  }
  if (item.extents.length === 1) {
    const e = item.extents[0]!;
    return b.subarray(e.offset, e.offset + e.length);
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const e of item.extents) {
    out.set(b.subarray(e.offset, e.offset + e.length), o);
    o += e.length;
  }
  return out;
};
const allZero = (b: Uint8Array): boolean => b.every((x) => x === 0);

// ---- audit -----------------------------------------------------------------

const UDTA_TAGS: Record<string, string> = {
  '©xyz': 'GPSPosition', '©day': 'CreateDate', '©too': 'Software',
  '©nam': 'Artist', '©cmt': 'Comment', '©cpy': 'Copyright',
  'aART': 'Artist', // album artist，以前在已知名单里却没人管它
};
const META_BOXES = new Set(['udta', 'uuid', 'Exif', 'colr', 'keys', 'ilst', 'infe', 'iloc', 'iinf', 'free', 'skip', 'idat', 'xml ', 'bxml', 'emsg', 'c2pa', 'aART', 'prft', 'url ', 'urn ']);
// Boxes with a known structural/rendering role, at any depth. Anything
// else — top-level or nested in meta/moov/ipco — is an unknown carrier:
// reported and zeroed, like free/skip. ('junk'/'wide'/'pnot' padding
// deliberately not allowlisted.)
const KNOWN_BOXES = new Set([
  'ftyp', 'styp', 'meta', 'mdat', 'moov', 'moof', 'mfra', 'sidx', 'ssix',
  'free', 'skip', 'udta', 'uuid', 'trak', 'mdia', 'minf', 'stbl', 'edts',
  'dinf', 'mvex', 'traf', 'grpl', 'strk', 'iprp', 'ipco', 'iref', 'iinf',
  'infe', 'iloc', 'hdlr', 'pitm', 'ipma', 'idat', 'keys', 'ilst', 'colr',
  'ispe', 'irot', 'imir', 'clap', 'pasp', 'pixi', 'rloc', 'auxC', 'ccst',
  'lsel', 'a1lx', 'a1op', 'oinf', 'tols', 'hvcC', 'hevC', 'av1C', 'avcC',
  'jpgC', 'pngC', 'mvhd', 'tkhd', 'mdhd', 'elst', 'vmhd', 'smhd', 'hmhd',
  'nmhd', 'dref', 'url ', 'urn ', 'stsd', 'stts', 'ctts', 'stsc', 'stsz',
  'stz2', 'stco', 'co64', 'stss', 'stsh', 'stdp', 'sdtp', 'sbgp', 'sgpd',
  'subs', 'tfhd', 'tfdt', 'trun', 'mfhd', 'trex', 'mehd', 'prft', 'emsg',
  'thmb', 'cdsc', 'auxl', 'dimg', 'prem', 'hvc1', 'hev1', 'hvt1', 'av01',
  'avc1', 'mp4a', 'mp4v', 'encv', 'enca', 'Exif', 'xml ', 'bxml', 'aART',
  'meta', 'hdlr', 'dinf', 'stbl', 'c2pa',
]);
const isUnknownBox = (n: BoxNode): boolean =>
  n.type !== 'TRAILING' && !KNOWN_BOXES.has(n.type) && !UDTA_TAGS[n.type];
// Descendants of a box scrub zeroes wholesale need no separate tag.
const ZEROED_ANCESTORS = new Set(['udta', 'uuid', 'keys', 'ilst', 'free', 'skip']);
const hasZeroedAncestor = (n: BoxNode): boolean =>
  n.path.split('/').slice(0, -1).some((part) => ZEROED_ANCESTORS.has(part));
// Item types that are the image itself (incl. derived images). Any other
// item type is metadata until proven otherwise.
const IMAGE_ITEM_TYPES = new Set([
  'hvc1', 'hev1', 'hvt1', 'av01', 'avc1', 'jpeg', 'png', 'grid', 'iovl',
  'iden', 'tmap', 'Exif', 'mime',
]);
type ItemCategory = 'exif' | 'xmp' | 'mime' | 'thumbnail' | 'unknown' | 'image';
function itemCategory(item: HeifItem): ItemCategory {
  if (item.thumbnail) return 'thumbnail';
  if (item.type === 'Exif') return 'exif';
  if (item.type === 'mime') {
    return item.contentType === 'application/rdf+xml' || item.contentType?.includes('xml')
      ? 'xmp' : 'mime';
  }
  return IMAGE_ITEM_TYPES.has(item.type) ? 'image' : 'unknown';
}
const STANDARD_CONTENT_TYPE =
  /^(application\/(rdf\+xml|xml|octet-stream)|text\/plain|image\/[a-z0-9.+-]+)$/;
/** content_type is free text: scrub it unless it is a short standard
 *  value on a plain image item. */
function contentTypeIsCarrier(item: HeifItem): boolean {
  if (!item.contentType) return false;
  if (itemCategory(item) !== 'image') return true;
  return item.contentType.length > 64 || !STANDARD_CONTENT_TYPE.test(item.contentType);
}
/** Grid derived-image payload is a fixed header (4 + 4 or 8 bytes of
 *  output dimensions); anything past it is a stash. Returns excess. */
function gridExcess(b: Uint8Array, item: HeifItem): ItemExtent[] {
  if (item.type !== 'grid') return [];
  const out: ItemExtent[] = [];
  for (const e of item.extents) {
    if (e.offset + e.length > b.byteLength || e.length < 2) continue;
    const want = 4 + ((b[e.offset + 1]! & 1) ? 8 : 4);
    if (e.length > want) out.push({ offset: e.offset + want, length: e.length - want });
  }
  return out;
}

/** Unparsed tail of a fixed-form box: bytes past the spec length.
 *  Returns the tail range, or null when the box tiles exactly. */
function fixedBoxTail(b: Uint8Array, n: BoxNode): { offset: number; length: number } | null {
  const p = boxPayload(b, n);
  const base = n.offset + n.headerSize;
  const tailFrom = (want: number): { offset: number; length: number } | null =>
    p.byteLength > want ? { offset: base + want, length: p.byteLength - want } : null;
  switch (n.type) {
    case 'ftyp': case 'styp': {
      // major(4) minor(4) compatible brands(4 each). Cap the brand list:
      // hundreds of "brands" are an encoding channel, not compatibility.
      const aligned = p.byteLength - (p.byteLength % 4);
      return tailFrom(Math.min(aligned, 64));
    }
    case 'ispe': return tailFrom(12);
    case 'irot': case 'imir': return tailFrom(1);
    case 'clap': return tailFrom(32);
    case 'pasp': return tailFrom(8);
    case 'pitm': return tailFrom(p.byteLength >= 1 && p[0] === 0 ? 6 : 8);
    case 'hdlr': return tailFrom(24); // handler name string past byte 24
    case 'colr': {
      const t = p.byteLength >= 4 ? fourcc(p, 0) : '';
      if (t === 'nclx') return tailFrom(11);
      if (t === 'nclc') return tailFrom(10);
      return null; // prof/rICC handled as ICC; unknown handled wholesale
    }
    case 'mvhd': return tailFrom(p[0] === 1 ? 112 : 100);
    case 'tkhd': return tailFrom(p[0] === 1 ? 96 : 84);
    case 'mdhd': return tailFrom(p[0] === 1 ? 36 : 24);
    case 'sidx': {
      if (p.byteLength < 12) return null;
      const version = p[0]!;
      const header = 4 + 4 + 4 + (version === 0 ? 8 : 16) + 2;
      if (p.byteLength < header + 2) return null;
      const refs = u16be(p, header);
      return tailFrom(header + 2 + refs * 12);
    }
    // Count-driven sample-table boxes: fullbox + entry_count + fixed
    // entries. Bytes past the last entry are a tail, not table data.
    case 'stts': case 'ctts': case 'stsh': return countTail(p, base, 8);
    case 'stsc': return countTail(p, base, 12);
    case 'stss': case 'stco': return countTail(p, base, 4);
    case 'co64': return countTail(p, base, 8);
    case 'elst': return countTail(p, base, p[0] === 1 ? 20 : 12);
    case 'stsz': {
      if (p.byteLength < 12) return null;
      const sampleSize = u32be(p, 4); const count = u32be(p, 8);
      return tailFrom(12 + (sampleSize === 0 ? count * 4 : 0));
    }
    case 'stz2': {
      if (p.byteLength < 12) return null;
      const fieldSize = p[7]!; const count = u32be(p, 8);
      const per = fieldSize === 4 ? 0.5 : fieldSize === 8 ? 1 : fieldSize === 16 ? 2 : 0;
      return per === 0 ? null : tailFrom(12 + Math.ceil(count * per));
    }
    case 'ipma': {
      // entry_count, then per item: ID (u16 v0 / u32 v1+),
      // association_count u8, then 1- or 2-byte property indexes
      // (flags bit 0 picks the width).
      if (p.byteLength < 8) return null;
      const wide = (p[3]! & 1) !== 0;
      let o = 8;
      const entries = u32be(p, 4);
      for (let e = 0; e < entries; e++) {
        o += p[0] === 0 ? 2 : 4;
        if (o >= p.byteLength) return null;
        const assoc = p[o]!; o += 1 + assoc * (wide ? 2 : 1);
        if (o > p.byteLength) return null;
      }
      return tailFrom(o);
    }
    case 'dref': case 'stsd': {
      // fullbox + entry_count, then child boxes. The children are
      // accounted wholesale (sample-entry interiors are codec config),
      // but bytes that do not tile as boxes are a tail.
      if (p.byteLength < 8) return null;
      let o = 8;
      while (o + 8 <= p.byteLength) {
        const size = u32be(p, o);
        if (size < 8 || o + size > p.byteLength) break;
        o += size;
      }
      return tailFrom(o);
    }
    case 'vmhd': return tailFrom(12);
    case 'smhd': return tailFrom(8);
    case 'hmhd': return tailFrom(16);
    case 'nmhd': return tailFrom(4);
    case 'mfhd': return tailFrom(8);
    case 'trex': return tailFrom(20);
    case 'mehd': return tailFrom(p[0] === 1 ? 12 : 8);
    case 'lsel': return tailFrom(2);
    case 'rloc': return tailFrom(12); // fullbox + x/y offsets
    case 'pixi': return p.byteLength >= 5 ? tailFrom(5 + p[4]!) : null;
    default: return null;
  }
}
function countTail(p: Uint8Array, base: number, entrySize: number):
    { offset: number; length: number } | null {
  if (p.byteLength < 8) return null;
  const want = 8 + u32be(p, 4) * entrySize;
  return p.byteLength > want
    ? { offset: base + want, length: p.byteLength - want } : null;
}

// FullBoxes whose 3 flag bytes are reserved and must be zero. (tkhd
// flags are meaningful, ipma bit 0 picks an index width, tfhd/trun
// flags drive their layout — those are not in this list.)
const ZERO_FLAGS_BOXES = new Set([
  'meta', 'iinf', 'infe', 'iloc', 'pitm', 'ispe', 'iref', 'hdlr',
  'mvhd', 'mdhd', 'vmhd', 'smhd', 'hmhd', 'nmhd', 'mfhd', 'trex',
  'mehd', 'elst', 'stts', 'ctts', 'stsc', 'stsz', 'stz2', 'stco',
  'co64', 'stss', 'stsh', 'dref', 'stsd',
]);
function nonzeroReservedFlags(b: Uint8Array, n: BoxNode): boolean {
  if (!ZERO_FLAGS_BOXES.has(n.type)) return false;
  const p = boxPayload(b, n);
  return p.byteLength >= 4 && (p[1] !== 0 || p[2] !== 0 || p[3] !== 0);
}

function macTimeTag(b: Uint8Array, n: BoxNode, sink: ReturnType<typeof newTagSink>): void {
  const p = boxPayload(b, n);
  if (p.byteLength < 8) return;
  const version = p[0]!;
  let secs: number;
  if (version === 1) {
    if (p.byteLength < 20) return;
    const hi = u32be(p, 4); if (hi > 0x1fffff) return;
    secs = hi * 2 ** 32 + u32be(p, 8);
  } else {
    secs = u32be(p, 4);
  }
  if (secs === 0) {
    // Creation zero but modification set is still a timestamp leak
    // (scrub zeroes both; audit used to say nothing).
    const modAt = version === 1 ? 12 : 8;
    const mod = p.byteLength >= modAt + 4 ? u32be(p, modAt) : 0;
    if (mod !== 0) {
      addTag(sink, { key: 'DateTime',
        value: `${n.type} modification ${mod} (mac epoch)`,
        offset: n.offset, length: n.size });
    }
    return;
  }
  const ms = (secs - 2082844800) * 1000;
  const iso = Number.isFinite(ms) && ms > -62135596800000 && ms < 8640000000000000
    ? new Date(ms).toISOString() : String(secs);
  addTag(sink, { key: 'DateTime', value: `${n.type} creation ${iso}`, offset: n.offset, length: n.size });
}

/** Ranges inside idat not referenced by any item extent. */
function idatLeftover(b: Uint8Array, roots: BoxNode[], items: HeifItem[]):
    Array<{ offset: number; length: number }> {
  const out: Array<{ offset: number; length: number }> = [];
  for (const n of flatten(roots)) {
    if (n.type !== 'idat') continue;
    const start = n.offset + n.headerSize; const end = n.offset + n.size;
    const used = items.flatMap((it) => it.extents)
      .filter((e) => e.source === 'idat' && e.offset >= start && e.offset < end)
      .map((e) => [e.offset, Math.min(end, e.offset + e.length)] as const)
      .sort((a, c) => a[0] - c[0]);
    let cursor = start;
    for (const [s, e] of used) {
      if (s > cursor) out.push({ offset: cursor, length: s - cursor });
      cursor = Math.max(cursor, e);
    }
    if (cursor < end) out.push({ offset: cursor, length: end - cursor });
  }
  return out.filter((r) => !allZero(b.subarray(r.offset, r.offset + r.length)));
}

/** A size-0 mdat swallows everything to EOF; bytes past the last item
 *  extent inside it are trailing payload, not image data. */
function mdatSizeZeroTrailing(b: Uint8Array, roots: BoxNode[], items: HeifItem[]):
    { offset: number; length: number } | null {
  for (const n of roots) {
    if (n.type !== 'mdat' || !n.sizeZero) continue;
    const start = n.offset + n.headerSize; const end = n.offset + n.size;
    let maxEnd = start;
    for (const item of items) {
      for (const e of item.extents) {
        if (e.source === 'file' && e.offset >= start && e.offset < end) {
          maxEnd = Math.max(maxEnd, Math.min(end, e.offset + e.length));
        }
      }
    }
    if (maxEnd > start && maxEnd < end
        && !allZero(b.subarray(maxEnd, end))) {
      return { offset: maxEnd, length: end - maxEnd };
    }
  }
  return null;
}

// ---- sample-table extents (image sequences) --------------------------------
// Still HEIF references image bytes via iloc items; sequences (msf1 /
// avis) reference them via moov/trak sample tables instead. Those
// chunk ranges are image data too — without accounting for them, the
// mdat-gap scrub would zero real frames. When the tables cannot be
// mapped exactly (fragmented moof layout, inconsistent counts), mdat
// is accounted wholesale and the audit says the gaps are unproven,
// rather than destroying data it cannot map.
interface SampleMap { extents: ItemExtent[]; unmapped: boolean }
const MAX_SAMPLE_CHUNKS = 262_144;
const MAX_SAMPLES = 1_048_576;

function collectSampleExtents(b: Uint8Array, roots: BoxNode[]): SampleMap {
  const extents: ItemExtent[] = [];
  for (const n of flatten(roots)) {
    // 以前见着 moof 就说"映射不了、mdat 整体算图片"——塞个空 moof
    // 进去，mdat 里的私货就全放行了。现在得真有 trun 带样本才算
    // fragmented；空 moof / 没样本的 traf 不影响映射。
    if (n.type !== 'trun') continue;
    const p = boxPayload(b, n);
    if (p.byteLength >= 8 && u32be(p, 4) > 0) return { extents: [], unmapped: true };
  }
  for (const trak of flatten(roots)) {
    if (trak.type !== 'trak') continue;
    let chunkOffsets: number[] | null = null;
    let sampleSizes: number[] | null = null;
    let uniformSize = 0;
    let sampleCount = -1;
    let stsc: Array<[number, number]> | null = null;
    for (const n of flatten(trak.children)) {
      const p = boxPayload(b, n);
      if (n.type === 'stco' || n.type === 'co64') {
        if (p.byteLength < 8) return { extents: [], unmapped: true };
        const count = u32be(p, 4);
        const entry = n.type === 'stco' ? 4 : 8;
        if (count > MAX_SAMPLE_CHUNKS || 8 + count * entry > p.byteLength) {
          return { extents: [], unmapped: true };
        }
        chunkOffsets = [];
        for (let k = 0; k < count; k++) {
          if (entry === 4) chunkOffsets.push(u32be(p, 8 + k * 4));
          else {
            const hi = u32be(p, 8 + k * 8);
            if (hi > 0x1fffff) return { extents: [], unmapped: true };
            chunkOffsets.push(hi * 2 ** 32 + u32be(p, 12 + k * 8));
          }
        }
      } else if (n.type === 'stsz') {
        if (p.byteLength < 12) return { extents: [], unmapped: true };
        uniformSize = u32be(p, 4); sampleCount = u32be(p, 8);
        if (sampleCount > MAX_SAMPLES) return { extents: [], unmapped: true };
        if (uniformSize === 0) {
          if (12 + sampleCount * 4 > p.byteLength) return { extents: [], unmapped: true };
          sampleSizes = [];
          for (let k = 0; k < sampleCount; k++) sampleSizes.push(u32be(p, 12 + k * 4));
        }
      } else if (n.type === 'stz2') {
        if (p.byteLength < 12) return { extents: [], unmapped: true };
        const fieldSize = p[7]!; sampleCount = u32be(p, 8);
        if (sampleCount > MAX_SAMPLES) return { extents: [], unmapped: true };
        sampleSizes = [];
        if (fieldSize === 4) {
          if (12 + Math.ceil(sampleCount / 2) > p.byteLength) return { extents: [], unmapped: true };
          for (let k = 0; k < sampleCount; k++) {
            const byte = p[12 + (k >> 1)]!;
            sampleSizes.push(k % 2 === 0 ? byte >> 4 : byte & 0x0f);
          }
        } else if (fieldSize === 8 || fieldSize === 16) {
          const entry = fieldSize / 8;
          if (12 + sampleCount * entry > p.byteLength) return { extents: [], unmapped: true };
          for (let k = 0; k < sampleCount; k++) {
            sampleSizes.push(entry === 1 ? p[12 + k]! : u16be(p, 12 + k * 2));
          }
        } else return { extents: [], unmapped: true };
      } else if (n.type === 'stsc') {
        if (p.byteLength < 8) return { extents: [], unmapped: true };
        const count = u32be(p, 4);
        if (count > MAX_SAMPLE_CHUNKS || 8 + count * 12 > p.byteLength) {
          return { extents: [], unmapped: true };
        }
        stsc = [];
        for (let k = 0; k < count; k++) {
          stsc.push([u32be(p, 8 + k * 12), u32be(p, 12 + k * 12)]);
        }
      }
    }
    if (!chunkOffsets) continue;
    if (sampleCount < 0 || !stsc || stsc.length === 0) {
      return { extents: [], unmapped: true };
    }
    // Walk chunks in order, consuming samples per the stsc runs.
    let sampleIdx = 0;
    let run = 0;
    for (let chunk = 1; chunk <= chunkOffsets.length; chunk++) {
      while (run + 1 < stsc.length && stsc[run + 1]![0] <= chunk) run++;
      if (stsc[run]![0] > chunk) return { extents: [], unmapped: true };
      const perChunk = stsc[run]![1];
      let chunkBytes = 0;
      for (let s = 0; s < perChunk; s++) {
        if (sampleIdx >= sampleCount) return { extents: [], unmapped: true };
        chunkBytes += sampleSizes ? sampleSizes[sampleIdx]! : uniformSize;
        sampleIdx++;
      }
      if (chunkBytes > 0) {
        extents.push({ offset: chunkOffsets[chunk - 1]!, length: chunkBytes });
      }
    }
    if (sampleIdx !== sampleCount) return { extents: [], unmapped: true };
  }
  return { extents, unmapped: false };
}

// ---- byte coverage ----------------------------------------------------------

function heicCoverageIntervals(
  b: Uint8Array, roots: BoxNode[], items: HeifItem[], samples: SampleMap,
): CoverageInterval[] {
  const intervals: CoverageInterval[] = [];
  const visit = (n: BoxNode, depth: number, inZeroed = false): void => {
    const priority = depth + 1;
    if (n.type === 'TRAILING') {
      intervals.push({ offset: n.offset, length: n.size, classification: 'trailing', priority });
      return;
    }
    intervals.push({ offset: n.offset, length: boxHeaderLen(n), classification: 'structural', priority });
    const payloadAt = n.offset + boxHeaderLen(n);
    const payloadLen = n.size - boxHeaderLen(n);
    if (n.type === 'mdat' || n.type === 'idat') {
      // Payload is accounted only where an item/sample extent points
      // into it; the gaps are exactly what coverage exists to catch.
      // (Unmappable sample layout: account mdat wholesale, warned.)
      if (n.type === 'mdat' && samples.unmapped) {
        intervals.push({ offset: payloadAt, length: payloadLen, classification: 'image', priority });
      }
    } else if (n.depthLimited || isUnknownBox(n) || inZeroed || UDTA_TAGS[n.type]) {
      intervals.push({ offset: payloadAt, length: payloadLen, classification: 'metadata', priority });
    } else if (n.type === 'colr') {
      const t = payloadLen >= 4 ? fourcc(b, payloadAt) : '';
      intervals.push({ offset: payloadAt, length: payloadLen,
        classification: t === 'nclx' || t === 'nclc' ? 'structural' : 'metadata', priority });
    } else if (META_BOXES.has(n.type)) {
      intervals.push({ offset: payloadAt, length: payloadLen, classification: 'metadata', priority });
    } else {
      // Containers land here too: children outrank this claim, so the
      // version/flags and entry-count bytes stay structural.
      intervals.push({ offset: payloadAt, length: payloadLen, classification: 'structural', priority });
    }
    const tail = fixedBoxTail(b, n);
    if (tail) {
      intervals.push({ offset: tail.offset, length: tail.length, classification: 'metadata', priority: priority + 4 });
    }
    const childZeroed = inZeroed || ZEROED_ANCESTORS.has(n.type);
    for (const child of n.children) visit(child, depth + 1, childZeroed);
  };
  for (const root of roots) visit(root, 0);
  for (const item of items) {
    const cls = itemCategory(item) === 'image' ? 'image' : 'metadata';
    for (const e of item.extents) {
      intervals.push({ offset: e.offset, length: e.length, classification: cls, priority: 20 });
    }
    for (const excess of gridExcess(b, item)) {
      intervals.push({ offset: excess.offset, length: excess.length, classification: 'metadata', priority: 21 });
    }
  }
  for (const e of samples.extents) {
    intervals.push({ offset: e.offset, length: e.length, classification: 'image', priority: 20 });
  }
  return intervals;
}


// ---- provenance carriers (C2PA / AI) --------------------------------------
// Dedicated carriers Mode A keeps by default (user's call to strip):
// the C2PA uuid box, a 'c2pa' box, an unknown box whose payload is a
// manifest, and a mime/unknown item carrying one. XMP/Exif-embedded
// provenance is reported but rides out with its packet.

const uuidHex = (b: Uint8Array, n: BoxNode): string =>
  [...b.subarray(n.offset + 8, n.offset + 24)]
    .map((x) => x.toString(16).padStart(2, '0')).join('');

function boxProvenance(b: Uint8Array, n: BoxNode): ProvenanceHit[] {
  const payload = boxPayload(b, n);
  if (allZero(payload)) return [];
  // 只认专用载体 + 真 JUMBF 结构。未知 box / 普通 uuid 里写
  // c2pa 字样就是未知 carrier，报未知、scrub 删，不蹭保留。
  if (n.type === 'c2pa') return scanProvenance(payload, { dedicated: true });
  if (n.type === 'uuid' && uuidHex(b, n) === C2PA_UUID) {
    return scanProvenance(payload, { dedicated: true });
  }
  return [];
}

function itemProvenance(b: Uint8Array, item: HeifItem): ProvenanceHit[] {
  const cat = itemCategory(item);
  if (cat !== 'mime' && cat !== 'unknown') return [];
  const data = itemBytes(b, item);
  if (!data || allZero(data)) return [];
  // content_type 写个 c2pa 不算数，数据得是真 JUMBF 才保留
  const dedicated = item.type === 'c2pa'
    || (item.contentType?.toLowerCase().includes('c2pa') ?? false);
  return dedicated ? scanProvenance(data, { dedicated: true }) : [];
}

// iloc 异常时 scrub 不能把图像一起清零：metadata extent 跟图片
// extent / 结构 box 重叠的部分要留着（并报出来），只清不重叠的。
interface Range { offset: number; length: number; itemId?: number }
const WHOLESALE_ZERO = new Set([
  'udta', 'uuid', 'keys', 'ilst', 'free', 'skip', 'xml ', 'bxml',
  'c2pa', 'emsg', 'aART', 'prft', 'Exif', 'url ', 'urn ', 'colr',
]);
function protectedRanges(b: Uint8Array, roots: BoxNode[], items: HeifItem[],
                         samples: SampleMap): Range[] {
  const out: Range[] = [];
  for (const n of flatten(roots)) {
    if (n.type === 'TRAILING') continue;
    out.push({ offset: n.offset, length: boxHeaderLen(n) });
    // 叶子结构 box 的 payload 也护着（ispe/hvcC/mvhd 这些）；
    // mdat/idat 不护，item 数据本来就住那儿。
    if (n.children.length === 0 && n.type !== 'mdat' && n.type !== 'idat'
        && !WHOLESALE_ZERO.has(n.type) && !UDTA_TAGS[n.type] && !isUnknownBox(n)) {
      out.push({ offset: n.offset + n.headerSize, length: n.size - n.headerSize });
    }
  }
  for (const item of items) {
    if (itemCategory(item) === 'image') {
      out.push(...item.extents.map((e) => ({ ...e, itemId: item.id })));
    }
  }
  out.push(...samples.extents);
  void b;
  return out;
}
const overlaps = (a: Range, c: Range): boolean =>
  a.offset < c.offset + c.length && c.offset < a.offset + a.length;
/** 把 r 里跟 protected 重叠的部分挖掉，返回剩下的段 */
function subtractProtected(r: Range, prot: Range[]): Range[] {
  let parts: Range[] = [r];
  for (const p of prot) {
    const next: Range[] = [];
    for (const part of parts) {
      if (!overlaps(part, p)) { next.push(part); continue; }
      if (p.offset > part.offset) {
        next.push({ offset: part.offset, length: p.offset - part.offset });
      }
      const pEnd = p.offset + p.length;
      const partEnd = part.offset + part.length;
      if (pEnd < partEnd) next.push({ offset: pEnd, length: partEnd - pEnd });
    }
    parts = next;
    if (parts.length === 0) break;
  }
  return parts.filter((x) => x.length > 0);
}

/** auxC payload: fullbox + aux_type (NUL-terminated URN) + subtype.
 *  The type string is free text in a box scrub used to protect
 *  wholesale, so anything could ride there. A real aux type is a
 *  short URN (alpha/depth/gain-map identifiers); anything else is
 *  a carrier. Returns the offending text, or null when it is a URN. */
function auxcCarrierText(b: Uint8Array, n: BoxNode): string | null {
  const payload = boxPayload(b, n);
  if (payload.byteLength <= 4 || allZero(payload)) return null;
  const body = payload.subarray(4);
  const nul = body.indexOf(0);
  const typeBytes = nul >= 0 ? body.subarray(0, nul) : body;
  const type = [...typeBytes].map((c) => String.fromCharCode(c)).join('');
  if (nul > 0 && /^urn:[A-Za-z0-9][A-Za-z0-9:._-]{0,127}$/.test(type)) {
    return null;
  }
  return bytesPreview(body, 100);
}

export function parseIsobmff(b: Uint8Array): Result<ParsedMedia> {
  const brand = isobmffBrand(b);
  if (!brand) return err('MALFORMED', 'ISO-BMFF: missing ftyp box');
  const walked = walkBoxes(b);
  if (!walked.ok) return walked;
  const { roots } = walked.value;
  const warnings: string[] = [...walked.value.warnings];
  const segments: Segment[] = [];
  const sink = newTagSink();
  const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];
  let upper: ParsedMedia['pixelUpperBound'];
  const items = collectItems(b, roots, warnings);
  const samples = collectSampleExtents(b, roots);
  // 顶层第一个 meta 是正主；嵌套的/第二个 meta 是 carrier
  const legitMeta = roots.find((n) => n.type === 'meta');

  for (const n of flatten(roots)) {
    const unknown = isUnknownBox(n);
    const classification: Segment['classification'] =
      n.type === 'TRAILING' ? 'trailing'
      : n.type === 'mdat' ? 'image'
      : META_BOXES.has(n.type) || unknown || n.depthLimited
        || (n.type === 'meta' && n !== legitMeta) ? 'metadata'
      : 'structural';
    segments.push({
      offset: n.offset, length: n.size, kind: n.type, label: n.path, classification,
      preview: bytesPreview(boxPayload(b, n)),
      ...(boxProvenance(b, n).length > 0 ? { provenance: true } : {}),
    });
    const payload = boxPayload(b, n);
    const tail = fixedBoxTail(b, n);
    if (tail && !allZero(b.subarray(tail.offset, tail.offset + tail.length))
        && !hasZeroedAncestor(n)) {
      addTag(sink, { key: `UnknownBox${n.type}`,
        value: `oversized ${n.type} tail: ${bytesPreview(b.subarray(tail.offset, tail.offset + tail.length), 80)}`,
        offset: tail.offset, length: tail.length });
    }
    if (nonzeroReservedFlags(b, n) && !hasZeroedAncestor(n)) {
      addTag(sink, { key: 'ReservedBytesBox',
        value: `${n.type} reserved flag bytes ${bytesPreview(payload.subarray(1, 4))}`,
        offset: n.offset + n.headerSize + 1, length: 3 });
    }
    if (n.type === 'TRAILING') {
      if (!allZero(b.subarray(n.offset, n.offset + n.size))) {
        extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: n.offset, length: n.size,
          key: 'TrailingBytes', preview: bytesPreview(b.subarray(n.offset, n.offset + n.size)),
          remediation: 'Truncate trailing bytes (either mode)' });
      }
    } else if ((unknown || n.depthLimited) && !hasZeroedAncestor(n)) {
      if (!allZero(payload)) {
        const hits = boxProvenance(b, n);
        if (hits.length > 0) {
          for (const hit of hits) {
            addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: n.offset, length: n.size });
          }
        } else {
          addTag(sink, { key: `UnknownBox${n.type}`, value: bytesPreview(payload, 120), offset: n.offset, length: n.size });
        }
      }
    } else if (n.type === 'c2pa' && !allZero(payload)) {
      const hits = boxProvenance(b, n);
      if (hits.length === 0) {
        addTag(sink, { key: 'UnknownBoxc2pa',
          value: `c2pa box without valid JUMBF manifest: ${bytesPreview(payload, 100)}`,
          offset: n.offset, length: n.size });
      }
      for (const hit of hits) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: n.offset, length: n.size });
      }
    } else if (n.type === 'ftyp' || n.type === 'styp') {
      const brands: string[] = [];
      for (let o = 0; o + 4 <= Math.min(payload.byteLength, 64); o += 4) brands.push(fourcc(payload, o));
      addTag(sink, { key: 'Brand', value: brands.join(','), offset: n.offset, length: n.size });
    } else if (n.type === 'ispe') {
      if (payload.byteLength >= 12) {
        // Several ispe boxes can exist (thumbnail, tiles, primary).
        // Keep the largest area: Mode B checks declared size before
        // decoding, and a small thumbnail ispe must not understate it.
        const w = u32be(payload, 4); const h = u32be(payload, 8);
        if (!dimensions || w * h > dimensions.width * dimensions.height) {
          dimensions = { width: w, height: h };
        }
        upper = maxDims(upper, w, h);
      }
    } else if (n.type === 'colr') {
      const colourType = payload.byteLength >= 4 ? fourcc(payload, 0) : '';
      if (colourType === 'prof' || colourType === 'rICC') {
        if (isIccProfile(payload.subarray(4))) {
          addTag(sink, { key: 'ICCProfile', value: `${colourType} ${payload.byteLength - 4} bytes`, offset: n.offset, length: n.size });
        } else if (!allZero(payload)) {
          addTag(sink, { key: 'UnknownBoxcolr',
            value: `fake/invalid ICC in colr (${payload.byteLength - 4} bytes)`,
            offset: n.offset, length: n.size });
        }
      } else if (colourType !== 'nclx' && colourType !== 'nclc' && !allZero(payload)) {
        addTag(sink, { key: `UnknownBoxcolr-${colourType}`, value: bytesPreview(payload, 120), offset: n.offset, length: n.size });
      }
    } else if (n.type === 'meta' && n !== legitMeta && !hasZeroedAncestor(n)) {
      // 嵌套/重复 meta：以前在已知名单里，里面塞啥都没 finding。
      // 正主 meta 的孩子照常处理，这个整体当 carrier。
      if (!allZero(payload)) {
        addTag(sink, { key: 'UnknownBoxmeta',
          value: `nested/duplicate meta box: ${bytesPreview(payload, 120)}`,
          offset: n.offset, length: n.size });
      }
    } else if (n.type === 'Exif' && !allZero(payload)) {
      // meta 里的 Exif box（不是 item）：以前分类 metadata 却没
      // finding、scrub 也不清，GPS 就这么留着。
      const r = parseExif(payload, n.offset + n.headerSize);
      addTags(sink, r.tags); warnings.push(...r.warnings);
      for (const hit of scanProvenance(payload)) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: n.offset, length: n.size });
      }
      if (r.tags.length === 0) {
        addTag(sink, { key: 'MakerNote', value: `Exif box: ${bytesPreview(payload, 80)}`, offset: n.offset, length: n.size });
      }
    } else if (n.type === 'prft' && !allZero(payload)) {
      // producer reference time：NTP 时间戳，以前没人管
      addTag(sink, { key: 'CreateDate',
        value: `prft reference time: ${bytesPreview(payload, 60)}`,
        offset: n.offset, length: n.size });
    } else if ((n.type === 'url ' || n.type === 'urn ') && payload.byteLength > 4
        && !allZero(payload.subarray(4))) {
      // data entry 的 location 字符串（路径/URL 都可能）
      addTag(sink, { key: 'DataEntryUrl',
        value: bytesPreview(payload.subarray(4), 160),
        offset: n.offset, length: n.size });
    } else if (n.type === 'clap' && payload.byteLength >= 16) {
      const dw = u32be(payload, 4); const dh = u32be(payload, 12);
      if (dw > 0 && dh > 0) {
        upper = maxDims(upper, Math.ceil(u32be(payload, 0) / dw),
          Math.ceil(u32be(payload, 8) / dh));
      }
    } else if (n.type === 'stsd' && payload.byteLength >= 8) {
      // sample entry 里的 width/height 也是尺寸声明
      let o = 8;
      while (o + 36 <= payload.byteLength) {
        const size = u32be(payload, o);
        if (size < 8 || o + size > payload.byteLength) break;
        const t = fourcc(payload, o + 4);
        if (['hvc1', 'hev1', 'hvt1', 'av01', 'avc1', 'mp4v'].includes(t)) {
          upper = maxDims(upper, u16be(payload, o + 32), u16be(payload, o + 34));
        }
        o += size;
      }
    } else if (n.type === 'auxC') {
      const carrier = auxcCarrierText(b, n);
      if (carrier !== null) {
        addTag(sink, { key: 'UnknownBoxauxC',
          value: `aux_type is not a URN: ${carrier}`,
          offset: n.offset, length: n.size });
      }
    } else if (n.type === 'emsg') {
      // Event message boxes carry free text (scheme/value strings).
      if (!allZero(payload)) {
        addTag(sink, { key: 'UnknownBoxemsg', value: bytesPreview(payload, 120), offset: n.offset, length: n.size });
      }
    } else if (n.type === 'keys' || n.type === 'ilst') {
      if (!allZero(payload)) {
        addTag(sink, { key: n.type === 'keys' ? 'KeysBox' : 'IlstBox',
          value: bytesPreview(payload, 120), offset: n.offset, length: n.size });
      }
    } else if (n.type === 'irot' || n.type === 'imir') {
      // irot: 6 reserved bits + 2 rotation bits. imir: 7 reserved
      // bits + 1 axis bit. Reserved bits set is a stash byte.
      const reservedMask = n.type === 'irot' ? 0xfc : 0xfe;
      if (payload.byteLength >= 1 && (payload[0]! & reservedMask) !== 0) {
        addTag(sink, { key: 'ReservedBytesBox',
          value: `${n.type} reserved bits 0x${(payload[0]! & reservedMask).toString(16)}`,
          offset: n.offset + n.headerSize, length: 1 });
      }
      if (n.type === 'irot' && payload.byteLength >= 1) addTag(sink, { key: 'Rotation', value: `${(payload[0]! & 0x03) * 90}deg`, offset: n.offset, length: n.size });
    } else if (n.type === 'mvhd' || n.type === 'tkhd' || n.type === 'mdhd') {
      macTimeTag(b, n, sink);
      if (n.type === 'tkhd' && payload.byteLength >= 8) {
        // tkhd 尾巴 width/height 是 16.16 定点，ispe 写小了它可不小
        const w = u32be(payload, payload.byteLength - 8) / 65536;
        const h = u32be(payload, payload.byteLength - 4) / 65536;
        upper = maxDims(upper, Math.ceil(w), Math.ceil(h));
      }
    } else if (n.type === 'uuid') {
      const uuid = uuidHex(b, n);
      const hits = boxProvenance(b, n);
      if (uuid === XMP_UUID && !allZero(payload)) {
        addTag(sink, { key: 'XMP', value: bytesPreview(payload, 200), offset: n.offset, length: n.size });
        addTags(sink, xmpTags(payload, n.offset, n.size));
      } else if (hits.length > 0) {
        for (const hit of hits) {
          addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: n.offset, length: n.size });
        }
      } else if (!allZero(payload)) {
        addTag(sink, { key: 'MakerNote', value: `uuid ${uuid}`, offset: n.offset, length: n.size });
      }
    } else if ((n.type === 'free' || n.type === 'skip') && !allZero(payload)) {
      addTag(sink, { key: 'FreeBox', value: bytesPreview(payload, 120), offset: n.offset, length: n.size });
    } else if (n.type === 'iloc') {
      const { tailOffset, tailLength } = parseIloc(b, n, []);
      if (tailOffset !== undefined && tailLength
          && !allZero(b.subarray(tailOffset, tailOffset + tailLength))) {
        addTag(sink, { key: 'UnknownBoxiloc',
          value: bytesPreview(b.subarray(tailOffset, tailOffset + tailLength), 120),
          offset: tailOffset, length: tailLength });
      }
    } else if ((n.type === 'xml ' || n.type === 'bxml') && !allZero(payload)) {
      // meta/xml carries an XMP packet; bxml is its binary form. Both
      // were segment-classified metadata but produced no finding.
      addTag(sink, { key: n.type === 'xml ' ? 'XMP' : 'XMLPacket',
        value: bytesPreview(payload, 200), offset: n.offset, length: n.size });
      if (n.type === 'xml ') addTags(sink, xmpTags(payload, n.offset, n.size));
    } else if (UDTA_TAGS[n.type]) {
      // ©xyz text is prefixed with u16 length + u16 language; leaving
      // them in pollutes the coordinate value with stray bytes/digits.
      const declared = payload.byteLength >= 2 ? (payload[0]! << 8) | payload[1]! : 0;
      const body = n.type === '©xyz' && payload.byteLength >= 4
        && declared > 0 && declared <= payload.byteLength - 4
        ? payload.subarray(4, 4 + declared) : payload;
      const text = bytesPreview(body, 200);
      if (text.replace(/\./g, '').trim()) {
        addTag(sink, { key: UDTA_TAGS[n.type]!, value: text, offset: n.offset, length: n.size });
      }
    }
  }

  for (const r of idatLeftover(b, roots, items)) {
    addTag(sink, { key: 'UnknownBoxidat', value: bytesPreview(b.subarray(r.offset, r.offset + r.length), 120),
      offset: r.offset, length: r.length });
  }
  const mdatTrailing = mdatSizeZeroTrailing(b, roots, items);
  if (mdatTrailing) {
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', ...mdatTrailing,
      key: 'TrailingBytes',
      preview: bytesPreview(b.subarray(mdatTrailing.offset, mdatTrailing.offset + mdatTrailing.length)),
      remediation: 'Truncate trailing bytes (either mode)' });
  }

  // Items: Exif/XMP/text/thumbnail payloads live in mdat/idat via iloc.
  const prot = protectedRanges(b, roots, items, samples);
  const mdatIdat: Range[] = [];
  for (const n of flatten(roots)) {
    if (n.type === 'mdat' || n.type === 'idat') {
      mdatIdat.push({ offset: n.offset + n.headerSize, length: n.size - n.headerSize });
    }
  }
  for (const item of items) {
    const cat = itemCategory(item);
    // grid/iovl 的输出尺寸写在 item 数据里，ispe 可以写得比它小
    if (item.type === 'grid' || item.type === 'iovl') {
      const d = itemBytes(b, item);
      if (d && d.byteLength >= 8) {
        const wide = (d[1]! & 1) !== 0;
        const at = item.type === 'grid' ? 4 : 10;
        const need = at + (wide ? 8 : 4);
        if (d.byteLength >= need) {
          const w = wide ? u32be(d, at) : u16be(d, at);
          const h = wide ? u32be(d, at + 4) : u16be(d, at + 2);
          upper = maxDims(upper, w, h);
          if (!dimensions) dimensions = { width: w, height: h };
        }
      }
    }
    // iloc extent 跑到 mdat/idat 外面、或跟图片/结构重叠：异常。
    // scrub 只清不重叠的部分，这里先报出来，免得清完还报 clean。
    for (const e of item.extents) {
      if (e.length === 0) continue;
      const inside = mdatIdat.some((r) =>
        e.offset >= r.offset && e.offset + e.length <= r.offset + r.length);
      const hitsProt = cat !== 'image'
        && prot.some((r) => r.itemId !== item.id && overlaps(e, r));
      if (!inside || hitsProt) {
        addTag(sink, { key: `UnknownBoxitem-${item.type}`,
          value: `${item.type} item ${item.id} extent @${e.offset}+${e.length} `
            + (!inside ? 'outside mdat/idat' : 'overlaps image/structural data'),
          ...clampRange(b.byteLength, e.offset, e.length) });
        break;
      }
    }
    if (item.itemName) {
      addTag(sink, { key: 'ItemName', value: item.itemName,
        offset: item.nameOffset ?? 0, length: item.nameLength ?? item.itemName.length });
    }
    if (contentTypeIsCarrier(item)) {
      addTag(sink, { key: 'ContentType', value: item.contentType!,
        offset: item.contentTypeOffset ?? 0, length: item.contentTypeLength ?? 0 });
    }
    if (item.tailOffset !== undefined && item.tailLength
        && !allZero(b.subarray(item.tailOffset, item.tailOffset + item.tailLength))) {
      addTag(sink, { key: 'UnknownBoxinfe',
        value: bytesPreview(b.subarray(item.tailOffset, item.tailOffset + item.tailLength), 120),
        offset: item.tailOffset, length: item.tailLength });
    }
    for (const excess of gridExcess(b, item)) {
      if (!allZero(b.subarray(excess.offset, excess.offset + excess.length))) {
        addTag(sink, { key: 'UnknownBoxitem-grid',
          value: bytesPreview(b.subarray(excess.offset, excess.offset + excess.length), 120),
          offset: excess.offset, length: excess.length });
      }
    }
    if (item.external) {
      warnings.push(`HEIF ${item.type} item ${item.id}: externally/idat-referenced; content not parsed`);
      // Unverifiable content must not audit as clean.
      if (cat !== 'image') {
        addTag(sink, { key: `UnknownBoxitem-${item.type}`,
          value: `${item.type} item ${item.id} (external reference, not verified)`,
          offset: 0, length: 0 });
      }
      continue;
    }
    const data = itemBytes(b, item);
    const first = item.extents[0];
    // No extents at all = no payload in this file (infe fields are
    // reported/scrubbed separately); vacuous truth is correct here.
    const extentZero = item.extents.every((e) =>
      e.offset + e.length <= b.byteLength && allZero(b.subarray(e.offset, e.offset + e.length)));
    // Dedicated provenance item (C2PA/AI in a mime/unknown item):
    // reported under its own rule, not as a generic unknown carrier.
    const provHits = extentZero ? [] : itemProvenance(b, item);
    if (provHits.length > 0) {
      const at = first ? clampRange(b.byteLength, first.offset, first.length) : { offset: 0, length: 0 };
      for (const hit of provHits) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), ...at });
      }
    }
    if (cat !== 'image' && !extentZero && provHits.length === 0) {
      const at = first ? clampRange(b.byteLength, first.offset, first.length) : { offset: 0, length: 0 };
      if (cat === 'thumbnail') {
        addTag(sink, { key: 'ThumbnailItem', value: `${item.type} item ${item.id}`, ...at });
      } else if (cat === 'mime') {
        addTag(sink, { key: 'MimeItem', value: `${item.contentType ?? 'unknown type'}${data ? `: ${bytesPreview(data, 120)}` : ''}`, ...at });
      } else if (cat === 'unknown') {
        addTag(sink, { key: `UnknownBoxitem-${item.type}`, value: data ? bytesPreview(data, 120) : `item ${item.id}`, ...at });
      } else if (!data) {
        addTag(sink, { key: cat === 'xmp' ? 'XMP' : 'MakerNote', value: `${item.type} item ${item.id} (content not parsed)`, ...at });
      }
    }
    if (!data || !first) {
      if (cat !== 'image') {
        warnings.push(`HEIF ${item.type} item ${item.id}: extents missing/multi-part/out-of-bounds; content not parsed`);
      }
      continue;
    }
    if (allZero(data)) {
      warnings.push(`HEIF ${item.type} item ${item.id}: payload empty/zeroed`);
      continue;
    }
    if (cat === 'exif') {
      if (data.byteLength < 4) {
        warnings.push('HEIF Exif item too short');
        addTag(sink, { key: 'MakerNote', value: bytesPreview(data, 80), offset: first.offset, length: first.length });
        continue;
      }
      const tiffStart = 4 + u32be(data, 0);
      if (tiffStart >= data.byteLength) {
        warnings.push('HEIF Exif: TIFF offset out of bounds');
        addTag(sink, { key: 'MakerNote', value: `malformed EXIF: ${bytesPreview(data, 80)}`, offset: first.offset, length: first.length });
        continue;
      }
      const r = parseExif(data.subarray(tiffStart), first.offset + tiffStart);
      addTags(sink, r.tags); warnings.push(...r.warnings);
      for (const hit of scanProvenance(data)) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: first.offset, length: first.length });
      }
      if (r.tags.length === 0) {
        addTag(sink, { key: 'Make', value: bytesPreview(data, 80), offset: first.offset, length: first.length });
      }
    } else if (cat === 'xmp') {
      addTag(sink, { key: 'XMP', value: bytesPreview(data, 200), offset: first.offset, length: first.length });
      addTags(sink, xmpTags(data, first.offset, first.length));
    }
  }

  if (samples.unmapped) {
    warnings.push('ISO-BMFF: sample layout not mappable (fragmented or inconsistent tables); mdat accounted wholesale, gaps unproven');
    // Warning-only meant a fake trun (sample_count=1) laundered any
    // mdat-gap stash: audit scored it clean and scrub left it. If
    // mdat holds nonzero bytes no item extent references, that is
    // unproven data, not a clean bill. (Legit fragmented sequences
    // get flagged too; scrub still does not touch their frames.)
    let unproven = 0;
    for (const n of flatten(roots)) {
      if (n.type !== 'mdat') continue;
      const start = n.offset + n.headerSize; const end = n.offset + n.size;
      const used = items.flatMap((it) => it.extents)
        .filter((e) => e.offset >= start && e.offset < end)
        .map((e) => [e.offset, Math.min(end, e.offset + e.length)] as const)
        .sort((a, c) => a[0] - c[0]);
      let cursor = start;
      const gaps: Array<[number, number]> = [];
      for (const [gs, ge] of used) {
        if (gs > cursor) gaps.push([cursor, gs]);
        cursor = Math.max(cursor, ge);
      }
      if (cursor < end) gaps.push([cursor, end]);
      for (const [gs, ge] of gaps) {
        for (let i = gs; i < ge; i++) if (b[i] !== 0) unproven++;
      }
    }
    if (unproven > 0) {
      extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
        offset: 0, length: unproven, key: 'UnprovenMdatBytes',
        preview: `${unproven} nonzero mdat byte(s) not referenced by any item; `
          + 'sample layout unmappable, so they cannot be proven to be frames',
        remediation: 'Mode A leaves unmapped mdat untouched; Mode B re-encode or verify with a fragment-aware tool' });
    }
  }
  const hasImageData = items.some((it) => itemCategory(it) === 'image'
      && it.extents.some((e) => e.length > 0))
    || samples.extents.length > 0
    || [...flatten(roots)].some((n) => n.type === 'mdat' && n.size > n.headerSize);
  if (!hasImageData) {
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingImageData',
      preview: 'no image item/sample data in mdat/idat',
      remediation: 'Not a complete HEIC/AVIF; do not share as a photo' });
  }
  const coverage = computeCoverage(b, heicCoverageIntervals(b, roots, items, samples));
  const unaccounted = unaccountedFinding(coverage);
  const tags = finishTags(sink);
  const findings = [...classifyTags(tags), ...extra,
    ...(unaccounted ? [unaccounted] : [])];
  const capped = capWarnings(warnings);
  // Codec-neutral major brand claiming both codecs (or neither): the
  // image item type is the ground truth (av01 = AVIF, hvc1 = HEIC).
  let format: Format = isobmffFormat(b) ?? 'heic';
  const major = isobmffBrand(b);
  if (major && GENERIC_HEIF_BRANDS.has(major)) {
    const types = new Set(items.map((it) => it.type));
    if (types.has('av01') && !types.has('hvc1') && !types.has('hev1')) format = 'avif';
    else if ((types.has('hvc1') || types.has('hev1')) && !types.has('av01')) format = 'heic';
  }
  return ok({ format, segments, tags, findings, warnings: capped, coverage,
    ...(dimensions ? { dimensions } : {}),
    ...(upper ? { pixelUpperBound: upper } : {}) });
}

// ---- lossless scrub plan ---------------------------------------------------

export interface ScrubRange { offset: number; length: number; label: string }
export interface HeicScrubPlan {
  zeroRanges: ScrubRange[]; truncateTo: number; removed: string[];
  warnings: string[];
  /** Single-byte rewrites (irot/imir reserved bits cleared, value kept). */
  patches: Array<{ offset: number; value: number }>;
}

/**
 * HEIC/AVIF Mode A cannot drop boxes (iloc holds absolute offsets into mdat), so
 * metadata payloads are zeroed in place and trailing bytes truncated. Box
 * sizes/offsets are preserved, keeping the file structurally valid.
 */
export function planIsobmffScrub(
  b: Uint8Array, keepIcc: boolean, keepProvenance = true,
): Result<HeicScrubPlan> {
  const walked = walkBoxes(b);
  if (!walked.ok) return walked;
  const { roots } = walked.value;
  const warnings: string[] = [];
  const zeroRanges: ScrubRange[] = [];
  const patches: Array<{ offset: number; value: number }> = [];
  const removed: string[] = [];
  let truncateTo = b.byteLength;
  const zero = (offset: number, length: number, label: string): void => {
    if (length > 0) { zeroRanges.push({ offset, length, label }); removed.push(label); }
  };
  const items = collectItems(b, roots, warnings);
  const samplesEarly = collectSampleExtents(b, roots);
  const prot = protectedRanges(b, roots, items, samplesEarly);
  const legitMeta = roots.find((n) => n.type === 'meta');

  for (const item of items) {
    if (item.nameOffset !== undefined && item.nameLength) {
      zero(item.nameOffset, item.nameLength, 'item-name');
    }
    if (contentTypeIsCarrier(item)
        && item.contentTypeOffset !== undefined && item.contentTypeLength) {
      zero(item.contentTypeOffset, item.contentTypeLength, 'content-type');
    }
    if (item.tailOffset !== undefined && item.tailLength) {
      zero(item.tailOffset, item.tailLength, 'infe-tail');
    }
    for (const excess of gridExcess(b, item)) {
      zero(excess.offset, excess.length, 'grid-excess');
    }
    if (itemCategory(item) === 'image') continue;
    if (keepProvenance && itemProvenance(b, item).length > 0) {
      warnings.push(`Provenance item ${item.id} kept (your choice; strip provenance to remove it).`);
      continue;
    }
    if (item.external) {
      warnings.push(`HEIF ${item.type} item ${item.id}: externally/idat-referenced; not scrubbed`);
      continue;
    }
    for (const e of item.extents) {
      if (e.offset + e.length > b.byteLength) {
        warnings.push(`HEIF ${item.type} item extent out of bounds; not scrubbed`);
        continue;
      }
      // iloc 指歪了跟图片/结构重叠时，只清不重叠的那部分。
      // 以前整段清零，Exif extent 盖住图片 extent 就把图也抹了。
      // 同 ID 重复声明（Exif+hvc1）是文件本身坏了，extent 分不清
      // 谁是谁，隐私优先照清；护的是别的 item 的图片数据。
      const parts = subtractProtected(e, prot.filter((r) => r.itemId !== item.id));
      const kept = e.length - parts.reduce((a, x) => a + x.length, 0);
      if (kept > 0) {
        warnings.push(`HEIF ${item.type} item ${item.id}: extent overlaps image/structural data; ${kept} byte(s) left untouched rather than destroying the image`);
      }
      for (const part of parts) zero(part.offset, part.length, `${item.type}-item`);
    }
  }
  for (const r of idatLeftover(b, roots, items)) zero(r.offset, r.length, 'idat-leftover');
  // Byte coverage: gaps inside mdat/idat that no item or sample
  // extent references are zeroed in place (offsets must not shift).
  // Full range list here, not the report's capped one.
  const samples = samplesEarly;
  if (samples.unmapped) {
    warnings.push('ISO-BMFF: sample layout not mappable; mdat gaps left untouched rather than zeroing unmapped frame data');
  }
  const coverage = computeCoverage(
    b, heicCoverageIntervals(b, roots, items, samples), Number.POSITIVE_INFINITY);
  // If iloc could not be parsed (or an image item has no usable
  // extents), mdat "gaps" may be the image itself. Zeroing them
  // destroyed the photo and re-audit still passed (mdat nonempty).
  // Leave mdat/idat gaps untouched in that case, like unmapped
  // sample layouts; audit already flags them unaccounted.
  const ilocBroken = warnings.some((w) => w.startsWith('iloc:'))
    || items.some((it) => itemCategory(it) === 'image'
      && (it.extents.length === 0 || it.external
        || it.extents.some((e) => e.offset + e.length > b.byteLength)));
  const mdatIdatRanges: Range[] = [];
  for (const n of flatten(roots)) {
    if (n.type === 'mdat' || n.type === 'idat') {
      mdatIdatRanges.push({ offset: n.offset + n.headerSize,
        length: n.size - n.headerSize });
    }
  }
  let skippedGap = false;
  for (const r of coverage.unaccounted_ranges) {
    if (ilocBroken && mdatIdatRanges.some((m) => overlaps(r, m))) {
      skippedGap = true;
      continue;
    }
    zeroRanges.push({ offset: r.offset, length: r.length, label: 'unaccounted' });
  }
  if (skippedGap) {
    warnings.push('iloc/item extents unreliable; mdat gaps left untouched rather than zeroing what may be the image');
  }
  if (coverage.unaccounted_nonzero_bytes > 0 && !skippedGap) removed.push('unaccounted');
  const mdatTrailing = mdatSizeZeroTrailing(b, roots, items);
  if (mdatTrailing && mdatTrailing.offset < truncateTo) {
    truncateTo = mdatTrailing.offset; removed.push('TRAILING');
  }
  for (const n of flatten(roots)) {
    const tail = fixedBoxTail(b, n);
    if (tail && !hasZeroedAncestor(n)) zero(tail.offset, tail.length, `${n.type}-tail`);
    if (nonzeroReservedFlags(b, n)) {
      zero(n.offset + n.headerSize + 1, 3, `${n.type}-reserved-flags`);
    }
    if (n.type === 'TRAILING' && n.path === 'TRAILING' && n.offset < truncateTo) {
      truncateTo = n.offset; removed.push('TRAILING');
    } else if (n.type === 'TRAILING') {
      zero(n.offset, n.size, 'nested-trailing');
    } else if (n.type === 'url ' || n.type === 'urn ') {
      // flags 留着（自包含标记），只清 location 字符串
      zero(n.offset + n.headerSize + 4, n.size - n.headerSize - 4, n.type.trim());
    } else if (n.type === 'udta' || n.type === 'uuid' || n.type === 'ilst' || n.type === 'keys'
        || n.type === 'xml ' || n.type === 'bxml' || n.type === 'c2pa'
        || n.type === 'free' || n.type === 'skip' || n.type === 'emsg' || UDTA_TAGS[n.type]
        || n.type === 'Exif' || n.type === 'prft'
        || (n.type === 'meta' && n !== legitMeta)
        || isUnknownBox(n) || n.depthLimited) {
      if (keepProvenance && boxProvenance(b, n).length > 0) {
        warnings.push(`Provenance box ${n.type} kept (your choice; strip provenance to remove it).`);
      } else {
        // boxHeaderLen, not headerSize: a uuid usertype is an
        // identifier and goes with the payload.
        zero(n.offset + boxHeaderLen(n), n.size - boxHeaderLen(n), n.type);
      }
    } else if (n.type === 'iloc') {
      const { tailOffset, tailLength } = parseIloc(b, n, []);
      if (tailOffset !== undefined && tailLength) zero(tailOffset, tailLength, 'iloc-tail');
    } else if (n.type === 'colr') {
      const payload = boxPayload(b, n);
      const colourType = payload.byteLength >= 4 ? fourcc(payload, 0) : '';
      if (colourType === 'prof' || colourType === 'rICC') {
        if (!keepIcc || !isIccProfile(payload.subarray(4))) {
          zero(n.offset + n.headerSize, n.size - n.headerSize, 'colr');
          warnings.push(keepIcc
            ? 'colr ICC failed validation (fake profile?); zeroed despite keepIcc.'
            : 'ICC profile (colr) zeroed; colors may shift.');
        }
      } else if (colourType !== 'nclx' && colourType !== 'nclc') {
        zero(n.offset + n.headerSize, n.size - n.headerSize, 'colr');
      }
    } else if (n.type === 'auxC' && auxcCarrierText(b, n) !== null) {
      zero(n.offset + n.headerSize, n.size - n.headerSize, 'auxC');
    } else if (n.type === 'irot' || n.type === 'imir') {
      const at = n.offset + n.headerSize;
      if (at < n.offset + n.size) {
        const keepMask = n.type === 'irot' ? 0x03 : 0x01;
        if ((b[at]! & ~keepMask) !== 0) {
          patches.push({ offset: at, value: b[at]! & keepMask });
          removed.push(`${n.type}-reserved`);
        }
      }
    } else if (n.type === 'mvhd' || n.type === 'tkhd' || n.type === 'mdhd') {
      const p = n.offset + n.headerSize;
      const version = b[p]!;
      const stampLen = version === 1 ? 16 : 8;
      if (p + 4 + stampLen <= n.offset + n.size) zero(p + 4, stampLen, `${n.type}-timestamps`);
    }
  }
  const label = isobmffFormat(b) === 'avif' ? 'AVIF' : 'HEIC';
  warnings.push(`${label} lossless scrub zeroes metadata payloads in place (iloc offsets preserved); box structure and image data untouched.`);
  return ok({ zeroRanges, truncateTo, removed, warnings: capWarnings(warnings), patches });
}

/** Back-compat alias (the walker now covers AVIF too). */
export const planHeicScrub = planIsobmffScrub;
