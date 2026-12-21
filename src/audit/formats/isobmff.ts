import type { ParsedMedia, Result, Segment, Tag, Finding } from '../../types.js';
import { ok, err, bytesPreview, asciiAt, LATIN1 } from '../../types.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';

// ISO-BMFF / HEIF (HEIC) box walker.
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

export const HEIF_BRANDS = new Set([
  'heic', 'heix', 'hevc', 'hevx', 'heim', 'heis', 'hevm', 'hevs',
  'mif1', 'mif2', 'msf1', 'avif', 'avis',
]);

const MAX_DEPTH = 8;
const MAX_BOXES = 4096;
// Container boxes whose payload is exactly child boxes.
const CONTAINERS = new Set([
  'moov', 'trak', 'mdia', 'minf', 'stbl', 'edts', 'dinf', 'mvex', 'moof',
  'traf', 'mfra', 'udta', 'iprp', 'ipco', 'iref', 'grpl', 'strk',
]);
// FullBox containers: 4 bytes version/flags before children.
const FULL_CONTAINERS = new Set(['meta']);
const XMP_UUID = 'be7acfcb97a942e89c71999491e3afac';

export interface BoxNode {
  type: string;
  offset: number;      // start of box header
  size: number;        // total box size including header
  headerSize: number;  // 8, or 16 with largesize, +16 for uuid usertype
  path: string;        // e.g. meta/iprp/ipco/ispe
  children: BoxNode[];
}
export const boxPayload = (b: Uint8Array, n: BoxNode): Uint8Array =>
  b.subarray(n.offset + n.headerSize, n.offset + n.size);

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
    const node: BoxNode = { type, offset: i, size, headerSize, path, children: [] };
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

// ---- item location (iinf/infe + iloc) -------------------------------------

export interface ItemExtent { offset: number; length: number }
export interface HeifItem {
  id: number; type: string; extents: ItemExtent[]; contentType?: string;
  /** iloc data_reference_index/construction_method point outside this file. */
  external?: boolean;
}

function parseInfe(b: Uint8Array, n: BoxNode): { id: number; type: string; contentType?: string } | null {
  const p = boxPayload(b, n);
  if (p.byteLength < 4) return null;
  const version = p[0]!;
  if (version >= 2) {
    if (p.byteLength < 12) return null;
    const id = version === 2 ? u16be(p, 4) : u32be(p, 4);
    const typeOff = version === 2 ? 8 : 10;
    if (p.byteLength < typeOff + 4) return null;
    const type = fourcc(p, typeOff);
    if (type === 'mime') {
      // item_name\0 content_type\0 [content_encoding\0]
      const rest = p.subarray(typeOff + 4);
      const nameEnd = rest.indexOf(0);
      if (nameEnd >= 0) {
        const ct = rest.subarray(nameEnd + 1);
        const ctEnd = ct.indexOf(0);
        const contentType = LATIN1.decode(ctEnd >= 0 ? ct.subarray(0, ctEnd) : ct);
        return { id, type, contentType };
      }
    }
    return { id, type };
  }
  // v0/v1: item_ID u16, protection u16, item_name\0 content_type\0 ...
  if (p.byteLength < 8) return null;
  const rest = p.subarray(8);
  const nameEnd = rest.indexOf(0);
  if (nameEnd < 0) return null;
  const ct = rest.subarray(nameEnd + 1);
  const ctEnd = ct.indexOf(0);
  const contentType = LATIN1.decode(ctEnd >= 0 ? ct.subarray(0, ctEnd) : ct);
  const type = contentType === 'application/rdf+xml' ? 'mime'
    : contentType.startsWith('image/') ? contentType.slice(6) : 'mime';
  return { id: u16be(p, 4), type, contentType };
}

function parseIloc(b: Uint8Array, n: BoxNode, warnings: string[], external: Set<number>): Map<number, ItemExtent[]> {
  const out = new Map<number, ItemExtent[]>();
  const p = boxPayload(b, n);
  let o = 0;
  const need = (k: number): boolean => o + k <= p.byteLength;
  if (!need(6)) { warnings.push('iloc: truncated'); return out; }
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
  if (version < 2) { if (!need(2)) { warnings.push('iloc: truncated'); return out; } itemCount = u16be(p, o); o += 2; }
  else { if (!need(4)) { warnings.push('iloc: truncated'); return out; } itemCount = u32be(p, o); o += 4; }
  if (itemCount > 4096) { warnings.push('iloc: implausible item count'); return out; }
  for (let i = 0; i < itemCount; i++) {
    let id: number;
    if (version < 2) { if (!need(2)) break; id = u16be(p, o); o += 2; }
    else { if (!need(4)) break; id = u32be(p, o); o += 4; }
    let construction = 0;
    if (version === 1 || version === 2) { if (!need(2)) break; construction = u16be(p, o); o += 2; }
    if (!need(2)) break;
    const dref = u16be(p, o); o += 2; // data_reference_index: 0 = this file
    // construction_method 1 = offsets into 'idat', 2 = item-relative; a
    // non-zero dref points at another file. Either way the extents are not
    // absolute file offsets and must never be parsed or zeroed as such.
    if (construction !== 0 || dref !== 0) external.add(id);
    const baseOffset = readInt(baseOffsetSize);
    if (baseOffset === null || !need(2)) { warnings.push('iloc: bad base_offset'); break; }
    const extentCount = u16be(p, o); o += 2;
    if (extentCount > 1024) { warnings.push('iloc: implausible extent count'); break; }
    const extents: ItemExtent[] = [];
    let bad = false;
    for (let e = 0; e < extentCount; e++) {
      if (indexSize > 0 && readInt(indexSize) === null) { bad = true; break; }
      const off = readInt(offsetSize); const len = readInt(lengthSize);
      if (off === null || len === null) { bad = true; break; }
      extents.push({ offset: baseOffset + off, length: len });
    }
    if (bad) { warnings.push(`iloc: bad extent for item ${id}`); break; }
    out.set(id, extents);
  }
  return out;
}

export function collectItems(b: Uint8Array, roots: BoxNode[], warnings: string[]): HeifItem[] {
  const items = new Map<number, HeifItem>();
  let extents = new Map<number, ItemExtent[]>();
  const external = new Set<number>();
  for (const n of flatten(roots)) {
    if (n.type === 'infe') {
      const info = parseInfe(b, n);
      if (info) items.set(info.id, { ...info, extents: [] });
    } else if (n.type === 'iloc') {
      extents = parseIloc(b, n, warnings, external);
    }
  }
  for (const item of items.values()) {
    if (external.has(item.id)) { item.external = true; item.extents = []; }
    else item.extents = extents.get(item.id) ?? [];
  }
  return [...items.values()];
}

const itemBytes = (b: Uint8Array, item: HeifItem): Uint8Array | null => {
  // Single-extent items only for content parsing; multi-extent still scrubbed.
  const e = item.extents[0];
  if (!e || item.extents.length !== 1) return null;
  if (e.offset < 0 || e.offset + e.length > b.byteLength) return null;
  return b.subarray(e.offset, e.offset + e.length);
};
const allZero = (b: Uint8Array): boolean => b.every((x) => x === 0);

// ---- audit -----------------------------------------------------------------

const UDTA_TAGS: Record<string, string> = {
  '©xyz': 'GPSPosition', '©day': 'CreateDate', '©too': 'Software',
  '©nam': 'Artist', '©cmt': 'Comment', '©cpy': 'Copyright',
};
const META_BOXES = new Set(['udta', 'uuid', 'Exif', 'colr', 'keys', 'ilst', 'infe', 'iloc', 'iinf', 'free', 'skip']);

function macTimeTag(b: Uint8Array, n: BoxNode, tags: Tag[]): void {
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
  if (secs === 0) return;
  // Seconds since 1904-01-01 UTC.
  const ms = (secs - 2082844800) * 1000;
  const iso = Number.isFinite(ms) && ms > -62135596800000 && ms < 8640000000000000
    ? new Date(ms).toISOString() : String(secs);
  tags.push({ key: 'DateTime', value: `${n.type} creation ${iso}`, offset: n.offset, length: n.size });
}

export function parseIsobmff(b: Uint8Array): Result<ParsedMedia> {
  const brand = isobmffBrand(b);
  if (!brand) return err('MALFORMED', 'ISO-BMFF: missing ftyp box');
  const walked = walkBoxes(b);
  if (!walked.ok) return walked;
  const { roots } = walked.value;
  const warnings: string[] = [...walked.value.warnings];
  const segments: Segment[] = [];
  const tags: Tag[] = [];
  const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];

  for (const n of flatten(roots)) {
    const classification: Segment['classification'] =
      n.type === 'TRAILING' ? 'trailing'
      : n.type === 'mdat' ? 'image'
      : META_BOXES.has(n.type) ? 'metadata'
      : 'structural';
    segments.push({
      offset: n.offset, length: n.size, kind: n.type, label: n.path, classification,
      preview: bytesPreview(boxPayload(b, n)),
    });
    if (n.type === 'TRAILING') {
      extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: n.offset, length: n.size,
        key: 'TrailingBytes', preview: bytesPreview(b.subarray(n.offset, n.offset + n.size)),
        remediation: 'Truncate trailing bytes (either mode)' });
    } else if (n.type === 'ftyp') {
      const p = boxPayload(b, n);
      const brands: string[] = [];
      for (let o = 0; o + 4 <= p.byteLength; o += 4) brands.push(fourcc(p, o));
      tags.push({ key: 'Brand', value: brands.join(','), offset: n.offset, length: n.size });
    } else if (n.type === 'ispe') {
      const p = boxPayload(b, n);
      if (p.byteLength >= 12) dimensions = { width: u32be(p, 4), height: u32be(p, 8) };
    } else if (n.type === 'colr') {
      const p = boxPayload(b, n);
      const colourType = p.byteLength >= 4 ? fourcc(p, 0) : '';
      if (colourType === 'prof' || colourType === 'rICC') {
        tags.push({ key: 'ICCProfile', value: `${colourType} ${p.byteLength - 4} bytes`, offset: n.offset, length: n.size });
      }
    } else if (n.type === 'irot') {
      const p = boxPayload(b, n);
      if (p.byteLength >= 1) tags.push({ key: 'Rotation', value: `${(p[0]! & 0x03) * 90}deg`, offset: n.offset, length: n.size });
    } else if (n.type === 'mvhd' || n.type === 'tkhd' || n.type === 'mdhd') {
      macTimeTag(b, n, tags);
    } else if (n.type === 'uuid') {
      const uuid = [...b.subarray(n.offset + 8, n.offset + 24)]
        .map((x) => x.toString(16).padStart(2, '0')).join('');
      if (uuid === XMP_UUID && !allZero(boxPayload(b, n))) {
        tags.push({ key: 'XMP', value: bytesPreview(boxPayload(b, n), 200), offset: n.offset, length: n.size });
      } else if (!allZero(boxPayload(b, n))) {
        tags.push({ key: 'MakerNote', value: `uuid ${uuid}`, offset: n.offset, length: n.size });
      }
    } else if ((n.type === 'free' || n.type === 'skip') && !allZero(boxPayload(b, n))) {
      // Padding boxes are a classic place to stash leftover metadata.
      tags.push({ key: 'FreeBox', value: bytesPreview(boxPayload(b, n), 120), offset: n.offset, length: n.size });
    } else if (UDTA_TAGS[n.type]) {
      const p = boxPayload(b, n);
      // ©xyz etc. may carry a 2-byte length + 2-byte language prefix.
      const text = bytesPreview(p, 200);
      if (text.replace(/\./g, '').trim()) {
        tags.push({ key: UDTA_TAGS[n.type]!, value: text, offset: n.offset, length: n.size });
      }
    }
  }

  // Items: Exif + XMP payloads live in mdat, located via iloc.
  for (const item of collectItems(b, roots, warnings)) {
    if (item.external) {
      warnings.push(`HEIF ${item.type} item ${item.id}: externally/idat-referenced; content not parsed`);
      continue;
    }
    const data = itemBytes(b, item);
    const first = item.extents[0];
    if (!data || !first) {
      if (item.type === 'Exif' || item.type === 'mime') {
        warnings.push(`HEIF ${item.type} item ${item.id}: extents missing/multi-part/out-of-bounds; content not parsed`);
      }
      continue;
    }
    if (allZero(data)) {
      warnings.push(`HEIF ${item.type} item ${item.id}: payload empty/zeroed`);
      continue;
    }
    if (item.type === 'Exif') {
      // Payload: u32 exif_tiff_header_offset, then TIFF header.
      if (data.byteLength < 4) { warnings.push('HEIF Exif item too short'); continue; }
      const tiffStart = 4 + u32be(data, 0);
      if (tiffStart >= data.byteLength) { warnings.push('HEIF Exif: TIFF offset out of bounds'); continue; }
      const r = parseExif(data.subarray(tiffStart), first.offset + tiffStart);
      tags.push(...r.tags); warnings.push(...r.warnings);
      if (r.tags.length === 0) {
        tags.push({ key: 'Make', value: bytesPreview(data, 80), offset: first.offset, length: first.length });
      }
    } else if (item.type === 'mime' &&
               (item.contentType === 'application/rdf+xml' || item.contentType?.includes('xml'))) {
      tags.push({ key: 'XMP', value: bytesPreview(data, 200), offset: first.offset, length: first.length });
    }
  }

  const findings = [...classifyTags(tags), ...extra];
  return ok(dimensions
    ? { format: 'heic', dimensions, segments, tags, findings, warnings }
    : { format: 'heic', segments, tags, findings, warnings });
}

// ---- lossless scrub plan ---------------------------------------------------

export interface ScrubRange { offset: number; length: number; label: string }
export interface HeicScrubPlan { zeroRanges: ScrubRange[]; truncateTo: number; removed: string[]; warnings: string[] }

/**
 * HEIC Mode A cannot drop boxes (iloc holds absolute offsets into mdat), so
 * metadata payloads are zeroed in place and trailing bytes truncated. Box
 * sizes/offsets are preserved, keeping the file structurally valid.
 */
export function planHeicScrub(b: Uint8Array, keepIcc: boolean): Result<HeicScrubPlan> {
  const walked = walkBoxes(b);
  if (!walked.ok) return walked;
  const { roots } = walked.value;
  const warnings: string[] = [];
  const zeroRanges: ScrubRange[] = [];
  const removed: string[] = [];
  let truncateTo = b.byteLength;
  const zero = (offset: number, length: number, label: string): void => {
    if (length > 0) { zeroRanges.push({ offset, length, label }); removed.push(label); }
  };

  for (const item of collectItems(b, roots, warnings)) {
    const isMeta = item.type === 'Exif' ||
      (item.type === 'mime' && (item.contentType === 'application/rdf+xml' || item.contentType?.includes('xml')));
    if (!isMeta) continue;
    if (item.external) {
      warnings.push(`HEIF ${item.type} item ${item.id}: externally/idat-referenced; not scrubbed`);
      continue;
    }
    for (const e of item.extents) {
      if (e.offset + e.length <= b.byteLength) zero(e.offset, e.length, `${item.type}-item`);
      else warnings.push(`HEIF ${item.type} item extent out of bounds; not scrubbed`);
    }
  }
  for (const n of flatten(roots)) {
    if (n.type === 'TRAILING' && n.path === 'TRAILING' && n.offset < truncateTo) {
      // Only top-level trailing bytes truncate. A nested leftover (padding
      // inside a container) is zeroed in place — truncating there would
      // amputate every box after the container, mdat included.
      truncateTo = n.offset; removed.push('TRAILING');
    } else if (n.type === 'TRAILING') {
      zero(n.offset, n.size, 'nested-trailing');
    } else if (n.type === 'udta' || n.type === 'uuid' || n.type === 'ilst'
        || n.type === 'free' || n.type === 'skip' || UDTA_TAGS[n.type]) {
      zero(n.offset + n.headerSize, n.size - n.headerSize, n.type);
    } else if (n.type === 'colr' && !keepIcc) {
      zero(n.offset + n.headerSize, n.size - n.headerSize, 'colr');
      warnings.push('ICC profile (colr) zeroed; colors may shift.');
    } else if (n.type === 'mvhd' || n.type === 'tkhd' || n.type === 'mdhd') {
      const p = n.offset + n.headerSize;
      const version = b[p]!;
      const stampLen = version === 1 ? 16 : 8; // creation + modification
      if (p + 4 + stampLen <= n.offset + n.size) zero(p + 4, stampLen, `${n.type}-timestamps`);
    }
  }
  warnings.push('HEIC lossless scrub zeroes metadata payloads in place (iloc offsets preserved); box structure and image data untouched.');
  return ok({ zeroRanges, truncateTo, removed, warnings });
}
