import type { Result } from '../types.js';
import { ok } from '../types.js';
import { parseMedia } from '../audit/index.js';
import { VP8X_FLAG } from '../audit/formats/webp.js';
import { planHeicScrub } from '../audit/formats/isobmff.js';

export interface LosslessOptions { keepIcc?: boolean }
export interface LosslessResult { bytes: Uint8Array; removedSegments: string[]; warnings: string[] }

const PNG_DROP = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME', 'pHYs', 'iCCP']);
const PNG_DROP_KEEP_ICC = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME', 'pHYs']);
const WEBP_DROP = new Set(['EXIF', 'XMP', 'ICCP']);
const WEBP_DROP_KEEP_ICC = new Set(['EXIF', 'XMP']);
const RIFF_MAGIC = new Uint8Array([0x52, 0x49, 0x46, 0x46]); // 'RIFF'
const WEBP_MAGIC = new Uint8Array([0x57, 0x45, 0x42, 0x50]); // 'WEBP'

const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};

/** Mode A: byte-level structural scrubbing; pixel bitstream untouched. */
export function sanitizeLossless(b: Uint8Array, opts: LosslessOptions = {}): Result<LosslessResult> {
  const parsed = parseMedia(b);
  if (!parsed.ok) return parsed;
  const p = parsed.value;
  const warnings: string[] = [];
  const orient = p.tags.find((t) => t.key === 'Orientation');
  if (orient && orient.value !== '1') {
    warnings.push(`Orientation=${orient.value} will be stripped; image may appear rotated. Use Mode B (transcode) to bake rotation into pixels.`);
  }
  const rotation = p.tags.find((t) => t.key === 'Rotation');
  if (rotation && rotation.value !== '0deg') {
    // HEIC irot is rendering data and stays; say so, because viewers
    // that ignore irot will show the photo rotated.
    warnings.push(`HEIC irot rotation (${rotation.value}) is kept (rendering data); viewers that ignore irot may show the image rotated.`);
  }
  const removed: string[] = [];
  const keep: Uint8Array[] = [];

  if (p.format === 'jpeg') {
    for (const s of p.segments) {
      // APP1..APP15 are metadata carriers. Kept: JFIF APP0 (classification
      // 'image'; JFXX thumbnail APP0 is 'metadata' and drops), APP14 Adobe
      // transform flag, and — only with keepIcc — APP2 segments that are
      // actually ICC_PROFILE (an MP Extension APP2 must not ride along).
      const keepApp2Icc = opts.keepIcc && s.kind === 'APP2'
        && (s.preview ?? '').startsWith('ICC_PROFILE');
      const drop = s.classification === 'trailing' || s.kind === 'COM'
        || (s.kind.startsWith('APP') && s.classification === 'metadata' && !keepApp2Icc);
      if (drop) { removed.push(s.kind); continue; }
      keep.push(b.subarray(s.offset, s.offset + s.length));
    }
    return ok({ bytes: concat(keep), removedSegments: removed, warnings });
  }
  if (p.format === 'png') {
    const dropKinds = opts.keepIcc ? PNG_DROP_KEEP_ICC : PNG_DROP;
    for (const s of p.segments) {
      // Known metadata kinds plus any unknown ancillary chunk (classified
      // 'metadata' by the parser); iCCP survives only under keepIcc.
      const drop = s.classification === 'trailing' || dropKinds.has(s.kind)
        || (s.classification === 'metadata' && !(opts.keepIcc && s.kind === 'iCCP'));
      if (drop) { removed.push(s.kind); continue; }
      keep.push(b.subarray(s.offset, s.offset + s.length));
    }
    return ok({ bytes: concat(keep), removedSegments: removed, warnings });
  }
  if (p.format === 'heic') {
    // iloc holds absolute offsets into mdat, so dropping boxes would corrupt
    // the file. Zero metadata payloads in place; truncate trailing bytes.
    const plan = planHeicScrub(b, opts.keepIcc ?? false);
    if (!plan.ok) return plan;
    const out = new Uint8Array(b.subarray(0, plan.value.truncateTo));
    for (const r of plan.value.zeroRanges) {
      if (r.offset < out.byteLength) out.fill(0, r.offset, Math.min(out.byteLength, r.offset + r.length));
    }
    return ok({ bytes: out, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  // webp: rebuild RIFF, clear VP8X flags for dropped chunks, fix RIFF size
  const dropKinds = opts.keepIcc ? WEBP_DROP_KEEP_ICC : WEBP_DROP;
  const chunks: Uint8Array[] = [];
  for (const s of p.segments) {
    if (s.kind === 'RIFF' || s.classification === 'trailing') { if (s.classification === 'trailing') removed.push(s.kind); continue; }
    if (dropKinds.has(s.kind)
        || (s.classification === 'metadata' && !(opts.keepIcc && s.kind === 'ICCP'))) {
      removed.push(s.kind); continue;
    }
    // Only VP8X is mutated (flag bits), so only it needs a copy; every
    // other chunk stays a view and concat() below copies it exactly once.
    // (Previously each chunk was copied, then copied again by concat.)
    if (s.kind === 'VP8X' && s.length > 8) {
      const chunk = new Uint8Array(b.subarray(s.offset, s.offset + s.length));
      let flags = chunk[8]!;
      flags &= ~VP8X_FLAG.EXIF & ~VP8X_FLAG.XMP;
      if (dropKinds.has('ICCP')) flags &= ~VP8X_FLAG.ICC;
      chunk[8] = flags;
      chunks.push(chunk);
    } else {
      chunks.push(b.subarray(s.offset, s.offset + s.length));
    }
  }
  const body = concat([WEBP_MAGIC, ...chunks]);
  const header = new Uint8Array(8);
  header.set(RIFF_MAGIC);
  new DataView(header.buffer).setUint32(4, body.byteLength, true);
  return ok({ bytes: concat([header, body]), removedSegments: removed, warnings });
}
