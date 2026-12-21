import type { Result } from '../types.js';
import { ok, err } from '../types.js';
import { parseMedia } from '../audit/index.js';
import { rstAnomalies } from '../audit/formats/jpeg.js';
import { structuralDamage } from '../verify/verify.js';
import { VP8X_FLAG, VP8X_RESERVED_FLAG_MASK } from '../audit/formats/webp.js';
import { planIsobmffScrub } from '../audit/formats/isobmff.js';
import { crc32, MAX_IDAT_CHECK_BYTES } from '../audit/formats/png.js';
import { inflateZlibInfo } from '../audit/icc.js';
import { rebuildTiff } from '../audit/formats/tiff.js';
import type { Segment } from '../types.js';

export interface LosslessOptions {
  keepIcc?: boolean;
  /** Keep dedicated C2PA / AI-generation carriers (default true:
   *  provenance is evidence about origin, so removing it is the
   *  user's explicit choice, never automatic). Provenance embedded
   *  inside XMP/EXIF packets is removed with those packets either
   *  way — keeping the packet would keep any GPS inside it too. */
  keepProvenance?: boolean;
}
export interface LosslessResult { bytes: Uint8Array; removedSegments: string[]; warnings: string[] }

const PNG_DROP = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME', 'pHYs', 'iCCP', 'caBX']);
const PNG_DROP_KEEP_ICC = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME', 'pHYs', 'caBX']);
const WEBP_DROP = new Set(['EXIF', 'XMP', 'ICCP']);
const WEBP_DROP_KEEP_ICC = new Set(['EXIF', 'XMP']);
const RIFF_MAGIC = new Uint8Array([0x52, 0x49, 0x46, 0x46]); // 'RIFF'
const WEBP_MAGIC = new Uint8Array([0x57, 0x45, 0x42, 0x50]); // 'WEBP'

const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};


// Rebuild a JPEG segment with a truncated (canonical) payload.
const jpegSegment = (marker: number, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff; out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
};
// Canonical form of a malformed fixed-form JPEG segment, or null when
// no trustworthy prefix exists (segment is then dropped outright).
function canonicalJpeg(b: Uint8Array, s: Segment): Uint8Array | null {
  const marker = b[s.offset + 1]!;
  const payload = b.subarray(s.offset + 4, s.offset + s.length);
  if (s.kind === 'SOF' && payload.byteLength >= 6) {
    const want = 6 + 3 * payload[5]!;
    if (payload.byteLength >= want) return jpegSegment(marker, payload.subarray(0, want));
  }
  if (s.kind === 'SOS' && payload.byteLength >= 1) {
    const want = 1 + 2 * payload[0]! + 3;
    if (payload.byteLength >= want) return jpegSegment(marker, payload.subarray(0, want));
  }
  if (s.kind === 'FFDB') { // DQT: keep whole tables only
    let o = 0;
    while (o < payload.byteLength) {
      const step = 1 + ((payload[o]! >> 4) === 1 ? 128 : 64);
      if ((payload[o]! >> 4) > 1 || o + step > payload.byteLength) break;
      o += step;
    }
    if (o > 0) return jpegSegment(marker, payload.subarray(0, o));
  }
  if (s.kind === 'FFC4') { // DHT: keep whole tables only
    let o = 0;
    while (o + 17 <= payload.byteLength) {
      let symbols = 0;
      for (let k = 0; k < 16; k++) symbols += payload[o + 1 + k]!;
      if (symbols > 256 || o + 17 + symbols > payload.byteLength) break;
      o += 17 + symbols;
    }
    if (o > 0) return jpegSegment(marker, payload.subarray(0, o));
  }
  if ((s.kind === 'FFDD' || s.kind === 'FFDC') && payload.byteLength >= 2) {
    return jpegSegment(marker, payload.subarray(0, 2));
  }
  if (s.kind === 'FFDE' && payload.byteLength >= 6) { // DHP, SOF-shaped
    const want = 6 + 3 * payload[5]!;
    if (payload.byteLength >= want) return jpegSegment(marker, payload.subarray(0, want));
  }
  if (s.kind === 'FFCC' && payload.byteLength >= 2) { // DAC: whole 2-byte entries
    return jpegSegment(marker, payload.subarray(0, payload.byteLength - (payload.byteLength % 2)));
  }
  if (s.kind === 'FFDF' && payload.byteLength >= 1) { // EXP: exactly 1
    return jpegSegment(marker, payload.subarray(0, 1));
  }
  return null;
}
// Rebuild a PNG chunk with canonical data + fresh CRC.
const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  for (let k = 0; k < 4; k++) out[4 + k] = type.charCodeAt(k);
  out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const riffChunk = (type: string, data: Uint8Array): Uint8Array => {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  for (let k = 0; k < 4; k++) out[k] = type.charCodeAt(k);
  new DataView(out.buffer).setUint32(4, data.byteLength, true);
  out.set(data, 8);
  return out;
};

// A kept WebP chunk, with a nonzero pad byte zeroed and VP8L
// reserved version bits cleared. Returns the original view when
// neither applies, so big image chunks are not copied for nothing.
function cleanWebpChunk(b: Uint8Array, s: Segment): Uint8Array {
  const len = new DataView(b.buffer, b.byteOffset + s.offset + 4, 4).getUint32(0, true);
  const padAt = 8 + len;
  const badPad = len % 2 === 1 && padAt < s.length && b[s.offset + padAt] !== 0;
  const isVp8l = s.kind === 'VP8L' || s.kind === 'ANMF/VP8L';
  const badVersion = isVp8l && len >= 5 && (b[s.offset + 12]! & 0xe0) !== 0;
  if (!badPad && !badVersion) return b.subarray(s.offset, s.offset + s.length);
  const out = new Uint8Array(b.subarray(s.offset, s.offset + s.length));
  if (badPad) out[padAt] = 0;
  if (badVersion) out[12] = out[12]! & 0x1f;
  return out;
}

/**
 * Mode A: byte-level structural scrubbing; pixel bitstream untouched.
 * 出口自检：输出重新 parse，结构坏了就报错，不许拿损坏的输出
 * 报 ok（以前就是这么报的）。输入本身缺 EOI/IEND、CRC 错的，
 * scrub 会修（补标记/重算 CRC）并在 warnings 里说。
 */
export function sanitizeLossless(b: Uint8Array, opts: LosslessOptions = {}): Result<LosslessResult> {
  const r = scrubInner(b, opts);
  if (!r.ok) return r;
  const again = parseMedia(r.value.bytes);
  if (!again.ok) {
    return err('MALFORMED', `scrub output does not re-parse: ${again.error.message}`);
  }
  const damage = structuralDamage(again.value);
  const noImage = damage.some((d) =>
    /no scan data|no IDAT|no image chunk|no mdat payload|no SOF|no image block|no complete image|no strip\/tile|no page IFD/.test(d));
  if (noImage) {
    return err('MALFORMED', `scrub output has no image data left: ${damage.join('; ')}`);
  }
  if (damage.length > 0) {
    r.value.warnings.push(`Scrub output still has structural damage: ${damage.join('; ')}`);
  }
  return r;
}

function scrubInner(b: Uint8Array, opts: LosslessOptions = {}): Result<LosslessResult> {
  const parsed = parseMedia(b);
  if (!parsed.ok) return parsed;
  const p = parsed.value;
  const warnings: string[] = [];
  const orient = p.tags.find((t) => t.key === 'Orientation');
  if (orient && orient.value !== '1' && p.format !== 'tiff') {
    warnings.push(`Orientation=${orient.value} will be stripped; image may appear rotated. Use Mode B (transcode) to bake rotation into pixels.`);
  }
  const rotation = p.tags.find((t) => t.key === 'Rotation');
  if (rotation && rotation.value !== '0deg') {
    // HEIC/AVIF irot is rendering data and stays; say so, because
    // viewers that ignore irot will show the photo rotated.
    warnings.push(`${p.format.toUpperCase()} irot rotation (${rotation.value}) is kept (rendering data); viewers that ignore irot may show the image rotated.`);
  }
  const keepProvenance = opts.keepProvenance ?? true;
  const hasProvenance = p.findings.some(
    (f) => f.ruleId === 'META-C2PA-011' || f.ruleId === 'META-AI-012');
  if (hasProvenance) {
    warnings.push(keepProvenance
      ? 'C2PA/AI provenance kept (your choice): dedicated provenance carriers stay; provenance inside XMP/EXIF packets is removed with those packets.'
      : 'C2PA/AI provenance stripped (your choice): Content Credentials / generation parameters removed.');
  }
  const removed: string[] = [];
  const keep: Uint8Array[] = [];

  if (p.format === 'jpeg') {
    let dri = 0;
    for (const s of p.segments) {
      if (s.kind === 'FFDD' && s.length >= 6) {
        dri = (b[s.offset + 4]! << 8) | b[s.offset + 5]!;
      }
      // Kept: JFIF APP0 / Adobe APP14 in canonical form (classification
      // 'image'), image/structural segments, and — only with keepIcc —
      // APP2 segments that are actually ICC_PROFILE. Everything the
      // parser classified metadata/trailing drops, unknown markers and
      // inter-scan APPn included. Malformed fixed-form segments are
      // rebuilt canonical when a trustworthy prefix exists.
      // keepIcc 只留验过结构的 ICC，假的照删
      const keepApp2Icc = opts.keepIcc && s.kind === 'APP2' && s.icc === true;
      if (s.classification === 'metadata' && keepProvenance && s.provenance) {
        keep.push(b.subarray(s.offset, s.offset + s.length));
        continue;
      }
      if (s.classification === 'metadata' && !keepApp2Icc) {
        const canonical = canonicalJpeg(b, s);
        if (canonical) keep.push(canonical);
        removed.push(s.kind);
        continue;
      }
      if (s.classification === 'trailing') { removed.push(s.kind); continue; }
      if (s.kind === 'SCAN') {
        // RST 序号改回 0..7 轮转；没 DRI 的 RST 直接删。
        // 重启点不动，只动号——藏在序号里的 bit 就没了。
        const bad = rstAnomalies(b, s.offset, s.offset + s.length, dri);
        if (bad.length === 0) { keep.push(b.subarray(s.offset, s.offset + s.length)); continue; }
        const parts: Uint8Array[] = [];
        let cursor = s.offset;
        for (const a of bad) {
          if (a.expected === null) {
            parts.push(b.subarray(cursor, a.offset));
            cursor = a.offset + 2;
          } else {
            parts.push(b.subarray(cursor, a.offset + 1),
              new Uint8Array([0xd0 + a.expected]));
            cursor = a.offset + 2;
          }
        }
        parts.push(b.subarray(cursor, s.offset + s.length));
        keep.push(concat(parts));
        removed.push('RST-sequence');
        continue;
      }
      keep.push(b.subarray(s.offset, s.offset + s.length));
    }
    if (!p.segments.some((x) => x.kind === 'EOI')) {
      keep.push(new Uint8Array([0xff, 0xd9]));
      warnings.push('Input had no EOI (truncated?); scrub appended EOI.');
      removed.push('EOI-appended');
    }
    // Marker fill bytes / dangling bytes belong to no segment, so
    // rebuilding from segments already drops them; say so.
    if (p.coverage.unaccounted_nonzero_bytes > 0) removed.push('UNACCOUNTED');
    return ok({ bytes: concat(keep), removedSegments: removed, warnings });
  }
  if (p.format === 'png') {
    const dropKinds = opts.keepIcc ? PNG_DROP_KEEP_ICC : PNG_DROP;
    // IDAT tail trim: bytes after the zlib stream inside IDAT are a
    // stash. When the stream verifies within the check cap, emit
    // one canonical IDAT holding exactly the stream; otherwise keep
    // chunks as-is (audit already flagged what it could prove).
    let idatTrimmed: Uint8Array | null = null;
    {
      // Walk chunks directly: IDAT segments coalesce in the segment
      // list, which would splice chunk headers into the stream.
      const parts: Uint8Array[] = [];
      for (let o = 8; o + 8 <= b.byteLength;) {
        const len = new DataView(b.buffer, b.byteOffset + o, 4).getUint32(0, false);
        if (o + 12 + len > b.byteLength) break;
        const type = String.fromCharCode(b[o + 4]!, b[o + 5]!, b[o + 6]!, b[o + 7]!);
        if (type === 'IDAT') parts.push(b.subarray(o + 8, o + 8 + len));
        o += 12 + len;
        if (type === 'IEND') break;
      }
      if (parts.length > 0) {
        const joined = concat(parts);
        const info = inflateZlibInfo(joined, MAX_IDAT_CHECK_BYTES);
        if (info && info.trailingBytes > 0) {
          idatTrimmed = joined.subarray(0, joined.byteLength - info.trailingBytes);
        }
      }
    }
    let idatEmitted = false;
    for (const s of p.segments) {
      if (s.kind === 'IDAT' && idatTrimmed) {
        if (!idatEmitted) {
          keep.push(pngChunk('IDAT', idatTrimmed));
          idatEmitted = true;
          removed.push('IDAT-tail');
        }
        continue;
      }
      // Duplicate singleton: dropped outright, never rebuilt and
      // never kept via keepIcc — the first copy already stands.
      if (s.duplicate) { removed.push(s.kind); continue; }
      if (keepProvenance && s.provenance) {
        keep.push(pngChunk(s.kind, b.subarray(s.offset + 8, s.offset + s.length - 4)));
        continue;
      }
      // Malformed critical chunks are rebuilt canonical (IHDR first 13,
      // PLTE first <=768 multiple-of-3, IEND empty) instead of dropped,
      // so the output stays a structurally valid PNG.
      if (s.classification === 'metadata'
          && (s.kind === 'IHDR' || s.kind === 'PLTE' || s.kind === 'IEND')) {
        const data = b.subarray(s.offset + 8, s.offset + s.length - 4);
        // Short IHDR is padded to the canonical 13 (was rebuilt
        // short, so the output stayed malformed); long is truncated.
        const canonical = s.kind === 'IHDR'
          ? (data.byteLength >= 13 ? data.subarray(0, 13)
            : concat([data, new Uint8Array(13 - data.byteLength)]))
          : s.kind === 'PLTE' ? data.subarray(0, Math.min(768, data.byteLength - (data.byteLength % 3)))
          : new Uint8Array(0);
        keep.push(pngChunk(s.kind, canonical));
        removed.push(s.kind);
        continue;
      }
      const drop = s.classification === 'trailing' || dropKinds.has(s.kind)
        || (s.classification === 'metadata'
          && !(opts.keepIcc && s.kind === 'iCCP' && s.icc === true));
      if (drop) { removed.push(s.kind); continue; }
      if (s.kind === 'SIGNATURE') { keep.push(b.subarray(s.offset, s.offset + s.length)); continue; }
      // 留下的 chunk 一律重算 CRC：输入 CRC 错的，输出修好；
      // 数据一个字节不动。
      keep.push(pngChunk(s.kind, b.subarray(s.offset + 8, s.offset + s.length - 4)));
    }
    if (!p.segments.some((x) => x.kind === 'IEND')) {
      keep.push(pngChunk('IEND', new Uint8Array(0)));
      warnings.push('Input had no IEND (truncated?); scrub appended IEND.');
      removed.push('IEND-appended');
    }
    if (p.warnings.some((w) => w.includes('CRC mismatch'))) {
      warnings.push('Input had CRC mismatch(es); chunk CRCs rewritten (data unchanged).');
    }
    if (p.coverage.unaccounted_nonzero_bytes > 0) removed.push('UNACCOUNTED');
    return ok({ bytes: concat(keep), removedSegments: removed, warnings });
  }
  if (p.format === 'heic' || p.format === 'avif') {
    // iloc holds absolute offsets into mdat, so dropping boxes would corrupt
    // the file. Zero metadata payloads in place; truncate trailing bytes.
    const plan = planIsobmffScrub(b, opts.keepIcc ?? false, keepProvenance);
    if (!plan.ok) return plan;
    const out = new Uint8Array(b.subarray(0, plan.value.truncateTo));
    for (const r of plan.value.zeroRanges) {
      if (r.offset < out.byteLength) out.fill(0, r.offset, Math.min(out.byteLength, r.offset + r.length));
    }
    for (const patch of plan.value.patches) {
      if (patch.offset < out.byteLength) out[patch.offset] = patch.value;
    }
    return ok({ bytes: out, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'tiff') {
    // Rebuilt from rendering tags only; offsets recomputed, so
    // metadata values and unaccounted gaps have nowhere to hide.
    const rebuilt = rebuildTiff(b, opts.keepIcc ?? false);
    if (!rebuilt.ok) return rebuilt;
    return ok({ bytes: rebuilt.value.bytes,
      removedSegments: rebuilt.value.removed,
      warnings: [...warnings, ...rebuilt.value.warnings] });
  }
  if (p.format === 'gif') {
    // Keep header/colour tables, graphic control (canonical form),
    // loop extension, image blocks and trailer. Comment/plain-text/
    // application/unknown extensions drop; ICC only with keepIcc and
    // a structurally valid profile.
    for (const s of p.segments) {
      if (s.kind === 'HEADER') {
        const head = new Uint8Array(b.subarray(s.offset, s.offset + s.length));
        if (head.byteLength > 12) head[12] = 0; // aspect-ratio stash byte
        keep.push(head);
        continue;
      }
      if (s.kind === 'IMAGE') {
        // Clear image-descriptor reserved bits, keep the rest verbatim.
        if (s.length > 9 && (b[s.offset + 9]! & 0x18) !== 0) {
          const head = new Uint8Array(b.subarray(s.offset, s.offset + 10));
          head[9] = head[9]! & ~0x18;
          keep.push(concat([head, b.subarray(s.offset + 10, s.offset + s.length)]));
        } else {
          keep.push(b.subarray(s.offset, s.offset + s.length));
        }
        continue;
      }
      if (s.kind === 'GCT' || s.kind === 'NETSCAPE' || s.kind === 'TRAILER') {
        keep.push(b.subarray(s.offset, s.offset + s.length));
        continue;
      }
      if (s.kind === 'GCE') {
        // Canonical 8-byte form; extra sub-blocks (a stash) are cut
        // and reserved packed bits cleared.
        if (s.length >= 8 && b[s.offset + 2] === 4) {
          const head = new Uint8Array(b.subarray(s.offset, s.offset + 7));
          head[3] = head[3]! & 0x1f;
          keep.push(concat([head, new Uint8Array([0])]));
          if (s.classification === 'metadata') removed.push('GCE-extra');
        } else {
          removed.push(s.kind);
        }
        continue;
      }
      if (s.kind === 'ICC' && opts.keepIcc && s.icc) {
        keep.push(b.subarray(s.offset, s.offset + s.length));
        continue;
      }
      removed.push(s.kind);
    }
    if (!p.segments.some((x) => x.kind === 'TRAILER')) {
      keep.push(new Uint8Array([0x3b]));
      warnings.push('Input had no GIF trailer (truncated?); scrub appended it.');
      removed.push('TRAILER-appended');
    }
    if (p.coverage.unaccounted_nonzero_bytes > 0) removed.push('UNACCOUNTED');
    return ok({ bytes: concat(keep), removedSegments: removed, warnings });
  }
  // webp: rebuild RIFF, clear VP8X flags for dropped chunks, fix RIFF size
  const dropKinds = opts.keepIcc ? WEBP_DROP_KEEP_ICC : WEBP_DROP;
  const chunks: Uint8Array[] = [];
  const segs = p.segments;
  // Frames that will actually survive (image sub-chunk present):
  // the VP8X animation flag / ANIM chunk must not outlive them.
  let keptFrames = 0;
  for (let idx = 0; idx < segs.length; idx++) {
    const x = segs[idx]!;
    if (x.kind !== 'ANMF' || x.duplicate || x.classification === 'metadata') continue;
    for (let k = idx + 1; k < segs.length && segs[k]!.kind.startsWith('ANMF/'); k++) {
      if ((segs[k]!.kind === 'ANMF/VP8' || segs[k]!.kind === 'ANMF/VP8L')
          && !segs[k]!.duplicate) { keptFrames++; break; }
    }
  }
  for (let idx = 0; idx < segs.length; idx++) {
    const s = segs[idx]!;
    if (s.kind === 'RIFF' || s.classification === 'trailing') { if (s.classification === 'trailing') removed.push(s.kind); continue; }
    if (s.kind.startsWith('ANMF/')) continue; // handled with the parent frame
    if (s.duplicate) { removed.push(s.kind); continue; }
    if (s.kind === 'ANMF') {
      if (s.classification === 'metadata') { removed.push(s.kind); continue; }
      // Rebuild the frame: 16-byte header + kept sub-chunks only.
      // Reserved flag bits in the header are cleared.
      const frameHeader = new Uint8Array(b.subarray(s.offset + 8, s.offset + 8 + 16));
      frameHeader[15] = frameHeader[15]! & 0x03;
      const subs: Uint8Array[] = [];
      let hasImageSub = false;
      for (let k = idx + 1; k < segs.length && segs[k]!.kind.startsWith('ANMF/'); k++) {
        const sub = segs[k]!;
        const subKind = sub.kind.slice(5);
        const dropSub = sub.duplicate
          || (dropKinds.has(subKind) && !(opts.keepIcc && subKind === 'ICCP' && sub.icc))
          || (sub.classification === 'metadata'
            && !(opts.keepIcc && subKind === 'ICCP' && sub.icc)
            && !(keepProvenance && sub.provenance));
        if (dropSub) { removed.push(sub.kind); continue; }
        if (subKind === 'VP8' || subKind === 'VP8L') hasImageSub = true;
        subs.push(cleanWebpChunk(b, sub));
      }
      if (!hasImageSub) { removed.push(s.kind); continue; }
      chunks.push(riffChunk('ANMF', concat([frameHeader, ...subs])));
      continue;
    }
    if (s.kind === 'VP8X' || s.kind === 'ANIM') {
      if (s.kind === 'ANIM' && keptFrames === 0) { removed.push(s.kind); continue; }
      // Canonical length only (short payloads padded, was rebuilt
      // short and stayed malformed); clear flags for dropped types.
      const want = s.kind === 'VP8X' ? 10 : 6;
      const data = new Uint8Array(want);
      data.set(b.subarray(s.offset + 8,
        s.offset + 8 + Math.min(want, Math.max(0, s.length - 8))));
      if (s.kind === 'VP8X' && data.byteLength >= 1) {
        let flags = data[0]!;
        flags &= ~VP8X_FLAG.EXIF & ~VP8X_FLAG.XMP & ~VP8X_RESERVED_FLAG_MASK;
        // ICC flag 只在真 ICC 真留下了才留，假 ICCP 被删 flag 也清
        const iccKept = opts.keepIcc && segs.some((x) => x.kind === 'ICCP' && x.icc);
        if (!iccKept) flags &= ~VP8X_FLAG.ICC;
        if (keptFrames === 0) flags &= ~VP8X_FLAG.ANIM;
        data[0] = flags;
        // Reserved payload bytes 1-3 must be zero.
        for (let k = 1; k < Math.min(4, data.byteLength); k++) data[k] = 0;
      }
      if (s.classification === 'metadata') removed.push(s.kind);
      chunks.push(riffChunk(s.kind === 'VP8X' ? 'VP8X' : 'ANIM', data));
      continue;
    }
    if ((dropKinds.has(s.kind) && !(opts.keepIcc && s.kind === 'ICCP' && s.icc))
        || (s.classification === 'metadata'
          && !(opts.keepIcc && s.kind === 'ICCP' && s.icc)
          && !(keepProvenance && s.provenance))) {
      removed.push(s.kind); continue;
    }
    chunks.push(cleanWebpChunk(b, s));
  }
  if (p.coverage.unaccounted_nonzero_bytes > 0) removed.push('UNACCOUNTED');
  const body = concat([WEBP_MAGIC, ...chunks]);
  const header = new Uint8Array(8);
  header.set(RIFF_MAGIC);
  new DataView(header.buffer).setUint32(4, body.byteLength, true);
  return ok({ bytes: concat([header, body]), removedSegments: removed, warnings });
}
