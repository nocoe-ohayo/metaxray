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
import { planMp4Scrub } from '../audit/formats/mp4.js';
import { planMp3Scrub } from '../audit/formats/mp3.js';
import { planFlacScrub } from '../audit/formats/flac.js';
import { planWavScrub } from '../audit/formats/wav.js';
import { planOggScrub } from '../audit/formats/ogg.js';
import { planMatroskaScrub } from '../audit/formats/matroska.js';
import { planPdfScrub } from '../audit/formats/pdf.js';
import { planAviScrub } from '../audit/formats/avi.js';
import { planPsdScrub } from '../audit/formats/psd.js';
import { planBmpScrub } from '../audit/formats/bmp.js';
import { planIcoScrub } from '../audit/formats/ico.js';
import { planTgaScrub } from '../audit/formats/tga.js';
import { planAiffScrub } from '../audit/formats/aiff.js';
import { planMidiScrub } from '../audit/formats/midi.js';
import { planPnmScrub } from '../audit/formats/pnm.js';
import { planAuScrub } from '../audit/formats/au.js';
import { planRtfScrub } from '../audit/formats/rtf.js';
import { planZipDocScrub } from '../audit/formats/zipdoc.js';
import { planExrScrub } from '../audit/formats/exr.js';
import { planAsfScrub } from '../audit/formats/asf.js';
import { planHdrScrub } from '../audit/formats/hdr.js';
import { planJxlScrub } from '../audit/formats/jxl.js';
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
    // Precision/components decoders reject: no canonical form to
    // keep, drop it (output then has no SOF and scrub refuses).
    if ((payload[0] !== 8 && payload[0] !== 12)
        || payload[5] === 0 || payload[5]! > 4) return null;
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
  // A husk is not a scrubbed photo. The regex used to miss
  // "PNG: no IHDR" / "no IHDR chunk" / "no valid dimensions" /
  // "no meta/moov", so a PNG whose IHDR chunk type was overwritten
  // scrubbed "ok" into a file no decoder opens. Any Missing*
  // finding in the output means the same thing in every format.
  const missing = again.value.findings.filter(
    (f) => f.key.startsWith('Missing'));
  const noImage = missing.length > 0 || damage.some((d) =>
    /no movi|no merged image|no pixel|no icon|no COMM|no SSND|no scan data|no IDAT|no IHDR|no image chunk|no mdat payload|no SOF|no image block|no complete image|no strip\/tile|no page IFD|no valid dimensions|invalid IHDR|no moov|no mdat|no svg root|no audio frames|no audio data|no rtf document|no document part|no opf|no content\.xml|no fmt chunk|no data chunk|no audio packets|no tracks|no cluster|no catalog|no \/Pages/.test(d));
  if (noImage) {
    return err('MALFORMED', `scrub output has no image data left: ${damage.join('; ')}`);
  }
  if (damage.length > 0) {
    r.value.warnings.push(`Scrub output still has structural damage: ${damage.join('; ')}`);
  }
  // Findings that survive scrub on purpose (unmapped HEIC mdat,
  // IDAT that does not match IHDR, ...) must not be silent: the
  // caller may only look at ok/warnings. Provenance kept by choice
  // and a kept ICC profile are already warned about separately.
  const retained = again.value.findings.filter((f) =>
    !((opts.keepProvenance ?? true)
      && (f.ruleId === 'META-C2PA-011' || f.ruleId === 'META-AI-012'))
    && !(opts.keepIcc && f.ruleId === 'META-ICC-007'));
  if (retained.length > 0) {
    const shown = retained.slice(0, 4)
      .map((f) => `${f.key} (${f.severity})`).join(', ');
    r.value.warnings.push(
      `Scrub output still has ${retained.length} finding(s): ${shown}`
      + `${retained.length > 4 ? ', …' : ''} — not fully clean, check the re-audit.`);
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
      // Duplicate JFIF/Adobe/SOF: dropped outright, never rebuilt
      // canonical (that would keep the second frame header).
      if (s.duplicate) { removed.push(s.kind); continue; }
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
        // Fill bytes (FF runs) collapse to one FF: entropy data
        // never needs FF FF (stuffed is FF00), so a run is pure
        // encoding channel. Decoded pixels do not change.
        const bad = rstAnomalies(b, s.offset, s.offset + s.length, dri);
        let hasFill = s.length > 0 && b[s.offset + s.length - 1] === 0xff;
        for (let j = s.offset; !hasFill && j + 1 < s.offset + s.length; j++) {
          if (b[j] === 0xff && b[j + 1] === 0xff) hasFill = true;
        }
        if (bad.length === 0 && !hasFill) {
          keep.push(b.subarray(s.offset, s.offset + s.length)); continue;
        }
        const badAt = new Map(bad.map((a) => [a.offset, a.expected]));
        const parts: Uint8Array[] = [];
        let cursor = s.offset;
        let j = s.offset;
        // Trailing FFs at the end of the scan segment are fill
        // before the next marker (the marker's own FF is the next
        // segment): entropy FF is always stuffed FF00, so a scan
        // never legitimately ends in FF. Drop the whole run.
        let end = s.offset + s.length;
        while (end > s.offset && b[end - 1] === 0xff) end--;
        while (j + 1 < end) {
          j = b.indexOf(0xff, j);
          if (j < 0 || j + 1 >= end) break;
          const n = b[j + 1]!;
          if (n === 0xff) {
            // Drop this fill FF, keep the run's last FF + marker.
            parts.push(b.subarray(cursor, j));
            cursor = j + 1;
            j += 1;
            continue;
          }
          if (n >= 0xd0 && n <= 0xd7 && badAt.has(j)) {
            const expected = badAt.get(j)!;
            if (expected === null) {
              parts.push(b.subarray(cursor, j));
            } else {
              parts.push(b.subarray(cursor, j + 1),
                new Uint8Array([0xd0 + expected]));
            }
            cursor = j + 2;
          }
          j += 2;
        }
        parts.push(b.subarray(cursor, end));
        keep.push(concat(parts));
        if (bad.length > 0) removed.push('RST-sequence');
        if (hasFill) removed.push('fill-bytes');
        continue;
      }
      if ((s.kind === 'APP0' || s.kind === 'APP14')
          && s.classification === 'image') {
        // Kept JFIF/Adobe header, canonicalised: JFIF density back
        // to 1x1 unit 0 (DPI is metadata, same as PNG pHYs), Adobe
        // reserved flags zeroed. Version/transform stay.
        const seg = new Uint8Array(b.subarray(s.offset, s.offset + s.length));
        let changed = false;
        if (s.kind === 'APP0' && seg.byteLength === 18) {
          // payload at +4: JFIF\0 ver(2) unit(1) xdens(2) ydens(2) thumb(2)
          if (seg[11] !== 0 || seg[12] !== 0 || seg[13] !== 1
              || seg[14] !== 0 || seg[15] !== 1) {
            seg[11] = 0; seg[12] = 0; seg[13] = 1; seg[14] = 0; seg[15] = 1;
            changed = true;
          }
        }
        if (s.kind === 'APP14' && seg.byteLength === 16) {
          for (let k = 11; k <= 14; k++) {
            if (seg[k] !== 0) { seg[k] = 0; changed = true; }
          }
        }
        if (changed) removed.push(`${s.kind}-canonical`);
        keep.push(seg);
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
        let canonical = s.kind === 'IHDR'
          ? (data.byteLength >= 13 ? data.subarray(0, 13)
            : concat([data, new Uint8Array(13 - data.byteLength)]))
          : s.kind === 'PLTE' ? data.subarray(0, Math.min(768, data.byteLength - (data.byteLength % 3)))
          : new Uint8Array(0);
        if (s.kind === 'IHDR' && canonical.byteLength === 13) {
          // Compression/filter only have one legal value (0) and
          // interlace is 0/1: rewrite those bytes canonical. A bad
          // colour-type/bit-depth combo has no safe rewrite; it
          // stays, re-audit flags it, and scrub refuses the output.
          canonical = new Uint8Array(canonical);
          // Short IHDR padded with zeros left bit depth 0, which
          // is not legal either: default the missing tail to
          // 8-bit truecolour, no interlace.
          if (data.byteLength <= 8) canonical[8] = 8;
          if (data.byteLength <= 9) canonical[9] = 2;
          canonical[10] = 0; canonical[11] = 0;
          if (canonical[12]! > 1) canonical[12] = 0;
        }
        keep.push(pngChunk(s.kind, canonical));
        removed.push(s.kind);
        continue;
      }
      if (s.kind === 'acTL' && s.classification === 'metadata'
          && s.length === 20
          && !p.segments.some((x) => x.kind === 'IDAT' && x.offset < s.offset)) {
        // Frame-count mismatch: rewrite num_frames to the real
        // fcTL count instead of dropping acTL and orphaning frames.
        const data = new Uint8Array(b.subarray(s.offset + 8, s.offset + 16));
        const frames = p.segments.filter((x) => x.kind === 'fcTL').length;
        new DataView(data.buffer).setUint32(0, frames, false);
        keep.push(pngChunk('acTL', data));
        removed.push('acTL-count');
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
  if (p.format === 'svg') {
    // Cut the metadata spans the parser marked; drawing, script,
    // style and text bytes pass through untouched.
    for (const s of p.segments) {
      if (s.classification === 'metadata' || s.classification === 'trailing') {
        removed.push(s.kind);
        continue;
      }
      keep.push(b.subarray(s.offset, s.offset + s.length));
    }
    return ok({ bytes: concat(keep), removedSegments: removed, warnings });
  }
  if (p.format === 'mp4' || p.format === 'mov') {
    // Rename metadata boxes to free + zero payloads in place; media
    // bytes and stco/co64 chunk offsets never move (see mp4.ts).
    const plan = planMp4Scrub(b, keepProvenance);
    if (!plan.ok) return plan;
    const out = new Uint8Array(b.subarray(0, plan.value.truncateTo));
    for (const f of plan.value.freeAt) {
      if (f.offset + 8 <= out.byteLength) {
        out.set([0x66, 0x72, 0x65, 0x65], f.offset + 4); // 'free'
      }
      const start = f.offset + f.headerSize;
      const end = Math.min(out.byteLength, f.offset + f.size);
      if (start < end) out.fill(0, start, end);
    }
    for (const z of plan.value.zeroRanges) {
      if (z.offset < out.byteLength) {
        out.fill(0, z.offset, Math.min(out.byteLength, z.offset + z.length));
      }
    }
    return ok({ bytes: out, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'flac') {
    const plan = planFlacScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'wav') {
    // Keep fmt/fact/data payload bytes verbatim, drop LIST/bext/
    // iXML/axml/ID3/unknown chunks, rewrite the RIFF size (see wav.ts).
    const plan = planWavScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'ogg') {
    // Tags packet swapped for an empty one, stream re-paged with
    // fresh CRCs, audio packets byte for byte (see ogg.ts).
    const plan = planOggScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'mkv' || p.format === 'webm') {
    // Metadata elements become same-length Void, offsets never
    // move, cluster bytes never change (see matroska.ts).
    const plan = planMatroskaScrub(b, p.format);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'pdf') {
    // Rebuilt with live objects only: Info/XMP/attachments/scripts/
    // form+annotation values out, content streams byte for byte,
    // superseded revisions gone (see pdf.ts).
    const plan = planPdfScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'avi') {
    // Metadata chunks renamed JUNK + zeroed in place; movi bytes
    // and every index offset stay put (see avi.ts).
    const plan = planAviScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'psd') {
    // Resources cut to a rendering whitelist, layer names zeroed
    // in place, merged image bytes untouched (see psd.ts).
    const plan = planPsdScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'bmp') {
    const plan = planBmpScrub(b, opts.keepIcc ?? false);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'ico') {
    const plan = planIcoScrub(b, opts.keepIcc ?? false, keepProvenance);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'tga') {
    // Header rebuilt (id/origin/interleaving gone), colormap +
    // pixels verbatim, extension/developer/footer dropped.
    const plan = planTgaScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'aiff') {
    // Text/comment/appl/id3 chunks drop, marker names emptied,
    // SSND offset gap + frame-count tail cut, audio verbatim.
    const plan = planAiffScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'midi') {
    // Text meta events drop, deltas fold into the next kept
    // event so timing doesnt move, notes byte for byte.
    const plan = planMidiScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'pnm') {
    // Canonical header, comments/pam fields/trailing gone,
    // raster verbatim (ascii samples re-emitted same values).
    const plan = planPnmScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'au') {
    // Annotation cut, header back to 24 bytes, audio verbatim.
    const plan = planAuScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'rtf') {
    // Info/generator/userprops/revtbl/rsid/template/datastore
    // groups + inline rsids cut, body bytes verbatim.
    const plan = planRtfScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'docx' || p.format === 'xlsx' || p.format === 'pptx'
      || p.format === 'epub' || p.format === 'odt' || p.format === 'ods'
      || p.format === 'odp') {
    // Zip rebuilt, kept entries' compressed bytes verbatim,
    // props emptied, comments/customXml/embeddings dropped,
    // author/date/rsid attrs out of the body xml.
    const plan = planZipDocScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'exr') {
    // Rendering-whitelist header attributes stay verbatim,
    // every other attribute drops, chunk offset table is
    // rewritten and pixel chunks copied byte for byte.
    const plan = planExrScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'wma' || p.format === 'wmv' || p.format === 'asf') {
    // Metadata objects become same-length Padding + zeroed
    // payloads in place; packets/index offsets never move.
    const plan = planAsfScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'hdr') {
    // Rendering header lines stay, comments/software/unknown
    // vars drop, pixel scanlines verbatim, trailing cut.
    const plan = planHdrScrub(b);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'jxl') {
    // Whitelist rebuild: signature/ftyp canonical, jxll and the
    // codestream box(es) verbatim, exif/xml/jbrd/brob/unknown
    // boxes dropped. Naked codestream passes through untouched.
    const plan = planJxlScrub(b, keepProvenance);
    if (!plan.ok) return plan;
    return ok({ bytes: plan.value.bytes, removedSegments: plan.value.removed,
                warnings: [...warnings, ...plan.value.warnings] });
  }
  if (p.format === 'mp3') {
    // Cut ID3v2 head / ID3v1+APE tail / junk between frames; keep
    // the MPEG frame bytes exactly as they were (see mp3.ts).
    const plan = planMp3Scrub(b);
    if (!plan.ok) return plan;
    for (const r of plan.value.keepRanges) {
      keep.push(b.subarray(r.offset, r.offset + r.length));
    }
    return ok({ bytes: concat(keep), removedSegments: plan.value.removed,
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
      if (s.kind === 'IMAGE' && s.classification === 'metadata') {
        // Zero-size / bad-LZW-code-size frame: not image data.
        removed.push(s.kind);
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
      if (s.duplicate) { removed.push(s.kind); continue; }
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
        // Alpha/animation flags describe chunks that actually
        // survive: set them when the chunk stays, clear when the
        // orphan chunk was dropped. A flag pointing at nothing is
        // both invalid and a free bit.
        const alphKept = segs.some((x) =>
          (x.kind === 'ALPH' || x.kind === 'ANMF/ALPH')
          && x.classification === 'image' && !x.duplicate);
        flags = alphKept ? flags | VP8X_FLAG.ALPHA
          : flags & ~VP8X_FLAG.ALPHA;
        flags = keptFrames > 0 ? flags | VP8X_FLAG.ANIM
          : flags & ~VP8X_FLAG.ANIM;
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
