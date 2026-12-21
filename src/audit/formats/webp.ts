import type { ParsedMedia, Result, Segment, Finding, } from '../../types.js';
import { ok, err, bytesPreview, asciiAt, pushSegment, newTagSink, addTag, addTags, finishTags, capWarnings, maxDims, MAX_SEGMENTS } from '../../types.js';
import { isIccProfile } from '../icc.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
} from '../provenance.js';
import {
  computeCoverage, segmentIntervals, unaccountedFinding, type CoverageInterval,
} from '../coverage.js';

// VP8X feature flags (first payload byte): ICC 0x20, Alpha 0x10, EXIF 0x08, XMP 0x04, Animation 0x02
export const VP8X_FLAG = { ICC: 0x20, ALPHA: 0x10, EXIF: 0x08, XMP: 0x04, ANIM: 0x02 } as const;

const KNOWN = new Set(['VP8 ', 'VP8L', 'VP8X', 'ANIM', 'ANMF', 'ALPH', 'EXIF', 'XMP ', 'ICCP']);
// Fixed-size chunks: VP8X is exactly 10 bytes, ANIM exactly 6. A longer
// payload is a stash with a friendly name; scrub rebuilds canonical.
const FIXED_LENGTH: Record<string, number> = { VP8X: 10, ANIM: 6 };
// Chunks that may appear at most once at top level. A second VP8X
// must not rewrite the canvas size, and a second image chunk is a
// stash behind a trusted name. ANMF repeats per frame, so it is out.
const SINGLETON = new Set(['VP8X', 'ANIM', 'VP8 ', 'VP8L', 'ALPH', 'EXIF', 'XMP ', 'ICCP']);
// VP8X flag bits outside ICC/Alpha/EXIF/XMP/Animation are reserved.
export const VP8X_RESERVED_FLAG_MASK = 0xc1;

export function parseWebp(b: Uint8Array): Result<ParsedMedia> {
  const fourcc = (o: number): string => asciiAt(b, o);
  if (b.byteLength < 12 || fourcc(0) !== 'RIFF' || fourcc(8) !== 'WEBP') return err('MALFORMED', 'WebP: bad RIFF/WEBP header');
  const u32le = (o: number): number => (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
  const riffEnd = Math.min(b.byteLength, 8 + u32le(4));
  const segments: Segment[] = [{ offset: 0, length: 12, kind: 'RIFF', label: 'RIFF/WEBP header', classification: 'structural' }];
  const sink = newTagSink(); const warnings: string[] = []; const extra: Finding[] = [];
  if (8 + u32le(4) > b.byteLength) {
    warnings.push('WebP: RIFF size exceeds file size');
    // Warning-only audited 0/clean on a malformed container.
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 4, length: 4, key: 'RiffSizeMismatch',
      preview: `RIFF size ${u32le(4)} exceeds file size ${b.byteLength - 8}`,
      remediation: 'Scrub rewrites the RIFF size; verify the image decodes' });
  }
  let dimensions: ParsedMedia['dimensions'];
  let upper: ParsedMedia['pixelUpperBound'];
  let sawImage = false;
  const seenSingleton = new Set<string>();
  // Exactly one image form: still (VP8/VP8L) or animation (ANMF).
  // A VP8 chunk appended after a VP8L (or ANMF after a still) is an
  // unused carrier decoders ignore; it used to audit clean and
  // survive scrub verbatim.
  let imageForm: string | null = null;
  // ALPH sub-chunks per frame, judged after the frame is parsed:
  // alpha data only renders next to a lossy VP8 image chunk.
  const frameAlph: Array<{ seg: Segment; frameImage: string | null }> = [];
  // Pad/reserved bytes that are nonzero get reclassified as metadata
  // in the coverage accounting, not hidden inside the image chunk.
  const reservedIntervals: CoverageInterval[] = [];
  let i = 12;
  let trailingStart = riffEnd;

  // Odd-length chunks carry one pad byte, which the spec says is 0.
  // A nonzero pad is a 1-byte-per-chunk stash; report and zero it.
  const checkPad = (offset: number, len: number, limit: number, label: string): void => {
    if (len % 2 === 0) return;
    const padAt = offset + 8 + len;
    if (padAt < limit && b[padAt] !== 0) {
      addTag(sink, { key: `NonZeroPad${label}`,
        value: `pad byte 0x${b[padAt]!.toString(16).padStart(2, '0')} after ${label} chunk`,
        offset: padAt, length: 1 });
      reservedIntervals.push({ offset: padAt, length: 1, classification: 'metadata', priority: 2 });
    }
  };

  const tagChunk = (type: string, data: Uint8Array, offset: number, totalLen: number): void => {
    if (type === 'EXIF') {
      const r = parseExif(data, offset + 8);
      addTags(sink, r.tags); warnings.push(...r.warnings);
      for (const hit of scanProvenance(data)) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset, length: totalLen });
      }
      if (r.tags.length === 0) addTag(sink, { key: 'Make', value: bytesPreview(data, 80), offset, length: totalLen });
    } else if (type === 'XMP ') {
      addTag(sink, { key: 'XMP', value: bytesPreview(data, 200), offset, length: totalLen });
      addTags(sink, xmpTags(data, offset, totalLen));
    } else if (type === 'ICCP') {
      if (isIccProfile(data)) {
        addTag(sink, { key: 'ICCProfile', value: `${data.byteLength} bytes`, offset, length: totalLen });
      } else {
        addTag(sink, { key: 'UnknownChunkICCP',
          value: `fake/invalid ICC profile (${data.byteLength} bytes)`, offset, length: totalLen });
      }
    }
  };

  // ANMF payload: 16-byte frame header, then sub-chunks in the same
  // RIFF chunk format. EXIF/XMP/unknown sub-chunks inside a frame are
  // metadata carriers exactly like their top-level counterparts.
  const parseAnmf = (start: number, len: number): boolean => {
    const end = start + 8 + len;
    if (len < 16) {
      addTag(sink, { key: 'UnknownChunkANMF', value: `malformed ANMF (${len} bytes)`, offset: start, length: 8 + len });
      return false;
    }
    // 帧头里 w-1/h-1 也是尺寸声明，进上界（画布小、帧大别想绕）
    const u24 = (o: number): number => b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16);
    upper = maxDims(upper, 1 + u24(start + 14), 1 + u24(start + 17));
    // Frame-header flags byte: 6 reserved bits + disposal + blending.
    // Reserved bits set = stash; scrub clears them.
    if ((b[start + 8 + 15]! & 0xfc) !== 0) {
      addTag(sink, { key: 'ReservedBytesANMF',
        value: `ANMF reserved flag bits 0x${(b[start + 23]! & 0xfc).toString(16)}`,
        offset: start + 23, length: 1 });
      reservedIntervals.push({ offset: start + 23, length: 1,
        classification: 'metadata', priority: 2 });
    }
    let frameHasImage = false;
    let frameImageType: string | null = null;
    const alphSegs: Segment[] = [];
    let j = start + 8 + 16;
    let okParse = true;
    const seenSub = new Set<string>();
    while (j + 8 <= end) {
      const sub = fourcc(j); const subLen = u32le(j + 4);
      if (j + 8 + subLen > end) { okParse = false; break; }
      const subData = b.subarray(j + 8, j + 8 + subLen);
      const subSegLen = Math.min(8 + subLen + (subLen % 2), end - j);
      const badFixed = FIXED_LENGTH[sub] !== undefined && subLen !== FIXED_LENGTH[sub];
      // VP8X/ANIM/ANMF have no business inside a frame.
      const misplaced = sub === 'VP8X' || sub === 'ANIM' || sub === 'ANMF';
      // One image sub-chunk per frame: VP8 *and* VP8L in one frame
      // means one of them is an unused carrier.
      const duplicateSub = ((sub === 'VP8 ' || sub === 'VP8L')
          && (seenSub.has('VP8 ') || seenSub.has('VP8L')))
        || (sub === 'ALPH' && seenSub.has('ALPH'));
      if (sub === 'VP8 ' || sub === 'VP8L' || sub === 'ALPH') seenSub.add(sub);
      if ((sub === 'VP8 ' || sub === 'VP8L') && !duplicateSub) frameHasImage = true;
      const meta = sub === 'EXIF' || sub === 'XMP ' || sub === 'ICCP' || !KNOWN.has(sub) || badFixed || misplaced || duplicateSub;
      const subSeg: Segment = { offset: j, length: subSegLen, kind: `ANMF/${sub.trim()}`,
        label: `ANMF/${sub}`, classification: meta ? 'metadata' : 'image',
        preview: bytesPreview(subData), ...(duplicateSub ? { duplicate: true } : {}),
        ...(sub === 'ICCP' && isIccProfile(subData) ? { icc: true } : {}) };
      if (!pushSegment(segments, subSeg)) return false;
      if (sub === 'ALPH' && !duplicateSub) alphSegs.push(subSeg);
      if ((sub === 'VP8 ' || sub === 'VP8L') && !duplicateSub) {
        frameImageType = sub;
        // VP8L version bits / dimensions inside a frame count too;
        // scrub already cleared the bits, audit said nothing.
        if (sub === 'VP8L' && subLen >= 5 && subData[0] === 0x2f) {
          const bits = subData[1]! | (subData[2]! << 8)
            | (subData[3]! << 16) | (subData[4]! << 24);
          upper = maxDims(upper, (bits & 0x3fff) + 1,
            ((bits >>> 14) & 0x3fff) + 1);
          if ((bits >>> 29) !== 0) {
            addTag(sink, { key: 'ReservedBytesVP8L',
              value: `ANMF/VP8L version bits ${bits >>> 29}`,
              offset: j + 12, length: 1 });
          }
        }
      }
      checkPad(j, subLen, end, `ANMF/${sub.trim()}`);
      if (duplicateSub) {
        addTag(sink, { key: `DuplicateChunkANMF${sub.trim()}`, value: bytesPreview(subData, 120), offset: j, length: 8 + subLen });
      } else if (!KNOWN.has(sub) || badFixed || misplaced) {
        addTag(sink, { key: `UnknownChunk${sub.trim()}`, value: bytesPreview(subData, 120), offset: j, length: 8 + subLen });
      } else {
        tagChunk(sub, subData, j, 8 + subLen);
      }
      j += 8 + subLen + (subLen % 2);
    }
    for (const seg of alphSegs) {
      frameAlph.push({ seg, frameImage: frameImageType });
    }
    if (!frameHasImage) {
      // A frame with no image sub-chunk is not image data; it used
      // to set sawImage and audit clean.
      addTag(sink, { key: 'UnknownChunkANMF',
        value: 'ANMF frame with no VP8/VP8L image sub-chunk',
        offset: start, length: 8 + len });
      okParse = false;
    } else {
      sawImage = true;
    }
    if (j < end) {
      // Leftover bytes inside the frame that hold no sub-chunk header.
      if (!pushSegment(segments, { offset: j, length: end - j, kind: 'ANMF/UNKNOWN',
        label: 'ANMF leftover', classification: 'metadata',
        preview: bytesPreview(b.subarray(j, end)) })) return false;
      addTag(sink, { key: 'UnknownChunkANMF', value: bytesPreview(b.subarray(j, end), 120), offset: j, length: end - j });
      okParse = false;
    }
    return okParse;
  };

  while (i + 8 <= riffEnd) {
    const type = fourcc(i); const len = u32le(i + 4);
    if (i + 8 + len > riffEnd) {
      warnings.push(`WebP: chunk ${type.trim()} overruns RIFF size at ${i}`);
      trailingStart = i;
      break;
    }
    const data = b.subarray(i + 8, i + 8 + len);
    const badFixed = FIXED_LENGTH[type] !== undefined && len !== FIXED_LENGTH[type];
    if (badFixed) warnings.push(`WebP: ${type.trim()} length ${len} violates spec; treated as metadata carrier`);
    const badAnmf = type === 'ANMF' && len < 16;
    // VP8 vs VP8L are different still-image encodings: one file
    // gets exactly one of them (or ANMF frames), never a mix.
    const form = type === 'VP8 ' || type === 'VP8L' ? type
      : type === 'ANMF' ? 'anim' : null;
    const secondForm = form !== null && imageForm !== null && form !== imageForm;
    if (form !== null && imageForm === null) imageForm = form;
    const duplicate = (SINGLETON.has(type) && seenSingleton.has(type)) || secondForm;
    if (SINGLETON.has(type)) seenSingleton.add(type);
    if (duplicate) warnings.push(`WebP: duplicate ${type.trim()} chunk at ${i}; only the first is kept`);
    const meta = type === 'EXIF' || type === 'XMP ' || type === 'ICCP' || !KNOWN.has(type) || badFixed || badAnmf || duplicate;
    // WebP 没有标准 C2PA chunk。未知 chunk 里写 c2pa 字样就是未知
    // chunk，报 + 删，不给 provenance 的默认保留（以前给，洗白口）。
    const segLen = Math.min(8 + len + (len % 2), riffEnd - i);
    if (segLen < 8 + len + (len % 2)) warnings.push(`WebP: chunk ${type.trim()} missing pad byte`);
    if (!pushSegment(segments, { offset: i, length: segLen, kind: type.trim(), label: type,
      classification: meta ? 'metadata' : 'image', preview: bytesPreview(data),
      ...(duplicate ? { duplicate: true } : {}),
      ...(type === 'ICCP' && isIccProfile(data) ? { icc: true } : {}) })) {
      return err('MALFORMED', `WebP: more than ${MAX_SEGMENTS} chunks`, i);
    }
    checkPad(i, len, riffEnd, type.trim());
    if (duplicate && type !== 'EXIF' && type !== 'XMP ' && type !== 'ICCP') {
      addTag(sink, { key: `DuplicateChunk${type.trim()}`, value: bytesPreview(data, 120), offset: i, length: 8 + len });
    } else if (!KNOWN.has(type) || badFixed) {
      addTag(sink, { key: `UnknownChunk${type.trim()}`, value: bytesPreview(data, 120), offset: i, length: 8 + len });
    }
    if (type === 'ANMF') {
      const before = segments.length;
      if (!parseAnmf(i, len) && segments.length >= MAX_SEGMENTS) {
        return err('MALFORMED', `WebP: more than ${MAX_SEGMENTS} chunks`, i);
      }
      void before;
    } else if (type === 'VP8X' && len >= 10) {
      const w = 1 + (data[4]! | (data[5]! << 8) | (data[6]! << 16));
      const h = 1 + (data[7]! | (data[8]! << 8) | (data[9]! << 16));
      upper = maxDims(upper, w, h); // 重复 VP8X 的大尺寸也算上界
      if (!duplicate && !dimensions) dimensions = { width: w, height: h };
      if (duplicate) { /* tag 已在上面 duplicate 分支报了 */ }
      else {
      const flags = data[0]!;
      if (flags & VP8X_FLAG.EXIF) addTag(sink, { key: 'VP8X-EXIF-flag', value: 'set', offset: i, length: 8 + len });
      if (flags & VP8X_FLAG.XMP) addTag(sink, { key: 'XMP', value: 'VP8X flag set', offset: i, length: 8 + len });
      // Payload bytes 1-3 are reserved (must be 0), as are the flag
      // bits outside the five feature flags.
      if ((flags & VP8X_RESERVED_FLAG_MASK) !== 0
          || data[1] !== 0 || data[2] !== 0 || data[3] !== 0) {
        addTag(sink, { key: 'ReservedBytesVP8X',
          value: `flags 0x${flags.toString(16).padStart(2, '0')}, reserved ${bytesPreview(data.subarray(1, 4))}`,
          offset: i + 8, length: 4 });
        reservedIntervals.push({ offset: i + 9, length: 3, classification: 'metadata', priority: 2 });
      }
      }
    } else if (type === 'VP8L' && len >= 5 && data[0] === 0x2f) {
      const bits = data[1]! | (data[2]! << 8) | (data[3]! << 16) | (data[4]! << 24);
      sawImage = true;
      upper = maxDims(upper, (bits & 0x3fff) + 1, ((bits >>> 14) & 0x3fff) + 1);
      if (!dimensions && !duplicate) {
        dimensions = { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
      }
      // Top 3 bits of the header word are a version that must be 0.
      if ((bits >>> 29) !== 0) {
        addTag(sink, { key: 'ReservedBytesVP8L',
          value: `version bits ${bits >>> 29}`, offset: i + 12, length: 1 });
        reservedIntervals.push({ offset: i + 12, length: 1, classification: 'metadata', priority: 2 });
      }
    } else if (type === 'VP8 ' && len >= 10 && data[3] === 0x9d && data[4] === 0x01 && data[5] === 0x2a) {
      sawImage = true;
      const w = (data[6]! | (data[7]! << 8)) & 0x3fff;
      const h = (data[8]! | (data[9]! << 8)) & 0x3fff;
      upper = maxDims(upper, w, h);
      if (!dimensions && !duplicate) dimensions = { width: w, height: h };
    } else if (!duplicate || type === 'EXIF' || type === 'XMP ' || type === 'ICCP') {
      // Duplicate metadata chunks still get their contents reported;
      // duplicate image/VP8X/ANIM chunks were tagged above.
      tagChunk(type, data, i, 8 + len);
    }
    i += 8 + len + (len % 2);
  }
  if (trailingStart === riffEnd && i < riffEnd) {
    // Bytes inside the RIFF size that hold no chunk header: coverage
    // counts them unaccounted, scrub rebuilds without them.
    warnings.push(`WebP: ${riffEnd - i} leftover byte(s) inside RIFF size`);
  }
  if (trailingStart < b.byteLength) {
    if (!pushSegment(segments, { offset: trailingStart, length: b.byteLength - trailingStart, kind: 'TRAILING', label: 'Bytes after RIFF size', classification: 'trailing', preview: bytesPreview(b.subarray(trailingStart)) })) {
      return err('MALFORMED', `WebP: more than ${MAX_SEGMENTS} chunks`, trailingStart);
    }
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: trailingStart, length: b.byteLength - trailingStart, key: 'TrailingBytes', preview: bytesPreview(b.subarray(trailingStart)), remediation: 'Truncate to RIFF size (either mode)' });
  }
  // Orphan alpha/animation chunks and VP8X flags that do not match
  // the chunks present. ALPH only renders next to a lossy VP8 chunk
  // in an extended (VP8X) file; next to VP8L (alpha already inside)
  // or with no image at all it is an unused carrier — it used to
  // audit clean and survive scrub byte for byte.
  {
    const vp8x = segments.find((s) => s.kind === 'VP8X' && !s.duplicate);
    const flags = vp8x && vp8x.length > 8 ? b[vp8x.offset + 8]! : 0;
    const hasAnmf = segments.some((s) => s.kind === 'ANMF');
    const hasAlph = segments.some(
      (s) => s.kind === 'ALPH' || s.kind === 'ANMF/ALPH');
    for (const s of segments) {
      if (s.kind === 'ALPH' && !s.duplicate
          && !(vp8x && imageForm === 'VP8 ')) {
        s.classification = 'metadata';
        addTag(sink, { key: 'UnknownChunkALPH',
          value: `ALPH chunk with no VP8 image to attach to: ${s.preview ?? ''}`,
          offset: s.offset, length: s.length });
      }
      if (s.kind === 'ANIM' && !s.duplicate && !hasAnmf) {
        s.classification = 'metadata';
        addTag(sink, { key: 'UnknownChunkANIM',
          value: 'ANIM chunk with no ANMF frames',
          offset: s.offset, length: s.length });
      }
    }
    for (const fa of frameAlph) {
      if (!(vp8x && fa.frameImage === 'VP8 ')) {
        fa.seg.classification = 'metadata';
        addTag(sink, { key: 'UnknownChunkALPH',
          value: 'ANMF/ALPH with no VP8 frame image to attach to',
          offset: fa.seg.offset, length: fa.seg.length });
      }
    }
    if (vp8x) {
      const mismatch: string[] = [];
      if ((flags & VP8X_FLAG.ALPHA) && !hasAlph) mismatch.push('alpha flag set, no ALPH chunk');
      if (!(flags & VP8X_FLAG.ALPHA) && hasAlph
          && segments.some((s) => (s.kind === 'ALPH' || s.kind === 'ANMF/ALPH')
            && s.classification === 'image')) {
        mismatch.push('ALPH chunk present, alpha flag clear');
      }
      if ((flags & VP8X_FLAG.ICC)
          && !segments.some((s) => s.kind === 'ICCP')) {
        mismatch.push('ICC flag set, no ICCP chunk');
      }
      if ((flags & VP8X_FLAG.ANIM) && !hasAnmf) mismatch.push('animation flag set, no ANMF frames');
      if (!(flags & VP8X_FLAG.ANIM) && hasAnmf) mismatch.push('ANMF frames present, animation flag clear');
      for (const m of mismatch) {
        addTag(sink, { key: 'ReservedBytesVP8X', value: m,
          offset: vp8x.offset + 8, length: 1 });
      }
    }
  }
  if (!sawImage) {
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingImageData',
      preview: 'no VP8/VP8L/ANMF image chunk',
      remediation: 'Not a complete WebP; do not share as a photo' });
  }
  const tags = finishTags(sink);
  const coverage = computeCoverage(b,
    [...segmentIntervals(segments), ...reservedIntervals]);
  const unaccounted = unaccountedFinding(coverage);
  const findings = [...classifyTags(tags), ...extra,
    ...(unaccounted ? [unaccounted] : [])];
  const capped = capWarnings(warnings);
  return ok({ format: 'webp', segments, tags, findings, warnings: capped, coverage,
    ...(dimensions ? { dimensions } : {}),
    ...(upper ? { pixelUpperBound: upper } : {}) });
}
