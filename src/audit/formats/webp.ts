import type { ParsedMedia, Result, Segment, Finding, } from '../../types.js';
import { ok, err, bytesPreview, asciiAt, pushSegment, newTagSink, addTag, addTags, finishTags, capWarnings, MAX_SEGMENTS } from '../../types.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';

// VP8X feature flags (first payload byte): ICC 0x20, Alpha 0x10, EXIF 0x08, XMP 0x04, Animation 0x02
export const VP8X_FLAG = { ICC: 0x20, ALPHA: 0x10, EXIF: 0x08, XMP: 0x04, ANIM: 0x02 } as const;

const KNOWN = new Set(['VP8 ', 'VP8L', 'VP8X', 'ANIM', 'ANMF', 'ALPH', 'EXIF', 'XMP ', 'ICCP']);
// Fixed-size chunks: VP8X is exactly 10 bytes, ANIM exactly 6. A longer
// payload is a stash with a friendly name; scrub rebuilds canonical.
const FIXED_LENGTH: Record<string, number> = { VP8X: 10, ANIM: 6 };

export function parseWebp(b: Uint8Array): Result<ParsedMedia> {
  const fourcc = (o: number): string => asciiAt(b, o);
  if (b.byteLength < 12 || fourcc(0) !== 'RIFF' || fourcc(8) !== 'WEBP') return err('MALFORMED', 'WebP: bad RIFF/WEBP header');
  const u32le = (o: number): number => (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
  const riffEnd = Math.min(b.byteLength, 8 + u32le(4));
  const segments: Segment[] = [{ offset: 0, length: 12, kind: 'RIFF', label: 'RIFF/WEBP header', classification: 'structural' }];
  const sink = newTagSink(); const warnings: string[] = []; const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];
  let i = 12;
  let trailingStart = riffEnd;

  const tagChunk = (type: string, data: Uint8Array, offset: number, totalLen: number): void => {
    if (type === 'EXIF') {
      const r = parseExif(data, offset + 8);
      addTags(sink, r.tags); warnings.push(...r.warnings);
      if (r.tags.length === 0) addTag(sink, { key: 'Make', value: bytesPreview(data, 80), offset, length: totalLen });
    } else if (type === 'XMP ') {
      addTag(sink, { key: 'XMP', value: bytesPreview(data, 200), offset, length: totalLen });
    } else if (type === 'ICCP') {
      addTag(sink, { key: 'ICCProfile', value: `${data.byteLength} bytes`, offset, length: totalLen });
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
    let j = start + 8 + 16;
    let okParse = true;
    while (j + 8 <= end) {
      const sub = fourcc(j); const subLen = u32le(j + 4);
      if (j + 8 + subLen > end) { okParse = false; break; }
      const subData = b.subarray(j + 8, j + 8 + subLen);
      const subSegLen = Math.min(8 + subLen + (subLen % 2), end - j);
      const badFixed = FIXED_LENGTH[sub] !== undefined && subLen !== FIXED_LENGTH[sub];
      const meta = sub === 'EXIF' || sub === 'XMP ' || sub === 'ICCP' || !KNOWN.has(sub) || badFixed;
      if (!pushSegment(segments, { offset: j, length: subSegLen, kind: `ANMF/${sub.trim()}`,
        label: `ANMF/${sub}`, classification: meta ? 'metadata' : 'image',
        preview: bytesPreview(subData) })) return false;
      if (!KNOWN.has(sub) || badFixed) {
        addTag(sink, { key: `UnknownChunk${sub.trim()}`, value: bytesPreview(subData, 120), offset: j, length: 8 + subLen });
      } else {
        tagChunk(sub, subData, j, 8 + subLen);
      }
      j += 8 + subLen + (subLen % 2);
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
    const meta = type === 'EXIF' || type === 'XMP ' || type === 'ICCP' || !KNOWN.has(type) || badFixed || badAnmf;
    const segLen = Math.min(8 + len + (len % 2), riffEnd - i);
    if (segLen < 8 + len + (len % 2)) warnings.push(`WebP: chunk ${type.trim()} missing pad byte`);
    if (!pushSegment(segments, { offset: i, length: segLen, kind: type.trim(), label: type,
      classification: meta ? 'metadata' : 'image', preview: bytesPreview(data) })) {
      return err('MALFORMED', `WebP: more than ${MAX_SEGMENTS} chunks`, i);
    }
    if (!KNOWN.has(type) || badFixed) {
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
      dimensions = { width: w, height: h };
      const flags = data[0]!;
      if (flags & VP8X_FLAG.EXIF) addTag(sink, { key: 'VP8X-EXIF-flag', value: 'set', offset: i, length: 8 + len });
      if (flags & VP8X_FLAG.XMP) addTag(sink, { key: 'XMP', value: 'VP8X flag set', offset: i, length: 8 + len });
    } else if (type === 'VP8L' && len >= 5 && data[0] === 0x2f) {
      const bits = data[1]! | (data[2]! << 8) | (data[3]! << 16) | (data[4]! << 24);
      dimensions = { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
    } else if (type === 'VP8 ' && len >= 10 && data[3] === 0x9d && data[4] === 0x01 && data[5] === 0x2a) {
      dimensions = {
        width: (data[6]! | (data[7]! << 8)) & 0x3fff,
        height: (data[8]! | (data[9]! << 8)) & 0x3fff,
      };
    } else {
      tagChunk(type, data, i, 8 + len);
    }
    i += 8 + len + (len % 2);
  }
  if (trailingStart < b.byteLength) {
    if (!pushSegment(segments, { offset: trailingStart, length: b.byteLength - trailingStart, kind: 'TRAILING', label: 'Bytes after RIFF size', classification: 'trailing', preview: bytesPreview(b.subarray(trailingStart)) })) {
      return err('MALFORMED', `WebP: more than ${MAX_SEGMENTS} chunks`, trailingStart);
    }
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: trailingStart, length: b.byteLength - trailingStart, key: 'TrailingBytes', preview: bytesPreview(b.subarray(trailingStart)), remediation: 'Truncate to RIFF size (either mode)' });
  }
  const tags = finishTags(sink);
  const findings = [...classifyTags(tags), ...extra];
  const capped = capWarnings(warnings);
  return ok(dimensions ? { format: 'webp', dimensions, segments, tags, findings, warnings: capped }
                       : { format: 'webp', segments, tags, findings, warnings: capped });
}
