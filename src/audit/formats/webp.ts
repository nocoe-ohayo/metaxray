import type { ParsedMedia, Result, Segment, Tag, Finding } from '../../types.js';
import { ok, err, bytesPreview, asciiAt } from '../../types.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';

// VP8X feature flags (first payload byte): ICC 0x20, Alpha 0x10, EXIF 0x08, XMP 0x04, Animation 0x02
export const VP8X_FLAG = { ICC: 0x20, ALPHA: 0x10, EXIF: 0x08, XMP: 0x04, ANIM: 0x02 } as const;

export function parseWebp(b: Uint8Array): Result<ParsedMedia> {
  const fourcc = (o: number): string => asciiAt(b, o);
  if (b.byteLength < 12 || fourcc(0) !== 'RIFF' || fourcc(8) !== 'WEBP') return err('MALFORMED', 'WebP: bad RIFF/WEBP header');
  const u32le = (o: number): number => (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
  const riffEnd = Math.min(b.byteLength, 8 + u32le(4));
  const segments: Segment[] = [{ offset: 0, length: 12, kind: 'RIFF', label: 'RIFF/WEBP header', classification: 'structural' }];
  const tags: Tag[] = []; const warnings: string[] = []; const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];
  let i = 12;
  let trailingStart = riffEnd;
  const KNOWN = new Set(['VP8 ', 'VP8L', 'VP8X', 'ANIM', 'ANMF', 'ALPH', 'EXIF', 'XMP ', 'ICCP']);
  while (i + 8 <= riffEnd) {
    const type = fourcc(i); const len = u32le(i + 4);
    if (i + 8 + len > riffEnd) {
      // Chunk crosses the RIFF boundary: everything from here is trailing
      // payload, not a chunk (parsing it would overlap the trailing range).
      warnings.push(`WebP: chunk ${type.trim()} overruns RIFF size at ${i}`);
      trailingStart = i;
      break;
    }
    const data = b.subarray(i + 8, i + 8 + len);
    const meta = type === 'EXIF' || type === 'XMP ' || type === 'ICCP' || !KNOWN.has(type);
    const segLen = Math.min(8 + len + (len % 2), riffEnd - i);
    if (segLen < 8 + len + (len % 2)) warnings.push(`WebP: chunk ${type.trim()} missing pad byte`);
    segments.push({ offset: i, length: segLen, kind: type.trim(), label: type, classification: meta ? 'metadata' : 'image', preview: bytesPreview(data) });
    if (!KNOWN.has(type)) {
      tags.push({ key: `UnknownChunk${type.trim()}`, value: bytesPreview(data, 120), offset: i, length: 8 + len });
    }
    if (type === 'VP8X' && len >= 10) {
      const w = 1 + (data[4]! | (data[5]! << 8) | (data[6]! << 16));
      const h = 1 + (data[7]! | (data[8]! << 8) | (data[9]! << 16));
      dimensions = { width: w, height: h };
      const flags = data[0]!;
      if (flags & VP8X_FLAG.EXIF) tags.push({ key: 'VP8X-EXIF-flag', value: 'set', offset: i, length: 8 + len });
      if (flags & VP8X_FLAG.XMP) tags.push({ key: 'XMP', value: 'VP8X flag set', offset: i, length: 8 + len });
    } else if (type === 'EXIF') {
      const r = parseExif(data, i + 8); tags.push(...r.tags); warnings.push(...r.warnings);
      if (r.tags.length === 0) tags.push({ key: 'Make', value: bytesPreview(data, 80), offset: i, length: 8 + len });
    } else if (type === 'XMP ') {
      tags.push({ key: 'XMP', value: bytesPreview(data, 200), offset: i, length: 8 + len });
    } else if (type === 'ICCP') {
      tags.push({ key: 'ICCProfile', value: `${len} bytes`, offset: i, length: 8 + len });
    } else if (type === 'VP8L' && len >= 5 && data[0] === 0x2f) {
      const bits = data[1]! | (data[2]! << 8) | (data[3]! << 16) | (data[4]! << 24);
      dimensions = { width: (bits & 0x3fff) + 1, height: ((bits >>> 14) & 0x3fff) + 1 };
    } else if (type === 'VP8 ' && len >= 10 && data[3] === 0x9d && data[4] === 0x01 && data[5] === 0x2a) {
      dimensions = {
        width: (data[6]! | (data[7]! << 8)) & 0x3fff,
        height: (data[8]! | (data[9]! << 8)) & 0x3fff,
      };
    }
    i += 8 + len + (len % 2);
  }
  if (trailingStart < b.byteLength) {
    segments.push({ offset: trailingStart, length: b.byteLength - trailingStart, kind: 'TRAILING', label: 'Bytes after RIFF size', classification: 'trailing', preview: bytesPreview(b.subarray(trailingStart)) });
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: trailingStart, length: b.byteLength - trailingStart, key: 'TrailingBytes', preview: bytesPreview(b.subarray(trailingStart)), remediation: 'Truncate to RIFF size (either mode)' });
  }
  const findings = [...classifyTags(tags), ...extra];
  return ok(dimensions ? { format: 'webp', dimensions, segments, tags, findings, warnings }
                       : { format: 'webp', segments, tags, findings, warnings });
}
