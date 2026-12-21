import type { ParsedMedia, Result, Segment, Tag, Finding } from '../../types.js';
import { ok, err, bytesPreview } from '../../types.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';

const SOF = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);

function startsWithAscii(b: Uint8Array, s: string): boolean {
  if (b.byteLength < s.length) return false;
  for (let i = 0; i < s.length; i++) if (b[i] !== s.charCodeAt(i)) return false;
  return true;
}
function includesAscii(b: Uint8Array, s: string, limit: number): boolean {
  const end = Math.min(b.byteLength, limit) - s.length;
  for (let i = 0; i <= end; i++) {
    let hit = true;
    for (let k = 0; k < s.length; k++) if (b[i + k] !== s.charCodeAt(k)) { hit = false; break; }
    if (hit) return true;
  }
  return false;
}

export function parseJpeg(b: Uint8Array): Result<ParsedMedia> {
  if (b.byteLength < 4 || b[0] !== 0xff || b[1] !== 0xd8) return err('MALFORMED', 'JPEG: missing SOI');
  const segments: Segment[] = [{ offset: 0, length: 2, kind: 'SOI', label: 'Start of image', classification: 'structural' }];
  const tags: Tag[] = []; const warnings: string[] = []; const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];
  let i = 2; let sawEoi = false;
  while (i + 1 < b.byteLength) {
    if (b[i] !== 0xff) { warnings.push(`JPEG: expected marker at ${i}`); break; }
    let m = b[i + 1]!;
    while (m === 0xff && i + 2 < b.byteLength) { i++; m = b[i + 1]!; } // padding
    if (m === 0xd9) { segments.push({ offset: i, length: 2, kind: 'EOI', label: 'End of image', classification: 'structural' }); i += 2; sawEoi = true; break; }
    if (m === 0x01 || (m >= 0xd0 && m <= 0xd8)) { i += 2; continue; }
    if (i + 4 > b.byteLength) return err('TRUNCATED', 'JPEG: truncated segment header', i);
    const len = (b[i + 2]! << 8) | b[i + 3]!;
    if (len < 2 || i + 2 + len > b.byteLength) return err('TRUNCATED', `JPEG: segment 0xFF${m.toString(16)} overruns buffer`, i);
    const payload = b.subarray(i + 4, i + 2 + len);
    const isApp = m >= 0xe0 && m <= 0xef;
    const kind = m === 0xda ? 'SOS' : m === 0xfe ? 'COM' : isApp ? `APP${m - 0xe0}` : SOF.has(m) ? 'SOF' : `FF${m.toString(16).toUpperCase()}`;
    if (SOF.has(m) && payload.byteLength >= 5) {
      dimensions = { height: (payload[1]! << 8) | payload[2]!, width: (payload[3]! << 8) | payload[4]! };
    }
    if (m === 0xda) {
      // entropy-coded scan: find EOI, honoring FF00 stuffing and RSTn
      // Entropy data is most of a real photo: let indexOf (native memchr)
      // skip it instead of a per-byte JS loop. Stuffed FF00 / RSTn are
      // stepped over; any other FFxx inside scan data is not EOI, keep going.
      let j = i + 2 + len; let eoi = -1;
      while (j + 1 < b.byteLength) {
        j = b.indexOf(0xff, j);
        if (j < 0 || j + 1 >= b.byteLength) break;
        const n = b[j + 1]!;
        if (n === 0xd9) { eoi = j; break; }
        j += n === 0x00 || (n >= 0xd0 && n <= 0xd7) ? 2 : 1;
      }
      const end = eoi >= 0 ? eoi + 2 : b.byteLength;
      segments.push({ offset: i, length: end - i, kind: 'SOS', label: 'Scan data + EOI', classification: 'image' });
      if (eoi < 0) warnings.push('JPEG: no EOI found in scan data');
      i = end; sawEoi = eoi >= 0; break;
    }
    // APP0/APP14 are only benign in their exact canonical form. A JFIF
    // header is 14 bytes + an optional RGB thumbnail (3*Xthumb*Ythumb);
    // anything else in APP0 (JFXX thumbnail, oversized JFIF, junk) is a
    // metadata carrier. Adobe APP14 is exactly 12 bytes ("Adobe" +
    // version/flags/transform); extra bytes are a stash, not a flag.
    const isJfif = m === 0xe0 && startsWithAscii(payload, 'JFIF\0');
    const jfifThumb = isJfif && payload.byteLength >= 14
      ? payload[12]! * payload[13]! : 0;
    const jfifClean = isJfif && payload.byteLength === 14 && jfifThumb === 0;
    const adobeClean = m === 0xee && payload.byteLength === 12
      && startsWithAscii(payload, 'Adobe');
    const meta = (isApp && !jfifClean && !adobeClean) || m === 0xfe;
    segments.push({ offset: i, length: 2 + len, kind, label: kind, classification: meta ? 'metadata' : 'image', preview: bytesPreview(payload) });
    if (m === 0xe1 && startsWithAscii(payload, 'Exif\0\0')) {
      const r = parseExif(payload.subarray(6), i + 10);
      tags.push(...r.tags); warnings.push(...r.warnings);
    } else if (m === 0xe1 && (includesAscii(payload, 'xap/1.0', 32)
        || startsWithAscii(payload, 'http://ns.adobe.com/xmp/extension/'))) {
      // Standard XMP packet and ExtendedXMP continuation segments alike.
      tags.push({ key: 'XMP', value: bytesPreview(payload, 200), offset: i, length: 2 + len });
    } else if (m === 0xe2 && startsWithAscii(payload, 'ICC_PROFILE')) {
      tags.push({ key: 'ICCProfile', value: `${payload.byteLength} bytes`, offset: i, length: 2 + len });
    } else if (m === 0xe2 && startsWithAscii(payload, 'MP Extension')) {
      // Multi-Picture Format index: references embedded thumbnail images.
      tags.push({ key: 'ThumbnailMPF', value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    } else if (m === 0xe0 && startsWithAscii(payload, 'JFXX')) {
      tags.push({ key: 'ThumbnailJFXX', value: `${payload.byteLength} bytes`, offset: i, length: 2 + len });
    } else if (isJfif && jfifThumb > 0) {
      tags.push({ key: 'ThumbnailJFIF', value: `${payload[12]}x${payload[13]} JFIF thumbnail in APP0`, offset: i, length: 2 + len });
    } else if (m === 0xed) {
      tags.push({ key: 'IPTC', value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    } else if (m === 0xfe) {
      tags.push({ key: 'Comment', value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    } else if (meta) {
      // Any other APPn carrier (APP3-APP15, unknown APP0/APP1/APP2): dropped
      // by Mode A, so it must also be reported, not silently ignored.
      tags.push({ key: `AppSegment${kind}`, value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    }
    i += 2 + len;
  }
  if (sawEoi && i < b.byteLength) {
    segments.push({ offset: i, length: b.byteLength - i, kind: 'TRAILING', label: 'Bytes after EOI', classification: 'trailing', preview: bytesPreview(b.subarray(i)) });
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: i, length: b.byteLength - i, key: 'TrailingBytes', preview: bytesPreview(b.subarray(i)), remediation: 'Truncate after EOI (either mode)' });
  }
  const findings = [...classifyTags(tags), ...extra];
  return ok(dimensions ? { format: 'jpeg', dimensions, segments, tags, findings, warnings }
                       : { format: 'jpeg', segments, tags, findings, warnings });
}
