import type { ParsedMedia, Result, Segment, Finding } from '../../types.js';
import { ok, err, bytesPreview, pushSegment, newTagSink, addTag, addTags, finishTags, capWarnings, MAX_SEGMENTS } from '../../types.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
} from '../provenance.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

const SOF = new Set([0xc0, 0xc1, 0xc2, 0xc3, 0xc5, 0xc6, 0xc7, 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf]);
// Markers with a known rendering/structural role and a length field.
// Everything else with a length (reserved JPGn F0-FD, FF00-style junk,
// C8 JPG, ...) is an unknown carrier: reported and dropped.
const KNOWN_LENGTH_MARKERS = new Set([
  ...SOF, 0xc4 /* DHT */, 0xcc /* DAC */, 0xda /* SOS */, 0xdb /* DQT */,
  0xdc /* DNL */, 0xdd /* DRI */, 0xde /* DHP */, 0xdf /* EXP */, 0xfe /* COM */,
]);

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

/** DQT payload: sequence of tables, each 1 + 64 (8-bit) or 1 + 128
 *  (16-bit) bytes. Anything that does not tile exactly is a stash. */
function validDqt(p: Uint8Array): boolean {
  let o = 0;
  while (o < p.byteLength) {
    const precision = p[o]! >> 4;
    if (precision > 1) return false;
    o += 1 + (precision === 1 ? 128 : 64);
    if (o > p.byteLength) return false;
  }
  return o === p.byteLength && p.byteLength > 0;
}
/** DHT payload: tables of 1 + 16 counts + sum(counts) symbols. */
function validDht(p: Uint8Array): boolean {
  let o = 0;
  while (o < p.byteLength) {
    if (o + 17 > p.byteLength) return false;
    let symbols = 0;
    for (let k = 0; k < 16; k++) symbols += p[o + 1 + k]!;
    if (symbols > 256) return false;
    o += 17 + symbols;
    if (o > p.byteLength) return false;
  }
  return o === p.byteLength && p.byteLength > 0;
}

export function parseJpeg(b: Uint8Array): Result<ParsedMedia> {
  if (b.byteLength < 4 || b[0] !== 0xff || b[1] !== 0xd8) return err('MALFORMED', 'JPEG: missing SOI');
  const segments: Segment[] = [{ offset: 0, length: 2, kind: 'SOI', label: 'Start of image', classification: 'structural' }];
  const sink = newTagSink(); const warnings: string[] = []; const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];
  let i = 2; let sawEoi = false;
  const tooMany = (): Result<never> =>
    err('MALFORMED', `JPEG: more than ${MAX_SEGMENTS} segments`, i);
  while (i + 1 < b.byteLength) {
    if (b[i] !== 0xff) {
      // Garbage where a marker belongs: everything from here is
      // unaccounted payload. Report it as trailing, don't just warn.
      warnings.push(`JPEG: expected marker at ${i}`);
      if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'TRAILING',
        label: 'Bytes after last marker', classification: 'trailing',
        preview: bytesPreview(b.subarray(i)) })) return tooMany();
      extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: i,
        length: b.byteLength - i, key: 'TrailingBytes',
        preview: bytesPreview(b.subarray(i)), remediation: 'Truncate after EOI (either mode)' });
      i = b.byteLength;
      break;
    }
    let m = b[i + 1]!;
    while (m === 0xff && i + 2 < b.byteLength) { i++; m = b[i + 1]!; } // padding
    if (m === 0xd9) {
      if (!pushSegment(segments, { offset: i, length: 2, kind: 'EOI', label: 'End of image', classification: 'structural' })) return tooMany();
      i += 2; sawEoi = true; break;
    }
    if (m === 0x01 || (m >= 0xd0 && m <= 0xd7)) {
      // TEM / RSTn standalone markers: keep them as segments so scrub
      // does not silently drop bytes the audit never mentioned.
      const kind = m === 0x01 ? 'TEM' : 'RST';
      if (!pushSegment(segments, { offset: i, length: 2, kind, label: kind, classification: 'image' })) return tooMany();
      i += 2; continue;
    }
    if (i + 4 > b.byteLength) return err('TRUNCATED', 'JPEG: truncated segment header', i);
    const len = (b[i + 2]! << 8) | b[i + 3]!;
    if (len < 2 || i + 2 + len > b.byteLength) return err('TRUNCATED', `JPEG: segment 0xFF${m.toString(16)} overruns buffer`, i);
    const payload = b.subarray(i + 4, i + 2 + len);
    const isApp = m >= 0xe0 && m <= 0xef;
    const unknown = !isApp && !KNOWN_LENGTH_MARKERS.has(m);
    const kind = m === 0xda ? 'SOS' : m === 0xfe ? 'COM' : isApp ? `APP${m - 0xe0}`
      : SOF.has(m) ? 'SOF' : `FF${m.toString(16).toUpperCase().padStart(2, '0')}`;
    if (SOF.has(m) && payload.byteLength >= 5 && !dimensions) {
      // First SOF wins: a later frame header must not shrink the
      // declared size Mode B checks before decoding.
      dimensions = { height: (payload[1]! << 8) | payload[2]!, width: (payload[3]! << 8) | payload[4]! };
    }
    if (m === 0xda) {
      // Entropy-coded scan. It ends at the next real marker (EOI, the
      // next SOS of a progressive file, or an APPn/COM wedged between
      // scans) — not just at EOI. Stuffed FF00 and RSTn are data.
      // indexOf (native memchr) skips the bulk of a real photo.
      let j = i + 2 + len; let scanEnd = b.byteLength; let foundMarker = false;
      while (j + 1 < b.byteLength) {
        j = b.indexOf(0xff, j);
        if (j < 0 || j + 1 >= b.byteLength) { scanEnd = b.byteLength; break; }
        const n = b[j + 1]!;
        if (n === 0x00 || (n >= 0xd0 && n <= 0xd7)) { j += 2; continue; }
        if (n === 0xff) { j += 1; continue; } // fill byte
        scanEnd = j; foundMarker = true; break;
      }
      // SOS header is 1 + 2*components + 3 bytes; a longer header is a
      // stash riding on the scan. Header and entropy data are separate
      // segments so scrub can rebuild a canonical header.
      const sosBad = payload.byteLength < 1
        || payload.byteLength !== 1 + 2 * payload[0]! + 3;
      if (!pushSegment(segments, { offset: i, length: 2 + len, kind: 'SOS',
        label: 'Start of scan', classification: sosBad ? 'metadata' : 'image',
        preview: bytesPreview(payload) })) return tooMany();
      if (sosBad) {
        addTag(sink, { key: 'UnknownMarkerSOS',
          value: `malformed SOS header (${payload.byteLength} bytes): ${bytesPreview(payload, 80)}`,
          offset: i, length: 2 + len });
      }
      if (scanEnd > i + 2 + len
          && !pushSegment(segments, { offset: i + 2 + len, length: scanEnd - (i + 2 + len),
            kind: 'SCAN', label: 'Scan data', classification: 'image' })) return tooMany();
      if (!foundMarker) warnings.push('JPEG: no EOI found in scan data');
      i = scanEnd;
      continue; // outer loop handles EOI / next scan / inter-scan APPn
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
    // Fixed-form image segments must tile exactly, else the tail is a
    // stash: SOF/DHP are 6 + 3*components, DQT/DHT are table
    // sequences, DAC is a sequence of 2-byte conditioning entries,
    // EXP is exactly 1, DRI/DNL exactly 2.
    const badForm =
      ((SOF.has(m) || m === 0xde) && (payload.byteLength < 6
        || payload.byteLength !== 6 + 3 * payload[5]!))
      || (m === 0xdb && !validDqt(payload))
      || (m === 0xc4 && !validDht(payload))
      || (m === 0xcc && (payload.byteLength < 2 || payload.byteLength % 2 !== 0))
      || (m === 0xdf && payload.byteLength !== 1)
      || ((m === 0xdd || m === 0xdc) && payload.byteLength !== 2);
    const meta = (isApp && !jfifClean && !adobeClean) || m === 0xfe || unknown || badForm;
    // Provenance: APP11 is the C2PA/JUMBF carrier in JPEG, COM is
    // where SD parameter blocks ride. Both are dedicated carriers
    // (kept by default, user's call); XMP-embedded provenance is
    // extracted by xmpTags and rides out with the packet.
    const isXmpSeg = m === 0xe1 && (includesAscii(payload, 'xap/1.0', 32)
      || startsWithAscii(payload, 'http://ns.adobe.com/xmp/extension/'));
    const provHits = isXmpSeg ? [] : scanProvenance(payload, { dedicated: m === 0xeb });
    const dedicatedProv = provHits.length > 0 && (m === 0xeb || m === 0xfe);
    if (!pushSegment(segments, { offset: i, length: 2 + len, kind, label: kind,
      classification: meta ? 'metadata' : 'image', preview: bytesPreview(payload),
      ...(dedicatedProv ? { provenance: true } : {}) })) return tooMany();
    if (unknown) {
      addTag(sink, { key: `UnknownMarker${kind}`, value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    } else if (badForm) {
      addTag(sink, { key: `UnknownMarker${kind}`, value: `malformed ${kind} segment (${payload.byteLength} bytes): ${bytesPreview(payload, 80)}`, offset: i, length: 2 + len });
    } else if (m === 0xe1 && startsWithAscii(payload, 'Exif\0\0')) {
      const r = parseExif(payload.subarray(6), i + 10);
      addTags(sink, r.tags); warnings.push(...r.warnings);
      if (r.tags.length === 0) {
        // Malformed EXIF is still a metadata carrier; a warning alone
        // left the audit score at 0.
        addTag(sink, { key: 'MakerNote', value: `malformed EXIF: ${bytesPreview(payload, 80)}`, offset: i, length: 2 + len });
      }
    } else if (m === 0xe1 && (includesAscii(payload, 'xap/1.0', 32)
        || startsWithAscii(payload, 'http://ns.adobe.com/xmp/extension/'))) {
      addTag(sink, { key: 'XMP', value: bytesPreview(payload, 200), offset: i, length: 2 + len });
      addTags(sink, xmpTags(payload, i, 2 + len));
    } else if (m === 0xe2 && startsWithAscii(payload, 'ICC_PROFILE')) {
      addTag(sink, { key: 'ICCProfile', value: `${payload.byteLength} bytes`, offset: i, length: 2 + len });
    } else if (m === 0xe2 && startsWithAscii(payload, 'MP Extension')) {
      addTag(sink, { key: 'ThumbnailMPF', value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    } else if (m === 0xe0 && startsWithAscii(payload, 'JFXX')) {
      addTag(sink, { key: 'ThumbnailJFXX', value: `${payload.byteLength} bytes`, offset: i, length: 2 + len });
    } else if (isJfif && jfifThumb > 0) {
      addTag(sink, { key: 'ThumbnailJFIF', value: `${payload[12]}x${payload[13]} JFIF thumbnail in APP0`, offset: i, length: 2 + len });
    } else if (m === 0xed) {
      addTag(sink, { key: 'IPTC', value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    } else if (m === 0xfe) {
      // An AI parameter block in COM is reported as provenance, not
      // double-counted as a generic comment.
      if (provHits.length === 0) {
        addTag(sink, { key: 'Comment', value: bytesPreview(payload, 120), offset: i, length: 2 + len });
      }
    } else if (meta && provHits.length === 0) {
      addTag(sink, { key: `AppSegment${kind}`, value: bytesPreview(payload, 120), offset: i, length: 2 + len });
    }
    for (const hit of provHits) {
      addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: i, length: 2 + len });
    }
    i += 2 + len;
  }
  if (sawEoi && i < b.byteLength) {
    if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'TRAILING', label: 'Bytes after EOI', classification: 'trailing', preview: bytesPreview(b.subarray(i)) })) return tooMany();
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: i, length: b.byteLength - i, key: 'TrailingBytes', preview: bytesPreview(b.subarray(i)), remediation: 'Truncate after EOI (either mode)' });
  }
  const tags = finishTags(sink);
  // Segments tile the file except marker fill bytes (0xFF padding the
  // walker skipped) and any dangling byte too short to hold a marker:
  // those land in coverage as unaccounted.
  const coverage = computeCoverage(b, segmentIntervals(segments));
  const unaccounted = unaccountedFinding(coverage);
  const findings = [...classifyTags(tags), ...extra,
    ...(unaccounted ? [unaccounted] : [])];
  const capped = capWarnings(warnings);
  return ok(dimensions ? { format: 'jpeg', dimensions, segments, tags, findings, warnings: capped, coverage }
                       : { format: 'jpeg', segments, tags, findings, warnings: capped, coverage });
}
