import type { ParsedMedia, Result, Segment, Tag, Finding } from '../../types.js';
import { ok, err, bytesPreview, asciiAt, LATIN1 } from '../../types.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';

// Slicing-by-8 CRC32: IDAT is most of a real PNG and every chunk is
// CRC-checked on audit (and again on scrub), so this loop is the hot path.
// Eight tables let one iteration consume 8 bytes. Same polynomial/result
// as the byte-at-a-time version; unit tests pin known vectors.
const CRC_TABLES = (() => {
  const tables: Uint32Array[] = [new Uint32Array(256)];
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    tables[0]![n] = c >>> 0;
  }
  for (let t = 1; t < 8; t++) {
    const prev = tables[t - 1]!;
    const cur = new Uint32Array(256);
    for (let n = 0; n < 256; n++) cur[n] = (prev[n]! >>> 8) ^ tables[0]![prev[n]! & 0xff]!;
    tables.push(cur);
  }
  return tables;
})();
export function crc32(b: Uint8Array): number {
  const [t0, t1, t2, t3, t4, t5, t6, t7] = CRC_TABLES as [
    Uint32Array, Uint32Array, Uint32Array, Uint32Array,
    Uint32Array, Uint32Array, Uint32Array, Uint32Array,
  ];
  let c = 0xffffffff;
  let i = 0;
  const end8 = b.byteLength - 8;
  for (; i <= end8; i += 8) {
    const x = (c ^ (b[i]! | (b[i + 1]! << 8) | (b[i + 2]! << 16) | (b[i + 3]! << 24))) >>> 0;
    c = (t7[x & 0xff]! ^ t6[(x >>> 8) & 0xff]! ^ t5[(x >>> 16) & 0xff]! ^ t4[x >>> 24]!
      ^ t3[b[i + 4]!]! ^ t2[b[i + 5]!]! ^ t1[b[i + 6]!]! ^ t0[b[i + 7]!]!) >>> 0;
  }
  for (; i < b.byteLength; i++) c = t0[(c ^ b[i]!) & 0xff]! ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}
export const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const META = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME', 'iCCP', 'pHYs']);
// Ancillary chunks that affect rendering and carry no user metadata; APNG
// animation chunks included. Any *other* ancillary chunk (private/unknown
// ones included) is treated as a metadata carrier: it can hold arbitrary
// bytes, so Mode A drops it and the audit reports it.
const SAFE_ANCILLARY = new Set(['tRNS', 'gAMA', 'cHRM', 'sRGB', 'sBIT', 'bKGD', 'hIST', 'acTL', 'fcTL', 'fdAT']);
const isAncillary = (type: string): boolean => type.charCodeAt(0) >= 0x61 && type.charCodeAt(0) <= 0x7a;

export function parsePng(b: Uint8Array): Result<ParsedMedia> {
  if (b.byteLength < 8 || PNG_SIG.some((v, idx) => b[idx] !== v)) return err('MALFORMED', 'PNG: bad signature');
  const segments: Segment[] = [{ offset: 0, length: 8, kind: 'SIGNATURE', label: 'PNG signature', classification: 'structural' }];
  const tags: Tag[] = []; const warnings: string[] = []; const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];
  let i = 8; let sawIend = false;
  const u32 = (o: number): number => ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
  while (i + 8 <= b.byteLength) {
    const len = u32(i);
    const type = asciiAt(b, i + 4);
    if (len > b.byteLength || i + 12 + len > b.byteLength) return err('TRUNCATED', `PNG: chunk ${type} overruns buffer`, i);
    const data = b.subarray(i + 8, i + 8 + len);
    const storedCrc = u32(i + 8 + len);
    if (crc32(b.subarray(i + 4, i + 8 + len)) !== storedCrc) warnings.push(`PNG: CRC mismatch in ${type} at ${i}`);
    const unknownAncillary = isAncillary(type) && !META.has(type) && !SAFE_ANCILLARY.has(type);
    segments.push({ offset: i, length: 12 + len, kind: type, label: type,
      classification: META.has(type) || unknownAncillary ? 'metadata' : 'image', preview: bytesPreview(data) });
    if (type === 'IHDR' && len >= 8) dimensions = { width: u32(i + 8), height: u32(i + 12) };
    if (unknownAncillary) {
      tags.push({ key: `AncillaryChunk${type}`, value: bytesPreview(data, 120), offset: i, length: 12 + len });
    } else if (type === 'tEXt' || type === 'iTXt') {
      const nul = data.indexOf(0);
      const key = nul > 0 ? LATIN1.decode(data.subarray(0, Math.min(nul, 80))) : type;
      let valOff = nul > 0 ? nul + 1 : 0;
      if (type === 'iTXt' && nul > 0) {
        // iTXt: keyword\0 compressionFlag compressionMethod language\0 translated\0 text
        const langEnd = data.indexOf(0, nul + 3);
        const transEnd = langEnd >= 0 ? data.indexOf(0, langEnd + 1) : -1;
        if (transEnd >= 0) valOff = transEnd + 1;
      }
      const val = bytesPreview(data.subarray(valOff), 160);
      // XML:com.adobe.xmp carries an XMP packet
      tags.push({ key: /xmp/i.test(key) ? 'XMP' : key, value: val, offset: i, length: 12 + len });
    } else if (type === 'zTXt') {
      const nul = data.indexOf(0);
      const key = nul > 0 ? LATIN1.decode(data.subarray(0, Math.min(nul, 80))) : type;
      tags.push({ key, value: `<zlib-compressed, ${len} bytes; not inflated during audit>`, offset: i, length: 12 + len });
    } else if (type === 'eXIf') {
      const r = parseExif(data, i + 8); tags.push(...r.tags); warnings.push(...r.warnings);
    } else if (type === 'iCCP') {
      tags.push({ key: 'ICCProfile', value: `${len} bytes`, offset: i, length: 12 + len });
    } else if (type === 'tIME' && len >= 7) {
      tags.push({ key: 'ModifyDate', value: `${(data[0]! << 8) | data[1]!}-${data[2]}-${data[3]} ${data[4]}:${data[5]}:${data[6]}`, offset: i, length: 12 + len });
    }
    i += 12 + len;
    if (type === 'IEND') { sawIend = true; break; }
  }
  if (!sawIend) warnings.push('PNG: no IEND chunk');
  if (sawIend && i < b.byteLength) {
    segments.push({ offset: i, length: b.byteLength - i, kind: 'TRAILING', label: 'Bytes after IEND', classification: 'trailing', preview: bytesPreview(b.subarray(i)) });
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: i, length: b.byteLength - i, key: 'TrailingBytes', preview: bytesPreview(b.subarray(i)), remediation: 'Truncate after IEND (either mode)' });
  }
  const findings = [...classifyTags(tags), ...extra];
  return ok(dimensions ? { format: 'png', dimensions, segments, tags, findings, warnings }
                       : { format: 'png', segments, tags, findings, warnings });
}
