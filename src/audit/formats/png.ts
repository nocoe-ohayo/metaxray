import type { ParsedMedia, Result, Segment, Finding } from '../../types.js';
import { ok, err, bytesPreview, asciiAt, LATIN1, pushSegment, newTagSink, addTag, addTags, finishTags, capWarnings, MAX_SEGMENTS } from '../../types.js';
import { parseExif } from '../exif.js';
import { classifyTags } from '../classifier.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
  type ProvenanceHit,
} from '../provenance.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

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
const META = new Set(['tEXt', 'iTXt', 'zTXt', 'eXIf', 'tIME', 'iCCP', 'pHYs', 'caBX']);
// Ancillary chunks that affect rendering and carry no user metadata; APNG
// animation chunks included. Any *other* ancillary chunk (private/unknown
// ones included) is treated as a metadata carrier: it can hold arbitrary
// bytes, so Mode A drops it and the audit reports it.
const SAFE_ANCILLARY = new Set(['tRNS', 'gAMA', 'cHRM', 'sRGB', 'sBIT', 'bKGD', 'hIST', 'acTL', 'fcTL', 'fdAT']);
// Rendering ancillaries are only safe at their spec length. A gAMA with
// 200 bytes is not gamma correction, it is a stash with a friendly name.
// (fdAT is frame image data, variable length by design.)
const SAFE_LENGTHS: Record<string, (len: number) => boolean> = {
  gAMA: (n) => n === 4,
  cHRM: (n) => n === 32,
  sRGB: (n) => n === 1,
  sBIT: (n) => n >= 1 && n <= 4,
  bKGD: (n) => n === 1 || n === 2 || n === 6,
  hIST: (n) => n % 2 === 0 && n <= 512, // one u16 per palette entry (<=256)
  // tRNS length depends on IHDR colour type; checked separately below.
  fdAT: (n) => n >= 4, // u32 sequence number + frame data
  pHYs: (n) => n === 9,
  tIME: (n) => n === 7,
  acTL: (n) => n === 8,
  fcTL: (n) => n === 26,
};
const KNOWN_CRITICAL = new Set(['IHDR', 'PLTE', 'IDAT', 'IEND']);
// Chunks the spec allows at most once. A second copy is a carrier
// hiding behind a trusted name (and a second IHDR must not rewrite
// the colour type the tRNS length check relies on). fcTL/fdAT/IDAT
// and the text chunks repeat legitimately, so they are not here.
const SINGLETON = new Set([
  'IHDR', 'PLTE', 'tRNS', 'gAMA', 'cHRM', 'sRGB', 'sBIT', 'bKGD',
  'hIST', 'acTL', 'iCCP', 'eXIf', 'tIME', 'pHYs', 'caBX',
]);
const isAncillary = (type: string): boolean => type.charCodeAt(0) >= 0x61 && type.charCodeAt(0) <= 0x7a;

export function parsePng(b: Uint8Array): Result<ParsedMedia> {
  if (b.byteLength < 8 || PNG_SIG.some((v, idx) => b[idx] !== v)) return err('MALFORMED', 'PNG: bad signature');
  const segments: Segment[] = [{ offset: 0, length: 8, kind: 'SIGNATURE', label: 'PNG signature', classification: 'structural' }];
  const sink = newTagSink(); const warnings: string[] = []; const extra: Finding[] = [];
  let colourType = -1;
  let dimensions: ParsedMedia['dimensions'];
  const seenSingleton = new Set<string>();
  let i = 8; let sawIend = false;
  const u32 = (o: number): number => ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
  while (i + 8 <= b.byteLength) {
    const len = u32(i);
    const type = asciiAt(b, i + 4);
    if (len > b.byteLength || i + 12 + len > b.byteLength) return err('TRUNCATED', `PNG: chunk ${type} overruns buffer`, i);
    const data = b.subarray(i + 8, i + 8 + len);
    const storedCrc = u32(i + 8 + len);
    if (crc32(b.subarray(i + 4, i + 8 + len)) !== storedCrc) warnings.push(`PNG: CRC mismatch in ${type} at ${i}`);
    // Critical chunks have exact spec lengths too: IHDR 13, IEND 0,
    // PLTE a multiple of 3 up to 768. An oversized IHDR/IEND/PLTE tail
    // is a stash; scrub rebuilds the canonical chunk.
    const badCriticalLength =
      (type === 'IHDR' && len !== 13)
      || (type === 'IEND' && len !== 0)
      || (type === 'PLTE' && (len === 0 || len % 3 !== 0 || len > 768));
    if (badCriticalLength) warnings.push(`PNG: ${type} length ${len} violates spec; treated as metadata carrier`);
    // tRNS: palette (3) <=256 alpha bytes, greyscale (0) exactly 2,
    // truecolour (2) exactly 6, alpha types (4/6) must not carry tRNS.
    const badTrns = type === 'tRNS' && !(
      colourType === 3 ? len >= 1 && len <= 256
      : colourType === 0 ? len === 2
      : colourType === 2 ? len === 6
      : colourType === -1 ? len <= 256
      : false);
    const badSafeLength = badTrns
      || ((SAFE_ANCILLARY.has(type) || META.has(type)) && SAFE_LENGTHS[type] !== undefined
        && !SAFE_LENGTHS[type]!(len));
    if (badSafeLength) warnings.push(`PNG: ${type} length ${len} violates spec; treated as metadata carrier`);
    const unknownAncillary = isAncillary(type) && !META.has(type)
      && (!SAFE_ANCILLARY.has(type) || badSafeLength);
    // Unknown critical chunk (uppercase first letter): decoders must
    // refuse the file, and we cannot prove it is rendering data.
    const unknownCritical = !isAncillary(type) && !KNOWN_CRITICAL.has(type);
    if (unknownCritical) warnings.push(`PNG: unknown critical chunk ${type}; treated as metadata carrier`);
    const duplicate = SINGLETON.has(type) && seenSingleton.has(type);
    if (SINGLETON.has(type)) seenSingleton.add(type);
    if (duplicate) warnings.push(`PNG: duplicate ${type} chunk at ${i}; only the first is kept`);
    // Provenance carriers: caBX is PNG's C2PA box; parameters/prompt/
    // workflow text chunks are where SD/ComfyUI/NovelAI write their
    // generation recipe. Dedicated carriers are kept by default.
    let provHits: ProvenanceHit[] = [];
    let dedicatedProv = false;
    if (type === 'caBX') {
      provHits = scanProvenance(data, { dedicated: true });
      dedicatedProv = provHits.length > 0;
    } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
      const nul = data.indexOf(0);
      const key = nul > 0 ? LATIN1.decode(data.subarray(0, Math.min(nul, 80))) : type;
      if (!/xmp/i.test(key)) {
        let valOff = nul > 0 ? nul + 1 : 0;
        if (type === 'iTXt' && nul > 0) {
          const langEnd = data.indexOf(0, nul + 3);
          const transEnd = langEnd >= 0 ? data.indexOf(0, langEnd + 1) : -1;
          if (transEnd >= 0) valOff = transEnd + 1;
        }
        // zTXt value is zlib-compressed and never inflated in audit;
        // the key alone (parameters/prompt/...) still identifies it.
        provHits = scanProvenance(data.subarray(valOff), { key });
        dedicatedProv = provHits.length > 0;
      }
    } else if (type === 'eXIf' || unknownAncillary || unknownCritical) {
      provHits = scanProvenance(data);
      dedicatedProv = provHits.length > 0 && type !== 'eXIf';
    }
    if (!pushSegment(segments, { offset: i, length: 12 + len, kind: type, label: type,
      classification: META.has(type) || unknownAncillary || unknownCritical || badCriticalLength || duplicate ? 'metadata' : 'image',
      preview: bytesPreview(data), ...(duplicate ? { duplicate: true } : {}),
      ...(dedicatedProv ? { provenance: true } : {}) })) {
      return err('MALFORMED', `PNG: more than ${MAX_SEGMENTS} chunks`, i);
    }
    // Only the first IHDR describes the image. Letting a second one
    // overwrite colourType would change how a later tRNS is judged.
    if (type === 'IHDR' && !duplicate && len >= 8) dimensions = { width: u32(i + 8), height: u32(i + 12) };
    if (type === 'IHDR' && !duplicate && len >= 10) colourType = data[9]!;
    if (duplicate && !META.has(type)) {
      addTag(sink, { key: `DuplicateChunk${type}`, value: bytesPreview(data, 120), offset: i, length: 12 + len });
    } else if (provHits.length > 0 && type !== 'eXIf'
        && (unknownCritical || unknownAncillary || type === 'caBX'
          || type === 'tEXt' || type === 'iTXt' || type === 'zTXt')) {
      // Reported under its own rule, not double-counted as generic
      // unknown/text. (Duplicate caBX still lands here: the finding
      // is real, scrub drops the duplicate and keeps the first.)
      for (const hit of provHits) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: i, length: 12 + len });
      }
    } else if (unknownCritical || badCriticalLength) {
      addTag(sink, { key: `UnknownChunk${type}`, value: bytesPreview(data, 120), offset: i, length: 12 + len });
    } else if (unknownAncillary) {
      addTag(sink, { key: `AncillaryChunk${type}`, value: bytesPreview(data, 120), offset: i, length: 12 + len });
    } else if (type === 'caBX') {
      // A caBX that is not recognisable C2PA is still a carrier.
      if (data.some((x) => x !== 0)) {
        addTag(sink, { key: 'UnknownChunkcaBX', value: bytesPreview(data, 120), offset: i, length: 12 + len });
      }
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
      const isXmp = /xmp/i.test(key);
      addTag(sink, { key: isXmp ? 'XMP' : key, value: val, offset: i, length: 12 + len });
      if (isXmp) addTags(sink, xmpTags(data.subarray(valOff), i, 12 + len));
    } else if (type === 'zTXt') {
      const nul = data.indexOf(0);
      const key = nul > 0 ? LATIN1.decode(data.subarray(0, Math.min(nul, 80))) : type;
      addTag(sink, { key, value: `<zlib-compressed, ${len} bytes; not inflated during audit>`, offset: i, length: 12 + len });
    } else if (type === 'eXIf') {
      const r = parseExif(data, i + 8); addTags(sink, r.tags); warnings.push(...r.warnings);
      for (const hit of provHits) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: i, length: 12 + len });
      }
      if (r.tags.length === 0) addTag(sink, { key: 'MakerNote', value: `malformed EXIF: ${bytesPreview(data, 80)}`, offset: i, length: 12 + len });
    } else if (type === 'iCCP') {
      addTag(sink, { key: 'ICCProfile', value: `${len} bytes`, offset: i, length: 12 + len });
    } else if (type === 'tIME') {
      // Report even a malformed tIME: Mode A deletes it either way.
      const value = len >= 7
        ? `${(data[0]! << 8) | data[1]!}-${data[2]}-${data[3]} ${data[4]}:${data[5]}:${data[6]}`
        : bytesPreview(data, 120);
      addTag(sink, { key: 'ModifyDate', value, offset: i, length: 12 + len });
    } else if (type === 'pHYs') {
      const value = len >= 9
        ? `${((data[0]! << 24) | (data[1]! << 16) | (data[2]! << 8) | data[3]!) >>> 0}x${((data[4]! << 24) | (data[5]! << 16) | (data[6]! << 8) | data[7]!) >>> 0} unit=${data[8]}`
        : bytesPreview(data, 120);
      addTag(sink, { key: 'pHYs', value, offset: i, length: 12 + len });
    }
    i += 12 + len;
    if (type === 'IEND') { sawIend = true; break; }
  }
  if (!sawIend) warnings.push('PNG: no IEND chunk');
  if (!sawIend && i < b.byteLength) {
    warnings.push(`PNG: ${b.byteLength - i} leftover byte(s) after last chunk`);
  }
  if (sawIend && i < b.byteLength) {
    if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'TRAILING', label: 'Bytes after IEND', classification: 'trailing', preview: bytesPreview(b.subarray(i)) })) {
      return err('MALFORMED', `PNG: more than ${MAX_SEGMENTS} chunks`, i);
    }
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: i, length: b.byteLength - i, key: 'TrailingBytes', preview: bytesPreview(b.subarray(i)), remediation: 'Truncate after IEND (either mode)' });
  }
  const tags = finishTags(sink);
  const coverage = computeCoverage(b, segmentIntervals(segments));
  const unaccounted = unaccountedFinding(coverage);
  const findings = [...classifyTags(tags), ...extra,
    ...(unaccounted ? [unaccounted] : [])];
  const capped = capWarnings(warnings);
  return ok(dimensions ? { format: 'png', dimensions, segments, tags, findings, warnings: capped, coverage }
                       : { format: 'png', segments, tags, findings, warnings: capped, coverage });
}
