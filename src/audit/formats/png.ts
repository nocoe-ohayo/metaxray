import type { ParsedMedia, Result, Segment, Finding } from '../../types.js';
import { ok, err, bytesPreview, asciiAt, LATIN1, pushSegment, newTagSink, addTag, addTags, finishTags, capWarnings, maxDims, MAX_SEGMENTS } from '../../types.js';
import { isIccProfile, inflateZlib, inflateZlibInfo } from '../icc.js';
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

// tEXt/iTXt/zTXt 取值。压缩的真解开再看（有上限），解不开就当
// 普通文本——以前 zTXt 光靠 key 叫 parameters 就能保留，压缩包
// 里塞啥都行，那不行。
// Per-file inflate budget. Per-chunk caps alone were a DoS: 200
// zTXt chunks of 2 KB each expanding to 2 MB took ~26 s to audit
// (and textValue ran twice per chunk). Total inflated bytes across
// text + iCCP chunks are capped; past the budget a compressed
// chunk is treated as an unproven carrier (reported, dropped by
// scrub, never provenance-kept), which is the safe direction.
export interface InflateBudget { remaining: number; exhausted: boolean }
const budgetedInflate = (
  data: Uint8Array, cap: number, budget: InflateBudget,
): Uint8Array | null => {
  const allowed = Math.min(cap, budget.remaining);
  if (allowed <= 0) { budget.exhausted = true; return null; }
  const raw = inflateZlib(data, allowed);
  if (raw) budget.remaining -= raw.byteLength;
  else if (allowed < cap) budget.exhausted = true;
  return raw;
};

function textValue(type: string, data: Uint8Array, budget: InflateBudget):
    { key: string; value: Uint8Array } {
  const nul = data.indexOf(0);
  const key = nul > 0 ? LATIN1.decode(data.subarray(0, Math.min(nul, 80))) : type;
  if (nul <= 0) return { key, value: data };
  if (type === 'zTXt') {
    const raw = data.byteLength > nul + 2 && data[nul + 1] === 0
      ? budgetedInflate(data.subarray(nul + 2), 2 * 1024 * 1024, budget) : null;
    return { key, value: raw ?? data.subarray(nul + 2) };
  }
  if (type === 'iTXt') {
    const compFlag = data[nul + 1] ?? 0;
    const langEnd = data.indexOf(0, nul + 3);
    const transEnd = langEnd >= 0 ? data.indexOf(0, langEnd + 1) : -1;
    const body = transEnd >= 0 ? data.subarray(transEnd + 1) : data.subarray(nul + 1);
    if (compFlag === 1) {
      const raw = budgetedInflate(body, 2 * 1024 * 1024, budget);
      return { key, value: raw ?? body };
    }
    return { key, value: body };
  }
  return { key, value: data.subarray(nul + 1) };
}

// iCCP: name\0 compression(0) zlib(ICC)。解开验结构，验不过是假的。
function validIccp(data: Uint8Array, budget: InflateBudget): boolean {
  const nul = data.indexOf(0);
  if (nul <= 0 || nul > 79 || data[nul + 1] !== 0) return false;
  const name = data.subarray(0, nul);
  if (!name.every((c) => c >= 0x20 && c <= 0x7e)) return false;
  const raw = budgetedInflate(data.subarray(nul + 2), 8 * 1024 * 1024, budget);
  return raw !== null && isIccProfile(raw);
}

/** Expected inflated IDAT size from IHDR, or -1 when not computable.
 *  Used to verify the IDAT zlib stream actually ends where the
 *  image data ends: bytes after the stream inside IDAT are a stash
 *  every decoder ignores. Capped: huge declared images skip the
 *  check rather than inflating gigabytes during an audit. */
export const MAX_IDAT_CHECK_BYTES = 64 * 1024 * 1024;
function expectedRawSize(
  w: number, h: number, bitDepth: number, colourType: number, interlace: number,
): number {
  const channels = colourType === 0 || colourType === 3 ? 1
    : colourType === 2 ? 3 : colourType === 4 ? 2 : colourType === 6 ? 4 : 0;
  if (!channels || w <= 0 || h <= 0 || ![1, 2, 4, 8, 16].includes(bitDepth)) return -1;
  const rowBytes = (pw: number): number =>
    Math.ceil((pw * channels * bitDepth) / 8) + 1; // + filter byte
  if (interlace !== 1) return rowBytes(w) * h;
  let total = 0;
  const passes: Array<[number, number, number, number]> = [
    [0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4],
    [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2],
  ];
  for (const [x0, y0, dx, dy] of passes) {
    if (w <= x0 || h <= y0) continue;
    total += rowBytes(Math.ceil((w - x0) / dx)) * Math.ceil((h - y0) / dy);
  }
  return total;
}

export function parsePng(b: Uint8Array): Result<ParsedMedia> {
  if (b.byteLength < 8 || PNG_SIG.some((v, idx) => b[idx] !== v)) return err('MALFORMED', 'PNG: bad signature');
  const segments: Segment[] = [{ offset: 0, length: 8, kind: 'SIGNATURE', label: 'PNG signature', classification: 'structural' }];
  const sink = newTagSink(); const warnings: string[] = []; const extra: Finding[] = [];
  let colourType = -1;
  let dimensions: ParsedMedia['dimensions'];
  let upper: ParsedMedia['pixelUpperBound'];
  let sawIdat = false;
  const inflateBudget: InflateBudget =
    { remaining: 16 * 1024 * 1024, exhausted: false };
  let ihdrInfo: { w: number; h: number; bitDepth: number;
    colourType: number; interlace: number } | undefined;
  const idatParts: Uint8Array[] = [];
  let idatFirstOffset = -1;
  // 先扫一遍 chunk 头：第一块 PLTE 有几条、IDAT 在哪。tRNS/hIST
  // 合不合法得跟 PLTE 对，单趟走的时候 PLTE 可能还没出现/已过去。
  let plteEntries = -1; let plteAt = -1; let idatAt = -1;
  let actlAt = -1; let actlFrames = -1; let fctlCount = 0;
  {
    let j = 8;
    const u32at = (o: number): number =>
      ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
    while (j + 8 <= b.byteLength) {
      const l = u32at(j); const t = asciiAt(b, j + 4);
      if (l > b.byteLength || j + 12 + l > b.byteLength) break;
      if (t === 'PLTE' && plteAt < 0) { plteAt = j; plteEntries = Math.floor(l / 3); }
      if (t === 'IDAT' && idatAt < 0) idatAt = j;
      if (t === 'acTL' && actlAt < 0) {
        actlAt = j;
        if (l >= 4) actlFrames = u32at(j + 8);
      }
      if (t === 'fcTL') fctlCount++;
      j += 12 + l;
      if (t === 'IEND') break;
    }
  }
  // APNG chunks are only animation data when an acTL before the
  // first IDAT declares the animation. An fdAT/fcTL without one is
  // an unused carrier every PNG decoder skips — it used to audit
  // clean and survive scrub with whatever was inside.
  const apngOk = actlAt >= 0 && (idatAt < 0 || actlAt < idatAt);
  const seenSingleton = new Set<string>();
  let i = 8; let sawIend = false;
  const u32 = (o: number): number => ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
  while (i + 8 <= b.byteLength) {
    const len = u32(i);
    const type = asciiAt(b, i + 4);
    if (len > b.byteLength || i + 12 + len > b.byteLength) return err('TRUNCATED', `PNG: chunk ${type} overruns buffer`, i);
    const data = b.subarray(i + 8, i + 8 + len);
    const storedCrc = u32(i + 8 + len);
    if (crc32(b.subarray(i + 4, i + 8 + len)) !== storedCrc) {
      // CRC 对不上还判 clean？以前只 warning、0 分。现在给 finding，
      // scrub 时重算 CRC（数据不动），输出才算修好。
      warnings.push(`PNG: CRC mismatch in ${type} at ${i}`);
      addTag(sink, { key: `CrcMismatch${type}`,
        value: `CRC mismatch in ${type} chunk`, offset: i, length: 12 + len });
    }
    // Critical chunks have exact spec lengths too: IHDR 13, IEND 0,
    // PLTE a multiple of 3 up to 768. An oversized IHDR/IEND/PLTE tail
    // is a stash; scrub rebuilds the canonical chunk.
    const badCriticalLength =
      (type === 'IHDR' && len !== 13)
      || (type === 'IEND' && len !== 0)
      || (type === 'PLTE' && (len === 0 || len % 3 !== 0 || len > 768));
    if (badCriticalLength) warnings.push(`PNG: ${type} length ${len} violates spec; treated as metadata carrier`);
    // tRNS: palette (3) alpha 字节数不能超过 PLTE 条目数（以前只卡
    // <=256，PLTE 就 1 条、tRNS 塞 256 字节私货照样过），且必须在
    // PLTE 之后、IDAT 之前，位置不对解码器根本不看，纯藏东西。
    // greyscale (0) exactly 2, truecolour (2) exactly 6, alpha
    // types (4/6) must not carry tRNS. hIST 同理：长度得正好
    // 2*PLTE 条目、在 PLTE 后 IDAT 前；而且它只是直方图提示，
    // 不影响渲染，合法的也报 + scrub 删，省得当 512 字节仓库。
    const afterIdat = idatAt >= 0 && i > idatAt;
    const badTrns = type === 'tRNS' && (afterIdat || !(
      colourType === 3 ? plteEntries > 0 && i > plteAt && len >= 1 && len <= plteEntries
      : colourType === 0 ? len === 2
      : colourType === 2 ? len === 6
      : false));
    const badHist = type === 'hIST'
      && !(plteEntries > 0 && i > plteAt && !afterIdat && len === 2 * plteEntries);
    const badSafeLength = badTrns || badHist
      || ((SAFE_ANCILLARY.has(type) || META.has(type)) && SAFE_LENGTHS[type] !== undefined
        && !SAFE_LENGTHS[type]!(len));
    if (badSafeLength) warnings.push(`PNG: ${type} length ${len} violates spec; treated as metadata carrier`);
    const orphanApng = (type === 'acTL' || type === 'fcTL' || type === 'fdAT')
      && !apngOk;
    // acTL frame count that does not match the fcTL count is a
    // broken animation declaration (decoders wait for frames that
    // never come, or ignore extras). Scrub rewrites the count.
    const actlMismatch = type === 'acTL' && apngOk && !badSafeLength
      && actlFrames !== fctlCount;
    // IHDR field validity: an invalid colour type / bit depth made
    // the IDAT size check uncomputable, so a stash after the zlib
    // stream audited clean. Compression/filter have exactly one
    // legal value (0), interlace is 0 or 1.
    let ihdrInvalid = '';
    if (type === 'IHDR' && len >= 13 && !seenSingleton.has('IHDR')) {
      const w = u32(i + 8); const h = u32(i + 12);
      const bd = data[8]!; const ct = data[9]!;
      const depths: Record<number, number[]> = {
        0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8],
        4: [8, 16], 6: [8, 16],
      };
      if (w === 0 || h === 0) ihdrInvalid = `zero dimension ${w}x${h}`;
      else if (!depths[ct]?.includes(bd)) {
        ihdrInvalid = `bit depth ${bd} / colour type ${ct} is not a legal combination`;
      } else if (data[10] !== 0) ihdrInvalid = `compression method ${data[10]}`;
      else if (data[11] !== 0) ihdrInvalid = `filter method ${data[11]}`;
      else if (data[12]! > 1) ihdrInvalid = `interlace method ${data[12]}`;
    }
    const unknownAncillary = isAncillary(type) && !META.has(type)
      && (!SAFE_ANCILLARY.has(type) || badSafeLength || orphanApng
        || actlMismatch);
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
    // Inflate a text chunk once and reuse for provenance + tag
    // (it used to inflate twice per chunk).
    const tv = type === 'tEXt' || type === 'iTXt' || type === 'zTXt'
      ? textValue(type, data, inflateBudget) : null;
    if (type === 'caBX') {
      // 结构对的 JUMBF 才算 C2PA；caBX 里写字样冒充的按未知 chunk
      provHits = scanProvenance(data, { dedicated: true });
      dedicatedProv = provHits.some((h) => h.structured);
    } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
      const { key, value } = tv!;
      if (!/xmp/i.test(key)) {
        provHits = scanProvenance(value, { key });
        // 结构对的参数块才保留；光 key 叫 parameters 的不算
        dedicatedProv = provHits.some((h) => h.structured);
        if (!dedicatedProv) provHits = [];
      }
    } else if (type === 'eXIf') {
      provHits = scanProvenance(data); // 跟着 eXIf 一起删，报一下而已
    }
    // 未知 chunk 里写 c2pa/AI 字样：就是未知 chunk，别蹭保留资格
    // Duplicate iCCP is dropped by scrub either way; inflating every
    // copy was free DoS work, so only the first is validated.
    const iccOk = type === 'iCCP' && !duplicate && validIccp(data, inflateBudget);
    if (!pushSegment(segments, { offset: i, length: 12 + len, kind: type, label: type,
      classification: META.has(type) || unknownAncillary || unknownCritical || badCriticalLength || duplicate || type === 'hIST' || ihdrInvalid ? 'metadata' : 'image',
      preview: bytesPreview(data), ...(duplicate ? { duplicate: true } : {}),
      ...(dedicatedProv ? { provenance: true } : {}),
      ...(iccOk ? { icc: true } : {}) })) {
      return err('MALFORMED', `PNG: more than ${MAX_SEGMENTS} chunks`, i);
    }
    // Only the first IHDR describes the image. Letting a second one
    // overwrite colourType would change how a later tRNS is judged.
    if (type === 'IHDR' && len >= 8) {
      // 主尺寸/colour type 只认第一块；上界每块 IHDR 都算（防绕 40MP）
      if (!duplicate) dimensions = { width: u32(i + 8), height: u32(i + 12) };
      upper = maxDims(upper, u32(i + 8), u32(i + 12));
    }
    if (type === 'IHDR' && !duplicate && len >= 10) colourType = data[9]!;
    if (type === 'IHDR' && !duplicate && len >= 13 && !ihdrInfo) {
      ihdrInfo = { w: u32(i + 8), h: u32(i + 12), bitDepth: data[8]!,
        colourType: data[9]!, interlace: data[12]! };
    }
    if (type === 'fcTL' && len >= 12) {
      // APNG 帧尺寸：seq(4) w(4) h(4)... 帧比画布大就是冲着解码器去的
      upper = maxDims(upper, u32(i + 12), u32(i + 16));
    }
    if (type === 'IDAT') {
      sawIdat = true;
      if (idatFirstOffset < 0) idatFirstOffset = i;
      idatParts.push(data);
    }
    if (duplicate && !META.has(type)) {
      addTag(sink, { key: `DuplicateChunk${type}`, value: bytesPreview(data, 120), offset: i, length: 12 + len });
    } else if (provHits.length > 0 && type !== 'eXIf'
        && (type === 'caBX'
          || type === 'tEXt' || type === 'iTXt' || type === 'zTXt')) {
      // Reported under its own rule, not double-counted as generic
      // unknown/text. (Duplicate caBX still lands here: the finding
      // is real, scrub drops the duplicate and keeps the first.)
      for (const hit of provHits) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: i, length: 12 + len });
      }
    } else if (ihdrInvalid) {
      addTag(sink, { key: 'UnknownChunkIHDR',
        value: `invalid IHDR: ${ihdrInvalid}`, offset: i, length: 12 + len });
    } else if (unknownCritical || badCriticalLength) {
      addTag(sink, { key: `UnknownChunk${type}`, value: bytesPreview(data, 120), offset: i, length: 12 + len });
    } else if (unknownAncillary) {
      addTag(sink, { key: `AncillaryChunk${type}`,
        value: orphanApng ? `${type} without a preceding acTL (not animation data): ${bytesPreview(data, 80)}`
          : actlMismatch ? `acTL declares ${actlFrames} frame(s), file has ${fctlCount} fcTL`
          : bytesPreview(data, 120),
        offset: i, length: 12 + len });
    } else if (type === 'hIST') {
      addTag(sink, { key: 'HistogramChunk',
        value: badHist ? `hIST inconsistent with PLTE (${len} bytes)`
          : `palette histogram (${len} bytes), not needed to render`,
        offset: i, length: 12 + len });
    } else if (type === 'caBX') {
      // A caBX that is not recognisable C2PA is still a carrier.
      if (data.some((x) => x !== 0)) {
        addTag(sink, { key: 'UnknownChunkcaBX', value: bytesPreview(data, 120), offset: i, length: 12 + len });
      }
    } else if (type === 'tEXt' || type === 'iTXt' || type === 'zTXt') {
      const { key, value } = tv!;
      const isXmp = /xmp/i.test(key);
      addTag(sink, { key: isXmp ? 'XMP' : key, value: bytesPreview(value, 160), offset: i, length: 12 + len });
      if (isXmp) addTags(sink, xmpTags(value, i, 12 + len));
    } else if (type === 'eXIf') {
      const r = parseExif(data, i + 8); addTags(sink, r.tags); warnings.push(...r.warnings);
      for (const hit of provHits) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset: i, length: 12 + len });
      }
      if (r.tags.length === 0) addTag(sink, { key: 'MakerNote', value: `malformed EXIF: ${bytesPreview(data, 80)}`, offset: i, length: 12 + len });
    } else if (type === 'iCCP') {
      if (duplicate) addTag(sink, { key: 'DuplicateChunkiCCP',
        value: `duplicate iCCP (${len} bytes)`, offset: i, length: 12 + len });
      else if (iccOk) addTag(sink, { key: 'ICCProfile', value: `${len} bytes`, offset: i, length: 12 + len });
      else addTag(sink, { key: 'UnknownChunkiCCP',
        value: `fake/invalid ICC profile (${len} bytes): ${bytesPreview(data, 80)}`,
        offset: i, length: 12 + len });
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
  if (inflateBudget.exhausted) {
    warnings.push('PNG: compressed-text inflate budget exhausted; '
      + 'later compressed chunks treated as unproven carriers');
  }
  // IDAT is one zlib stream split across chunks. Verify it decodes
  // to exactly the IHDR-implied size and ends there: nonzero bytes
  // after the stream (or a stream that does not decode) used to
  // audit clean and survive scrub verbatim inside IDAT.
  if (sawIdat && ihdrInfo) {
    const expected = expectedRawSize(ihdrInfo.w, ihdrInfo.h,
      ihdrInfo.bitDepth, ihdrInfo.colourType, ihdrInfo.interlace);
    if (expected > 0 && expected <= MAX_IDAT_CHECK_BYTES) {
      const joined = new Uint8Array(
        idatParts.reduce((a, x) => a + x.byteLength, 0));
      let o = 0;
      for (const part of idatParts) { joined.set(part, o); o += part.byteLength; }
      const info = inflateZlibInfo(joined, expected);
      if (!info) {
        addTag(sink, { key: 'UnknownChunkIDAT',
          value: `IDAT zlib stream does not decode to the expected ${expected} bytes`,
          offset: idatFirstOffset, length: 12 });
      } else if (info.data.byteLength !== expected) {
        addTag(sink, { key: 'UnknownChunkIDAT',
          value: `IDAT decoded to ${info.data.byteLength} bytes, IHDR implies ${expected}`,
          offset: idatFirstOffset, length: 12 });
      } else if (info.trailingNonZero) {
        addTag(sink, { key: 'UnknownChunkIDAT',
          value: `${info.trailingBytes} byte(s) stashed after the IDAT zlib stream`,
          offset: idatFirstOffset, length: 12 });
      }
    }
  }
  if (!sawIend) {
    warnings.push('PNG: no IEND chunk');
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH',
      offset: b.byteLength, length: 0, key: 'MissingIEND',
      preview: 'no IEND chunk (truncated file?)',
      remediation: 'Scrub appends IEND; verify the image still decodes' });
  }
  if (!sawIdat || !dimensions) {
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingImageData',
      preview: !sawIdat ? 'no IDAT chunk' : 'no IHDR chunk',
      remediation: 'Not a complete PNG; do not share as a photo' });
  }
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
  return ok({ format: 'png', segments, tags, findings, warnings: capped, coverage,
    ...(dimensions ? { dimensions } : {}),
    ...(upper ? { pixelUpperBound: upper } : {}) });
}
