import type { ParsedMedia, Result, Segment, Finding } from '../../types.js';
import { ok, err, bytesPreview, pushSegment, newTagSink, addTag, addTags, finishTags, capWarnings, maxDims, MAX_SEGMENTS } from '../../types.js';
import { isIccProfile } from '../icc.js';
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

// RSTn 隐写：重启标记本该按 RST0..7 轮着来（DRI 设了间隔才有）。
// 序号乱跳 = 有人拿低 3 bit 藏东西，或者根本没设 DRI 就塞 RST。
// 返回每个异常的位置 + 本该是几号（null = 不该有，scrub 直接删）。
// expected 按节拍走、不跟实际值走，不然改一个号后面全跟着错位。
export interface RstAnomaly { offset: number; expected: number | null }
export function rstAnomalies(
  b: Uint8Array, start: number, end: number, dri: number,
): RstAnomaly[] {
  const out: RstAnomaly[] = [];
  let expected = 0;
  let j = start;
  while (j + 1 < end) {
    j = b.indexOf(0xff, j);
    if (j < 0 || j + 1 >= end) break;
    const n = b[j + 1]!;
    if (n >= 0xd0 && n <= 0xd7) {
      if (dri <= 0) out.push({ offset: j, expected: null });
      else if (n - 0xd0 !== expected) out.push({ offset: j, expected });
      expected = (expected + 1) % 8;
      j += 2; continue;
    }
    j += n === 0xff ? 1 : 2;
  }
  return out;
}

export function parseJpeg(b: Uint8Array): Result<ParsedMedia> {
  if (b.byteLength < 4 || b[0] !== 0xff || b[1] !== 0xd8) return err('MALFORMED', 'JPEG: missing SOI');
  const segments: Segment[] = [{ offset: 0, length: 2, kind: 'SOI', label: 'Start of image', classification: 'structural' }];
  const sink = newTagSink(); const warnings: string[] = []; const extra: Finding[] = [];
  let dimensions: ParsedMedia['dimensions'];
  let upper: ParsedMedia['pixelUpperBound'];
  let dri = 0; let sawSos = false; let rstBad = 0; let rstBadAt = -1;
  let fillBytes = 0; let fillAt = -1;
  let seenJfif = false; let seenAdobe = false; let seenSof = false;
  const iccSegs: Array<{ seg: Segment; seq: number; total: number; chunk: Uint8Array }> = [];
  const app11Segs: Array<{ seg: Segment; payload: Uint8Array }> = [];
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
      // RST 只该出现在 scan 数据里，TEM (FF01) 更是纯占位标记：
      // 数量/位置就能编码数据。以前 TEM 当 image 留着、审计 0 分，
      // scrub 原样保留——跟 scan 外 RST 一样报 + 删。
      const kind = m === 0x01 ? 'TEM' : 'RST';
      if (!pushSegment(segments, { offset: i, length: 2, kind, label: kind,
        classification: 'metadata' })) return tooMany();
      addTag(sink, { key: kind === 'TEM' ? 'UnknownMarkerTEM' : 'RestartMarker',
        value: kind === 'TEM' ? 'TEM marker outside scan data'
          : `RST${m - 0xd0} outside scan data`,
        offset: i, length: 2 });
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
    if ((SOF.has(m) || m === 0xde) && payload.byteLength >= 5) {
      const h = (payload[1]! << 8) | payload[2]!;
      const w = (payload[3]! << 8) | payload[4]!;
      // 主尺寸取第一个 SOF；但上界把每个 SOF/DHP 都算上——
      // 小的打头、大的藏后面，Mode B 不能被这么绕过去。
      if (SOF.has(m) && !dimensions) dimensions = { height: h, width: w };
      upper = maxDims(upper, w, h);
    }
    if (m === 0xdd && payload.byteLength >= 2) dri = (payload[0]! << 8) | payload[1]!;
    if (m === 0xdc && payload.byteLength >= 2) {
      // DNL：SOF 高度写 0 时，真正的行数在这里，别漏了上界
      const lines = (payload[0]! << 8) | payload[1]!;
      if (dimensions && dimensions.height === 0) dimensions = { ...dimensions, height: lines };
      if (dimensions) upper = maxDims(upper, dimensions.width, lines);
    }
    if (m === 0xda) {
      sawSos = true;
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
        if (n === 0xff) {
          // Fill byte inside the scan: decoders skip any number of
          // them, so the count is a free encoding channel. Outside
          // the scan these land in coverage as unaccounted; inside,
          // the SCAN segment used to swallow them whole (audit 0,
          // scrub kept them). Count them; scrub collapses FF runs.
          fillBytes++; if (fillAt < 0) fillAt = j;
          j += 1; continue;
        }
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
      const bad = rstAnomalies(b, i + 2 + len, scanEnd, dri);
      if (bad.length > 0) {
        rstBad += bad.length;
        if (rstBadAt < 0) rstBadAt = bad[0]!.offset;
      }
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
    // A second canonical JFIF/Adobe header, or one wedged between
    // scans, is not a header any more: count and position encode
    // data, and decoders ignore it. It used to audit clean and
    // survive scrub verbatim, as many copies as you liked.
    const jfifDup = isJfif && (seenJfif || sawSos);
    const adobeDup = m === 0xee && startsWithAscii(payload, 'Adobe')
      && (seenAdobe || sawSos);
    if (isJfif) seenJfif = true;
    if (m === 0xee && startsWithAscii(payload, 'Adobe')) seenAdobe = true;
    const jfifClean = isJfif && payload.byteLength === 14 && jfifThumb === 0
      && !jfifDup;
    const adobeClean = m === 0xee && payload.byteLength === 12
      && startsWithAscii(payload, 'Adobe') && !adobeDup;
    // JFIF density is DPI, same deal as PNG pHYs: report it (LOW),
    // scrub rewrites it to 1x1. Adobe flags0/flags1 are reserved
    // and should be zero; nonzero is a 4-byte stash in a kept segment.
    const jfifDensity = jfifClean
      && (payload[7] !== 0
        || ((payload[8]! << 8) | payload[9]!) !== 1
        || ((payload[10]! << 8) | payload[11]!) !== 1);
    const adobeFlags = adobeClean
      && (payload[7] !== 0 || payload[8] !== 0
        || payload[9] !== 0 || payload[10] !== 0);
    // One frame per file: a second SOF is a carrier behind a trusted
    // marker (and must not coalesce with the first in the segment
    // list). Precision is 8 or 12, components 1-4; anything else is
    // not a frame decoders will accept.
    const sofDup = SOF.has(m) && seenSof;
    if (SOF.has(m)) seenSof = true;
    const sofBad = SOF.has(m) && payload.byteLength >= 6
      && (payload[0] !== 8 && payload[0] !== 12
        || payload[5] === 0 || payload[5]! > 4);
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
    const meta = (isApp && !jfifClean && !adobeClean) || m === 0xfe || unknown
      || badForm || sofDup || sofBad;
    // Provenance: APP11 is the C2PA/JUMBF carrier in JPEG, COM is
    // where SD parameter blocks ride. Both are dedicated carriers
    // (kept by default, user's call); XMP-embedded provenance is
    // extracted by xmpTags and rides out with the packet.
    const isXmpSeg = m === 0xe1 && (includesAscii(payload, 'xap/1.0', 32)
      || startsWithAscii(payload, 'http://ns.adobe.com/xmp/extension/'));
    const isExifSeg = m === 0xe1 && startsWithAscii(payload, 'Exif\0\0');
    let provHits = isXmpSeg ? []
      : scanProvenance(payload, m === 0xeb ? { dedicated: 'jpeg' } : {});
    // 保留资格只给：APP11 里结构对的 JUMBF、COM 里结构对的 AI 参数。
    // 别的 APPn 里写 c2pa 字样就是普通未知段，报未知、scrub 删，
    // 不能让它蹭 provenance 的"默认保留"。EXIF 包里的照常报
    // （反正跟着包一起删，警告文案里也说了）。
    const dedicatedProv = (m === 0xeb && provHits.some((h) => h.kind === 'c2pa' && h.structured))
      || (m === 0xfe && provHits.some((h) => h.kind === 'ai' && h.structured));
    if (!dedicatedProv && !isExifSeg) provHits = [];
    const seg: Segment = { offset: i, length: 2 + len, kind, label: kind,
      classification: meta ? 'metadata' : 'image', preview: bytesPreview(payload),
      ...(dedicatedProv ? { provenance: true } : {}),
      ...(sofDup || jfifDup || adobeDup ? { duplicate: true } : {}) };
    if (!pushSegment(segments, seg)) return tooMany();
    if (m === 0xeb) app11Segs.push({ seg, payload });
    if (m === 0xe2 && startsWithAscii(payload, 'ICC_PROFILE\0') && payload.byteLength >= 14) {
      iccSegs.push({ seg, seq: payload[12]!, total: payload[13]!,
        chunk: payload.subarray(14) });
    }
    if (sofDup || jfifDup || adobeDup) {
      addTag(sink, { key: `DuplicateChunk${kind}`,
        value: `duplicate ${kind} segment: ${bytesPreview(payload, 80)}`,
        offset: i, length: 2 + len });
    } else if (sofBad) {
      addTag(sink, { key: 'UnknownMarkerSOF',
        value: `SOF precision ${payload[0]}, ${payload[5]} component(s) — not a decodable frame`,
        offset: i, length: 2 + len });
    } else if (jfifDensity) {
      addTag(sink, { key: 'JFIFDensity',
        value: `${(payload[8]! << 8) | payload[9]!}x${(payload[10]! << 8) | payload[11]!} unit=${payload[7]}`,
        offset: i, length: 2 + len });
    } else if (adobeFlags) {
      addTag(sink, { key: 'ReservedBytesAdobe',
        value: `Adobe APP14 reserved flags ${bytesPreview(payload.subarray(7, 11))}`,
        offset: i, length: 2 + len });
    } else if (unknown) {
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
  // 大 manifest 在 JPEG 里拆多个 APP11（每段 JP 前缀 + 一截 JUMBF），
  // 单段验不过不代表假的——拼起来再验一次，拼对了整组都保留。
  if (app11Segs.length > 1 && !app11Segs.some((x) => x.seg.provenance)) {
    const parts = app11Segs.map((x) =>
      x.payload.byteLength >= 2 && x.payload[0] === 0x4a && x.payload[1] === 0x50
        ? x.payload.subarray(2) : x.payload);
    const joined = new Uint8Array(parts.reduce((a, x) => a + x.byteLength, 0));
    let o = 0;
    for (const part of parts) { joined.set(part, o); o += part.byteLength; }
    const hits = scanProvenance(joined, { dedicated: true });
    if (hits.some((h) => h.kind === 'c2pa' && h.structured)) {
      for (const x of app11Segs) x.seg.provenance = true;
      for (let t = sink.tags.length - 1; t >= 0; t--) {
        if (sink.tags[t]!.key === 'AppSegmentAPP11'
            && app11Segs.some((x) => x.seg.offset === sink.tags[t]!.offset)) {
          sink.tags.splice(t, 1);
        }
      }
      for (const hit of hits) {
        addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit),
          offset: app11Segs[0]!.seg.offset,
          length: app11Segs.reduce((a, x) => a + x.seg.length, 0) });
      }
    }
  }
  // ICC 分段拼起来验：序号得 1..total 齐全、拼出来得是真 profile。
  // 不然就是披着 ICC_PROFILE 皮的私货，tag 改未知、keepIcc 也不留。
  if (iccSegs.length > 0) {
    const total = iccSegs[0]!.total;
    const sorted = [...iccSegs].sort((a, c) => a.seq - c.seq);
    const complete = total >= 1 && iccSegs.length === total
      && sorted.every((x, idx) => x.total === total && x.seq === idx + 1);
    let valid = false;
    if (complete) {
      const joined = new Uint8Array(sorted.reduce((a, x) => a + x.chunk.byteLength, 0));
      let o = 0;
      for (const x of sorted) { joined.set(x.chunk, o); o += x.chunk.byteLength; }
      valid = isIccProfile(joined);
    }
    if (valid) for (const x of iccSegs) x.seg.icc = true;
    else {
      for (const t of sink.tags) {
        if (t.key === 'ICCProfile' && iccSegs.some((x) => x.seg.offset === t.offset)) {
          t.key = 'AppSegmentAPP2';
          t.value = `fake/incomplete ICC_PROFILE (${t.value})`;
        }
      }
    }
  }
  if (rstBad > 0) {
    addTag(sink, { key: 'RestartMarker',
      value: `${rstBad} restart marker(s) out of sequence or without DRI`,
      offset: rstBadAt, length: 2 });
  }
  if (fillBytes > 0) {
    addTag(sink, { key: 'FillBytesJPEG',
      value: `${fillBytes} fill byte(s) inside scan data`,
      offset: fillAt, length: fillBytes });
  }
  // 没 EOI / 没 scan 的 JPEG 不是"干净"，是截断/损坏。以前只给
  // warning，分数 0，CLI 还退出 0——现在给 finding。
  if (!sawEoi) {
    warnings.push('JPEG: no EOI');
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH',
      offset: b.byteLength, length: 0, key: 'MissingEOI',
      preview: 'no EOI marker (truncated file?)',
      remediation: 'Scrub appends EOI; verify the image still decodes' });
  }
  if (!sawSos || !dimensions) {
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingScanData',
      preview: !sawSos ? 'no SOS scan data' : 'no SOF frame header',
      remediation: 'Not a complete JPEG; do not share as a photo' });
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
  return ok({ format: 'jpeg', segments, tags, findings, warnings: capped, coverage,
    ...(dimensions ? { dimensions } : {}),
    ...(upper ? { pixelUpperBound: upper } : {}) });
}
