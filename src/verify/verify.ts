import type { AuditReport, Finding, ParsedMedia, Result } from '../types.js';
import { audit } from '../audit/index.js';

export interface VerifyReceipt {
  sha256_output: string;
  removed_findings: Finding[];
  retained_findings: Finding[];
  post_scrub_residual_score: number;
  high_risk_cleared: boolean;
  integrity_verified: boolean;
  output_report: AuditReport;
}
const keyOf = (f: Finding): string => `${f.ruleId}:${f.key}`;

/**
 * 输出结构坏没坏。以前 integrity 只看"有没有 image 段 + 几个
 * warning 关键词"，一个只有 JFIF 头、没 scan 的 JPEG 也能报 ok。
 * 现在按格式查必需件：JPEG 要 SOF+SOS+SCAN+EOI，PNG 要
 * IHDR+IDAT+IEND 且 CRC 没错，WebP 要真帧，HEIC/AVIF 要 mdat
 * 里有东西。返回问题列表，空 = 没坏。
 */
export function structuralDamage(p: ParsedMedia): string[] {
  const kinds = new Set(p.segments.map((s) => s.kind));
  const out: string[] = [];
  const bad = p.warnings.filter((w) =>
    /no EOI|no IEND|CRC mismatch|overruns|missing pad|RIFF size exceeds|GIF: no trailer|GIF:.*truncated/.test(w));
  out.push(...bad);
  for (const f of p.findings) {
    if (f.key === 'MissingEOI' || f.key === 'MissingIEND'
        || f.key === 'MissingScanData' || f.key === 'MissingImageData'
        || f.key === 'MissingTrailer' || f.key === 'UnknownChunkIHDR'
        || f.key.startsWith('CrcMismatch')) out.push(f.preview);
  }
  if (p.format === 'jpeg') {
    if (!kinds.has('SOF')) out.push('JPEG: no SOF');
    if (!kinds.has('SOS') || !kinds.has('SCAN')) out.push('JPEG: no scan data');
    if (!kinds.has('EOI')) out.push('JPEG: no EOI');
  } else if (p.format === 'png') {
    if (!kinds.has('IHDR')) out.push('PNG: no IHDR');
    if (!kinds.has('IDAT')) out.push('PNG: no IDAT');
    if (!kinds.has('IEND')) out.push('PNG: no IEND');
  } else if (p.format === 'webp') {
    if (!kinds.has('VP8') && !kinds.has('VP8L')
        && !kinds.has('ANMF/VP8') && !kinds.has('ANMF/VP8L')) {
      out.push('WebP: no image chunk');
    }
  } else if (p.format === 'gif') {
    if (!kinds.has('IMAGE')) out.push('GIF: no image block');
    if (!kinds.has('TRAILER')) out.push('GIF: no trailer');
  } else if (p.format === 'tiff') {
    if (![...kinds].some((k) => /^IFD\d+$/.test(k))) out.push('TIFF: no page IFD');
    if (!kinds.has('STRIP') && !kinds.has('TILE')) out.push('TIFF: no strip/tile data');
  } else if (p.format === 'svg') {
    if (!kinds.has('SVG')) out.push('SVG: no svg root');
  } else if (p.format === 'wav') {
    if (!kinds.has('fmt')) out.push('WAV: no fmt chunk');
    if (!kinds.has('data') && !kinds.has('wavl')) out.push('WAV: no data chunk');
  } else if (p.format === 'ogg') {
    if (!kinds.has('OGG-AUDIO')) out.push('OGG: no audio packets');
  } else if (p.format === 'mp3' || p.format === 'flac') {
    if (!kinds.has('AUDIO')) out.push(`${p.format.toUpperCase()}: no audio frames`);
  } else if (p.format === 'mkv' || p.format === 'webm') {
    if (!kinds.has('Tracks')) out.push(`${p.format.toUpperCase()}: no tracks`);
    if (!kinds.has('Cluster')) out.push(`${p.format.toUpperCase()}: no cluster`);
  } else if (p.format === 'avi') {
    if (!kinds.has('movi')) out.push('AVI: no movi list');
    if (!kinds.has('LIST-hdrl')) out.push('AVI: no hdrl list');
  } else if (p.format === 'psd') {
    if (!kinds.has('IMAGEDATA')) out.push('PSD: no merged image data');
    if (!kinds.has('HEADER')) out.push('PSD: no header');
  } else if (p.format === 'bmp') {
    if (!kinds.has('PIXELS')) out.push('BMP: no pixel data');
  } else if (p.format === 'rtf') {
    if (!kinds.has('DOCUMENT')) out.push('RTF: no rtf document');
  } else if (p.format === 'docx' || p.format === 'xlsx' || p.format === 'pptx') {
    if (!kinds.has('DOCUMENT')) out.push(`${p.format.toUpperCase()}: no document part`);
  } else if (p.format === 'epub') {
    if (!kinds.has('OPF')) out.push('EPUB: no opf');
  } else if (p.format === 'odt' || p.format === 'ods' || p.format === 'odp') {
    if (!kinds.has('CONTENT')) out.push(`${p.format.toUpperCase()}: no content.xml`);
  } else if (p.format === 'jxl') {
    if (!kinds.has('CODESTREAM') && !kinds.has('jxlc') && !kinds.has('jxlp')) {
      out.push('JPEG XL: no codestream');
    }
  } else if (p.format === 'hdr') {
    if (!kinds.has('PIXELS')) out.push('HDR: no pixel data');
    if (!kinds.has('RESOLUTION')) out.push('HDR: no resolution line');
  } else if (p.format === 'wma' || p.format === 'wmv' || p.format === 'asf') {
    if (!kinds.has('HEADER')) out.push('ASF: no header');
    if (!kinds.has('DATA')) out.push('ASF: no data packets');
  } else if (p.format === 'exr') {
    if (!kinds.has('HEADER')) out.push('EXR: no header');
    if (!kinds.has('CHUNKS')) out.push('EXR: no pixel chunks');
  } else if (p.format === 'au') {
    if (!kinds.has('AUDIO')) out.push('AU: no audio data');
  } else if (p.format === 'pnm') {
    if (!kinds.has('PIXELS')) out.push('PNM: no pixel data');
  } else if (p.format === 'midi') {
    if (!kinds.has('TRACK')) out.push('MIDI: no tracks');
  } else if (p.format === 'aiff') {
    if (!kinds.has('COMM')) out.push('AIFF: no COMM chunk');
    if (!kinds.has('SSND')) out.push('AIFF: no SSND chunk');
  } else if (p.format === 'tga') {
    if (!kinds.has('PIXELS')) out.push('TGA: no pixel data');
  } else if (p.format === 'ico') {
    if (!kinds.has('ICON-PNG') && !kinds.has('ICON-DIB')) {
      out.push('ICO: no icon image');
    }
  } else if (p.format === 'pdf') {
    if (!kinds.has('CATALOG')) out.push('PDF: no catalog');
    if (!kinds.has('PAGES')) out.push('PDF: no /Pages tree');
  } else if (p.format === 'mp4' || p.format === 'mov') {
    if (!kinds.has('moov')) out.push(`${p.format.toUpperCase()}: no moov`);
    if (!kinds.has('mdat') && !kinds.has('moof')) {
      out.push(`${p.format.toUpperCase()}: no mdat`);
    }
  } else {
    const mdat = p.segments.find((s) => s.kind === 'mdat');
    if (!mdat || mdat.length <= 8) out.push(`${p.format.toUpperCase()}: no mdat payload`);
    if (!kinds.has('meta') && !kinds.has('moov')) out.push('ISO-BMFF: no meta/moov');
  }
  if ((p.format === 'jpeg' || p.format === 'png' || p.format === 'webp'
      || p.format === 'gif' || p.format === 'tiff' || p.format === 'exr' || p.format === 'hdr' || p.format === 'jxl' || p.format === 'psd' || p.format === 'bmp' || p.format === 'ico' || p.format === 'tga' || p.format === 'pnm')
      && (!p.dimensions || p.dimensions.width <= 0 || p.dimensions.height <= 0)) {
    out.push('no valid dimensions');
  }
  return [...new Set(out)];
}

/** Closed loop: re-audit sanitized bytes with the exact same engine (invariant I2). */
export async function verify(before: AuditReport, output: Uint8Array): Promise<Result<VerifyReceipt>> {
  const after = await audit(output);
  if (!after.ok) return after;
  // Multiset diff: two GPS findings before and one retained means exactly
  // one was removed, not zero (a plain key Set would hide that).
  const retainedCounts = new Map<string, number>();
  for (const f of after.value.findings) {
    retainedCounts.set(keyOf(f), (retainedCounts.get(keyOf(f)) ?? 0) + 1);
  }
  const removed: Finding[] = [];
  for (const f of before.findings) {
    const n = retainedCounts.get(keyOf(f)) ?? 0;
    if (n > 0) retainedCounts.set(keyOf(f), n - 1);
    else removed.push(f);
  }
  // integrity = 结构必需件齐全。注意这还是同引擎 re-parse，
  // 不是像素解码——README 里也这么写的，别吹过头。
  const p = after.value;
  const damage = structuralDamage({
    format: p.format, segments: p.structural_segments, tags: p.tags,
    findings: p.findings, warnings: p.warnings, coverage: p.byte_coverage,
    ...(p.dimensions ? { dimensions: p.dimensions } : {}),
  });
  return {
    ok: true,
    value: {
      // audit(output) already computed this hash as sha256_input.
      sha256_output: after.value.sha256_input,
      removed_findings: removed,
      retained_findings: after.value.findings,
      post_scrub_residual_score: after.value.residual_score,
      high_risk_cleared: after.value.findings.every((f) => f.severity !== 'HIGH')
        && damage.length === 0,
      integrity_verified: damage.length === 0,
      output_report: after.value,
    },
  };
}
