import type { AuditReport, Format, ParsedMedia, Result } from '../types.js';
import { err, MAX_FILE_BYTES } from '../types.js';
import { parseJpeg } from './formats/jpeg.js';
import { parsePng } from './formats/png.js';
import { parseWebp } from './formats/webp.js';
import { parseIsobmff, isobmffFormat } from './formats/isobmff.js';
import { residualScore } from './classifier.js';

export function sniffFormat(b: Uint8Array): Format | null {
  if (b.byteLength >= 2 && b[0] === 0xff && b[1] === 0xd8) return 'jpeg';
  if (b.byteLength >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'png';
  if (b.byteLength >= 12
      && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 // RIFF
      && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'webp'; // WEBP
  // HEIC and AVIF share the ISO-BMFF container; the ftyp brands say
  // which codec/format it is (avif/avis -> AVIF, never HEIC).
  return isobmffFormat(b);
}
export function parseMedia(b: Uint8Array, maxBytes = MAX_FILE_BYTES): Result<ParsedMedia> {
  if (b.byteLength > maxBytes) return err('TOO_LARGE', `File exceeds ${maxBytes} byte limit`);
  const f = sniffFormat(b);
  if (!f) return err('UNKNOWN_FORMAT', 'Not a JPEG, PNG, WebP, HEIC, or AVIF file (magic bytes)');
  return f === 'jpeg' ? parseJpeg(b) : f === 'png' ? parsePng(b) : f === 'webp' ? parseWebp(b) : parseIsobmff(b); // heic | avif
}
const HEX = Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, '0'));
export async function sha256Hex(b: Uint8Array): Promise<string> {
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    throw new Error('Web Crypto unavailable (needs a secure context: https or localhost)');
  }
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', b as BufferSource));
  let out = '';
  for (const x of digest) out += HEX[x];
  return out;
}
export async function audit(b: Uint8Array): Promise<Result<AuditReport>> {
  const parsed = parseMedia(b);
  if (!parsed.ok) return parsed;
  const p = parsed.value;
  let sha256: string;
  try {
    sha256 = await sha256Hex(b);
  } catch (e) {
    return err('UNSUPPORTED_ENV', e instanceof Error ? e.message : String(e));
  }
  const report: AuditReport = {
    schema_version: '1.0.0',
    timestamp_local: new Date().toISOString(),
    sha256_input: sha256,
    byte_size: b.byteLength,
    format: p.format,
    structural_segments: p.segments,
    byte_coverage: p.coverage,
    tags: p.tags,
    findings: p.findings,
    warnings: p.warnings,
    residual_score: residualScore(p.findings),
    ...(p.dimensions ? { dimensions: p.dimensions } : {}),
  };
  return { ok: true, value: report };
}
