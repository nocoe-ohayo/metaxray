export type Result<T, E = AuditError> =
  | { ok: true; value: T }
  | { ok: false; error: E };

export interface AuditError {
  code: 'TOO_LARGE' | 'UNKNOWN_FORMAT' | 'TRUNCATED' | 'MALFORMED' | 'UNSUPPORTED_ENV';
  message: string;
  offset?: number;
}
export const ok = <T>(value: T): Result<T> => ({ ok: true, value });
export const err = (code: AuditError['code'], message: string, offset?: number): Result<never> =>
  offset === undefined ? { ok: false, error: { code, message } } : { ok: false, error: { code, message, offset } };

export type Format = 'jpeg' | 'png' | 'webp' | 'heic';
export type Severity = 'HIGH' | 'MEDIUM' | 'LOW';
export type RuleId =
  | 'META-GPS-001' | 'META-ID-002' | 'META-TIME-003' | 'META-DEV-004'
  | 'META-XMP-005' | 'META-THUMB-006' | 'META-ICC-007' | 'META-TRAIL-008' | 'META-TEXT-009';

export interface Segment {
  offset: number; length: number; kind: string; label: string;
  classification: 'image' | 'metadata' | 'structural' | 'trailing';
  preview?: string;
}
export interface Tag { key: string; value: string; offset: number; length: number }
export interface Finding {
  ruleId: RuleId; severity: Severity; offset: number; length: number;
  key: string; preview: string; remediation: string;
}
export interface ParsedMedia {
  format: Format;
  dimensions?: { width: number; height: number };
  segments: Segment[]; tags: Tag[]; findings: Finding[]; warnings: string[];
}
export interface AuditReport {
  schema_version: '1.0.0';
  timestamp_local: string;
  sha256_input: string;
  byte_size: number;
  format: Format;
  dimensions?: { width: number; height: number };
  structural_segments: Segment[];
  tags: Tag[];
  findings: Finding[];
  warnings: string[];
  /** min(100, 35*HIGH + 15*MEDIUM + 5*LOW) */
  residual_score: number;
}
export const MAX_FILE_BYTES = 50 * 1024 * 1024;
/** Shared decoder: decode() without {stream:true} is stateless, safe to reuse. */
export const LATIN1 = new TextDecoder('latin1');
export function previewText(s: string, max = 80): string {
  // Cap before the regex: a hostile EXIF string can be ~1M chars, and the
  // preview only ever shows `max` of them. Replacement is 1:1, so slicing
  // first yields identical output.
  const clean = s.slice(0, max).replace(/[^\x20-\x7e]/g, '.');
  return s.length > max ? clean + '…' : clean;
}
export function bytesPreview(b: Uint8Array, max = 48): string {
  const n = Math.min(b.byteLength, max);
  let out = '';
  for (let i = 0; i < n; i++) {
    const c = b[i]!;
    out += c >= 0x20 && c <= 0x7e ? String.fromCharCode(c) : '.';
  }
  return b.byteLength > max ? out + '…' : out;
}
/** FourCC / short ASCII field without allocating a TextDecoder per call. */
export function asciiAt(b: Uint8Array, offset: number, length = 4): string {
  let out = '';
  for (let i = 0; i < length; i++) out += String.fromCharCode(b[offset + i] ?? 0);
  return out;
}
