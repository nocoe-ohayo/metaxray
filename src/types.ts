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

export type Format = 'jpeg' | 'png' | 'webp' | 'heic' | 'avif' | 'gif' | 'tiff'
  | 'svg' | 'mp4' | 'mov' | 'mp3' | 'flac' | 'wav' | 'ogg' | 'mkv' | 'webm' | 'pdf' | 'avi' | 'psd' | 'bmp' | 'ico' | 'tga' | 'aiff' | 'midi' | 'pnm' | 'au' | 'rtf'
  | 'docx' | 'xlsx' | 'pptx' | 'epub' | 'odt' | 'ods' | 'odp' | 'exr'
  | 'wma' | 'wmv' | 'asf' | 'hdr' | 'jxl';
export type Severity = 'HIGH' | 'MEDIUM' | 'LOW';
export type RuleId =
  | 'META-GPS-001' | 'META-ID-002' | 'META-TIME-003' | 'META-DEV-004'
  | 'META-XMP-005' | 'META-THUMB-006' | 'META-ICC-007' | 'META-TRAIL-008' | 'META-TEXT-009'
  | 'META-UNACCOUNTED-010' | 'META-C2PA-011' | 'META-AI-012'
  | 'META-SECRET-013';

export interface Segment {
  offset: number; length: number; kind: string; label: string;
  classification: 'image' | 'metadata' | 'structural' | 'trailing';
  preview?: string;
  /** Repeat of a singleton chunk (2nd IHDR/VP8X/...): reported, and
   *  scrub drops it even where the first occurrence is kept/rebuilt. */
  duplicate?: boolean;
  /** Dedicated C2PA / AI-generation carrier (JPEG APP11 JUMBF, PNG
   *  caBX or parameters/prompt text chunk, ...). Mode A keeps it by
   *  default — provenance is the user's call, not an automatic delete —
   *  and strips it only when keepProvenance is false. */
  provenance?: boolean;
  /** 真·ICC（结构验过），keepIcc 才留。光写个 ICC_PROFILE 前缀不算。 */
  icc?: boolean;
}
export interface ByteRange { offset: number; length: number }
/**
 * Byte-coverage accounting: every byte of the file is attributed to
 * image / structural / metadata / trailing, or it is unaccounted.
 * Unaccounted bytes are the ones no segment/chunk/box/item extent
 * explains (mdat gaps, RIFF leftovers, marker fill, ...). Zero
 * unaccounted bytes are counted but not scored — that is the state
 * Mode A leaves behind after zeroing a gap it cannot truncate.
 */
export interface ByteCoverage {
  total_bytes: number;
  image_bytes: number;
  structural_bytes: number;
  metadata_bytes: number;
  trailing_bytes: number;
  unaccounted_bytes: number;
  unaccounted_nonzero_bytes: number;
  /** unaccounted_bytes as a percentage of the file, 0-100. */
  unaccounted_pct: number;
  /** First ranges only (capped); unaccounted_range_count is exact. */
  unaccounted_ranges: ByteRange[];
  unaccounted_range_count: number;
}
export interface Tag {
  key: string; value: string; offset: number; length: number;
  /** Carrier the value came from when the key alone would
   *  mislabel it (EXR longitude is not EXIF). */
  source?: string;
}
export interface Finding {
  ruleId: RuleId; severity: Severity; offset: number; length: number;
  key: string; preview: string; remediation: string;
}
export interface ParsedMedia {
  format: Format;
  dimensions?: { width: number; height: number };
  // 所有能看到的尺寸声明里最大的一块（重复 SOF/VP8X、fcTL、grid、
  // tkhd 这些都算）。dimensions 是给人看的主尺寸，这个是给 Mode B
  // 解码前拦人的——小尺寸打头阵、大尺寸藏后面不能绕过 40MP。
  pixelUpperBound?: { width: number; height: number };
  segments: Segment[]; tags: Tag[]; findings: Finding[]; warnings: string[];
  coverage: ByteCoverage;
}
export interface AuditReport {
  schema_version: '1.0.0';
  timestamp_local: string;
  sha256_input: string;
  byte_size: number;
  format: Format;
  dimensions?: { width: number; height: number };
  structural_segments: Segment[];
  byte_coverage: ByteCoverage;
  tags: Tag[];
  findings: Finding[];
  warnings: string[];
  /** min(100, 35*HIGH + 15*MEDIUM + 5*LOW) */
  residual_score: number;
}
/** 尺寸上界取面积大的那个，w/h 有一个是 0 就别来凑数了 */
export function maxDims(
  cur: { width: number; height: number } | undefined, w: number, h: number,
): { width: number; height: number } | undefined {
  if (!(w > 0) || !(h > 0)) return cur;
  return !cur || w * h > cur.width * cur.height ? { width: w, height: h } : cur;
}
export const MAX_FILE_BYTES = 50 * 1024 * 1024;
// Bounded parsing (I3): a 1 MiB file of empty COM/tEXt chunks must not
// become 262k findings / a 79 MB JSON receipt. Consecutive same-kind
// segments coalesce into one span; past the cap the parse is rejected
// rather than allocating without bound.
export const MAX_SEGMENTS = 4096;
export const MAX_TAGS = 4096;
export const MAX_FINDINGS = 1024;
export const MAX_WARNINGS = 128;

/** Append a segment, coalescing a contiguous run of the same kind/class.
 *  Returns false when the segment cap is hit (caller errors out). */
export function pushSegment(segments: Segment[], seg: Segment): boolean {
  const last = segments[segments.length - 1];
  // APPn segments are distinct carriers (ICC vs MP Extension APP2 must
  // not merge: keepIcc treats them differently).
  if (last && last.kind === seg.kind && seg.kind !== 'ANMF' && seg.kind !== 'IMAGE' && !seg.kind.startsWith('APP')
      && !seg.provenance && !last.provenance
      && !seg.duplicate && !last.duplicate && !seg.icc && !last.icc
      && last.classification === seg.classification
      && last.offset + last.length === seg.offset) {
    last.length += seg.length;
    return true;
  }
  if (segments.length >= MAX_SEGMENTS) return false;
  segments.push(seg);
  return true;
}

/** Tag collector with a hard cap; overflow is counted, not stored. */
export interface TagSink { tags: Tag[]; suppressed: number }
export const newTagSink = (): TagSink => ({ tags: [], suppressed: 0 });
export function addTag(sink: TagSink, tag: Tag): void {
  // Cap stored value length too: a hostile string field must not bloat
  // the JSON receipt (findings preview at 80 chars anyway).
  const capped = tag.value.length > 512
    ? { ...tag, value: `${tag.value.slice(0, 512)}…<${tag.value.length} chars total>` }
    : tag;
  if (sink.tags.length >= MAX_TAGS) { sink.suppressed++; return; }
  sink.tags.push(capped);
}
export function addTags(sink: TagSink, tags: Tag[]): void {
  for (const t of tags) addTag(sink, t);
}
/** Final tag list; a suppressed overflow becomes one aggregated tag so
 *  the audit still reports that more metadata existed than was listed. */
export function finishTags(sink: TagSink): Tag[] {
  if (sink.suppressed > 0) {
    sink.tags.push({ key: 'AggregatedTags', offset: 0, length: 0,
      value: `+${sink.suppressed} more metadata tags aggregated (cap ${MAX_TAGS})` });
  }
  return sink.tags;
}

/** Dedupe + cap warnings; overflow collapses into one summary line. */
export function capWarnings(warnings: string[]): string[] {
  const seen = new Set<string>(); const out: string[] = [];
  let suppressed = 0;
  for (const w of warnings) {
    if (seen.has(w)) { suppressed++; continue; }
    seen.add(w);
    if (out.length >= MAX_WARNINGS) { suppressed++; continue; }
    out.push(w);
  }
  if (suppressed > 0) out.push(`…and ${suppressed} more warnings aggregated`);
  return out;
}
/** Shared decoder: decode() without {stream:true} is stateless, safe to reuse. */
export const LATIN1 = new TextDecoder('latin1');
/** Inverse of LATIN1 for rebuilt headers: strings that came from
 *  LATIN1.decode must go back byte for byte. TextEncoder would
 *  UTF-8-expand every byte >= 0x80, corrupting the value and
 *  growing the file again on every re-scrub. */
export const latin1Encode = (s: string): Uint8Array =>
  Uint8Array.from(s, (c) => c.charCodeAt(0) & 0xff);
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

/** Human label / MIME / file extension per format. AVIF is its own
 *  format here, not a HEIC alias: an AVIF scrubbed in Mode A must
 *  download as .avif / image/avif, never .heic. */
export const formatLabel = (f: Format): string =>
  f === 'jpeg' ? 'JPEG' : f === 'png' ? 'PNG' : f === 'webp' ? 'WebP'
  : f === 'avif' ? 'AVIF' : f === 'gif' ? 'GIF' : f === 'tiff' ? 'TIFF'
  : f === 'svg' ? 'SVG' : f === 'mp4' ? 'MP4' : f === 'mov' ? 'MOV'
  : f === 'docx' ? 'DOCX' : f === 'xlsx' ? 'XLSX' : f === 'pptx' ? 'PPTX'
  : f === 'epub' ? 'EPUB' : f === 'odt' ? 'ODT' : f === 'ods' ? 'ODS' : f === 'odp' ? 'ODP'
  : f === 'jxl' ? 'JPEG XL' : f === 'hdr' ? 'HDR' : f === 'wma' ? 'WMA' : f === 'wmv' ? 'WMV' : f === 'asf' ? 'ASF'
  : f === 'exr' ? 'EXR' : f === 'mp3' ? 'MP3' : f === 'flac' ? 'FLAC' : f === 'wav' ? 'WAV'
  : f === 'ogg' ? 'OGG' : f === 'mkv' ? 'MKV' : f === 'webm' ? 'WebM'
  : f === 'pdf' ? 'PDF' : f === 'avi' ? 'AVI' : f === 'psd' ? 'PSD' : f === 'bmp' ? 'BMP' : f === 'ico' ? 'ICO' : f === 'tga' ? 'TGA' : f === 'aiff' ? 'AIFF' : f === 'midi' ? 'MIDI' : f === 'pnm' ? 'PNM' : f === 'au' ? 'AU' : f === 'rtf' ? 'RTF' : 'HEIC';
export const formatMime = (f: Format): string =>
  f === 'svg' ? 'image/svg+xml' : f === 'jxl' ? 'image/jxl' : f === 'hdr' ? 'image/vnd.radiance'
  : f === 'wma' ? 'audio/x-ms-wma'
  : f === 'wmv' ? 'video/x-ms-wmv' : f === 'asf' ? 'video/x-ms-asf'
  : f === 'exr' ? 'image/x-exr' : f === 'mp4' ? 'video/mp4'
  : f === 'mov' ? 'video/quicktime' : f === 'mp3' ? 'audio/mpeg' : f === 'flac' ? 'audio/flac'
  : f === 'wav' ? 'audio/wav' : f === 'ogg' ? 'audio/ogg'
  : f === 'mkv' ? 'video/x-matroska' : f === 'webm' ? 'video/webm'
  : f === 'pdf' ? 'application/pdf' : f === 'avi' ? 'video/x-msvideo' : f === 'psd' ? 'image/vnd.adobe.photoshop' : f === 'bmp' ? 'image/bmp' : f === 'ico' ? 'image/x-icon' : f === 'tga' ? 'image/x-tga' : f === 'aiff' ? 'audio/aiff' : f === 'midi' ? 'audio/midi' : f === 'pnm' ? 'image/x-portable-anymap' : f === 'au' ? 'audio/basic' : f === 'rtf' ? 'application/rtf'
  : f === 'docx' ? 'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
  : f === 'xlsx' ? 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
  : f === 'pptx' ? 'application/vnd.openxmlformats-officedocument.presentationml.presentation'
  : f === 'epub' ? 'application/epub+zip'
  : f === 'odt' ? 'application/vnd.oasis.opendocument.text'
  : f === 'ods' ? 'application/vnd.oasis.opendocument.spreadsheet'
  : f === 'odp' ? 'application/vnd.oasis.opendocument.presentation'
  : `image/${f}`;
export const formatExtension = (f: Format): string => (f === 'jpeg' ? 'jpg' : f);
