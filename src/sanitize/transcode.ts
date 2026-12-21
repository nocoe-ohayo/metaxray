import type { Result } from '../types.js';
import { ok, err, MAX_FILE_BYTES } from '../types.js';
import { parseMedia } from '../audit/index.js';

export function computeRmse(a: Uint8ClampedArray, b: Uint8ClampedArray): number {
  const n = Math.min(a.length, b.length);
  if (n === 0) return 0;
  let sum = 0;
  for (let i = 0; i < n; i++) { const d = a[i]! - b[i]!; sum += d * d; }
  return Math.sqrt(sum / n);
}
export function psnrFromRmse(rmse: number): number {
  return rmse === 0 ? Infinity : 20 * Math.log10(255 / rmse);
}
export function computePsnr(a: Uint8ClampedArray, b: Uint8ClampedArray): number {
  return psnrFromRmse(computeRmse(a, b));
}

export interface TranscodeResult {
  bytes: Uint8Array; mime: string; latencyMs: number;
  sizeDeltaBytes: number; sizeDeltaPct: number; psnrDb: number; rmse: number; warnings: string[];
}

/**
 * Decoded-pixel ceiling. Every live RGBA buffer costs 4 bytes/pixel,
 * and Mode B holds several at once (source bitmap, canvas, the
 * before-pixels for PSNR, then the output bitmap/canvas/pixels):
 * at 40 MP that is ~160 MiB per buffer and roughly a gigabyte peak,
 * already past what phone browsers will allocate. A 50 MiB file can
 * still declare gigapixels, so the cap is on pixels, not file size.
 */
export const MAX_PIXELS = 40_000_000;

export function exceedsPixelCap(width: number, height: number): boolean {
  return width * height > MAX_PIXELS;
}

/**
 * Mode B: decode (EXIF orientation baked in) -> fresh canvas -> re-encode.
 * Browser only. Never throws: decoder/encoder failures are structured
 * errors, so callers can rely on the Result contract.
 */
export async function sanitizeTranscode(
  input: Uint8Array, mime: 'image/jpeg' | 'image/png' | 'image/webp' = 'image/jpeg', quality = 0.92,
): Promise<Result<TranscodeResult>> {
  if (input.byteLength > MAX_FILE_BYTES) {
    return err('TOO_LARGE', `File exceeds ${MAX_FILE_BYTES} byte limit`);
  }
  const q = Math.min(1, Math.max(0.7, Number.isFinite(quality) ? quality : 0.92));
  const warnings: string[] = [];
  if (q !== quality) warnings.push(`Quality ${quality} clamped to ${q} (supported range 0.70-1.00).`);
  // Animation is flattened to the first frame by canvas re-encode; say so.
  const parsed = parseMedia(input);
  if (!parsed.ok) {
    // 以前 parse 不过也照样丢给浏览器解码——没查过尺寸的格式，
    // 解码炸弹就这么进来了。现在不认的格式不解。
    return parsed;
  }
  if (parsed.value.segments.some((s) => s.kind === 'ANIM' || s.kind === 'acTL')
      || (parsed.value.format === 'gif'
        && parsed.value.segments.filter((s) => s.kind === 'IMAGE').length > 1)) {
    warnings.push('Animated image: Mode B keeps only the first frame. Use Mode A to preserve animation.');
  }
  // 解码前拦：用所有尺寸声明的上界（重复 SOF/VP8X、fcTL、grid、
  // tkhd、DNL 都算），不光看主尺寸。没尺寸声明的也不解——
  // 查不到大小就没法保证不是炸弹。
  const declared = parsed.value.pixelUpperBound ?? parsed.value.dimensions;
  if (!declared || declared.width <= 0 || declared.height <= 0) {
    return err('MALFORMED',
      'No declared image dimensions found; refusing to decode blind');
  }
  if (exceedsPixelCap(declared.width, declared.height)) {
    return err('TOO_LARGE',
      `Declared image size is ${declared.width}x${declared.height} (> ${MAX_PIXELS} pixels); refusing to decode`);
  }
  if (typeof document === 'undefined' || typeof createImageBitmap === 'undefined') {
    return err('UNSUPPORTED_ENV', 'Transcode mode requires a browser (createImageBitmap + Canvas)');
  }
  if (mime === 'image/jpeg') {
    warnings.push('JPEG has no alpha channel: transparent pixels are flattened (usually to black).');
  }

  const t0 = performance.now();
  let bitmap: ImageBitmap | null = null;
  let outBitmap: ImageBitmap | null = null;
  try {
    bitmap = await createImageBitmap(new Blob([input as BlobPart]), { imageOrientation: 'from-image' });
    // Part 2: the header can lie about its size, so the decoded
    // bitmap is checked again before any canvas is allocated.
    if (exceedsPixelCap(bitmap.width, bitmap.height)) {
      return err('TOO_LARGE',
        `Decoded image is ${bitmap.width}x${bitmap.height} (> ${MAX_PIXELS} pixels); refusing to allocate canvas`);
    }
    const canvas = document.createElement('canvas');
    canvas.width = bitmap.width; canvas.height = bitmap.height;
    const ctx = canvas.getContext('2d');
    if (!ctx) return err('UNSUPPORTED_ENV', 'Canvas 2D context unavailable');
    ctx.drawImage(bitmap, 0, 0);
    const before = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
    const blob = await new Promise<Blob | null>((res) => canvas.toBlob(res, mime, q));
    if (!blob) return err('MALFORMED', 'Canvas re-encode failed');
    if (blob.type && blob.type !== mime) {
      // e.g. Safari silently substituting PNG for WebP: report the truth.
      warnings.push(`Browser encoded ${blob.type} instead of requested ${mime}.`);
    }
    const bytes = new Uint8Array(await blob.arrayBuffer());
    // Fidelity: decode output and compare pixels.
    outBitmap = await createImageBitmap(blob);
    const c2 = document.createElement('canvas');
    c2.width = outBitmap.width; c2.height = outBitmap.height;
    const ctx2 = c2.getContext('2d');
    let psnr = Infinity; let rmse = 0;
    if (ctx2 && outBitmap.width === bitmap.width && outBitmap.height === bitmap.height) {
      ctx2.drawImage(outBitmap, 0, 0);
      const after = ctx2.getImageData(0, 0, c2.width, c2.height).data;
      // One pass over the pixels: PSNR is a pure function of RMSE.
      rmse = computeRmse(before, after); psnr = psnrFromRmse(rmse);
    } else {
      warnings.push('Fidelity check skipped (output canvas/dimensions unavailable); PSNR not measured.');
      psnr = Number.NaN; rmse = Number.NaN;
    }
    if (Number.isFinite(psnr) && psnr < 35) {
      warnings.push(`PSNR ${psnr.toFixed(1)} dB < 35 dB: visible quality loss likely; raise quality.`);
    }
    return ok({
      bytes, mime: blob.type || mime, latencyMs: performance.now() - t0,
      sizeDeltaBytes: bytes.byteLength - input.byteLength,
      sizeDeltaPct: input.byteLength ? ((bytes.byteLength - input.byteLength) / input.byteLength) * 100 : 0,
      psnrDb: psnr, rmse, warnings,
    });
  } catch (e) {
    return err('MALFORMED',
      `Browser could not decode/re-encode this image: ${e instanceof Error ? e.message : String(e)}`);
  } finally {
    bitmap?.close();
    outBitmap?.close();
  }
}
