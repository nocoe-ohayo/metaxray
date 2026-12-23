import type { AuditReport, Format, ParsedMedia, Result } from '../types.js';
import { err, MAX_FILE_BYTES } from '../types.js';
import { parseJpeg } from './formats/jpeg.js';
import { parsePng } from './formats/png.js';
import { parseWebp } from './formats/webp.js';
import { parseIsobmff, isobmffFormat } from './formats/isobmff.js';
import { parseGif } from './formats/gif.js';
import { parseTiff } from './formats/tiff.js';
import { parseSvg, sniffSvg } from './formats/svg.js';
import { parseMp4, mp4Format } from './formats/mp4.js';
import { parseMp3, sniffMp3 } from './formats/mp3.js';
import { parseFlac, sniffFlac } from './formats/flac.js';
import { parseWav, sniffWav } from './formats/wav.js';
import { parseOgg, sniffOgg } from './formats/ogg.js';
import { parseMatroska, matroskaFormat } from './formats/matroska.js';
import { parsePdf, sniffPdf } from './formats/pdf.js';
import { parseAvi, sniffAvi } from './formats/avi.js';
import { parsePsd, sniffPsd } from './formats/psd.js';
import { parseBmp, sniffBmp } from './formats/bmp.js';
import { parseIco, sniffIco } from './formats/ico.js';
import { parseTga, sniffTga } from './formats/tga.js';
import { parseAiff, sniffAiff } from './formats/aiff.js';
import { parseMidi, sniffMidi } from './formats/midi.js';
import { parsePnm, sniffPnm } from './formats/pnm.js';
import { parseAu, sniffAu } from './formats/au.js';
import { parseRtf, sniffRtf } from './formats/rtf.js';
import { parseZipDoc, sniffZipDoc } from './formats/zipdoc.js';
import { parseExr, sniffExr } from './formats/exr.js';
import { parseAsf, sniffAsf } from './formats/asf.js';
import { parseHdr, sniffHdr } from './formats/hdr.js';
import { parseJxl, sniffJxl } from './formats/jxl.js';
import { residualScore } from './classifier.js';
import { secretFindings } from './secrets.js';

export function sniffFormat(b: Uint8Array): Format | null {
  if (b.byteLength >= 2 && b[0] === 0xff && b[1] === 0xd8) return 'jpeg';
  if (b.byteLength >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4e && b[3] === 0x47) return 'png';
  if (b.byteLength >= 12
      && b[0] === 0x52 && b[1] === 0x49 && b[2] === 0x46 && b[3] === 0x46 // RIFF
      && b[8] === 0x57 && b[9] === 0x45 && b[10] === 0x42 && b[11] === 0x50) return 'webp'; // WEBP
  if (b.byteLength >= 6
      && b[0] === 0x47 && b[1] === 0x49 && b[2] === 0x46 // GIF
      && b[3] === 0x38 && (b[4] === 0x37 || b[4] === 0x39) && b[5] === 0x61) return 'gif';
  // TIFF / BigTIFF: II*\0, MM\0*, II+\0, MM\0+ (42 classic, 43 big).
  if (b.byteLength >= 4
      && ((b[0] === 0x49 && b[1] === 0x49 && (b[2] === 42 || b[2] === 43) && b[3] === 0)
        || (b[0] === 0x4d && b[1] === 0x4d && b[2] === 0 && (b[3] === 42 || b[3] === 43)))) return 'tiff';
  // HEIC and AVIF share the ISO-BMFF container; the ftyp brands say
  // which codec/format it is (avif/avis -> AVIF, never HEIC).
  const heif = isobmffFormat(b);
  if (heif) return heif;
  if (sniffPdf(b)) return 'pdf';
  const matroska = matroskaFormat(b);
  if (matroska) return matroska;
  if (sniffOgg(b)) return 'ogg';
  if (sniffBmp(b)) return 'bmp';
  if (sniffIco(b)) return 'ico';
  if (sniffPsd(b)) return 'psd';
  if (sniffAvi(b)) return 'avi';
  if (sniffMidi(b)) return 'midi';
  if (sniffAiff(b)) return 'aiff';
  if (sniffWav(b)) return 'wav';
  if (sniffFlac(b)) return 'flac';
  if (sniffMp3(b)) return 'mp3';
  const movie = mp4Format(b);
  if (movie) return movie;
  if (sniffSvg(b)) return 'svg';
  if (sniffRtf(b)) return 'rtf';
  const zipdoc = sniffZipDoc(b);
  if (zipdoc) return zipdoc;
  if (sniffHdr(b)) return 'hdr';
  if (sniffJxl(b)) return 'jxl';
  if (sniffAsf(b)) return 'asf'; // refined to wma/wmv by stream type in parse
  if (sniffExr(b)) return 'exr';
  if (sniffAu(b)) return 'au';
  if (sniffPnm(b)) return 'pnm';
  // TGA has no magic; last, after every format that does.
  if (sniffTga(b)) return 'tga';
  return null;
}
export function parseMedia(b: Uint8Array, maxBytes = MAX_FILE_BYTES): Result<ParsedMedia> {
  if (b.byteLength > maxBytes) return err('TOO_LARGE', `File exceeds ${maxBytes} byte limit`);
  const f = sniffFormat(b);
  if (!f) return err('UNKNOWN_FORMAT', 'Not a JPEG, PNG, WebP, HEIC, AVIF, GIF, TIFF, SVG, MP4, MOV, MP3, FLAC, WAV, OGG, MKV, WebM, PDF, AVI, PSD, BMP, ICO, TGA, AIFF, MIDI, PNM, AU, RTF, DOCX, XLSX, PPTX, EPUB, ODF, EXR, ASF/WMA/WMV, HDR, or JPEG XL file (magic bytes)');
  const parsed = f === 'jpeg' ? parseJpeg(b) : f === 'png' ? parsePng(b)
    : f === 'webp' ? parseWebp(b) : f === 'gif' ? parseGif(b)
    : f === 'tiff' ? parseTiff(b) : f === 'svg' ? parseSvg(b)
    : f === 'mp4' || f === 'mov' ? parseMp4(b, f)
    : f === 'mp3' ? parseMp3(b) : f === 'flac' ? parseFlac(b)
    : f === 'wav' ? parseWav(b) : f === 'ogg' ? parseOgg(b)
    : f === 'mkv' || f === 'webm' ? parseMatroska(b, f)
    : f === 'pdf' ? parsePdf(b) : f === 'avi' ? parseAvi(b) : f === 'psd' ? parsePsd(b) : f === 'bmp' ? parseBmp(b)
    : f === 'ico' ? parseIco(b) : f === 'tga' ? parseTga(b) : f === 'aiff' ? parseAiff(b) : f === 'midi' ? parseMidi(b) : f === 'pnm' ? parsePnm(b) : f === 'au' ? parseAu(b) : f === 'rtf' ? parseRtf(b)
    : f === 'jxl' ? parseJxl(b) : f === 'hdr' ? parseHdr(b) : f === 'asf' ? parseAsf(b) : f === 'exr' ? parseExr(b)
    : f === 'docx' || f === 'xlsx' || f === 'pptx' || f === 'epub' || f === 'odt' || f === 'ods' || f === 'odp' ? parseZipDoc(b) : parseIsobmff(b); // heic | avif
  if (!parsed.ok) return parsed;
  // Secrets last, on top of whatever the format parser found, and
  // first in the list: a live token outranks a timestamp. This also
  // redacts the raw secret out of the report's own strings.
  const secrets = secretFindings(parsed.value, b);
  if (secrets.length > 0) {
    parsed.value.findings = [...secrets, ...parsed.value.findings];
  }
  return parsed;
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
