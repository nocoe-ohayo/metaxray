import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// TGA audit + scrub plan.
//
// TGA has no magic bytes. v2 files end with a footer signature,
// v1 files are just header+id+colormap+pixels. So sniffing is:
// plausible header AND (footer signature near EOF, or the pixel
// stream lands exactly on EOF). A v1 file with junk appended
// after the pixels is indistinguishable from random binary and
// gets called unknown format. Thats the honest boundary.
//
// The leak is the v2 extension area: author name, four lines of
// comments, date/time, job name, software + version, and a
// postage-stamp thumbnail of the whole image. Developer area
// entries are arbitrary tagged blobs. The image ID field in the
// header is free text too. Secret scan runs on all of it.
//
// Scrub rebuilds header (id length 0, x/y origin zeroed,
// interleaving bits cleared) + colormap + pixels verbatim, and
// drops extension/developer/footer/trailing. An unused colormap
// on a truecolor/grayscale image is a stash slot, dropped too.
// Gamma/aspect in the extension area go with it (warned).
// Pixel stream truncated, RLE count lying, or extension/
// developer offsets overlapping the pixels: scrub refuses.

const FOOTER_SIG = 'TRUEVISION-XFILE.\0';
const IMAGE_TYPES = new Set([1, 2, 3, 9, 10, 11]);
const RLE_TYPES = new Set([9, 10, 11]);

const u16le = (b: Uint8Array, o: number): number => b[o]! | (b[o + 1]! << 8);
const u32le = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;

interface Header {
  idLength: number; cmapType: number; imageType: number;
  cmapOrigin: number; cmapLength: number; cmapEntryBits: number;
  xOrigin: number; yOrigin: number;
  width: number; height: number; depth: number; descriptor: number;
}

function readHeader(b: Uint8Array): Header | null {
  if (b.byteLength < 18) return null;
  const h: Header = {
    idLength: b[0]!, cmapType: b[1]!, imageType: b[2]!,
    cmapOrigin: u16le(b, 3), cmapLength: u16le(b, 5),
    cmapEntryBits: b[7]!, xOrigin: u16le(b, 8), yOrigin: u16le(b, 10),
    width: u16le(b, 12), height: u16le(b, 14),
    depth: b[16]!, descriptor: b[17]!,
  };
  if (!IMAGE_TYPES.has(h.imageType)) return null;
  if (h.cmapType !== 0 && h.cmapType !== 1) return null;
  if (h.width === 0 || h.height === 0) return null;
  const depths = h.imageType === 1 || h.imageType === 9 ? [8, 16]
    : h.imageType === 3 || h.imageType === 11 ? [8, 16]
    : [15, 16, 24, 32];
  if (!depths.includes(h.depth)) return null;
  if ((h.descriptor & 0x0f) > h.depth) return null;
  if ((h.descriptor >> 6) === 3) return null; // reserved interleaving
  if (h.imageType === 1 || h.imageType === 9) {
    if (h.cmapType !== 1) return null;
  }
  if (h.cmapType === 1) {
    if (h.cmapLength === 0) return null;
    if (![15, 16, 24, 32].includes(h.cmapEntryBits)) return null;
  }
  return h;
}

const pixelBytes = (h: Header): number => Math.ceil(h.depth / 8);
const cmapBytes = (h: Header): number =>
  h.cmapType === 1 ? h.cmapLength * Math.ceil(h.cmapEntryBits / 8) : 0;
const imageStart = (h: Header): number => 18 + h.idLength + cmapBytes(h);

/** Walk an RLE stream; returns end offset or -1 when the packets
 *  dont add up to width*height pixels inside the limit. */
function rleEnd(b: Uint8Array, h: Header, start: number, limit: number): number {
  const px = pixelBytes(h);
  let want = h.width * h.height;
  let o = start;
  while (want > 0) {
    if (o >= limit) return -1;
    const head = b[o++]!;
    const count = (head & 0x7f) + 1;
    if (count > want) return -1;
    const bytes = (head & 0x80) ? px : count * px;
    if (o + bytes > limit) return -1;
    o += bytes;
    want -= count;
  }
  return o;
}

/** Footer signature search, bounded to the last MiB so junk after
 *  the footer still counts as trailing instead of unknown. */
function footerAt(b: Uint8Array): number {
  const from = Math.max(26, b.byteLength - 1024 * 1024);
  for (let i = b.byteLength - 18; i >= from - 8; i--) {
    let match = true;
    for (let k = 0; k < 18; k++) {
      if (b[i + k] !== FOOTER_SIG.charCodeAt(k)) { match = false; break; }
    }
    if (match) return i - 8;
  }
  return -1;
}

export function sniffTga(b: Uint8Array): boolean {
  const h = readHeader(b);
  if (!h) return false;
  const start = imageStart(h);
  if (start > b.byteLength) return false;
  // Exact fit first: a v1 file whose last pixels happen to spell
  // the footer signature is still a v1 file.
  const exact = RLE_TYPES.has(h.imageType)
    ? rleEnd(b, h, start, b.byteLength) === b.byteLength
    : start + h.width * h.height * pixelBytes(h) === b.byteLength;
  if (exact) return true;
  return footerAt(b) >= start;
}

interface Walk {
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  header: Header;
  cmapAt: number;
  pixelsAt: number;
  pixelsEnd: number;
  broken: string | null;
  droppedExtension: boolean;
}

const cstr = (b: Uint8Array, o: number, len: number): string =>
  LATIN1.decode(b.subarray(o, o + len)).replace(/\0.*$/s, '').trim();

function walk(b: Uint8Array): Walk {
  const h = readHeader(b)!;
  const w: Walk = {
    segments: [], sink: newTagSink(), warnings: [], header: h,
    cmapAt: 18 + h.idLength, pixelsAt: imageStart(h), pixelsEnd: 0,
    broken: null, droppedExtension: false,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    if (length > 0) pushSegment(w.segments, { offset, length, kind, label, classification });
  };
  const tag = (key: string, offset: number, length: number, value: string): void => {
    if (value) addTag(w.sink, { key, offset, length, value });
  };

  seg(0, 18, 'HEADER', 'structural', 'TGA header');
  if (h.xOrigin !== 0 || h.yOrigin !== 0) {
    tag('ImageOrigin', 8, 4, `x/y origin ${h.xOrigin},${h.yOrigin} (crop offset)`);
  }
  if ((h.descriptor & 0xc0) !== 0) {
    tag('ReservedBytes', 17, 1, 'TGA descriptor interleaving bits are set');
  }
  if (h.cmapType === 0 && (h.cmapLength !== 0 || h.cmapEntryBits !== 0)) {
    tag('ReservedBytes', 3, 5, 'colormap fields set but colormap type is 0');
  }
  if (h.idLength > 0) {
    seg(18, h.idLength, 'IMAGE-ID', 'metadata', 'TGA image ID field');
    tag('Comment', 18, h.idLength,
      `image ID: ${bytesPreview(b.subarray(18, 18 + h.idLength), 64)}`);
  }
  const usesCmap = h.imageType === 1 || h.imageType === 9;
  if (h.cmapType === 1) {
    seg(w.cmapAt, cmapBytes(h), 'COLORMAP', usesCmap ? 'image' : 'metadata',
      usesCmap ? 'TGA colormap' : 'unused TGA colormap (stash slot)');
    if (!usesCmap) {
      tag('UnknownChunk', w.cmapAt, cmapBytes(h),
        `unused colormap, ${cmapBytes(h)} bytes nobody renders`);
    }
  }

  let footer = footerAt(b);
  let extAt = 0;
  let devAt = 0;
  if (footer >= 0) {
    extAt = u32le(b, footer);
    devAt = u32le(b, footer + 4);
    const plausible = footer >= w.pixelsAt
      && (extAt === 0 || (extAt >= w.pixelsAt && extAt < footer))
      && (devAt === 0 || (devAt >= w.pixelsAt && devAt < footer));
    const exact = RLE_TYPES.has(h.imageType)
      ? rleEnd(b, h, w.pixelsAt, b.byteLength) === b.byteLength
      : w.pixelsAt + h.width * h.height * pixelBytes(h) === b.byteLength;
    if (!plausible && exact) {
      // Signature was pixel data, not a footer.
      footer = -1; extAt = 0; devAt = 0;
    }
  }
  // Pixel stream limit: first metadata region after the pixels,
  // else the footer, else EOF.
  const regions = [extAt, devAt, footer].filter((x) => x > w.pixelsAt);
  const limit = regions.length > 0 ? Math.min(...regions) : b.byteLength;
  if (w.pixelsAt > b.byteLength) {
    w.broken = 'header/id/colormap overrun file';
    w.warnings.push('TGA: header/id/colormap overrun file');
    return w;
  }
  if (RLE_TYPES.has(h.imageType)) {
    const end = rleEnd(b, h, w.pixelsAt, limit);
    if (end < 0) {
      w.broken = 'RLE packets dont add up to width*height pixels';
      w.warnings.push('TGA: RLE stream truncated or pixel count lying');
      w.pixelsEnd = limit;
    } else {
      w.pixelsEnd = end;
    }
  } else {
    const want = h.width * h.height * pixelBytes(h);
    if (w.pixelsAt + want > limit) {
      w.broken = 'pixel data truncated';
      w.warnings.push('TGA: pixel data shorter than header promises (truncated?)');
      w.pixelsEnd = limit;
    } else {
      w.pixelsEnd = w.pixelsAt + want;
    }
  }
  seg(w.pixelsAt, w.pixelsEnd - w.pixelsAt, 'PIXELS', 'image', 'TGA pixel data');

  // Everything from the first post-pixel region to EOF is either
  // extension, developer data, footer, gap, or trailing junk.
  const regionStart = Math.min(
    ...[extAt, devAt, footer].filter((x) => x > 0), b.byteLength);
  if (footer >= 0 && footer < w.pixelsEnd) {
    w.broken ??= 'footer overlaps pixel data';
    w.warnings.push('TGA: footer overlaps pixel data');
  }
  if (w.pixelsEnd < regionStart) {
    const gap = b.subarray(w.pixelsEnd, regionStart);
    const nonzero = gap.some((x) => x !== 0);
    seg(w.pixelsEnd, gap.byteLength, 'GAP', nonzero ? 'metadata' : 'structural',
      'bytes between TGA pixels and extension/footer');
    if (nonzero) {
      tag('JunkBytes', w.pixelsEnd, gap.byteLength,
        `bytes hiding after TGA pixels: ${bytesPreview(gap, 64)}`);
    }
  }

  if (extAt > 0) {
    w.droppedExtension = true;
    if (extAt < w.pixelsEnd || extAt + 495 > b.byteLength) {
      w.broken ??= 'extension area offset overlaps pixels or overruns file';
      w.warnings.push('TGA: extension area offset is lying');
    } else {
      const extEnd = Math.min(
        ...[devAt, footer].filter((x) => x > extAt), b.byteLength);
      seg(extAt, extEnd - extAt, 'EXTENSION', 'metadata', 'TGA extension area');
      const extSize = u16le(b, extAt);
      if (extSize !== 495) {
        w.warnings.push(`TGA: extension size field is ${extSize}, spec says 495`);
      }
      tag('Author', extAt + 2, 41, cstr(b, extAt + 2, 41));
      for (let line = 0; line < 4; line++) {
        tag('Comment', extAt + 43 + line * 81, 81,
          cstr(b, extAt + 43 + line * 81, 81));
      }
      const mo = u16le(b, extAt + 325); const dy = u16le(b, extAt + 327);
      const yr = u16le(b, extAt + 329); const hh = u16le(b, extAt + 331);
      const mm = u16le(b, extAt + 333); const ss = u16le(b, extAt + 335);
      if (mo || dy || yr || hh || mm || ss) {
        tag('DateTime', extAt + 325, 12,
          `${yr}-${String(mo).padStart(2, '0')}-${String(dy).padStart(2, '0')} `
          + `${String(hh).padStart(2, '0')}:${String(mm).padStart(2, '0')}:${String(ss).padStart(2, '0')}`);
      }
      tag('JobName', extAt + 337, 41, cstr(b, extAt + 337, 41));
      const software = cstr(b, extAt + 384, 41);
      const ver = u16le(b, extAt + 425);
      const verLetter = b[extAt + 427]!;
      if (software) {
        tag('Software', extAt + 384, 44,
          ver ? `${software} ${(ver / 100).toFixed(2)}${verLetter > 32 ? String.fromCharCode(verLetter) : ''}`
            : software);
      }
      const aspectNum = u16le(b, extAt + 432);
      const aspectDen = u16le(b, extAt + 434);
      if (aspectNum && aspectDen) {
        tag('PixelAspectRatio', extAt + 432, 4, `${aspectNum}/${aspectDen}`);
      }
      const gammaNum = u16le(b, extAt + 436);
      const gammaDen = u16le(b, extAt + 438);
      if (gammaNum && gammaDen) {
        tag('Gamma', extAt + 436, 4, `${gammaNum}/${gammaDen}`);
      }
      const ccAt = u32le(b, extAt + 440);
      if (ccAt > 0 && ccAt + 2048 <= b.byteLength && ccAt >= w.pixelsEnd) {
        seg(ccAt, 2048, 'COLOR-CORRECTION', 'metadata', 'TGA color correction table');
        tag('ColorCorrectionTable', ccAt, 2048, 'color correction table, 2048 bytes');
      } else if (ccAt > 0) {
        w.warnings.push('TGA: color correction offset is lying');
      }
      const stampAt = u32le(b, extAt + 444);
      if (stampAt > 0 && stampAt + 2 <= b.byteLength && stampAt >= w.pixelsEnd) {
        const sw = b[stampAt]!; const sh = b[stampAt + 1]!;
        const stampLen = 2 + sw * sh * pixelBytes(h);
        if (stampAt + stampLen <= b.byteLength) {
          seg(stampAt, stampLen, 'THUMBNAIL', 'metadata', 'TGA postage stamp thumbnail');
          tag('Thumbnail', stampAt, stampLen, `postage stamp thumbnail ${sw}x${sh}`);
        } else {
          w.warnings.push('TGA: postage stamp overruns file');
        }
      } else if (stampAt > 0) {
        w.warnings.push('TGA: postage stamp offset is lying');
      }
      const scanAt = u32le(b, extAt + 448);
      if (scanAt > 0 && scanAt >= w.pixelsEnd
          && scanAt + h.height * 4 <= b.byteLength) {
        seg(scanAt, h.height * 4, 'SCANLINE-TABLE', 'metadata',
          'TGA scan line table');
      } else if (scanAt > 0) {
        w.warnings.push('TGA: scan line table offset is lying');
      }
    }
  }

  if (devAt > 0) {
    if (devAt < w.pixelsEnd || devAt + 2 > b.byteLength) {
      w.broken ??= 'developer area offset overlaps pixels or overruns file';
      w.warnings.push('TGA: developer area offset is lying');
    } else {
      const count = u16le(b, devAt);
      const tableEnd = devAt + 2 + count * 10;
      if (tableEnd > b.byteLength) {
        w.broken ??= 'developer directory overruns file';
        w.warnings.push('TGA: developer directory overruns file');
      } else {
        seg(devAt, tableEnd - devAt, 'DEVELOPER', 'metadata',
          'TGA developer directory');
        for (let i = 0; i < count; i++) {
          const e = devAt + 2 + i * 10;
          const devTag = u16le(b, e);
          const at = u32le(b, e + 2);
          const size = u32le(b, e + 6);
          if (at < w.pixelsEnd || at + size > b.byteLength) {
            w.broken ??= 'developer entry overlaps pixels or overruns file';
            w.warnings.push(`TGA: developer entry tag ${devTag} offset/size lying`);
            continue;
          }
          seg(at, size, 'DEVELOPER-DATA', 'metadata',
            `TGA developer entry tag ${devTag}`);
          tag('UnknownChunk', at, size,
            `developer entry tag ${devTag}, ${size} bytes: `
            + bytesPreview(b.subarray(at, at + size), 48));
        }
      }
    }
  }

  if (footer >= 0) {
    seg(footer, 26, 'FOOTER', 'structural', 'TGA v2 footer');
    if (footer + 26 < b.byteLength) {
      seg(footer + 26, b.byteLength - footer - 26, 'TRAILING', 'trailing',
        'bytes after TGA footer');
      if (b.subarray(footer + 26).some((x) => x !== 0)) {
        tag('JunkBytes', footer + 26, b.byteLength - footer - 26,
          `trailing bytes after TGA footer: ${bytesPreview(b.subarray(footer + 26), 64)}`);
      }
    }
  }
  return w;
}

export function parseTga(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffTga(b)) return err('UNKNOWN_FORMAT', 'not TGA');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'tga', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
    dimensions: { width: w.header.width, height: w.header.height },
  });
}

export function planTgaScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `TGA: ${w.broken}; scrub refuses instead of guessing where pixels end`);
  }
  const h = w.header;
  const removed: string[] = [];
  const warnings = [...w.warnings];
  const usesCmap = h.imageType === 1 || h.imageType === 9;
  const keepCmap = usesCmap && h.cmapType === 1;
  const cmap = keepCmap ? b.subarray(w.cmapAt, w.cmapAt + cmapBytes(h))
    : new Uint8Array(0);
  if (h.cmapType === 1 && !keepCmap) removed.push('COLORMAP-unused');
  if (h.idLength > 0) removed.push('IMAGE-ID');
  const pixels = b.subarray(w.pixelsAt, w.pixelsEnd);
  const out = new Uint8Array(18 + cmap.byteLength + pixels.byteLength);
  out[1] = keepCmap ? 1 : 0;
  out[2] = h.imageType;
  const dv = new DataView(out.buffer);
  if (keepCmap) {
    dv.setUint16(3, h.cmapOrigin, true);
    dv.setUint16(5, h.cmapLength, true);
    out[7] = h.cmapEntryBits;
  }
  dv.setUint16(12, h.width, true);
  dv.setUint16(14, h.height, true);
  out[16] = h.depth;
  out[17] = h.descriptor & 0x3f; // alpha + origin bits stay, interleaving goes
  out.set(cmap, 18);
  out.set(pixels, 18 + cmap.byteLength);
  for (const s of w.segments) {
    if (['EXTENSION', 'DEVELOPER', 'DEVELOPER-DATA', 'THUMBNAIL',
      'COLOR-CORRECTION', 'SCANLINE-TABLE', 'GAP', 'TRAILING', 'FOOTER']
      .includes(s.kind) && !removed.includes(s.kind)) {
      removed.push(s.kind);
    }
  }
  if (w.droppedExtension) {
    warnings.push('TGA extension area dropped: gamma/aspect/attributes '
      + 'in there are gone too, rendering may shift slightly.');
  }
  return ok({ bytes: out, removed, warnings });
}
