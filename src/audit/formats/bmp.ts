import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  asciiAt, bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { isIccProfile } from '../icc.js';

// BMP audit + scrub plan.
//
// BMP looks too dumb to leak. Mostly true, except: V5 headers
// embed an ICC profile (or link one by filename, which is a
// path off your disk), the gap between header/palette and the
// pixel offset is a classic stash slot, trailing bytes after
// the pixels likewise, reserved fields are supposed to be zero,
// and x/y pixels-per-metre is DPI metadata like PNG pHYs.
//
// Scrub rebuilds header + DIB + palette + pixels, drops the
// profile (CSType back to sRGB), zeroes ppm and reserved, and
// the gap/trailing just dont get copied. Pixel bytes verbatim.
// Pixel size is computed from width/height/bpp for uncompressed
// and bitfields; RLE trusts the image-size field, and when that
// is 0 the rest of the file is pixels (no trailing claim).
// Data offset pointing inside the header, or pixels shorter
// than the header promises: scrub refuses.

const DIB_SIZES = new Set([12, 40, 52, 56, 108, 124]);

const u16le = (b: Uint8Array, o: number): number => b[o]! | (b[o + 1]! << 8);
const u32le = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
const i32le = (b: Uint8Array, o: number): number => u32le(b, o) | 0;

export function sniffBmp(b: Uint8Array): boolean {
  return b.byteLength >= 26 && b[0] === 0x42 && b[1] === 0x4d // BM
    && DIB_SIZES.has(u32le(b, 14));
}

interface Walk {
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  width: number;
  height: number;
  dibSize: number;
  paletteEnd: number;
  dataOffset: number;
  pixelLength: number;
  profile: { offset: number; length: number; linked: boolean } | null;
  broken: string | null;
}

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    segments: [], sink: newTagSink(), warnings: [],
    width: 0, height: 0, dibSize: u32le(b, 14),
    paletteEnd: 0, dataOffset: u32le(b, 10), pixelLength: 0,
    profile: null, broken: null,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    pushSegment(w.segments, { offset, length, kind, label, classification });
  };

  seg(0, 14, 'HEADER', 'structural', 'BMP file header');
  if (b.subarray(6, 10).some((x) => x !== 0)) {
    addTag(w.sink, { key: 'ReservedBytes', offset: 6, length: 4,
      value: 'BMP reserved fields are not zero' });
  }
  const declaredSize = u32le(b, 2);
  if (declaredSize !== 0 && declaredSize !== b.byteLength) {
    w.warnings.push(`BMP: header file size ${declaredSize} != actual ${b.byteLength}`);
  }

  const dib = 14;
  // Segment length is what's actually in the file; a truncated BMP
  // used to report a DIB segment running past EOF.
  seg(dib, Math.min(w.dibSize, Math.max(0, b.byteLength - dib)),
    'DIB', 'structural', `BMP DIB header (${w.dibSize} bytes)`);
  let bpp = 0;
  let compression = 0;
  let colorsUsed = 0;
  let imageSize = 0;
  if (w.dibSize === 12) { // BITMAPCOREHEADER
    w.width = u16le(b, dib + 4);
    w.height = u16le(b, dib + 6);
    bpp = u16le(b, dib + 10);
  } else {
    w.width = Math.abs(i32le(b, dib + 4));
    w.height = Math.abs(i32le(b, dib + 8));
    bpp = u16le(b, dib + 14);
    compression = u32le(b, dib + 16);
    imageSize = u32le(b, dib + 20);
    const xPpm = i32le(b, dib + 24);
    const yPpm = i32le(b, dib + 28);
    colorsUsed = u32le(b, dib + 32);
    if (xPpm !== 0 || yPpm !== 0) {
      addTag(w.sink, { key: 'XResolution', offset: dib + 24, length: 8,
        value: `${xPpm} x ${yPpm} pixels/metre` });
    }
    if (w.dibSize >= 108) { // V4/V5: colour space type
      const csType = asciiAt(b, dib + 56);
      if (w.dibSize >= 124) { // V5: intent, profile offset/size, reserved
        const profOffset = u32le(b, dib + 112);
        const profSize = u32le(b, dib + 116);
        if (csType === 'MBED' && profSize > 0) {
          const at = dib + profOffset;
          if (at + profSize <= b.byteLength) {
            w.profile = { offset: at, length: profSize, linked: false };
            seg(at, profSize, 'ICC', 'metadata', 'BMP embedded ICC profile');
            addTag(w.sink, {
              key: isIccProfile(b.subarray(at, at + profSize))
                ? 'ICCProfile' : 'UnknownChunk',
              offset: at, length: profSize,
              value: `embedded ICC profile, ${profSize} bytes`,
            });
          } else {
            w.warnings.push('BMP: ICC profile overruns file');
            w.broken ??= 'ICC profile overruns file';
          }
        } else if (csType === 'LINK' && profSize > 0) {
          const at = dib + profOffset;
          if (at + profSize <= b.byteLength) {
            w.profile = { offset: at, length: profSize, linked: true };
            seg(at, profSize, 'ICC-LINK', 'metadata', 'BMP linked ICC profile name');
            addTag(w.sink, { key: 'FileName', offset: at, length: profSize,
              value: `linked ICC profile: ${LATIN1.decode(b.subarray(at, at + profSize)).replace(/\0+$/, '')}` });
          } else {
            w.warnings.push('BMP: linked profile name overruns file');
            w.broken ??= 'linked profile overruns file';
          }
        }
        if (b.subarray(dib + 120, dib + 124).some((x) => x !== 0)) {
          addTag(w.sink, { key: 'ReservedBytes', offset: dib + 120, length: 4,
            value: 'BMP V5 reserved field is not zero' });
        }
      }
    }
  }
  if (w.width === 0 || w.height === 0 || bpp === 0) {
    w.warnings.push('BMP: zero width/height/bpp');
    w.broken ??= 'zero dimensions';
  }

  // Palette sits right after the DIB header (plus bitfield masks
  // for V3-and-older when compression is BI_BITFIELDS).
  let paletteAt = dib + w.dibSize;
  if (compression === 3 && w.dibSize === 40) paletteAt += 12;
  const paletteColors = bpp <= 8
    ? (colorsUsed > 0 ? colorsUsed : 1 << bpp) : 0;
  const paletteEntry = w.dibSize === 12 ? 3 : 4;
  w.paletteEnd = paletteAt + paletteColors * paletteEntry;
  if (paletteColors > 0) {
    if (w.paletteEnd > b.byteLength) {
      w.warnings.push('BMP: palette overruns file');
      w.broken ??= 'palette overruns file';
      w.paletteEnd = b.byteLength;
    } else {
      seg(paletteAt, paletteColors * paletteEntry, 'PALETTE', 'image',
        'BMP colour palette');
    }
  }

  if (w.dataOffset < w.paletteEnd || w.dataOffset > b.byteLength) {
    w.warnings.push(`BMP: pixel data offset ${w.dataOffset} is inside header/palette or past EOF`);
    w.broken ??= 'pixel data offset inside header';
    return w;
  }
  // Gap between palette end and pixels (minus a profile living
  // there, which already got its own segment).
  if (w.dataOffset > w.paletteEnd) {
    const gapStart = w.paletteEnd;
    const gapEnd = w.dataOffset;
    const prof = w.profile;
    const ranges: Array<[number, number]> = prof
      && prof.offset >= gapStart && prof.offset + prof.length <= gapEnd
      ? [[gapStart, prof.offset], [prof.offset + prof.length, gapEnd]]
      : [[gapStart, gapEnd]];
    for (const [s, e] of ranges) {
      if (e <= s) continue;
      const nonzero = b.subarray(s, e).some((x) => x !== 0);
      seg(s, e - s, 'GAP', nonzero ? 'metadata' : 'structural',
        'BMP gap before pixel data');
      if (nonzero) {
        addTag(w.sink, { key: 'JunkBytes', offset: s, length: e - s,
          value: `bytes hiding between BMP header and pixels: ${bytesPreview(b.subarray(s, e), 64)}` });
      }
    }
  }

  // Pixel length.
  if (compression === 0 || compression === 3) {
    const stride = Math.floor((bpp * w.width + 31) / 32) * 4;
    w.pixelLength = stride * w.height;
  } else if (imageSize > 0) {
    w.pixelLength = imageSize;
  } else {
    w.pixelLength = b.byteLength - w.dataOffset;
  }
  if (w.dataOffset + w.pixelLength > b.byteLength) {
    w.warnings.push('BMP: pixel data shorter than header promises (truncated?)');
    w.broken ??= 'pixel data truncated';
    w.pixelLength = b.byteLength - w.dataOffset;
  }
  seg(w.dataOffset, w.pixelLength, 'PIXELS', 'image', 'BMP pixel data');
  const tail = w.dataOffset + w.pixelLength;
  if (tail < b.byteLength) {
    // A profile after the pixels is already segmented; the rest
    // is trailing.
    const prof = w.profile;
    if (!(prof && prof.offset === tail && prof.offset + prof.length === b.byteLength)) {
      seg(tail, b.byteLength - tail, 'TRAILING', 'trailing',
        'bytes after BMP pixel data');
      if (b.subarray(tail).some((x) => x !== 0)) {
        addTag(w.sink, { key: 'JunkBytes', offset: tail,
          length: b.byteLength - tail,
          value: `trailing bytes after BMP pixels: ${bytesPreview(b.subarray(tail), 64)}` });
      }
    }
  }
  return w;
}

export function parseBmp(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffBmp(b)) return err('UNKNOWN_FORMAT', 'not BMP');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'bmp', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
    ...(w.width > 0 && w.height > 0
      ? { dimensions: { width: w.width, height: w.height } } : {}),
  });
}

export function planBmpScrub(b: Uint8Array, keepIcc = false): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `BMP: ${w.broken}; scrub refuses instead of guessing where pixels start`);
  }
  const removed: string[] = [];
  const dib = new Uint8Array(b.subarray(14, 14 + w.dibSize));
  if (w.dibSize > 12) {
    const dv = new DataView(dib.buffer);
    if (dv.getInt32(24, true) !== 0 || dv.getInt32(28, true) !== 0) {
      dv.setInt32(24, 0, true);
      dv.setInt32(28, 0, true);
      removed.push('ppm');
    }
  }
  const keepProfile = keepIcc && w.profile && !w.profile.linked;
  if (w.dibSize >= 108 && w.profile && !keepProfile) {
    // CSType back to sRGB, profile pointer cleared.
    dib.set([0x73, 0x52, 0x47, 0x42], 56); // 'sRGB'
    if (w.dibSize >= 124) {
      const dv = new DataView(dib.buffer);
      dv.setUint32(112, 0, true);
      dv.setUint32(116, 0, true);
      dv.setUint32(120, 0, true);
    }
    removed.push(w.profile.linked ? 'ICC-LINK' : 'ICC');
  }
  const palette = b.subarray(14 + w.dibSize, w.paletteEnd);
  const pixels = b.subarray(w.dataOffset, w.dataOffset + w.pixelLength);
  const profileBytes = keepProfile
    ? b.subarray(w.profile!.offset, w.profile!.offset + w.profile!.length)
    : new Uint8Array(0);
  const dataOffset = 14 + w.dibSize + palette.byteLength;
  if (keepProfile) {
    // Profile goes after the pixels; point the header at it.
    const dv = new DataView(dib.buffer);
    dv.setUint32(112, dataOffset + pixels.byteLength - 14, true);
    dv.setUint32(116, profileBytes.byteLength, true);
  }
  const total = dataOffset + pixels.byteLength + profileBytes.byteLength;
  const out = new Uint8Array(total);
  out.set([0x42, 0x4d], 0);
  const dv = new DataView(out.buffer);
  dv.setUint32(2, total, true);
  dv.setUint32(10, dataOffset, true);
  out.set(dib, 14);
  out.set(palette, 14 + w.dibSize);
  out.set(pixels, dataOffset);
  out.set(profileBytes, dataOffset + pixels.byteLength);
  if (w.dataOffset > w.paletteEnd) removed.push('GAP');
  if (w.dataOffset + w.pixelLength < b.byteLength
      && !(keepProfile && w.profile!.offset === w.dataOffset + w.pixelLength)) {
    removed.push('TRAILING');
  }
  if (b.subarray(6, 10).some((x) => x !== 0)) removed.push('reserved');
  return ok({ bytes: out, removed, warnings: w.warnings });
}
