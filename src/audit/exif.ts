import type { Tag } from '../types.js';
import { LATIN1, MAX_TAGS, capWarnings } from '../types.js';
import { xmpTags } from './xmp.js';

// Safe bounded TIFF/EXIF parser. Guards: depth<=4, tags<=4096, visited offsets,
// every read bounds-checked against the buffer. Never throws on hostile input.
// Indexed by TIFF type id (1..10); 0 = unknown, treated as 1 byte below.
// 1 BYTE, 2 ASCII, 3 SHORT, 4 LONG, 5 RATIONAL, 6 SBYTE, 7 UNDEFINED,
// 8 SSHORT, 9 SLONG, 10 SRATIONAL, 11 FLOAT, 12 DOUBLE.
export const TIFF_TYPE_SIZE = [0, 1, 1, 2, 4, 8, 1, 1, 2, 4, 8, 4, 8];
export const TAG_NAMES: Record<number, string> = {
  0x010e: 'ImageDescription', 0x010f: 'Make', 0x0110: 'Model', 0x0112: 'Orientation',
  0x0131: 'Software', 0x9286: 'UserComment',
  0x0132: 'ModifyDate', 0x013b: 'Artist', 0x8298: 'Copyright', 0x8769: 'ExifIFD',
  0x8825: 'GPSIFD', 0xa005: 'InteropIFD', 0x9003: 'DateTimeOriginal',
  0x9004: 'CreateDate', 0x9010: 'OffsetTime', 0x9011: 'OffsetTimeOriginal',
  0xa430: 'CameraOwnerName', 0xa431: 'BodySerialNumber',
  0xa432: 'LensSpecification', 0xa433: 'LensMake',
  0xa435: 'LensSerialNumber', 0xa434: 'LensModel',
  0xa420: 'ImageUniqueID', 0x927c: 'MakerNote', 0x0201: 'ThumbnailOffset',
  0x0202: 'ThumbnailLength', 0x0100: 'ImageWidth', 0x0101: 'ImageLength',
  0x02bc: 'XMLPacket', 0x83bb: 'IPTC', 0x8649: 'PhotoshopIRB',
  0x9c9b: 'XPTitle', 0x9c9c: 'XPComment', 0x9c9d: 'XPAuthor',
  0x9c9e: 'XPKeywords', 0x9c9f: 'XPSubject', 0x014a: 'SubIFDs',
  // TIFF structural / rendering tags (standalone .tif files share this
  // table; in JPEG EXIF these mostly show up in the thumbnail IFD).
  0x00fe: 'NewSubfileType', 0x00ff: 'SubfileType', 0x0102: 'BitsPerSample',
  0x0103: 'Compression', 0x0106: 'PhotometricInterpretation',
  0x010a: 'FillOrder', 0x010d: 'DocumentName', 0x0111: 'StripOffsets',
  0x0115: 'SamplesPerPixel', 0x0116: 'RowsPerStrip',
  0x0117: 'StripByteCounts', 0x011a: 'XResolution', 0x011b: 'YResolution',
  0x011c: 'PlanarConfiguration', 0x011d: 'PageName',
  0x0128: 'ResolutionUnit', 0x0129: 'PageNumber',
  0x012d: 'TransferFunction', 0x013c: 'HostComputer', 0x013d: 'Predictor',
  0x0140: 'ColorMap', 0x0142: 'TileWidth', 0x0143: 'TileLength',
  0x0144: 'TileOffsets', 0x0145: 'TileByteCounts', 0x0152: 'ExtraSamples',
  0x0153: 'SampleFormat', 0x015b: 'JPEGTables',
  0x0211: 'YCbCrCoefficients', 0x0212: 'YCbCrSubSampling',
  0x0213: 'YCbCrPositioning', 0x0214: 'ReferenceBlackWhite',
  0x8773: 'ICCProfile',
};
export const GPS_NAMES: Record<number, string> = {
  0: 'GPSVersionID', 1: 'GPSLatitudeRef', 2: 'GPSLatitude', 3: 'GPSLongitudeRef',
  4: 'GPSLongitude', 5: 'GPSAltitudeRef', 6: 'GPSAltitude', 7: 'GPSTimeStamp',
  8: 'GPSSatellites', 9: 'GPSStatus', 10: 'GPSMeasureMode', 11: 'GPSDOP',
  12: 'GPSSpeedRef', 13: 'GPSSpeed', 14: 'GPSTrackRef', 15: 'GPSTrack',
  16: 'GPSImgDirectionRef', 17: 'GPSImgDirection', 18: 'GPSMapDatum',
  19: 'GPSDestLatitudeRef', 20: 'GPSDestLatitude', 21: 'GPSDestLongitudeRef',
  22: 'GPSDestLongitude', 23: 'GPSDestBearingRef', 24: 'GPSDestBearing',
  25: 'GPSDestDistanceRef', 26: 'GPSDestDistance', 27: 'GPSProcessingMethod',
  28: 'GPSAreaInformation', 29: 'GPSDateStamp', 30: 'GPSDifferential',
  31: 'GPSHPositioningError',
};

export interface ExifResult { tags: Tag[]; warnings: string[]; hasThumbnail: boolean }

export function parseExif(buf: Uint8Array, baseOffset: number): ExifResult {
  const tags: Tag[] = []; const warnings: string[] = [];
  let hasThumbnail = false;
  if (buf.byteLength < 8) return { tags, warnings: ['EXIF block too short'], hasThumbnail };
  const le = buf[0] === 0x49 && buf[1] === 0x49;
  const be = buf[0] === 0x4d && buf[1] === 0x4d;
  if (!le && !be) return { tags, warnings: ['EXIF: bad byte-order mark'], hasThumbnail };
  const u16 = (o: number): number => (o + 2 > buf.byteLength ? 0 : le ? buf[o]! | (buf[o + 1]! << 8) : (buf[o]! << 8) | buf[o + 1]!);
  const u32 = (o: number): number => (o + 4 > buf.byteLength ? 0
    : le ? (buf[o]! | (buf[o + 1]! << 8) | (buf[o + 2]! << 16) | (buf[o + 3]! << 24)) >>> 0
         : ((buf[o]! << 24) | (buf[o + 1]! << 16) | (buf[o + 2]! << 8) | buf[o + 3]!) >>> 0);
  if (u16(2) !== 42) return { tags, warnings: ['EXIF: bad TIFF magic'], hasThumbnail };

  const visited = new Set<number>();
  let truncated = false;
  const warn = (w: string): void => { if (warnings.length < 256) warnings.push(w); };
  const readValue = (type: number, count: number, fieldOff: number): string => {
    const size = (TIFF_TYPE_SIZE[type] || 1) * count;
    const off = size <= 4 ? fieldOff : u32(fieldOff);
    if (off < 0 || off + size > buf.byteLength) return '<out-of-bounds>';
    if (type === 2) {
      // Cap the stored value: findings preview at 80 chars anyway, and a
      // hostile 1M-char ASCII tag must not bloat the JSON receipt.
      const capped = Math.min(size, 512);
      const s = LATIN1.decode(buf.subarray(off, off + capped)).replace(/\0+$/, '').trim();
      return size > capped ? `${s}…<${size} bytes total>` : s;
    }
    const nums: number[] = [];
    for (let i = 0; i < Math.min(count, 8); i++) {
      if (type === 3) nums.push(u16(off + i * 2));
      else if (type === 8) { const v = u16(off + i * 2); nums.push(v >= 0x8000 ? v - 0x10000 : v); }
      else if (type === 4) nums.push(u32(off + i * 4));
      else if (type === 9) { const v = u32(off + i * 4); nums.push(v >= 0x80000000 ? v - 0x100000000 : v); }
      else if (type === 5 || type === 10) {
        const sgn = (v: number): number => (type === 10 && v >= 0x80000000 ? v - 0x100000000 : v);
        const d = sgn(u32(off + i * 8 + 4));
        const numr = sgn(u32(off + i * 8));
        // x/0 is not 0: a GPS rational with denominator 0 and a
        // nonzero numerator used to read as empty (0,0) coordinates.
        nums.push(d === 0 ? (numr === 0 ? 0 : Number.NaN) : numr / d);
      }
      else if (type === 11) nums.push(new DataView(buf.buffer, buf.byteOffset + off + i * 4, 4).getFloat32(0, le));
      else if (type === 12) nums.push(new DataView(buf.buffer, buf.byteOffset + off + i * 8, 8).getFloat64(0, le));
      else if (type === 6) { const v = buf[off + i] ?? 0; nums.push(v >= 0x80 ? v - 0x100 : v); }
      else nums.push(buf[off + i] ?? 0);
    }
    return nums.map((n) => (Number.isInteger(n) ? String(n) : n.toFixed(6))).join(',');
  };

  // An IFD we refuse to walk (implausible count, too deep, truncated)
  // still holds whatever it holds. Warning-only meant a GPS IFD with
  // count 4097 audited clean; leave a tag so it scores.
  const unwalked = (ifdOff: number, why: string): void => {
    warn(`EXIF: ${why}`);
    if (tags.length < MAX_TAGS) {
      tags.push({ key: 'UnknownExifIFD', value: `${why} at offset ${ifdOff}; contents not parsed`,
        offset: baseOffset + Math.max(0, ifdOff), length: 2 });
    }
  };
  const walk = (ifdOff: number, depth: number, gps: boolean, label: string): void => {
    if (truncated) return;
    if (depth > 4) { unwalked(ifdOff, 'depth limit hit'); return; }
    if (tags.length >= MAX_TAGS || visited.size >= MAX_TAGS) {
      truncated = true; warn(`EXIF: tag limit ${MAX_TAGS} hit; remaining tags aggregated`); return;
    }
    if (ifdOff <= 0 || ifdOff + 2 > buf.byteLength) { warn(`EXIF: IFD offset ${ifdOff} out of bounds`); return; }
    if (visited.has(ifdOff)) { warn('EXIF: cyclic IFD pointer ignored'); return; }
    visited.add(ifdOff);
    const count = u16(ifdOff);
    if (count > 4096) { unwalked(ifdOff, `implausible tag count ${count}`); return; }
    for (let i = 0; i < count; i++) {
      if (tags.length >= MAX_TAGS) {
        truncated = true; warn(`EXIF: tag limit ${MAX_TAGS} hit; remaining tags aggregated`); return;
      }
      const e = ifdOff + 2 + i * 12;
      if (e + 12 > buf.byteLength) { unwalked(ifdOff, 'truncated IFD entry'); return; }
      const tagId = u16(e); const type = u16(e + 2); const cnt = u32(e + 4);
      const name = gps ? (GPS_NAMES[tagId] ?? `GPS${tagId}`) : (TAG_NAMES[tagId] ?? `${label}0x${tagId.toString(16)}`);
      // An implausible count used to skip the tag entirely: the carrier
      // vanished from the audit. Report it instead of reading it.
      const value = cnt > 1_000_000
        ? `<implausible count ${cnt}; value not read>`
        : readValue(type, cnt, e + 8);
      tags.push({ key: name, value, offset: baseOffset + e, length: 12 });
      if (tagId === 0x02bc && cnt <= 1_000_000) {
        // XMLPacket is an XMP packet riding inside EXIF: its GPS/owner
        // fields get the same extraction as a standalone XMP carrier.
        const size = (TIFF_TYPE_SIZE[type] || 1) * cnt;
        const off = size <= 4 ? e + 8 : u32(e + 8);
        if (off + size <= buf.byteLength) {
          for (const t of xmpTags(buf.subarray(off, off + size), baseOffset + off, size)) {
            if (tags.length < MAX_TAGS) tags.push(t);
          }
        }
      }
      if (name === 'ThumbnailOffset' || name === 'ThumbnailLength') hasThumbnail = true;
      if (gps || cnt > 1_000_000) continue;
      if (tagId === 0x8769 || tagId === 0xa005) walk(u32(e + 8), depth + 1, false, 'Exif');
      else if (tagId === 0x8825) walk(u32(e + 8), depth + 1, true, 'GPS');
      else if (tagId === 0x014a) {
        // SubIFDs: array of LONG offsets to child IFDs. They can hold
        // serials/GPS pointers of their own; not walking them was a
        // complete blind spot (the pointer tag itself is benign).
        const size = (TIFF_TYPE_SIZE[type] || 1) * cnt;
        const arrOff = size <= 4 ? e + 8 : u32(e + 8);
        const n = Math.min(cnt, 16);
        if (cnt > 16) warn(`EXIF: SubIFDs count ${cnt} capped at 16`);
        for (let k = 0; k < n; k++) {
          const child = type === 3 ? u16(arrOff + k * 2) : u32(arrOff + k * 4);
          if (child !== 0) walk(child, depth + 1, false, 'SubIFD');
        }
      }
    }
    const next = u32(ifdOff + 2 + count * 12);
    if (next !== 0) walk(next, depth + 1, gps, 'IFD1');
  };
  walk(u32(4), 0, false, 'IFD0');
  // DMS -> decimal convenience tags
  const dms = (key: string, refKey: string, out: string): void => {
    const t = tags.find((x) => x.key === key); const r = tags.find((x) => x.key === refKey);
    if (!t) return;
    const p = t.value.split(',').map(Number);
    if (p.length === 3 && p.every(Number.isFinite)) {
      let dec = p[0]! + p[1]! / 60 + p[2]! / 3600;
      const ref = r?.value.trim().toUpperCase();
      if (ref === 'S' || ref === 'W') dec = -dec;
      if (tags.length < MAX_TAGS) tags.push({ key: out, value: dec.toFixed(6), offset: t.offset, length: t.length });
    }
  };
  dms('GPSLatitude', 'GPSLatitudeRef', 'GPSLatitudeDecimal');
  dms('GPSLongitude', 'GPSLongitudeRef', 'GPSLongitudeDecimal');
  return { tags, warnings: capWarnings(warnings), hasThumbnail };
}
