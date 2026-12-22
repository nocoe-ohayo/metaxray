import type { Format, ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview, maxDims,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// ASF (.wma / .wmv / .asf) audit + scrub plan.
//
// Windows Media files carry their diary in header objects:
// content description (title/author/copyright/description/
// rating), extended content description (WM/AlbumTitle,
// WM/Composer, WM/EncodingSettings naming your encoder,
// WM/Picture cover art, WM/UniqueFileIdentifier, whatever
// custom WM/* the ripper wrote), codec list (codec names +
// descriptions), markers (chapter names), script commands
// (urls that fire at timestamps, yes really), metadata /
// metadata-library objects, stream names, language list.
// File Properties also has a file-id GUID and a creation
// date, and the same GUID repeats in the data object.
//
// Scrub is in place, mkv/avi style: metadata objects become
// same-length Padding objects with zeroed payloads, so no
// offset in the file ever moves and packets/index stay byte
// for byte. Structural objects are a whitelist (file/stream
// properties, header extension, error correction, stream
// bitrate, bitrate mutual exclusion, extended stream
// properties, language list); anything not on it becomes
// padding, known metadata or not. That means exotic
// streaming objects i dont know go too, said out loud.
// File-id GUIDs and the creation date are zeroed in place,
// stream names and language strings too. Metadata-object
// AspectRatioX/Y entries stay (rendering), other entries
// are zeroed. Data packets are not scanned: payload-level
// metadata (script commands inside packets, payload
// extensions) can still be in there, warned, not hidden.
// Encrypted streams: audit yes, scrub no.

const GUID = {
  header: '75B22630-668E-11CF-A6D9-00AA0062CE6C',
  data: '75B22636-668E-11CF-A6D9-00AA0062CE6C',
  simpleIndex: '75B22634-668E-11CF-A6D9-00AA0062CE6C',
  index: '33000890-E5B1-11CF-89F4-00A0C90349CB',
  fileProperties: '8CABDCA1-A947-11CF-8EE4-00C00C205365',
  streamProperties: 'B7DC0791-A9B7-11CF-8EE6-00C00C205365',
  headerExtension: '5FBF03B5-A92E-11CF-8EE3-00C00C205365',
  errorCorrection: '75B22635-668E-11CF-A6D9-00AA0062CE6C',
  contentDescription: '75B22633-668E-11CF-A6D9-00AA0062CE6C',
  extContentDescription: 'D2D0A440-E307-11D2-97F0-00A0C95EA850',
  codecList: '86D15240-311D-11D0-A3A4-00A0C90348F6',
  marker: 'F487CD01-A951-11CF-8EE6-00C00C205365',
  scriptCommand: '1EFB1A30-0B62-11D0-A39B-00A0C90348F6',
  streamBitrateProperties: '7BF875CE-468D-11D1-8D82-006097C9A2B2',
  bitrateMutualExclusion: 'D6E229DC-35DA-11D1-9034-00A0C90349BE',
  extendedStreamProperties: '14E6A5CB-C672-4332-8399-A96952065B5A',
  languageList: '7C4346A9-EFEB-4BFC-B229-393EDE415C85',
  metadata: 'C5F8CBEA-5BAF-4877-8467-AA8C44FA4CCA',
  padding: '1806D474-CADF-4509-A4BA-9AABCB96AAE8',
  audioStream: 'F8699E40-5B4D-11CF-A8FD-00805F5C442B',
  videoStream: 'BC19EFC0-5B4D-11CF-A8FD-00805F5C442B',
};

const KEEP = new Set([
  GUID.fileProperties, GUID.streamProperties, GUID.headerExtension,
  GUID.errorCorrection, GUID.streamBitrateProperties,
  GUID.bitrateMutualExclusion, GUID.extendedStreamProperties,
  GUID.languageList,
]);

const NAMES: Record<string, string> = {
  [GUID.fileProperties]: 'FileProperties',
  [GUID.streamProperties]: 'StreamProperties',
  [GUID.headerExtension]: 'HeaderExtension',
  [GUID.errorCorrection]: 'ErrorCorrection',
  [GUID.contentDescription]: 'ContentDescription',
  [GUID.extContentDescription]: 'ExtendedContentDescription',
  [GUID.codecList]: 'CodecList',
  [GUID.marker]: 'Marker',
  [GUID.scriptCommand]: 'ScriptCommand',
  [GUID.streamBitrateProperties]: 'StreamBitrateProperties',
  [GUID.bitrateMutualExclusion]: 'BitrateMutualExclusion',
  [GUID.extendedStreamProperties]: 'ExtendedStreamProperties',
  [GUID.languageList]: 'LanguageList',
  [GUID.metadata]: 'Metadata',
  [GUID.padding]: 'Padding',
};

export function guidAt(b: Uint8Array, o: number): string {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const hex = (n: number, w: number): string =>
    n.toString(16).toUpperCase().padStart(w, '0');
  let tail = '';
  for (let i = 0; i < 8; i++) tail += hex(b[o + 8 + i]!, 2);
  return `${hex(dv.getUint32(o, true), 8)}-${hex(dv.getUint16(o + 4, true), 4)}`
    + `-${hex(dv.getUint16(o + 6, true), 4)}-${tail.slice(0, 4)}-${tail.slice(4)}`;
}

function guidBytes(guid: string): Uint8Array {
  const parts = guid.split('-');
  const out = new Uint8Array(16);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, parseInt(parts[0]!, 16), true);
  dv.setUint16(4, parseInt(parts[1]!, 16), true);
  dv.setUint16(6, parseInt(parts[2]!, 16), true);
  const tail = parts[3]! + parts[4]!;
  for (let i = 0; i < 8; i++) out[8 + i] = parseInt(tail.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function sniffAsf(b: Uint8Array): boolean {
  return b.byteLength >= 30 && guidAt(b, 0) === GUID.header;
}

const UTF16 = new TextDecoder('utf-16le');
const utf16 = (b: Uint8Array, o: number, len: number): string =>
  UTF16.decode(b.subarray(o, o + len)).replace(/\0+$/g, '');

/** Printable UTF-16LE runs in a blob, for objects we dont
 *  have a field parser for. Token in there still gets caught
 *  by the tag scan even though raw bytes are UTF-16. */
function utf16Strings(b: Uint8Array, o: number, len: number): string {
  const out: string[] = [];
  let run = '';
  for (let i = o; i + 1 < o + len; i += 2) {
    const c = b[i]! | (b[i + 1]! << 8);
    if (c >= 0x20 && c < 0x7f) {
      run += String.fromCharCode(c);
    } else {
      if (run.length >= 4) out.push(run);
      run = '';
    }
  }
  if (run.length >= 4) out.push(run);
  return out.join(' | ').slice(0, 480);
}

interface Obj {
  guid: string; name: string;
  offset: number; size: number;
  keep: boolean;
}

interface Walk {
  format: Format;
  width: number; height: number;
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  broken: string | null;
  padObjects: Obj[]; // rename to Padding + zero payload
  zeroRanges: Array<{ offset: number; length: number }>;
  removed: string[];
}

function walk(b: Uint8Array): Walk | { error: string } {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u16 = (o: number): number => dv.getUint16(o, true);
  const u32 = (o: number): number => dv.getUint32(o, true);
  const w: Walk = {
    format: 'asf', width: 0, height: 0, segments: [],
    sink: newTagSink(), warnings: [], broken: null,
    padObjects: [], zeroRanges: [], removed: [],
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    if (length > 0) {
      pushSegment(w.segments, { offset, length, kind, label, classification });
    }
  };
  const tag = (key: string, offset: number, length: number, value: string): void => {
    if (value.trim() !== '') addTag(w.sink, { key, offset, length, value });
  };
  const headerSizeBig = dv.getBigUint64(16, true);
  if (headerSizeBig < 30n || headerSizeBig > BigInt(b.byteLength)) {
    return { error: `ASF header size ${headerSizeBig} does not fit the file` };
  }
  const headerSize = Number(headerSizeBig);
  const objectCount = u32(24);
  seg(0, 30, 'HEADER', 'structural', 'ASF header object');
  if (b[28] !== 0x01 || b[29] !== 0x02) {
    w.warnings.push('ASF: header reserved bytes are not 01 02');
  }

  let hasAudio = false;
  let hasVideo = false;

  const zeroGuidTag = (o: number, what: string): void => {
    const g = guidAt(b, o);
    if (g !== '00000000-0000-0000-0000-000000000000') {
      tag('UUID', o, 16, `${what} file id ${g}`);
      w.zeroRanges.push({ offset: o, length: 16 });
      w.removed.push('FileId');
    }
  };

  // ---- per-object field parsers (tags + in-place zero ranges) ----
  const parseFileProperties = (obj: Obj): void => {
    const p = obj.offset + 24;
    if (obj.size < 24 + 80) {
      w.broken = 'file properties object too small';
      w.warnings.push('ASF: file properties object too small');
      return;
    }
    zeroGuidTag(p, 'file properties');
    const fileSize = dv.getBigUint64(p + 16, true);
    if (fileSize !== 0n && fileSize !== BigInt(b.byteLength)) {
      tag('FileSizeMismatch', p + 16, 8,
        `file size field says ${fileSize}, file is ${b.byteLength} bytes`);
      w.zeroRanges.push({ offset: p + 16, length: 8 }); // rewritten in scrub
    }
    const created = dv.getBigUint64(p + 24, true);
    // 116444736000000000 ticks is exactly the unix epoch:
    // ffmpeg writes it as "no date", tagging it is a false alarm.
    if (created === 116444736000000000n) {
      w.zeroRanges.push({ offset: p + 24, length: 8 });
    } else if (created !== 0n) {
      const ms = Number(created / 10000n) - 11644473600000;
      const when = Number.isFinite(ms) && ms > -62135596800000 && ms < 253402300800000
        ? new Date(ms).toISOString() : `FILETIME ${created}`;
      tag('CreateDate', p + 24, 8, when);
      w.zeroRanges.push({ offset: p + 24, length: 8 });
      w.removed.push('CreationDate');
    }
  };

  const parseStreamProperties = (obj: Obj): void => {
    const p = obj.offset + 24;
    if (obj.size < 24 + 54) {
      w.broken = 'stream properties object too small';
      w.warnings.push('ASF: stream properties object too small');
      return;
    }
    const streamType = guidAt(b, p);
    if (streamType === GUID.audioStream) hasAudio = true;
    if (streamType === GUID.videoStream) {
      hasVideo = true;
      // type-specific data: width, height, reserved, format size,
      // then BITMAPINFOHEADER (size, width, height, ...)
      const typeLen = u32(p + 40);
      const ts = p + 54;
      if (typeLen >= 11 && ts + 11 <= obj.offset + obj.size) {
        const vw = u32(ts); const vh = u32(ts + 4);
        if (vw > 0 && vh > 0 && vw < 100000 && vh < 100000) {
          w.width = vw; w.height = vh;
        }
      }
    }
    const flags = u16(p + 48);
    if (flags & 0x8000) {
      w.broken = 'encrypted stream';
      tag('Encrypted', p + 48, 2, 'stream is flagged encrypted (DRM)');
      w.warnings.push('ASF: encrypted stream, scrub refuses');
    }
  };

  const parseContentDescription = (obj: Obj): void => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    if (p + 10 > end) return;
    const lens = [0, 1, 2, 3, 4].map((i) => u16(p + i * 2));
    const keys = ['Title', 'Author', 'Copyright', 'Description', 'Rating'];
    let o = p + 10;
    lens.forEach((len, i) => {
      if (o + len <= end && len > 0) tag(keys[i]!, o, len, utf16(b, o, len));
      o += len;
    });
  };

  const extKey = (name: string): string => {
    const n = name.replace(/^WM\//i, '');
    if (/^picture$/i.test(n)) return 'Thumbnail';
    if (/^(title|albumtitle)$/i.test(n)) return n.toLowerCase() === 'title' ? 'Title' : 'Album';
    if (/^author$/i.test(n)) return 'Author';
    if (/^composer$/i.test(n)) return 'Composer';
    if (/^genre$/i.test(n)) return 'Genre';
    if (/^copyright$/i.test(n)) return 'Copyright';
    if (/^description|subtitle$/i.test(n)) return 'Description';
    if (/^(encodingsettings|encoder|toolname)$/i.test(n)) return 'Software';
    if (/^isrc$/i.test(n)) return 'ISRC';
    if (/^(uniquefileidentifier|mediaclassprimaryid|mediaclasssecondaryid)$/i.test(n)) return 'UniqueFileID';
    if (/^(publisher|provider)$/i.test(n)) return 'Company';
    if (/^(year|originalreleasedate|recordingdate)$/i.test(n)) return 'CreateDate';
    if (/latitude/i.test(n)) return 'GPSLatitudeDecimal';
    if (/longitude/i.test(n)) return 'GPSLongitudeDecimal';
    return `AsfAttr:${name}`;
  };

  const parseExtContentDescription = (obj: Obj): void => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    if (p + 2 > end) return;
    const count = u16(p);
    let o = p + 2;
    for (let i = 0; i < count; i++) {
      if (o + 2 > end) break;
      const nameLen = u16(o); o += 2;
      if (o + nameLen + 4 > end) break;
      const name = utf16(b, o, nameLen); o += nameLen;
      const type = u16(o); const valueLen = u16(o + 2); o += 4;
      if (o + valueLen > end) break;
      let value: string;
      if (type === 0) value = utf16(b, o, valueLen);
      else if (type === 2 && valueLen >= 4) value = u32(o) !== 0 ? 'true' : 'false';
      else if (type === 3 && valueLen >= 4) value = String(u32(o));
      else if (type === 4 && valueLen >= 8) value = String(dv.getBigUint64(o, true));
      else if (type === 5 && valueLen >= 2) value = String(u16(o));
      else value = `${valueLen} bytes: ${bytesPreview(b.subarray(o, o + valueLen), 32)}`;
      tag(extKey(name), o, valueLen,
        extKey(name) === 'Thumbnail' ? `embedded cover picture, ${valueLen} bytes` : value);
      o += valueLen;
    }
  };

  const parseCodecList = (obj: Obj): void => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    if (p + 20 > end) return;
    const count = u32(p + 16);
    let o = p + 20;
    for (let i = 0; i < count && o + 2 <= end; i++) {
      o += 2; // type
      const parts: string[] = [];
      for (let k = 0; k < 3; k++) {
        if (o + 2 > end) break;
        // name/description lengths count UTF-16 chars, the
        // information length counts raw bytes (a fourcc).
        const len = k < 2 ? u16(o) * 2 : u16(o); o += 2;
        if (o + len > end) { o = end; break; }
        parts.push(k < 2
          ? utf16(b, o, len)
          : bytesPreview(b.subarray(o, o + len), 32));
        o += len;
      }
      tag('Software', obj.offset, obj.size,
        `codec list: ${parts.filter(Boolean).join(' / ')}`);
    }
  };

  const parseMarker = (obj: Obj): void => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    if (p + 16 + 4 + 2 + 2 > end) return;
    const count = u32(p + 16);
    let o = p + 16 + 4 + 2;
    const nameLen = u16(o) * 2; o += 2;
    if (o + nameLen <= end) {
      tag('Title', o, nameLen, `marker name: ${utf16(b, o, nameLen)}`);
      o += nameLen;
    }
    for (let i = 0; i < count; i++) {
      if (o + 8 + 4 + 4 + 4 + 4 > end) break;
      o += 8 + 4 + 4 + 4;
      const descLen = u32(o) * 2; o += 4;
      if (o + descLen > end) break;
      tag('ChapterName', o, descLen, utf16(b, o, descLen));
      o += descLen;
    }
  };

  const parseScriptCommand = (obj: Obj): void => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    if (p + 16 + 2 + 2 > end) return;
    const commandCount = u16(p + 16);
    const typeCount = u16(p + 18);
    let o = p + 20;
    for (let i = 0; i < typeCount; i++) {
      if (o + 2 > end) return;
      const len = u16(o) * 2; o += 2;
      if (o + len > end) return;
      tag('ScriptCommand', o, len, `command type: ${utf16(b, o, len)}`);
      o += len;
    }
    for (let i = 0; i < commandCount; i++) {
      if (o + 4 + 2 + 2 > end) return;
      o += 4 + 2;
      const len = u16(o) * 2; o += 2;
      if (o + len > end) return;
      tag('ScriptCommand', o, len, utf16(b, o, len));
      o += len;
    }
  };

  // Metadata object: entries are zeroed in place except the
  // aspect-ratio pair, which is rendering data.
  const parseMetadata = (obj: Obj): boolean => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    if (p + 2 > end) return false;
    const count = u16(p);
    let o = p + 2;
    for (let i = 0; i < count; i++) {
      if (o + 2 + 2 + 2 + 2 + 4 > end) return false;
      o += 2; // reserved
      o += 2; // stream number
      const nameLen = u16(o); o += 2;
      o += 2; // data type
      const dataLen = u32(o); o += 4;
      if (o + nameLen + dataLen > end) return false;
      const name = utf16(b, o, nameLen);
      const alreadyZero = name === ''
        && b.subarray(o, o + nameLen + dataLen).every((x) => x === 0);
      if (!alreadyZero && !/^AspectRatio[XY]$/i.test(name)) {
        tag(`AsfAttr:${name}`, o, nameLen + dataLen,
          utf16Strings(b, o + nameLen, dataLen) || `${dataLen} bytes`);
        w.zeroRanges.push({ offset: o, length: nameLen + dataLen });
        w.removed.push(`Metadata:${name}`);
      }
      o += nameLen + dataLen;
    }
    return o === end;
  };

  const parseExtendedStreamProperties = (obj: Obj): boolean => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    // fixed part is 64 bytes, then stream names
    if (p + 64 + 2 > end) return false;
    const nameCount = u16(p + 64);
    let o = p + 66;
    for (let i = 0; i < nameCount; i++) {
      if (o + 4 > end) return false;
      o += 2; // language id index
      const nameLen = u16(o) * 2; o += 2;
      if (o + nameLen > end) return false;
      tag('TrackName', o, nameLen, utf16(b, o, nameLen));
      if (nameLen > 0) {
        w.zeroRanges.push({ offset: o, length: nameLen });
        w.removed.push('StreamName');
      }
      o += nameLen;
    }
    return true;
  };

  const parseLanguageList = (obj: Obj): boolean => {
    const p = obj.offset + 24;
    const end = obj.offset + obj.size;
    if (p + 2 > end) return false;
    const count = u16(p);
    let o = p + 2;
    for (let i = 0; i < count; i++) {
      if (o + 1 > end) return false;
      const len = b[o]!; o += 1;
      if (o + len > end) return false;
      tag('Language', o, len, utf16(b, o, len));
      if (len > 0) {
        w.zeroRanges.push({ offset: o, length: len });
        w.removed.push('Language');
      }
      o += len;
    }
    return o === end;
  };

  const handleObject = (obj: Obj, inExtension: boolean): void => {
    const known = NAMES[obj.guid];
    if (obj.guid === GUID.padding) {
      const payload = b.subarray(obj.offset + 24, obj.offset + obj.size);
      const nonzero = payload.some((x) => x !== 0);
      seg(obj.offset, obj.size, 'Padding',
        nonzero ? 'metadata' : 'structural', 'ASF padding object');
      if (nonzero) {
        tag('JunkBytes', obj.offset + 24, payload.byteLength,
          `nonzero padding: ${utf16Strings(b, obj.offset + 24, payload.byteLength) || bytesPreview(payload, 48)}`);
        w.zeroRanges.push({ offset: obj.offset + 24, length: payload.byteLength });
        w.removed.push('PaddingJunk');
      }
      return;
    }
    if (obj.guid === GUID.headerExtension && !inExtension) {
      seg(obj.offset, obj.size, 'HeaderExtension', 'structural',
        'ASF header extension');
      const p = obj.offset + 24;
      if (obj.size < 46
          || guidAt(b, p) !== 'ABD3D211-A9BA-11CF-8EE6-00C00C205365'
          || u16(p + 16) !== 6
          || u32(p + 18) !== obj.size - 46) {
        w.broken = 'header extension reserved fields/size lying';
        w.warnings.push('ASF: header extension reserved fields/size lying');
        return;
      }
      walkObjects(p + 22, obj.offset + obj.size, true);
      return;
    }
    let keep = KEEP.has(obj.guid);
    if (obj.guid === GUID.metadata) {
      // parsed entry by entry; whole-object padding only when
      // the entry walk does not land exactly on the end
      const before = w.zeroRanges.length;
      const removedBefore = w.removed.length;
      if (parseMetadata(obj)) {
        seg(obj.offset, obj.size, 'Metadata', 'metadata',
          'ASF metadata object (aspect ratio kept)');
        return;
      }
      w.zeroRanges.length = before;
      w.removed.length = removedBefore;
      keep = false;
      w.warnings.push(
        'ASF: metadata object entries do not parse cleanly, whole object padded (aspect ratio may go too)');
    }
    if (obj.guid === GUID.extendedStreamProperties
        && !parseExtendedStreamProperties(obj)) {
      keep = false;
      w.warnings.push(
        'ASF: extended stream properties do not parse cleanly, whole object padded');
    }
    if (obj.guid === GUID.languageList && !parseLanguageList(obj)) {
      keep = false;
      w.warnings.push('ASF: language list does not parse cleanly, whole object padded');
    }
    seg(obj.offset, obj.size, known ?? `UnknownObject-${obj.guid.slice(0, 8)}`,
      keep ? 'structural' : 'metadata',
      `ASF ${known ?? 'unknown'} object ${obj.guid}`);
    if (obj.guid === GUID.fileProperties) parseFileProperties(obj);
    else if (obj.guid === GUID.streamProperties) parseStreamProperties(obj);
    else if (obj.guid === GUID.contentDescription) parseContentDescription(obj);
    else if (obj.guid === GUID.extContentDescription) parseExtContentDescription(obj);
    else if (obj.guid === GUID.codecList) parseCodecList(obj);
    else if (obj.guid === GUID.marker) parseMarker(obj);
    else if (obj.guid === GUID.scriptCommand) parseScriptCommand(obj);
    else if (!keep && obj.guid !== GUID.metadata) {
      const strings = utf16Strings(b, obj.offset + 24, obj.size - 24);
      tag('UnknownObject', obj.offset, obj.size,
        `${obj.guid}${strings ? `: ${strings}` : ` ${obj.size - 24} bytes`}`);
    }
    if (!keep) {
      w.padObjects.push(obj);
      w.removed.push(known ?? `UnknownObject-${obj.guid.slice(0, 8)}`);
    }
  };

  const walkObjects = (start: number, end: number, inExtension: boolean): number => {
    let o = start;
    let count = 0;
    while (o < end) {
      if (o + 24 > end) {
        w.broken = 'header object truncated';
        w.warnings.push('ASF: header object truncated at end of header');
        seg(o, end - o, 'HEADER-JUNK', 'metadata', 'ASF header leftover bytes');
        w.zeroRanges.push({ offset: o, length: end - o });
        return count;
      }
      const sizeBig = dv.getBigUint64(o + 16, true);
      if (sizeBig < 24n || sizeBig > BigInt(end - o)) {
        w.broken = `header object at ${o} size ${sizeBig} lies past its parent`;
        w.warnings.push(`ASF: ${w.broken}`);
        seg(o, end - o, 'HEADER-JUNK', 'metadata', 'ASF header leftover bytes');
        return count;
      }
      const size = Number(sizeBig);
      const guid = guidAt(b, o);
      handleObject(
        { guid, name: NAMES[guid] ?? guid, offset: o, size, keep: KEEP.has(guid) },
        inExtension);
      count++;
      o += size;
    }
    return count;
  };

  const walked = walkObjects(30, headerSize, false);
  if (walked !== objectCount && !w.broken) {
    w.broken = `header says ${objectCount} objects, walked ${walked}`;
    w.warnings.push(`ASF: ${w.broken}`);
  }

  // Top level after the header: data object, then index
  // objects. Anything else is metadata or trailing junk.
  let o = headerSize;
  let sawData = false;
  while (o < b.byteLength) {
    if (o + 24 > b.byteLength) {
      seg(o, b.byteLength - o, 'TRAILING', 'trailing', 'bytes after ASF objects');
      const tail = b.subarray(o);
      if (tail.some((x) => x !== 0)) {
        tag('JunkBytes', o, tail.byteLength,
          `trailing bytes: ${utf16Strings(b, o, tail.byteLength) || bytesPreview(tail, 48)}`);
        w.zeroRanges.push({ offset: o, length: tail.byteLength });
        w.removed.push('TRAILING');
      }
      break;
    }
    const guid = guidAt(b, o);
    const sizeBig = dv.getBigUint64(o + 16, true);
    if (guid === GUID.data && !sawData) {
      sawData = true;
      let size = sizeBig === 0n || sizeBig > BigInt(b.byteLength - o)
        ? b.byteLength - o : Number(sizeBig);
      if (sizeBig === 0n || sizeBig > BigInt(b.byteLength - o)) {
        w.warnings.push(
          'ASF: data object size is 0 or lies past eof (streaming file?), packets taken to end of file; index/trailing after it cannot be told apart');
        size = b.byteLength - o;
      }
      if (size < 50) {
        w.broken = 'data object too small';
        w.warnings.push('ASF: data object too small');
      } else {
        zeroGuidTag(o + 24, 'data object');
      }
      seg(o, Math.min(50, size), 'DATA-HEADER', 'structural', 'ASF data object header');
      if (size > 50) seg(o + 50, size - 50, 'DATA', 'image', 'ASF data packets');
      o += size;
      continue;
    }
    if (sizeBig < 24n || sizeBig > BigInt(b.byteLength - o)) {
      seg(o, b.byteLength - o, 'TRAILING', 'trailing', 'bytes after ASF objects');
      const tail = b.subarray(o);
      if (tail.some((x) => x !== 0)) {
        tag('JunkBytes', o, tail.byteLength,
          `trailing bytes: ${utf16Strings(b, o, tail.byteLength) || bytesPreview(tail, 48)}`);
        w.zeroRanges.push({ offset: o, length: tail.byteLength });
        w.removed.push('TRAILING');
      }
      break;
    }
    const size = Number(sizeBig);
    if (guid === GUID.simpleIndex || guid === GUID.index) {
      seg(o, size, guid === GUID.simpleIndex ? 'SimpleIndex' : 'Index',
        'structural', 'ASF index object');
      if (guid === GUID.simpleIndex && size >= 24 + 16) {
        zeroGuidTag(o + 24, 'simple index');
      }
    } else if (guid === GUID.padding) {
      handleObject({ guid, name: 'Padding', offset: o, size, keep: true }, false);
    } else {
      seg(o, size, `UnknownObject-${guid.slice(0, 8)}`, 'metadata',
        `ASF unknown top-level object ${guid}`);
      const strings = utf16Strings(b, o + 24, size - 24);
      tag('UnknownObject', o, size,
        `${guid}${strings ? `: ${strings}` : ` ${size - 24} bytes`}`);
      w.padObjects.push({ guid, name: guid, offset: o, size, keep: false });
      w.removed.push(`UnknownObject-${guid.slice(0, 8)}`);
    }
    o += size;
  }
  if (!sawData) {
    w.broken = 'no data object';
    w.warnings.push('ASF: no data object');
  }
  w.warnings.push(
    'ASF: data packets are not scanned; payload-level metadata inside packets (script commands, payload extensions) is not audited');
  w.format = hasVideo ? 'wmv' : hasAudio ? 'wma' : 'asf';
  w.segments.sort((a, c) => a.offset - c.offset);
  return w;
}

export function parseAsf(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffAsf(b)) return err('UNKNOWN_FORMAT', 'not ASF');
  const w = walk(b);
  if ('error' in w) return err('MALFORMED', w.error);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: w.format,
    ...(w.width > 0 ? { dimensions: { width: w.width, height: w.height } } : {}),
    ...(maxDims(undefined, w.width, w.height)
      ? { pixelUpperBound: maxDims(undefined, w.width, w.height)! } : {}),
    segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

export function planAsfScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if ('error' in w) return err('MALFORMED', w.error);
  if (w.broken) {
    return err('MALFORMED',
      `ASF: ${w.broken}; scrub refuses instead of guessing`);
  }
  const out = new Uint8Array(b);
  const paddingGuid = guidBytes(GUID.padding);
  for (const obj of w.padObjects) {
    out.set(paddingGuid, obj.offset);
    out.fill(0, obj.offset + 24, obj.offset + obj.size);
  }
  for (const r of w.zeroRanges) {
    out.fill(0, r.offset, Math.min(out.byteLength, r.offset + r.length));
  }
  // File-size field, if it lied, now tells the truth (output
  // is same length, in-place scrub).
  const dv = new DataView(out.buffer);
  for (const s of w.segments) {
    if (s.kind === 'FileProperties' && s.length >= 24 + 80) {
      dv.setBigUint64(s.offset + 24 + 16, BigInt(out.byteLength), true);
    }
  }
  return ok({ bytes: out, removed: w.removed, warnings: w.warnings });
}
