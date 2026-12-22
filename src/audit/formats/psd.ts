import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  asciiAt, bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { parseExif } from '../exif.js';
import { xmpTags } from '../xmp.js';
import { isIccProfile } from '../icc.js';

// PSD audit + scrub plan.
//
// Photoshop files leak like a diary. Image resources carry EXIF
// (gps included), XMP, IPTC caption/byline, a JPEG thumbnail of
// the flattened image, the URL + copyright flag, alpha channel
// names, slice names, print info, and version info with the
// writer's name in it. Layer names are right there too, plus a
// unicode copy of each name (luni) in the layer extra data.
//
// Scrub keeps the header, colour-mode data, a small whitelist of
// rendering resources (halftone/transfer curves, global
// angle/altitude, pixel aspect, index-colour table info), the
// layer/mask section with layer names zeroed in place (same
// lengths, so every offset inside stays valid), and the merged
// image data byte for byte. Everything else in resources goes.
// Paths go too: a path name is text and i cant keep the path
// without it. Photoshop opens the result fine, resources are
// optional by design.
//
// PSB (version 2, the big one) gets audited at header/resource
// level but scrub refuses: its 8-byte section lengths are a
// different walk and guessing wrong corrupts layers. Section
// sizes lying past the file: same, scrub refuses.

const MAX_RESOURCES = 4096;
const MAX_LAYERS = 4096;

// Resources that change how the picture renders/prints and carry
// no text: halftone + transfer + duotone (03F5-03FD), quick-mask
// channel id, background colour, global angle/altitude, index
// colour count/transparency index, pixel aspect ratio.
const KEEP_RES = new Set([
  0x03f3, 0x03f5, 0x03f6, 0x03f7, 0x03f8, 0x03f9, 0x03fa, 0x03fb,
  0x03fc, 0x03fd, 0x03fe, 0x040d, 0x0416, 0x0417, 0x0419, 0x0428,
]);

const RES_NAMES: Record<number, string> = {
  0x03ed: 'Resolution', 0x03ee: 'AlphaNames', 0x03f0: 'Caption',
  0x03f2: 'BorderInfo', 0x03f4: 'PrintFlags', 0x03ff: 'LayerState',
  0x0400: 'WorkingPath', 0x0402: 'LayersGroup', 0x0404: 'IPTC',
  0x0406: 'JpegQuality', 0x0408: 'GridGuides', 0x0409: 'Thumbnail',
  0x040a: 'CopyrightFlag', 0x040b: 'URL', 0x040c: 'Thumbnail',
  0x040e: 'ColorSamplers', 0x040f: 'ICCProfile', 0x0410: 'Watermark',
  0x0411: 'ICCUntagged', 0x0412: 'EffectsVisible', 0x0413: 'SpotHalftone',
  0x0414: 'DocumentIDSeed', 0x0415: 'AlphaNames', 0x041a: 'Slices',
  0x041b: 'WorkflowURL', 0x041c: 'JumpToXPEP', 0x041d: 'AlphaIDs',
  0x041e: 'URLList', 0x0421: 'VersionInfo', 0x0422: 'EXIF',
  0x0423: 'EXIF', 0x0424: 'XMP', 0x0425: 'CaptionDigest',
  0x0426: 'PrintScale', 0x0429: 'LayerComps', 0x042d: 'LayerSelectionIDs',
  0x042e: 'HdrToning', 0x0430: 'PrintInfo', 0x0431: 'LayerGroupsEnabled',
  0x0433: 'MeasurementScale', 0x0434: 'Timeline', 0x0437: 'CountInfo',
  0x043a: 'PrintStyle', 0x043b: 'PrintInfo', 0x043c: 'PrintInfo',
  0x043e: 'AutoSavePath', 0x043f: 'AutoSaveFormat', 0x0fa0: 'ClippingPathName',
  0x2710: 'PrintFlagsInfo',
};

const u16be = (b: Uint8Array, o: number): number => (b[o]! << 8) | b[o + 1]!;
const i16be = (b: Uint8Array, o: number): number =>
  (u16be(b, o) << 16) >> 16;
const u32be = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;

export function sniffPsd(b: Uint8Array): boolean {
  return b.byteLength >= 26 && asciiAt(b, 0) === '8BPS'
    && (u16be(b, 4) === 1 || u16be(b, 4) === 2);
}

interface Walk {
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  version: number;
  channels: number;
  height: number;
  width: number;
  depth: number;
  /** Byte ranges of the four sections after the header. */
  colorMode: { offset: number; length: number };
  resources: { offset: number; length: number; kept: Uint8Array[]; removed: string[] };
  layerMask: { offset: number; length: number };
  imageData: { offset: number; length: number };
  /** Zero in place inside the layer section (layer names). */
  zeroRanges: Array<{ offset: number; length: number; kind: string }>;
  truncateTo: number;
  broken: string | null;
}

const utf16be = (b: Uint8Array, o: number, chars: number): string => {
  let s = '';
  for (let i = 0; i < chars && o + 2 * i + 1 < b.byteLength; i++) {
    s += String.fromCharCode(u16be(b, o + 2 * i));
  }
  return s.replace(/\0+$/, '');
};

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    segments: [], sink: newTagSink(), warnings: [],
    version: u16be(b, 4), channels: u16be(b, 12),
    height: u32be(b, 14), width: u32be(b, 18), depth: u16be(b, 22),
    colorMode: { offset: 26, length: 0 },
    resources: { offset: 0, length: 0, kept: [], removed: [] },
    layerMask: { offset: 0, length: 0 },
    imageData: { offset: 0, length: 0 },
    zeroRanges: [], truncateTo: b.byteLength, broken: null,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    pushSegment(w.segments, { offset, length, kind, label, classification });
  };

  seg(0, 26, 'HEADER', 'structural', 'PSD header');
  if (b.subarray(6, 12).some((x) => x !== 0)) {
    addTag(w.sink, { key: 'ReservedBytes', offset: 6, length: 6,
      value: 'PSD header reserved bytes are not zero' });
    w.zeroRanges.push({ offset: 6, length: 6, kind: 'header-reserved' });
  }
  if (w.version === 2) {
    w.warnings.push('PSD: PSB (version 2) large document; audit is partial, scrub refuses');
    w.broken = 'PSB version 2';
  }

  let o = 26;
  const section = (name: string): { offset: number; length: number } | null => {
    if (o + 4 > b.byteLength) {
      w.warnings.push(`PSD: truncated before ${name} section`);
      w.broken ??= `truncated before ${name}`;
      return null;
    }
    const len = u32be(b, o);
    if (o + 4 + len > b.byteLength) {
      w.warnings.push(`PSD: ${name} section overruns file`);
      w.broken ??= `${name} section overruns file`;
      seg(o, b.byteLength - o, name.toUpperCase(), 'metadata',
        `PSD ${name} section (overruns file)`);
      o = b.byteLength;
      return null;
    }
    const s = { offset: o, length: 4 + len };
    o += 4 + len;
    return s;
  };

  // Colour mode data: palette / duotone curves. Rendering.
  const cm = section('colormode');
  if (cm) {
    w.colorMode = cm;
    seg(cm.offset, cm.length, 'COLORMODE', 'structural', 'PSD colour mode data');
  }

  // Image resources.
  const res = section('resources');
  if (res) {
    w.resources.offset = res.offset;
    w.resources.length = res.length;
    seg(res.offset, 4, 'RESOURCES', 'structural', 'PSD image resources header');
    let p = res.offset + 4;
    const end = res.offset + res.length;
    let n = 0;
    while (p + 7 <= end && n < MAX_RESOURCES) {
      const sig = asciiAt(b, p);
      const id = u16be(b, p + 4);
      const nameLen = b[p + 6]!;
      const nameField = 1 + nameLen + (nameLen % 2 === 0 ? 1 : 0);
      if (p + 6 + nameField + 4 > end) {
        w.warnings.push('PSD: resource block truncated');
        w.broken ??= 'resource block truncated';
        break;
      }
      const name = nameLen > 0
        ? LATIN1.decode(b.subarray(p + 7, p + 7 + nameLen)) : '';
      const sizeAt = p + 6 + nameField;
      const size = u32be(b, sizeAt);
      const dataAt = sizeAt + 4;
      if (dataAt + size > end) {
        w.warnings.push(`PSD: resource 0x${id.toString(16)} overruns section`);
        w.broken ??= 'resource overruns section';
        seg(p, end - p, 'RESOURCE', 'metadata', 'PSD resource (overruns)');
        p = end;
        break;
      }
      const total = (dataAt - p) + size + (size % 2);
      const data = b.subarray(dataAt, dataAt + size);
      const keep = KEEP_RES.has(id) && sig === '8BIM';
      const label = RES_NAMES[id]
        ?? (id >= 0x07d0 && id <= 0x0bb6 ? 'PathInfo' : `Resource0x${id.toString(16)}`);
      seg(p, total, `RES-${label}`, keep ? 'structural' : 'metadata',
        `PSD image resource ${label}`);
      if (keep) {
        w.resources.kept.push(b.subarray(p, p + total));
      } else {
        w.resources.removed.push(label);
        auditResource(w, b, id, label, name, data, dataAt, p, total);
      }
      p += total;
      n++;
    }
    if (n >= MAX_RESOURCES) {
      w.warnings.push('PSD: too many image resources, stopped walking');
      w.broken ??= 'too many image resources';
    } else if (p < end && !w.broken) {
      const nonzero = b.subarray(p, end).some((x) => x !== 0);
      seg(p, end - p, 'RES-GAP', nonzero ? 'metadata' : 'structural',
        'PSD leftover bytes in resources');
      if (nonzero) {
        addTag(w.sink, { key: 'JunkBytes', offset: p, length: end - p,
          value: `unexplained bytes in image resources: ${bytesPreview(b.subarray(p, end), 48)}` });
      }
    }
  }

  // Layer and mask information.
  const lm = w.version === 2 ? null : section('layermask');
  if (w.version === 2) {
    // PSB layer section length is 8 bytes; dont walk it.
    if (o < b.byteLength) {
      seg(o, b.byteLength - o, 'PSB-REST', 'image', 'PSB layer/image data (not walked)');
    }
    w.truncateTo = b.byteLength;
    return w;
  }
  if (lm) {
    w.layerMask = lm;
    seg(lm.offset, 4, 'LAYERMASK', 'structural', 'PSD layer/mask header');
    if (lm.length > 4) {
      seg(lm.offset + 4, lm.length - 4, 'LAYERS', 'image',
        'PSD layer records + channel data');
      auditLayers(w, b, lm.offset + 4, lm.offset + lm.length);
    }
  }

  // Merged image data: compression u16 + channel data to EOF.
  if (o < b.byteLength) {
    w.imageData = { offset: o, length: b.byteLength - o };
    const compression = o + 2 <= b.byteLength ? u16be(b, o) : -1;
    // Raw and RLE sizes are computable, so trailing bytes after
    // them are provable. ZIP-compressed data has no cheap end.
    let expected: number | null = null;
    const bytesPerSample = w.depth === 32 ? 4 : w.depth === 16 ? 2 : 1;
    if (compression === 0) {
      expected = 2 + w.channels * w.width * w.height * bytesPerSample;
    } else if (compression === 1 && w.depth !== 32) {
      const counts = w.channels * w.height;
      if (o + 2 + counts * 2 <= b.byteLength) {
        let sum = 0;
        for (let i = 0; i < counts; i++) sum += u16be(b, o + 2 + 2 * i);
        expected = 2 + counts * 2 + sum;
      }
    }
    if (expected !== null && o + expected < b.byteLength) {
      seg(o, expected, 'IMAGEDATA', 'image', 'PSD merged image data');
      const t = o + expected;
      seg(t, b.byteLength - t, 'TRAILING', 'trailing', 'bytes after PSD image data');
      if (b.subarray(t).some((x) => x !== 0)) {
        addTag(w.sink, { key: 'JunkBytes', offset: t, length: b.byteLength - t,
          value: `trailing bytes after PSD image data: ${bytesPreview(b.subarray(t), 64)}` });
      }
      w.imageData.length = expected;
      w.truncateTo = t;
    } else {
      if (expected !== null && o + expected > b.byteLength) {
        w.warnings.push('PSD: image data shorter than header promises (truncated?)');
      }
      seg(o, b.byteLength - o, 'IMAGEDATA', 'image', 'PSD merged image data');
    }
  } else {
    w.warnings.push('PSD: no merged image data');
  }
  return w;
}

function auditResource(w: Walk, b: Uint8Array, id: number, label: string,
  name: string, data: Uint8Array, dataAt: number, blockAt: number,
  blockLen: number): void {
  const tag = (key: string, value: string): void =>
    addTag(w.sink, { key, value, offset: blockAt, length: blockLen });
  if (name) tag('Comment', `resource name: ${name}`);
  switch (id) {
    case 0x0422: case 0x0423: { // EXIF (TIFF payload, gps inside counts)
      const ex = parseExif(data, dataAt);
      for (const t of ex.tags) addTag(w.sink, t);
      if (ex.hasThumbnail) tag('Thumbnail', 'thumbnail inside PSD EXIF');
      if (ex.tags.length === 0) tag('EXIF', `EXIF block, ${data.byteLength} bytes`);
      return;
    }
    case 0x0424: // XMP
      for (const t of xmpTags(data, blockAt, blockLen)) addTag(w.sink, t);
      tag('XMP', `XMP packet in PSD, ${data.byteLength} bytes`);
      return;
    case 0x0404: { // IPTC: caption/byline/headline live here
      const text = LATIN1.decode(data.subarray(0, Math.min(data.byteLength, 4096)))
        .replace(/[^\x20-\x7e]+/g, ' ').trim();
      tag('IPTC', text ? `IPTC: ${text.slice(0, 200)}` : `IPTC block, ${data.byteLength} bytes`);
      return;
    }
    case 0x0409: case 0x040c:
      tag('Thumbnail', `embedded JPEG thumbnail, ${data.byteLength} bytes`);
      return;
    case 0x040f:
      tag(isIccProfile(data) ? 'ICCProfile' : 'UnknownChunk',
        `ICC profile, ${data.byteLength} bytes`);
      return;
    case 0x040b: case 0x041b:
      tag('URL', LATIN1.decode(data).replace(/\0+$/, '') || `${data.byteLength} bytes`);
      return;
    case 0x040a:
      tag('Copyright', data.some((x) => x !== 0)
        ? 'copyright flag set' : 'copyright flag present (unset)');
      return;
    case 0x0421: { // version info: version, hasRealMergedData, writer name, reader name
      // u32 version, u8 hasRealMergedData, then writer name as
      // u32 char count + UTF-16BE.
      let writer = '';
      if (data.byteLength >= 9) {
        const chars = u32be(data, 5);
        if (chars > 0 && 9 + chars * 2 <= data.byteLength) {
          writer = utf16be(data, 9, Math.min(chars, 128));
        }
      }
      tag('Author', writer ? `writer: ${writer}` : `version info, ${data.byteLength} bytes`);
      return;
    }
    case 0x03ee: { // alpha names, pascal strings
      const names: string[] = [];
      let p = 0;
      while (p < data.byteLength && names.length < 32) {
        const len = data[p]!;
        if (len === 0 || p + 1 + len > data.byteLength) break;
        names.push(LATIN1.decode(data.subarray(p + 1, p + 1 + len)));
        p += 1 + len;
      }
      tag('Comment', names.length ? `alpha channels: ${names.join(', ')}`
        : `alpha names, ${data.byteLength} bytes`);
      return;
    }
    case 0x0415: { // alpha names unicode: u32 count, then u32 chars + utf16
      const names: string[] = [];
      if (data.byteLength >= 4) {
        let p = 4;
        const count = Math.min(u32be(data, 0), 32);
        for (let i = 0; i < count && p + 4 <= data.byteLength; i++) {
          const chars = u32be(data, p); p += 4;
          if (p + chars * 2 > data.byteLength) break;
          names.push(utf16be(data, p, Math.min(chars, 128)));
          p += chars * 2;
        }
      }
      tag('Comment', names.length ? `alpha channels: ${names.join(', ')}`
        : `alpha names, ${data.byteLength} bytes`);
      return;
    }
    case 0x03ed: { // resolution: fixed 16.16 dpi x/y
      if (data.byteLength >= 16) {
        const x = u32be(data, 0) / 65536;
        const y = u32be(data, 8) / 65536;
        tag('XResolution', `${x} x ${y} dpi`);
      } else tag('XResolution', `resolution block, ${data.byteLength} bytes`);
      return;
    }
    case 0x03f0:
      tag('Caption', LATIN1.decode(data).replace(/\0+$/, '') || `${data.byteLength} bytes`);
      return;
    default:
      if (id >= 0x07d0 && id <= 0x0bb6) {
        tag('Comment', `saved path${name ? ` "${name}"` : ''}, ${data.byteLength} bytes`);
      } else if (label.startsWith('Resource0x')) {
        tag('UnknownChunk', `${label} resource, ${data.byteLength} bytes: ${bytesPreview(data, 48)}`);
      } else {
        tag(label === 'Slices' || label === 'LayerComps' || label === 'Timeline'
          ? 'Comment' : 'UnknownChunk',
          `${label} resource, ${data.byteLength} bytes`);
      }
  }
  void b;
}

// Layer names + luni unicode names. Everything else in the layer
// section is records/channel data and stays byte for byte; names
// are zeroed in place so no offset moves.
function auditLayers(w: Walk, b: Uint8Array, start: number, end: number): void {
  if (start + 4 > end) return;
  const infoLen = u32be(b, start);
  const infoEnd = Math.min(end, start + 4 + infoLen + (infoLen % 2));
  if (start + 4 + infoLen > end) {
    w.warnings.push('PSD: layer info overruns layer/mask section');
    w.broken ??= 'layer info overruns section';
    return;
  }
  if (infoLen === 0) return;
  if (start + 6 > infoEnd) return;
  const count = Math.abs(i16be(b, start + 4));
  if (count > MAX_LAYERS) {
    w.warnings.push(`PSD: ${count} layers claimed, not walking names`);
    w.broken ??= 'implausible layer count';
    return;
  }
  let p = start + 6;
  for (let layer = 0; layer < count; layer++) {
    if (p + 18 > infoEnd) { w.broken ??= 'layer record truncated'; return; }
    p += 16; // rect
    const chans = u16be(b, p); p += 2;
    if (p + chans * 6 + 16 > infoEnd) { w.broken ??= 'layer record truncated'; return; }
    // channel info, blend sig+key (8), opacity/clipping/flags/filler (4)
    p += chans * 6 + 12;
    const extraLen = u32be(b, p);
    p += 4;
    const extraStart = p;
    const extraEnd = p + extraLen;
    if (extraEnd > infoEnd) { w.broken ??= 'layer extra data overruns'; return; }
    // extra: mask data (u32 len), blending ranges (u32 len), name
    let q = extraStart;
    if (q + 4 > extraEnd) { w.broken ??= 'layer extra truncated'; return; }
    q += 4 + u32be(b, q);
    if (q + 4 > extraEnd) { w.broken ??= 'layer extra truncated'; return; }
    q += 4 + u32be(b, q);
    if (q >= extraEnd) { w.broken ??= 'layer name missing'; return; }
    const nameLen = b[q]!;
    const nameField = Math.ceil((1 + nameLen) / 4) * 4;
    if (q + nameField > extraEnd) { w.broken ??= 'layer name overruns'; return; }
    const name = LATIN1.decode(b.subarray(q + 1, q + 1 + nameLen));
    if (name) {
      addTag(w.sink, { key: 'LayerName', value: name, offset: q, length: nameField });
    }
    if (b.subarray(q, q + nameField).some((x) => x !== 0)) {
      w.zeroRanges.push({ offset: q, length: nameField, kind: 'layer-name' });
    }
    // Additional layer info blocks after the name: luni is the
    // unicode name copy. Zero its payload, keep the block shell.
    let r = q + nameField;
    while (r + 12 <= extraEnd) {
      const sig = asciiAt(b, r);
      if (sig !== '8BIM' && sig !== '8B64') break;
      const key = asciiAt(b, r + 4);
      const len = u32be(b, r + 8);
      if (r + 12 + len > extraEnd) break;
      if (key === 'luni' && len >= 4) {
        const chars = u32be(b, r + 12);
        const uname = utf16be(b, r + 16, Math.min(chars, 256));
        if (uname && uname !== name) {
          addTag(w.sink, { key: 'LayerName', value: uname, offset: r, length: 12 + len });
        }
        w.zeroRanges.push({ offset: r + 12, length: len, kind: 'luni' });
      }
      r += 12 + len + (len % 2);
    }
    p = extraEnd;
  }
}

export function parsePsd(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffPsd(b)) return err('UNKNOWN_FORMAT', 'not PSD');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'psd', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
    ...(w.width > 0 && w.height > 0
      ? { dimensions: { width: w.width, height: w.height } } : {}),
  });
}

export function planPsdScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `PSD: ${w.broken}; scrub refuses instead of guessing at layer offsets`);
  }
  if (w.imageData.length === 0) {
    return err('MALFORMED', 'PSD: no merged image data, refusing to scrub');
  }
  const parts: Uint8Array[] = [];
  const header = new Uint8Array(b.subarray(0, 26));
  header.fill(0, 6, 12); // reserved
  parts.push(header);
  parts.push(b.subarray(w.colorMode.offset, w.colorMode.offset + w.colorMode.length));
  // Resources: kept whitelist only, fresh section length.
  const resBody = w.resources.kept;
  const resLen = resBody.reduce((a, p) => a + p.byteLength, 0);
  const resHead = new Uint8Array(4);
  new DataView(resHead.buffer).setUint32(0, resLen, false);
  parts.push(resHead, ...resBody);
  // Layer/mask: verbatim copy with names zeroed in place.
  if (w.layerMask.length > 0) {
    const lm = new Uint8Array(
      b.subarray(w.layerMask.offset, w.layerMask.offset + w.layerMask.length));
    for (const z of w.zeroRanges) {
      const at = z.offset - w.layerMask.offset;
      if (at >= 0 && at < lm.byteLength) {
        lm.fill(0, at, Math.min(lm.byteLength, at + z.length));
      }
    }
    parts.push(lm);
  }
  parts.push(b.subarray(w.imageData.offset, w.imageData.offset + w.imageData.length));
  const total = parts.reduce((a, p) => a + p.byteLength, 0);
  const bytes = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { bytes.set(p, o); o += p.byteLength; }
  const removed = [...w.resources.removed];
  if (w.zeroRanges.some((z) => z.kind === 'layer-name' || z.kind === 'luni')) {
    removed.push('layer-names');
  }
  if (w.zeroRanges.some((z) => z.kind === 'header-reserved')) {
    removed.push('header-reserved');
  }
  if (w.truncateTo < b.byteLength) removed.push('TRAILING');
  const warnings = [...w.warnings];
  if (w.resources.removed.some((r) => r === 'PathInfo' || r === 'WorkingPath'
      || r === 'ClippingPathName')) {
    warnings.push('PSD: saved paths removed with the other resources (path names are text).');
  }
  return ok({ bytes, removed, warnings });
}
