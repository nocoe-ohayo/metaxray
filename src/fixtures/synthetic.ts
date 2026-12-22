import { crc32, PNG_SIG } from '../audit/formats/png.js';
import { VP8X_FLAG } from '../audit/formats/webp.js';
import { makeZip } from '../batch/zip.js';

// In-memory synthetic samples with fake GPS / serial / XMP / trailing payload.
// No external files, no real PII. Used by UI demo button and unit tests.
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

/** 结构像样的最小 ICC：128 头 + 1 个 desc tag，acsp/D50 都齐。
 *  以前 fixture 里就是一串 'fake-icc-profile'，现在 keepIcc 要验
 *  真伪，demo 自己得先过关。 */
export function buildIccProfile(): Uint8Array {
  const desc = enc('Fake sRGB\0\0\0');
  const total = 128 + 4 + 12 + desc.byteLength;
  const b = new Uint8Array(total);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, total, false);
  b.set(enc('lcms'), 4); // preferred CMM，随便写个像样的
  b[8] = 4; b[9] = 0x30; // version 4.3
  b.set(enc('mntr'), 12); b.set(enc('RGB '), 16); b.set(enc('XYZ '), 20);
  b.set(enc('acsp'), 36);
  dv.setUint32(64, 0, false); // perceptual
  dv.setUint32(68, 0x0000f6d6, false); // D50
  dv.setUint32(72, 0x00010000, false);
  dv.setUint32(76, 0x0000d32d, false);
  dv.setUint32(128, 1, false);
  b.set(enc('desc'), 132);
  dv.setUint32(136, 144, false);
  dv.setUint32(140, desc.byteLength, false);
  b.set(desc, 144);
  return b;
}

/** 最小但结构对的 JUMBF manifest store：jumb(jumd + json-ish cbor 盒)。
 *  jumd 的 uuid 前四字节 'c2pa'，label 也写明，校验能认。 */
export function buildJumbfManifest(generator = 'FakeCamera/1.0'): Uint8Array {
  const bx = (type: string, payload: Uint8Array): Uint8Array => {
    const o = new Uint8Array(8 + payload.byteLength);
    new DataView(o.buffer).setUint32(0, o.byteLength, false);
    o.set(enc(type), 4); o.set(payload, 8);
    return o;
  };
  const uuid = new Uint8Array([
    0x63, 0x32, 0x70, 0x61, 0x00, 0x11, 0x00, 0x10,
    0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71,
  ]); // 'c2pa' + JUMBF content-type uuid 尾巴
  const jumd = bx('jumd', concat([uuid, new Uint8Array([3]), enc('c2pa.manifest\0')]));
  const claim = bx('cbor', enc(
    `c2pa.claim claim_generator="${generator}" c2pa.assertions `
    + 'digitalSourceType trainedAlgorithmicMedia c2pa.signature'));
  return bx('jumb', concat([jumd, claim]));
}
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};

/** Minimal little-endian TIFF: IFD0(Make, Model, Software, GPS ptr) + GPS IFD (lat/long refs+values). */
export function buildTiffExif(): Uint8Array {
  // Layout: header(8) IFD0(2+4*12+4=54) strings... GPS IFD, rationals
  const strings = ['FakeCam\0', 'FakePhone X1\0', 'FakeOS 1.0\0'];
  const ifd0Off = 8; const ifd0Size = 2 + 4 * 12 + 4;
  let cursor = ifd0Off + ifd0Size;
  const strOffs = strings.map((s) => { const o = cursor; cursor += s.length; return o; });
  const gpsOff = cursor; const gpsSize = 2 + 4 * 12 + 4; cursor += gpsSize;
  const latOff = cursor; cursor += 24; const lonOff = cursor; cursor += 24;
  const buf = new Uint8Array(cursor);
  const dv = new DataView(buf.buffer);
  buf.set(enc('II')); dv.setUint16(2, 42, true); dv.setUint32(4, ifd0Off, true);
  const entry = (base: number, idx: number, tag: number, type: number, count: number, value: number): void => {
    const e = base + 2 + idx * 12;
    dv.setUint16(e, tag, true); dv.setUint16(e + 2, type, true);
    dv.setUint32(e + 4, count, true); dv.setUint32(e + 8, value, true);
  };
  dv.setUint16(ifd0Off, 4, true);
  entry(ifd0Off, 0, 0x010f, 2, strings[0]!.length, strOffs[0]!);
  entry(ifd0Off, 1, 0x0110, 2, strings[1]!.length, strOffs[1]!);
  entry(ifd0Off, 2, 0x0131, 2, strings[2]!.length, strOffs[2]!);
  entry(ifd0Off, 3, 0x8825, 4, 1, gpsOff);
  dv.setUint32(ifd0Off + 2 + 4 * 12, 0, true);
  strings.forEach((s, i) => buf.set(enc(s), strOffs[i]!));
  dv.setUint16(gpsOff, 4, true);
  entry(gpsOff, 0, 1, 2, 2, 0x0000004e); // 'N\0' inline
  entry(gpsOff, 1, 2, 5, 3, latOff);
  entry(gpsOff, 2, 3, 2, 2, 0x00000045); // 'E\0'
  entry(gpsOff, 3, 4, 5, 3, lonOff);
  dv.setUint32(gpsOff + 2 + 4 * 12, 0, true);
  const rational = (off: number, vals: Array<[number, number]>): void =>
    vals.forEach(([n, d], i) => { dv.setUint32(off + i * 8, n, true); dv.setUint32(off + i * 8 + 4, d, true); });
  rational(latOff, [[37, 1], [46, 1], [3000, 100]]);   // 37°46'30"N
  rational(lonOff, [[122, 1], [25, 1], [1000, 100]]);  // 122°25'10"E
  return buf;
}

const jpegSeg = (marker: number, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff; out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
};
export function syntheticJpeg(): Uint8Array {
  const exif = concat([enc('Exif\0\0'), buildTiffExif()]);
  const xmp = enc('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:Description xmp:CreatorTool="FakeEditor"/></x:xmpmeta>');
  const sof = new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]); // 1x1
  const sosHeader = new Uint8Array([1, 1, 0, 0, 63, 0]);
  const scan = new Uint8Array([0x00, 0x3f, 0xff, 0x00, 0x7f]); // includes stuffed FF00
  return concat([
    new Uint8Array([0xff, 0xd8]),
    jpegSeg(0xe0, enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0')),
    jpegSeg(0xe1, exif),
    jpegSeg(0xe1, xmp),
    jpegSeg(0xfe, enc('shot at fake home, serial FAKE123')),
    jpegSeg(0xc0, sof),
    jpegSeg(0xda, sosHeader), scan,
    new Uint8Array([0xff, 0xd9]),
    enc('TRAILING-FAKE-PAYLOAD'),
  ]);
}

/** Demo sample: syntheticJpeg plus a fake GitHub token somebody
 *  pasted into the comment and forgot. Built by repeat() on purpose:
 *  a literal token-shaped string in source trips secret scanners,
 *  and this one is fake anyway. */
export function syntheticSample(): Uint8Array {
  const exif = concat([enc('Exif\0\0'), buildTiffExif()]);
  const xmp = enc('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:Description xmp:CreatorTool="FakeEditor"/></x:xmpmeta>');
  const sof = new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]); // 1x1
  const sosHeader = new Uint8Array([1, 1, 0, 0, 63, 0]);
  const scan = new Uint8Array([0x00, 0x3f, 0xff, 0x00, 0x7f]);
  return concat([
    new Uint8Array([0xff, 0xd8]),
    jpegSeg(0xe0, enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0')),
    jpegSeg(0xe1, exif),
    jpegSeg(0xe1, xmp),
    jpegSeg(0xfe, enc(`note to self, token is ghp_${'x'.repeat(36)} dont share`)),
    jpegSeg(0xc0, sof),
    jpegSeg(0xda, sosHeader), scan,
    new Uint8Array([0xff, 0xd9]),
    enc('TRAILING-FAKE-PAYLOAD'),
  ]);
}

const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
export function syntheticPng(): Uint8Array {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, 1, false); dv.setUint32(4, 1, false);
  ihdr[8] = 8; ihdr[9] = 2;
  return concat([
    PNG_SIG,
    pngChunk('IHDR', ihdr),
    pngChunk('tEXt', enc('GPSPosition\0' + '37.775, -122.419')),
    pngChunk('eXIf', buildTiffExif()),
    pngChunk('tIME', new Uint8Array([0x07, 0xea, 12, 21, 5, 0, 0])),
    pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01])),
    pngChunk('IEND', new Uint8Array(0)),
    enc('TRAILING'),
  ]);
}

const riffChunk = (type: string, data: Uint8Array): Uint8Array => {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  out.set(enc(type), 0);
  new DataView(out.buffer).setUint32(4, data.byteLength, true);
  out.set(data, 8);
  return out;
};
export function syntheticWebp(): Uint8Array {
  const vp8x = new Uint8Array(10);
  vp8x[0] = VP8X_FLAG.EXIF | VP8X_FLAG.XMP | VP8X_FLAG.ICC;
  vp8x[4] = 0; vp8x[7] = 0; // 1x1 (stored minus one)
  const body = concat([
    enc('WEBP'),
    riffChunk('VP8X', vp8x),
    riffChunk('ICCP', buildIccProfile()),
    riffChunk('EXIF', buildTiffExif()),
    riffChunk('XMP ', enc('<x:xmpmeta>fake history</x:xmpmeta>')),
    riffChunk('VP8L', new Uint8Array([0x2f, 0x00, 0x00, 0x00, 0x00])),
  ]);
  const header = new Uint8Array(8);
  header.set(enc('RIFF'));
  new DataView(header.buffer).setUint32(4, body.byteLength, true);
  return concat([header, body, enc('TAIL')]);
}

// ---- HEIC (ISO-BMFF) -------------------------------------------------------
// ftyp + meta(hdlr, iinf/infe Exif+mime, iloc, iprp/ipco(ispe,colr,irot))
// + mdat(Exif item, XMP item, fake image bytes) + udta(©xyz,©day) + trailing.
// iloc extents are absolute file offsets, patched in after layout is known.
const box = (type: string, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + payload.byteLength);
  new DataView(out.buffer).setUint32(0, out.byteLength, false);
  // Box types are 4 raw bytes; ©xyz is 0xA9 'x' 'y' 'z', not UTF-8.
  out.set([...type].map((c) => c.charCodeAt(0) & 0xff), 4);
  out.set(payload, 8);
  return out;
};
const fullBox = (type: string, version: number, payload: Uint8Array): Uint8Array =>
  box(type, concat([new Uint8Array([version, 0, 0, 0]), payload]));
const u16be = (v: number): Uint8Array => new Uint8Array([(v >> 8) & 0xff, v & 0xff]);
const u32be = (v: number): Uint8Array => {
  const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, v, false); return o;
};

function syntheticIsobmff(
  major: string, compat: string[], imageType: string, imageBytes: string,
): Uint8Array {
  const exifItem = concat([u32be(0), buildTiffExif()]); // tiff_header_offset=0
  const xmpItem = enc('<x:xmpmeta><rdf:Description xmp:CreatorTool="FakeEditor"/></x:xmpmeta>');
  const imageItem = enc(imageBytes);

  const infe = (id: number, type: string, extra: Uint8Array): Uint8Array =>
    fullBox('infe', 2, concat([u16be(id), u16be(0), enc(type), extra]));
  const iinf = fullBox('iinf', 0, concat([
    u16be(3),
    infe(1, imageType, enc('image\0')),
    infe(2, 'Exif', enc('exif\0')),
    infe(3, 'mime', enc('xmp\0application/rdf+xml\0')),
  ]));
  // iloc v0: offset_size=4, length_size=4, base_offset_size=0.
  // Extent offsets are placeholders, patched below (positions recorded).
  const ilocPayload = concat([
    new Uint8Array([0x44, 0x00]), u16be(3),
    u16be(1), u16be(0), u16be(1), u32be(0), u32be(imageItem.byteLength),
    u16be(2), u16be(0), u16be(1), u32be(0), u32be(exifItem.byteLength),
    u16be(3), u16be(0), u16be(1), u32be(0), u32be(xmpItem.byteLength),
  ]);
  const iloc = fullBox('iloc', 0, ilocPayload);
  const hdlr = fullBox('hdlr', 0, concat([u32be(0), enc('pict'), new Uint8Array(12), enc('PictureHandler\0')]));
  const ispe = fullBox('ispe', 0, concat([u32be(4032), u32be(3024)]));
  const colr = box('colr', concat([enc('prof'), buildIccProfile()]));
  const irot = box('irot', new Uint8Array([0x03])); // 270deg, kept by scrubber
  const ipco = box('ipco', concat([ispe, colr, irot]));
  const iprp = box('iprp', ipco);
  const meta = fullBox('meta', 0, concat([hdlr, iinf, iloc, iprp]));

  const ftyp = box('ftyp', concat([enc(major), u32be(0), ...compat.map(enc)]));
  const mdatHeader = 8;
  const mdat = box('mdat', concat([imageItem, exifItem, xmpItem]));
  // ©xyz: u16 length + u16 language + text; ©day plain text.
  const xyzText = enc('+37.7750-122.4190/');
  const xyz = box('©xyz', concat([u16be(xyzText.byteLength), u16be(0x55c4), xyzText]));
  const day = box('©day', enc('2026-12-21T05:00:00Z'));
  const udta = box('udta', concat([xyz, day]));

  const file = concat([ftyp, meta, mdat, udta, enc('TRAILING-FAKE')]);
  // Patch iloc extent offsets: find iloc box, walk its fixed layout.
  const metaStart = ftyp.byteLength;
  const ilocStart = metaStart + 8 + 4 + hdlr.byteLength + iinf.byteLength;
  const dv = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const mdatPayload = metaStart + meta.byteLength + mdatHeader;
  const extentOffsets = [
    mdatPayload,
    mdatPayload + imageItem.byteLength,
    mdatPayload + imageItem.byteLength + exifItem.byteLength,
  ];
  // iloc payload: fullbox(4) sizes(2) count(2), each item: id2 dref2 extcount2 offset4 len4
  const itemsStart = ilocStart + 8 + 4 + 2 + 2;
  extentOffsets.forEach((off, i) => dv.setUint32(itemsStart + i * 14 + 6, off, false));
  return file;
}

export function syntheticHeic(): Uint8Array {
  return syntheticIsobmff('heic', ['heic', 'mif1'], 'hvc1', 'FAKE-HEVC-IMAGE-BYTES');
}

/** Same container, AV1 brands/item: must audit and export as AVIF. */
export function syntheticAvif(): Uint8Array {
  return syntheticIsobmff('avif', ['avif', 'mif1', 'miaf'], 'av01', 'FAKE-AV01-IMAGE-BYTES');
}

/** PNG carrying a Stable Diffusion "parameters" text chunk. */
export function syntheticPngAi(): Uint8Array {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, 1, false); dv.setUint32(4, 1, false);
  ihdr[8] = 8; ihdr[9] = 2;
  const params = 'a lighthouse at dawn, fake prompt\n'
    + 'Negative prompt: blurry\n'
    + 'Steps: 20, Sampler: Euler a, CFG scale: 7, Seed: 424242, Size: 512x512, Model: fake-model-v1';
  return concat([
    PNG_SIG,
    pngChunk('IHDR', ihdr),
    pngChunk('tEXt', enc(`parameters\0${params}`)),
    pngChunk('tEXt', enc('Author\0Fake Author')),
    pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01])),
    pngChunk('IEND', new Uint8Array(0)),
  ]);
}

/** PNG carrying a C2PA manifest store in a caBX chunk (fake JUMBF). */
export function syntheticPngC2pa(): Uint8Array {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, 1, false); dv.setUint32(4, 1, false);
  ihdr[8] = 8; ihdr[9] = 2;
  const manifest = buildJumbfManifest();
  return concat([
    PNG_SIG,
    pngChunk('IHDR', ihdr),
    pngChunk('caBX', manifest),
    pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01])),
    pngChunk('IEND', new Uint8Array(0)),
  ]);
}

/** JPEG carrying a C2PA manifest in APP11 (JUMBF) plus a COM comment. */
export function syntheticJpegC2pa(): Uint8Array {
  const jumbf = concat([enc('JP'), buildJumbfManifest('FakeEditor/2.0')]);
  const sof = new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
  const sosHeader = new Uint8Array([1, 1, 0, 0, 63, 0]);
  const scan = new Uint8Array([0x00, 0x3f, 0xff, 0x00, 0x7f]);
  return concat([
    new Uint8Array([0xff, 0xd8]),
    jpegSeg(0xe0, enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0')),
    jpegSeg(0xeb, jumbf),
    jpegSeg(0xfe, enc('a private comment')),
    jpegSeg(0xc0, sof),
    jpegSeg(0xda, sosHeader), scan,
    new Uint8Array([0xff, 0xd9]),
  ]);
}

// ---- GIF -------------------------------------------------------------------

/** Split a payload into GIF sub-blocks (<=255 bytes each) + terminator. */
export function gifSubBlocks(data: Uint8Array): Uint8Array {
  const parts: Uint8Array[] = [];
  for (let o = 0; o < data.byteLength; o += 255) {
    const chunk = data.subarray(o, o + 255);
    parts.push(new Uint8Array([chunk.byteLength]), chunk);
  }
  parts.push(new Uint8Array([0]));
  return concat(parts);
}
export const gifExtension = (label: number, payload: Uint8Array): Uint8Array =>
  concat([new Uint8Array([0x21, label]), gifSubBlocks(payload)]);
export const gifAppExtension = (
  appId: string, auth: string, payload: Uint8Array,
): Uint8Array => concat([
  new Uint8Array([0x21, 0xff, 11]), enc(appId.padEnd(8, ' ').slice(0, 8)),
  enc(auth.padEnd(3, ' ').slice(0, 3)), gifSubBlocks(payload),
]);

/**
 * 1x1 GIF89a carrying the usual hiding spots: a comment, XMP with fake
 * GPS in an application extension, a valid ICC profile, an unknown
 * application extension, a NETSCAPE loop block (rendering, kept) and
 * trailing junk after the trailer.
 */
export function syntheticGif(): Uint8Array {
  const header = concat([
    enc('GIF89a'),
    new Uint8Array([1, 0, 1, 0, 0x80, 0, 0]), // 1x1, GCT flag, 2 colours
    new Uint8Array([0, 0, 0, 255, 255, 255]), // global colour table
  ]);
  const xmp = enc('<x:xmpmeta><rdf:Description '
    + 'exif:GPSLatitude="37,46.500N" exif:GPSLongitude="122,25.167W" '
    + 'xmp:CreatorTool="FakeEditor"/></x:xmpmeta>');
  return concat([
    header,
    gifAppExtension('NETSCAPE', '2.0', new Uint8Array([1, 0, 0])),
    gifExtension(0xfe, enc('taken at the fake place, do not share')),
    gifAppExtension('XMP Data', 'XMP', xmp),
    gifAppExtension('ICCRGBG1', '012', buildIccProfile()),
    gifAppExtension('FAKEAPP!', '1.0', enc('secret stash')),
    // graphic control: disposal/delay/transparency, canonical form
    new Uint8Array([0x21, 0xf9, 4, 0x01, 10, 0, 0, 0]),
    // image descriptor 1x1 + LZW min code 2 + one sub-block
    new Uint8Array([0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0]),
    new Uint8Array([0x3b]),
    enc('TAIL'),
  ]);
}

// ---- TIFF ------------------------------------------------------------------

export interface TiffFixtureEntry { tag: number; type: number; value: Uint8Array }
export interface TiffFixturePage {
  entries: TiffFixtureEntry[];
  /** Strip payloads; StripOffsets/StripByteCounts are generated. */
  strips?: Uint8Array[];
  /** Tile payloads; TileOffsets/TileByteCounts are generated
   *  (TileWidth/TileLength entries are the caller's job). */
  tiles?: Uint8Array[];
  /** Sub-IFDs (Exif/GPS/...): pointer entry is generated. */
  subIfds?: Array<{ pointerTag: number; entries: TiffFixtureEntry[] }>;
}
const FIXTURE_TYPE_SIZE: Record<number, number> = {
  1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8,
};

/**
 * Assemble a classic TIFF from raw entry values, computing every
 * offset. Exists so tests can build variants (thumbnail pages,
 * unknown tags, big-endian, junk gaps) without hand-patching offsets.
 * `prefixJunk` is inserted between header and first IFD: bytes no
 * structure explains, i.e. an unaccounted stash.
 */
export function assembleTiff(
  pages: TiffFixturePage[],
  opts: { bigEndian?: boolean; prefixJunk?: Uint8Array } = {},
): Uint8Array {
  const le = !opts.bigEndian;
  const align = (n: number): number => n + (n % 2);
  interface OutEntry { tag: number; type: number; count: number; value: Uint8Array }
  const toOut = (e: TiffFixtureEntry): OutEntry => ({
    tag: e.tag, type: e.type,
    count: e.value.byteLength / (FIXTURE_TYPE_SIZE[e.type] ?? 1),
    value: e.value,
  });
  const longArray = (nums: number[]): Uint8Array => {
    const out = new Uint8Array(nums.length * 4);
    const dv = new DataView(out.buffer);
    nums.forEach((n, k) => dv.setUint32(k * 4, n, le));
    return out;
  };

  // Layout pass: header (+junk), then per page IFD, external values,
  // sub-IFD blocks, strip blobs. Pointer/offset values are patched
  // once positions are known, so reserve their entries up front.
  let cursor = 8 + (opts.prefixJunk?.byteLength ?? 0);
  const pagePlans = pages.map((page) => {
    const entries: OutEntry[] = page.entries.map(toOut);
    const strips = page.strips ?? [];
    if (strips.length > 0) {
      entries.push({ tag: 273, type: 4, count: strips.length,
        value: new Uint8Array(strips.length * 4) });
      entries.push({ tag: 279, type: 4, count: strips.length,
        value: longArray(strips.map((s) => s.byteLength)) });
    }
    const tiles = page.tiles ?? [];
    if (tiles.length > 0) {
      entries.push({ tag: 324, type: 4, count: tiles.length,
        value: new Uint8Array(tiles.length * 4) });
      entries.push({ tag: 325, type: 4, count: tiles.length,
        value: longArray(tiles.map((s) => s.byteLength)) });
    }
    for (const sub of page.subIfds ?? []) {
      entries.push({ tag: sub.pointerTag, type: 4, count: 1,
        value: new Uint8Array(4) });
    }
    entries.sort((a, c) => a.tag - c.tag);
    const ifdOffset = cursor;
    cursor += 2 + entries.length * 12 + 4;
    const valueOffsets = entries.map((e) => {
      if (e.value.byteLength <= 4) return -1;
      const at = cursor;
      cursor = align(cursor + e.value.byteLength);
      return at;
    });
    const subPlans = (page.subIfds ?? []).map((sub) => {
      const subEntries = sub.entries.map(toOut).sort((a, c) => a.tag - c.tag);
      const subIfdOffset = cursor;
      cursor += 2 + subEntries.length * 12 + 4;
      const subValueOffsets = subEntries.map((e) => {
        if (e.value.byteLength <= 4) return -1;
        const at = cursor;
        cursor = align(cursor + e.value.byteLength);
        return at;
      });
      return { pointerTag: sub.pointerTag, entries: subEntries,
        ifdOffset: subIfdOffset, valueOffsets: subValueOffsets };
    });
    const stripOffsets = strips.map((s) => {
      const at = cursor;
      cursor = align(cursor + s.byteLength);
      return at;
    });
    const tileOffsets = tiles.map((s) => {
      const at = cursor;
      cursor = align(cursor + s.byteLength);
      return at;
    });
    // Patch generated offset/pointer values now positions are known.
    for (const e of entries) {
      if (e.tag === 273) e.value = longArray(stripOffsets);
      if (e.tag === 324) e.value = longArray(tileOffsets);
      const sub = subPlans.find((s) => s.pointerTag === e.tag);
      if (sub) e.value = longArray([sub.ifdOffset]);
    }
    return { entries, ifdOffset, valueOffsets, subPlans, strips, stripOffsets, tiles, tileOffsets };
  });

  const out = new Uint8Array(cursor);
  const dv = new DataView(out.buffer);
  out.set(le ? [0x49, 0x49] : [0x4d, 0x4d], 0);
  dv.setUint16(2, 42, le);
  dv.setUint32(4, pagePlans[0]?.ifdOffset ?? 0, le);
  if (opts.prefixJunk) out.set(opts.prefixJunk, 8);
  const writeIfd = (
    entries: OutEntry[], ifdOffset: number, valueOffsets: number[], next: number,
  ): void => {
    dv.setUint16(ifdOffset, entries.length, le);
    entries.forEach((e, k) => {
      const at = ifdOffset + 2 + k * 12;
      dv.setUint16(at, e.tag, le);
      dv.setUint16(at + 2, e.type, le);
      dv.setUint32(at + 4, e.count, le);
      if (e.value.byteLength <= 4) out.set(e.value, at + 8);
      else {
        dv.setUint32(at + 8, valueOffsets[k]!, le);
        out.set(e.value, valueOffsets[k]!);
      }
    });
    dv.setUint32(ifdOffset + 2 + entries.length * 12, next, le);
  };
  pagePlans.forEach((plan, pi) => {
    const next = pi + 1 < pagePlans.length ? pagePlans[pi + 1]!.ifdOffset : 0;
    writeIfd(plan.entries, plan.ifdOffset, plan.valueOffsets, next);
    for (const sub of plan.subPlans) {
      writeIfd(sub.entries, sub.ifdOffset, sub.valueOffsets, 0);
    }
    plan.strips.forEach((s, k) => out.set(s, plan.stripOffsets[k]!));
    plan.tiles.forEach((s, k) => out.set(s, plan.tileOffsets[k]!));
  });
  return out;
}

const tiffAscii = (s: string): Uint8Array => enc(`${s}\0`);
const tiffShorts = (nums: number[], le = true): Uint8Array => {
  const out = new Uint8Array(nums.length * 2);
  const dv = new DataView(out.buffer);
  nums.forEach((n, k) => dv.setUint16(k * 2, n, le));
  return out;
};
const tiffLong = (n: number, le = true): Uint8Array => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, le);
  return out;
};
const tiffRationals = (pairs: Array<[number, number]>, le = true): Uint8Array => {
  const out = new Uint8Array(pairs.length * 8);
  const dv = new DataView(out.buffer);
  pairs.forEach(([num, den], k) => {
    dv.setUint32(k * 8, num, le);
    dv.setUint32(k * 8 + 4, den, le);
  });
  return out;
};

/**
 * 2x2 RGB TIFF carrying make/model/software/dates/artist, an ICC
 * profile, an XMP packet, Exif serial + GPS sub-IFDs (fake coords,
 * same as the other fixtures) and one unknown tag.
 */
export function syntheticTiff(): Uint8Array {
  const strip = new Uint8Array([
    255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0,
  ]); // 2x2 RGB
  return assembleTiff([{
    strips: [strip],
    entries: [
      { tag: 256, type: 4, value: tiffLong(2) },
      { tag: 257, type: 4, value: tiffLong(2) },
      { tag: 258, type: 3, value: tiffShorts([8, 8, 8]) },
      { tag: 259, type: 3, value: tiffShorts([1]) },
      { tag: 262, type: 3, value: tiffShorts([2]) },
      { tag: 271, type: 2, value: tiffAscii('FakeCam') },
      { tag: 272, type: 2, value: tiffAscii('FakePhone X1') },
      { tag: 274, type: 3, value: tiffShorts([1]) },
      { tag: 277, type: 3, value: tiffShorts([3]) },
      { tag: 278, type: 4, value: tiffLong(2) },
      { tag: 282, type: 5, value: tiffRationals([[72, 1]]) },
      { tag: 284, type: 3, value: tiffShorts([1]) },
      { tag: 296, type: 3, value: tiffShorts([2]) },
      { tag: 305, type: 2, value: tiffAscii('FakeOS 1.0') },
      { tag: 306, type: 2, value: tiffAscii('2026:12:21 05:00:00') },
      { tag: 315, type: 2, value: tiffAscii('Fake Artist') },
      { tag: 700, type: 1, value: enc('<x:xmpmeta><rdf:Description '
        + 'xmp:CreatorTool="FakeEditor"/></x:xmpmeta>') },
      { tag: 34675, type: 7, value: buildIccProfile() },
      { tag: 65000, type: 2, value: tiffAscii('unknown stash') },
    ],
    subIfds: [
      { pointerTag: 34665, entries: [
        { tag: 0x9003, type: 2, value: tiffAscii('2026:12:21 05:00:00') },
        { tag: 0xa431, type: 2, value: tiffAscii('FAKE-SERIAL-123') },
      ] },
      { pointerTag: 34853, entries: [
        { tag: 1, type: 2, value: tiffAscii('N') },
        { tag: 2, type: 5, value: tiffRationals([[37, 1], [46, 1], [30, 1]]) },
        { tag: 3, type: 2, value: tiffAscii('W') },
        { tag: 4, type: 5, value: tiffRationals([[122, 1], [25, 1], [10, 1]]) },
      ] },
    ],
  }]);
}

/** RTF carrying the usual diary: author/company/dates/generator/
 *  rsids + a fake token in the comment field. Body is innocent. */
export function syntheticRtf(): Uint8Array {
  return enc(
    '{\\rtf1\\ansi{\\*\\generator FakeWord 16.0}'
    + '{\\info{\\title my diary}{\\author Fake Author}'
    + '{\\company Fake Inc}{\\operator Fake Author}'
    + `{\\comment note to self, token is ghp_${'x'.repeat(36)}}`
    + '{\\creatim\\yr2026\\mo12\\dy22\\hr5\\min0}{\\edmins42}}'
    + '{\\*\\rsidtbl \\rsid123 \\rsid456}'
    + '\\f0\\fs24 hello world, this part is just the document.\\par}');
}

export interface DemoSample {
  id: string;
  /** filename shown in the report, like a real drop would have */
  name: string;
  /** button label: what leak this one shows off */
  label: string;
  build: () => Uint8Array;
}

/** One-click demo gallery. Every sample is built in the tab from
 *  fake data (fake gps, fake token, fake author), nothing is
 *  fetched and nothing is uploaded. ?demo=<id> deep-links one,
 *  ?demo=all runs the whole set as a batch. */
export const DEMO_SAMPLES: DemoSample[] = [
  { id: 'photo', name: 'fake-photo.jpg', label: 'photo: gps + token in comment', build: syntheticSample },
  { id: 'ai', name: 'fake-ai.png', label: 'ai png: prompt + seed + author', build: syntheticPngAi },
  { id: 'c2pa', name: 'fake-c2pa.jpg', label: 'c2pa jpeg: provenance + comment', build: syntheticJpegC2pa },
  { id: 'gif', name: 'fake.gif', label: 'gif: gps hiding in xmp', build: syntheticGif },
  { id: 'rtf', name: 'fake-doc.rtf', label: 'rtf: author/company/token/rsid', build: syntheticRtf },
  { id: 'docx', name: 'fake-doc.docx', label: 'docx: author/comments/template/token', build: syntheticDocx },
];

/** DOCX carrying the whole diary: core/app/custom props,
 *  comments with a fake token, attached template path,
 *  rsids, revision author, customXml, embedded object,
 *  thumbnail. Body text is innocent. Store-only zip built
 *  in the tab, same as everything else here. */
export function syntheticDocx(): Uint8Array {
  const x = (s: string): Uint8Array => enc(s);
  return makeZip([
    { name: '[Content_Types].xml', data: x(
      '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
      + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
      + '<Default Extension="xml" ContentType="application/xml"/>'
      + '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
      + '<Override PartName="/word/comments.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.comments+xml"/>'
      + '<Override PartName="/customXml/item1.xml" ContentType="application/xml"/>'
      + '</Types>') },
    { name: '_rels/.rels', data: x(
      '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
      + '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
      + '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>'
      + '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/thumbnail" Target="docProps/thumbnail.jpeg"/>'
      + '</Relationships>') },
    { name: 'word/document.xml', data: x(
      '<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>'
      + '<w:p w:rsidR="00AB12CD"><w:r><w:t>hello world, this part is just the document.</w:t></w:r>'
      + '<w:commentRangeStart w:id="0"/><w:r><w:t>commented bit</w:t></w:r><w:commentRangeEnd w:id="0"/>'
      + '<w:r><w:commentReference w:id="0"/></w:r></w:p>'
      + '<w:p><w:ins w:id="1" w:author="Fake Author" w:date="2026-12-22T05:00:00Z"><w:r><w:t>inserted later</w:t></w:r></w:ins></w:p>'
      + '</w:body></w:document>') },
    { name: 'word/_rels/document.xml.rels', data: x(
      '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/comments" Target="comments.xml"/>'
      + '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/customXml" Target="../customXml/item1.xml"/>'
      + '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/oleObject" Target="embeddings/oleObject1.bin"/>'
      + '</Relationships>') },
    { name: 'word/comments.xml', data: x(
      '<?xml version="1.0"?><w:comments xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
      + `<w:comment w:id="0" w:author="Fake Author" w:date="2026-12-22T05:00:00Z" w:initials="FA">`
      + `<w:p><w:r><w:t>note to self, token is ghp_${'x'.repeat(36)} dont share</w:t></w:r></w:p></w:comment></w:comments>`) },
    { name: 'word/settings.xml', data: x(
      '<?xml version="1.0"?><w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"'
      + ' xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
      + '<w:attachedTemplate r:id="rId1"/><w:rsids><w:rsid w:val="00AB12CD"/></w:rsids>'
      + '<w:docVars><w:docVar w:name="Project" w:val="secret-project"/></w:docVars></w:settings>') },
    { name: 'word/_rels/settings.xml.rels', data: x(
      '<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
      + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/attachedTemplate"'
      + ' Target="file:///C:/Users/fake/Documents/Normal.dotm" TargetMode="External"/></Relationships>') },
    { name: 'docProps/core.xml', data: x(
      '<?xml version="1.0"?><cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
      + ' xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/">'
      + '<dc:title>my diary</dc:title><dc:creator>Fake Author</dc:creator>'
      + '<cp:lastModifiedBy>Fake Author</cp:lastModifiedBy><cp:revision>7</cp:revision>'
      + '<dcterms:created>2026-12-20T05:00:00Z</dcterms:created>'
      + '<dcterms:modified>2026-12-22T05:00:00Z</dcterms:modified></cp:coreProperties>') },
    { name: 'docProps/app.xml', data: x(
      '<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">'
      + '<Template>Normal.dotm</Template><TotalTime>42</TotalTime><Words>12</Words>'
      + '<Application>FakeWord</Application><Company>Fake Inc</Company><Manager>Fake Boss</Manager></Properties>') },
    { name: 'docProps/custom.xml', data: x(
      '<?xml version="1.0"?><Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"'
      + ' xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes">'
      + '<property name="Client"><vt:lpwstr>Fake Client Ltd</vt:lpwstr></property></Properties>') },
    { name: 'customXml/item1.xml', data: x('<root><secret>custom xml stash</secret></root>') },
    { name: 'word/embeddings/oleObject1.bin', data: x('FAKE-OLE-OBJECT') },
    { name: 'docProps/thumbnail.jpeg', data: x('FAKE-THUMBNAIL') },
  ]);
}
