import { crc32, PNG_SIG } from '../audit/formats/png.js';
import { VP8X_FLAG } from '../audit/formats/webp.js';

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
