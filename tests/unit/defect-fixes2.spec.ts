import { describe, it, expect } from 'vitest';
import { audit, parseMedia } from '../../src/audit/index.js';
import { parseExif } from '../../src/audit/exif.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import { buildTiffExif } from '../../src/fixtures/synthetic.js';
import { MAX_SEGMENTS, MAX_FINDINGS, MAX_TAGS } from '../../src/types.js';

// Regression tests for the second adversarial audit: resource exhaustion
// via segment floods, inter-scan / nested / fixed-form-tail carriers.

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);

async function scrubAndReaudit(bytes: Uint8Array) {
  const before = await audit(bytes);
  if (!before.ok) throw new Error(before.error.message);
  const scrubbed = sanitizeLossless(bytes);
  if (!scrubbed.ok) throw new Error(scrubbed.error.message);
  const v = await verify(before.value, scrubbed.value.bytes);
  if (!v.ok) throw new Error(v.error.message);
  return { before: before.value, scrubbed: scrubbed.value, verify: v.value };
}

const jpegSeg = (marker: number, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff; out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
};
const sof = (): Uint8Array => jpegSeg(0xc0, new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
const sos = (scan: Uint8Array): Uint8Array =>
  concat([jpegSeg(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])), scan]);

describe('resource exhaustion caps', () => {
  it('empty COM flood coalesces; findings/tags/JSON stay bounded', async () => {
    const com = jpegSeg(0xfe, new Uint8Array(0));
    const parts: Uint8Array[] = [new Uint8Array([0xff, 0xd8]), sof()];
    for (let k = 0; k < 262_144; k++) parts.push(com);
    parts.push(sos(new Uint8Array([0x00, 0xff, 0xd9])));
    const bytes = concat(parts);
    const { before, scrubbed } = await scrubAndReaudit(bytes);
    expect(before.structural_segments.length).toBeLessThanOrEqual(MAX_SEGMENTS);
    expect(before.findings.length).toBeLessThanOrEqual(MAX_FINDINGS);
    expect(before.tags.length).toBeLessThanOrEqual(MAX_TAGS + 1);
    expect(JSON.stringify(before).length).toBeLessThan(1_000_000);
    expect(scrubbed.bytes.byteLength).toBeLessThan(1024);
  });

  it('empty tEXt flood coalesces in PNG', async () => {
    const ihdr = new Uint8Array(13);
    const dv = new DataView(ihdr.buffer);
    dv.setUint32(0, 1, false); dv.setUint32(4, 1, false); ihdr[8] = 8; ihdr[9] = 2;
    const text = pngChunk('tEXt', enc('k\0v'));
    const parts: Uint8Array[] = [PNG_SIG, pngChunk('IHDR', ihdr)];
    for (let k = 0; k < 100_000; k++) parts.push(text);
    parts.push(pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1])));
    parts.push(pngChunk('IEND', new Uint8Array(0)));
    const p = parseMedia(concat(parts));
    if (!p.ok) throw new Error(p.error.message);
    expect(p.value.segments.length).toBeLessThanOrEqual(MAX_SEGMENTS);
    expect(p.value.findings.length).toBeLessThanOrEqual(MAX_FINDINGS);
    expect(p.value.tags.length).toBeLessThanOrEqual(MAX_TAGS + 1);
  });

  it('unknown WebP chunk flood coalesces', () => {
    const chunk = riffChunk('abcd', new Uint8Array(0));
    const body = concat([enc('WEBP'), riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0])),
      ...Array.from({ length: 100_000 }, () => chunk)]);
    const header = new Uint8Array(8);
    header.set(enc('RIFF'));
    new DataView(header.buffer).setUint32(4, body.byteLength, true);
    const p = parseMedia(concat([header, body]));
    if (!p.ok) throw new Error(p.error.message);
    expect(p.value.segments.length).toBeLessThanOrEqual(MAX_SEGMENTS);
    expect(p.value.findings.length).toBeLessThanOrEqual(MAX_FINDINGS);
  });
});

describe('jpeg round 2', () => {
  it('progressive inter-scan APP1/COM are reported and removed', async () => {
    const exif = concat([enc('Exif\0\0'), buildTiffExif()]);
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]), sof(),
      sos(new Uint8Array([0x11, 0xff, 0x00, 0x22])),       // scan 1
      jpegSeg(0xe1, exif),                                  // between scans
      jpegSeg(0xfe, enc('SECRET-COM')),
      sos(new Uint8Array([0x33, 0xff, 0xd0, 0x44])),       // scan 2 + RST0
      new Uint8Array([0xff, 0xd9]),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.ruleId)).toContain('META-GPS-001');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-COM');
    expect(latin1(scrubbed.bytes)).not.toContain('FakeCam');
    expect(v.post_scrub_residual_score).toBe(0);
    expect(v.integrity_verified).toBe(true);
  });

  it('unknown marker segments are reported and removed', async () => {
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]), sof(),
      jpegSeg(0xf0, enc('SECRET-JPG0')),
      jpegSeg(0x02, enc('SECRET-RES')),
      sos(new Uint8Array([0x00, 0xff, 0xd9])),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('UnknownMarkerFFF0');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('oversized DQT/DHT/SOF/SOS headers are rebuilt canonical', async () => {
    const dqt = concat([new Uint8Array([0]), new Uint8Array(64).fill(1), enc('SECRET-DQT')]);
    const dht = concat([new Uint8Array([0]), new Uint8Array(16), enc('SECRET-DHT')]);
    const badSof = concat([new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]), enc('SECRET-SOF')]);
    const badSosHeader = concat([new Uint8Array([1, 1, 0, 0, 63, 0]), enc('SECRET-SOS')]);
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]),
      jpegSeg(0xdb, dqt), jpegSeg(0xc4, dht), jpegSeg(0xc0, badSof),
      jpegSeg(0xda, badSosHeader), new Uint8Array([0x00, 0xff, 0xd9]),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.residual_score).toBeGreaterThan(0);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('malformed EXIF still produces a finding', async () => {
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]), sof(),
      jpegSeg(0xe1, enc('Exif\0\0SECRET-NOT-TIFF')),
      sos(new Uint8Array([0x00, 0xff, 0xd9])),
    ]);
    const { before, scrubbed } = await scrubAndReaudit(bytes);
    expect(before.residual_score).toBeGreaterThan(0);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
  });
});

const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const ihdrChunk = (colourType: number): Uint8Array => {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, 1, false); dv.setUint32(4, 1, false); ihdr[8] = 8; ihdr[9] = colourType;
  return pngChunk('IHDR', ihdr);
};
const idat = (): Uint8Array =>
  pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1]));

describe('png round 2', () => {
  it('oversized IHDR/PLTE/IEND tails are reported and rebuilt canonical', async () => {
    const ihdr = new Uint8Array(13);
    const dv = new DataView(ihdr.buffer);
    dv.setUint32(0, 1, false); dv.setUint32(4, 1, false); ihdr[8] = 8; ihdr[9] = 3;
    const bytes = concat([
      PNG_SIG,
      pngChunk('IHDR', concat([ihdr, enc('SECRET-IHDR')])),
      pngChunk('PLTE', concat([new Uint8Array(768), enc('SECRET-PLTE')])),
      // Palette 1x1 IDAT (2 raw bytes); the shared RGB idat() decodes
      // to 4 and now correctly flags as IDAT size mismatch.
      pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0, 0, 0, 2, 0, 1])),
      pngChunk('IEND', enc('SECRET-IEND')),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.residual_score).toBeGreaterThan(0);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
    expect(v.integrity_verified).toBe(true);
  });

  it('tRNS length is checked against colour type; short fdAT dropped', async () => {
    const bytes = concat([
      PNG_SIG, ihdrChunk(2), // truecolour: tRNS must be exactly 6
      pngChunk('tRNS', enc('SECRET-TRNS-256-BYTES')),
      pngChunk('fdAT', enc('AB')), // shorter than the u32 sequence number
      idat(), pngChunk('IEND', new Uint8Array(0)),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.residual_score).toBeGreaterThan(0);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });
});

const riffChunk = (type: string, data: Uint8Array): Uint8Array => {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  out.set(enc(type), 0);
  new DataView(out.buffer).setUint32(4, data.byteLength, true);
  out.set(data, 8);
  return out;
};
const webpFile = (chunks: Uint8Array[]): Uint8Array => {
  const body = concat([enc('WEBP'), ...chunks]);
  const header = new Uint8Array(8);
  header.set(enc('RIFF'));
  new DataView(header.buffer).setUint32(4, body.byteLength, true);
  return concat([header, body]);
};
const vp8l = (): Uint8Array => riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]));

describe('webp round 2', () => {
  it('ANMF sub-chunk EXIF/unknown are reported and removed, frame kept', async () => {
    const frameHeader = new Uint8Array(16);
    const anmf = riffChunk('ANMF', concat([
      frameHeader,
      riffChunk('EXIF', buildTiffExif()),
      riffChunk('abcd', enc('SECRET-SUB')),
      riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0])),
    ]));
    const vp8x = new Uint8Array(10); vp8x[0] = 0x02; // animation flag
    const bytes = webpFile([riffChunk('VP8X', vp8x), riffChunk('ANIM', new Uint8Array(6)), anmf]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.ruleId)).toContain('META-GPS-001');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-SUB');
    expect(latin1(scrubbed.bytes)).not.toContain('FakeCam');
    expect(latin1(scrubbed.bytes)).toContain('ANMF');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('oversized VP8X/ANIM tails are reported and rebuilt canonical', async () => {
    const vp8x = concat([new Uint8Array(10), enc('SECRET-VP8X')]);
    const anim = concat([new Uint8Array(6), enc('SECRET-ANIM')]);
    const bytes = webpFile([riffChunk('VP8X', vp8x), riffChunk('ANIM', anim), vp8l()]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.residual_score).toBeGreaterThan(0);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });
});

describe('exif round 2', () => {
  it('SubIFDs are walked; implausible counts are reported, not skipped', () => {
    // IFD0: SubIFDs -> child IFD with BodySerialNumber; plus a tag with
    // count 2,000,000.
    const buf = new Uint8Array(8 + 2 + 2 * 12 + 4 + 2 + 12 + 4 + 16);
    const dv = new DataView(buf.buffer);
    buf.set(enc('II')); dv.setUint16(2, 42, true); dv.setUint32(4, 8, true);
    const entry = (base: number, idx: number, tag: number, type: number, count: number, value: number): void => {
      const e = base + 2 + idx * 12;
      dv.setUint16(e, tag, true); dv.setUint16(e + 2, type, true);
      dv.setUint32(e + 4, count, true); dv.setUint32(e + 8, value, true);
    };
    const childOff = 8 + 2 + 24 + 4;
    dv.setUint16(8, 2, true);
    entry(8, 0, 0x014a, 4, 1, childOff);          // SubIFDs
    entry(8, 1, 0x010f, 2, 2_000_000, 0);         // Make, implausible count
    dv.setUint32(8 + 2 + 24, 0, true);
    dv.setUint16(childOff, 1, true);
    const serialOff = childOff + 2 + 12 + 4;
    entry(childOff, 0, 0xa431, 2, 8, serialOff);  // BodySerialNumber
    dv.setUint32(childOff + 2 + 12, 0, true);
    buf.set(enc('SECRET1\0'), serialOff);
    const r = parseExif(buf, 0);
    const byKey = new Map(r.tags.map((t) => [t.key, t.value]));
    expect(byKey.get('BodySerialNumber')).toContain('SECRET1');
    expect(byKey.get('Make')).toMatch(/implausible count/);
  });

  it('tag and warning caps actually hold under branching IFDs', () => {
    // 500 IFDs chained via next pointers, each with 20 entries.
    const ifdSize = 2 + 20 * 12 + 4;
    const buf = new Uint8Array(8 + 500 * ifdSize);
    const dv = new DataView(buf.buffer);
    buf.set(enc('II')); dv.setUint16(2, 42, true); dv.setUint32(4, 8, true);
    for (let k = 0; k < 500; k++) {
      const base = 8 + k * ifdSize;
      dv.setUint16(base, 20, true);
      for (let e = 0; e < 20; e++) {
        const off = base + 2 + e * 12;
        dv.setUint16(off, 0x010f, true); dv.setUint16(off + 2, 2, true);
        dv.setUint32(off + 4, 2, true); dv.setUint32(off + 8, 0x4100, true);
      }
      dv.setUint32(base + 2 + 20 * 12, k < 499 ? base + ifdSize : 0, true);
    }
    const r = parseExif(buf, 0);
    expect(r.tags.length).toBeLessThanOrEqual(MAX_TAGS);
    expect(r.warnings.length).toBeLessThanOrEqual(129);
  });
});

// ---- HEIC round 2 ----------------------------------------------------------

const box = (type: string, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + payload.byteLength);
  new DataView(out.buffer).setUint32(0, out.byteLength, false);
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
const ftyp = (): Uint8Array => box('ftyp', concat([enc('heic'), u32be(0), enc('heic'), enc('mif1')]));
const hdlr = (): Uint8Array =>
  fullBox('hdlr', 0, concat([u32be(0), enc('pict'), new Uint8Array(12), enc('PictureHandler\0')]));

describe('heic round 2', () => {
  it('unknown boxes nested in meta/moov/ipco are reported and zeroed', async () => {
    const ispe = fullBox('ispe', 0, concat([u32be(10), u32be(10)]));
    const ipco = box('ipco', concat([ispe, box('zzzz', enc('SECRET-IPCO'))]));
    const meta = fullBox('meta', 0, concat([
      hdlr(), box('iprp', ipco), box('yyyy', enc('SECRET-META')),
    ]));
    const moov = box('moov', box('xxxx', enc('SECRET-MOOV')));
    const bytes = concat([ftyp(), meta, moov, box('mdat', enc('IMAGE'))]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    const keys = before.findings.map((f) => f.key);
    expect(keys).toContain('UnknownBoxzzzz');
    expect(keys).toContain('UnknownBoxyyyy');
    expect(keys).toContain('UnknownBoxxxxx');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('duplicate infe and duplicate iloc do not launder extents', async () => {
    const secret = enc('SECRET-EXIF-ITEM');
    const image = enc('FAKE-IMAGE');
    const infe = (id: number, type: string): Uint8Array =>
      fullBox('infe', 2, concat([u16be(id), u16be(0), enc(type), enc('\0')]));
    // Same ID declared Exif first, then hvc1: both must be honoured.
    const iinf = fullBox('iinf', 0, concat([u16be(2), infe(1, 'Exif'), infe(1, 'hvc1')]));
    const ilocEntry = (len: number): Uint8Array =>
      concat([u16be(1), u16be(0), u16be(1), u32be(0), u32be(len)]);
    const iloc1 = fullBox('iloc', 0, concat([new Uint8Array([0x44, 0]), u16be(1), ilocEntry(secret.byteLength)]));
    const iloc2 = fullBox('iloc', 0, concat([new Uint8Array([0x44, 0]), u16be(1), ilocEntry(image.byteLength)]));
    const meta = fullBox('meta', 0, concat([hdlr(), iinf, iloc1, iloc2]));
    const mdat = box('mdat', concat([secret, image]));
    const file = concat([ftyp(), meta, mdat]);
    const dv = new DataView(file.buffer, file.byteOffset, file.byteLength);
    const mdatPayload = ftyp().byteLength + meta.byteLength + 8;
    const iloc1Items = ftyp().byteLength + 8 + 4 + hdlr().byteLength + iinf.byteLength + 8 + 4 + 2 + 2;
    const iloc2Items = iloc1Items - 8 - 4 - 2 - 2 + iloc1.byteLength + 8 + 4 + 2 + 2;
    dv.setUint32(iloc1Items + 6, mdatPayload, false);
    dv.setUint32(iloc2Items + 6, mdatPayload + secret.byteLength, false);
    const { scrubbed } = await scrubAndReaudit(file);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-EXIF-ITEM');
  });

  it('construction_method=1 idat items are parsed, scrubbed, leftover zeroed', async () => {
    const secret = enc('SECRET-IDAT-TEXT');
    const infe = fullBox('infe', 2, concat([
      u16be(1), u16be(0), enc('mime'), enc('\0text/plain\0'),
    ]));
    const iinf = fullBox('iinf', 0, concat([u16be(1), infe]));
    // iloc v1: construction_method=1 (idat), offset 0 into idat payload.
    const iloc = fullBox('iloc', 1, concat([
      new Uint8Array([0x44, 0]), u16be(1),
      u16be(1), u16be(1), u16be(0), u16be(1), u32be(0), u32be(secret.byteLength),
    ]));
    const idat = box('idat', concat([secret, enc('SECRET-IDAT-LEFTOVER')]));
    const meta = fullBox('meta', 0, concat([hdlr(), iinf, iloc, idat]));
    const bytes = concat([ftyp(), meta, box('mdat', enc('IMAGE'))]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('MimeItem');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('content_type secret, infe/iloc tails, fixed-box tails are scrubbed', async () => {
    const infe = fullBox('infe', 2, concat([
      u16be(1), u16be(0), enc('mime'), enc('\0SECRET-CONTENT-TYPE\0'), enc('SECRET-INFE-TAIL'),
    ]));
    const iinf = fullBox('iinf', 0, concat([u16be(1), infe]));
    const iloc = fullBox('iloc', 0, concat([
      new Uint8Array([0x44, 0]), u16be(0), enc('SECRET-ILOC-TAIL'),
    ]));
    const ispe = fullBox('ispe', 0, concat([u32be(10), u32be(10), enc('SECRET-ISPE')]));
    const colr = box('colr', concat([enc('nclx'), u16be(9), u16be(16), u16be(9),
      new Uint8Array([0x80]), enc('SECRET-COLR')]));
    const meta = fullBox('meta', 0, concat([
      hdlr(), iinf, iloc, box('iprp', box('ipco', concat([ispe, colr]))),
    ]));
    const bytes = concat([ftyp(), meta, box('mdat', enc('IMAGE'))]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('ContentType');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('size-0 mdat trailing bytes past last extent are truncated', async () => {
    const image = enc('FAKE-IMAGE-BYTES');
    const infe = fullBox('infe', 2, concat([u16be(1), u16be(0), enc('hvc1'), enc('\0')]));
    const iinf = fullBox('iinf', 0, concat([u16be(1), infe]));
    const iloc = fullBox('iloc', 0, concat([
      new Uint8Array([0x44, 0]), u16be(1),
      u16be(1), u16be(0), u16be(1), u32be(0), u32be(image.byteLength),
    ]));
    const meta = fullBox('meta', 0, concat([hdlr(), iinf, iloc]));
    const mdatHeader = new Uint8Array(8);
    mdatHeader.set(enc('mdat'), 4); // size field 0 = extends to EOF
    const file = concat([ftyp(), meta, mdatHeader, image, enc('SECRET-TRAILING')]);
    const dv = new DataView(file.buffer, file.byteOffset, file.byteLength);
    const itemsStart = ftyp().byteLength + 8 + 4 + hdlr().byteLength + iinf.byteLength + 8 + 4 + 2 + 2;
    dv.setUint32(itemsStart + 6, ftyp().byteLength + meta.byteLength + 8, false);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(file);
    expect(before.findings.map((f) => f.ruleId)).toContain('META-TRAIL-008');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-TRAILING');
    expect(latin1(scrubbed.bytes)).toContain('FAKE-IMAGE-BYTES');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('grid item excess past the fixed header is zeroed, header kept', async () => {
    const grid = concat([new Uint8Array([0, 0, 1, 1]), u16be(10), u16be(10), enc('SECRET-GRID')]);
    const infe = fullBox('infe', 2, concat([u16be(1), u16be(0), enc('grid'), enc('\0')]));
    const iinf = fullBox('iinf', 0, concat([u16be(1), infe]));
    const iloc = fullBox('iloc', 0, concat([
      new Uint8Array([0x44, 0]), u16be(1),
      u16be(1), u16be(0), u16be(1), u32be(0), u32be(grid.byteLength),
    ]));
    const meta = fullBox('meta', 0, concat([hdlr(), iinf, iloc]));
    const file = concat([ftyp(), meta, box('mdat', grid)]);
    const dv = new DataView(file.buffer, file.byteOffset, file.byteLength);
    const itemsStart = ftyp().byteLength + 8 + 4 + hdlr().byteLength + iinf.byteLength + 8 + 4 + 2 + 2;
    dv.setUint32(itemsStart + 6, ftyp().byteLength + meta.byteLength + 8, false);
    const { scrubbed, verify: v } = await scrubAndReaudit(file);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-GRID');
    expect(v.post_scrub_residual_score).toBe(0);
  });
});

describe('heic depth limit', () => {
  it('container nested past depth cap is reported and zeroed', async () => {
    let inner = box('zzzz', enc('SECRET-DEEP'));
    for (let k = 0; k < 12; k++) inner = box('moov', inner);
    const bytes = concat([ftyp(), inner, box('mdat', enc('IMAGE'))]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.residual_score).toBeGreaterThan(0);
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-DEEP');
    expect(v.post_scrub_residual_score).toBe(0);
  });
});
