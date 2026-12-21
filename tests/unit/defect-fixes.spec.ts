import { describe, it, expect } from 'vitest';
import { audit, parseMedia } from '../../src/audit/index.js';
import { classifyTags } from '../../src/audit/classifier.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import { syntheticHeic, syntheticJpeg } from '../../src/fixtures/synthetic.js';
import { renderShareCardSvg } from '../../src/report/card.js';
import { renderHtmlReport } from '../../src/report/html.js';

// Regression tests for the 2026-12-21 defect audit: carriers that used to
// survive Mode A while the re-audit reported 0.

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
const jpegTail = (): Uint8Array => concat([
  jpegSeg(0xc0, new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0])),
  jpegSeg(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])),
  new Uint8Array([0x00, 0x3f, 0xff, 0x00, 0x7f, 0xff, 0xd9]),
]);

describe('jpeg carriers', () => {
  it('JFIF APP0 thumbnail is reported and removed', async () => {
    // JFIF header claiming a 2x1 thumbnail, pixels spell SECRET-ish bytes.
    const jfif = concat([
      enc('JFIF\0\x01\x01\0\0\x01\0\x01'), new Uint8Array([2, 1]),
      enc('SECRET'), // 2*1*3 thumbnail bytes
    ]);
    const bytes = concat([new Uint8Array([0xff, 0xd8]), jpegSeg(0xe0, jfif), jpegTail()]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('ThumbnailJFIF');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('oversized JFIF APP0 and non-canonical APP14 are reported and removed', async () => {
    const jfif = concat([enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0'), enc('SECRET-JFIF')]);
    const app14 = concat([enc('Adobe'), new Uint8Array([0, 100, 0, 0, 0, 0, 1]), enc('SECRET-APP14')]);
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]), jpegSeg(0xe0, jfif), jpegSeg(0xee, app14), jpegTail(),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    const keys = before.findings.map((f) => f.key);
    expect(keys).toContain('AppSegmentAPP0');
    expect(keys).toContain('AppSegmentAPP14');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('canonical JFIF and Adobe APP14 are kept without findings', async () => {
    const jfif = enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0');
    const app14 = concat([enc('Adobe'), new Uint8Array([0, 100, 0, 0, 0, 0, 1])]);
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]), jpegSeg(0xe0, jfif), jpegSeg(0xee, app14), jpegTail(),
    ]);
    const p = parseMedia(bytes);
    if (!p.ok) throw new Error(p.error.message);
    expect(p.value.findings).toHaveLength(0);
    const scrubbed = sanitizeLossless(bytes);
    if (!scrubbed.ok) throw new Error(scrubbed.error.message);
    expect(scrubbed.value.bytes.byteLength).toBe(bytes.byteLength);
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

describe('png carriers', () => {
  it('oversized safe chunk, unknown critical chunk, pHYs, arbitrary text key', async () => {
    const ihdr = new Uint8Array(13);
    const dv = new DataView(ihdr.buffer);
    dv.setUint32(0, 1, false); dv.setUint32(4, 1, false); ihdr[8] = 8; ihdr[9] = 2;
    const phys = new Uint8Array(9);
    new DataView(phys.buffer).setUint32(0, 2835, false);
    new DataView(phys.buffer).setUint32(4, 2835, false);
    phys[8] = 1;
    const bytes = concat([
      PNG_SIG,
      pngChunk('IHDR', ihdr),
      pngChunk('gAMA', enc('SECRET-GAMA-PAYLOAD!')), // spec length is 4
      pngChunk('ABCD', enc('SECRET-CRITICAL')),     // unknown critical
      pngChunk('pHYs', phys),
      pngChunk('tEXt', enc('HomeAddress\0SECRET-ADDR')),
      pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1])),
      pngChunk('IEND', new Uint8Array(0)),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    const keys = before.findings.map((f) => f.key);
    expect(keys).toContain('AncillaryChunkgAMA');
    expect(keys).toContain('UnknownChunkABCD');
    expect(keys).toContain('HomeAddress');
    const physFinding = before.findings.find((f) => f.key === 'pHYs');
    expect(physFinding?.severity).toBe('LOW');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
    expect(v.retained_findings).toHaveLength(0);
  });
});

describe('classifier fallback', () => {
  it('unclassified tags are META-TEXT; structural tags stay benign', () => {
    const tag = (key: string) => ({ key, value: 'x', offset: 0, length: 1 });
    const findings = classifyTags([
      tag('HomeAddress'), tag('PhotoshopIRB'), tag('XPKeywords'), tag('XPSubject'),
      tag('Brand'), tag('Rotation'), tag('Orientation'), tag('ImageWidth'),
    ]);
    const byKey = new Map(findings.map((f) => [f.key, f]));
    expect(byKey.get('HomeAddress')?.ruleId).toBe('META-TEXT-009');
    expect(byKey.get('PhotoshopIRB')?.ruleId).toBe('META-XMP-005');
    expect(byKey.get('XPKeywords')?.ruleId).toBe('META-TEXT-009');
    expect(byKey.has('Brand')).toBe(false);
    expect(byKey.has('Rotation')).toBe(false);
    expect(byKey.has('Orientation')).toBe(false);
    expect(byKey.has('ImageWidth')).toBe(false);
  });
});

// ---- HEIC with every carrier the audit found missing ----------------------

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

function heicWithCarriers(): Uint8Array {
  const image = enc('FAKE-IMAGE-BYTES');
  const thumb = enc('SECRET-THUMB');
  const text = enc('SECRET-TEXT-ITEM');
  const unknown = enc('SECRET-UNKNOWN-ITEM');
  const payloads = [image, thumb, text, unknown];

  const infe = (id: number, type: string, extra: Uint8Array): Uint8Array =>
    fullBox('infe', 2, concat([u16be(id), u16be(0), enc(type), extra]));
  const iinf = fullBox('iinf', 0, concat([
    u16be(4),
    infe(1, 'hvc1', enc('IMG_1234.HEIC\0')),
    infe(2, 'hvc1', enc('\0')),
    infe(3, 'mime', enc('\0text/plain\0')),
    infe(4, 'zzzz', enc('\0')),
  ]));
  const iloc = fullBox('iloc', 0, concat([
    new Uint8Array([0x44, 0x00]), u16be(4),
    ...payloads.flatMap((p, i) => [u16be(i + 1), u16be(0), u16be(1), u32be(0), u32be(p.byteLength)]),
  ]));
  const hdlr = fullBox('hdlr', 0, concat([u32be(0), enc('pict'), new Uint8Array(12), enc('PictureHandler\0')]));
  // iref/thmb: item 2 is a thumbnail of item 1.
  const iref = fullBox('iref', 0, box('thmb', concat([u16be(2), u16be(1), u16be(1)])));
  const ispe = fullBox('ispe', 0, concat([u32be(100), u32be(100)]));
  const colr = box('colr', concat([enc('nclx'), u16be(9), u16be(16), u16be(9), new Uint8Array([0x80])]));
  const ipco = box('ipco', concat([ispe, colr]));
  const keys = box('keys', enc('SECRET-KEYS'));
  const ilst = box('ilst', enc('SECRET-ILST'));
  const meta = fullBox('meta', 0, concat([hdlr, iinf, iloc, iref, box('iprp', ipco), keys, ilst]));
  const ftyp = box('ftyp', concat([enc('heic'), u32be(0), enc('heic'), enc('mif1')]));
  const mdat = box('mdat', concat(payloads));
  const zzzz = box('zzzz', enc('SECRET-UNKNOWN-BOX'));
  const file = concat([ftyp, meta, mdat, zzzz]);

  const ilocStart = ftyp.byteLength + 8 + 4 + hdlr.byteLength + iinf.byteLength;
  const itemsStart = ilocStart + 8 + 4 + 2 + 2;
  const mdatPayload = ftyp.byteLength + meta.byteLength + 8;
  const dv = new DataView(file.buffer, file.byteOffset, file.byteLength);
  let off = mdatPayload;
  payloads.forEach((p, i) => {
    dv.setUint32(itemsStart + i * 14 + 6, off, false);
    off += p.byteLength;
  });
  return file;
}

describe('heic carriers', () => {
  it('unknown box, keys/ilst, thumbnail/text/unknown items, item name', async () => {
    const bytes = heicWithCarriers();
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    const keys = before.findings.map((f) => f.key);
    expect(keys).toContain('UnknownBoxzzzz');
    expect(keys).toContain('KeysBox');
    expect(keys).toContain('IlstBox');
    expect(keys).toContain('ThumbnailItem');
    expect(keys).toContain('MimeItem');
    expect(keys).toContain('UnknownBoxitem-zzzz');
    expect(keys).toContain('ItemName');
    const out = latin1(scrubbed.bytes);
    expect(out).not.toContain('SECRET');
    expect(out).not.toContain('IMG_1234');
    expect(out).toContain('FAKE-IMAGE-BYTES');
    expect(out).toContain('nclx'); // colour primaries are rendering data
    expect(v.post_scrub_residual_score).toBe(0);
    expect(v.retained_findings).toHaveLength(0);
  });

  it('colr prof is scrubbed unless keepIcc; irot retention is warned', () => {
    const bytes = syntheticHeic();
    const dropped = sanitizeLossless(bytes);
    if (!dropped.ok) throw new Error(dropped.error.message);
    expect(latin1(dropped.value.bytes)).not.toContain('fake-icc-profile');
    expect(dropped.value.warnings.join(' ')).toMatch(/irot/);
    const kept = sanitizeLossless(bytes, { keepIcc: true });
    if (!kept.ok) throw new Error(kept.error.message);
    expect(latin1(kept.value.bytes)).toContain('fake-icc-profile');
  });
});

describe('honest exports', () => {
  it('share card before scrub shows a dash, not a green 0', async () => {
    const before = await audit(syntheticJpeg());
    if (!before.ok) throw new Error(before.error.message);
    const svg = renderShareCardSvg(before.value);
    expect(svg).toContain('not scrubbed yet');
    expect(svg).toContain('—');
    expect(svg).not.toContain('>0</text>');
  });

  it('html report warns it contains original metadata values', async () => {
    const before = await audit(syntheticJpeg());
    if (!before.ok) throw new Error(before.error.message);
    expect(renderHtmlReport(before.value)).toMatch(/do not post it publicly/);
  });
});
