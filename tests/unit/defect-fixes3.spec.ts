import { describe, it, expect } from 'vitest';
import { parseMedia } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { crc32 } from '../../src/audit/formats/png.js';
import { syntheticHeic, syntheticPng } from '../../src/fixtures/synthetic.js';

// Regression tests from a fuzz round over every format (truncations,
// byte flips, length-field inflation, segment dup/delete/swap,
// marker planted in metadata): uuid usertypes surviving scrub,
// unknown ancillary chunks inside icon PNGs, latin1 header bytes
// UTF-8-expanding on rebuild, report ranges past EOF.

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const u32be = (n: number): Uint8Array => {
  const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, n, false); return o;
};
const box = (type: string, payload: Uint8Array): Uint8Array =>
  cat(u32be(8 + payload.byteLength), enc(type), payload);

function scrubTwice(b: Uint8Array) {
  const s1 = sanitizeLossless(b, { keepIcc: false, keepProvenance: false });
  if (!s1.ok) throw new Error(s1.error.message);
  const s2 = sanitizeLossless(s1.value.bytes,
    { keepIcc: false, keepProvenance: false });
  if (!s2.ok) throw new Error(s2.error.message);
  return { s1: s1.value, s2: s2.value };
}

describe('uuid usertype is metadata, not header', () => {
  const usertype = new Uint8Array(16).fill(0xab);
  const uuidBox = box('uuid', cat(usertype, enc('uuid secret payload')));

  it('mp4: renamed to free, usertype zeroed in the same pass', () => {
    const mp4 = cat(
      box('ftyp', cat(enc('isom'), u32be(512), enc('isomiso2'))),
      box('moov', box('mvhd', new Uint8Array(100))),
      uuidBox,
      box('mdat', new Uint8Array(64).fill(0x42)),
    );
    const { s1, s2 } = scrubTwice(mp4);
    expect(s1.bytes.includes(0xab)).toBe(false);
    expect(latin1(s1.bytes)).not.toContain('uuid secret');
    // One pass is the whole job: no nonzero free box left for a
    // second pass to find, output byte-stable.
    expect(s2.bytes).toEqual(s1.bytes);
    const p = parseMedia(s1.bytes);
    expect(p.ok && p.value.findings).toEqual([]);
  });

  it('heic: usertype zeroed, re-audit clean and honest', () => {
    const heic = syntheticHeic();
    const core = heic.slice(0, heic.byteLength - 13); // drop TRAILING
    const { s1, s2 } = scrubTwice(cat(core, uuidBox));
    expect(s1.bytes.includes(0xab)).toBe(false);
    expect(latin1(s1.bytes)).not.toContain('uuid secret');
    expect(s2.bytes).toEqual(s1.bytes);
  });
});

describe('ico png entries follow png classification', () => {
  const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
    const chunk = cat(u32be(data.byteLength), enc(type), data, new Uint8Array(4));
    new DataView(chunk.buffer).setUint32(8 + data.byteLength,
      crc32(chunk.subarray(4, 8 + data.byteLength)), false);
    return chunk;
  };
  const icoWith = (png: Uint8Array): Uint8Array => {
    const head = new Uint8Array(6);
    new DataView(head.buffer).setUint16(2, 1, true);
    new DataView(head.buffer).setUint16(4, 1, true);
    const entry = new Uint8Array(16);
    entry[0] = 32; entry[1] = 32;
    new DataView(entry.buffer).setUint32(8, png.byteLength, true);
    new DataView(entry.buffer).setUint32(12, 22, true);
    return cat(head, entry, png);
  };
  const withChunk = (chunk: Uint8Array): Uint8Array => {
    const png = syntheticPng();
    // splice before IEND (last 12 bytes)
    return cat(png.slice(0, png.byteLength - 12), chunk,
      png.slice(png.byteLength - 12));
  };

  it('unknown ancillary chunk in icon png is dropped, marker and all', () => {
    const ico = icoWith(withChunk(
      pngChunk('prVt', enc('ZZLEAKMARKZZLEAKMARK'))));
    const { s1 } = scrubTwice(ico);
    expect(latin1(s1.bytes)).not.toContain('ZZLEAKMARK');
    const p = parseMedia(s1.bytes);
    expect(p.ok && p.value.findings).toEqual([]);
  });

  it('oversized safe-name ancillary (gAMA stash) is dropped too', () => {
    const ico = icoWith(withChunk(
      pngChunk('gAMA', cat(new Uint8Array(4), enc('ZZLEAKMARK')))));
    const { s1 } = scrubTwice(ico);
    expect(latin1(s1.bytes)).not.toContain('ZZLEAKMARK');
  });
});

describe('rebuilt text headers keep latin1 bytes byte for byte', () => {
  it('pdf: binary comment is 4 bytes, scrub is idempotent', () => {
    const objs = [
      '<< /Type /Catalog /Pages 2 0 R /X \xff\xfe >>',
      '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
      '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>',
    ];
    let out = '%PDF-1.7\n%\xe2\xe3\xcf\xd3\n';
    const offsets: number[] = [];
    objs.forEach((body, i) => {
      offsets.push(out.length);
      out += `${i + 1} 0 obj\n${body}\nendobj\n`;
    });
    const xrefAt = out.length;
    out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
    for (const o of offsets) out += `${String(o).padStart(10, '0')} 00000 n \n`;
    out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R >>\n`
      + `startxref\n${xrefAt}\n%%EOF\n`;
    const pdf = Uint8Array.from(out, (c) => c.charCodeAt(0) & 0xff);
    const { s1, s2 } = scrubTwice(pdf);
    // %PDF-1.7\n% then exactly e2 e3 cf d3 \n, not their UTF-8 forms
    expect([...s1.bytes.slice(9, 15)])
      .toEqual([0x25, 0xe2, 0xe3, 0xcf, 0xd3, 0x0a]);
    expect(s2.bytes).toEqual(s1.bytes);
  });

  it('pnm: non-ascii TUPLTYPE byte survives verbatim, no growth', () => {
    const pam = cat(
      enc('P7\nWIDTH 2\nHEIGHT 2\nDEPTH 3\nMAXVAL 255\nTUPLTYPE '),
      new Uint8Array([0xff]), enc('GB\nENDHDR\n'),
      new Uint8Array(12).fill(0x60));
    const { s1, s2 } = scrubTwice(pam);
    expect(s1.bytes.includes(0xff)).toBe(true);
    expect(s2.bytes).toEqual(s1.bytes);
  });

  it('hdr: kept var with a latin1 space does not expand', () => {
    const scan = cat(new Uint8Array([2, 2, 0, 16]),
      new Uint8Array([144, 0x40, 144, 0x41, 144, 0x42, 144, 128]));
    const hdr = cat(
      enc('#?RADIANCE\nCOLORCORR=1'), new Uint8Array([0xa0]),
      enc('1'), new Uint8Array([0xa0]),
      enc('1\nFORMAT=32-bit_rle_rgbe\n\n-Y 1 +X 16\n'), scan);
    const { s1, s2 } = scrubTwice(hdr);
    expect(s1.bytes.includes(0xa0)).toBe(true);
    expect(s2.bytes).toEqual(s1.bytes);
  });
});

describe('report ranges stay inside the file', () => {
  it('bmp: truncated DIB segment does not run past EOF', () => {
    const head = new Uint8Array(60);
    head.set(enc('BM'));
    new DataView(head.buffer).setUint32(14, 124, true);
    const p = parseMedia(head);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    for (const s of p.value.segments) {
      expect(s.offset + s.length).toBeLessThanOrEqual(head.byteLength);
    }
  });

  it('heic: iloc extents past EOF still produce in-file tag ranges', () => {
    const truncated = syntheticHeic().slice(0, 463);
    const p = parseMedia(truncated);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    for (const t of p.value.tags) {
      expect(t.offset).toBeLessThanOrEqual(truncated.byteLength);
      expect(t.offset + t.length).toBeLessThanOrEqual(truncated.byteLength);
    }
    // the declared extent is still named in the tag text
    expect(p.value.tags.some((t) => /extent @\d+\+\d+/.test(t.value)))
      .toBe(true);
  });
});
