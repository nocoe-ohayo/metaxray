import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { crc32 } from '../../src/audit/formats/png.js';
import { deflateSync } from 'node:zlib';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const TOKEN = `ghp_${'A1'.repeat(18)}`;

// 2x2 24bpp BMP, optional gap stash / trailing / V5 profile link.
const bmp = (opts: { gap?: Uint8Array; trailing?: Uint8Array;
  ppm?: boolean; linkProfile?: string } = {}): Uint8Array => {
  const dibSize = opts.linkProfile ? 124 : 40;
  const stride = 8; // 2px * 3B padded to 4
  const pixels = new Uint8Array(stride * 2).fill(0x40);
  const gap = opts.gap ?? new Uint8Array(0);
  const profile = opts.linkProfile ? cat(enc(opts.linkProfile), new Uint8Array([0])) : new Uint8Array(0);
  const dataOffset = 14 + dibSize + gap.byteLength + profile.byteLength;
  const total = dataOffset + pixels.byteLength + (opts.trailing?.byteLength ?? 0);
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  out.set(enc('BM'));
  dv.setUint32(2, total, true);
  dv.setUint32(10, dataOffset, true);
  dv.setUint32(14, dibSize, true);
  dv.setInt32(18, 2, true);
  dv.setInt32(22, 2, true);
  dv.setUint16(26, 1, true);
  dv.setUint16(28, 24, true);
  if (opts.ppm) { dv.setInt32(38, 2835, true); dv.setInt32(42, 2835, true); }
  if (opts.linkProfile) {
    out.set(enc('LINK'), 14 + 56);
    dv.setUint32(14 + 112, dibSize + gap.byteLength, true);
    dv.setUint32(14 + 116, profile.byteLength, true);
  }
  out.set(gap, 14 + dibSize);
  out.set(profile, 14 + dibSize + gap.byteLength);
  out.set(pixels, dataOffset);
  if (opts.trailing) out.set(opts.trailing, dataOffset + pixels.byteLength);
  return out;
};

const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4);
  out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const iconPng = (withText: boolean): Uint8Array => {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, 16, false); dv.setUint32(4, 16, false);
  ihdr[8] = 8; ihdr[9] = 6;
  return cat(
    new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk('IHDR', ihdr),
    ...(withText ? [pngChunk('tEXt', enc(`Comment\0oops ${TOKEN}`))] : []),
    pngChunk('IDAT', new Uint8Array(deflateSync(new Uint8Array(16 * 65)))),
    pngChunk('IEND', new Uint8Array(0)));
};
const ico = (images: Uint8Array[]): Uint8Array => {
  const dirSize = 6 + images.length * 16;
  const total = dirSize + images.reduce((a, p) => a + p.byteLength, 0);
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint16(2, 1, true);
  dv.setUint16(4, images.length, true);
  let at = dirSize;
  images.forEach((img, i) => {
    const d = 6 + i * 16;
    out[d] = 16; out[d + 1] = 16;
    dv.setUint16(d + 4, 1, true);
    dv.setUint16(d + 6, 32, true);
    dv.setUint32(d + 8, img.byteLength, true);
    dv.setUint32(d + 12, at, true);
    out.set(img, at);
    at += img.byteLength;
  });
  return out;
};
const iconDib = (): Uint8Array => {
  // 16x16 32bpp: header 40 + XOR 16*16*4 + AND mask 4*16, ppm set
  const out = new Uint8Array(40 + 1024 + 64);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, 40, true);
  dv.setInt32(4, 16, true);
  dv.setInt32(8, 32, true); // both masks
  dv.setUint16(12, 1, true);
  dv.setUint16(14, 32, true);
  dv.setInt32(24, 2835, true);
  dv.setInt32(28, 2835, true);
  return out;
};

describe('bmp', () => {
  it('sniffs, audits ppm, scrub zeroes it, pixels dont change', () => {
    const b = bmp({ ppm: true });
    expect(sniffFormat(b)).toBe('bmp');
    const r = parseMedia(b);
    expect(r.ok && r.value.dimensions).toEqual({ width: 2, height: 2 });
    expect(r.ok && r.value.tags.some((t) => t.key === 'XResolution')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes.subarray(s.value.bytes.byteLength - 16))
      .toEqual(b.subarray(b.byteLength - 16));
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('gap stash with token + trailing are caught and cut', () => {
    const b = bmp({ gap: enc(`STASH ${TOKEN}`), trailing: enc('trailing!') });
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((f) => f.ruleId === 'META-SECRET-013'
      && f.severity === 'HIGH')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('STASH');
    expect(text).not.toContain('trailing');
    expect(s.value.bytes.byteLength).toBe(bmp().byteLength);
  });

  it('v5 linked profile filename is a path leak, scrub unlinks it', () => {
    const b = bmp({ linkProfile: 'C:\\Users\\nocoe\\secret.icc' });
    const r = parseMedia(b);
    expect(r.ok && r.value.tags.some((t) => t.key === 'FileName'
      && t.value.includes('nocoe'))).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(new TextDecoder('latin1').decode(s.value.bytes)).not.toContain('nocoe');
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
    }
  });

  it('pixel offset inside header: scrub refuses', () => {
    const b = bmp();
    const lying = new Uint8Array(b);
    new DataView(lying.buffer).setUint32(10, 20, true);
    expect(sanitizeLossless(lying).ok).toBe(false);
  });
});

describe('ico', () => {
  it('png entry metadata is audited with real offsets, token masked', () => {
    const b = ico([iconPng(true)]);
    expect(sniffFormat(b)).toBe('ico');
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.dimensions).toEqual({ width: 16, height: 16 });
    expect(r.value.findings.some((f) => f.ruleId === 'META-SECRET-013'
      && f.severity === 'HIGH')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
  });

  it('scrub cuts png text chunk, icon still parses clean', () => {
    const b = ico([iconPng(true), iconDib()]);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(new TextDecoder('latin1').decode(s.value.bytes)).not.toContain(TOKEN);
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
    expect(again.ok && again.value.segments.some((x) => x.kind === 'ICON-DIB')).toBe(true);
  });

  it('dib entry ppm flagged and zeroed', () => {
    const b = ico([iconDib()]);
    const r = parseMedia(b);
    expect(r.ok && r.value.tags.some((t) => t.key === 'XResolution')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) {
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
    }
  });

  it('trailing bytes after icon images are cut', () => {
    const b = cat(ico([iconPng(false)]), enc('stash after icon'));
    const r = parseMedia(b);
    expect(r.ok && r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes.byteLength).toBe(ico([iconPng(false)]).byteLength);
  });

  it('entry pointing into the directory: scrub refuses', () => {
    const b = ico([iconPng(false)]);
    const lying = new Uint8Array(b);
    new DataView(lying.buffer).setUint32(6 + 12, 10, true);
    expect(sanitizeLossless(lying).ok).toBe(false);
  });
});
