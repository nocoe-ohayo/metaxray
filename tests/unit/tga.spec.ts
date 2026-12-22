import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const TOKEN = `ghp_${'A1'.repeat(18)}`;
const FOOTER_SIG = enc('TRUEVISION-XFILE.\0');

// 4x2 24bpp truecolor. opts bolt on the v2 parts.
const tga = (opts: {
  id?: string; pixels?: Uint8Array; imageType?: number; depth?: number;
  width?: number; height?: number; origin?: boolean;
  cmap?: Uint8Array; cmapEntryBits?: number;
  extension?: (ext: Uint8Array, dv: DataView) => void;
  developer?: Uint8Array; trailing?: Uint8Array; gap?: Uint8Array;
} = {}): Uint8Array => {
  const width = opts.width ?? 4;
  const height = opts.height ?? 2;
  const depth = opts.depth ?? 24;
  const id = opts.id ? enc(opts.id) : new Uint8Array(0);
  const cmap = opts.cmap ?? new Uint8Array(0);
  const pixels = opts.pixels
    ?? new Uint8Array(width * height * Math.ceil(depth / 8)).fill(0x40);
  const header = new Uint8Array(18);
  const hdv = new DataView(header.buffer);
  header[0] = id.byteLength;
  header[1] = cmap.byteLength > 0 ? 1 : 0;
  header[2] = opts.imageType ?? 2;
  if (cmap.byteLength > 0) {
    const entry = Math.ceil((opts.cmapEntryBits ?? 24) / 8);
    hdv.setUint16(5, cmap.byteLength / entry, true);
    header[7] = opts.cmapEntryBits ?? 24;
  }
  if (opts.origin) { hdv.setUint16(8, 100, true); hdv.setUint16(10, 50, true); }
  hdv.setUint16(12, width, true);
  hdv.setUint16(14, height, true);
  header[16] = depth;
  header[17] = 0x20; // top-left origin
  const body = cat(header, id, cmap, pixels);
  if (!opts.extension && !opts.developer && !opts.trailing && !opts.gap) {
    return body;
  }
  const gap = opts.gap ?? new Uint8Array(0);
  let ext: Uint8Array = new Uint8Array(0);
  let extAt = 0;
  if (opts.extension) {
    ext = new Uint8Array(495);
    const dv = new DataView(ext.buffer);
    dv.setUint16(0, 495, true);
    extAt = body.byteLength + gap.byteLength;
    opts.extension(ext, dv);
  }
  let dev: Uint8Array = new Uint8Array(0);
  let devAt = 0;
  if (opts.developer) {
    const at = body.byteLength + gap.byteLength + ext.byteLength;
    const table = new Uint8Array(12);
    const dv = new DataView(table.buffer);
    dv.setUint16(0, 1, true);
    dv.setUint16(2, 42, true); // tag
    dv.setUint32(4, at + 12, true);
    dv.setUint32(8, opts.developer.byteLength, true);
    dev = cat(table, opts.developer);
    devAt = at;
  }
  const footer = new Uint8Array(26);
  const fdv = new DataView(footer.buffer);
  fdv.setUint32(0, extAt, true);
  fdv.setUint32(4, devAt, true);
  footer.set(FOOTER_SIG, 8);
  return cat(body, gap, ext, dev, footer, opts.trailing ?? new Uint8Array(0));
};

const putStr = (ext: Uint8Array, at: number, s: string): void => {
  ext.set(enc(s), at);
};

describe('tga', () => {
  it('clean v1 truecolor sniffs, no findings, scrub keeps pixels', () => {
    const f = tga();
    expect(sniffFormat(f)).toBe('tga');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.dimensions).toEqual({ width: 4, height: 2 });
    expect(p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('image id field with a token gets caught and cut', () => {
    const f = tga({ id: `note to self ${TOKEN}` });
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(new TextDecoder().decode(s.value.bytes)).not.toContain(TOKEN);
    expect(s.value.bytes.byteLength).toBe(18 + 24);
    expect(s.value.removedSegments).toContain('IMAGE-ID');
  });

  it('extension area: author/comment/software/date/thumbnail all go', () => {
    const stamp = cat(new Uint8Array([2, 1]), new Uint8Array(6).fill(0x11));
    const f = tga({
      extension: (ext, dv) => {
        putStr(ext, 2, 'nocoe');
        putStr(ext, 43, `oops ${TOKEN}`);
        dv.setUint16(325, 12, true); dv.setUint16(327, 22, true);
        dv.setUint16(329, 2026, true); dv.setUint16(331, 23, true);
        putStr(ext, 337, 'secret-project');
        putStr(ext, 384, 'SomeEditor');
        dv.setUint16(425, 310, true);
        // postage stamp right after the extension area
        dv.setUint32(444, 18 + 24 + 495, true);
      },
      // stamp bytes ride in the developer slot position-wise;
      // simpler: gap is not used, stamp appended via trailing hack below
    });
    const withStamp = cat(
      f.subarray(0, 18 + 24 + 495), stamp, f.subarray(18 + 24 + 495));
    const p = parseMedia(withStamp);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const keys = p.value.tags.map((t) => t.key);
    expect(keys).toContain('Author');
    expect(keys).toContain('Software');
    expect(keys).toContain('DateTime');
    expect(keys).toContain('JobName');
    expect(keys).toContain('Thumbnail');
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(withStamp);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes.byteLength).toBe(18 + 24);
    expect(s.value.bytes.subarray(18)).toEqual(
      withStamp.subarray(18, 18 + 24));
    expect(s.value.warnings.some((w) => w.includes('gamma'))).toBe(true);
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('developer entry blob is metadata, token inside caught', () => {
    const f = tga({ developer: enc(`blob ${TOKEN}`) });
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes.byteLength).toBe(18 + 24);
  });

  it('rle stream parses exact, scrub keeps packet bytes', () => {
    // 4x2: one rle packet of 8 pixels
    const pixels = cat(new Uint8Array([0x87]), new Uint8Array([1, 2, 3]));
    const f = tga({ imageType: 10, pixels });
    expect(sniffFormat(f)).toBe('tga');
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('rle count lying / truncated pixels: scrub refuses', () => {
    const lying = tga({
      imageType: 10,
      pixels: cat(new Uint8Array([0x8f]), new Uint8Array([1, 2, 3])),
      extension: () => {},
    });
    const s1 = sanitizeLossless(lying);
    expect(s1.ok).toBe(false);
    const truncated = tga({ pixels: new Uint8Array(10), extension: () => {} });
    expect(sanitizeLossless(truncated).ok).toBe(false);
  });

  it('colormapped keeps its colormap, unused colormap drops', () => {
    const cmap = new Uint8Array(4 * 3).fill(0x22);
    const indexed = tga({
      imageType: 1, depth: 8, cmap,
      pixels: new Uint8Array(8).fill(1),
    });
    const s1 = sanitizeLossless(indexed);
    expect(s1.ok).toBe(true);
    if (s1.ok) expect(s1.value.bytes).toEqual(indexed);
    const unused = tga({ cmap });
    const p = parseMedia(unused);
    expect(p.ok && p.value.findings.length).toBeGreaterThan(0);
    const s2 = sanitizeLossless(unused);
    expect(s2.ok).toBe(true);
    if (s2.ok) {
      expect(s2.value.bytes.byteLength).toBe(18 + 24);
      expect(s2.value.bytes[1]).toBe(0);
    }
  });

  it('gap stash + trailing after footer reported and cut', () => {
    const f = tga({ gap: enc(TOKEN), trailing: enc('junkjunk') });
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes.byteLength).toBe(18 + 24);
  });

  it('x/y origin zeroed, random binary is not tga', () => {
    const f = tga({ origin: true });
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some((t) => t.key === 'ImageOrigin')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes[8]).toBe(0);
      expect(s.value.bytes[10]).toBe(0);
    }
    expect(sniffFormat(enc('hello world, this is just text, not an image at all')))
      .not.toBe('tga');
    // plausible header but pixels dont land on eof and no footer
    const almost = cat(tga(), enc('extra'));
    expect(sniffFormat(almost)).not.toBe('tga');
  });
});
