import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array<ArrayBufferLike>[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const TOKEN = `ghp_${'A1'.repeat(18)}`;

// 16x2 RLE: each scanline is marker + 4 planes, each plane a
// single run packet (128+16, value).
const rleScanline = (fill: number): Uint8Array => cat(
  new Uint8Array([2, 2, 0, 16]),
  new Uint8Array([128 + 16, fill, 128 + 16, fill + 1,
    128 + 16, fill + 2, 128 + 16, 128]),
);
const hdr = (opts: {
  headerLines?: string[]; resolution?: string;
  pixels?: Uint8Array; trailing?: Uint8Array;
} = {}): Uint8Array => cat(
  enc(`#?RADIANCE\n${(opts.headerLines
    ?? ['PIXASPECT=1.000000', 'FORMAT=32-bit_rle_rgbe']).join('\n')}\n\n`
    + `${opts.resolution ?? '-Y 2 +X 16'}\n`),
  opts.pixels ?? cat(rleScanline(0x40), rleScanline(0x50)),
  opts.trailing ?? new Uint8Array(0),
);

describe('hdr', () => {
  it('clean hdr sniffs, no findings, scrub byte-identical', () => {
    const f = hdr();
    expect(sniffFormat(f)).toBe('hdr');
    const p = parseMedia(f);
    expect(p.ok && p.value.dimensions).toEqual({ width: 16, height: 2 });
    expect(p.ok && p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('command-history comments + software + unknown vars cut, rendering kept', () => {
    const f = hdr({
      headerLines: [
        '# /home/fake/bin/ra_xyze -o out.hdr in.pic',
        `SOFTWARE=FakeSoft 1.0`,
        '# oops ' + TOKEN,
        'EXPOSURE=2.000000',
        'CUSTOMTHING=hello',
        'FORMAT=32-bit_rle_rgbe',
        'PRIMARIES=0.640 0.330 0.290 0.600 0.150 0.060 0.333 0.333',
      ],
      trailing: enc('trailing stash'),
    });
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.tags.some((t) => t.key === 'Software')).toBe(true);
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const head = new TextDecoder().decode(s.value.bytes.subarray(0, 140));
    expect(head).toContain('EXPOSURE=2.000000');
    expect(head).toContain('PRIMARIES=');
    expect(head).not.toContain('FakeSoft');
    expect(head).not.toContain('CUSTOMTHING');
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('flat small image and column-major resolution', () => {
    const flat = new Uint8Array(4 * 3 * 4).fill(0x80);
    const f = hdr({ resolution: '-Y 3 +X 4', pixels: flat });
    const p = parseMedia(f);
    expect(p.ok && p.value.dimensions).toEqual({ width: 4, height: 3 });
    expect(p.ok && p.value.findings).toEqual([]);
    // +X first: 16 columns of 2, scanline length 2 (flat)
    const colPixels = new Uint8Array(16 * 2 * 4).fill(0x80);
    const col = hdr({ resolution: '+X 16 -Y 2', pixels: colPixels });
    const pc = parseMedia(col);
    expect(pc.ok && pc.value.dimensions).toEqual({ width: 16, height: 2 });
    expect(sanitizeLossless(col).ok).toBe(true);
  });

  it('old-style rle lookalike in flat data: scrub refuses', () => {
    const flat = new Uint8Array(4 * 1 * 4).fill(0x80);
    flat.set([1, 1, 1, 5], 4);
    const f = hdr({ resolution: '-Y 1 +X 4', pixels: flat });
    const p = parseMedia(f);
    expect(p.ok && p.value.warnings.some(
      (w) => w.includes('old-style'))).toBe(true);
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('rle plane not summing to scanline length: scrub refuses', () => {
    const bad = cat(
      new Uint8Array([2, 2, 0, 16]),
      new Uint8Array([128 + 10, 0x40, 128 + 16, 0x41,
        128 + 16, 0x42, 128 + 16, 128]),
      rleScanline(0x50),
    );
    const f = hdr({ pixels: bad });
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('truncated pixels / unknown FORMAT: scrub refuses', () => {
    const trunc = hdr({ pixels: rleScanline(0x40) }); // 1 of 2 scanlines
    expect(sanitizeLossless(trunc).ok).toBe(false);
    const badFormat = hdr({
      headerLines: ['FORMAT=32-bit_rle_whatever'],
    });
    const p = parseMedia(badFormat);
    expect(p.ok && p.value.warnings.some((w) => w.includes('FORMAT='))).toBe(true);
    expect(sanitizeLossless(badFormat).ok).toBe(false);
  });

  it('invalid rendering values dropped, not kept blind', () => {
    const f = hdr({
      headerLines: [
        'EXPOSURE=banana', 'PIXASPECT=-1', 'FORMAT=32-bit_rle_rgbe',
      ],
    });
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      const head = new TextDecoder().decode(s.value.bytes.subarray(0, 80));
      expect(head).not.toContain('banana');
      expect(head).not.toContain('PIXASPECT');
    }
  });
});
