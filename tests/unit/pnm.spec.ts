import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array<ArrayBufferLike>[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin = (b: Uint8Array): string =>
  [...b].map((c) => String.fromCharCode(c)).join('');
const TOKEN = `ghp_${'A1'.repeat(18)}`;
const raster6 = new Uint8Array([255, 0, 0, 0, 255, 0]); // 2x1 red, green

describe('pnm', () => {
  it('clean ppm sniffs, no findings, scrub byte-identical', () => {
    const f = cat(enc('P6\n2 1\n255\n'), raster6);
    expect(sniffFormat(f)).toBe('pnm');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.dimensions).toEqual({ width: 2, height: 1 });
    expect(p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('creator comment + token in header cut, raster verbatim', () => {
    const f = cat(
      enc(`P6\n# Creator: nocoe, oops ${TOKEN}\n2 1\n255\n`), raster6);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.tags.some((t) => t.key === 'Comment')).toBe(true);
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(cat(enc('P6\n2 1\n255\n'), raster6));
  });

  it('ascii pgm: comments between samples + leading zeros canonicalised', () => {
    const f = enc(`P2\n# hi\n3 1\n255\n007 # mid ${TOKEN}\n+42 255\n`);
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some(
      (x) => x.key === 'GitHubToken')).toBe(true);
    expect(p.ok && p.value.tags.some(
      (t) => t.key === 'ReservedBytes')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(latin(s.value.bytes)).toBe('P2\n3 1\n255\n7 42 255\n');
    }
  });

  it('pam: author field + comment cut, tupltype + raster kept', () => {
    const raster = new Uint8Array([10, 20, 30, 40]); // 2x1 RGB_ALPHA? depth 4, 1px
    const f = cat(enc(
      'P7\nWIDTH 1\nHEIGHT 1\nDEPTH 4\nMAXVAL 255\n'
      + 'TUPLTYPE RGB_ALPHA\nAUTHOR nocoe\n# secret note\nENDHDR\n'), raster);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.tags.some((t) => t.key === 'AUTHOR')).toBe(true);
    expect(p.value.findings.some(
      (x) => x.key === 'AUTHOR' && x.severity === 'HIGH')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes).toEqual(cat(enc(
        'P7\nWIDTH 1\nHEIGHT 1\nDEPTH 4\nMAXVAL 255\n'
        + 'TUPLTYPE RGB_ALPHA\nENDHDR\n'), raster));
    }
  });

  it('p4 pad bits reported and zeroed, pixels unchanged', () => {
    // 5 wide: row byte 10101 + pad bits 111 dirty
    const f = cat(enc('P4\n5 1\n'), new Uint8Array([0b10101111]));
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some(
      (t) => t.key === 'ReservedBytes')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes).toEqual(
        cat(enc('P4\n5 1\n'), new Uint8Array([0b10101000])));
    }
  });

  it('trailing junk after raster cut, 16-bit pgm verbatim', () => {
    const raster = new Uint8Array([0x12, 0x34, 0xab, 0xcd]);
    const f = cat(enc('P5\n2 1\n65535\n'), raster, enc(`junk ${TOKEN}`));
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some(
      (x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes).toEqual(cat(enc('P5\n2 1\n65535\n'), raster));
    }
  });

  it('truncated raster / duplicate pam width: scrub refuses', () => {
    const trunc = cat(enc('P6\n2 1\n255\n'), new Uint8Array([1, 2, 3]));
    expect(sanitizeLossless(trunc).ok).toBe(false);
    const dup = cat(enc(
      'P7\nWIDTH 1\nWIDTH 2\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\nENDHDR\n'),
      new Uint8Array([7, 8]));
    const p = parseMedia(dup);
    expect(p.ok && p.value.warnings.some(
      (w) => w.includes('duplicate'))).toBe(true);
    expect(sanitizeLossless(dup).ok).toBe(false);
    const asciiShort = enc('P3\n2 1\n255\n255 0 0\n');
    expect(sanitizeLossless(asciiShort).ok).toBe(false);
  });

  it('custom tupltype kept and tagged, not silently dropped', () => {
    const f = cat(enc(
      'P7\nWIDTH 1\nHEIGHT 1\nDEPTH 1\nMAXVAL 255\n'
      + 'TUPLTYPE MY_DEPTH_MAP\nENDHDR\n'), new Uint8Array([9]));
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some((t) => t.key === 'TuplType')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(latin(s.value.bytes)).toContain('TUPLTYPE MY_DEPTH_MAP');
      expect(s.value.warnings.some(
        (w) => w.includes('TUPLTYPE') || w.includes('finding'))).toBe(true);
    }
  });
});
