import { describe, it, expect } from 'vitest';
import { parseMedia } from '../../src/audit/index.js';
import { crc32 } from '../../src/audit/formats/png.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { syntheticPng } from '../../src/fixtures/synthetic.js';

describe('png', () => {
  it('crc32 matches known vector', () => {
    expect(crc32(new TextEncoder().encode('123456789'))).toBe(0xcbf43926);
  });
  it('crc32 slicing-by-8 matches zlib across block boundaries', () => {
    // Expected values from Python zlib.crc32 on bytes (i*37+11)&0xff.
    const expected: Array<[number, number]> = [
      [0, 0x0], [1, 0x45d03605], [7, 0xef6f3b31], [8, 0x648bad8b],
      [9, 0x17dc5f9e], [15, 0x53605ee3], [16, 0x24e8a988], [17, 0xcdfc844a],
      [100, 0x7d11b4c9], [1000, 0xc3905a1d],
    ];
    for (const [n, want] of expected) {
      const b = Uint8Array.from({ length: n }, (_, i) => (i * 37 + 11) & 0xff);
      expect(crc32(b)).toBe(want);
      // Subarray views (non-zero byteOffset) must agree: chunks are views.
      const padded = new Uint8Array(n + 5);
      padded.set(b, 5);
      expect(crc32(padded.subarray(5))).toBe(want);
    }
  });
  it('detects tEXt GPS, eXIf, tIME and trailing bytes', () => {
    const p = parseMedia(syntheticPng());
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const kinds = p.value.segments.map((s) => s.kind);
    expect(kinds).toEqual(expect.arrayContaining(['IHDR', 'tEXt', 'eXIf', 'tIME', 'IDAT', 'IEND', 'TRAILING']));
    expect(p.value.findings.map((f) => f.ruleId)).toContain('META-TRAIL-008');
    expect(p.value.dimensions).toEqual({ width: 1, height: 1 });
  });
  it('scrub keeps IHDR/IDAT/IEND only and re-audits clean', () => {
    const s = sanitizeLossless(syntheticPng());
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const p = parseMedia(s.value.bytes);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.segments.map((x) => x.kind)).toEqual(['SIGNATURE', 'IHDR', 'IDAT', 'IEND']);
      expect(p.value.findings).toHaveLength(0);
      expect(p.value.warnings).toHaveLength(0); // CRCs still valid
    }
  });
  it('corrupt CRC is warned, not fatal', () => {
    const b = syntheticPng();
    b[20] = b[20]! ^ 0xff;
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (p.ok) expect(p.value.warnings.join(' ')).toMatch(/CRC/);
  });
});
