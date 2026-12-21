import { describe, it, expect } from 'vitest';
import { parseMedia, audit } from '../../src/audit/index.js';
import { parseExif } from '../../src/audit/exif.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { syntheticJpeg, buildTiffExif } from '../../src/fixtures/synthetic.js';

describe('jpeg', () => {
  it('finds GPS, device, XMP and trailing bytes with offsets', async () => {
    const r = await audit(syntheticJpeg());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const rules = r.value.findings.map((f) => f.ruleId);
    expect(rules).toContain('META-GPS-001');
    expect(rules).toContain('META-DEV-004');
    expect(rules).toContain('META-XMP-005');
    expect(rules).toContain('META-TRAIL-008');
    expect(r.value.residual_score).toBeGreaterThan(50);
    expect(r.value.sha256_input).toMatch(/^[0-9a-f]{64}$/);
    const lat = r.value.tags.find((t) => t.key === 'GPSLatitudeDecimal');
    expect(Number(lat?.value)).toBeCloseTo(37.775, 3);
  });
  it('lossless scrub removes APP1/COM/trailing, keeps SOI/SOF/SOS/EOI', () => {
    const s = sanitizeLossless(syntheticJpeg());
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.removedSegments).toContain('APP1');
    expect(s.value.removedSegments).toContain('COM');
    const p = parseMedia(s.value.bytes);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.findings.filter((f) => f.severity === 'HIGH')).toHaveLength(0);
      expect(p.value.segments.some((x) => x.kind === 'SOS')).toBe(true);
    }
  });
  it('truncated segment is a structured error, not a throw', () => {
    const bad = new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0x7f, 0xff, 0x00]);
    const r = parseMedia(bad);
    expect(r.ok).toBe(false);
  });
  it('cyclic IFD pointer terminates with a warning', () => {
    const tiff = buildTiffExif();
    // point IFD0 "next" back at IFD0 itself
    const dv = new DataView(tiff.buffer, tiff.byteOffset, tiff.byteLength);
    dv.setUint32(8 + 2 + 4 * 12, 8, true);
    const r = parseExif(tiff, 0);
    expect(r.warnings.join(' ')).toMatch(/cyclic/);
  });
  it('unknown format and oversize are rejected', () => {
    expect(parseMedia(new Uint8Array([1, 2, 3])).ok).toBe(false);
    expect(parseMedia(syntheticJpeg(), 10).ok).toBe(false);
  });
});
