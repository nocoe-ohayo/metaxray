import { describe, it, expect } from 'vitest';
import { parseMedia } from '../../src/audit/index.js';
import { VP8X_FLAG } from '../../src/audit/formats/webp.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { syntheticWebp } from '../../src/fixtures/synthetic.js';

describe('webp', () => {
  it('detects EXIF/XMP/ICCP chunks and trailing bytes', () => {
    const p = parseMedia(syntheticWebp());
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.segments.map((s) => s.kind)).toEqual(
      expect.arrayContaining(['VP8X', 'ICCP', 'EXIF', 'XMP', 'VP8L', 'TRAILING']));
    expect(p.value.findings.map((f) => f.ruleId)).toContain('META-GPS-001');
  });
  it('scrub drops metadata chunks, clears VP8X flags, fixes RIFF size', () => {
    const s = sanitizeLossless(syntheticWebp());
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const out = s.value.bytes;
    const riffSize = new DataView(out.buffer, out.byteOffset).getUint32(4, true);
    expect(riffSize).toBe(out.byteLength - 8);
    const p = parseMedia(out);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.segments.map((x) => x.kind)).toEqual(['RIFF', 'VP8X', 'VP8L']);
      expect(p.value.findings).toHaveLength(0);
    }
    // VP8X flags byte: EXIF/XMP/ICC bits cleared
    const vp8x = out.subarray(12);
    expect(vp8x[8]! & (VP8X_FLAG.EXIF | VP8X_FLAG.XMP | VP8X_FLAG.ICC)).toBe(0);
  });
});
