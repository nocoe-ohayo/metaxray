import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat, audit } from '../../src/audit/index.js';
import { walkBoxes, flatten } from '../../src/audit/formats/isobmff.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { syntheticHeic } from '../../src/fixtures/synthetic.js';

describe('isobmff/heic', () => {
  it('sniffs HEIF brand and walks nested boxes', () => {
    const b = syntheticHeic();
    expect(sniffFormat(b)).toBe('heic');
    const w = walkBoxes(b);
    expect(w.ok).toBe(true);
    if (!w.ok) return;
    const paths = [...flatten(w.value.roots)].map((n) => n.path);
    expect(paths).toEqual(expect.arrayContaining([
      'ftyp', 'meta', 'meta/iinf', 'meta/iinf/infe', 'meta/iloc',
      'meta/iprp/ipco/ispe', 'meta/iprp/ipco/colr', 'mdat', 'udta', 'udta/©xyz', 'TRAILING',
    ]));
  });

  it('extracts Exif GPS via iloc, XMP item, udta GPS, ICC, dimensions', () => {
    const p = parseMedia(syntheticHeic());
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.format).toBe('heic');
    expect(p.value.dimensions).toEqual({ width: 4032, height: 3024 });
    const keys = p.value.tags.map((t) => t.key);
    expect(keys).toEqual(expect.arrayContaining(
      ['GPSLatitudeDecimal', 'Make', 'XMP', 'GPSPosition', 'CreateDate', 'ICCProfile']));
    const rules = p.value.findings.map((f) => f.ruleId);
    expect(rules).toContain('META-GPS-001');
    expect(rules).toContain('META-XMP-005');
    expect(rules).toContain('META-ICC-007');
    expect(rules).toContain('META-TRAIL-008');
  });

  it('lossless scrub zeroes in place, preserves offsets, clears HIGH on re-audit', async () => {
    const b = syntheticHeic();
    const before = await audit(b);
    expect(before.ok).toBe(true);
    if (!before.ok) return;
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    // Only trailing bytes change length; image bytes survive untouched.
    expect(s.value.bytes.byteLength).toBe(b.byteLength - 'TRAILING-FAKE'.length);
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).toContain('FAKE-HEVC-IMAGE-BYTES');
    expect(text).not.toContain('FakeCam');
    expect(text).not.toContain('FakeEditor');
    expect(text).not.toContain('+37.7750');
    expect(s.value.removedSegments).toEqual(expect.arrayContaining(['Exif-item', 'mime-item', 'udta', 'TRAILING']));
    const v = await verify(before.value, s.value.bytes);
    expect(v.ok).toBe(true);
    if (v.ok) {
      expect(v.value.high_risk_cleared).toBe(true);
      expect(v.value.retained_findings).toHaveLength(0);
    }
  });

  it('rejects truncated / overflowing boxes without throwing', () => {
    const b = syntheticHeic();
    const truncated = b.subarray(0, 40); // cuts inside meta
    expect(parseMedia(truncated).ok).toBe(false);
    const evil = new Uint8Array(b);
    new DataView(evil.buffer).setUint32(0, 0xffffffff, false); // ftyp size overflow
    expect(parseMedia(evil).ok).toBe(false);
    const largesize = new Uint8Array(b);
    new DataView(largesize.buffer).setUint32(0, 1, false); // size==1, largesize = next 8 bytes
    expect(parseMedia(largesize).ok).toBe(false);
  });

  it('non-HEIF ISO-BMFF brand is not claimed as heic', () => {
    const b = new Uint8Array(syntheticHeic());
    b.set(new TextEncoder().encode('mp42'), 8);
    // mp42 is an MP4 brand: claimed as mp4 now, still never as heic
    expect(sniffFormat(b)).toBe('mp4');
  });
});
