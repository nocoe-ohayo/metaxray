import { describe, it, expect } from 'vitest';
import { parseMedia, audit } from '../../src/audit/index.js';
import { parseExif } from '../../src/audit/exif.js';
import { crc32 } from '../../src/audit/formats/png.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { processBatch } from '../../src/batch/batch.js';
import { syntheticJpeg, syntheticPng, syntheticWebp, syntheticHeic, buildIccProfile } from '../../src/fixtures/synthetic.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const jpegSeg = (marker: number, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff; out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
};
/** Insert segments right after SOI of the synthetic JPEG. */
const jpegWith = (...segs: Uint8Array[]): Uint8Array => {
  const base = syntheticJpeg();
  return concat([base.subarray(0, 2), ...segs, base.subarray(2)]);
};
const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const box = (type: string, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + payload.byteLength);
  new DataView(out.buffer).setUint32(0, out.byteLength, false);
  out.set([...type].map((c) => c.charCodeAt(0) & 0xff), 4);
  out.set(payload, 8);
  return out;
};

describe('review fixes: jpeg', () => {
  it('JFXX thumbnail APP0 is reported and dropped (JFIF APP0 kept)', () => {
    const b = jpegWith(jpegSeg(0xe0, enc('JFXX\0\x10FAKE-THUMBNAIL')));
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.map((f) => f.ruleId)).toContain('META-THUMB-006');
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(latin1(s.value.bytes)).not.toContain('FAKE-THUMBNAIL');
      expect(latin1(s.value.bytes)).toContain('JFIF');
    }
  });

  it('keepIcc keeps ICC_PROFILE APP2 but not MP Extension APP2', () => {
    const b = jpegWith(
      jpegSeg(0xe2, concat([enc('ICC_PROFILE\0\x01\x01'), buildIccProfile()])),
      jpegSeg(0xe2, enc('MP Extension\0fake-mpf-index')),
    );
    const s = sanitizeLossless(b, { keepIcc: true });
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(latin1(s.value.bytes)).toContain('ICC_PROFILE');
    expect(latin1(s.value.bytes)).not.toContain('MP Extension');
  });

  it('ExtendedXMP segment and COM free text are findings', () => {
    const b = jpegWith(jpegSeg(0xe1,
      enc('http://ns.adobe.com/xmp/extension/\0fake-extended-xmp')));
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const rules = p.value.findings.map((f) => f.ruleId);
    expect(rules).toContain('META-XMP-005');
    expect(rules).toContain('META-TEXT-009'); // synthetic COM comment
  });
});

describe('review fixes: png/webp unknown carriers', () => {
  it('unknown ancillary PNG chunk is reported + dropped; tRNS kept', () => {
    const base = syntheticPng();
    const idatAt = latin1(base).indexOf('IDAT') - 4;
    const b = concat([
      base.subarray(0, idatAt),
      pngChunk('prVt', enc('hidden-secret')),
      pngChunk('tRNS', new Uint8Array([0, 0, 0, 0, 0, 0])), // truecolour tRNS is exactly 6, before IDAT
      base.subarray(idatAt),
    ]);
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.map((f) => f.ruleId)).toContain('META-TEXT-009');
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const kinds = parseMedia(s.value.bytes);
    expect(kinds.ok).toBe(true);
    if (kinds.ok) {
      expect(kinds.value.segments.map((x) => x.kind)).toContain('tRNS');
      expect(kinds.value.segments.map((x) => x.kind)).not.toContain('prVt');
    }
    expect(latin1(s.value.bytes)).not.toContain('hidden-secret');
  });

  it('unknown WebP chunk is reported + dropped; VP8L dimensions parsed', () => {
    const base = syntheticWebp();
    const body = base.subarray(0, base.byteLength - 'TAIL'.length);
    const chunk = concat([enc('abcd'), new Uint8Array([6, 0, 0, 0]), enc('secret')]);
    const b = concat([body, chunk]);
    new DataView(b.buffer, b.byteOffset).setUint32(4, b.byteLength - 8, true);
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.map((f) => f.ruleId)).toContain('META-TEXT-009');
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) expect(latin1(s.value.bytes)).not.toContain('secret');
  });

  it('WebP chunk crossing RIFF boundary becomes trailing, not overlap', () => {
    const b = new Uint8Array(syntheticWebp());
    const at = latin1(b).indexOf('VP8L');
    // Inflate VP8L length so it extends past the RIFF size into 'TAIL'.
    new DataView(b.buffer, b.byteOffset).setUint32(at + 4, 9, true);
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.warnings.join(' ')).toMatch(/overruns RIFF/);
    expect(p.value.findings.map((f) => f.ruleId)).toContain('META-TRAIL-008');
    // VP8L 被截断后输出没图片数据了，scrub 报错、不报 ok
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(false);
  });
});

describe('review fixes: heic', () => {
  it('nested container leftover is zeroed, not truncated through mdat', () => {
    const ftyp = box('ftyp', concat([enc('heic'), new Uint8Array(4), enc('heic')]));
    const udta = box('udta', concat([box('©day', enc('2026-01-01')), enc('PAD')]));
    const mdat = box('mdat', enc('IMAGE-DATA-AFTER-UDTA'));
    const b = concat([ftyp, udta, mdat]);
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    // No item or sample table references this mdat payload, so byte
    // coverage calls it unaccounted rather than image data.
    if (p.ok) {
      expect(p.value.findings.map((f) => f.ruleId)).toContain('META-UNACCOUNTED-010');
      expect(p.value.coverage.unaccounted_nonzero_bytes)
        .toBe('IMAGE-DATA-AFTER-UDTA'.length);
    }
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    // Zeroed in place, never truncated: offsets after it must not move.
    expect(s.value.bytes.byteLength).toBe(b.byteLength);
    expect(latin1(s.value.bytes)).not.toContain('IMAGE-DATA-AFTER-UDTA');
    expect(latin1(s.value.bytes)).not.toContain('2026-01-01');
  });

  it('non-zero free box payload is reported and zeroed', () => {
    const base = syntheticHeic();
    const cut = base.byteLength - 'TRAILING-FAKE'.length;
    const b = concat([base.subarray(0, cut), box('free', enc('LEFTOVER-SECRET')), base.subarray(cut)]);
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (p.ok) expect(p.value.tags.map((t) => t.key)).toContain('FreeBox');
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) expect(latin1(s.value.bytes)).not.toContain('LEFTOVER-SECRET');
  });

  it('iloc item with data_reference_index != 0 is never parsed; gap bytes still zeroed', () => {
    const b = new Uint8Array(syntheticHeic());
    const ilocAt = latin1(b).indexOf('iloc');
    const itemsStart = ilocAt + 4 + 4 + 2 + 2; // payload + fullbox + sizes + count
    // Item 2 (Exif) data_reference_index at itemsStart + 14 + 2.
    new DataView(b.buffer, b.byteOffset).setUint16(itemsStart + 14 + 2, 1, false);
    const p = parseMedia(b);
    expect(p.ok).toBe(true);
    if (p.ok) expect(p.value.warnings.join(' ')).toMatch(/externally\/idat-referenced/);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    // The external item itself is not scrubbed (its extents are not
    // file offsets), but the EXIF bytes sitting unreferenced in this
    // file's mdat are unaccounted and get zeroed like any other gap.
    // Referenced image bytes are untouched.
    expect(latin1(s.value.bytes)).not.toContain('FakeCam');
    expect(latin1(s.value.bytes)).toContain('FAKE-HEVC-IMAGE-BYTES');
    expect(s.value.warnings.join(' ')).toMatch(/not scrubbed/);
  });
});

describe('review fixes: exif types', () => {
  it('SSHORT / SLONG / SRATIONAL decode with sign and correct sizes', () => {
    // TIFF LE, IFD0 with 3 entries: SSHORT -2, SLONG -70000, SRATIONAL -1/2.
    const buf = new Uint8Array(8 + 2 + 3 * 12 + 4 + 8);
    const dv = new DataView(buf.buffer);
    buf.set(enc('II')); dv.setUint16(2, 42, true); dv.setUint32(4, 8, true);
    dv.setUint16(8, 3, true);
    const entry = (i: number, tag: number, type: number, count: number, value: number): void => {
      const e = 10 + i * 12;
      dv.setUint16(e, tag, true); dv.setUint16(e + 2, type, true);
      dv.setUint32(e + 4, count, true); dv.setUint32(e + 8, value, true);
    };
    entry(0, 0x0100, 8, 1, 0xfffe);            // SSHORT -2 inline
    entry(1, 0x0101, 9, 1, (-70000) >>> 0);    // SLONG inline
    entry(2, 0x011a, 10, 1, 8 + 2 + 36 + 4);   // SRATIONAL at offset 50
    dv.setInt32(50, -1, true); dv.setInt32(54, 2, true);
    const r = parseExif(buf, 0);
    const byKey = new Map(r.tags.map((t) => [t.key, t.value]));
    expect(byKey.get('ImageWidth')).toBe('-2');
    expect(byKey.get('ImageLength')).toBe('-70000');
    expect(Number(byKey.get('XResolution'))).toBeCloseTo(-0.5); // 0x011a has a name now
  });
});

describe('review fixes: verify/batch', () => {
  it('removed_findings is a multiset diff; damaged output fails integrity', async () => {
    const input = syntheticJpeg();
    const before = await audit(input);
    expect(before.ok).toBe(true);
    if (!before.ok) return;
    const gps = before.value.findings.find((f) => f.key === 'GPSCoordinates')!;
    const doubled = { ...before.value, findings: [gps, gps] };
    const v = await verify(doubled, input); // one aggregated GPS finding retained
    expect(v.ok).toBe(true);
    if (v.ok) expect(v.value.removed_findings).toHaveLength(1);

    const s = sanitizeLossless(input);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const noEoi = s.value.bytes.subarray(0, s.value.bytes.byteLength - 2);
    const v2 = await verify(before.value, noEoi);
    expect(v2.ok).toBe(true);
    if (v2.ok) expect(v2.value.integrity_verified).toBe(false);
  });

  it('batch survives NaN concurrency and a throwing progress callback', async () => {
    const r = await processBatch(
      [{ name: 'a.jpg', bytes: syntheticJpeg() }],
      { concurrency: Number.NaN, onProgress: () => { throw new Error('boom'); } },
    );
    expect(r.summary.succeeded).toBe(1);
    const auditOnly = await processBatch(
      [{ name: 'a.jpg', bytes: syntheticJpeg() }], { mode: 'audit' });
    expect(auditOnly.summary.totalBytesOut).toBe(auditOnly.summary.totalBytesIn);
  });
});
