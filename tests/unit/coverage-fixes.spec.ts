import { describe, it, expect, vi, afterEach } from 'vitest';
import { audit, parseMedia } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { sanitizeTranscode, MAX_PIXELS, exceedsPixelCap } from '../../src/sanitize/transcode.js';
import { verify } from '../../src/verify/verify.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import { renderHtmlReport } from '../../src/report/html.js';
import {
  syntheticJpeg, syntheticPng, syntheticWebp, syntheticHeic,
} from '../../src/fixtures/synthetic.js';

// Regression tests for the byte-coverage round: Mode B decode-bomb
// pre-check, unaccounted-byte accounting, PNG/WebP duplicate chunks,
// WebP pad/reserved bytes, JPEG DAC/DHP/EXP fixed forms.

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);

async function scrubAndReaudit(bytes: Uint8Array) {
  const before = await audit(bytes);
  if (!before.ok) throw new Error(before.error.message);
  const scrubbed = sanitizeLossless(bytes);
  if (!scrubbed.ok) throw new Error(scrubbed.error.message);
  const v = await verify(before.value, scrubbed.value.bytes);
  if (!v.ok) throw new Error(v.error.message);
  return { before: before.value, scrubbed: scrubbed.value, verify: v.value };
}

const jpegSeg = (marker: number, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff; out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
};
const sof = (): Uint8Array => jpegSeg(0xc0, new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]));
const sos = (scan: Uint8Array): Uint8Array =>
  concat([jpegSeg(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])), scan]);

const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const ihdrChunk = (colourType: number, w = 1, h = 1): Uint8Array => {
  const ihdr = new Uint8Array(13);
  const dv = new DataView(ihdr.buffer);
  dv.setUint32(0, w, false); dv.setUint32(4, h, false); ihdr[8] = 8; ihdr[9] = colourType;
  return pngChunk('IHDR', ihdr);
};
const idat = (): Uint8Array =>
  pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1]));

const riffChunk = (type: string, data: Uint8Array, padByte = 0): Uint8Array => {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  out.set(enc(type), 0);
  new DataView(out.buffer).setUint32(4, data.byteLength, true);
  out.set(data, 8);
  if (pad) out[8 + data.byteLength] = padByte;
  return out;
};
const webpFile = (chunks: Uint8Array[]): Uint8Array => {
  const body = concat([enc('WEBP'), ...chunks]);
  const header = new Uint8Array(8);
  header.set(enc('RIFF'));
  new DataView(header.buffer).setUint32(4, body.byteLength, true);
  return concat([header, body]);
};
const vp8l = (padByte = 0): Uint8Array =>
  riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]), padByte);
const vp8x = (flags: number, w = 1, h = 1, reserved = new Uint8Array(3)): Uint8Array => {
  const data = new Uint8Array(10);
  data[0] = flags; data.set(reserved, 1);
  data[4] = (w - 1) & 0xff; data[5] = ((w - 1) >> 8) & 0xff; data[6] = ((w - 1) >> 16) & 0xff;
  data[7] = (h - 1) & 0xff; data[8] = ((h - 1) >> 8) & 0xff; data[9] = ((h - 1) >> 16) & 0xff;
  return riffChunk('VP8X', data);
};

const box = (type: string, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + payload.byteLength);
  new DataView(out.buffer).setUint32(0, out.byteLength, false);
  out.set([...type].map((c) => c.charCodeAt(0) & 0xff), 4);
  out.set(payload, 8);
  return out;
};
const fullBox = (type: string, version: number, payload: Uint8Array): Uint8Array =>
  box(type, concat([new Uint8Array([version, 0, 0, 0]), payload]));
const u32be = (v: number): Uint8Array => {
  const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, v, false); return o;
};

describe('byte coverage accounting', () => {
  it('every byte of the synthetic samples is attributed, none unaccounted', async () => {
    for (const bytes of [syntheticJpeg(), syntheticPng(), syntheticWebp(), syntheticHeic()]) {
      const r = await audit(bytes);
      if (!r.ok) throw new Error(r.error.message);
      const c = r.value.byte_coverage;
      expect(c.total_bytes).toBe(r.value.byte_size);
      expect(c.image_bytes + c.structural_bytes + c.metadata_bytes
        + c.trailing_bytes + c.unaccounted_bytes).toBe(c.total_bytes);
      expect(c.unaccounted_bytes).toBe(0);
      expect(c.unaccounted_pct).toBe(0);
      // JSON receipt carries the same stats.
      expect(JSON.parse(JSON.stringify(r.value)).byte_coverage).toEqual(c);
    }
    const r = await audit(syntheticJpeg());
    if (!r.ok) throw new Error(r.error.message);
    expect(renderHtmlReport(r.value)).toContain('Byte coverage');
    expect(renderHtmlReport(r.value)).toContain('unaccounted 0');
  });

  it('jpeg marker fill bytes are unaccounted, reported, and dropped', async () => {
    const bytes = concat([
      new Uint8Array([0xff, 0xd8, 0xff]), // SOI + one fill byte
      jpegSeg(0xe0, enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0')),
      sof(), sos(new Uint8Array([0x00, 0xff, 0xd9])),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.byte_coverage.unaccounted_bytes).toBe(1);
    expect(before.byte_coverage.unaccounted_nonzero_bytes).toBe(1);
    expect(before.findings.map((f) => f.ruleId)).toContain('META-UNACCOUNTED-010');
    expect(scrubbed.removedSegments).toContain('UNACCOUNTED');
    expect(v.post_scrub_residual_score).toBe(0);
    expect(v.output_report.byte_coverage.unaccounted_bytes).toBe(0);
  });

  it('png leftover bytes after the last chunk are unaccounted and truncated', async () => {
    const bytes = concat([PNG_SIG, ihdrChunk(2), idat(), enc('XYZ')]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.byte_coverage.unaccounted_bytes).toBe(3);
    expect(before.findings.map((f) => f.ruleId)).toContain('META-UNACCOUNTED-010');
    expect(latin1(scrubbed.bytes)).not.toContain('XYZ');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('webp leftover bytes inside the RIFF size are unaccounted and dropped', async () => {
    const base = webpFile([vp8l()]);
    const bytes = concat([base, enc('XYZ')]);
    new DataView(bytes.buffer, bytes.byteOffset)
      .setUint32(4, bytes.byteLength - 8, true); // RIFF size now covers XYZ
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.byte_coverage.unaccounted_bytes).toBe(3);
    expect(before.findings.map((f) => f.ruleId)).toContain('META-UNACCOUNTED-010');
    expect(latin1(scrubbed.bytes)).not.toContain('XYZ');
    expect(v.post_scrub_residual_score).toBe(0);
  });
});

describe('mode B decode-bomb guard', () => {
  afterEach(() => vi.unstubAllGlobals());

  const pngOfSize = (w: number, h: number): Uint8Array => concat([
    PNG_SIG, ihdrChunk(2, w, h), idat(), pngChunk('IEND', new Uint8Array(0)),
  ]);

  it('cap is 40 MP and the boundary is exact', () => {
    expect(MAX_PIXELS).toBe(40_000_000);
    expect(exceedsPixelCap(8000, 5000)).toBe(false); // exactly 40 MP
    expect(exceedsPixelCap(8001, 5000)).toBe(true);
  });

  it('declared oversize is refused before createImageBitmap runs', async () => {
    const decode = vi.fn(async () => { throw new Error('must not decode'); });
    vi.stubGlobal('createImageBitmap', decode);
    vi.stubGlobal('document', {});
    const r = await sanitizeTranscode(pngOfSize(10_000, 5_000)); // 50 MP declared
    expect(r.ok).toBe(false);
    if (!r.ok) {
      expect(r.error.code).toBe('TOO_LARGE');
      expect(r.error.message).toMatch(/Declared image size/);
    }
    expect(decode).not.toHaveBeenCalled();
  });

  it('declared size at the cap is not refused by the pre-check', async () => {
    // No document stub: in Node this stops at the environment check,
    // which only happens after the declared-size pre-check passes.
    const r = await sanitizeTranscode(pngOfSize(8000, 5000));
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.code).toBe('UNSUPPORTED_ENV');
  });

  it('a header that understates its size is caught after decode', async () => {
    const close = vi.fn();
    vi.stubGlobal('document', {});
    vi.stubGlobal('createImageBitmap', vi.fn(async () => ({
      width: 10_000, height: 5_000, close,
    })));
    const r = await sanitizeTranscode(pngOfSize(10, 10)); // declares 10x10
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error.code).toBe('TOO_LARGE');
    expect(close).toHaveBeenCalled();
  });
});

describe('jpeg DAC/DHP/EXP fixed forms', () => {
  it('malformed DAC/DHP/EXP tails are reported and rebuilt canonical', async () => {
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]),
      jpegSeg(0xcc, new Uint8Array([0, 1, 0x53])),                    // DAC odd length
      jpegSeg(0xde, concat([new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0]), enc('SECRET')])),
      jpegSeg(0xdf, new Uint8Array([1, 0x53])),                       // EXP too long
      sof(), sos(new Uint8Array([0x00, 0xff, 0xd9])),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    const keys = before.findings.map((f) => f.key);
    expect(keys).toContain('UnknownMarkerFFCC');
    expect(keys).toContain('UnknownMarkerFFDE');
    expect(keys).toContain('UnknownMarkerFFDF');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET');
    expect(v.post_scrub_residual_score).toBe(0);
    // Canonical segments survive: DAC 2-byte entry, EXP 1 byte.
    const kinds = v.output_report.structural_segments.map((s) => s.kind);
    expect(kinds).toEqual(expect.arrayContaining(['FFCC', 'FFDE', 'FFDF']));
  });

  it('well-formed DAC/DHP/EXP are kept without findings', async () => {
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]),
      jpegSeg(0xcc, new Uint8Array([0, 1])),
      jpegSeg(0xde, new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0])),
      jpegSeg(0xdf, new Uint8Array([1])),
      sof(), sos(new Uint8Array([0x00, 0xff, 0xd9])),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings).toHaveLength(0);
    expect(scrubbed.bytes.byteLength).toBe(bytes.byteLength);
    expect(v.post_scrub_residual_score).toBe(0);
  });
});

describe('png duplicate singleton chunks', () => {
  it('second IHDR/PLTE/gAMA are reported and dropped; first wins', async () => {
    const gamaA = new Uint8Array([0, 1, 2, 3]);
    const bytes = concat([
      PNG_SIG,
      ihdrChunk(2),                                   // truecolour 1x1
      pngChunk('PLTE', new Uint8Array([1, 2, 3])),
      pngChunk('gAMA', gamaA),
      pngChunk('gAMA', new Uint8Array([9, 9, 9, 9])), // duplicate
      pngChunk('PLTE', new Uint8Array([7, 7, 7])),    // duplicate
      ihdrChunk(6, 9, 9),                             // duplicate, RGBA 9x9
      pngChunk('tRNS', new Uint8Array(6)),            // legal for type 2
      idat(), pngChunk('IEND', new Uint8Array(0)),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    // The second IHDR must not rewrite dimensions or colour type:
    // tRNS stays legal (6 bytes, truecolour) instead of being
    // judged against colour type 6, where tRNS is forbidden.
    expect(before.dimensions).toEqual({ width: 1, height: 1 });
    const keys = before.findings.map((f) => f.key);
    expect(keys).toContain('DuplicateChunkIHDR');
    expect(keys).toContain('DuplicateChunkPLTE');
    expect(keys).toContain('DuplicateChunkgAMA');
    expect(keys).not.toContain('AncillaryChunktRNS');
    const outKinds = v.output_report.structural_segments.map((s) => s.kind);
    expect(outKinds.filter((k) => k === 'IHDR')).toHaveLength(1);
    expect(outKinds.filter((k) => k === 'PLTE')).toHaveLength(1);
    expect(outKinds.filter((k) => k === 'gAMA')).toHaveLength(1);
    expect(outKinds).toContain('tRNS');
    const gama = v.output_report.structural_segments.find((s) => s.kind === 'gAMA')!;
    expect([...scrubbed.bytes.subarray(gama.offset + 8, gama.offset + 12)])
      .toEqual([...gamaA]);
    expect(v.post_scrub_residual_score).toBe(0);
  });
});

describe('webp pad / reserved / duplicates', () => {
  it('nonzero pad byte is reported and zeroed', async () => {
    const bytes = webpFile([vp8l(0xab)]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('NonZeroPadVP8L');
    expect(scrubbed.bytes[scrubbed.bytes.byteLength - 1]).toBe(0);
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('nonzero pad inside an ANMF frame is reported and zeroed', async () => {
    const anmf = riffChunk('ANMF', concat([new Uint8Array(16), vp8l(0x77)]));
    const bytes = webpFile([vp8x(0x02), riffChunk('ANIM', new Uint8Array(6)), anmf]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('NonZeroPadANMF/VP8L');
    expect(latin1(scrubbed.bytes)).toContain('ANMF');
    expect(v.post_scrub_residual_score).toBe(0);
    expect(v.output_report.byte_coverage.unaccounted_nonzero_bytes).toBe(0);
  });

  it('VP8X reserved bytes and flag bits are reported and cleared', async () => {
    const bytes = webpFile([
      vp8x(0xc1, 1, 1, new Uint8Array([1, 2, 3])), vp8l(),
    ]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('ReservedBytesVP8X');
    const seg = v.output_report.structural_segments.find((s) => s.kind === 'VP8X')!;
    const data = scrubbed.bytes.subarray(seg.offset + 8, seg.offset + 18);
    expect(data[0]).toBe(0);
    expect([...data.subarray(1, 4)]).toEqual([0, 0, 0]);
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('duplicate VP8X/ANIM are reported and dropped; first wins', async () => {
    const bytes = webpFile([
      vp8x(0x02, 1, 1),
      riffChunk('ANIM', new Uint8Array(6)),
      vp8x(0x02, 100, 100),
      riffChunk('ANIM', new Uint8Array([9, 9, 9, 9, 9, 9])),
      vp8l(),
    ]);
    const { before, verify: v } = await scrubAndReaudit(bytes);
    expect(before.dimensions).toEqual({ width: 1, height: 1 });
    const keys = before.findings.map((f) => f.key);
    expect(keys).toContain('DuplicateChunkVP8X');
    expect(keys).toContain('DuplicateChunkANIM');
    const outKinds = v.output_report.structural_segments.map((s) => s.kind);
    expect(outKinds.filter((k) => k === 'VP8X')).toHaveLength(1);
    // No ANMF frames in this file, so ANIM does not survive either
    // (animation flag/chunk must not outlive the frames).
    expect(outKinds.filter((k) => k === 'ANIM')).toHaveLength(0);
    expect(v.post_scrub_residual_score).toBe(0);
  });
});

// ---- HEIC coverage ---------------------------------------------------------

/** Synthetic HEIC with `gap` bytes spliced into mdat past every item
 *  extent (mdat size patched, iloc offsets before the gap stay valid). */
function heicWithMdatGap(gap: Uint8Array): { bytes: Uint8Array; gapAt: number } {
  const base = syntheticHeic();
  const p = parseMedia(base);
  if (!p.ok) throw new Error(p.error.message);
  const mdat = p.value.segments.find((s) => s.kind === 'mdat')!;
  const gapAt = mdat.offset + mdat.length;
  const bytes = concat([base.subarray(0, gapAt), gap, base.subarray(gapAt)]);
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  dv.setUint32(mdat.offset, mdat.length + gap.byteLength, false);
  return { bytes, gapAt };
}
const stripTrailing = (b: Uint8Array): Uint8Array =>
  b.subarray(0, b.byteLength - 'TRAILING-FAKE'.length);

describe('heic byte coverage', () => {
  it('unreferenced gap inside fixed-size mdat is reported and zeroed', async () => {
    const gap = enc('SECRET-MDAT-GAP');
    const { bytes } = heicWithMdatGap(gap);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.byte_coverage.unaccounted_bytes).toBe(gap.byteLength);
    expect(before.byte_coverage.unaccounted_nonzero_bytes).toBe(gap.byteLength);
    expect(before.byte_coverage.unaccounted_pct).toBeGreaterThan(0);
    expect(before.findings.map((f) => f.ruleId)).toContain('META-UNACCOUNTED-010');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-MDAT-GAP');
    expect(latin1(scrubbed.bytes)).toContain('FAKE-HEVC-IMAGE-BYTES');
    // Gap zeroed in place; only the synthetic trailing bytes truncate.
    expect(scrubbed.bytes.byteLength)
      .toBe(bytes.byteLength - 'TRAILING-FAKE'.length);
    // After zeroing, the gap is still unaccounted structurally but
    // holds nothing, so the re-audit scores 0.
    expect(v.output_report.byte_coverage.unaccounted_bytes).toBe(gap.byteLength);
    expect(v.output_report.byte_coverage.unaccounted_nonzero_bytes).toBe(0);
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('mdat bytes referenced by sample tables are image data, kept', async () => {
    const gap = enc('FRAME-DATA-1234');
    const { bytes, gapAt } = heicWithMdatGap(gap);
    const stbl = box('stbl', concat([
      fullBox('stsc', 0, concat([u32be(1), u32be(1), u32be(1), u32be(1)])),
      fullBox('stsz', 0, concat([u32be(gap.byteLength), u32be(1)])),
      fullBox('stco', 0, concat([u32be(1), u32be(gapAt)])),
    ]));
    const moov = box('moov', box('trak', box('mdia', box('minf', stbl))));
    const file = concat([stripTrailing(bytes), moov]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(file);
    expect(before.byte_coverage.unaccounted_nonzero_bytes).toBe(0);
    expect(before.findings.map((f) => f.ruleId)).not.toContain('META-UNACCOUNTED-010');
    expect(latin1(scrubbed.bytes)).toContain('FRAME-DATA-1234');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('fragmented layout: mdat accounted wholesale with a warning, not zeroed', async () => {
    const gap = enc('FRAME-DATA-1234');
    const { bytes } = heicWithMdatGap(gap);
    // 真 fragmented：moof/traf/trun 带样本。空 moof 不算（见新测试）。
    const trun = fullBox('trun', 0, u32be(1));
    const file = concat([stripTrailing(bytes),
      box('moof', box('traf', trun))]);
    const { before, scrubbed } = await scrubAndReaudit(file);
    expect(before.warnings.join(' ')).toMatch(/not mappable/);
    expect(before.byte_coverage.unaccounted_nonzero_bytes).toBe(0);
    expect(latin1(scrubbed.bytes)).toContain('FRAME-DATA-1234');
    expect(scrubbed.warnings.join(' ')).toMatch(/not mappable/);
  });

  it('count-driven box tail (stts) is reported and zeroed', async () => {
    const stts = fullBox('stts', 0, concat([
      u32be(1), u32be(1), u32be(1000), enc('SECRET-STTS-TAIL'),
    ]));
    const moov = box('moov', box('trak', box('mdia', box('minf', box('stbl', stts)))));
    const file = concat([stripTrailing(syntheticHeic()), moov]);
    const { before, scrubbed, verify: v } = await scrubAndReaudit(file);
    expect(before.findings.map((f) => f.key)).toContain('UnknownBoxstts');
    expect(latin1(scrubbed.bytes)).not.toContain('SECRET-STTS-TAIL');
    expect(v.post_scrub_residual_score).toBe(0);
  });

  it('nonzero reserved FullBox flag bytes are reported and zeroed', async () => {
    const bytes = new Uint8Array(syntheticHeic());
    const p = parseMedia(bytes);
    if (!p.ok) throw new Error(p.error.message);
    const meta = p.value.segments.find((s) => s.kind === 'meta')!;
    bytes[meta.offset + 8 + 1] = 0xab; // meta version/flags: flags must be 0
    const { before, scrubbed, verify: v } = await scrubAndReaudit(bytes);
    expect(before.findings.map((f) => f.key)).toContain('ReservedBytesBox');
    expect(scrubbed.bytes[meta.offset + 8 + 1]).toBe(0);
    expect(v.post_scrub_residual_score).toBe(0);
  });
});
