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

const attr = (name: string, type: string, value: Uint8Array): Uint8Array => {
  const head = new Uint8Array(enc(name).byteLength + enc(type).byteLength + 6);
  head.set(enc(name));
  head.set(enc(type), enc(name).byteLength + 1);
  new DataView(head.buffer).setInt32(head.byteLength - 4, value.byteLength, true);
  return cat(head, value);
};
const i32s = (...ns: number[]): Uint8Array => {
  const out = new Uint8Array(ns.length * 4);
  const dv = new DataView(out.buffer);
  ns.forEach((n, i) => dv.setInt32(i * 4, n, true));
  return out;
};
const f32 = (n: number): Uint8Array => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setFloat32(0, n, true);
  return out;
};
// One channel "Y", half float, sampling 1x1, reserved bytes settable.
const channels = (reserved = [0, 0, 0]): Uint8Array => {
  const entry = new Uint8Array(2 + 16);
  entry.set(enc('Y'));
  const dv = new DataView(entry.buffer);
  dv.setInt32(2, 1, true); // half
  entry[7] = reserved[0]!; entry[8] = reserved[1]!; entry[9] = reserved[2]!;
  dv.setInt32(10, 1, true);
  dv.setInt32(14, 1, true);
  return cat(entry, new Uint8Array([0]));
};
// 4x2, compression none => 2 chunks, one scanline each.
const exr = (opts: {
  extraAttrs?: Uint8Array[]; flags?: number; gap?: Uint8Array;
  trailing?: Uint8Array; reserved?: number[]; chunkY?: number[];
} = {}): Uint8Array => {
  const head = cat(
    new Uint8Array([0x76, 0x2f, 0x31, 0x01, 2, opts.flags ?? 0, 0, 0]),
    attr('channels', 'chlist', channels(opts.reserved)),
    attr('compression', 'compression', new Uint8Array([0])),
    attr('dataWindow', 'box2i', i32s(0, 0, 3, 1)),
    attr('displayWindow', 'box2i', i32s(0, 0, 3, 1)),
    attr('lineOrder', 'lineOrder', new Uint8Array([0])),
    attr('pixelAspectRatio', 'float', f32(1)),
    attr('screenWindowCenter', 'v2f', cat(f32(0), f32(0))),
    attr('screenWindowWidth', 'float', f32(1)),
    ...(opts.extraAttrs ?? []),
    new Uint8Array([0]),
  );
  const chunk = (y: number, fill: number): Uint8Array => {
    const data = new Uint8Array(8).fill(fill); // 4 half pixels
    return cat(i32s(y, data.byteLength), data);
  };
  const c0 = chunk(opts.chunkY?.[0] ?? 0, 0x11);
  const c1 = chunk(opts.chunkY?.[1] ?? 1, 0x22);
  const gap = opts.gap ?? new Uint8Array(0);
  const tableAt = head.byteLength;
  const table = new Uint8Array(16);
  const dv = new DataView(table.buffer);
  dv.setBigUint64(0, BigInt(tableAt + 16), true);
  dv.setBigUint64(8, BigInt(tableAt + 16 + c0.byteLength + gap.byteLength), true);
  return cat(head, table, c0, gap, c1, opts.trailing ?? new Uint8Array(0));
};

describe('exr', () => {
  it('clean exr sniffs, no findings, scrub byte-identical', () => {
    const f = exr();
    expect(sniffFormat(f)).toBe('exr');
    const p = parseMedia(f);
    expect(p.ok && p.value.dimensions).toEqual({ width: 4, height: 2 });
    expect(p.ok && p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('owner/comments/gps/preview/writer cut, chunks verbatim', () => {
    const f = exr({
      extraAttrs: [
        attr('owner', 'string', enc('Fake Owner')),
        attr('comments', 'string', enc(`oops ${TOKEN}`)),
        attr('latitude', 'float', f32(37.775)),
        attr('longitude', 'float', f32(-122.419)),
        attr('altitude', 'float', f32(12)),
        attr('capDate', 'string', enc('2026:12:20 11:00:00')),
        attr('preview', 'preview', new Uint8Array(4 + 4 + 16).fill(7)),
        attr('writer', 'string', enc('SomeRenderer 9.9')),
        attr('customFarmPath', 'string', enc('/home/fake/render/job1')),
      ],
    });
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const gps = p.value.findings.find((x) => x.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
    expect(gps?.preview).toContain('37.775002'); // float32, as stored
    expect(gps?.preview).toContain('(EXR)');
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(p.value.findings.some((x) => x.key === 'Thumbnail')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes).toEqual(exr());
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
    }
  });

  it('gap between chunks and trailing stash do not survive', () => {
    const f = exr({
      gap: enc(`stash ${TOKEN}`),
      trailing: enc('trailing junk'),
    });
    const p = parseMedia(f);
    expect(p.ok && p.value.coverage.unaccounted_nonzero_bytes).toBeGreaterThan(0);
    expect(p.ok && p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(exr());
  });

  it('channel reserved bytes reported and zeroed', () => {
    const f = exr({ reserved: [1, 2, 3] });
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some((t) => t.key === 'ReservedBytes')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(exr());
  });

  it('zero gps is low, not high', () => {
    const f = exr({
      extraAttrs: [
        attr('latitude', 'float', f32(0)),
        attr('longitude', 'float', f32(0)),
      ],
    });
    const p = parseMedia(f);
    const gps = p.ok && p.value.findings.find((x) => x.ruleId === 'META-GPS-001');
    expect(gps && gps.severity).toBe('LOW');
  });

  it('multi-part/deep: audit header, scrub refuses', () => {
    for (const flags of [0x10, 0x08]) {
      const f = exr({
        flags,
        extraAttrs: [attr('owner', 'string', enc('Fake Owner'))],
      });
      const p = parseMedia(f);
      expect(p.ok && p.value.tags.some((t) => t.key === 'Author')).toBe(true);
      expect(p.ok && p.value.warnings.some(
        (w) => w.includes('scrub refuses'))).toBe(true);
      expect(sanitizeLossless(f).ok).toBe(false);
    }
  });

  it('chunk y lying / offset into table: scrub refuses', () => {
    const lying = exr({ chunkY: [0, 99] });
    expect(sanitizeLossless(lying).ok).toBe(false);
    const badOffset = exr();
    // point chunk 0 back into the header
    const tableAt = badOffset.byteLength - 32 - 16;
    new DataView(badOffset.buffer).setBigUint64(tableAt, 10n, true);
    const p = parseMedia(badOffset);
    expect(p.ok && p.value.warnings.some((w) => w.includes('chunk 0'))).toBe(true);
    expect(sanitizeLossless(badOffset).ok).toBe(false);
  });

  it('duplicate attribute: scrub refuses', () => {
    const f = exr({
      extraAttrs: [
        attr('owner', 'string', enc('a')),
        attr('owner', 'string', enc('b')),
      ],
    });
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('tiled exr: tile chunks validated, owner cut', () => {
    const head = cat(
      new Uint8Array([0x76, 0x2f, 0x31, 0x01, 2, 0x02, 0, 0]),
      attr('channels', 'chlist', channels()),
      attr('compression', 'compression', new Uint8Array([0])),
      attr('dataWindow', 'box2i', i32s(0, 0, 3, 1)),
      attr('displayWindow', 'box2i', i32s(0, 0, 3, 1)),
      attr('lineOrder', 'lineOrder', new Uint8Array([0])),
      attr('pixelAspectRatio', 'float', f32(1)),
      attr('screenWindowCenter', 'v2f', cat(f32(0), f32(0))),
      attr('screenWindowWidth', 'float', f32(1)),
      attr('tiles', 'tiledesc', cat(i32s(2, 2), new Uint8Array([0]))),
      attr('owner', 'string', enc('Fake Owner')),
      new Uint8Array([0]),
    );
    const tile = (tx: number): Uint8Array =>
      cat(i32s(tx, 0, 0, 0, 4), new Uint8Array(4).fill(0x33));
    const t0 = tile(0); const t1 = tile(1);
    const table = new Uint8Array(16);
    const dv = new DataView(table.buffer);
    dv.setBigUint64(0, BigInt(head.byteLength + 16), true);
    dv.setBigUint64(8, BigInt(head.byteLength + 16 + t0.byteLength), true);
    const f = cat(head, table, t0, t1);
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some((x) => x.key === 'Author')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
      expect(s.value.bytes.byteLength).toBe(f.byteLength - 27);
    }
  });
});
