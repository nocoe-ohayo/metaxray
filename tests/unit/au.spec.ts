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
const audio = new Uint8Array([0, 100, 0, 200, 255, 0, 1, 2]); // 4 frames s16 mono

const au = (opts: {
  annotation?: Uint8Array; data?: Uint8Array; declared?: number;
  encoding?: number; channels?: number; littleEndian?: boolean;
  trailing?: Uint8Array;
} = {}): Uint8Array => {
  const anno = opts.annotation ?? new Uint8Array(0);
  const data = opts.data ?? audio;
  const le = opts.littleEndian ?? false;
  const head = new Uint8Array(24);
  head.set(enc(le ? 'dns.' : '.snd'));
  const dv = new DataView(head.buffer);
  dv.setUint32(4, 24 + anno.byteLength, le);
  dv.setUint32(8, opts.declared ?? data.byteLength, le);
  dv.setUint32(12, opts.encoding ?? 3, le);
  dv.setUint32(16, 8000, le);
  dv.setUint32(20, opts.channels ?? 1, le);
  return cat(head, anno, data, opts.trailing ?? new Uint8Array(0));
};

describe('au', () => {
  it('clean au sniffs, no findings, scrub byte-identical', () => {
    const f = au();
    expect(sniffFormat(f)).toBe('au');
    const p = parseMedia(f);
    expect(p.ok && p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('annotation with token cut, audio verbatim', () => {
    const anno = enc(`title: my song, oops ${TOKEN}\0\0\0`);
    const f = au({ annotation: anno });
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.tags.some((t) => t.key === 'Comment')).toBe(true);
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(au());
  });

  it('trailing stash + partial frame cut', () => {
    const f = au({
      data: cat(audio, new Uint8Array([0xaa])), // half a frame
      trailing: enc(`junk ${TOKEN}`),
    });
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some(
      (x) => x.key === 'GitHubToken')).toBe(true);
    expect(p.ok && p.value.tags.some(
      (t) => t.key === 'ReservedBytes')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(au());
  });

  it('unknown data size kept unknown, annotation still cut', () => {
    const f = au({
      annotation: enc('hello\0'),
      declared: 0xffffffff,
    });
    const p = parseMedia(f);
    expect(p.ok && p.value.warnings.some(
      (w) => w.includes('unknown'))).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(au({ declared: 0xffffffff }));
  });

  it('byte-swapped dns. stays byte-swapped', () => {
    const f = au({ annotation: enc('hi\0\0'), littleEndian: true });
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(au({ littleEndian: true }));
  });

  it('offset inside header / declared size past eof: scrub refuses', () => {
    const badOffset = au();
    new DataView(badOffset.buffer).setUint32(4, 10, false);
    expect(sanitizeLossless(badOffset).ok).toBe(false);
    const badSize = au({ declared: 9999 });
    const p = parseMedia(badSize);
    expect(p.ok && p.value.warnings.some(
      (w) => w.includes('past end'))).toBe(true);
    expect(sanitizeLossless(badSize).ok).toBe(false);
  });

  it('unknown encoding kept whole and warned, not frame-trimmed', () => {
    const odd = new Uint8Array([1, 2, 3]);
    const f = au({ data: odd, encoding: 23 }); // g.721 adpcm
    const p = parseMedia(f);
    expect(p.ok && p.value.warnings.some(
      (w) => w.includes('encoding 23'))).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });
});
