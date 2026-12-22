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

const chunk = (id: string, data: Uint8Array<ArrayBufferLike>): Uint8Array => {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  out.set(enc(id));
  new DataView(out.buffer).setUint32(4, data.byteLength, false);
  out.set(data, 8);
  return out;
};
// 44100 Hz as 80-bit extended float
const RATE_44100 = new Uint8Array(
  [0x40, 0x0e, 0xac, 0x44, 0, 0, 0, 0, 0, 0]);
const comm = (frames: number, aifc = false, codec = 'NONE'): Uint8Array => {
  const data = new Uint8Array(aifc ? 24 : 18);
  const dv = new DataView(data.buffer);
  dv.setInt16(0, 2, false); // stereo
  dv.setUint32(2, frames, false);
  dv.setInt16(6, 16, false);
  data.set(RATE_44100, 8);
  if (aifc) { data.set(enc(codec), 18); data[22] = 1; data[23] = 0x20; }
  return chunk('COMM', data);
};
const ssnd = (audio: Uint8Array<ArrayBufferLike>, gap: Uint8Array<ArrayBufferLike> = new Uint8Array(0)): Uint8Array => {
  const head = new Uint8Array(8);
  new DataView(head.buffer).setUint32(0, gap.byteLength, false);
  return chunk('SSND', cat(head, gap, audio));
};
const aiff = (chunks: Uint8Array<ArrayBufferLike>[], aifc = false,
  trailing: Uint8Array<ArrayBufferLike> = new Uint8Array(0)): Uint8Array => {
  const body = cat(enc(aifc ? 'AIFC' : 'AIFF'), ...chunks);
  const head = new Uint8Array(8);
  head.set(enc('FORM'));
  new DataView(head.buffer).setUint32(4, body.byteLength, false);
  return cat(head, body, trailing);
};
// 4 frames stereo 16-bit = 16 bytes
const AUDIO = new Uint8Array(16).map((_, i) => i + 1);
const clean = (): Uint8Array => aiff([comm(4), ssnd(AUDIO)]);

describe('aiff', () => {
  it('clean aiff sniffs, no findings, scrub byte-identical', () => {
    const f = clean();
    expect(sniffFormat(f)).toBe('aiff');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('name/auth/anno/comt text + token caught and cut, audio same', () => {
    const comt = new Uint8Array(2 + 8 + 5 + 1);
    const dv = new DataView(comt.buffer);
    dv.setUint16(0, 1, false);
    dv.setUint32(2, 2082844800 + 1767225600, false); // 2026-01-01ish
    dv.setUint16(8, 5, false);
    comt.set(enc('hello'), 10);
    const f = aiff([
      comm(4),
      chunk('NAME', enc('my song')),
      chunk('AUTH', enc('nocoe')),
      chunk('ANNO', enc(`oops ${TOKEN}`)),
      chunk('COMT', comt),
      ssnd(AUDIO),
    ]);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const keys = p.value.tags.map((t) => t.key);
    expect(keys).toContain('Title');
    expect(keys).toContain('Author');
    expect(keys).toContain('Comment');
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes).toEqual(clean());
  });

  it('ssnd offset gap stash and frame-count tail both cut', () => {
    const f = aiff([comm(4), ssnd(cat(AUDIO, enc(TOKEN)), enc('stash!'))]);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(clean());
  });

  it('marker names emptied, markers + inst kept', () => {
    const mark = cat(
      new Uint8Array([0, 1, 0, 1, 0, 0, 0, 2, 4]), enc('loop'),
      new Uint8Array([0])); // pascal name padded to even
    const inst = new Uint8Array(20).fill(7);
    const f = aiff([comm(4), chunk('MARK', mark), chunk('INST', inst),
      ssnd(AUDIO)]);
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some(
      (t) => t.key === 'MarkerName' && t.value === 'loop')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(latin(s.value.bytes)).not.toContain('loop');
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
    expect(again.ok && again.value.segments.some(
      (x) => x.kind === 'MARK')).toBe(true);
  });

  it('id3 chunk inside gets named frames, then dropped', () => {
    const frame = cat(enc('TIT2'), new Uint8Array([0, 0, 0, 6, 0, 0, 0]),
      enc('hello'));
    const id3 = cat(enc('ID3'), new Uint8Array([3, 0, 0, 0, 0, 0,
      frame.byteLength]), frame);
    const f = aiff([comm(4), chunk('ID3 ', id3), ssnd(AUDIO)]);
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some(
      (t) => t.key === 'Title' && t.value === 'hello')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(clean());
  });

  it('aifc sowt keeps audio whole, unknown codec warned not hidden', () => {
    const f = aiff([comm(4, true, 'sowt'), ssnd(AUDIO)], true);
    const p = parseMedia(f);
    expect(p.ok && p.value.findings).toEqual([]);
    const weird = aiff([comm(4, true, 'zzzz'), ssnd(AUDIO)], true);
    const p2 = parseMedia(weird);
    expect(p2.ok && p2.value.tags.some((t) => t.key === 'CodecName')).toBe(true);
    const s = sanitizeLossless(weird);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.warnings.some((w) => w.includes('still has'))).toBe(true);
    }
  });

  it('appl/unknown/trailing dropped, duplicate ssnd dropped', () => {
    const f = aiff([
      comm(4),
      chunk('APPL', cat(enc('stoc '), enc(TOKEN))),
      chunk('zzzz', enc('mystery')),
      ssnd(AUDIO),
      ssnd(enc('second copy nobody plays')),
    ], false, enc('trailing junk'));
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(p.value.tags.some((t) => t.key === 'DuplicateChunk')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(clean());
  });

  it('truncated audio / lying chunk size: scrub refuses', () => {
    const short = aiff([comm(100), ssnd(AUDIO)]);
    expect(sanitizeLossless(short).ok).toBe(false);
    const lying = clean();
    new DataView(lying.buffer).setUint32(12 + 4, 99999, false);
    expect(sanitizeLossless(lying).ok).toBe(false);
    const noSsnd = aiff([comm(4)]);
    expect(sanitizeLossless(noSsnd).ok).toBe(false);
  });
});
