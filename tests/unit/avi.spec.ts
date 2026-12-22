import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { collectImageFiles } from '../../src/cli/cli.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const chunk = (id: string, payload: Uint8Array,
  opts: { declared?: number; padByte?: number } = {}): Uint8Array => {
  const pad = payload.byteLength % 2;
  const out = new Uint8Array(8 + payload.byteLength + pad);
  out.set(enc(id.padEnd(4, ' ').slice(0, 4)));
  new DataView(out.buffer).setUint32(4, opts.declared ?? payload.byteLength, true);
  out.set(payload, 8);
  if (pad) out[8 + payload.byteLength] = opts.padByte ?? 0;
  return out;
};
const list = (type: string, ...inner: Uint8Array[]): Uint8Array =>
  chunk('LIST', cat(enc(type), ...inner));
const avih = (): Uint8Array => {
  const b = new Uint8Array(56);
  const dv = new DataView(b.buffer);
  dv.setUint32(0, 100000, true); // usec per frame
  dv.setUint32(16, 10, true);    // total frames
  dv.setUint32(24, 2, true);     // streams
  dv.setUint32(32, 128, true);   // width
  dv.setUint32(36, 96, true);    // height
  return chunk('avih', b);
};
const strl = (name?: string): Uint8Array => list('strl',
  chunk('strh', cat(enc('vids'), enc('XVID'), new Uint8Array(48))),
  chunk('strf', new Uint8Array(40)),
  ...(name ? [chunk('strn', cat(enc(name), new Uint8Array([0])))] : []));
const frames = cat(chunk('00dc', new Uint8Array([1, 2, 3, 4, 5, 6])),
  chunk('01wb', new Uint8Array([7, 8, 9, 10])));
const movi = (): Uint8Array => list('movi', frames);
const idx1 = (): Uint8Array => chunk('idx1', new Uint8Array(32));
const info = (entries: Array<[string, string]>): Uint8Array => list('INFO',
  ...entries.map(([id, v]) => chunk(id, cat(enc(v), new Uint8Array([0])))));
const avi = (chunks: Uint8Array[], type = 'AVI '): Uint8Array => {
  const body = cat(enc(type), ...chunks);
  const head = new Uint8Array(8);
  head.set(enc('RIFF'));
  new DataView(head.buffer).setUint32(4, body.byteLength, true);
  return cat(head, body);
};
const base = (): Uint8Array[] => [list('hdrl', avih(), strl()), movi(), idx1()];
const TOKEN = `ghp_${'A1'.repeat(18)}`;

describe('avi', () => {
  it('sniffs and audits INFO tags + stream name', () => {
    const b = avi([list('hdrl', avih(), strl('nocoe cam')),
      info([['INAM', 'secret shoot'], ['IART', 'nocoe'], ['ISFT', 'Lavf63'], ['ICRD', '2026-12-23']]),
      movi(), idx1()]);
    expect(sniffFormat(b)).toBe('avi');
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('avi');
    expect(r.value.dimensions).toEqual({ width: 128, height: 96 });
    const keys = r.value.tags.map((t) => t.key);
    expect(keys).toContain('Title');
    expect(keys).toContain('Artist');
    expect(keys).toContain('Software');
    expect(keys).toContain('CreateDate');
    expect(keys).toContain('TrackName');
    expect(r.value.coverage.unaccounted_nonzero_bytes).toBe(0);
  });

  it('scrub junks INFO/strn in place, movi + idx1 bytes and offsets dont move', () => {
    const b = avi([list('hdrl', avih(), strl('nocoe cam')),
      info([['INAM', 'secret shoot'], ['ICMT', TOKEN]]), movi(), idx1()]);
    const moviAt = b.findIndex((_, i) => i > 0
      && String.fromCharCode(...b.subarray(i, i + 4)) === 'movi');
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes.byteLength).toBe(b.byteLength);
    // movi list header + frames + idx1 identical, same offset
    expect(s.value.bytes.subarray(moviAt - 8)).toEqual(b.subarray(moviAt - 8));
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('secret shoot');
    expect(text).not.toContain('nocoe cam');
    expect(text).not.toContain(TOKEN);
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('token in INFO comment is caught and masked', () => {
    const b = avi([list('hdrl', avih(), strl()),
      info([['ICMT', `oops ${TOKEN}`]]), movi(), idx1()]);
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const secret = r.value.findings.find((f) => f.ruleId === 'META-SECRET-013');
    expect(secret?.severity).toBe('HIGH');
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
  });

  it('non-zero JUNK padding and unknown chunks are flagged and zeroed', () => {
    const b = avi([...base().slice(0, 1),
      chunk('JUNK', enc('stash here!!')),
      chunk('zzzz', enc('who knows')),
      movi(), idx1()]);
    const r = parseMedia(b);
    expect(r.ok && r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    expect(r.ok && r.value.tags.some((t) => t.key === 'UnknownChunk')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('stash here');
    expect(text).not.toContain('who knows');
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('zero JUNK padding is fine and stays', () => {
    const b = avi([list('hdrl', avih(), strl()),
      chunk('JUNK', new Uint8Array(64)), movi(), idx1()]);
    const r = parseMedia(b);
    expect(r.ok && r.value.findings).toEqual([]);
  });

  it('chunk size lying past its parent: audit flags, scrub refuses', () => {
    const lying = chunk('INFO', enc('x'), { declared: 99999 });
    const b = avi([list('hdrl', avih(), strl()), lying, movi(), idx1()]);
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(false);
  });

  it('trailing bytes after RIFF are flagged and truncated', () => {
    const b = cat(avi(base()), enc('trailing stash'));
    const r = parseMedia(b);
    expect(r.ok && r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes.byteLength).toBe(avi(base()).byteLength);
  });

  it('AVIX continuation segment is walked and scrubbed too', () => {
    const b = cat(
      avi([list('hdrl', avih(), strl()), movi()]),
      avi([info([['INAM', 'part two secret']]), movi(), idx1()], 'AVIX'));
    const r = parseMedia(b);
    expect(r.ok && r.value.tags.some((t) => t.value === 'part two secret')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(new TextDecoder('latin1').decode(s.value.bytes))
      .not.toContain('part two secret');
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('xmp chunk gps counts as gps', () => {
    const xmp = '<x:xmpmeta><rdf:RDF><rdf:Description '
      + 'exif:GPSLatitude="37,46.5N" exif:GPSLongitude="122,25.1W"/>'
      + '</rdf:RDF></x:xmpmeta>';
    const b = avi([list('hdrl', avih(), strl()),
      chunk('XMP_', enc(xmp)), movi(), idx1()]);
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((f) => f.ruleId === 'META-GPS-001'
      && f.severity === 'HIGH')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) {
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
    }
  });

  it('no movi: scrub refuses instead of shipping a husk', () => {
    const b = avi([list('hdrl', avih(), strl()), idx1()]);
    expect(sanitizeLossless(b).ok).toBe(false);
  });

  it('cli directory walk picks up .avi', async () => {
    const entry = (name: string) => ({
      name, isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('assets', {
      readdir: async () => [entry('clip.avi'), entry('notes.txt')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
      realpath: async (path: string) => path,
    });
    expect(files).toEqual(['assets/clip.avi']);
  });
});
