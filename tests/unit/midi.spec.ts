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

const varlen = (v: number): Uint8Array => {
  const groups = [v % 128];
  for (let x = Math.floor(v / 128); x > 0; x = Math.floor(x / 128)) {
    groups.unshift(x % 128);
  }
  return new Uint8Array(groups.map(
    (g, i) => (i < groups.length - 1 ? g | 0x80 : g)));
};
const meta = (type: number, data: Uint8Array, delta = 0): Uint8Array =>
  cat(varlen(delta), new Uint8Array([0xff, type]), varlen(data.byteLength), data);
const textMeta = (type: number, s: string, delta = 0): Uint8Array =>
  meta(type, enc(s), delta);
const EOT = meta(0x2f, new Uint8Array(0));
const noteOn = (delta: number, note = 60): Uint8Array =>
  cat(varlen(delta), new Uint8Array([0x90, note, 100]));
const noteOff = (delta: number, note = 60): Uint8Array =>
  cat(varlen(delta), new Uint8Array([0x80, note, 0]));

const track = (events: Uint8Array[]): Uint8Array => {
  const data = cat(...events);
  const head = new Uint8Array(8);
  head.set(enc('MTrk'));
  new DataView(head.buffer).setUint32(4, data.byteLength, false);
  return cat(head, data);
};
const midi = (tracks: Uint8Array[], extra: Uint8Array[] = []): Uint8Array => {
  const head = new Uint8Array(14);
  head.set(enc('MThd'));
  const dv = new DataView(head.buffer);
  dv.setUint32(4, 6, false);
  dv.setUint16(8, tracks.length > 1 ? 1 : 0, false);
  dv.setUint16(10, tracks.length, false);
  dv.setUint16(12, 480, false);
  return cat(head, ...extra, ...tracks);
};
const clean = (): Uint8Array => midi([track([
  meta(0x51, new Uint8Array([0x07, 0xa1, 0x20])), // tempo 500000
  noteOn(0), noteOff(480), EOT,
])]);

describe('midi', () => {
  it('clean midi sniffs, no findings, scrub byte-identical', () => {
    const f = clean();
    expect(sniffFormat(f)).toBe('midi');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('track name/copyright/lyrics/marker + token cut, timing kept', () => {
    const f = midi([track([
      textMeta(0x03, 'my song'),
      textMeta(0x02, '(c) nocoe'),
      textMeta(0x01, `oops ${TOKEN}`),
      noteOn(0),
      textMeta(0x05, 'la', 240),
      textMeta(0x06, 'chorus', 0),
      noteOff(240),
      EOT,
    ])]);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const keys = p.value.tags.map((t) => t.key);
    expect(keys).toContain('TrackName');
    expect(keys).toContain('Copyright');
    expect(keys).toContain('Lyrics');
    expect(keys).toContain('MarkerName');
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    // lyric+marker deltas (240+0) fold into note-off: same as
    // note on, wait 480, note off. tempo meta wasnt in this file.
    expect(s.value.bytes).toEqual(midi([track([noteOn(0), noteOff(480), EOT])]));
  });

  it('sequencer blob, smpte offset, unknown chunk between tracks cut', () => {
    const unknown = cat(enc('zzzz'), new Uint8Array([0, 0, 0, 4]), enc('junk'));
    const f = midi([track([
      meta(0x54, new Uint8Array([1, 2, 3, 4, 0])),
      meta(0x7f, enc(`blob ${TOKEN}`)),
      noteOn(0), noteOff(480), EOT,
    ])], [unknown]);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.tags.some((t) => t.key === 'SmpteOffset')).toBe(true);
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes).toEqual(midi([track([noteOn(0), noteOff(480), EOT])]));
    }
  });

  it('running status survives, sysex kept and warned', () => {
    const sysex = cat(varlen(0), new Uint8Array([0xf0, 3, 0x7e, 0x7f, 0xf7]));
    const running = cat(varlen(0), new Uint8Array([0x90, 60, 100]),
      varlen(120), new Uint8Array([62, 100]),
      varlen(120), new Uint8Array([60, 0]));
    const f = midi([track([sysex, running, EOT])]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes).toEqual(f);
    expect(s.value.warnings.some((w) => w.includes('SysEx'))).toBe(true);
  });

  it('non-minimal varlen padding reported and canonicalised', () => {
    // delta 0 encoded in 3 bytes: 0x80 0x80 0x00
    const padded = cat(new Uint8Array([0x80, 0x80, 0x00, 0x90, 60, 100]),
      noteOff(480), EOT);
    const f = midi([track([padded])]);
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some(
      (t) => t.key === 'ReservedBytes')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes).toEqual(midi([track([noteOn(0), noteOff(480), EOT])]));
    }
  });

  it('bytes after eot and trailing junk cut, missing eot appended', () => {
    const f = cat(midi([track([noteOn(0), EOT, enc(TOKEN)])]),
      enc('trailing'));
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some(
      (x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(latin(s.value.bytes)).not.toContain(TOKEN);
    const noEot = midi([track([noteOn(0), noteOff(480)])]);
    const s2 = sanitizeLossless(noEot);
    expect(s2.ok).toBe(true);
    if (s2.ok) {
      expect(s2.value.bytes).toEqual(midi([track([noteOn(0), noteOff(480), EOT])]));
    }
  });

  it('broken event stream: scrub refuses', () => {
    // running status first
    const bad1 = midi([track([cat(varlen(0), new Uint8Array([60, 100])), EOT])]);
    expect(sanitizeLossless(bad1).ok).toBe(false);
    // data byte with high bit
    const bad2 = midi([track([
      cat(varlen(0), new Uint8Array([0x90, 0xff, 100])), EOT])]);
    expect(sanitizeLossless(bad2).ok).toBe(false);
    // meta overruns track
    const bad3 = midi([track([
      cat(varlen(0), new Uint8Array([0xff, 0x01, 50]), enc('short'))])]);
    expect(sanitizeLossless(bad3).ok).toBe(false);
  });

  it('multi-track format 1, second track name cut too', () => {
    const f = midi([
      track([textMeta(0x03, 'conductor'), meta(0x58,
        new Uint8Array([4, 2, 24, 8])), EOT]),
      track([textMeta(0x03, 'piano'), textMeta(0x04, 'grand'),
        noteOn(0), noteOff(480), EOT]),
    ]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(latin(s.value.bytes)).not.toContain('piano');
    expect(latin(s.value.bytes)).not.toContain('conductor');
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });
});
