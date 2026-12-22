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
const block = (type: number, payload: Uint8Array, last = false): Uint8Array => cat(
  new Uint8Array([(last ? 0x80 : 0) | type,
    (payload.byteLength >> 16) & 0xff, (payload.byteLength >> 8) & 0xff,
    payload.byteLength & 0xff]),
  payload);
const u32le = (n: number): Uint8Array => {
  const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b;
};
const streaminfo = (last = false): Uint8Array => block(0, new Uint8Array(34), last);
const vorbis = (comments: string[], vendor = 'reference libFLAC 1.4.3', last = false): Uint8Array =>
  block(4, cat(u32le(vendor.length), enc(vendor), u32le(comments.length),
    ...comments.map((c) => cat(u32le(enc(c).byteLength), enc(c)))), last);
const audio = enc('fake-flac-frames-that-must-survive-byte-for-byte');
const TOKEN = `ghp_${'A1'.repeat(18)}`;

describe('flac', () => {
  it('sniffs and audits vorbis comments', () => {
    const f = cat(enc('fLaC'), streaminfo(),
      vorbis(['TITLE=secret song', 'ARTIST=nocoe', 'DATE=2026-12-23'], 'libFLAC', true), audio);
    expect(sniffFormat(f)).toBe('flac');
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('flac');
    expect(r.value.tags.some((t) => t.key === 'Artist' && t.value === 'nocoe')).toBe(true);
    expect(r.value.findings.some((x) => x.severity === 'HIGH')).toBe(true);
    expect(r.value.coverage.unaccounted_bytes).toBe(0);
  });

  it('catches a token hiding in a comment, masked', () => {
    const f = cat(enc('fLaC'), streaminfo(),
      vorbis([`COMMENT=note ${TOKEN}`], 'libFLAC', true), audio);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((x) => x.ruleId === 'META-SECRET-013')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
  });

  it('scrub drops comment/picture/padding, keeps streaminfo+seektable+audio', () => {
    const seek = block(3, new Uint8Array(18));
    const pic = block(6, enc('cover-art-bytes'));
    const pad = block(1, cat(new Uint8Array(10), enc('stash!')), true);
    const f = cat(enc('fLaC'), streaminfo(), seek,
      vorbis(['ARTIST=nocoe']), pic, pad, audio);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.removedSegments).toContain('VORBIS_COMMENT');
    expect(s.value.removedSegments).toContain('PICTURE');
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('nocoe');
    expect(text).not.toContain('stash!');
    expect(text).toContain('fake-flac-frames');
    // last kept block (seektable) must carry the last-block flag
    expect(s.value.bytes[4 + 38]! & 0x80).toBe(0x80);
    const re = parseMedia(s.value.bytes);
    expect(re.ok).toBe(true);
    if (re.ok) expect(re.value.findings).toHaveLength(0);
  });

  it('non-zero padding is reported as a stash', () => {
    const f = cat(enc('fLaC'), streaminfo(),
      block(1, enc('hidden-stuff'), true), audio);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
  });

  it('clean flac audits clean', () => {
    const f = cat(enc('fLaC'), streaminfo(true), audio);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.findings).toHaveLength(0);
  });

  it('truncated block does not crash', () => {
    const f = cat(enc('fLaC'), streaminfo(),
      new Uint8Array([0x84, 0xff, 0xff, 0xff]), enc('short'));
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.warnings.join(' ')).toMatch(/overruns/);
  });

  it('cli directory scan picks up .flac files', async () => {
    const entry = (name: string) => ({
      name, isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('music', {
      readdir: async () => [entry('song.flac'), entry('notes.txt')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
    });
    expect(files).toEqual(['music/song.flac']);
  });
});
