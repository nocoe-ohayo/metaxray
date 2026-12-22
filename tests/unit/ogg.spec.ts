import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { oggCrc } from '../../src/audit/formats/ogg.js';
import { collectImageFiles } from '../../src/cli/cli.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const u32le = (n: number): Uint8Array => {
  const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, true); return b;
};

// One ogg page holding the given packets whole.
const page = (serial: number, seq: number, flags: number, granule: bigint,
  packets: Uint8Array[]): Uint8Array => {
  const segs: number[] = [];
  for (const p of packets) {
    let left = p.byteLength;
    while (left >= 255) { segs.push(255); left -= 255; }
    segs.push(left);
  }
  const payload = cat(...packets);
  const head = new Uint8Array(27 + segs.length);
  head.set(enc('OggS'), 0);
  head[5] = flags;
  const dv = new DataView(head.buffer);
  dv.setBigInt64(6, granule, true);
  dv.setUint32(14, serial, true);
  dv.setUint32(18, seq, true);
  head[26] = segs.length;
  segs.forEach((s, i) => { head[27 + i] = s; });
  const out = cat(head, payload);
  new DataView(out.buffer).setUint32(22, oggCrc(out), true);
  return out;
};
const commentBody = (comments: string[], vendor = 'Lavf63.16.100'): Uint8Array =>
  cat(u32le(vendor.length), enc(vendor), u32le(comments.length),
    ...comments.map((c) => cat(u32le(enc(c).byteLength), enc(c))));
const vorbisId = cat(new Uint8Array([0x01]), enc('vorbis'), new Uint8Array(23));
const vorbisTags = (comments: string[]): Uint8Array =>
  cat(new Uint8Array([0x03]), enc('vorbis'), commentBody(comments), new Uint8Array([1]));
const vorbisSetup = cat(new Uint8Array([0x05]), enc('vorbis'), enc('setup-books'));
const opusHead = cat(enc('OpusHead'), new Uint8Array([1, 1, 0x38, 0x01, 0x80, 0xbb, 0, 0, 0, 0, 0]));
const opusTags = (comments: string[], tail: Uint8Array = new Uint8Array(0)): Uint8Array =>
  cat(enc('OpusTags'), commentBody(comments), tail);
const audioPkt = enc('fake-audio-packet-that-must-survive');
const TOKEN = `ghp_${'A1'.repeat(18)}`;

const vorbisFile = (comments: string[], serial = 0x1234): Uint8Array => cat(
  page(serial, 0, 0x02, 0n, [vorbisId]),
  page(serial, 1, 0, 0n, [vorbisTags(comments), vorbisSetup]),
  page(serial, 2, 0x04, 88200n, [audioPkt, enc('second-audio')]),
);
const opusFile = (comments: string[]): Uint8Array => cat(
  page(0x99, 0, 0x02, 0n, [opusHead]),
  page(0x99, 1, 0, 0n, [opusTags(comments)]),
  page(0x99, 2, 0x04, 96312n, [audioPkt]),
);

describe('ogg', () => {
  it('sniffs and audits vorbis comments', () => {
    const f = vorbisFile(['TITLE=secret song', 'ARTIST=nocoe', 'DATE=2026-12-23']);
    expect(sniffFormat(f)).toBe('ogg');
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('ogg');
    expect(r.value.tags.some((t) => t.key === 'Artist' && t.value === 'nocoe')).toBe(true);
    expect(r.value.findings.some((x) => x.severity === 'HIGH')).toBe(true);
    expect(r.value.coverage.unaccounted_bytes).toBe(0);
  });

  it('catches a token hiding in a comment, masked', () => {
    const r = parseMedia(opusFile([`COMMENT=note ${TOKEN}`]));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((x) => x.ruleId === 'META-SECRET-013')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
  });

  it('scrub swaps tags for empty ones, audio + granule survive', () => {
    const s = sanitizeLossless(vorbisFile(['ARTIST=nocoe', 'TITLE=secret song']), {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.removedSegments).toContain('VORBIS_COMMENT');
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('nocoe');
    expect(text).not.toContain('secret song');
    expect(text).not.toContain('Lavf');
    expect(text).toContain('fake-audio-packet-that-must-survive');
    expect(text).toContain('setup-books');
    // last page still ends at granule 88200, crcs all valid
    const re = parseMedia(s.value.bytes);
    expect(re.ok).toBe(true);
    if (re.ok) expect(re.value.findings).toHaveLength(0);
    const dv = new DataView(s.value.bytes.buffer, s.value.bytes.byteOffset);
    let lastGranule = -1n;
    for (let o = 0; o + 27 <= s.value.bytes.byteLength;) {
      lastGranule = dv.getBigInt64(o + 6, true);
      const n = s.value.bytes[o + 26]!;
      let plen = 0;
      for (let i = 0; i < n; i++) plen += s.value.bytes[o + 27 + i]!;
      o += 27 + n + plen;
    }
    expect(lastGranule).toBe(88200n);
  });

  it('opus cover art in METADATA_BLOCK_PICTURE is reported and cut', () => {
    // minimal flac picture block: type 3, mime image/jpeg, desc "me"
    const be32 = (n: number): Uint8Array => {
      const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, false); return b;
    };
    const block = cat(be32(3), be32(10), enc('image/jpeg'), be32(2), enc('me'),
      be32(0), be32(0), be32(0), be32(0), be32(4), enc('jpeg'));
    const b64 = btoa(String.fromCharCode(...block));
    const f = opusFile([`METADATA_BLOCK_PICTURE=${b64}`, 'ARTIST=nocoe']);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) {
      const cover = r.value.tags.find((t) => t.key === 'EmbeddedObject');
      expect(cover?.value).toContain('image/jpeg');
      expect(cover?.value).toContain('me');
    }
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(new TextDecoder('latin1').decode(s.value.bytes)).not.toContain(b64.slice(0, 24));
    }
  });

  it('non-zero padding after opus comments is a stash', () => {
    const f = cat(
      page(0x99, 0, 0x02, 0n, [opusHead]),
      page(0x99, 1, 0, 0n, [opusTags(['TITLE=x'], enc('hidden-stuff'))]),
      page(0x99, 2, 0x04, 48000n, [audioPkt]),
    );
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
  });

  it('clean ogg audits clean', () => {
    const s = sanitizeLossless(opusFile(['ARTIST=nocoe']), {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const r = parseMedia(s.value.bytes);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.findings).toHaveLength(0);
  });

  it('page crc mismatch is HIGH and scrub refuses', () => {
    const f = new Uint8Array(vorbisFile(['ARTIST=nocoe']));
    f[f.byteLength - 3] = f[f.byteLength - 3]! ^ 0xff; // flip an audio byte, crc now lies
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.findings.some((x) => x.key === 'CrcMismatch' && x.severity === 'HIGH')).toBe(true);
    }
    expect(sanitizeLossless(f, {}).ok).toBe(false);
  });

  it('garbage between pages is unaccounted, scrub drops it', () => {
    const f = cat(
      page(0x1234, 0, 0x02, 0n, [vorbisId]),
      enc('STASHED-BYTES'),
      page(0x1234, 1, 0, 0n, [vorbisTags(['ARTIST=nocoe']), vorbisSetup]),
      page(0x1234, 2, 0x04, 88200n, [audioPkt]),
    );
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.coverage.unaccounted_nonzero_bytes).toBeGreaterThan(0);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(new TextDecoder('latin1').decode(s.value.bytes)).not.toContain('STASHED');
      const re = parseMedia(s.value.bytes);
      if (re.ok) expect(re.value.findings).toHaveLength(0);
    }
  });

  it('chained streams both get scrubbed', () => {
    const f = cat(vorbisFile(['ARTIST=one'], 0x1111), vorbisFile(['ARTIST=two'], 0x2222));
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('one');
    expect(text).not.toContain('two');
    const re = parseMedia(s.value.bytes);
    expect(re.ok).toBe(true);
    if (re.ok) expect(re.value.findings).toHaveLength(0);
  });

  it('multiplexed streams: audit ok, scrub refuses', () => {
    const f = cat(
      page(0x1111, 0, 0x02, 0n, [vorbisId]),
      page(0x2222, 0, 0x02, 0n, [opusHead]),
      page(0x1111, 1, 0, 0n, [vorbisTags(['ARTIST=nocoe']), vorbisSetup]),
      page(0x2222, 1, 0, 0n, [opusTags(['ARTIST=nocoe'])]),
      page(0x1111, 2, 0x04, 88200n, [audioPkt]),
      page(0x2222, 2, 0x04, 96312n, [audioPkt]),
    );
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.warnings.join(' ')).toMatch(/multiplexed/);
    expect(sanitizeLossless(f, {}).ok).toBe(false);
  });

  it('unknown codec: audit flags it, scrub refuses', () => {
    const f = cat(
      page(0x42, 0, 0x02, 0n, [enc('WhatCodecIsThis')]),
      page(0x42, 1, 0x04, 100n, [audioPkt]),
    );
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) expect(r.value.tags.some((t) => t.key === 'UnknownFrame')).toBe(true);
    expect(sanitizeLossless(f, {}).ok).toBe(false);
  });

  it('flac-in-ogg: comment + picture blocks cut, count fixed', () => {
    const be32 = (n: number): Uint8Array => {
      const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n, false); return b;
    };
    const first = cat(new Uint8Array([0x7f]), enc('FLAC'),
      new Uint8Array([1, 0, 0, 2]), enc('fLaC'),
      new Uint8Array([0, 0, 0, 34]), new Uint8Array(34));
    const commentBlk = cat(new Uint8Array([4]), be32(0).subarray(1),
      commentBody(['ARTIST=nocoe']));
    // fix block length field
    const clen = commentBody(['ARTIST=nocoe']).byteLength;
    commentBlk[1] = (clen >> 16) & 0xff; commentBlk[2] = (clen >> 8) & 0xff;
    commentBlk[3] = clen & 0xff;
    const picBlk = cat(new Uint8Array([0x86, 0, 0, 4]), enc('jpeg'));
    const f = cat(
      page(0x77, 0, 0x02, 0n, [first]),
      page(0x77, 1, 0, 0n, [commentBlk]),
      page(0x77, 2, 0, 0n, [picBlk]),
      page(0x77, 3, 0x04, 44100n, [audioPkt]),
    );
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.tags.some((t) => t.key === 'Artist')).toBe(true);
      expect(r.value.tags.some((t) => t.key === 'EmbeddedObject')).toBe(true);
    }
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.removedSegments).toContain('PICTURE');
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('nocoe');
    expect(text).toContain('fake-audio-packet');
    const re = parseMedia(s.value.bytes);
    expect(re.ok).toBe(true);
    if (re.ok) expect(re.value.findings).toHaveLength(0);
  });

  it('audio packet spanning pages survives scrub whole', () => {
    const big = new Uint8Array(600).fill(0x61);
    big.set(enc('span-marker'), 585);
    // hand-lace: page A carries 510 bytes (2x255), page B the rest
    const mkPage = (seq: number, flags: number, granule: bigint,
      segs: number[], payload: Uint8Array): Uint8Array => {
      const head = new Uint8Array(27 + segs.length);
      head.set(enc('OggS'), 0); head[5] = flags;
      const dv = new DataView(head.buffer);
      dv.setBigInt64(6, granule, true);
      dv.setUint32(14, 0x99, true); dv.setUint32(18, seq, true);
      head[26] = segs.length;
      segs.forEach((s, i) => { head[27 + i] = s; });
      const out = cat(head, payload);
      new DataView(out.buffer).setUint32(22, oggCrc(out), true);
      return out;
    };
    const f = cat(
      page(0x99, 0, 0x02, 0n, [opusHead]),
      page(0x99, 1, 0, 0n, [opusTags(['ARTIST=nocoe'])]),
      mkPage(2, 0, -1n, [255, 255], big.subarray(0, 510)),
      mkPage(3, 0x01 | 0x04, 48000n, [90], big.subarray(510)),
    );
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(new TextDecoder('latin1').decode(s.value.bytes)).toContain('span-marker');
    const re = parseMedia(s.value.bytes);
    expect(re.ok).toBe(true);
    if (re.ok) expect(re.value.findings).toHaveLength(0);
  });

  it('cli directory scan picks up .ogg/.opus files', async () => {
    const entry = (name: string) => ({
      name, isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('music', {
      readdir: async () => [entry('song.ogg'), entry('voice.opus'), entry('notes.txt')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
    });
    expect(files).toEqual(['music/song.ogg', 'music/voice.opus']);
  });
});
