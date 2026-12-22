import { describe, it, expect } from 'vitest';
import { audit, parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { collectImageFiles } from '../../src/cli/cli.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const u32 = (n: number): Uint8Array => {
  const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b;
};
const synchsafe = (n: number): Uint8Array => new Uint8Array([
  (n >> 21) & 0x7f, (n >> 14) & 0x7f, (n >> 7) & 0x7f, n & 0x7f]);
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);

// MPEG1 Layer III, 128 kbps, 44.1 kHz, no padding:
// frame length = floor(144 * 128000 / 44100) = 417 bytes.
const FRAME_LEN = 417;
function audioFrame(fill = 0x55): Uint8Array {
  const f = new Uint8Array(FRAME_LEN).fill(fill);
  f.set([0xff, 0xfb, 0x90, 0x00], 0);
  return f;
}
const audio = (n = 3): Uint8Array =>
  cat(...Array.from({ length: n }, () => audioFrame()));

const TOKEN = `ghp_${'A1'.repeat(18)}`; // fake, shape only

function frame23(id: string, payload: Uint8Array): Uint8Array {
  return cat(enc(id), u32(payload.byteLength), new Uint8Array(2), payload);
}
const text23 = (id: string, text: string): Uint8Array =>
  frame23(id, cat(new Uint8Array([3]), enc(text))); // utf-8
function id3v23(frames: Uint8Array[], padding = 0): Uint8Array {
  const body = cat(...frames, new Uint8Array(padding));
  return cat(enc('ID3'), new Uint8Array([3, 0, 0]), synchsafe(body.byteLength), body);
}
function frame24(id: string, payload: Uint8Array): Uint8Array {
  return cat(enc(id), synchsafe(payload.byteLength), new Uint8Array(2), payload);
}
function id3v24(frames: Uint8Array[], flags = 0): Uint8Array {
  const body = cat(...frames);
  const head = cat(enc('ID3'), new Uint8Array([4, 0, flags]),
    synchsafe(body.byteLength), body);
  return flags & 0x10
    ? cat(head, enc('3DI'), new Uint8Array([4, 0, flags]), synchsafe(body.byteLength))
    : head;
}
const utf16le = (s: string): Uint8Array => {
  const out = new Uint8Array(2 + s.length * 2);
  out.set([0xff, 0xfe]);
  for (let i = 0; i < s.length; i++) {
    out[2 + i * 2] = s.charCodeAt(i) & 0xff;
    out[3 + i * 2] = s.charCodeAt(i) >> 8;
  }
  return out;
};
function id3v1(fields: { title?: string; artist?: string; comment?: string;
                          year?: string; track?: number } = {}): Uint8Array {
  const t = new Uint8Array(128).fill(0);
  t.set(enc('TAG'), 0);
  const put = (s: string | undefined, at: number, len: number): void => {
    if (s) t.set(enc(s).subarray(0, len), at);
  };
  put(fields.title, 3, 30); put(fields.artist, 33, 30);
  put(fields.year ?? '2026', 93, 4);
  if (fields.track) {
    put(fields.comment, 97, 28);
    t[125] = 0; t[126] = fields.track;
  } else put(fields.comment, 97, 30);
  t[127] = 17; // genre rock
  return t;
}
function dirtyMp3(): Uint8Array {
  const apic = frame23('APIC', cat(new Uint8Array([3]),
    enc('image/jpeg\0'), new Uint8Array([3]), enc('cover\0'),
    new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 1, 2, 3])));
  const comm = frame23('COMM', cat(new Uint8Array([3]), enc('eng'),
    enc('note\0'), enc(`my token ${TOKEN} oops`)));
  const txxx = frame23('TXXX', cat(new Uint8Array([3]),
    enc('password\0'), enc('hunter2hunter2')));
  const ufid = frame23('UFID', cat(enc('owner@example.com\0'),
    new Uint8Array([0xde, 0xad, 0xbe, 0xef])));
  const priv = frame23('PRIV', cat(enc('some.app\0'), enc('private-stuff-here')));
  const tag = id3v23([
    text23('TIT2', 'secret song'), text23('TPE1', 'nocoe'),
    text23('TCOM', 'the composer'), text23('TENC', 'Lavf60.3.100'),
    text23('TYER', '2026'), comm, apic, txxx, ufid, priv,
  ], 64);
  return cat(tag, audio(3),
    id3v1({ title: 'v1 title', artist: 'v1 artist', comment: 'v1 comment', track: 7 }));
}

describe('mp3', () => {
  it('audits ID3v2.3 frames + ID3v1, catches the token, masks it', async () => {
    const r = await audit(dirtyMp3());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('mp3');
    const byKey = (k: string): string[] =>
      r.value.tags.filter((t) => t.key === k).map((t) => t.value);
    expect(byKey('Title').join(' ')).toContain('secret song');
    expect(byKey('Title').join(' ')).toContain('v1 title');
    expect(byKey('Artist').join(' ')).toContain('nocoe');
    expect(byKey('Composer')).toContain('the composer');
    expect(byKey('Software').join(' ')).toContain('Lavf');
    expect(byKey('Thumbnail').join(' ')).toContain('image/jpeg');
    expect(byKey('UniqueFileID').join(' ')).toContain('deadbeef');
    expect(byKey('PrivateFrame').join(' ')).toContain('some.app');
    expect(byKey('Track')).toContain('7');
    const secret = r.value.findings.find((f) => f.ruleId === 'META-SECRET-013');
    expect(secret?.severity).toBe('HIGH');
    // the report itself must not re-leak the raw token or password
    const json = JSON.stringify(r.value);
    expect(json).not.toContain(TOKEN);
    expect(json).not.toContain('hunter2hunter2');
    expect(r.value.byte_coverage.unaccounted_bytes).toBe(0);
  });

  it('scrub cuts ID3v2 head + ID3v1 tail, audio frames byte-identical', async () => {
    const input = dirtyMp3();
    const scrubbed = sanitizeLossless(input);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect([...scrubbed.value.bytes]).toEqual([...audio(3)]);
    expect(scrubbed.value.removedSegments).toContain('ID3V2');
    expect(scrubbed.value.removedSegments).toContain('ID3V1');
    const again = await audit(scrubbed.value.bytes);
    expect(again.ok && again.value.residual_score).toBe(0);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('ID3v2.4 synchsafe frame sizes, UTF-16 comment token, lyrics', async () => {
    // real encoders: BOM on the description only, comment text
    // after it is UTF-16LE with no BOM of its own
    const commText = utf16le(`token ${TOKEN}`).subarray(2);
    const comm = frame24('COMM', cat(new Uint8Array([1]), enc('eng'),
      utf16le('x'), new Uint8Array([0, 0]), commText));
    const uslt = frame24('USLT', cat(new Uint8Array([3]), enc('eng'),
      enc('\0'), enc('la la secret lyrics')));
    const file = cat(id3v24([frame24('TIT2',
      cat(new Uint8Array([3]), enc('v24 song'))), comm, uslt]), audio(2));
    const r = await audit(file);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'Title' && t.value === 'v24 song')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'Lyrics')).toBe(true);
    // UTF-16 hides the token from the raw-byte scan; the decoded
    // tag value is what catches it
    expect(r.value.findings.some((f) => f.ruleId === 'META-SECRET-013')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(2)]);
  });

  it('bare mp3 with no tags is clean, scrub is identity', async () => {
    expect(sniffFormat(audio(2))).toBe('mp3');
    const r = await audit(audio(2));
    expect(r.ok && r.value.residual_score).toBe(0);
    expect(r.ok && r.value.findings).toEqual([]);
    const scrubbed = sanitizeLossless(audio(2));
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(2)]);
    expect(scrubbed.ok && scrubbed.value.removedSegments).toEqual([]);
  });

  it('ID3v1 only, TAG+ extended, and APEv2 tail all get cut', async () => {
    const tagPlus = new Uint8Array(227);
    tagPlus.set(enc('TAG+'), 0);
    tagPlus.set(enc('long extended title'), 4);
    const apeItem = (k: string, v: string): Uint8Array => {
      const size = new Uint8Array(4);
      new DataView(size.buffer).setUint32(0, v.length, true);
      return cat(size, new Uint8Array(4), enc(`${k}\0`), enc(v));
    };
    const items = cat(apeItem('Artist', 'ape artist'),
      apeItem('Comment', `token ${TOKEN}`));
    const apeFooter = new Uint8Array(32);
    apeFooter.set(enc('APETAGEX'), 0);
    const dv = new DataView(apeFooter.buffer);
    dv.setUint32(8, 2000, true);
    dv.setUint32(12, items.byteLength + 32, true);
    dv.setUint32(16, 2, true);
    const file = cat(audio(2), cat(items, apeFooter), tagPlus,
      id3v1({ title: 'tail title' }));
    const r = await audit(file);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'ApeTag')).toBe(true);
    expect(r.value.tags.some(
      (t) => t.key === 'Title' && t.value.includes('long extended'))).toBe(true);
    expect(r.value.findings.some((f) => f.ruleId === 'META-SECRET-013')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(2)]);
    expect(scrubbed.ok && scrubbed.value.removedSegments)
      .toEqual(expect.arrayContaining(['APEV2', 'ID3V1EXT', 'ID3V1']));
  });

  it('stacked ID3v2 tags and a v2.4 footer are both cut', () => {
    const file = cat(id3v23([text23('TIT2', 'first tag')]),
      id3v24([frame24('TIT2', cat(new Uint8Array([3]), enc('second tag')))], 0x10),
      audio(2));
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(2)]);
    expect(scrubbed.ok && latin1(scrubbed.value.bytes)).not.toContain('tag');
  });

  it('ID3v2.2 three-letter frames decode and cut', async () => {
    const frame22 = (id: string, payload: Uint8Array): Uint8Array => cat(
      enc(id), new Uint8Array([(payload.byteLength >> 16) & 0xff,
        (payload.byteLength >> 8) & 0xff, payload.byteLength & 0xff]), payload);
    const body = cat(
      frame22('TT2', cat(new Uint8Array([0]), enc('old song'))),
      frame22('TP1', cat(new Uint8Array([0]), enc('old artist'))));
    const file = cat(enc('ID3'), new Uint8Array([2, 0, 0]),
      synchsafe(body.byteLength), body, audio(2));
    const r = await audit(file);
    expect(r.ok && r.value.tags.some(
      (t) => t.key === 'Title' && t.value === 'old song')).toBe(true);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(2)]);
  });

  it('junk between frames and trailing bytes are carriers, cut by scrub', async () => {
    const file = cat(audio(1), enc(`JUNK ${TOKEN} JUNK`), audio(2),
      enc('TRAILING-SECRET'));
    const r = await audit(file);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'TrailingData')).toBe(true);
    expect(r.value.findings.some((f) => f.ruleId === 'META-SECRET-013')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(3)]);
  });

  it('a second ID3 tag glued mid-stream is decoded and cut', async () => {
    const file = cat(audio(1),
      id3v23([text23('TIT2', 'second song title')]), audio(2));
    const r = await audit(file);
    expect(r.ok && r.value.tags.some(
      (t) => t.key === 'Title' && t.value === 'second song title')).toBe(true);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(3)]);
  });

  it('malformed: truncated frame, oversized frame, garbage frame id', () => {
    // frame declares way more than the tag holds
    const oversized = cat(enc('ID3'), new Uint8Array([3, 0, 0]),
      synchsafe(10 + 5), enc('TIT2'), u32(999999), new Uint8Array(2),
      enc('hello'), audio(2));
    expect(parseMedia(oversized).ok).toBe(true);
    const scrubbed = sanitizeLossless(oversized);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(2)]);

    // tag body cut short, audio right after the declared end
    const truncated = cat(enc('ID3'), new Uint8Array([3, 0, 0]),
      synchsafe(20), enc('TIT2'), u32(100), new Uint8Array(2),
      enc('short'), new Uint8Array(3), audio(2));
    expect(parseMedia(truncated).ok).toBe(true);
    expect(sanitizeLossless(truncated).ok).toBe(true);

    // garbage where a frame id should be
    const garbage = cat(enc('ID3'), new Uint8Array([3, 0, 0]),
      synchsafe(16), enc('\x01\x02\x03\x04garbagegarbage'), audio(2));
    const r = parseMedia(garbage);
    expect(r.ok && r.value.warnings.join(' ')).toContain('garbage');
    const clean = sanitizeLossless(garbage);
    expect(clean.ok && [...clean.value.bytes]).toEqual([...audio(2)]);
  });

  it('malformed: lying synchsafe sizes do not crash or leak', async () => {
    // tag size written as plain u32 (high bit set), not synchsafe:
    // body is 200 bytes so plain and synchsafe readings differ
    const frames = [text23('TIT2', 'x'.repeat(180))];
    const body = cat(...frames);
    const plainSize = cat(enc('ID3'), new Uint8Array([3, 0, 0]),
      new Uint8Array([0, 0, 0x81, 0x00]), body, audio(2)); // plain 33056? no:
    // (0x8100 = 33024 plain, masked synchsafe = 128) neither is the
    // real body length; parser must still not crash, and scrub must
    // not keep the title bytes
    expect(parseMedia(plainSize).ok).toBe(true);

    const bodyLen = body.byteLength; // > 127, so plain u32 has high bits
    const plain = cat(enc('ID3'), new Uint8Array([3, 0, 0]),
      u32(bodyLen), body, audio(2));
    const r = await audit(plain);
    expect(r.ok && r.value.warnings.join(' ')).toContain('not synchsafe');
    const scrubbed = sanitizeLossless(plain);
    expect(scrubbed.ok && [...scrubbed.value.bytes]).toEqual([...audio(2)]);

    // declared tag size swallows the whole file incl. audio;
    // frames sit in the "padding" and get recovered
    const tag = id3v23([text23('TIT2', 'swallowed')], 0);
    const lying = new Uint8Array(cat(tag, audio(2)));
    const total = lying.byteLength - 10;
    lying.set(synchsafe(total), 6);
    const r2 = parseMedia(lying);
    expect(r2.ok && r2.value.warnings.join(' ')).toContain('covers the audio');
    const scrubbed2 = sanitizeLossless(lying);
    expect(scrubbed2.ok && [...scrubbed2.value.bytes]).toEqual([...audio(2)]);

    // v2.4 frame size with high bits set
    const badFrame = cat(enc('TIT2'), new Uint8Array([0, 0, 0x80, 0x05]),
      new Uint8Array(2), cat(new Uint8Array([3]), enc('abcd')));
    const file = cat(enc('ID3'), new Uint8Array([4, 0, 0]),
      synchsafe(badFrame.byteLength), badFrame, audio(2));
    expect(parseMedia(file).ok).toBe(true);
    expect(sanitizeLossless(file).ok).toBe(true);
  });

  it('tag-only husk: MissingAudio, scrub refuses', () => {
    const husk = id3v23([text23('TIT2', 'no song here')]);
    const r = parseMedia(husk);
    expect(r.ok && r.value.findings.some((f) => f.key === 'MissingAudio')).toBe(true);
    expect(sanitizeLossless(husk).ok).toBe(false);
    const junkOnly = cat(husk, enc('not audio frames at all, just junk junk'));
    expect(parseMedia(junkOnly).ok).toBe(true);
    expect(sanitizeLossless(junkOnly).ok).toBe(false);
  });

  it('POPM email and PRIV token are caught by the secret scan', async () => {
    const popm = frame23('POPM', cat(enc('someone@gmail.com\0'),
      new Uint8Array([200, 0, 0, 0, 5])));
    const priv = frame23('PRIV', cat(enc('app\0'), enc(`key ${TOKEN}`)));
    const file = cat(id3v23([popm, priv]), audio(2));
    const r = await audit(file);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const secrets = r.value.findings.filter((f) => f.ruleId === 'META-SECRET-013');
    expect(secrets.some((f) => f.key === 'GitHubToken')).toBe(true);
    expect(secrets.some((f) => f.key === 'EmailAddress')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    expect(JSON.stringify(r.value)).not.toContain('someone@gmail.com');
  });

  it('Xing/LAME header frame stays, audit says so', async () => {
    const xing = audioFrame(0);
    xing.set(enc('Xing'), 36);
    xing.set(enc('LAME3.100'), 100);
    const file = cat(id3v23([text23('TIT2', 'xing song')]), xing, audio(2));
    const r = await audit(file);
    expect(r.ok && r.value.warnings.join(' ')).toContain('Xing/LAME');
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && latin1(scrubbed.value.bytes)).toContain('LAME3.100');
    expect(scrubbed.ok && latin1(scrubbed.value.bytes)).not.toContain('xing song');
  });

  it('cli directory scan picks up .mp3 files', async () => {
    const entry = (name: string) => ({
      name, isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('music', {
      readdir: async () => [entry('song.mp3'), entry('photo.jpg'), entry('notes.txt')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
    });
    expect(files).toEqual(['music/photo.jpg', 'music/song.mp3']);
  });

  it('mutated inputs never throw', () => {
    const base = dirtyMp3();
    let seed = 42;
    const rand = (): number => {
      seed = (seed * 1103515245 + 12345) & 0x7fffffff;
      return seed / 0x7fffffff;
    };
    for (let n = 0; n < 300; n++) {
      const mutated = new Uint8Array(base);
      for (let k = 0; k < 8; k++) {
        mutated[Math.floor(rand() * mutated.byteLength)] =
          Math.floor(rand() * 256);
      }
      const cut = rand() < 0.3
        ? mutated.subarray(0, Math.floor(rand() * mutated.byteLength))
        : mutated;
      expect(() => parseMedia(cut)).not.toThrow();
      expect(() => sanitizeLossless(cut)).not.toThrow();
    }
  });
});
