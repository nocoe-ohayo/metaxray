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
  opts: { padByte?: number; declared?: number; be?: boolean } = {}): Uint8Array => {
  const pad = payload.byteLength % 2;
  const out = new Uint8Array(8 + payload.byteLength + pad);
  out.set(enc(id.padEnd(4, ' ').slice(0, 4)));
  new DataView(out.buffer).setUint32(4, opts.declared ?? payload.byteLength, !opts.be);
  out.set(payload, 8);
  if (pad) out[8 + payload.byteLength] = opts.padByte ?? 0;
  return out;
};
const wav = (chunks: Uint8Array[], magic = 'RIFF', be = false): Uint8Array => {
  const body = cat(enc('WAVE'), ...chunks);
  const head = new Uint8Array(8);
  head.set(enc(magic));
  new DataView(head.buffer).setUint32(4,
    magic === 'RF64' || magic === 'BW64' ? 0xffffffff : body.byteLength, !be);
  return cat(head, body);
};
const fmtPayload = (be = false): Uint8Array => {
  const b = new Uint8Array(16);
  const dv = new DataView(b.buffer);
  dv.setUint16(0, 1, !be); dv.setUint16(2, 2, !be);
  dv.setUint32(4, 44100, !be); dv.setUint32(8, 176400, !be);
  dv.setUint16(12, 4, !be); dv.setUint16(14, 16, !be);
  return b;
};
const fmt = (be = false): Uint8Array => chunk('fmt ', fmtPayload(be), { be });
const audio = new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11]);
const data = (): Uint8Array => chunk('data', audio);
const info = (entries: Array<[string, string]>): Uint8Array => chunk('LIST',
  cat(enc('INFO'), ...entries.map(([id, v]) => chunk(id, cat(enc(v), new Uint8Array([0]))))));
const bext = (): Uint8Array => {
  const b = new Uint8Array(602 + 30);
  const put = (at: number, s: string): void => { b.set(enc(s), at); };
  put(0, 'field recording, do not share');
  put(256, 'nocoe');            // originator
  put(288, 'REC-0042');         // originator ref
  put(320, '2026-12-23'); put(330, '01:02:03');
  new DataView(b.buffer).setUint32(338, 44100 * 3600, true); // timeReference
  b[348] = 0x06; b[349] = 0x0a; // UMID start, nonzero
  put(602, 'A=PCM,F=48000,T=ZoomH6');
  return chunk('bext', b);
};
const TOKEN = `ghp_${'A1'.repeat(18)}`;
const u32leAt = (b: Uint8Array, o: number): number =>
  new DataView(b.buffer, b.byteOffset).getUint32(o, true);

describe('wav', () => {
  it('sniffs and audits LIST INFO, odd subchunk pads included', () => {
    const f = wav([fmt(), info([
      ['INAM', 'abcd'], // 5 bytes with NUL: odd, pad byte follows
      ['IART', 'nocoe'], ['ISFT', 'REAPER 7'], ['ICRD', '2026-12-23'],
    ]), data()]);
    expect(sniffFormat(f)).toBe('wav');
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('wav');
    expect(r.value.tags.some((t) => t.key === 'Title' && t.value === 'abcd')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'Artist' && t.value === 'nocoe')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'Software')).toBe(true);
    expect(r.value.findings.some((x) => x.severity === 'HIGH')).toBe(true);
    expect(r.value.coverage.unaccounted_bytes).toBe(0);
  });

  it('catches a token hiding in an INFO comment, masked', () => {
    const f = wav([fmt(), info([['ICMT', `note ${TOKEN}`]]), data()]);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((x) => x.ruleId === 'META-SECRET-013')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
  });

  it('scrub drops LIST/bext/iXML/axml/unknown, fmt+data byte for byte', () => {
    const f = wav([fmt(),
      info([['IART', 'nocoe']]), bext(),
      chunk('iXML', enc('<BWFXML><PROJECT>secret proj</PROJECT></BWFXML>')),
      chunk('axml', enc('<axml><audioProgramme audioProgrammeName="secret show"/></axml>')),
      chunk('zzzz', enc('mystery meat')),
      data()]);
    const before = parseMedia(f);
    expect(before.ok && before.value.tags.some(
      (t) => t.key === 'Title' && t.value === 'secret show')).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.removedSegments).toContain('LIST/INFO');
    expect(s.value.removedSegments).toContain('bext');
    expect(s.value.removedSegments).toContain('iXML');
    expect(s.value.removedSegments).toContain('axml');
    // exactly the clean file: same fmt, same data, correct RIFF size
    expect(s.value.bytes).toEqual(wav([fmt(), data()]));
    const re = parseMedia(s.value.bytes);
    expect(re.ok && re.value.findings).toHaveLength(0);
  });

  it('bext fields are named: originator, umid, date, coding history', () => {
    const r = parseMedia(wav([fmt(), bext(), data()]));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const has = (key: string, part: string): boolean =>
      r.value.tags.some((t) => t.key === key && t.value.includes(part));
    expect(has('Artist', 'nocoe')).toBe(true);
    expect(has('SerialNumber', 'REC-0042')).toBe(true);
    expect(has('SerialNumber', 'UMID')).toBe(true);
    expect(has('CreateDate', '2026-12-23')).toBe(true);
    expect(has('CreateDate', 'timeReference')).toBe(true);
    expect(has('Software', 'ZoomH6')).toBe(true);
  });

  it('iXML project/scene/uid and gps coordinates are caught', () => {
    const xml = '<BWFXML><PROJECT>proj</PROJECT><SCENE>12A</SCENE>'
      + '<FILE_UID>UID-123</FILE_UID>'
      + '<LATITUDE>37.775</LATITUDE><LONGITUDE>-122.419</LONGITUDE></BWFXML>';
    const r = parseMedia(wav([fmt(), chunk('iXML', enc(xml)), data()]));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'SerialNumber' && t.value === 'UID-123')).toBe(true);
    const gps = r.value.findings.find((x) => x.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
    expect(gps?.preview).toContain('37.775');
  });

  it('odd data chunk: payload verbatim, nonzero pad reported and zeroed', () => {
    const odd = new Uint8Array([9, 8, 7, 6, 5]);
    const f = wav([fmt(), chunk('data', odd, { padByte: 0xab })]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some((t) => t.key.startsWith('NonZeroPad'))).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes).toEqual(wav([fmt(), chunk('data', odd)]));
    const re = parseMedia(s.value.bytes);
    expect(re.ok && re.value.findings).toHaveLength(0);
  });

  it('clean wav audits clean and scrubs to itself', () => {
    const f = wav([fmt(), data()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.findings).toHaveLength(0);
    const s = sanitizeLossless(f, {});
    expect(s.ok && s.value.bytes).toEqual(f);
  });

  it('rf64: ds64 sizes recomputed, placeholder data size kept', () => {
    const ds64Payload = new Uint8Array(28);
    const dv = new DataView(ds64Payload.buffer);
    // riffSize patched in below once the file is assembled
    dv.setBigUint64(8, BigInt(audio.byteLength), true);
    dv.setBigUint64(16, 123456n, true); // sampleCount
    const f = wav([chunk('ds64', ds64Payload), fmt(),
      info([['IART', 'nocoe']]),
      chunk('data', audio, { declared: 0xffffffff })], 'RF64');
    new DataView(f.buffer).setBigUint64(20, BigInt(f.byteLength - 8), true);
    const r = parseMedia(f);
    expect(r.ok && r.value.format).toBe('wav');
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const out = s.value.bytes;
    expect(new TextDecoder().decode(out.subarray(0, 4))).toBe('RF64');
    expect(u32leAt(out, 4)).toBe(0xffffffff);
    const odv = new DataView(out.buffer, out.byteOffset);
    expect(odv.getBigUint64(20, true)).toBe(BigInt(out.byteLength - 8));
    expect(odv.getBigUint64(28, true)).toBe(BigInt(audio.byteLength));
    expect(odv.getBigUint64(36, true)).toBe(123456n);
    expect(new TextDecoder('latin1').decode(out)).not.toContain('nocoe');
    const re = parseMedia(out);
    expect(re.ok && re.value.findings).toHaveLength(0);
  });

  it('bw64 with axml scrubs and stays bw64', () => {
    const ds64Payload = new Uint8Array(28);
    const dv = new DataView(ds64Payload.buffer);
    dv.setBigUint64(8, BigInt(audio.byteLength), true);
    const f = wav([chunk('ds64', ds64Payload), fmt(),
      chunk('axml', enc('<axml audioProgrammeName="show"/>')),
      chunk('data', audio, { declared: 0xffffffff })], 'BW64');
    new DataView(f.buffer).setBigUint64(20, BigInt(f.byteLength - 8), true);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(new TextDecoder().decode(s.value.bytes.subarray(0, 4))).toBe('BW64');
    expect(s.value.removedSegments).toContain('axml');
    const re = parseMedia(s.value.bytes);
    expect(re.ok && re.value.findings).toHaveLength(0);
  });

  it('rifx big-endian audits and scrubs', () => {
    const f = wav([fmt(true),
      chunk('LIST', cat(enc('INFO'),
        chunk('IART', cat(enc('nocoe'), new Uint8Array([0])), { be: true })), { be: true }),
      chunk('data', audio, { be: true })], 'RIFX', true);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some((t) => t.key === 'Artist')).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes).toEqual(wav([fmt(true), chunk('data', audio, { be: true })], 'RIFX', true));
    }
  });

  it('trailing bytes and nonzero JUNK are reported and cut', () => {
    const f = cat(wav([fmt(), chunk('JUNK', enc('stash!')), data()]),
      enc('SECRET-TAIL'));
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((x) => x.key === 'TrailingBytes')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok && s.value.bytes).toEqual(wav([fmt(), data()]));
  });

  it('data chunk overrunning the file: audit flags, scrub refuses', () => {
    const f = wav([fmt(), info([['IART', 'nocoe']]),
      chunk('data', audio, { declared: audio.byteLength + 500 })]);
    const r = parseMedia(f);
    expect(r.ok && r.value.findings.some((x) => x.severity === 'HIGH')).toBe(true);
    expect(sanitizeLossless(f, {}).ok).toBe(false);
  });

  it('placeholder data size outside rf64: scrub refuses', () => {
    const f = wav([fmt(), chunk('data', audio, { declared: 0xffffffff })]);
    const r = parseMedia(f);
    expect(r.ok && r.value.findings.some(
      (x) => x.key === 'DataSizePlaceholder')).toBe(true);
    expect(sanitizeLossless(f, {}).ok).toBe(false);
  });

  it('duplicate fmt/data chunks drop, first one wins', () => {
    const f = wav([fmt(), fmt(), data(), chunk('data', enc('evil-evil'))]);
    const s = sanitizeLossless(f, {});
    expect(s.ok && s.value.bytes).toEqual(wav([fmt(), data()]));
    expect(s.ok && s.value.removedSegments).toContain('data');
  });

  it('id3 chunk and xmp chunk are named and dropped', () => {
    const frame = cat(enc('TIT2'), new Uint8Array([0, 0, 0, 14, 0, 0]),
      new Uint8Array([3]), enc('secret title!'));
    const id3 = cat(enc('ID3'), new Uint8Array([3, 0, 0, 0, 0, 0, frame.byteLength]), frame);
    const f = wav([fmt(), chunk('ID3 ', id3),
      chunk('_PMX', enc('<x:xmpmeta>history</x:xmpmeta>')), data()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some(
      (t) => t.key === 'Title' && t.value === 'secret title!')).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok && s.value.bytes).toEqual(wav([fmt(), data()]));
  });

  it('wavl audio survives, unknown subchunk inside it drops', () => {
    const wavl = chunk('wavl', cat(
      chunk('data', audio), chunk('zzzz', enc('hidden text')),
      chunk('slnt', new Uint8Array([0, 0, 0, 100]))));
    const f = wav([fmt(), wavl]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some((t) => t.key === 'UnknownChunkzzzz')).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const re = parseMedia(s.value.bytes);
    expect(re.ok && re.value.findings).toHaveLength(0);
    expect(new TextDecoder('latin1').decode(s.value.bytes)).not.toContain('hidden');
  });

  it('fact extra bytes truncated, cue labels in adtl reported', () => {
    const fact = chunk('fact', cat(new Uint8Array([3, 0, 0, 0]), enc('JUNKJUNK')));
    const cue = chunk('cue ', cat(new Uint8Array([1, 0, 0, 0]), new Uint8Array(24)));
    const adtl = chunk('LIST', cat(enc('adtl'),
      chunk('labl', cat(new Uint8Array([1, 0, 0, 0]), enc('my secret label')))));
    const f = wav([fmt(), fact, cue, adtl, data()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some(
      (t) => t.key === 'Comment' && t.value.includes('secret label'))).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok && s.value.bytes).toEqual(
      wav([fmt(), chunk('fact', new Uint8Array([3, 0, 0, 0])), data()]));
  });

  it('cart chunk title/artist/url are named and dropped', () => {
    const cart = new Uint8Array(2048);
    cart.set(enc('morning show'), 4);
    cart.set(enc('nocoe'), 68);
    cart.set(enc('https://example.com/secret'), 1024);
    const f = wav([fmt(), chunk('Cart', cart), data()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some(
      (t) => t.key === 'Title' && t.value === 'morning show')).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok && s.value.bytes).toEqual(wav([fmt(), data()]));
  });

  it('undeclared fmt extra bytes are reported, not silently kept', () => {
    const payload = cat(fmtPayload(), new Uint8Array([0, 0]), enc('STASH'));
    const f = wav([chunk('fmt ', payload), data()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    const s = sanitizeLossless(f, {});
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.warnings.join(' ')).toMatch(/still has/);
  });

  it('missing fmt or empty data is a husk, scrub refuses', () => {
    const noFmt = parseMedia(wav([data()]));
    expect(noFmt.ok && noFmt.value.findings.some(
      (x) => x.key === 'MissingFmtChunk')).toBe(true);
    expect(sanitizeLossless(wav([data()]), {}).ok).toBe(false);
    const empty = wav([fmt(), chunk('data', new Uint8Array(0))]);
    const r = parseMedia(empty);
    expect(r.ok && r.value.findings.some((x) => x.key === 'MissingDataChunk')).toBe(true);
    expect(sanitizeLossless(empty, {}).ok).toBe(false);
  });

  it('cli directory scan picks up .wav files', async () => {
    const entry = (name: string) => ({
      name, isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('music', {
      readdir: async () => [entry('take.wav'), entry('notes.txt')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
    });
    expect(files).toEqual(['music/take.wav']);
  });
});
