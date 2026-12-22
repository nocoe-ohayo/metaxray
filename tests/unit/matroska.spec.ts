import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { collectImageFiles } from '../../src/cli/cli.js';
import { formatExtension, formatLabel, formatMime } from '../../src/types.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const hexBytes = (h: string): Uint8Array =>
  new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const sizeVint = (n: number): Uint8Array => {
  for (let w = 1; w <= 8; w++) {
    if (n < 2 ** (7 * w) - 1) {
      let v = n | (1 << (7 * w));
      const out = new Uint8Array(w);
      for (let i = w - 1; i >= 0; i--) { out[i] = v & 0xff; v = Math.floor(v / 256); }
      return out;
    }
  }
  throw new Error('too big');
};
// One EBML element. unknown=true writes the all-ones unknown size.
const el = (id: string, payload: Uint8Array, unknown = false): Uint8Array =>
  cat(hexBytes(id), unknown ? new Uint8Array([0xff]) : sizeVint(payload.byteLength), payload);
const uintEl = (id: string, v: number, bytes = 1): Uint8Array => {
  const p = new Uint8Array(bytes);
  for (let i = bytes - 1; i >= 0; i--) { p[i] = v & 0xff; v = Math.floor(v / 256); }
  return el(id, p);
};
const strEl = (id: string, s: string): Uint8Array => el(id, enc(s));

const ebmlHead = (docType = 'matroska'): Uint8Array => el('1A45DFA3', cat(
  uintEl('4286', 1), uintEl('42F7', 1), uintEl('42F2', 4), uintEl('42F3', 8),
  strEl('4282', docType), uintEl('4287', 4), uintEl('4285', 2),
));
const duration = (): Uint8Array => {
  const p = new Uint8Array(8);
  new DataView(p.buffer).setFloat64(0, 2023, false);
  return el('4489', p);
};
const info = (extra: Uint8Array[] = []): Uint8Array => el('1549A966', cat(
  el('BF', new Uint8Array([1, 2, 3, 4])), // CRC-32, scope gets touched
  uintEl('2AD7B1', 1_000_000, 3),
  strEl('7BA9', 'my secret recording'),
  strEl('4D80', 'Lavf63.16.100'),
  strEl('5741', 'Lavf63.16.100'),
  el('73A4', hexBytes('c5bfd29ebb4dc87d64d7bbc323601703')),
  duration(),
  ...extra,
));
const tracks = (): Uint8Array => el('1654AE6B', cat(
  el('AE', cat(
    uintEl('D7', 1),
    el('73C5', hexBytes('2949a76f214d4156')),
    strEl('536E', 'screen capture'),
    strEl('22B59C', 'eng'),
    strEl('86', 'V_MPEG4/ISO/AVC'),
    uintEl('83', 1),
    el('E0', cat(uintEl('B0', 320, 2), uintEl('BA', 240))),
    el('63A2', enc('avcc-private-bytes')),
  )),
  el('AE', cat(
    uintEl('D7', 2),
    el('73C5', hexBytes('d9d6ef33c1069736')),
    uintEl('56AA', 80_000_000, 4), // CodecDelay: sync data, must stay
    strEl('86', 'A_OPUS'),
    uintEl('83', 2),
  )),
));
const simpleTag = (name: string, value: string): Uint8Array =>
  el('67C8', cat(strEl('45A3', name), strEl('4487', value)));
const tags = (entries: Array<[string, string]>): Uint8Array => el('1254C367', cat(
  el('7373', cat(el('63C0', new Uint8Array(0)),
    ...entries.map(([n, v]) => simpleTag(n, v)))),
));
const block = (payload = 'fake-frame-bytes'): Uint8Array =>
  el('A3', cat(new Uint8Array([0x81, 0, 0, 0x80]), enc(payload)));
const cluster = (unknown = false): Uint8Array => el('1F43B675', cat(
  uintEl('E7', 0), block(), block('second-frame'),
), unknown);
const seekHead = (): Uint8Array => el('114D9B74', cat(
  el('BF', new Uint8Array([9, 9, 9, 9])),
  el('4DBB', cat(el('53AB', hexBytes('1549A966')), uintEl('53AC', 100))),
));
const chapters = (): Uint8Array => el('1043A770', el('45B9', cat(
  el('B6', cat(uintEl('73C4', 1), uintEl('91', 0),
    el('80', cat(strEl('85', 'intro chapter'), strEl('437C', 'eng'))))),
)));
const attachments = (data = 'fake cover'): Uint8Array => el('1941A469',
  el('61A7', cat(
    strEl('466E', 'cover.txt'), strEl('4660', 'text/plain'),
    el('465C', enc(data)), uintEl('46AE', 7),
  )));
const segment = (children: Uint8Array[], unknown = false): Uint8Array =>
  el('18538067', cat(...children), unknown);
const mkvFile = (children?: Uint8Array[]): Uint8Array => cat(
  ebmlHead(),
  segment(children ?? [
    seekHead(), info(), tracks(), chapters(), attachments(),
    tags([['ARTIST', 'nocoe'], ['COMMENT', 'hello'], ['ENCODER', 'Lavf63.16.100']]),
    cluster(),
  ]),
);
const TOKEN = `ghp_${'A1'.repeat(18)}`;
const has = (b: Uint8Array, s: string): boolean =>
  new TextDecoder('latin1').decode(b).includes(s);

describe('matroska', () => {
  it('sniffs and audits mkv leaks', () => {
    const f = mkvFile();
    expect(sniffFormat(f)).toBe('mkv');
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('mkv');
    expect(r.value.dimensions).toEqual({ width: 320, height: 240 });
    expect(r.value.coverage.unaccounted_bytes).toBe(0);
    const keys = r.value.tags.map((t) => t.key);
    for (const k of ['Title', 'MuxingApp', 'WritingApp', 'SegmentUUID',
      'TrackName', 'TrackUID', 'ChapterName', 'FileName',
      'EmbeddedObject', 'Artist', 'Comment', 'Software']) {
      expect(keys).toContain(k);
    }
    expect(r.value.findings.some((x) => x.severity === 'HIGH')).toBe(true);
    // CodecDelay is sync data, not a leak.
    expect(keys).not.toContain('UnknownElement');
  });

  it('scrub voids metadata in place, cluster and sync data untouched', () => {
    const f = mkvFile();
    const r = sanitizeLossless(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const out = r.value.bytes;
    expect(out.byteLength).toBe(f.byteLength); // offsets never move
    for (const s of ['my secret recording', 'Lavf', 'screen capture',
      'intro chapter', 'cover.txt', 'nocoe', 'hello']) {
      expect(has(out, s)).toBe(false);
    }
    for (const s of ['fake-frame-bytes', 'second-frame',
      'avcc-private-bytes', 'V_MPEG4/ISO/AVC', 'eng']) {
      expect(has(out, s)).toBe(true);
    }
    const again = parseMedia(out);
    expect(again.ok).toBe(true);
    if (!again.ok) return;
    expect(again.value.findings).toEqual([]);
    expect(again.value.dimensions).toEqual({ width: 320, height: 240 });
  });

  it('seekhead crc scope untouched, info crc voided', () => {
    const f = mkvFile();
    const r = sanitizeLossless(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const seekAt = new TextDecoder('latin1').decode(f)
      .indexOf('\x11\x4d\x9b\x74');
    expect(r.value.bytes.subarray(seekAt, seekAt + 20))
      .toEqual(f.subarray(seekAt, seekAt + 20));
    expect(r.value.removedSegments).toContain('CRC-32');
    expect(r.value.removedSegments).toContain('Tags');
    expect(r.value.warnings.some((w) => w.includes('chapters removed'))).toBe(true);
  });

  it('webm is the same container, other doctype is not claimed', () => {
    const webm = cat(ebmlHead('webm'),
      segment([info(), tracks(), cluster()]));
    expect(sniffFormat(webm)).toBe('webm');
    const r = parseMedia(webm);
    expect(r.ok && r.value.format).toBe('webm');
    expect(formatLabel('webm')).toBe('WebM');
    expect(formatMime('mkv')).toBe('video/x-matroska');
    expect(formatMime('webm')).toBe('video/webm');
    expect(formatExtension('mkv')).toBe('mkv');
    const other = cat(ebmlHead('matroska2'), segment([info(), tracks(), cluster()]));
    expect(sniffFormat(other)).toBeNull();
  });

  it('catches a token in a comment tag, masked', () => {
    const f = mkvFile([info(), tracks(),
      tags([['COMMENT', `note ${TOKEN}`]]), cluster()]);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const secret = r.value.findings.find((x) => x.ruleId === 'META-SECRET-013');
    expect(secret?.severity).toBe('HIGH');
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok && !has(scrubbed.value.bytes, TOKEN)).toBe(true);
  });

  it('location tag is gps', () => {
    const f = mkvFile([info(), tracks(),
      tags([['LOCATION', '+37.7750-122.4190/']]), cluster()]);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const gps = r.value.findings.find((x) => x.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
  });

  it('dateutc, segment filename, nested and binary tags', () => {
    const dateNs = (Date.UTC(2026, 11, 23, 1, 2, 3) - Date.UTC(2001, 0, 1)) * 1e6;
    const datePayload = new Uint8Array(8);
    new DataView(datePayload.buffer).setBigInt64(0, BigInt(dateNs), false);
    const nested = el('1254C367', el('7373', cat(
      el('63C0', new Uint8Array(0)),
      el('67C8', cat(strEl('45A3', 'OUTER'),
        el('67C8', cat(strEl('45A3', 'ARTIST'), strEl('4487', 'nocoe'))),
        el('67C8', cat(strEl('45A3', 'COVER'), el('4485', enc('jpegbytes')))),
      )),
    )));
    const f = mkvFile([
      info([el('4461', datePayload), strEl('7384', 'recording-final.mkv')]),
      tracks(), nested, cluster(),
    ]);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.find((t) => t.key === 'DateUTC')?.value)
      .toContain('2026-12-23T01:02:03');
    expect(r.value.tags.some((t) => t.key === 'SegmentFilename'
      && t.value === 'recording-final.mkv')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'Artist')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'EmbeddedObject'
      && t.value.includes('COVER'))).toBe(true);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok).toBe(true);
    if (scrubbed.ok) {
      expect(has(scrubbed.value.bytes, 'recording-final')).toBe(false);
      expect(has(scrubbed.value.bytes, 'jpegbytes')).toBe(false);
    }
  });

  it('unknown-size segment and cluster, tags after cluster', () => {
    const f = cat(ebmlHead(), segment([
      info(), tracks(), cluster(true),
      tags([['ARTIST', 'nocoe']]),
    ], true));
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'Artist')).toBe(true);
    expect(r.value.coverage.unaccounted_bytes).toBe(0);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect(has(scrubbed.value.bytes, 'nocoe')).toBe(false);
    expect(has(scrubbed.value.bytes, 'fake-frame-bytes')).toBe(true);
    const again = parseMedia(scrubbed.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('unknown-size tags element before the cluster', () => {
    const unknownTags = el('1254C367', el('7373', cat(
      el('63C0', new Uint8Array(0)), simpleTag('ARTIST', 'nocoe'))), true);
    const f = mkvFile([info(), tracks(), unknownTags, cluster()]);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect(has(scrubbed.value.bytes, 'nocoe')).toBe(false);
    expect(has(scrubbed.value.bytes, 'fake-frame-bytes')).toBe(true);
  });

  it('nonzero void is a stash, zeroed', () => {
    const stash = el('EC', enc('hidden-stuff'));
    const f = mkvFile([info(), tracks(), stash, cluster()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some((t) => t.key === 'NonZeroPad')).toBe(true);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok && !has(scrubbed.value.bytes, 'hidden-stuff')).toBe(true);
  });

  it('garbage between level-1 elements is unaccounted, voided', () => {
    const f = mkvFile([info(), tracks(),
      cat(new Uint8Array([0, 0]), enc('stash-stash')), cluster()]);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.coverage.unaccounted_nonzero_bytes).toBeGreaterThan(0);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect(has(scrubbed.value.bytes, 'stash-stash')).toBe(false);
    expect(has(scrubbed.value.bytes, 'fake-frame-bytes')).toBe(true);
    const again = parseMedia(scrubbed.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('trailing junk after the segment is truncated', () => {
    const f = cat(mkvFile(), enc('appended-secret-junk'));
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect(scrubbed.value.bytes.byteLength)
      .toBe(f.byteLength - 'appended-secret-junk'.length);
    expect(has(scrubbed.value.bytes, 'appended-secret')).toBe(false);
  });

  it('unknown elements in info and at segment level are voided', () => {
    const unknownInInfo = el('1549A966', cat(
      uintEl('2AD7B1', 1_000_000, 3),
      el('4F7A', enc('mystery-bytes')),
    ));
    const f = mkvFile([unknownInInfo, tracks(),
      el('6E77', enc('segment-level-stash')), cluster()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.filter((t) => t.key === 'UnknownElement').length)
      .toBe(2);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect(has(scrubbed.value.bytes, 'mystery-bytes')).toBe(false);
    expect(has(scrubbed.value.bytes, 'segment-level-stash')).toBe(false);
    expect(has(scrubbed.value.bytes, 'fake-frame-bytes')).toBe(true);
  });

  it('token inside an attachment is caught', () => {
    const f = mkvFile([info(), tracks(),
      attachments(`notes ${TOKEN}`), cluster()]);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((x) => x.ruleId === 'META-SECRET-013')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
  });

  it('lying element size into siblings: scrub refuses', () => {
    // Title claims 500 bytes inside a small Info.
    const lyingInfo = el('1549A966', cat(
      uintEl('2AD7B1', 1_000_000, 3),
      cat(hexBytes('7BA9'), sizeVint(500), enc('short')),
    ));
    const f = mkvFile([lyingInfo, tracks(), cluster()]);
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.some((t) => t.key === 'TruncatedElement')).toBe(true);
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('garbage inside cluster: scrub refuses', () => {
    const badCluster = el('1F43B675', cat(
      uintEl('E7', 0), block(), new Uint8Array([0, 0, 0, 0]), block(),
    ));
    const f = mkvFile([info(), tracks(), badCluster]);
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('truncated last block still scrubs the metadata', () => {
    const whole = mkvFile();
    const cut = whole.subarray(0, whole.byteLength - 5);
    const scrubbed = sanitizeLossless(cut);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect(has(scrubbed.value.bytes, 'my secret recording')).toBe(false);
    expect(scrubbed.value.warnings.some((w) => w.includes('still has'))).toBe(true);
  });

  it('no cluster or no tracks: scrub refuses', () => {
    expect(sanitizeLossless(mkvFile([info(), tracks()])).ok).toBe(false);
    expect(sanitizeLossless(mkvFile([info(), cluster()])).ok).toBe(false);
    const r = parseMedia(mkvFile([info(), tracks()]));
    expect(r.ok && r.value.findings.some((x) => x.key === 'MissingCluster'))
      .toBe(true);
  });

  it('empty tags carrier is low, removed', () => {
    const f = mkvFile([info(), tracks(),
      el('1254C367', new Uint8Array(0)), cluster()]);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const low = r.value.findings.find((x) => x.key === 'Tags');
    expect(low?.severity).toBe('LOW');
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok && scrubbed.value.removedSegments.includes('Tags'))
      .toBe(true);
  });

  it('already-clean file scrubs byte-identical', () => {
    const cleanInfo = el('1549A966', cat(
      uintEl('2AD7B1', 1_000_000, 3), duration()));
    const cleanTracks = el('1654AE6B', el('AE', cat(
      uintEl('D7', 1), el('73C5', new Uint8Array(8)),
      strEl('86', 'V_MPEG4/ISO/AVC'), uintEl('83', 1),
      el('E0', cat(uintEl('B0', 320, 2), uintEl('BA', 240))),
    )));
    const f = cat(ebmlHead(), segment([cleanInfo, cleanTracks, cluster()]));
    const r = parseMedia(f);
    expect(r.ok && r.value.findings).toEqual([]);
    const scrubbed = sanitizeLossless(f);
    expect(scrubbed.ok).toBe(true);
    if (scrubbed.ok) expect(scrubbed.value.bytes).toEqual(f);
  });

  it('cli collects mkv/webm from a directory', async () => {
    const entry = (name: string) => ({
      name, isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('videos', {
      readdir: async () => [entry('rec.mkv'), entry('clip.webm'),
        entry('song.mka'), entry('notes.txt')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
    });
    expect(files).toEqual(['videos/clip.webm', 'videos/rec.mkv', 'videos/song.mka']);
  });
});
