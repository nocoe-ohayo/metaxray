import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { buildTiffExif, buildJumbfManifest } from '../../src/fixtures/synthetic.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array<ArrayBufferLike>[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const TOKEN = `ghp_${'A1'.repeat(18)}`;
const text = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);

// 64x48 codestream head: FF 0A, small size header (h=(5+1)*8,
// ratio 3 = 4:3), then filler standing in for frame data.
const CODESTREAM = cat(new Uint8Array([0xff, 0x0a, 0xcb, 0x06]),
  enc('fake-frame-data-not-metadata'));
const box = (type: string, payload: Uint8Array): Uint8Array => {
  const o = new Uint8Array(8 + payload.byteLength);
  new DataView(o.buffer).setUint32(0, o.byteLength, false);
  o.set(enc(type), 4); o.set(payload, 8);
  return o;
};
const SIG = new Uint8Array([0, 0, 0, 12, 0x4a, 0x58, 0x4c, 0x20,
  0x0d, 0x0a, 0x87, 0x0a]);
const FTYP = box('ftyp', cat(enc('jxl '), new Uint8Array(4), enc('jxl ')));
const jxl = (...boxes: Uint8Array[]): Uint8Array => cat(SIG, FTYP, ...boxes);
const exifBox = (): Uint8Array =>
  box('Exif', cat(new Uint8Array(4), buildTiffExif()));

describe('jpeg xl', () => {
  it('naked codestream: dims from size header, clean, scrub identical', () => {
    expect(sniffFormat(CODESTREAM)).toBe('jxl');
    const p = parseMedia(CODESTREAM);
    expect(p.ok && p.value.dimensions).toEqual({ width: 64, height: 48 });
    expect(p.ok && p.value.findings).toEqual([]);
    const s = sanitizeLossless(CODESTREAM);
    expect(s.ok && s.value.bytes).toEqual(CODESTREAM);
    // non-small header, ratio 7 (2:1): 198x99
    const big = cat(new Uint8Array([0xff, 0x0a, 0x10, 0x73]), enc('frames'));
    const q = parseMedia(big);
    expect(q.ok && q.value.dimensions).toEqual({ width: 198, height: 99 });
  });

  it('clean container scrub is byte-identical', () => {
    const f = jxl(box('jxll', new Uint8Array([5])), box('jxlc', CODESTREAM));
    const p = parseMedia(f);
    expect(p.ok && p.value.dimensions).toEqual({ width: 64, height: 48 });
    expect(p.ok && p.value.findings).toEqual([]);
    expect(p.ok && p.value.coverage.unaccounted_bytes).toBe(0);
    const s = sanitizeLossless(f);
    expect(s.ok && s.value.bytes).toEqual(f);
  });

  it('exif/xml/jbrd/brob/uuid/free/unknown/trailing all caught and cut', () => {
    const xmp = enc('<x:xmpmeta><rdf:Description '
      + 'exif:GPSLatitude="37,46.500N" exif:GPSLongitude="122,25.167W" '
      + `xmp:CreatorTool="FakeEditor ${TOKEN}"/></x:xmpmeta>`);
    const f = cat(jxl(
      exifBox(),
      box('xml ', xmp),
      box('jbrd', enc('original-jpeg-reconstruction-data')),
      box('brob', cat(enc('Exif'), enc('brotli-bytes-nobody-can-read'))),
      box('uuid', cat(new Uint8Array(16).fill(7), enc('uuid stash'))),
      box('free', enc('padding with a secret inside')),
      box('zzzz', enc('unknown box stash')),
      box('jxlc', CODESTREAM),
    ), enc('trailing junk'));
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const keys = p.value.findings.map((x) => x.key);
    expect(keys).toContain('GPSCoordinates');
    expect(keys).toContain('GitHubToken');
    expect(keys).toContain('JpegReconstruction');
    expect(keys).toContain('CompressedBox');
    expect(p.value.findings.find((x) => x.key === 'JpegReconstruction')
      ?.severity).toBe('HIGH');
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes).toEqual(jxl(box('jxlc', CODESTREAM)));
    expect(s.value.removedSegments).toEqual(expect.arrayContaining(
      ['Exif', 'xml', 'jbrd', 'brob', 'uuid', 'free', 'zzzz', 'TRAILING']));
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('jxlp pieces with metadata between them keep order and bytes', () => {
    const piece = (n: number, last: boolean, data: Uint8Array): Uint8Array => {
      const idx = new Uint8Array(4);
      new DataView(idx.buffer).setUint32(0,
        (last ? 0x80000000 : 0) + n, false);
      return box('jxlp', cat(idx, data));
    };
    const p0 = piece(0, false, CODESTREAM.subarray(0, 3));
    const p1 = piece(1, true, CODESTREAM.subarray(3));
    const f = jxl(p0, exifBox(), p1);
    const p = parseMedia(f);
    expect(p.ok && p.value.dimensions).toEqual({ width: 64, height: 48 });
    const s = sanitizeLossless(f);
    expect(s.ok && s.value.bytes).toEqual(jxl(p0, p1));
    // index lying / last flag missing: scrub refuses
    const badIndex = jxl(piece(1, true, CODESTREAM));
    expect(sanitizeLossless(badIndex).ok).toBe(false);
    const noLast = jxl(piece(0, false, CODESTREAM));
    expect(sanitizeLossless(noLast).ok).toBe(false);
    const afterLast = jxl(piece(0, true, CODESTREAM),
      piece(1, true, enc('more')));
    expect(sanitizeLossless(afterLast).ok).toBe(false);
  });

  it('c2pa jumb kept by default, stripped on request, fake jumb dropped', () => {
    const manifest = buildJumbfManifest();
    const f = jxl(manifest, box('jxlc', CODESTREAM));
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.map((x) => x.key))
      .toContain('C2PAManifest');
    const kept = sanitizeLossless(f);
    expect(kept.ok && kept.value.bytes).toEqual(f);
    const stripped = sanitizeLossless(f, { keepProvenance: false });
    expect(stripped.ok && stripped.value.bytes)
      .toEqual(jxl(box('jxlc', CODESTREAM)));
    // jumb-shaped stash that is not a verified manifest: no keep
    const fake = jxl(box('jumb', enc('c2pa.manifest trust me')),
      box('jxlc', CODESTREAM));
    const s = sanitizeLossless(fake);
    expect(s.ok && s.value.bytes).toEqual(jxl(box('jxlc', CODESTREAM)));
    // brob-compressed jumb cant be verified: dropped even keeping
    const brob = jxl(box('brob', cat(enc('jumb'), enc('compressed'))),
      box('jxlc', CODESTREAM));
    const bs = sanitizeLossless(brob);
    expect(bs.ok && bs.value.bytes).toEqual(jxl(box('jxlc', CODESTREAM)));
    expect(bs.ok && bs.value.warnings.join(' ')).toMatch(/brob-compressed jumb/);
  });

  it('lying box size / no codestream / bad jxll: scrub refuses', () => {
    const lying = cat(SIG, FTYP, (() => {
      const o = box('Exif', enc('short'));
      new DataView(o.buffer).setUint32(0, 9999, false);
      return o;
    })(), box('jxlc', CODESTREAM));
    expect(parseMedia(lying).ok).toBe(true); // audit still reports
    expect(sanitizeLossless(lying).ok).toBe(false);
    expect(sanitizeLossless(jxl(exifBox())).ok).toBe(false);
    const badLevel = jxl(box('jxll', new Uint8Array([7])),
      box('jxlc', CODESTREAM));
    expect(sanitizeLossless(badLevel).ok).toBe(false);
    const notCodestream = jxl(box('jxlc', enc('not a codestream')));
    expect(sanitizeLossless(notCodestream).ok).toBe(false);
  });

  it('duplicate codestream dropped, largesize + size-0 boxes handled', () => {
    const dup = jxl(box('jxlc', CODESTREAM),
      box('jxlc', enc('second codestream stash')));
    const s = sanitizeLossless(dup);
    expect(s.ok && s.value.bytes).toEqual(jxl(box('jxlc', CODESTREAM)));
    // largesize unknown box before the codestream
    const payload = enc('largesize stash');
    const large = new Uint8Array(16 + payload.byteLength);
    const dv = new DataView(large.buffer);
    dv.setUint32(0, 1, false); large.set(enc('zzzz'), 4);
    dv.setUint32(12, large.byteLength, false); large.set(payload, 16);
    const s2 = sanitizeLossless(jxl(large, box('jxlc', CODESTREAM)));
    expect(s2.ok && s2.value.bytes).toEqual(jxl(box('jxlc', CODESTREAM)));
    // size 0 = to eof, on the codestream box itself
    const toEof = box('jxlc', CODESTREAM);
    new DataView(toEof.buffer).setUint32(0, 0, false);
    const f3 = jxl(toEof);
    const p3 = parseMedia(f3);
    expect(p3.ok && p3.value.dimensions).toEqual({ width: 64, height: 48 });
    expect(sanitizeLossless(f3).ok).toBe(true);
  });

  it('jxll reorders after ftyp; jxli/jhgm dropped with tags', () => {
    const level = box('jxll', new Uint8Array([10]));
    const f = jxl(exifBox(), level,
      box('jxli', enc('frame index')), box('jhgm', enc('gain map')),
      box('jxlc', CODESTREAM));
    const p = parseMedia(f);
    const keys = p.ok ? p.value.findings.map((x) => x.key) : [];
    expect(keys).toContain('FrameIndex');
    expect(keys).toContain('GainMap');
    const s = sanitizeLossless(f);
    expect(s.ok && s.value.bytes).toEqual(jxl(level, box('jxlc', CODESTREAM)));
    expect(s.ok && s.value.warnings.join(' ')).toMatch(/gain map/);
  });

  it('non-canonical ftyp rebuilt; exif offset gap junk reported', () => {
    const fatFtyp = box('ftyp', cat(enc('jxl '), new Uint8Array(4),
      enc('jxl '), enc('evil')));
    const f = cat(SIG, fatFtyp, box('jxlc', CODESTREAM));
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.map((x) => x.key))
      .toContain('UnknownBoxftyp');
    const s = sanitizeLossless(f);
    expect(s.ok && s.value.bytes).toEqual(jxl(box('jxlc', CODESTREAM)));
    // exif tiff header behind a junk gap
    const gap = new Uint8Array(4);
    new DataView(gap.buffer).setUint32(0, 8, false);
    const gappy = jxl(box('Exif', cat(gap, enc('JUNKJUNK'), buildTiffExif())),
      box('jxlc', CODESTREAM));
    const gp = parseMedia(gappy);
    expect(gp.ok && gp.value.findings.map((x) => x.key))
      .toContain('GPSCoordinates');
    expect(gp.ok && gp.value.tags.some((t) => t.key === 'JunkBytes'))
      .toBe(true);
    expect(text(sanitizeLossless(gappy).ok
      ? (sanitizeLossless(gappy) as { value: { bytes: Uint8Array } }).value.bytes
      : new Uint8Array(0))).not.toContain('JUNKJUNK');
  });
});
