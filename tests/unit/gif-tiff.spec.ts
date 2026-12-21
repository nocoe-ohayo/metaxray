import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { formatLabel, formatMime, formatExtension } from '../../src/types.js';
import {
  syntheticGif, syntheticTiff, assembleTiff, gifExtension,
  gifAppExtension,
} from '../../src/fixtures/synthetic.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const contains = (hay: Uint8Array, needle: string): boolean =>
  new TextDecoder('latin1').decode(hay).includes(needle);

// Minimal 1x1 GIF skeleton for variants (same LZW bytes as the fixture).
const gifHead = concat([
  enc('GIF89a'),
  new Uint8Array([1, 0, 1, 0, 0x80, 0, 0, 0, 0, 0, 255, 255, 255]),
]);
const gifImage = new Uint8Array(
  [0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 2, 0x44, 0x01, 0]);
const gifTrailer = new Uint8Array([0x3b]);

describe('gif', () => {
  it('detects comment, XMP GPS, ICC, unknown app extension and trailing bytes', () => {
    const p = parseMedia(syntheticGif());
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.format).toBe('gif');
    expect(p.value.dimensions).toEqual({ width: 1, height: 1 });
    expect(p.value.segments.map((s) => s.kind)).toEqual([
      'HEADER', 'GCT', 'NETSCAPE', 'COMMENT', 'XMP', 'ICC',
      'APPLICATION', 'GCE', 'IMAGE', 'TRAILER', 'TRAILING',
    ]);
    const gps = p.value.findings.find((f) => f.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
    expect(gps?.preview).toContain('37.775000');
    expect(p.value.findings.map((f) => f.key)).toEqual(expect.arrayContaining(
      ['Comment', 'XMP', 'ICCProfile', 'ApplicationExtension', 'TrailingBytes']));
    expect(p.value.coverage.unaccounted_nonzero_bytes).toBe(0);
  });

  it('scrub drops metadata extensions, keeps loop/GCE/image, re-audits clean', () => {
    const s = sanitizeLossless(syntheticGif());
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.removedSegments).toEqual(
      expect.arrayContaining(['COMMENT', 'XMP', 'ICC', 'APPLICATION', 'TRAILING']));
    expect(contains(s.value.bytes, 'fake place')).toBe(false);
    expect(contains(s.value.bytes, 'GPSLatitude')).toBe(false);
    expect(contains(s.value.bytes, 'NETSCAPE')).toBe(true);
    const p = parseMedia(s.value.bytes);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.findings).toHaveLength(0);
      expect(p.value.segments.map((x) => x.kind)).toEqual(
        ['HEADER', 'GCT', 'NETSCAPE', 'GCE', 'IMAGE', 'TRAILER']);
    }
  });

  it('keepIcc keeps a valid ICC profile; a fake one is dropped either way', () => {
    const kept = sanitizeLossless(syntheticGif(), { keepIcc: true });
    expect(kept.ok).toBe(true);
    if (kept.ok) {
      const p = parseMedia(kept.value.bytes);
      expect(p.ok && p.value.findings.map((f) => f.key)).toEqual(['ICCProfile']);
    }
    const fake = concat([
      gifHead,
      gifAppExtension('ICCRGBG1', '012', enc('not really an icc profile, just text')),
      gifImage, gifTrailer,
    ]);
    const p = parseMedia(fake);
    expect(p.ok && p.value.findings.map((f) => f.key)).toContain('ApplicationExtension');
    const s = sanitizeLossless(fake, { keepIcc: true });
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(contains(s.value.bytes, 'not really')).toBe(false);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
    }
  });

  it('plain text, unknown extension labels and AI params in a comment are reported', () => {
    const params = 'a lighthouse\nNegative prompt: blurry\n'
      + 'Steps: 20, Sampler: Euler a, CFG scale: 7, Seed: 1, Size: 512x512';
    const gif = concat([
      gifHead,
      gifExtension(0x01, concat([new Uint8Array(12), enc('drawn by fake person')])),
      gifExtension(0x99, enc('mystery bytes')),
      gifExtension(0xfe, enc(params)),
      gifImage, gifTrailer,
    ]);
    const p = parseMedia(gif);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.findings.map((f) => f.key)).toEqual(expect.arrayContaining(
      ['PlainText', 'UnknownExtension', 'AIGenerationParams']));
    const s = sanitizeLossless(gif);
    expect(s.ok).toBe(true);
    if (s.ok) {
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
      expect(contains(s.value.bytes, 'lighthouse')).toBe(false);
    }
  });

  it('missing trailer is a finding; scrub appends it', () => {
    const gif = concat([gifHead, gifExtension(0xfe, enc('hi')), gifImage]);
    const p = parseMedia(gif);
    expect(p.ok && p.value.findings.map((f) => f.key)).toContain('MissingTrailer');
    const s = sanitizeLossless(gif);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes[s.value.bytes.byteLength - 1]).toBe(0x3b);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
    }
  });

  it('unknown block introducer and GCE extra sub-blocks cannot hide bytes', () => {
    // GCE with a second sub-block stashed after the canonical one.
    const stash = concat([
      gifHead,
      new Uint8Array([0x21, 0xf9, 4, 1, 10, 0, 0, 5]),
      enc('stash'), new Uint8Array([0]),
      gifImage, gifTrailer,
    ]);
    const p = parseMedia(stash);
    expect(p.ok && p.value.findings.map((f) => f.key)).toContain('UnknownExtension');
    const s = sanitizeLossless(stash);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(contains(s.value.bytes, 'stash')).toBe(false);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
    }
    const junk = concat([gifHead, gifImage, new Uint8Array([0x42]), enc('junkjunk')]);
    const pj = parseMedia(junk);
    expect(pj.ok && pj.value.findings.map((f) => f.key)).toContain('TrailingBytes');
    const sj = sanitizeLossless(junk);
    expect(sj.ok).toBe(true);
    if (sj.ok) expect(contains(sj.value.bytes, 'junkjunk')).toBe(false);
  });

  it('truncated sub-block chain is reported, never throws', () => {
    const gif = concat([
      gifHead,
      new Uint8Array([0x21, 0xfe, 200]), enc('short'),
    ]);
    const p = parseMedia(gif);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.warnings.join(' ')).toMatch(/truncated/);
      expect(p.value.findings.map((f) => f.key)).toContain('MissingImageData');
    }
    // No image data: scrub must refuse rather than emit a husk.
    expect(sanitizeLossless(gif).ok).toBe(false);
    // Truncated image data likewise: no complete image block.
    const truncImage = concat([
      gifHead,
      new Uint8Array([0x2c, 0, 0, 0, 0, 1, 0, 1, 0, 0, 2, 200, 0x44]),
    ]);
    expect(sanitizeLossless(truncImage).ok).toBe(false);
  });

  it('frame larger than the logical screen feeds the pixel upper bound', () => {
    const bigFrame = new Uint8Array(
      [0x2c, 0, 0, 0, 0, 0x40, 0x1f, 0x40, 0x1f, 0, 2, 2, 0x44, 0x01, 0]);
    const p = parseMedia(concat([gifHead, bigFrame, gifTrailer]));
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.dimensions).toEqual({ width: 1, height: 1 });
      expect(p.value.pixelUpperBound).toEqual({ width: 8000, height: 8000 });
    }
  });
});

// TIFF value builders (little-endian unless noted).
const ascii = (s: string): Uint8Array => enc(`${s}\0`);
const shorts = (nums: number[], le = true): Uint8Array => {
  const out = new Uint8Array(nums.length * 2);
  const dv = new DataView(out.buffer);
  nums.forEach((n, k) => dv.setUint16(k * 2, n, le));
  return out;
};
const long = (n: number, le = true): Uint8Array => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, le);
  return out;
};
const baseEntries = (le = true) => [
  { tag: 256, type: 4, value: long(2, le) },
  { tag: 257, type: 4, value: long(2, le) },
  { tag: 258, type: 3, value: shorts([8, 8, 8], le) },
  { tag: 259, type: 3, value: shorts([1], le) },
  { tag: 262, type: 3, value: shorts([2], le) },
  { tag: 277, type: 3, value: shorts([3], le) },
  { tag: 278, type: 4, value: long(2, le) },
  { tag: 284, type: 3, value: shorts([1], le) },
];
const strip2x2 = new Uint8Array([255, 0, 0, 0, 255, 0, 0, 0, 255, 255, 255, 0]);

describe('tiff', () => {
  it('detects GPS, serial, artist, XMP, ICC, unknown tag and resolution', () => {
    const p = parseMedia(syntheticTiff());
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.format).toBe('tiff');
    expect(p.value.dimensions).toEqual({ width: 2, height: 2 });
    const byKey = new Map(p.value.findings.map((f) => [f.key, f]));
    expect(byKey.get('GPSCoordinates')?.severity).toBe('HIGH');
    expect(byKey.get('GPSCoordinates')?.preview).toContain('37.775000');
    expect(byKey.get('BodySerialNumber')?.severity).toBe('HIGH');
    expect(byKey.get('Artist')?.severity).toBe('HIGH');
    expect(byKey.get('Make')?.severity).toBe('MEDIUM');
    expect(byKey.get('XMLPacket')?.ruleId).toBe('META-XMP-005');
    expect(byKey.get('ICCProfile')?.severity).toBe('LOW');
    expect(byKey.get('XResolution')?.severity).toBe('LOW');
    expect([...byKey.keys()].some((k) => k.startsWith('UnknownTiffTag'))).toBe(true);
    expect(p.value.coverage.unaccounted_nonzero_bytes).toBe(0);
  });

  it('scrub rebuilds from rendering tags only, strip bytes untouched', () => {
    const s = sanitizeLossless(syntheticTiff());
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.removedSegments).toEqual(expect.arrayContaining(
      ['Make', 'Artist', 'XMLPacket', 'GPSIFD', 'ExifIFD', 'ICCProfile']));
    expect(contains(s.value.bytes, 'FAKE-SERIAL')).toBe(false);
    expect(contains(s.value.bytes, 'FakeCam')).toBe(false);
    // The 12 strip bytes survive verbatim somewhere in the output.
    const needle = [...strip2x2];
    const found = [...s.value.bytes].some((_, i) =>
      needle.every((v, k) => s.value.bytes[i + k] === v));
    expect(found).toBe(true);
    const p = parseMedia(s.value.bytes);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.findings).toHaveLength(0);
      expect(p.value.dimensions).toEqual({ width: 2, height: 2 });
      expect(p.value.coverage.unaccounted_bytes).toBe(0);
    }
  });

  it('keepIcc keeps a valid profile; fake ICC dropped even with keepIcc', () => {
    const kept = sanitizeLossless(syntheticTiff(), { keepIcc: true });
    expect(kept.ok).toBe(true);
    if (kept.ok) {
      const p = parseMedia(kept.value.bytes);
      expect(p.ok && p.value.findings.map((f) => f.key)).toEqual(['ICCProfile']);
    }
    const fake = assembleTiff([{
      strips: [strip2x2],
      entries: [...baseEntries(),
        { tag: 34675, type: 7, value: enc('fake icc, just text padding!!') }],
    }]);
    const p = parseMedia(fake);
    expect(p.ok && p.value.findings.map((f) => f.key))
      .toContain('UnknownTiffTag0x8773');
    const s = sanitizeLossless(fake, { keepIcc: true });
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(contains(s.value.bytes, 'fake icc')).toBe(false);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
    }
  });

  it('big-endian TIFF audits and scrubs, staying big-endian', () => {
    const be = assembleTiff([{
      strips: [strip2x2],
      entries: [...baseEntries(false),
        { tag: 271, type: 2, value: ascii('BeCam') },
        { tag: 274, type: 3, value: shorts([6], false) }],
    }], { bigEndian: true });
    const p = parseMedia(be);
    expect(p.ok && p.value.findings.map((f) => f.key)).toContain('Make');
    expect(p.ok && p.value.dimensions).toEqual({ width: 2, height: 2 });
    const s = sanitizeLossless(be);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes[0]).toBe(0x4d); // 'MM' preserved
      // Orientation is a rendering tag in TIFF: kept, no warning.
      expect(s.value.warnings.join(' ')).not.toMatch(/Orientation/);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
      expect(q.ok && q.value.tags.find((t) => t.key === 'Orientation')?.value).toBe('6');
    }
  });

  it('reduced-resolution thumbnail page is reported and dropped; sole page kept', () => {
    const twoPages = assembleTiff([
      { strips: [strip2x2], entries: baseEntries() },
      { strips: [new Uint8Array([9, 9, 9])],
        entries: [...baseEntries(),
          { tag: 254, type: 4, value: long(1) },
          { tag: 271, type: 2, value: ascii('ThumbCam') }] },
    ]);
    const p = parseMedia(twoPages);
    expect(p.ok && p.value.findings.map((f) => f.key)).toContain('ThumbnailPage');
    const s = sanitizeLossless(twoPages);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(contains(s.value.bytes, 'ThumbCam')).toBe(false);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
      expect(q.ok && q.value.segments.filter(
        (x) => /^IFD\d+$/.test(x.kind))).toHaveLength(1);
    }
    const sole = assembleTiff([{
      strips: [strip2x2],
      entries: [...baseEntries(), { tag: 254, type: 4, value: long(1) }],
    }]);
    const ss = sanitizeLossless(sole);
    expect(ss.ok).toBe(true);
    if (ss.ok) {
      const q = parseMedia(ss.value.bytes);
      expect(q.ok && q.value.dimensions).toEqual({ width: 2, height: 2 });
    }
  });

  it('nonzero gap bytes no structure explains are HIGH and scrubbed away', () => {
    const gappy = assembleTiff(
      [{ strips: [strip2x2], entries: baseEntries() }],
      { prefixJunk: enc('STASHED-OLD-IFD!') });
    const p = parseMedia(gappy);
    expect(p.ok).toBe(true);
    if (p.ok) {
      const f = p.value.findings.find((x) => x.key === 'UnaccountedBytes');
      expect(f?.severity).toBe('HIGH');
      expect(p.value.coverage.unaccounted_nonzero_bytes).toBe(16);
    }
    const s = sanitizeLossless(gappy);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(contains(s.value.bytes, 'STASHED')).toBe(false);
      expect(s.value.removedSegments).toContain('UNACCOUNTED');
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
    }
  });

  it('tiled TIFF: tile data accounted, metadata dropped, tiles preserved', () => {
    const tile = new Uint8Array(48).fill(7);
    const tiled = assembleTiff([{
      tiles: [tile],
      entries: [...baseEntries(),
        { tag: 322, type: 4, value: long(4) },
        { tag: 323, type: 4, value: long(4) },
        { tag: 305, type: 2, value: ascii('TileSoft') }],
    }]);
    const p = parseMedia(tiled);
    expect(p.ok && p.value.segments.map((s) => s.kind)).toContain('TILE');
    expect(p.ok && p.value.findings.map((f) => f.key)).toContain('Software');
    const s = sanitizeLossless(tiled);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(contains(s.value.bytes, 'TileSoft')).toBe(false);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
      expect(q.ok && q.value.segments.map((x) => x.kind)).toContain('TILE');
    }
  });

  it('SubIFD image data is reported and dropped with a warning', () => {
    const withSub = assembleTiff([{
      strips: [strip2x2],
      entries: baseEntries(),
      subIfds: [{ pointerTag: 330, entries: [
        { tag: 256, type: 4, value: long(1) },
        { tag: 257, type: 4, value: long(1) },
        { tag: 271, type: 2, value: ascii('SubCam') },
      ] }],
    }]);
    const p = parseMedia(withSub);
    expect(p.ok && p.value.findings.map((f) => f.key))
      .toEqual(expect.arrayContaining(['SubIFDImageData', 'Make']));
    const s = sanitizeLossless(withSub);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.warnings.join(' ')).toMatch(/SubIFD/);
      expect(contains(s.value.bytes, 'SubCam')).toBe(false);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
    }
  });

  it('BigTIFF audits and scrubs down to classic TIFF', () => {
    // Hand-built BigTIFF: header(16) IFD at 16, Make + strip entries.
    const strip = strip2x2;
    const entries: Array<[number, number, number, Uint8Array]> = [
      [256, 4, 1, long(2)], [257, 4, 1, long(2)],
      [258, 3, 3, shorts([8, 8, 8])], [259, 3, 1, shorts([1])],
      [262, 3, 1, shorts([2])], [271, 2, 8, ascii('BigCamX')],
      [273, 16, 1, new Uint8Array(8)], // LONG8 strip offset, patched
      [277, 3, 1, shorts([3])], [278, 4, 1, long(2)],
      [279, 16, 1, (() => { const v = new Uint8Array(8);
        new DataView(v.buffer).setBigUint64(0, BigInt(strip.byteLength), true);
        return v; })()],
      [284, 3, 1, shorts([1])],
    ];
    const ifdOff = 16;
    const ifdSize = 8 + entries.length * 20 + 8;
    const makeOff = ifdOff + ifdSize;
    const stripOff = makeOff + 8;
    const buf = new Uint8Array(stripOff + strip.byteLength);
    const dv = new DataView(buf.buffer);
    buf.set([0x49, 0x49], 0);
    dv.setUint16(2, 43, true);
    dv.setUint16(4, 8, true);
    dv.setBigUint64(8, BigInt(ifdOff), true);
    dv.setBigUint64(ifdOff, BigInt(entries.length), true);
    entries.forEach(([tag, type, count, value], k) => {
      const at = ifdOff + 8 + k * 20;
      dv.setUint16(at, tag, true);
      dv.setUint16(at + 2, type, true);
      dv.setBigUint64(at + 4, BigInt(count), true);
      if (tag === 271) dv.setBigUint64(at + 12, BigInt(makeOff), true);
      else if (tag === 273) dv.setBigUint64(at + 12, BigInt(stripOff), true);
      else buf.set(value, at + 12);
    });
    buf.set(ascii('BigCamX'), makeOff);
    buf.set(strip, stripOff);

    expect(sniffFormat(buf)).toBe('tiff');
    const p = parseMedia(buf);
    expect(p.ok && p.value.findings.map((f) => f.key)).toContain('Make');
    expect(p.ok && p.value.dimensions).toEqual({ width: 2, height: 2 });
    const s = sanitizeLossless(buf);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.warnings.join(' ')).toMatch(/classic TIFF/);
      // Classic magic now, Make gone, strip preserved.
      expect(new DataView(s.value.bytes.buffer).getUint16(2, true)).toBe(42);
      expect(contains(s.value.bytes, 'BigCamX')).toBe(false);
      const q = parseMedia(s.value.bytes);
      expect(q.ok && q.value.findings).toHaveLength(0);
    }
  });

  it('hostile TIFFs: cyclic IFD, implausible count, OOB strip', () => {
    const good = assembleTiff([{ strips: [strip2x2], entries: baseEntries() }]);
    // Patch next-IFD pointer to point at the IFD itself.
    const cyclic = new Uint8Array(good);
    const dv = new DataView(cyclic.buffer);
    const ifdOff = dv.getUint32(4, true);
    const count = dv.getUint16(ifdOff, true);
    dv.setUint32(ifdOff + 2 + count * 12, ifdOff, true);
    const p = parseMedia(cyclic);
    expect(p.ok).toBe(true);
    if (p.ok) expect(p.value.warnings.join(' ')).toMatch(/cyclic/);

    const implausible = new Uint8Array(good);
    new DataView(implausible.buffer).setUint16(ifdOff, 0xffff, true);
    const pi = parseMedia(implausible);
    expect(pi.ok && pi.value.findings.map((f) => f.key)).toContain('MissingImageData');
    expect(sanitizeLossless(implausible).ok).toBe(false);

    // Strip offset patched out of bounds: audit reports, scrub refuses.
    const oob = new Uint8Array(good);
    const odv = new DataView(oob.buffer);
    for (let k = 0; k < count; k++) {
      const at = ifdOff + 2 + k * 12;
      if (odv.getUint16(at, true) === 273) odv.setUint32(at + 8, 999_999, true);
    }
    const po = parseMedia(oob);
    expect(po.ok && po.value.warnings.join(' ')).toMatch(/out of bounds/);
    expect(sanitizeLossless(oob).ok).toBe(false);
  });

  it('format naming: gif/tiff labels, mime and extensions', () => {
    expect(formatLabel('gif')).toBe('GIF');
    expect(formatLabel('tiff')).toBe('TIFF');
    expect(formatMime('gif')).toBe('image/gif');
    expect(formatMime('tiff')).toBe('image/tiff');
    expect(formatExtension('gif')).toBe('gif');
    expect(formatExtension('tiff')).toBe('tiff');
    expect(sniffFormat(syntheticGif())).toBe('gif');
    expect(sniffFormat(syntheticTiff())).toBe('tiff');
  });
});
