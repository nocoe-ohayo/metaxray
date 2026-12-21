import { describe, it, expect } from 'vitest';
import { deflateSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
import { parseMedia } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { classifyTags } from '../../src/audit/classifier.js';
import { parseExif } from '../../src/audit/exif.js';
import { xmpTags } from '../../src/audit/xmp.js';
import { isIccProfile } from '../../src/audit/icc.js';
import { isJumbfManifest } from '../../src/audit/provenance.js';
import { escHtml } from '../../src/report/html.js';
import { parseArgs, runCli, collectImageFiles, type CliDeps } from '../../src/cli/cli.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import {
  syntheticJpeg, syntheticGif, syntheticWebp, syntheticHeic, syntheticTiff,
  buildTiffExif, buildIccProfile, buildJumbfManifest, assembleTiff,
} from '../../src/fixtures/synthetic.js';

// round 4: 真问题回归。每个都是先复现过才修的。
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const riffChunk = (t: string, d: Uint8Array): Uint8Array => {
  const o = new Uint8Array(8 + d.length + (d.length % 2));
  o.set(enc(t)); new DataView(o.buffer).setUint32(4, d.length, true); o.set(d, 8);
  return o;
};
const webpFile = (chunks: Uint8Array[]): Uint8Array => {
  const body = concat([enc('WEBP'), ...chunks]);
  const head = new Uint8Array(8);
  head.set(enc('RIFF')); new DataView(head.buffer).setUint32(4, body.length, true);
  return concat([head, body]);
};
const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const box = (type: string, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + payload.byteLength);
  new DataView(out.buffer).setUint32(0, out.byteLength, false);
  out.set([...type].map((c) => c.charCodeAt(0) & 0xff), 4);
  out.set(payload, 8);
  return out;
};
const fullBox = (type: string, payload: Uint8Array): Uint8Array =>
  box(type, concat([new Uint8Array(4), payload]));
const u16be = (v: number): Uint8Array => new Uint8Array([(v >> 8) & 0xff, v & 0xff]);
const u32be = (v: number): Uint8Array => {
  const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, v, false); return o;
};
const keysOf = (b: Uint8Array): string[] => {
  const p = parseMedia(b);
  return p.ok ? p.value.findings.map((f) => f.key) : [`ERR:${p.error.code}`];
};

describe('gps aggregation', () => {
  it('second real GPS pair behind a 0,0 first pair is HIGH, not LOW', () => {
    const f = classifyTags([
      { key: 'GPSLatitude', value: '0,0,0', offset: 0, length: 12 },
      { key: 'GPSLongitude', value: '0,0,0', offset: 12, length: 12 },
      { key: 'GPSLatitudeDecimal', value: '0.000000', offset: 0, length: 12 },
      { key: 'GPSLongitudeDecimal', value: '0.000000', offset: 12, length: 12 },
      { key: 'GPSLatitude', value: '37,46,30', offset: 24, length: 12 },
      { key: 'GPSLongitude', value: '122,25,0', offset: 36, length: 12 },
    ]);
    expect(f[0]?.severity).toBe('HIGH');
    expect(f[0]?.preview).toContain('37.775000');
  });
  it('lowercase hemisphere ref still signs the coordinate', () => {
    const f = classifyTags([
      { key: 'GPSLatitude', value: '37,46,30', offset: 0, length: 12 },
      { key: 'GPSLatitudeRef', value: 's', offset: 12, length: 12 },
      { key: 'GPSLongitude', value: '122,25,0', offset: 24, length: 12 },
      { key: 'GPSLongitudeRef', value: 'w', offset: 36, length: 12 },
    ]);
    expect(f[0]?.preview).toContain('-37.775000');
  });
  it('GPS IFD with implausible count is reported, not clean', () => {
    const buf = new Uint8Array(200);
    const dv = new DataView(buf.buffer);
    buf.set(enc('II')); dv.setUint16(2, 42, true); dv.setUint32(4, 8, true);
    dv.setUint16(8, 1, true); dv.setUint16(10, 0x8825, true);
    dv.setUint16(12, 4, true); dv.setUint32(14, 1, true);
    dv.setUint32(18, 26, true); dv.setUint32(22, 0, true);
    dv.setUint16(26, 4097, true);
    const r = parseExif(buf, 0);
    expect(r.tags.map((t) => t.key)).toContain('UnknownExifIFD');
  });
  it('UTF-16 XMP packet GPS is extracted', () => {
    const xml = '<rdf:Description exif:GPSLatitude="37,46.500N" exif:GPSLongitude="122,25.167W"/>';
    const u16 = new Uint8Array(xml.length * 2 + 2);
    u16[0] = 0xff; u16[1] = 0xfe;
    for (let i = 0; i < xml.length; i++) u16[2 + i * 2] = xml.charCodeAt(i);
    const tags = xmpTags(u16, 0, u16.length);
    expect(tags.map((t) => t.key)).toContain('XMPGPSLatitude');
  });
});

describe('jpeg / webp / gif carriers', () => {
  it('TEM markers are reported and dropped', () => {
    const clean = sanitizeLossless(syntheticJpeg());
    if (!clean.ok) throw new Error(clean.error.message);
    const tem = concat([clean.value.bytes.subarray(0, 2),
      new Uint8Array([0xff, 0x01, 0xff, 0x01, 0xff, 0x01]),
      clean.value.bytes.subarray(2)]);
    expect(keysOf(tem)).toContain('UnknownMarkerTEM');
    const s = sanitizeLossless(tem);
    expect(s.ok && latin1(s.value.bytes)).not.toContain('\xff\x01');
  });
  it('second image chunk (VP8 after VP8L) is a carrier, dropped', () => {
    const clean = sanitizeLossless(syntheticWebp());
    if (!clean.ok) throw new Error(clean.error.message);
    const vp8 = riffChunk('VP8 ', concat([
      new Uint8Array([0, 0, 0, 0x9d, 0x01, 0x2a, 1, 0, 1, 0]),
      enc('SECRET-SECOND-IMAGE')]));
    const file = new Uint8Array(concat([clean.value.bytes, vp8]));
    new DataView(file.buffer).setUint32(4, file.length - 8, true);
    expect(keysOf(file)).toContain('DuplicateChunkVP8');
    const s = sanitizeLossless(file);
    expect(s.ok && latin1(s.value.bytes)).not.toContain('SECRET-SECOND-IMAGE');
  });
  it('ANMF with no image sub-chunk + reserved flags: reported, frame dropped', () => {
    const vp8x = new Uint8Array(10); vp8x[0] = 0x02;
    const hdr = new Uint8Array(16); hdr[15] = 0xfc;
    const file = webpFile([riffChunk('VP8X', vp8x),
      riffChunk('ANIM', new Uint8Array(6)), riffChunk('ANMF', hdr)]);
    const keys = keysOf(file);
    expect(keys).toContain('UnknownChunkANMF');
    expect(keys).toContain('ReservedBytesANMF');
    const s = sanitizeLossless(file);
    // No image left at all: scrub must refuse, not emit an empty shell.
    expect(s.ok).toBe(false);
  });
  it('short VP8X is padded canonical by scrub', () => {
    const vp8l = riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]));
    const file = webpFile([riffChunk('VP8X', new Uint8Array([0x20, 1, 2, 3])), vp8l]);
    const s = sanitizeLossless(file);
    if (!s.ok) throw new Error(s.error.message);
    expect(keysOf(s.value.bytes)).not.toContain('UnknownChunkVP8X');
  });
  it('RIFF size past EOF is a finding, not warning-only', () => {
    const clean = sanitizeLossless(syntheticWebp());
    if (!clean.ok) throw new Error(clean.error.message);
    const file = new Uint8Array(clean.value.bytes);
    new DataView(file.buffer).setUint32(4, 0xffffff, true);
    expect(keysOf(file)).toContain('RiffSizeMismatch');
  });
  it('GIF reserved bits + aspect byte reported and cleared', () => {
    const clean = sanitizeLossless(syntheticGif());
    if (!clean.ok) throw new Error(clean.error.message);
    const gif = new Uint8Array(clean.value.bytes);
    gif[12] = 0x53; // aspect ratio stash byte
    const gceAt = latin1(gif).indexOf('\x21\xf9');
    gif[gceAt + 3] = 0xe0; // GCE reserved bits
    expect(keysOf(gif)).toContain('ReservedBytesGif');
    const s = sanitizeLossless(gif);
    if (!s.ok) throw new Error(s.error.message);
    expect(s.value.bytes[12]).toBe(0);
    expect(keysOf(s.value.bytes)).toEqual([]);
  });
});

describe('png inflate budget + IDAT tail', () => {
  const ihdr = (): Uint8Array => {
    const d = new Uint8Array(13); const dv = new DataView(d.buffer);
    dv.setUint32(0, 1, false); dv.setUint32(4, 1, false); d[8] = 8; d[9] = 2;
    return pngChunk('IHDR', d);
  };
  const idatData = new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1]);
  it('zTXt flood stays fast (budget + single inflate)', () => {
    const comp = deflateSync(new Uint8Array(2 * 1024 * 1024));
    const chunk = pngChunk('zTXt', concat([enc('Comment\0'), new Uint8Array([0]), comp]));
    const file = concat([PNG_SIG, ihdr(),
      ...Array.from({ length: 60 }, () => chunk),
      pngChunk('IDAT', idatData), pngChunk('IEND', new Uint8Array(0))]);
    const t0 = performance.now();
    const p = parseMedia(file);
    const ms = performance.now() - t0;
    expect(p.ok).toBe(true);
    // Was ~8 s for this shape before the budget; generous bound.
    expect(ms).toBeLessThan(3000);
    if (p.ok) expect(p.value.warnings.join(' ')).toMatch(/budget/);
  });
  it('bytes after the IDAT zlib stream are reported and trimmed', () => {
    const file = concat([PNG_SIG, ihdr(),
      pngChunk('IDAT', concat([idatData, enc('SECRET-IDAT-TAIL')])),
      pngChunk('IEND', new Uint8Array(0))]);
    expect(keysOf(file)).toContain('UnknownChunkIDAT');
    const s = sanitizeLossless(file);
    if (!s.ok) throw new Error(s.error.message);
    expect(latin1(s.value.bytes)).not.toContain('SECRET-IDAT-TAIL');
    expect(keysOf(s.value.bytes)).toEqual([]);
  });
  it('short IHDR padded canonical by scrub', () => {
    const d = new Uint8Array(8); const dv = new DataView(d.buffer);
    dv.setUint32(0, 1, false); dv.setUint32(4, 1, false);
    const file = concat([PNG_SIG, pngChunk('IHDR', d),
      pngChunk('IDAT', idatData), pngChunk('IEND', new Uint8Array(0))]);
    const s = sanitizeLossless(file);
    if (!s.ok) throw new Error(s.error.message);
    expect(keysOf(s.value.bytes)).not.toContain('UnknownChunkIHDR');
  });
});

describe('heic scrub safety', () => {
  it('broken iloc: scrub does not zero the image in mdat', () => {
    const heic = new Uint8Array(syntheticHeic());
    const p = parseMedia(heic);
    if (!p.ok) throw new Error(p.error.message);
    const iloc = p.value.segments.find((x) => x.kind === 'iloc')!;
    heic[iloc.offset + 8 + 4] = 0x18; // offset_size=1: unparseable
    const s = sanitizeLossless(heic);
    if (!s.ok) throw new Error(s.error.message);
    expect(latin1(s.value.bytes)).toContain('FAKE-HEVC-IMAGE-BYTES');
    expect(s.value.warnings.join(' ')).toMatch(/iloc/);
  });
  it('fake trun does not launder an mdat gap', () => {
    const h0 = syntheticHeic();
    const p0 = parseMedia(h0);
    if (!p0.ok) throw new Error(p0.error.message);
    const mdat = p0.value.segments.find((x) => x.kind === 'mdat')!;
    const gap = enc('SECRET-MDAT-GAP');
    const bytes = new Uint8Array(concat([
      h0.subarray(0, mdat.offset + mdat.length), gap,
      h0.subarray(mdat.offset + mdat.length),
    ]));
    new DataView(bytes.buffer).setUint32(mdat.offset, mdat.length + gap.length, false);
    const trun = fullBox('trun', u32be(1));
    const file = concat([bytes.subarray(0, bytes.length - 'TRAILING-FAKE'.length),
      box('moof', box('traf', trun))]);
    expect(keysOf(file)).toContain('UnprovenMdatBytes');
  });
  it('irot reserved bits reported and cleared, rotation kept', () => {
    const heic = new Uint8Array(syntheticHeic());
    const p = parseMedia(heic);
    if (!p.ok) throw new Error(p.error.message);
    const irot = p.value.segments.find((x) => x.kind === 'irot')!;
    heic[irot.offset + 8] = 0xfc | 0x03;
    expect(keysOf(heic)).toContain('ReservedBytesBox');
    const s = sanitizeLossless(heic);
    if (!s.ok) throw new Error(s.error.message);
    expect(s.value.bytes[irot.offset + 8]).toBe(0x03);
  });
  it('multi-extent Exif item still yields GPS', () => {
    const exifItem = concat([u32be(0), buildTiffExif()]);
    const imageItem = enc('FAKE-HEVC-IMAGE-BYTES');
    const infe = (id: number, type: string, extra: Uint8Array): Uint8Array =>
      concat([new Uint8Array([2, 0, 0, 0]), u16be(id), u16be(0), enc(type), extra]);
    const iinf = fullBox('iinf', concat([u16be(2),
      box('infe', infe(1, 'hvc1', enc('image\0'))),
      box('infe', infe(2, 'Exif', enc('exif\0')))]));
    // iloc v0, exif split into two extents (offsets patched below)
    const half = Math.floor(exifItem.byteLength / 2);
    const iloc = fullBox('iloc', concat([
      new Uint8Array([0x44, 0x00]), u16be(2),
      u16be(1), u16be(0), u16be(1), u32be(0), u32be(imageItem.byteLength),
      u16be(2), u16be(0), u16be(2),
      u32be(0), u32be(half), u32be(0), u32be(exifItem.byteLength - half),
    ]));
    const ispe = fullBox('ispe', concat([u32be(4032), u32be(3024)]));
    const meta = fullBox('meta', concat([iinf, iloc, box('iprp', box('ipco', ispe))]));
    const ftyp = box('ftyp', concat([enc('heic'), u32be(0), enc('heic'), enc('mif1')]));
    const mdat = box('mdat', concat([imageItem, exifItem]));
    const file = new Uint8Array(concat([ftyp, meta, mdat]));
    const dv = new DataView(file.buffer);
    const mdatPayload = ftyp.byteLength + meta.byteLength + 8;
    const ilocAt = latin1(file).indexOf('iloc') - 4;
    const itemsStart = ilocAt + 8 + 4 + 2 + 2;
    dv.setUint32(itemsStart + 6, mdatPayload, false);
    dv.setUint32(itemsStart + 14 + 6, mdatPayload + imageItem.byteLength, false);
    dv.setUint32(itemsStart + 14 + 14, mdatPayload + imageItem.byteLength + half, false);
    const p = parseMedia(file);
    if (!p.ok) throw new Error(p.error.message);
    const gps = p.value.findings.find((f) => f.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
  });
});

describe('tiff rendering-shape stash', () => {
  const long = (n: number): Uint8Array => {
    const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, n, true); return o;
  };
  const shorts = (ns: number[]): Uint8Array => {
    const o = new Uint8Array(ns.length * 2);
    const d = new DataView(o.buffer);
    ns.forEach((n, k) => d.setUint16(k * 2, n, true));
    return o;
  };
  const base = [
    { tag: 257, type: 4, value: long(2) },
    { tag: 258, type: 3, value: shorts([8, 8, 8]) },
    { tag: 259, type: 3, value: shorts([1]) },
    { tag: 262, type: 3, value: shorts([2]) },
    { tag: 277, type: 3, value: shorts([3]) },
  ];
  it('ImageWidth as ASCII stash reported and dropped', () => {
    const t = assembleTiff([{ strips: [new Uint8Array(12)], entries: [
      { tag: 256, type: 2, value: enc('SECRET-WIDTH-STASH-0123456789\0') },
      ...base,
    ] }]);
    expect(keysOf(t)).toContain('UnknownTiffTag0x100');
    const s = sanitizeLossless(t);
    // Width tag dropped: rebuild may refuse (no dimensions) or emit
    // without the stash; either way the secret must not survive.
    if (s.ok) expect(latin1(s.value.bytes)).not.toContain('SECRET-WIDTH');
  });
  it('oversized BitsPerSample reported and dropped', () => {
    const t = assembleTiff([{ strips: [new Uint8Array(12)], entries: [
      { tag: 256, type: 4, value: long(2) },
      { tag: 258, type: 3, value: concat([shorts([8, 8, 8]),
        enc('SECRET-BPS-STASH'.repeat(20))]) },
      ...base.slice(1),
    ] }]);
    expect(keysOf(t)).toContain('UnknownTiffTag0x102');
    const s = sanitizeLossless(t);
    if (s.ok) expect(latin1(s.value.bytes)).not.toContain('SECRET-BPS');
  });
  it('strip extent overlapping Artist value: rebuild refuses', () => {
    const t = assembleTiff([{ strips: [new Uint8Array(12)], entries: [
      { tag: 256, type: 4, value: long(2) }, ...base,
      { tag: 315, type: 2, value: enc('SECRET-ARTIST-OVERLAP\0') },
    ] }]);
    const p = parseMedia(t);
    if (!p.ok) throw new Error(p.error.message);
    const artist = p.value.segments.find((x) => x.kind === 'Artist')!;
    const strip = p.value.segments.find((x) => x.kind === 'STRIP')!;
    const dv = new DataView(t.buffer, t.byteOffset, t.byteLength);
    for (let i = 8; i + 4 <= t.byteLength; i++) {
      if (dv.getUint32(i, true) === strip.offset) {
        dv.setUint32(i, artist.offset, true);
        break;
      }
    }
    expect(sanitizeLossless(t).ok).toBe(false);
  });
});

describe('parser hang regression', () => {
  it('TIFF StripByteCounts with unknown type does not wedge coverage', () => {
    // Found by mutation fuzzing: type 96 -> readNums produced
    // undefined -> NaN coverage interval -> infinite sweep loop.
    const t = new Uint8Array(syntheticTiff());
    t[144] = 96; // StripByteCounts entry type byte
    const p = parseMedia(t);
    expect(p.ok).toBe(true);
  });
});

describe('icc / jumbf structure', () => {
  it('ICC with nonzero uncovered gap is not a profile', () => {
    const icc = buildIccProfile();
    expect(isIccProfile(icc)).toBe(true);
    // Grow by 16 bytes of stash before the tag data, fix size+offset.
    const dv0 = new DataView(icc.buffer, icc.byteOffset, icc.byteLength);
    const tagOff = dv0.getUint32(132 + 4, false);
    const grown = new Uint8Array(icc.byteLength + 16);
    grown.set(icc.subarray(0, tagOff));
    grown.set(enc('SECRET-ICC-GAP!!'), tagOff);
    grown.set(icc.subarray(tagOff), tagOff + 16);
    const dv = new DataView(grown.buffer);
    dv.setUint32(0, grown.byteLength, false);
    dv.setUint32(132 + 4, tagOff + 16, false);
    expect(isIccProfile(grown)).toBe(false);
  });
  it('JUMBF manifest with a free sibling box is not provenance', () => {
    const manifest = buildJumbfManifest();
    expect(isJumbfManifest(manifest)).toBe(true);
    expect(isJumbfManifest(concat([manifest, box('free', enc('SECRET-SIBLING'))])))
      .toBe(false);
  });
});

describe('cli + report safety', () => {
  it('missing --max-score value is an error, not 0', () => {
    expect(parseArgs(['x.jpg', '--max-score']).ok).toBe(false);
    expect(parseArgs(['x.jpg', '--max-score=']).ok).toBe(false);
    expect(parseArgs(['x.jpg', '--out-dir', '--json']).ok).toBe(false);
  });
  it('oversized file rejected by size before reading', async () => {
    let read = false;
    const deps: CliDeps = {
      readFile: async () => { read = true; return syntheticJpeg(); },
      fileSize: async () => 60 * 1024 * 1024,
      writeFile: async () => {},
      ensureDir: async () => {},
      isDirectory: async () => false,
      listFiles: async () => [],
      stdout: () => {}, stderr: () => {},
    };
    expect(await runCli(['big.jpg'], deps)).toBe(2);
    expect(read).toBe(false);
  });
  it('terminal escapes in filenames are neutralised', async () => {
    let out = '';
    const deps: CliDeps = {
      readFile: async () => syntheticJpeg(),
      writeFile: async () => {},
      ensureDir: async () => {},
      isDirectory: async () => false,
      listFiles: async () => [],
      stdout: (t) => { out += t; }, stderr: () => {},
    };
    await runCli(['evil\x1b[31m\nFAKE-OK.jpg'], deps);
    expect(out).not.toContain('\x1b');
    expect(out).not.toContain('\nFAKE-OK');
  });
  it('collectImageFiles stops at the cap', async () => {
    const entries = Array.from({ length: 5000 }, (_, i) => ({
      name: `f${i}.jpg`,
      isDirectory: () => false, isFile: () => true, isSymbolicLink: () => false,
    }));
    const files = await collectImageFiles('root', {
      readdir: async () => entries,
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
      realpath: async (p: string) => p,
    });
    expect(files.length).toBeLessThanOrEqual(1001);
  });
  it('escHtml strips bidi overrides', () => {
    expect(escHtml('a\u202egnp.exe')).not.toContain('\u202e');
    expect(escHtml('<b>')).toBe('&lt;b&gt;');
  });
  it('sw.js only caches ok HTML navigations as the shell', () => {
    const sw = readFileSync(new URL('../../public/sw.js', import.meta.url), 'utf8');
    expect(sw).toContain("res.ok && type.includes('text/html')");
    expect(sw).toContain('metaxray-shell-v2');
  });
});
