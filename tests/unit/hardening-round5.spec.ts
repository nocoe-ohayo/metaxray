import { describe, it, expect } from 'vitest';
import { parseMedia } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import {
  syntheticJpeg, syntheticPng, syntheticWebp, syntheticGif,
  syntheticHeic, assembleTiff,
} from '../../src/fixtures/synthetic.js';

// round 5: 又一轮真问题。每个都是先复现（audit 0 分 / scrub 留私货 /
// scrub 报 ok 却给空壳）才修的。
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const keysOf = (b: Uint8Array): string[] => {
  const p = parseMedia(b);
  return p.ok ? p.value.findings.map((f) => f.key) : [`ERR:${p.error.code}`];
};
const clean = (b: Uint8Array): Uint8Array => {
  const s = sanitizeLossless(b);
  if (!s.ok) throw new Error(s.error.message);
  return s.value.bytes;
};
const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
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
const box = (type: string, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + payload.byteLength);
  new DataView(out.buffer).setUint32(0, out.byteLength, false);
  out.set(enc(type), 4);
  out.set(payload, 8);
  return out;
};

describe('jpeg fill / duplicate headers', () => {
  it('fill bytes inside scan data are reported and collapsed', () => {
    const cj = clean(syntheticJpeg());
    const filled = concat([cj.subarray(0, cj.length - 2),
      new Uint8Array([0xff, 0xff, 0xff, 0xff, 0xff]),
      cj.subarray(cj.length - 2)]);
    expect(keysOf(filled)).toContain('FillBytesJPEG');
    const s = sanitizeLossless(filled);
    if (!s.ok) throw new Error(s.error.message);
    expect(s.value.bytes).toEqual(cj);
    expect(keysOf(s.value.bytes)).toEqual([]);
  });
  it('duplicate canonical APP0 / SOF are carriers, dropped', () => {
    const cj = clean(syntheticJpeg());
    const app0 = cj.subarray(2, 20);
    const dupApp0 = concat([cj.subarray(0, 2), app0, app0, app0, cj.subarray(2)]);
    expect(keysOf(dupApp0)).toContain('DuplicateChunkAPP0');
    expect(clean(dupApp0)).toEqual(cj);
    const sof = cj.subarray(20, 33);
    const dupSof = concat([cj.subarray(0, 20), sof, sof, cj.subarray(33)]);
    expect(keysOf(dupSof)).toContain('DuplicateChunkSOF');
    expect(clean(dupSof)).toEqual(cj);
  });
  it('JFIF density is DPI metadata: reported LOW, rewritten 1x1', () => {
    const cj = new Uint8Array(clean(syntheticJpeg()));
    cj[11] = 1; cj[12] = 0; cj[13] = 72; cj[14] = 0; cj[15] = 72;
    const p = parseMedia(cj);
    expect(p.ok && p.value.findings.map((f) => `${f.key}:${f.severity}`))
      .toContain('JFIFDensity:LOW');
    expect(keysOf(clean(cj))).toEqual([]);
  });
  it('SOF precision decoders reject is reported, scrub refuses husk', () => {
    const cj = new Uint8Array(clean(syntheticJpeg()));
    cj[24] = 3; // SOF precision byte
    expect(keysOf(cj)).toContain('UnknownMarkerSOF');
    expect(sanitizeLossless(cj).ok).toBe(false);
  });
  it('XMP CDATA GPS is extracted as HIGH', () => {
    const xmp = '<x:xmpmeta><rdf:RDF><rdf:Description>'
      + '<exif:GPSLatitude><![CDATA[37,46.500N]]></exif:GPSLatitude>'
      + '<exif:GPSLongitude><![CDATA[122,25.167W]]></exif:GPSLongitude>'
      + '</rdf:Description></rdf:RDF></x:xmpmeta>';
    const payload = concat([enc('http://ns.adobe.com/xap/1.0/\0'), enc(xmp)]);
    const app1 = new Uint8Array(4 + payload.length);
    app1[0] = 0xff; app1[1] = 0xe1;
    new DataView(app1.buffer).setUint16(2, payload.length + 2, false);
    app1.set(payload, 4);
    const cj = clean(syntheticJpeg());
    const file = concat([cj.subarray(0, 2), app1, cj.subarray(2)]);
    const p = parseMedia(file);
    expect(p.ok && p.value.findings.some(
      (f) => f.key === 'GPSCoordinates' && f.severity === 'HIGH')).toBe(true);
  });
});

describe('png ihdr / apng orphans', () => {
  const idatData = new Uint8Array(
    [0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1]);
  const ihdr = (bd: number, ct: number, comp = 0, filt = 0, inter = 0) => {
    const d = new Uint8Array(13); const dv = new DataView(d.buffer);
    dv.setUint32(0, 1, false); dv.setUint32(4, 1, false);
    d[8] = bd; d[9] = ct; d[10] = comp; d[11] = filt; d[12] = inter;
    return pngChunk('IHDR', d);
  };
  it('invalid colour type: IDAT tail stash no longer audits clean', () => {
    const file = concat([PNG_SIG, ihdr(8, 1),
      pngChunk('IDAT', concat([idatData, enc('SECRET-IDAT-TAIL')])),
      pngChunk('IEND', new Uint8Array(0))]);
    expect(keysOf(file)).toContain('UnknownChunkIHDR');
    // No safe rewrite for a bogus colour type: scrub refuses
    // instead of emitting a PNG no decoder opens.
    expect(sanitizeLossless(file).ok).toBe(false);
  });
  it('compression/filter/interlace bytes rewritten canonical', () => {
    for (const bad of [ihdr(8, 2, 1), ihdr(8, 2, 0, 1), ihdr(8, 2, 0, 0, 2)]) {
      const file = concat([PNG_SIG, bad,
        pngChunk('IDAT', idatData), pngChunk('IEND', new Uint8Array(0))]);
      expect(keysOf(file)).toContain('UnknownChunkIHDR');
      expect(keysOf(clean(file))).toEqual([]);
    }
  });
  it('fdAT without acTL is an unused carrier, dropped', () => {
    const cp = clean(syntheticPng());
    const idatAt = latin1(cp).indexOf('IDAT') - 4;
    const file = concat([cp.subarray(0, cp.length - 12),
      pngChunk('fdAT', concat([new Uint8Array([0, 0, 0, 1]),
        enc('SECRET-FDAT')])),
      pngChunk('IEND', new Uint8Array(0))]);
    void idatAt;
    expect(keysOf(file)).toContain('AncillaryChunkfdAT');
    expect(latin1(clean(file))).not.toContain('SECRET-FDAT');
  });
  it('acTL frame count mismatch reported, count rewritten', () => {
    const cp = clean(syntheticPng());
    const actl = new Uint8Array(8);
    new DataView(actl.buffer).setUint32(0, 99, false); // frames
    const fctl = new Uint8Array(26);
    const dv = new DataView(fctl.buffer);
    dv.setUint32(4, 1, false); dv.setUint32(8, 1, false); // w/h
    const file = concat([cp.subarray(0, 33), pngChunk('acTL', actl),
      pngChunk('fcTL', fctl), cp.subarray(33)]);
    expect(keysOf(file)).toContain('AncillaryChunkacTL');
    expect(keysOf(clean(file))).not.toContain('AncillaryChunkacTL');
  });
  it('PNG with IHDR chunk type overwritten: scrub refuses husk', () => {
    const cp = new Uint8Array(clean(syntheticPng()));
    cp.set(enc('SECR'), 12); // IHDR type gone
    expect(keysOf(cp)).toContain('MissingImageData');
    expect(sanitizeLossless(cp).ok).toBe(false);
  });
});

describe('webp orphan alpha / anim / flags', () => {
  it('ALPH next to VP8L is a carrier, dropped', () => {
    const cw = clean(syntheticWebp());
    const file = new Uint8Array(concat([cw,
      riffChunk('ALPH', enc('SECRET-ALPHA-DATA!'))]));
    new DataView(file.buffer).setUint32(4, file.length - 8, true);
    expect(keysOf(file)).toContain('UnknownChunkALPH');
    expect(latin1(clean(file))).not.toContain('SECRET-ALPHA');
  });
  it('ANMF/ALPH next to a VP8L frame is a carrier, dropped', () => {
    const vp8x = new Uint8Array(10); vp8x[0] = 0x12;
    const anmf = riffChunk('ANMF', concat([new Uint8Array(16),
      riffChunk('ALPH', enc('SECRET-ALPH')),
      riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]))]));
    const file = webpFile([riffChunk('VP8X', vp8x),
      riffChunk('ANIM', new Uint8Array(6)), anmf]);
    expect(keysOf(file)).toContain('UnknownChunkALPH');
    expect(latin1(clean(file))).not.toContain('SECRET-ALPH');
  });
  it('VP8X alpha flag with no ALPH chunk reported, flag cleared', () => {
    const vp8x = new Uint8Array(10); vp8x[0] = 0x10;
    const file = webpFile([riffChunk('VP8X', vp8x),
      riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]))]);
    expect(keysOf(file)).toContain('ReservedBytesVP8X');
    expect(keysOf(clean(file))).toEqual([]);
  });
  it('ANIM with no frames reported', () => {
    const file = webpFile([riffChunk('ANIM', enc('SECRET')),
      riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]))]);
    expect(keysOf(file)).toContain('UnknownChunkANIM');
    expect(latin1(clean(file))).not.toContain('SECRET');
  });
  it('VP8 with bad magic: scrub refuses husk, secret not kept', () => {
    const file = webpFile([riffChunk('VP8 ',
      concat([new Uint8Array(10), enc('SECRET')]))]);
    expect(keysOf(file)).toContain('MissingImageData');
    expect(sanitizeLossless(file).ok).toBe(false);
  });
});

describe('gif duplicate gce / bad frames', () => {
  it('stacked GCEs: only the last applies, the rest are stash', () => {
    const cg = clean(syntheticGif());
    const gce = new Uint8Array([0x21, 0xf9, 4, 0, 0x53, 0x45, 0, 0]);
    const file = concat([cg.subarray(0, 19), gce, gce, cg.subarray(19)]);
    expect(keysOf(file)).toContain('UnknownExtension');
    const out = clean(file);
    expect(keysOf(out)).toEqual([]);
    // delay bytes of the unused GCEs are gone
    expect(latin1(out)).not.toContain('SE');
  });
  it('zero-size frame and bad LZW code size are not image data', () => {
    const cg = clean(syntheticGif());
    const imgAt = cg.indexOf(0x2c);
    const zero = new Uint8Array(cg);
    zero[imgAt + 5] = 0; zero[imgAt + 7] = 0;
    expect(keysOf(zero)).toContain('MissingImageData');
    expect(sanitizeLossless(zero).ok).toBe(false);
    const badCode = new Uint8Array(cg);
    badCode[imgAt + 10] = 200;
    expect(keysOf(badCode)).toContain('ReservedBytesGif');
    expect(sanitizeLossless(badCode).ok).toBe(false);
  });
});

describe('heic auxc / tiff jpeg strip', () => {
  it('auxC aux_type that is not a URN is reported and zeroed', () => {
    const heic = syntheticHeic();
    const mdatAt = latin1(heic).indexOf('mdat') - 4;
    const auxc = box('auxC',
      concat([new Uint8Array(4), enc('SECRET-AUX-TYPE\0')]));
    // Insert after mdat (before the trailing junk), so iloc
    // offsets stay valid and only the auxC box is under test.
    void mdatAt;
    const cut = heic.byteLength - 'TRAILING-FAKE'.length;
    const file = concat([heic.subarray(0, cut), auxc, heic.subarray(cut)]);
    expect(keysOf(file)).toContain('UnknownBoxauxC');
    const s = sanitizeLossless(file);
    if (!s.ok) throw new Error(s.error.message);
    expect(latin1(s.value.bytes)).not.toContain('SECRET-AUX');
  });
  it('JPEG strip in TIFF: APP segments reported and zeroed', () => {
    const cj = clean(syntheticJpeg());
    const payload = enc('Exif\0\0SECRET-IN-TIFF-STRIP');
    const app1 = new Uint8Array(4 + payload.length);
    app1[0] = 0xff; app1[1] = 0xe1;
    new DataView(app1.buffer).setUint16(2, payload.length + 2, false);
    app1.set(payload, 4);
    const strip = concat([cj.subarray(0, 2), app1, cj.subarray(2)]);
    const u32 = (v: number) => {
      const o = new Uint8Array(4);
      new DataView(o.buffer).setUint32(0, v, true); return o;
    };
    const u16 = (v: number) => {
      const o = new Uint8Array(2);
      new DataView(o.buffer).setUint16(0, v, true); return o;
    };
    const tiff = assembleTiff([{ strips: [strip], entries: [
      { tag: 256, type: 4, value: u32(1) },
      { tag: 257, type: 4, value: u32(1) },
      { tag: 258, type: 3, value: u16(8) },
      { tag: 259, type: 3, value: u16(7) }, // JPEG compression
      { tag: 262, type: 3, value: u16(6) },
      { tag: 277, type: 3, value: u16(3) },
      { tag: 278, type: 4, value: u32(1) },
      { tag: 284, type: 3, value: u16(1) },
    ] }]);
    expect(keysOf(tiff).length).toBeGreaterThan(0);
    const out = clean(tiff);
    expect(latin1(out)).not.toContain('SECRET-IN-TIFF-STRIP');
    expect(keysOf(out)).toEqual([]);
  });
});

describe('scrub retained findings are not silent', () => {
  it('IDAT/IHDR size mismatch survives scrub with a warning', () => {
    const cp = new Uint8Array(clean(syntheticPng()));
    // IHDR height 1 -> 2 (fix CRC): IDAT now decodes short.
    cp[23] = 2;
    new DataView(cp.buffer).setUint32(29, crc32(cp.subarray(12, 29)), false);
    const s = sanitizeLossless(cp);
    if (!s.ok) throw new Error(s.error.message);
    expect(s.value.warnings.join(' ')).toMatch(/still has .*finding/);
  });
});
