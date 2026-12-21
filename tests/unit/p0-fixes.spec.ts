import { describe, expect, it } from 'vitest';
import { audit, parseMedia } from '../../src/audit/index.js';
import { classifyTags, residualScore } from '../../src/audit/classifier.js';
import { parseExif } from '../../src/audit/exif.js';
import { parseXmpCoordinate } from '../../src/audit/xmp.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { processBatch } from '../../src/batch/batch.js';
import { renderShareCardSvg, renderBatchShareCardSvg, clampScore } from '../../src/report/card.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import { VP8X_FLAG } from '../../src/audit/formats/webp.js';
import { buildTiffExif, syntheticJpeg, syntheticPng, syntheticHeic } from '../../src/fixtures/synthetic.js';
import type { Tag } from '../../src/types.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const tag = (key: string, value: string): Tag => ({ key, value, offset: 0, length: 12 });
const gpsFindings = (tags: Tag[]) => classifyTags(tags).filter((f) => f.ruleId === 'META-GPS-001');

const jpegSeg = (marker: number, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff; out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
};
/** JPEG whose only metadata is one XMP packet with the given body. */
const jpegWithXmp = (body: string): Uint8Array => concat([
  new Uint8Array([0xff, 0xd8]),
  jpegSeg(0xe1, enc(`http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:RDF><rdf:Description ${body}/></rdf:RDF></x:xmpmeta>`)),
  jpegSeg(0xc0, new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0])),
  jpegSeg(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])),
  new Uint8Array([0x00, 0x3f, 0xff, 0xd9]),
]);

describe('P0-1: empty/zero GPS is not HIGH', () => {
  it('zeroed EXIF coordinates fold into one LOW finding', () => {
    const tiff = buildTiffExif();
    tiff.fill(0, tiff.byteLength - 48); // zero lat+lon rationals
    const { tags } = parseExif(tiff, 0);
    const gps = gpsFindings(tags);
    expect(gps).toHaveLength(1);
    expect(gps[0]!.severity).toBe('LOW');
    expect(gps[0]!.preview).toContain('empty/zero');
    expect(classifyTags(tags).some((f) => f.ruleId === 'META-GPS-001' && f.severity === 'HIGH')).toBe(false);
  });

  it('GPS structure with no coordinate fields at all is LOW', () => {
    const gps = gpsFindings([tag('GPSIFD', '62'), tag('GPSVersionID', '2,3,0,0'),
      tag('GPSLatitudeRef', 'N'), tag('GPSLongitudeRef', 'E')]);
    expect(gps).toHaveLength(1);
    expect(gps[0]!.severity).toBe('LOW');
  });

  it('empty-string coordinates are LOW; altitude/timestamp-only GPS is MEDIUM', () => {
    expect(gpsFindings([tag('GPSLatitude', ''), tag('GPSLongitude', '')])[0]!.severity).toBe('LOW');
    const alt = gpsFindings([tag('GPSLatitude', '0,0,0'), tag('GPSLongitude', '0,0,0'),
      tag('GPSAltitude', '512.5'), tag('GPSDateStamp', '2026:12:21')]);
    expect(alt).toHaveLength(1);
    expect(alt[0]!.severity).toBe('MEDIUM');
    expect(alt[0]!.preview).toContain('GPSAltitude=512.5');
  });

  it('a real component beside a zero one is still a position (HIGH)', () => {
    const gps = gpsFindings([tag('GPSLatitudeDecimal', '37.775000'),
      tag('GPSLongitudeDecimal', '0.000000')]);
    expect(gps[0]!.severity).toBe('HIGH');
    expect(gps[0]!.preview).toContain('37.775000, 0.000000');
  });

  it('an unparseable coordinate claim cannot be proven empty (HIGH)', () => {
    expect(gpsFindings([tag('GPSPosition', 'near the fake home')])[0]!.severity).toBe('HIGH');
  });
});

describe('P0-2: camera owner name is HIGH with a human tag name', () => {
  it('EXIF 0xa430 parses as CameraOwnerName, not IFD00xa430', () => {
    // TIFF: IFD0(ExifIFD ptr) + ExifIFD(0xa430 ASCII "Fake Owner").
    const buf = new Uint8Array(8 + 18 + 18 + 16);
    const dv = new DataView(buf.buffer);
    buf.set(enc('II')); dv.setUint16(2, 42, true); dv.setUint32(4, 8, true);
    const entry = (base: number, tagId: number, type: number, count: number, value: number): void => {
      dv.setUint16(base + 2, tagId, true); dv.setUint16(base + 4, type, true);
      dv.setUint32(base + 6, count, true); dv.setUint32(base + 10, value, true);
    };
    dv.setUint16(8, 1, true); entry(8, 0x8769, 4, 1, 26); dv.setUint32(22, 0, true);
    dv.setUint16(26, 1, true); entry(26, 0xa430, 2, 11, 44); dv.setUint32(40, 0, true);
    buf.set(enc('Fake Owner\0'), 44);
    const { tags } = parseExif(buf, 0);
    expect(tags.map((t) => t.key)).toContain('CameraOwnerName');
    expect(tags.map((t) => t.key).join()).not.toContain('0xa430');
    const f = classifyTags(tags).find((x) => x.key === 'CameraOwnerName')!;
    expect(f.ruleId).toBe('META-ID-002');
    expect(f.severity).toBe('HIGH');
    expect(f.preview).toContain('Fake Owner');
  });

  it('Author/XPAuthor identity tags are HIGH, not free-text MEDIUM', () => {
    const findings = classifyTags([tag('Author', 'Fake Person'), tag('XPAuthor', 'Fake Person')]);
    expect(findings.every((f) => f.ruleId === 'META-ID-002' && f.severity === 'HIGH')).toBe(true);
  });

  it('XMP aux:OwnerName surfaces as CameraOwnerName HIGH', async () => {
    const r = await audit(jpegWithXmp('aux:OwnerName="Fake Owner"'));
    if (!r.ok) throw new Error(r.error.message);
    const f = r.value.findings.find((x) => x.key === 'CameraOwnerName')!;
    expect(f.severity).toBe('HIGH');
    expect(f.preview).toContain('Fake Owner');
  });
});

describe('P0-3: GPS fields aggregate into one finding', () => {
  it('the 7-field EXIF GPS spray is a single HIGH with coordinates', () => {
    const { tags } = parseExif(buildTiffExif(), 0);
    const gps = gpsFindings(tags);
    expect(gps).toHaveLength(1);
    expect(gps[0]!.severity).toBe('HIGH');
    expect(gps[0]!.key).toBe('GPSCoordinates');
    expect(gps[0]!.preview).toContain('37.775000, 122.419444 (EXIF)');
    expect(gps[0]!.preview).toContain('GPS fields aggregated');
    expect(residualScore(gps)).toBe(35); // one HIGH, not seven
  });

  it('EXIF + text-chunk + ©xyz GPS in one file still aggregate to one', async () => {
    for (const bytes of [syntheticJpeg(), syntheticPng(), syntheticHeic()]) {
      const r = await audit(bytes);
      if (!r.ok) throw new Error(r.error.message);
      const gps = r.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
      expect(gps).toHaveLength(1);
      expect(gps[0]!.severity).toBe('HIGH');
      expect(gps[0]!.preview).toContain('37.775');
    }
  });
});

describe('P0-4: share-card scores clamp to 0-100', () => {
  it('clampScore bounds both ends and non-finite input', () => {
    expect(clampScore(-200)).toBe(0);
    expect(clampScore(250)).toBe(100);
    expect(clampScore(42.6)).toBe(43);
    expect(clampScore(Number.NaN)).toBe(0);
  });

  it('batch card never renders a negative cleared score', () => {
    // cleared > highRisk used to compute (1-3)/1 = -200.
    const svg = renderBatchShareCardSvg({
      total: 3, succeeded: 3, failed: 0, totalBytesIn: 300, totalBytesOut: 200,
      findingsBySeverity: { HIGH: 1, MEDIUM: 0, LOW: 0 },
      highRiskFiles: 1, clearedFiles: 3, maxResidualScore: 250,
      totalUnaccountedNonzeroBytes: 0,
    });
    expect(svg).not.toContain('-200');
    expect(svg).not.toContain('250');
    expect(svg).toContain('>0</text>');
    expect(svg).toContain('>100</text>');
  });

  it('single-file card clamps an out-of-range residual score', async () => {
    const r = await audit(syntheticJpeg());
    if (!r.ok) throw new Error(r.error.message);
    const svg = renderShareCardSvg({ ...r.value, residual_score: -5 });
    expect(svg).not.toContain('-5');
    expect(svg).toContain('>0</text>');
  });

  it('batch summary cannot count never-high-risk files as cleared', async () => {
    const dirty = syntheticJpeg();
    const scrubbed = sanitizeLossless(dirty);
    if (!scrubbed.ok) throw new Error(scrubbed.error.message);
    // One high-risk file + two already-clean files: cleared must be
    // 1/1, not 3/1 (which rendered as -200 on the batch card).
    const r = await processBatch([
      { name: 'dirty.jpg', bytes: dirty },
      { name: 'clean1.jpg', bytes: scrubbed.value.bytes },
      { name: 'clean2.jpg', bytes: scrubbed.value.bytes },
    ]);
    expect(r.summary.highRiskFiles).toBe(1);
    expect(r.summary.clearedFiles).toBe(1);
    expect(renderBatchShareCardSvg(r.summary)).not.toContain('-200');
  });
});

describe('P0-5: XMP GPS shows coordinates at EXIF-GPS severity', () => {
  it('parses XMP GPSCoordinate forms', () => {
    expect(parseXmpCoordinate('37,46.500N', 'lat')).toBeCloseTo(37.775, 6);
    expect(parseXmpCoordinate('122,25.167W', 'lon')).toBeCloseTo(-122.41945, 6);
    expect(parseXmpCoordinate('33,51.600S', 'lat')).toBeCloseTo(-33.86, 6);
    expect(parseXmpCoordinate('-122.419', 'lon')).toBeCloseTo(-122.419, 6);
    expect(parseXmpCoordinate('0,0.000N', 'lat')).toBe(0);
    expect(parseXmpCoordinate('999,0.000N', 'lat')).toBeNull();
    expect(parseXmpCoordinate('garbage', 'lat')).toBeNull();
  });

  it('JPEG XMP GPS is HIGH with coordinates, even past the 200-char preview', async () => {
    const pad = `xmp:CreatorTool="${'FakeEditor'.repeat(40)}"`;
    const r = await audit(jpegWithXmp(
      `${pad} exif:GPSLatitude="37,46.500N" exif:GPSLongitude="122,25.167W"`));
    if (!r.ok) throw new Error(r.error.message);
    const gps = r.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
    expect(gps).toHaveLength(1);
    expect(gps[0]!.severity).toBe('HIGH');
    expect(gps[0]!.preview).toContain('37.775000, -122.419450 (XMP)');
    // The packet itself is still reported as XMP.
    expect(r.value.findings.some((f) => f.ruleId === 'META-XMP-005')).toBe(true);
    const lat = r.value.tags.find((t) => t.key === 'XMPGPSLatitude')!;
    expect(lat.value).toContain('37,46.500N');
  });

  it('element-form XMP GPS and zero XMP GPS grade like EXIF', async () => {
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]),
      jpegSeg(0xe1, enc('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:Description>'
        + '<exif:GPSLatitude>37,46.500N</exif:GPSLatitude>'
        + '<exif:GPSLongitude>122,25.167W</exif:GPSLongitude>'
        + '</rdf:Description></x:xmpmeta>')),
      new Uint8Array([0xff, 0xd9]),
    ]);
    const r = parseMedia(bytes);
    if (!r.ok) throw new Error(r.error.message);
    const gps = r.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
    expect(gps).toHaveLength(1);
    expect(gps[0]!.severity).toBe('HIGH');
    expect(gps[0]!.preview).toContain('37.775000');

    const zero = await audit(jpegWithXmp(
      'exif:GPSLatitude="0,0.000N" exif:GPSLongitude="0,0.000E"'));
    if (!zero.ok) throw new Error(zero.error.message);
    const zgps = zero.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
    expect(zgps).toHaveLength(1);
    expect(zgps[0]!.severity).toBe('LOW');
  });

  it('PNG iTXt XMP GPS and WebP XMP GPS are HIGH with coordinates', async () => {
    const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
      const out = new Uint8Array(12 + data.byteLength);
      const dv = new DataView(out.buffer);
      dv.setUint32(0, data.byteLength, false);
      out.set(enc(type), 4); out.set(data, 8);
      dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
      return out;
    };
    const ihdr = new Uint8Array(13);
    new DataView(ihdr.buffer).setUint32(0, 1, false);
    new DataView(ihdr.buffer).setUint32(4, 1, false);
    ihdr[8] = 8; ihdr[9] = 2;
    const xmp = '<x:xmpmeta><rdf:Description exif:GPSLatitude="37,46.500N" '
      + 'exif:GPSLongitude="122,25.167W"/></x:xmpmeta>';
    const png = concat([
      PNG_SIG, pngChunk('IHDR', ihdr),
      pngChunk('iTXt', enc(`XML:com.adobe.xmp\0\0\0\0\0${xmp}`)),
      pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01])),
      pngChunk('IEND', new Uint8Array(0)),
    ]);
    const rp = parseMedia(png);
    if (!rp.ok) throw new Error(rp.error.message);
    const pgps = rp.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
    expect(pgps).toHaveLength(1);
    expect(pgps[0]!.severity).toBe('HIGH');
    expect(pgps[0]!.preview).toContain('37.775000, -122.419450 (XMP)');

    const riffChunk = (type: string, data: Uint8Array): Uint8Array => {
      const pad = data.byteLength % 2;
      const out = new Uint8Array(8 + data.byteLength + pad);
      out.set(enc(type), 0);
      new DataView(out.buffer).setUint32(4, data.byteLength, true);
      out.set(data, 8);
      return out;
    };
    const vp8x = new Uint8Array(10);
    vp8x[0] = VP8X_FLAG.XMP;
    const body = concat([enc('WEBP'), riffChunk('VP8X', vp8x),
      riffChunk('XMP ', enc(xmp)),
      riffChunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]))]);
    const header = new Uint8Array(8);
    header.set(enc('RIFF'));
    new DataView(header.buffer).setUint32(4, body.byteLength, true);
    const rw = parseMedia(concat([header, body]));
    if (!rw.ok) throw new Error(rw.error.message);
    const wgps = rw.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
    expect(wgps).toHaveLength(1);
    expect(wgps[0]!.severity).toBe('HIGH');
    expect(wgps[0]!.preview).toContain('-122.419450 (XMP)');
  });

  it('HEIC meta/xml XMP GPS is HIGH and scrub clears it', async () => {
    const box = (type: string, payload: Uint8Array): Uint8Array => {
      const out = new Uint8Array(8 + payload.byteLength);
      new DataView(out.buffer).setUint32(0, out.byteLength, false);
      out.set([...type].map((c) => c.charCodeAt(0) & 0xff), 4);
      out.set(payload, 8);
      return out;
    };
    const xmp = enc('<x:xmpmeta><rdf:Description exif:GPSLatitude="37,46.500N" '
      + 'exif:GPSLongitude="122,25.167W"/></x:xmpmeta>');
    const meta = box('meta', concat([new Uint8Array(4), box('xml ', xmp)]));
    const heic = concat([
      box('ftyp', concat([enc('heic'), new Uint8Array(4), enc('heic'), enc('mif1')])),
      meta,
      box('mdat', enc('FAKE-HEVC-IMAGE-BYTES')),
    ]);
    const r = await audit(heic);
    if (!r.ok) throw new Error(r.error.message);
    const gps = r.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
    expect(gps).toHaveLength(1);
    expect(gps[0]!.severity).toBe('HIGH');
    expect(gps[0]!.preview).toContain('37.775000');
    const scrubbed = sanitizeLossless(heic);
    if (!scrubbed.ok) throw new Error(scrubbed.error.message);
    const after = await audit(scrubbed.value.bytes);
    if (!after.ok) throw new Error(after.error.message);
    expect(after.value.findings.filter((f) => f.ruleId === 'META-GPS-001')).toHaveLength(0);
    expect(after.value.residual_score).toBe(0);
  });

  it('EXIF GPS + XMP GPS in one file: one finding, both sources shown', async () => {
    const bytes = concat([
      new Uint8Array([0xff, 0xd8]),
      jpegSeg(0xe1, concat([enc('Exif\0\0'), buildTiffExif()])),
      jpegSeg(0xe1, enc('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:Description '
        + 'exif:GPSLatitude="37,46.500N" exif:GPSLongitude="122,25.167W"/></x:xmpmeta>')),
      new Uint8Array([0xff, 0xd9]),
    ]);
    const r = parseMedia(bytes);
    if (!r.ok) throw new Error(r.error.message);
    const gps = r.value.findings.filter((f) => f.ruleId === 'META-GPS-001');
    expect(gps).toHaveLength(1);
    expect(gps[0]!.preview).toContain('(EXIF)');
    expect(gps[0]!.preview).toContain('(XMP)');
  });
});
