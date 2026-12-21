import { describe, it, expect } from 'vitest';
import { deflateSync } from 'node:zlib';
import { parseMedia, audit } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { sanitizeTranscode } from '../../src/sanitize/transcode.js';
import { verify } from '../../src/verify/verify.js';
import { processBatch } from '../../src/batch/batch.js';
import { parseArgs, runCli, collectImageFiles, type CliDeps } from '../../src/cli/cli.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import {
  syntheticJpeg, syntheticHeic, buildTiffExif,
  buildIccProfile, buildJumbfManifest,
} from '../../src/fixtures/synthetic.js';

// 这轮审计的回归：一堆"洗白"口子。注释就不写太整齐了，能看懂就行。
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const jpegSeg = (marker: number, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(4 + payload.byteLength);
  out[0] = 0xff; out[1] = marker;
  new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
  out.set(payload, 4);
  return out;
};
const sof = (w = 1, h = 1): Uint8Array =>
  jpegSeg(0xc0, new Uint8Array([8, h >> 8, h & 0xff, w >> 8, w & 0xff, 1, 1, 0x11, 0]));
const sos = (scan: Uint8Array): Uint8Array =>
  concat([jpegSeg(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])), scan]);
const jpeg = (...parts: Uint8Array[]): Uint8Array => concat([
  new Uint8Array([0xff, 0xd8]), ...parts, new Uint8Array([0xff, 0xd9]),
]);
const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const ihdr = (colour = 2, w = 1, h = 1): Uint8Array => {
  const d = new Uint8Array(13); const dv = new DataView(d.buffer);
  dv.setUint32(0, w, false); dv.setUint32(4, h, false);
  d[8] = 8; d[9] = colour;
  return pngChunk('IHDR', d);
};
const idat = (): Uint8Array => pngChunk('IDAT',
  new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1]));
const png = (...chunks: Uint8Array[]): Uint8Array =>
  concat([PNG_SIG, ...chunks, pngChunk('IEND', new Uint8Array(0))]);
const box = (type: string, payload: Uint8Array): Uint8Array => {
  const out = new Uint8Array(8 + payload.byteLength);
  new DataView(out.buffer).setUint32(0, out.byteLength, false);
  out.set([...type].map((c) => c.charCodeAt(0) & 0xff), 4);
  out.set(payload, 8);
  return out;
};
const fullBox = (type: string, payload: Uint8Array): Uint8Array =>
  box(type, concat([new Uint8Array(4), payload]));
const u16be = (v: number): Uint8Array => new Uint8Array([v >> 8, v & 0xff]);
const u32be = (v: number): Uint8Array => {
  const o = new Uint8Array(4); new DataView(o.buffer).setUint32(0, v, false); return o;
};
const heicBase = (): Uint8Array => {
  const b = syntheticHeic();
  return b.subarray(0, b.byteLength - 'TRAILING-FAKE'.length);
};
const rules = (b: Uint8Array): string[] => {
  const p = parseMedia(b);
  return p.ok ? p.value.findings.map((f) => f.ruleId) : ['PARSE-FAIL'];
};
const keys = (b: Uint8Array): string[] => {
  const p = parseMedia(b);
  return p.ok ? p.value.findings.map((f) => f.key) : ['PARSE-FAIL'];
};
const scrubbedText = (b: Uint8Array, opts = {}): string => {
  const s = sanitizeLossless(b, opts);
  if (!s.ok) throw new Error(s.error.message);
  return latin1(s.value.bytes);
};

describe('provenance 字样冒充', () => {
  it('APP11 里写 c2pa 字样 + 私货，不是 JUMBF 就删', () => {
    const b = jpeg(
      jpegSeg(0xeb, enc('JPjumb c2pa.manifest claim_generator="x" SECRET-APP11')),
      sof(), sos(new Uint8Array([0x11])));
    expect(rules(b)).not.toContain('META-C2PA-011');
    expect(scrubbedText(b)).not.toContain('SECRET-APP11');
  });
  it('普通 APPn / COM 里写 c2pa 字样也蹭不到保留', () => {
    const b = jpeg(
      jpegSeg(0xe2, enc('c2pa.manifest SECRET-APP2')),
      jpegSeg(0xfe, enc('c2pa.manifest SECRET-COM')),
      sof(), sos(new Uint8Array([0x11])));
    const out = scrubbedText(b);
    expect(out).not.toContain('SECRET-APP2');
    expect(out).not.toContain('SECRET-COM');
  });
  it('caBX / 未知 chunk 里写字样，照删；真 JUMBF 才留', () => {
    const fake = png(ihdr(), pngChunk('caBX', enc('jumb c2pa.manifest SECRET-CABX')),
      pngChunk('prVt', enc('c2pa.manifest SECRET-UNK')), idat());
    expect(rules(fake)).not.toContain('META-C2PA-011');
    expect(scrubbedText(fake)).not.toContain('SECRET');
    const real = png(ihdr(), pngChunk('caBX', buildJumbfManifest()), idat());
    expect(rules(real)).toContain('META-C2PA-011');
    expect(scrubbedText(real)).toContain('c2pa.manifest');
  });
  it('parameters 光名字像不算；zTXt 压缩私货也一样，真参数才留', () => {
    const fake = png(ihdr(), pngChunk('tEXt', enc('parameters\0SECRET-PARAMS')), idat());
    expect(scrubbedText(fake)).not.toContain('SECRET-PARAMS');
    const zfake = png(ihdr(), pngChunk('zTXt',
      concat([enc('parameters\0'), new Uint8Array([0]),
        deflateSync(enc('SECRET-ZPARAMS'))])), idat());
    expect(scrubbedText(zfake)).not.toContain('parameters');
    const zreal = png(ihdr(), pngChunk('zTXt',
      concat([enc('parameters\0'), new Uint8Array([0]),
        deflateSync(enc('a cat\nSteps: 20, Sampler: Euler, Seed: 1'))])), idat());
    expect(rules(zreal)).toContain('META-AI-012');
    expect(scrubbedText(zreal)).toContain('parameters');
  });
  it('真 manifest 拆两个 APP11，拼起来验过就留', () => {
    const m = buildJumbfManifest();
    const half = Math.floor(m.byteLength / 2);
    const b = jpeg(
      jpegSeg(0xeb, concat([enc('JP'), m.subarray(0, half)])),
      jpegSeg(0xeb, concat([enc('JP'), m.subarray(half)])),
      sof(), sos(new Uint8Array([0x11])));
    expect(rules(b)).toContain('META-C2PA-011');
    expect(scrubbedText(b)).toContain('c2pa.manifest');
    expect(scrubbedText(b, { keepProvenance: false })).not.toContain('c2pa.manifest');
  });
  it('HEIC 未知 box 里写 c2pa 字样，照清', () => {
    const b = concat([heicBase(), box('zzzz', enc('c2pa.manifest SECRET-BOX'))]);
    expect(rules(b)).not.toContain('META-C2PA-011');
    expect(scrubbedText(b)).not.toContain('SECRET-BOX');
  });
});

describe('HEIC 已知 box 没 finding 的那几个', () => {
  it('aART / prft / Exif box / 嵌套 meta 都报都清', () => {
    const b = concat([heicBase(),
      box('aART', enc('SECRET-ARTIST')),
      box('prft', concat([new Uint8Array(4), u32be(1),
        u32be(0x12345678), u32be(0), u32be(7)])),
      box('Exif', buildTiffExif()),
      fullBox('meta', box('zzzz', enc('SECRET-NESTED-META'))),
    ]);
    const ks = keys(b);
    expect(ks).toContain('Artist');
    expect(ks).toContain('CreateDate');
    expect(ks.some((k) => k.startsWith('GPS') || k === 'Make')).toBe(true);
    expect(ks).toContain('UnknownBoxmeta');
    const out = scrubbedText(b);
    expect(out).not.toContain('SECRET-ARTIST');
    expect(out).not.toContain('SECRET-NESTED-META');
    expect(out).not.toContain('FakeCam');
  });
  it('dref/url 里的路径字符串报 + 清，flags 留着', () => {
    const url = box('url ', concat([new Uint8Array(4),
      enc('file:///home/nocoe/SECRET-PATH.jpg\0')]));
    const dref = fullBox('dref', concat([u32be(1), url]));
    const b = concat([heicBase(),
      box('moov', box('trak', box('mdia', box('minf', box('dinf', dref)))))]);
    expect(keys(b)).toContain('DataEntryUrl');
    expect(scrubbedText(b)).not.toContain('SECRET-PATH');
  });
  it('空 moof 不再让 mdat 私货整体放行', () => {
    const b = concat([heicBase(), box('moof', new Uint8Array(0)),
      box('mdat', enc('SECRET-MDAT-GAP'))]);
    expect(rules(b)).toContain('META-UNACCOUNTED-010');
    expect(scrubbedText(b)).not.toContain('SECRET-MDAT-GAP');
  });
});

describe('截断/CRC 不判 clean', () => {
  it('JPEG 无 EOI：finding + scrub 补 EOI', () => {
    const full = jpeg(sof(), sos(new Uint8Array([0x11, 0x22])));
    const cut = full.subarray(0, full.byteLength - 2);
    expect(keys(cut)).toContain('MissingEOI');
    const s = sanitizeLossless(cut);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(s.value.bytes.subarray(-2)).toEqual(new Uint8Array([0xff, 0xd9]));
      expect(rules(s.value.bytes)).toHaveLength(0);
    }
  });
  it('PNG CRC 错 / 无 IEND：finding + scrub 修', () => {
    const b = new Uint8Array(png(ihdr(), idat()));
    b[b.byteLength - 13] = b[b.byteLength - 13]! ^ 0xff; // IDAT 的 CRC 尾巴（IEND 前面）
    expect(keys(b).some((k) => k.startsWith('CrcMismatch'))).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) expect(keys(s.value.bytes).some((k) => k.startsWith('CrcMismatch'))).toBe(false);

    const noIend = png(ihdr(), idat()).subarray(0, png(ihdr(), idat()).byteLength - 12);
    expect(keys(noIend)).toContain('MissingIEND');
    const s2 = sanitizeLossless(noIend);
    expect(s2.ok && rules(s2.value.bytes)).toHaveLength(0);
  });
});

describe('PNG tRNS/hIST 洗白', () => {
  it('PLTE 就 1 条、tRNS 塞 256 字节：报 + 删', () => {
    const secret = new Uint8Array(256).fill(0x53);
    const b = png(ihdr(3), pngChunk('PLTE', new Uint8Array([1, 2, 3])),
      pngChunk('tRNS', secret), idat());
    expect(keys(b)).toContain('AncillaryChunktRNS');
    const s = sanitizeLossless(b);
    expect(s.ok && parseMedia(s.value.bytes).ok
      && (parseMedia(s.value.bytes) as { value: { segments: { kind: string }[] } })
        .value.segments.map((x) => x.kind)).not.toContain('tRNS');
  });
  it('hIST 合法也报 + 删（直方图而已）；没 PLTE 的更别想留', () => {
    const valid = png(ihdr(3), pngChunk('PLTE', new Uint8Array([1, 2, 3, 4, 5, 6])),
      pngChunk('hIST', new Uint8Array([0, 9, 0, 8])), idat());
    expect(keys(valid)).toContain('HistogramChunk');
    expect(scrubbedText(valid)).not.toContain('hIST');
    const fake = png(ihdr(2), pngChunk('hIST', enc('SECRET-HIST'.repeat(40))), idat());
    expect(scrubbedText(fake)).not.toContain('SECRET-HIST');
  });
});

describe('JPEG RST 隐写', () => {
  it('序号乱跳报出来，scrub 改回轮转', () => {
    const dri = jpegSeg(0xdd, new Uint8Array([0, 1]));
    const scan = new Uint8Array([0x11, 0xff, 0xd5, 0x22, 0xff, 0xd1, 0x33]);
    const b = jpeg(dri, sof(), sos(scan));
    expect(keys(b)).toContain('RestartMarker');
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(latin1(s.value.bytes)).not.toContain('\xff\xd5');
      expect(rules(s.value.bytes)).toHaveLength(0);
    }
  });
  it('没 DRI 就塞 RST、scan 外的 RST，都删', () => {
    const b = jpeg(sof(), sos(new Uint8Array([0x11, 0xff, 0xd0, 0x22])),
      new Uint8Array([0xff, 0xd3]));
    // 注：上面那个 scan 外 RST 在 SOS 后会被当 scan 的一部分，
    // 单独再测一个真 scan 外的
    expect(keys(b)).toContain('RestartMarker');
    const outside = concat([new Uint8Array([0xff, 0xd8, 0xff, 0xd3]),
      sof(), sos(new Uint8Array([0x11])), new Uint8Array([0xff, 0xd9])]);
    expect(keys(outside)).toContain('RestartMarker');
    const s = sanitizeLossless(outside);
    expect(s.ok && rules(s.value.bytes)).toHaveLength(0);
  });
});

describe('keepIcc 伪 ICC', () => {
  it('JPEG/PNG/WebP/HEIC 假 ICC，keepIcc 也不留；真 PNG iCCP 留', () => {
    const jpg = jpeg(jpegSeg(0xe2, enc('ICC_PROFILE\0\x01\x01SECRET-FAKEICC')),
      sof(), sos(new Uint8Array([0x11])));
    expect(scrubbedText(jpg, { keepIcc: true })).not.toContain('SECRET-FAKEICC');

    const fakePng = png(ihdr(), pngChunk('iCCP',
      concat([enc('fake\0'), new Uint8Array([0]), deflateSync(enc('SECRET-FAKEICC'))])), idat());
    expect(keys(fakePng)).toContain('UnknownChunkiCCP');
    expect(scrubbedText(fakePng, { keepIcc: true })).not.toContain('iCCP');
    const realPng = png(ihdr(), pngChunk('iCCP',
      concat([enc('sRGB\0'), new Uint8Array([0]), deflateSync(buildIccProfile())])), idat());
    expect(scrubbedText(realPng, { keepIcc: true })).toContain('iCCP');
    expect(scrubbedText(realPng)).not.toContain('iCCP');

    const heic = concat([heicBase(),
      box('colr', concat([enc('prof'), enc('SECRET-FAKEICC')]))]);
    expect(scrubbedText(heic, { keepIcc: true })).not.toContain('SECRET-FAKEICC');

    const riff = (type: string, data: Uint8Array): Uint8Array => {
      const out = new Uint8Array(8 + data.byteLength + (data.byteLength % 2));
      out.set(enc(type), 0);
      new DataView(out.buffer).setUint32(4, data.byteLength, true);
      out.set(data, 8);
      return out;
    };
    const vp8x = new Uint8Array(10); vp8x[0] = 0x20;
    const body = concat([enc('WEBP'), riff('VP8X', vp8x),
      riff('ICCP', enc('SECRET-FAKEICC')),
      riff('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]))]);
    const webp = concat([enc('RIFF'), u32be(0), body]);
    new DataView(webp.buffer).setUint32(4, body.byteLength, true);
    // u32be 是大端，RIFF size 是小端——上面 setUint32(...,true) 才是对的
    expect(scrubbedText(webp, { keepIcc: true })).not.toContain('SECRET-FAKEICC');
  });
});

describe('iloc 异常不清零图像', () => {
  it('Exif extent 盖住图片+私货：图片留、私货清、报重叠', () => {
    const image = enc('REAL-IMAGE-BYTES-0123456789');
    const secret = enc('SECRET-AFTER-IMAGE');
    const infe = (id: number, type: string): Uint8Array =>
      box('infe', concat([new Uint8Array([2, 0, 0, 0]),
        u16be(id), u16be(0), enc(type), enc('\0')]));
    const iinf = fullBox('iinf', concat([u16be(2),
      infe(1, 'hvc1'), infe(2, 'Exif')]));
    // iloc: item1 -> image, item2 -> image+secret 整段（指歪了）
    const entry = (id: number, len: number): Uint8Array =>
      concat([u16be(id), u16be(0), u16be(1), u32be(0), u32be(len)]);
    const iloc = fullBox('iloc', concat([new Uint8Array([0x44, 0]), u16be(2),
      entry(1, image.byteLength),
      entry(2, image.byteLength + secret.byteLength)]));
    const hdlr = fullBox('hdlr', concat([u32be(0), enc('pict'),
      new Uint8Array(12), enc('h\0')]));
    const meta = fullBox('meta', concat([hdlr, iinf, iloc]));
    const ftyp = box('ftyp', concat([enc('heic'), u32be(0), enc('heic')]));
    const mdat = box('mdat', concat([image, secret]));
    const file = concat([ftyp, meta, mdat]);
    const dv = new DataView(file.buffer, file.byteOffset, file.byteLength);
    const mdatPayload = ftyp.byteLength + meta.byteLength + 8;
    const itemsAt = ftyp.byteLength + 8 + 4 + hdlr.byteLength
      + iinf.byteLength + 8 + 4 + 2 + 2;
    dv.setUint32(itemsAt + 6, mdatPayload, false);
    dv.setUint32(itemsAt + 14 + 6, mdatPayload, false);
    expect(keys(file).some((k) => k.includes('item'))).toBe(true);
    const out = scrubbedText(file);
    expect(out).toContain('REAL-IMAGE-BYTES');
    expect(out).not.toContain('SECRET-AFTER-IMAGE');
  });
});

describe('scrub 输出损坏不报 ok', () => {
  it('没 scan 的 JPEG / 没 IDAT 的 PNG', async () => {
    const noScan = jpeg(jpegSeg(0xe0, enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0')));
    expect(keys(noScan)).toContain('MissingScanData');
    expect(sanitizeLossless(noScan).ok).toBe(false);
    const noIdat = png(ihdr());
    expect(keys(noIdat)).toContain('MissingImageData');
    expect(sanitizeLossless(noIdat).ok).toBe(false);

    const before = await audit(syntheticJpeg());
    if (!before.ok) throw new Error('audit');
    const v = await verify(before.value, noScan);
    expect(v.ok && v.value.integrity_verified).toBe(false);
    expect(v.ok && v.value.high_risk_cleared).toBe(false);

    const batch = await processBatch([{ name: 'x.png', bytes: noIdat }]);
    expect(batch.items[0]!.ok).toBe(false);
    expect(batch.summary.succeeded).toBe(0);
  });
});

describe('Mode B 尺寸低报绕 40MP', () => {
  it('重复 VP8X 大尺寸 / 第二个 SOF / fcTL / tkhd 都进上界', async () => {
    const riff = (type: string, data: Uint8Array): Uint8Array => {
      const pad = data.byteLength % 2;
      const out = new Uint8Array(8 + data.byteLength + pad);
      out.set(enc(type), 0);
      new DataView(out.buffer).setUint32(4, data.byteLength, true);
      out.set(data, 8);
      return out;
    };
    const vp8x = (w: number, h: number): Uint8Array => {
      const d = new Uint8Array(10);
      d[4] = (w - 1) & 0xff; d[5] = ((w - 1) >> 8) & 0xff; d[6] = ((w - 1) >> 16) & 0xff;
      d[7] = (h - 1) & 0xff; d[8] = ((h - 1) >> 8) & 0xff; d[9] = ((h - 1) >> 16) & 0xff;
      return riff('VP8X', d);
    };
    const webpBody = concat([enc('WEBP'), vp8x(10, 10), vp8x(10000, 5000),
      riff('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0]))]);
    const webp = concat([enc('RIFF'), u32be(0), webpBody]);
    new DataView(webp.buffer).setUint32(4, webpBody.byteLength, true);
    expect((await sanitizeTranscode(webp)).ok).toBe(false);

    const jpg = jpeg(sof(10, 10), sos(new Uint8Array([0x11])), sof(10000, 5000));
    const rj = await sanitizeTranscode(jpg);
    expect(!rj.ok && rj.error.code).toBe('TOO_LARGE');

    const fctl = new Uint8Array(26);
    new DataView(fctl.buffer).setUint32(4, 10000, false);
    new DataView(fctl.buffer).setUint32(8, 5000, false);
    const apng = png(ihdr(6, 10, 10), pngChunk('acTL', new Uint8Array(8)),
      pngChunk('fcTL', fctl), idat());
    expect((await sanitizeTranscode(apng)).ok).toBe(false);

    const tkhdPayload = new Uint8Array(92);
    const tdv = new DataView(tkhdPayload.buffer);
    tdv.setUint32(84, 10000 * 65536, false);
    tdv.setUint32(88, 5000 * 65536, false);
    const heic = concat([heicBase(),
      box('moov', box('trak', fullBox('tkhd', tkhdPayload.subarray(4))))]);
    expect((await sanitizeTranscode(heic)).ok).toBe(false);
  });
  it('不认识的格式 / 没尺寸，不解码', async () => {
    // GIF is a known format now; BMP is not.
    const bmp = concat([enc('BM'), new Uint8Array(100)]);
    const r = await sanitizeTranscode(bmp);
    expect(!r.ok && r.error.code).toBe('UNKNOWN_FORMAT');
    const noDims = png(idat());
    expect((await sanitizeTranscode(noDims)).ok).toBe(false);
  });
});

describe('CLI 同名/symlink/--scrub=false', () => {
  it('parseArgs 布尔值', () => {
    const a = parseArgs(['--scrub=false', 'x.jpg']);
    expect(a.ok && 'options' in a && a.options.scrub).toBe(false);
    const b = parseArgs(['--scrub=false', '--out-dir', 'o', 'x.jpg']);
    expect(b.ok && 'options' in b && b.options.scrub).toBe(false);
    const c = parseArgs(['--json=false', '--keep-icc=0', 'x.jpg']);
    expect(c.ok && 'options' in c && !c.options.json && !c.options.keepIcc).toBe(true);
    expect(parseArgs(['--scrub=banana', 'x.jpg']).ok).toBe(false);
    const d = parseArgs(['--out-dir', 'o', '--scrub=false', 'x.jpg']);
    expect(d.ok && 'options' in d && d.options.scrub).toBe(false);
  });
  it('同名输出不覆盖，已有文件也不覆盖', async () => {
    const written = new Map<string, Uint8Array>();
    const deps: CliDeps = {
      readFile: async () => syntheticJpeg(),
      writeFile: async (path, data) => { written.set(path, data); },
      ensureDir: async () => {},
      exists: async (path) => path === 'o/photo.sanitized.jpg',
      isDirectory: async () => false,
      listFiles: async () => [],
      stdout: () => {}, stderr: () => {},
    };
    const code = await runCli(
      ['--scrub', '--out-dir', 'o', 'a/photo.jpg', 'b/photo.jpg'], deps);
    expect(code).toBe(0);
    expect([...written.keys()].sort()).toEqual(
      ['o/photo.sanitized-2.jpg', 'o/photo.sanitized-3.jpg']);
  });
  it('collectImageFiles 跟 symlink，防环', async () => {
    const entry = (name: string, kind: 'file' | 'dir' | 'link') => ({
      name,
      isDirectory: () => kind === 'dir',
      isFile: () => kind === 'file',
      isSymbolicLink: () => kind === 'link',
    });
    const tree: Record<string, ReturnType<typeof entry>[]> = {
      root: [entry('a.jpg', 'file'), entry('link.jpg', 'link'),
        entry('sub', 'link'), entry('loop', 'link'), entry('note.txt', 'file')],
      'root/sub': [entry('b.png', 'file')],
    };
    const files = await collectImageFiles('root', {
      readdir: async (d) => tree[d] ?? [],
      stat: async (path) => ({
        isDirectory: () => path === 'root/sub' || path === 'root/loop',
        isFile: () => path === 'root/link.jpg',
      }),
      realpath: async (path) => path === 'root/loop' ? 'root' : path,
    });
    expect(files).toEqual(['root/a.jpg', 'root/link.jpg', 'root/sub/b.png']);
  });
});
