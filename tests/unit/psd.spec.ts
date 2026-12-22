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
const u32 = (n: number): Uint8Array => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n, false);
  return b;
};
const u16 = (n: number): Uint8Array => {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, false);
  return b;
};
const section = (body: Uint8Array): Uint8Array => cat(u32(body.byteLength), body);
const res = (id: number, data: Uint8Array, name = ''): Uint8Array => {
  const nameBytes = enc(name);
  const nameField = cat(new Uint8Array([nameBytes.byteLength]), nameBytes);
  const nf = nameField.byteLength % 2 ? cat(nameField, new Uint8Array([0])) : nameField;
  const body = cat(enc('8BIM'), u16(id), nf, u32(data.byteLength), data);
  return data.byteLength % 2 ? cat(body, new Uint8Array([0])) : body;
};
const utf16be = (s: string): Uint8Array => {
  const b = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) new DataView(b.buffer).setUint16(i * 2, s.charCodeAt(i), false);
  return b;
};

const W = 4; const H = 3; const CH = 3;
const layerSection = (layerName: string): Uint8Array => {
  const nameBytes = enc(layerName);
  let nameField = cat(new Uint8Array([nameBytes.byteLength]), nameBytes);
  while (nameField.byteLength % 4) nameField = cat(nameField, new Uint8Array([0]));
  const luniData = cat(u32(layerName.length), utf16be(layerName));
  const luni = cat(enc('8BIM'), enc('luni'), u32(luniData.byteLength), luniData);
  const extra = cat(u32(0), u32(0), nameField, luni);
  let rec = cat(u32(0), u32(0), u32(H), u32(W), u16(CH));
  for (let c = 0; c < CH; c++) rec = cat(rec, u16(c), u32(2 + W * H));
  rec = cat(rec, enc('8BIM'), enc('norm'), new Uint8Array([255, 0, 0, 0]),
    u32(extra.byteLength), extra);
  let info = cat(u16(1), rec);
  for (let c = 0; c < CH; c++) {
    info = cat(info, u16(0), new Uint8Array(W * H).fill([200, 30, 30][c]!));
  }
  if (info.byteLength % 2) info = cat(info, new Uint8Array([0]));
  return section(cat(section(info), u32(0)));
};
const imageData = (): Uint8Array => cat(u16(0),
  new Uint8Array(W * H).fill(200), new Uint8Array(W * H).fill(30),
  new Uint8Array(W * H).fill(30));
const psd = (resources: Uint8Array[], layerName = 'secret client layer',
  version = 1): Uint8Array => cat(
  enc('8BPS'), u16(version), new Uint8Array(6),
  u16(CH), u32(H), u32(W), u16(8), u16(3),
  section(new Uint8Array(0)),
  section(cat(...resources)),
  layerSection(layerName),
  imageData());
const xmpRes = (): Uint8Array => res(0x0424, enc(
  '<x:xmpmeta><rdf:RDF><rdf:Description exif:GPSLatitude="37,46.5N" '
  + 'exif:GPSLongitude="122,25.1W"/></rdf:RDF></x:xmpmeta>'));
const TOKEN = `ghp_${'A1'.repeat(18)}`;

describe('psd', () => {
  it('sniffs and audits resources + layer name', () => {
    const writer = cat(u32(1), new Uint8Array([1]),
      u32(5), utf16be('nocoe'), u32(5), utf16be('nocoe'), u32(1));
    const b = psd([
      res(0x03ed, cat(u32(300 << 16), u16(1), u16(1), u32(300 << 16), u16(1), u16(1))),
      res(0x0404, enc('\x1c\x02\x05\x00\x0bsecret caption!')),
      res(0x0409, cat(new Uint8Array([0xff, 0xd8]), enc('fakejpegthumb'))),
      res(0x040b, enc('https://example.com/nocoe\0')),
      res(0x0421, writer),
      xmpRes(),
    ]);
    expect(sniffFormat(b)).toBe('psd');
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.dimensions).toEqual({ width: W, height: H });
    const keys = r.value.tags.map((t) => t.key);
    expect(keys).toContain('IPTC');
    expect(keys).toContain('Thumbnail');
    expect(keys).toContain('Author');
    expect(keys).toContain('LayerName');
    expect(r.value.findings.some((f) => f.ruleId === 'META-GPS-001'
      && f.severity === 'HIGH')).toBe(true);
    expect(r.value.coverage.unaccounted_nonzero_bytes).toBe(0);
  });

  it('scrub cuts resources + layer names, image bytes dont change', () => {
    const b = psd([xmpRes(), res(0x0404, enc('secret caption')),
      res(0x040d, u32(30 << 16))]); // global angle: rendering, kept
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const text = new TextDecoder('latin1').decode(s.value.bytes);
    expect(text).not.toContain('secret');
    expect(text).not.toContain('GPSLatitude');
    // merged image data verbatim at the tail
    expect(s.value.bytes.subarray(s.value.bytes.byteLength - imageData().byteLength))
      .toEqual(imageData());
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
    expect(again.ok && again.value.dimensions).toEqual({ width: W, height: H });
  });

  it('token in a caption resource is caught and masked', () => {
    const b = psd([res(0x03f0, enc(`oops ${TOKEN}`))], 'Layer 1');
    const r = parseMedia(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.some((f) => f.ruleId === 'META-SECRET-013'
      && f.severity === 'HIGH')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
  });

  it('clean psd with boring layer name still flags the name, scrub zeroes it', () => {
    const b = psd([], 'Background');
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(new TextDecoder('latin1').decode(s.value.bytes)).not.toContain('Background');
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('trailing bytes after raw image data are flagged and truncated', () => {
    const b = cat(psd([], 'x'), enc('trailing stash'));
    const r = parseMedia(b);
    expect(r.ok && r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes.byteLength).toBe(psd([], 'x').byteLength);
  });

  it('section size lying past the file: scrub refuses', () => {
    const b = psd([], 'x');
    const lying = new Uint8Array(b);
    new DataView(lying.buffer).setUint32(30, 999999, false); // resources length
    expect(sanitizeLossless(lying).ok).toBe(false);
  });

  it('psb version 2: audit sees it, scrub refuses', () => {
    const b = psd([xmpRes()], 'x', 2);
    const r = parseMedia(b);
    expect(r.ok && r.value.format).toBe('psd');
    expect(sanitizeLossless(b).ok).toBe(false);
  });

  it('cli directory walk picks up .psd', async () => {
    const entry = (name: string) => ({
      name, isDirectory: () => false, isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('assets', {
      readdir: async () => [entry('art.psd'), entry('notes.txt')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
      realpath: async (path: string) => path,
    });
    expect(files).toEqual(['assets/art.psd']);
  });
});
