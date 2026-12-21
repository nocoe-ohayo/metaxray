import { describe, it, expect } from 'vitest';
import { audit, parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const u32 = (n: number): Uint8Array => {
  const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n); return b;
};
const u16 = (n: number): Uint8Array => {
  const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n); return b;
};
function box(type: string | Uint8Array, ...payload: Uint8Array[]): Uint8Array {
  const body = cat(...payload);
  const t = typeof type === 'string' ? enc(type) : type;
  return cat(u32(8 + body.byteLength), t, body);
}
const copy = new Uint8Array([0xa9]); // ©
const qtBox = (suffix: string, text: string): Uint8Array =>
  box(cat(copy, enc(suffix)), u16(text.length), u16(0x55c4), enc(text));

const MAC_2026 = 2082844800 + Math.floor(Date.UTC(2026, 11, 22) / 1000);
function mvhd(): Uint8Array {
  const p = new Uint8Array(100);
  const dv = new DataView(p.buffer);
  dv.setUint32(4, MAC_2026); dv.setUint32(8, MAC_2026);
  dv.setUint32(12, 1000); dv.setUint32(16, 5000);
  return box('mvhd', p);
}
function tkhd(w: number, h: number): Uint8Array {
  const p = new Uint8Array(84);
  const dv = new DataView(p.buffer);
  dv.setUint32(4, MAC_2026); dv.setUint32(8, MAC_2026);
  dv.setUint32(76, w << 16); dv.setUint32(80, h << 16);
  return box('tkhd', p);
}
function keysIlst(): { keys: Uint8Array; ilst: Uint8Array } {
  const names = ['com.apple.quicktime.location.ISO6709',
    'com.apple.quicktime.make', 'com.apple.quicktime.model'];
  const entries = names.map((n) => cat(u32(8 + n.length), enc('mdta'), enc(n)));
  const keys = box('keys', u32(0), u32(names.length), ...entries);
  const dataBox = (v: string): Uint8Array => box('data', u32(1), u32(0), enc(v));
  const item = (index: number, v: string): Uint8Array =>
    box(u32(index), dataBox(v));
  const ilst = box('ilst',
    item(1, '+37.7750-122.4190/'), item(2, 'Apple'), item(3, 'iPhone 17 Pro Max'));
  return { keys, ilst };
}
function dirtyMp4(brand = 'isom'): Uint8Array {
  const { keys, ilst } = keysIlst();
  const meta = box('meta', u32(0),
    box('hdlr', new Uint8Array(24), enc('mdir\0')),
    keys, ilst);
  const udta = box('udta',
    qtBox('xyz', '+37.7750-122.4190/'),
    qtBox('too', 'Lavf60.3.100'),
    qtBox('day', '2026-12-22T00:00:00Z'),
    qtBox('nam', 'home video'));
  const stco = box('stco', u32(0), u32(1), u32(12345));
  const trak = box('trak', tkhd(1920, 1080),
    box('mdia', box('minf', box('stbl', stco))));
  const moov = box('moov', mvhd(), trak, udta, meta);
  return cat(
    box('ftyp', enc(brand), u32(0), enc('isom'), enc('iso2')),
    box('free', enc('SECRET-IN-FREE-BOX')),
    box('mdat', new Uint8Array([0, 0, 0, 1, 0x67, 0x42, 1, 2, 3, 4, 5])),
    moov,
  );
}
const latin1 = (b: Uint8Array): string =>
  new TextDecoder('latin1').decode(b);

describe('mp4/mov', () => {
  it('audits udta ©xyz, keys/ilst location+device, timestamps, free box', async () => {
    const r = await audit(dirtyMp4());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('mp4');
    expect(r.value.dimensions).toEqual({ width: 1920, height: 1080 });
    const byKey = (k: string): string[] =>
      r.value.tags.filter((t) => t.key === k).map((t) => t.value);
    expect(byKey('GPSPosition').join(' ')).toContain('37.775');
    expect(byKey('Make')).toContain('Apple');
    expect(byKey('Model')).toContain('iPhone 17 Pro Max');
    expect(byKey('Software').join(' ')).toContain('Lavf');
    expect(byKey('CreateDate').join(' ')).toContain('2026-12-22');
    expect(byKey('FreeBox').join(' ')).toContain('SECRET-IN-FREE-BOX');
    const gps = r.value.findings.find((f) => f.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
    expect(r.value.byte_coverage.unaccounted_bytes).toBe(0);
  });

  it('scrub renames metadata to free, zeroes it, moves no media byte', async () => {
    const input = dirtyMp4();
    const scrubbed = sanitizeLossless(input);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    const out = scrubbed.value.bytes;
    expect(out.byteLength).toBe(input.byteLength); // offsets must not move
    const text = latin1(out);
    expect(text).not.toContain('37.7750');
    expect(text).not.toContain('iPhone');
    expect(text).not.toContain('SECRET-IN-FREE-BOX');
    expect(text).not.toContain('home video');
    expect(text).toContain('moov');
    expect(text).toContain('mdat');
    expect(text).toContain('free');
    // mdat payload and stco chunk offset untouched
    const mdatAt = latin1(input).indexOf('mdat');
    expect([...out.subarray(mdatAt, mdatAt + 15)])
      .toEqual([...input.subarray(mdatAt, mdatAt + 15)]);
    const stcoAt = latin1(input).indexOf('stco');
    expect([...out.subarray(stcoAt, stcoAt + 16)])
      .toEqual([...input.subarray(stcoAt, stcoAt + 16)]);
    const again = await audit(out);
    expect(again.ok && again.value.residual_score).toBe(0);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('mov: qt brand and old no-ftyp QuickTime both sniff as mov', async () => {
    expect(sniffFormat(dirtyMp4('qt  '))).toBe('mov');
    const noFtyp = cat(box('wide', new Uint8Array(0)),
      box('mdat', new Uint8Array([1, 2, 3])),
      box('moov', mvhd(), box('udta', qtBox('xyz', '+37.7750-122.4190/'))));
    expect(sniffFormat(noFtyp)).toBe('mov');
    const r = await audit(noFtyp);
    expect(r.ok && r.value.format).toBe('mov');
    expect(r.ok && r.value.findings.some(
      (f) => f.ruleId === 'META-GPS-001' && f.severity === 'HIGH')).toBe(true);
    const scrubbed = sanitizeLossless(noFtyp);
    expect(scrubbed.ok && latin1(scrubbed.value.bytes)).not.toContain('37.7750');
  });

  it('QuickTime meta without version/flags still finds keys/ilst', async () => {
    const { keys, ilst } = keysIlst();
    const qtMeta = box('meta', box('hdlr', new Uint8Array(24)), keys, ilst);
    const file = cat(box('ftyp', enc('qt  '), u32(0), enc('qt  ')),
      box('mdat', new Uint8Array([9, 9, 9])),
      box('moov', mvhd(), qtMeta));
    const r = await audit(file);
    expect(r.ok && r.value.tags.some((t) => t.key === 'GPSPosition')).toBe(true);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && latin1(scrubbed.value.bytes)).not.toContain('37.7750');
  });

  it('malformed boxes error out instead of hanging or crashing', () => {
    // box size smaller than header
    expect(parseMedia(cat(box('ftyp', enc('isom'), u32(0)),
      u32(4), enc('moov'))).ok).toBe(false);
    // box overruns file (no mdat yet, so not trailing)
    expect(parseMedia(cat(box('ftyp', enc('isom'), u32(0)),
      u32(99999), enc('moov'), new Uint8Array(16))).ok).toBe(false);
    // largesize overflow
    expect(parseMedia(cat(box('ftyp', enc('isom'), u32(0)),
      u32(1), enc('mdat'), u32(0xffffffff), u32(0))).ok).toBe(false);
    // truncated largesize header
    expect(parseMedia(cat(box('ftyp', enc('isom'), u32(0)),
      u32(1), enc('mdat'), u32(0))).ok).toBe(false);
    // deeply nested containers hit the depth cap, not the stack
    let nested = box('udta', qtBox('xyz', '+37.7750-122.4190/'));
    for (let k = 0; k < 30; k++) nested = box('moov', nested);
    const deep = cat(box('ftyp', enc('isom'), u32(0)),
      box('mdat', new Uint8Array([1])), nested);
    const r = parseMedia(deep);
    expect(r.ok).toBe(true); // depth-limited, reported, scrubbed
    const scrubbed = sanitizeLossless(deep);
    expect(scrubbed.ok && latin1(scrubbed.value.bytes)).not.toContain('37.7750');
  });

  it('largesize mdat and size-0 mdat parse; trailing bytes truncated', async () => {
    const payload = new Uint8Array([7, 7, 7, 7]);
    const large = cat(u32(1), enc('mdat'), u32(0), u32(16 + payload.byteLength), payload);
    const file = cat(box('ftyp', enc('isom'), u32(0)), large,
      box('moov', mvhd()), enc('TRAILING-SECRET'));
    const r = await audit(file);
    expect(r.ok && r.value.tags.map((t) => t.key)).toContain('TrailingData');
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    expect(latin1(scrubbed.value.bytes)).not.toContain('TRAILING-SECRET');
    expect(scrubbed.value.bytes.byteLength)
      .toBe(file.byteLength - 'TRAILING-SECRET'.length);

    const sizeZero = cat(box('ftyp', enc('isom'), u32(0)),
      box('moov', mvhd()), u32(0), enc('mdat'), payload);
    expect(parseMedia(sizeZero).ok).toBe(true);
  });

  it('unknown top-level box and duplicate moov are carriers', async () => {
    const file = cat(box('ftyp', enc('isom'), u32(0)),
      box('zzzz', enc('hidden-stuff')),
      box('mdat', new Uint8Array([1, 2])),
      box('moov', mvhd()),
      box('moov', box('udta', qtBox('nam', 'second moov secret'))));
    const r = await audit(file);
    expect(r.ok && r.value.tags.some((t) => t.key === 'UnknownBox')).toBe(true);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    const text = latin1(scrubbed.value.bytes);
    expect(text).not.toContain('hidden-stuff');
    expect(text).not.toContain('second moov secret');
    const again = await audit(scrubbed.value.bytes);
    expect(again.ok && again.value.residual_score).toBe(0);
  });

  it('C2PA uuid kept by default, stripped on request', async () => {
    const c2paUuid = new Uint8Array([
      0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c,
      0x92, 0x97, 0x58, 0x28, 0x7e, 0x7e, 0xc4, 0x81]);
    const file = cat(box('ftyp', enc('isom'), u32(0)),
      box('uuid', c2paUuid, enc('c2pa-manifest-bytes')),
      box('mdat', new Uint8Array([1, 2, 3])),
      box('moov', mvhd()));
    const r = await audit(file);
    expect(r.ok && r.value.findings.some(
      (f) => f.ruleId === 'META-C2PA-011')).toBe(true);
    const kept = sanitizeLossless(file);
    expect(kept.ok && latin1(kept.value.bytes)).toContain('c2pa-manifest-bytes');
    const stripped = sanitizeLossless(file, { keepProvenance: false });
    expect(stripped.ok && latin1(stripped.value.bytes))
      .not.toContain('c2pa-manifest-bytes');
  });

  it('loci box (ffmpeg -metadata location) is GPS HIGH', async () => {
    const fixed = (deg: number): Uint8Array => u32(Math.round(deg * 65536) >>> 0);
    const loci = box('loci', u32(0), u32(0),
      fixed(-122.419), fixed(37.775), u32(0), enc('earth\0'), new Uint8Array([0]));
    const file = cat(box('ftyp', enc('isom'), u32(0)),
      box('mdat', new Uint8Array([1, 2, 3])),
      box('moov', mvhd(), box('udta', loci)));
    const r = await audit(file);
    expect(r.ok && r.value.findings.some(
      (f) => f.ruleId === 'META-GPS-001' && f.severity === 'HIGH')).toBe(true);
    const scrubbed = sanitizeLossless(file);
    expect(scrubbed.ok && latin1(scrubbed.value.bytes)).not.toContain('earth');
  });

  it('no moov / no mdat is damage, scrub refuses a husk', () => {
    const husk = cat(box('ftyp', enc('isom'), u32(0)),
      box('udta', qtBox('xyz', '+37.7750-122.4190/')));
    const r = parseMedia(husk);
    expect(r.ok && r.value.findings.some((f) => f.key === 'MissingMoov')).toBe(true);
    expect(sanitizeLossless(husk).ok).toBe(false);
  });
});
