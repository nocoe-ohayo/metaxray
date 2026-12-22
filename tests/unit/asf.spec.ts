import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { guidAt } from '../../src/audit/formats/asf.js';

const cat = (...parts: Uint8Array<ArrayBufferLike>[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const TOKEN = `ghp_${'A1'.repeat(18)}`;
const utf16 = (s: string): Uint8Array => {
  const out = new Uint8Array(s.length * 2);
  for (let i = 0; i < s.length; i++) {
    out[i * 2] = s.charCodeAt(i) & 0xff;
    out[i * 2 + 1] = s.charCodeAt(i) >> 8;
  }
  return out;
};
const guidBytes = (guid: string): Uint8Array => {
  const parts = guid.split('-');
  const out = new Uint8Array(16);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, parseInt(parts[0]!, 16), true);
  dv.setUint16(4, parseInt(parts[1]!, 16), true);
  dv.setUint16(6, parseInt(parts[2]!, 16), true);
  const tail = parts[3]! + parts[4]!;
  for (let i = 0; i < 8; i++) out[8 + i] = parseInt(tail.slice(i * 2, i * 2 + 2), 16);
  return out;
};
const obj = (guid: string, payload: Uint8Array): Uint8Array => {
  const head = new Uint8Array(24);
  head.set(guidBytes(guid));
  new DataView(head.buffer).setBigUint64(16, BigInt(24 + payload.byteLength), true);
  return cat(head, payload);
};
const u16 = (n: number): Uint8Array => {
  const out = new Uint8Array(2);
  new DataView(out.buffer).setUint16(0, n, true);
  return out;
};
const u32 = (n: number): Uint8Array => {
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, n, true);
  return out;
};
const u64 = (n: bigint): Uint8Array => {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, n, true);
  return out;
};

const FILE_ID = guidBytes('11111111-2222-3333-4444-555555555555');
const fileProps = (created: bigint): Uint8Array => obj(
  '8CABDCA1-A947-11CF-8EE4-00C00C205365',
  cat(FILE_ID, u64(0n), u64(created), u64(1n), u64(10000000n),
    u64(10000000n), u64(0n), u32(2), u32(100), u32(100), u32(128000)),
);
const streamProps = (video = false, encrypted = false): Uint8Array => {
  const typeSpecific = video
    ? cat(u32(64), u32(48), new Uint8Array([2]), u16(40), new Uint8Array(40))
    : new Uint8Array(18);
  return obj('B7DC0791-A9B7-11CF-8EE6-00C00C205365', cat(
    guidBytes(video
      ? 'BC19EFC0-5B4D-11CF-A8FD-00805F5C442B'
      : 'F8699E40-5B4D-11CF-A8FD-00805F5C442B'),
    guidBytes('BFC3CD50-618F-11CF-8BB2-00AA00B4E220'),
    u64(0n), u32(typeSpecific.byteLength), u32(0),
    u16(1 | (encrypted ? 0x8000 : 0)), u32(0), typeSpecific,
  ));
};
const contentDesc = (): Uint8Array => {
  const fields = ['Fake Title\0', 'Fake Author\0', '', `oops ${TOKEN}\0`, ''];
  const lens = cat(...fields.map((f) => u16(f.length * 2)));
  return obj('75B22633-668E-11CF-A6D9-00AA0062CE6C',
    cat(lens, ...fields.map(utf16)));
};
const extContentDesc = (): Uint8Array => {
  const entry = (name: string, value: string): Uint8Array => cat(
    u16((name.length + 1) * 2), utf16(`${name}\0`),
    u16(0), u16((value.length + 1) * 2), utf16(`${value}\0`),
  );
  return obj('D2D0A440-E307-11D2-97F0-00A0C95EA850', cat(
    u16(2), entry('WM/AlbumTitle', 'Fake Album'),
    entry('WM/EncodingSettings', 'FakeEncoder 1.0'),
  ));
};
const headerExt = (subs: Uint8Array[]): Uint8Array => {
  const body = cat(...subs);
  return obj('5FBF03B5-A92E-11CF-8EE3-00C00C205365', cat(
    guidBytes('ABD3D211-A9BA-11CF-8EE6-00C00C205365'),
    u16(6), u32(body.byteLength), body,
  ));
};
const metadataObj = (): Uint8Array => {
  const entry = (name: string, value: number): Uint8Array => cat(
    u16(0), u16(1), u16((name.length + 1) * 2), u16(3), u32(4),
    utf16(`${name}\0`), u32(value),
  );
  return obj('C5F8CBEA-5BAF-4877-8467-AA8C44FA4CCA', cat(
    u16(2), entry('AspectRatioX', 4), entry('SecretNote', 7),
  ));
};
const dataObj = (packets = new Uint8Array(100).fill(0x55)): Uint8Array => obj(
  '75B22636-668E-11CF-A6D9-00AA0062CE6C',
  cat(FILE_ID, u64(1n), u16(0x0101), packets),
);
const asf = (headerObjects: Uint8Array[], tail = dataObj()): Uint8Array => {
  const body = cat(...headerObjects);
  const head = new Uint8Array(30);
  head.set(guidBytes('75B22630-668E-11CF-A6D9-00AA0062CE6C'));
  const dv = new DataView(head.buffer);
  dv.setBigUint64(16, BigInt(30 + body.byteLength), true);
  dv.setUint32(24, headerObjects.length, true);
  head[28] = 0x01; head[29] = 0x02;
  return cat(head, body, tail);
};
const clean = (): Uint8Array => asf([
  // file id zeroed + no creation date in the clean version
  obj('8CABDCA1-A947-11CF-8EE4-00C00C205365', cat(
    new Uint8Array(16), u64(0n), u64(0n), u64(1n), u64(10000000n),
    u64(10000000n), u64(0n), u32(2), u32(100), u32(100), u32(128000))),
  streamProps(),
], obj('75B22636-668E-11CF-A6D9-00AA0062CE6C',
  cat(new Uint8Array(16), u64(1n), u16(0x0101),
    new Uint8Array(100).fill(0x55))));

describe('asf/wma/wmv', () => {
  it('clean wma sniffs as wma, no findings', () => {
    const f = clean();
    expect(sniffFormat(f)).toBe('asf'); // refined in parse
    const p = parseMedia(f);
    expect(p.ok && p.value.format).toBe('wma');
    expect(p.ok && p.value.findings).toEqual([]);
  });

  it('title/author/token in utf16 caught, padded in place, packets verbatim', () => {
    const f = asf([
      fileProps(133500000000000000n), streamProps(),
      contentDesc(), extContentDesc(),
      headerExt([metadataObj()]),
    ]);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.tags.some((t) => t.key === 'Author')).toBe(true);
    expect(p.value.tags.some((t) => t.key === 'Album')).toBe(true);
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(p.value.findings.some((x) => x.key === 'UUID')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.bytes.byteLength).toBe(f.byteLength); // in place
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
    // packets untouched
    expect(s.value.bytes.subarray(s.value.bytes.byteLength - 100))
      .toEqual(new Uint8Array(100).fill(0x55));
    // aspect ratio entry survives, secret note name is zeroed
    const text = new TextDecoder('utf-16le').decode(s.value.bytes);
    expect(text).toContain('AspectRatioX');
    expect(text).not.toContain('SecretNote');
    expect(text).not.toContain('Fake Author');
  });

  it('video stream makes it wmv with dimensions', () => {
    const f = asf([fileProps(0n), streamProps(true), contentDesc()]);
    const p = parseMedia(f);
    expect(p.ok && p.value.format).toBe('wmv');
    expect(p.ok && p.value.dimensions).toEqual({ width: 64, height: 48 });
  });

  it('unknown header object padded, its utf16 strings reported', () => {
    const unknown = obj('12345678-1234-1234-1234-1234567890AB',
      utf16(`hidden note ${TOKEN}\0`));
    const f = asf([fileProps(0n), streamProps(), unknown]);
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some((t) => t.key === 'UnknownObject')).toBe(true);
    expect(p.ok && p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
    }
  });

  it('nonzero padding and trailing junk zeroed', () => {
    const padding = obj('1806D474-CADF-4509-A4BA-9AABCB96AAE8',
      utf16('stash in padding\0'));
    const f = cat(asf([fileProps(0n), streamProps(), padding]),
      utf16('trailing stash'));
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.filter((t) => t.key === 'JunkBytes').length)
      .toBeGreaterThanOrEqual(2);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
    }
  });

  it('encrypted stream: audit yes, scrub refuses', () => {
    const f = asf([fileProps(0n), streamProps(false, true)]);
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some((t) => t.key === 'Encrypted')).toBe(true);
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('object size lying past header: scrub refuses', () => {
    const f = asf([fileProps(0n), streamProps(), contentDesc()]);
    // content description is the third object; inflate its size
    const at = 30 + fileProps(0n).byteLength + streamProps().byteLength;
    expect(guidAt(f, at)).toBe('75B22633-668E-11CF-A6D9-00AA0062CE6C');
    new DataView(f.buffer).setBigUint64(at + 16, 99999n, true);
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('epoch placeholder creation date is not a finding', () => {
    const f = asf([fileProps(116444736000000000n), streamProps()],
      obj('75B22636-668E-11CF-A6D9-00AA0062CE6C',
        cat(new Uint8Array(16), u64(1n), u16(0x0101),
          new Uint8Array(100).fill(0x55))));
    const p = parseMedia(f);
    expect(p.ok && p.value.tags.some((t) => t.key === 'CreateDate')).toBe(false);
  });
});
