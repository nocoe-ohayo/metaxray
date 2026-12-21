import { describe, it, expect } from 'vitest';
import {
  makeZip, buildBatchZip, safeEntryName, uniqueEntryName,
} from '../../src/batch/zip.js';
import { processBatch } from '../../src/batch/batch.js';
import { crc32 } from '../../src/audit/formats/png.js';
import { syntheticJpeg } from '../../src/fixtures/synthetic.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const dec = (b: Uint8Array): string => new TextDecoder().decode(b);

/** Minimal zip reader: central directory -> local entries, CRC check. */
function readZip(zip: Uint8Array): Array<{ name: string; data: Uint8Array }> {
  const dv = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
  let eocd = -1;
  for (let i = zip.byteLength - 22; i >= 0; i--) {
    if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
  }
  expect(eocd).toBeGreaterThanOrEqual(0);
  const count = dv.getUint16(eocd + 10, true);
  let at = dv.getUint32(eocd + 16, true);
  const out: Array<{ name: string; data: Uint8Array }> = [];
  for (let k = 0; k < count; k++) {
    expect(dv.getUint32(at, true)).toBe(0x02014b50);
    const crc = dv.getUint32(at + 16, true);
    const size = dv.getUint32(at + 20, true);
    const nameLen = dv.getUint16(at + 28, true);
    const extraLen = dv.getUint16(at + 30, true);
    const commentLen = dv.getUint16(at + 32, true);
    const localAt = dv.getUint32(at + 42, true);
    const name = dec(zip.subarray(at + 46, at + 46 + nameLen));
    expect(dv.getUint32(localAt, true)).toBe(0x04034b50);
    const localNameLen = dv.getUint16(localAt + 26, true);
    const dataAt = localAt + 30 + localNameLen;
    const data = zip.subarray(dataAt, dataAt + size);
    expect(crc32(data)).toBe(crc);
    out.push({ name, data: new Uint8Array(data) });
    at += 46 + nameLen + extraLen + commentLen;
  }
  return out;
}

describe('zip writer', () => {
  it('round-trips entries with correct CRCs, incl. unicode names', () => {
    const zip = makeZip([
      { name: 'a.txt', data: enc('hello') },
      { name: '照片.sanitized.jpg', data: new Uint8Array([1, 2, 3, 250]) },
      { name: 'empty.bin', data: new Uint8Array(0) },
    ], new Date(2026, 11, 22, 3, 0, 0));
    const entries = readZip(zip);
    expect(entries.map((e) => e.name))
      .toEqual(['a.txt', '照片.sanitized.jpg', 'empty.bin']);
    expect(dec(entries[0]!.data)).toBe('hello');
    expect([...entries[1]!.data]).toEqual([1, 2, 3, 250]);
  });

  it('safeEntryName kills zip-slip, drives, backslashes, reserved names', () => {
    expect(safeEntryName('../../etc/passwd')).toBe('passwd');
    expect(safeEntryName('..\\..\\evil.jpg')).toBe('evil.jpg');
    expect(safeEntryName('/absolute/path/photo.jpg')).toBe('photo.jpg');
    expect(safeEntryName('C:\\Users\\nocoe\\photo.jpg')).toBe('photo.jpg');
    expect(safeEntryName('..')).toBe('file');
    expect(safeEntryName('')).toBe('file');
    expect(safeEntryName('CON.jpg')).toBe('_CON.jpg');
    expect(safeEntryName('a<b>c:d.jpg')).toBe('a_b_c_d.jpg');
    expect(safeEntryName('trailing dots...')).toBe('trailing dots');
    expect(safeEntryName('normal name (1).jpg')).toBe('normal name (1).jpg');
  });

  it('uniqueEntryName de-dupes case-insensitively', () => {
    const used = new Set<string>();
    expect(uniqueEntryName('Photo.sanitized.jpg', used)).toBe('Photo.sanitized.jpg');
    expect(uniqueEntryName('photo.sanitized.jpg', used)).toBe('photo.sanitized (2).jpg');
    expect(uniqueEntryName('PHOTO.sanitized.jpg', used)).toBe('PHOTO.sanitized (3).jpg');
    expect(uniqueEntryName('other', used)).toBe('other');
    expect(uniqueEntryName('other', used)).toBe('other (2)');
  });
});

describe('batch zip export', () => {
  it('scrubbed files + report + failures, duplicate names de-duped', async () => {
    const svg = enc('<svg xmlns="http://www.w3.org/2000/svg">'
      + '<title>secret</title><rect width="1" height="1"/></svg>');
    const result = await processBatch([
      { name: 'photo.jpg', bytes: syntheticJpeg() },
      { name: 'PHOTO.jpg', bytes: syntheticJpeg() },
      { name: '../../drawing.svg', bytes: svg },
      { name: 'broken.bin', bytes: new Uint8Array([1, 2, 3]) },
    ]);
    const zip = buildBatchZip(result);
    expect(zip.ok).toBe(true);
    if (!zip.ok) return;
    const entries = readZip(zip.value);
    const names = entries.map((e) => e.name);
    expect(names).toContain('photo.sanitized.jpg');
    expect(names).toContain('PHOTO.sanitized (2).jpg');
    expect(names).toContain('drawing.sanitized.svg');
    expect(names).toContain('metaxray-report.json');
    expect(names).toContain('metaxray-report.html');
    expect(names).toContain('metaxray-failures.txt');
    expect(names.some((n) => n.includes('..'))).toBe(false);
    const failures = entries.find((e) => e.name === 'metaxray-failures.txt')!;
    expect(dec(failures.data)).toContain('broken.bin');
    const report = JSON.parse(dec(
      entries.find((e) => e.name === 'metaxray-report.json')!.data));
    expect(report.summary.total).toBe(4);
    expect(report.summary.succeeded).toBe(3);
    const drawing = entries.find((e) => e.name === 'drawing.sanitized.svg')!;
    expect(dec(drawing.data)).not.toContain('secret');
  });

  it('report can be left out; empty batch errors instead of empty zip', async () => {
    const result = await processBatch([
      { name: 'a.jpg', bytes: syntheticJpeg() },
    ]);
    const zip = buildBatchZip(result, { includeReport: false });
    expect(zip.ok).toBe(true);
    if (zip.ok) {
      expect(readZip(zip.value).map((e) => e.name)).toEqual(['a.sanitized.jpg']);
    }
    const empty = await processBatch([]);
    expect(buildBatchZip(empty).ok).toBe(false);
  });
});
