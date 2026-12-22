import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const latin = (b: Uint8Array): string =>
  [...b].map((c) => String.fromCharCode(c)).join('');
const TOKEN = `ghp_${'A1'.repeat(18)}`;

const clean = (): Uint8Array => enc(
  '{\\rtf1\\ansi\\deff0 {\\fonttbl {\\f0 Arial;}}\\f0\\fs24 hello world\\par}');

describe('rtf', () => {
  it('clean rtf sniffs, no findings, scrub byte-identical', () => {
    const f = clean();
    expect(sniffFormat(f)).toBe('rtf');
    const p = parseMedia(f);
    expect(p.ok && p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('info author/company/dates + generator + token cut, body verbatim', () => {
    const f = enc(
      '{\\rtf1\\ansi{\\*\\generator Word 16.0}'
      + `{\\info{\\title my doc}{\\author nocoe}{\\company secret inc}`
      + `{\\comment oops ${TOKEN}}{\\creatim\\yr2026\\mo12\\dy22}`
      + '{\\edmins42}}'
      + '\\f0 hello {\\b bold} world\\par}');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const keys = p.value.tags.map((t) => t.key);
    expect(keys).toContain('Author');
    expect(keys).toContain('Company');
    expect(keys).toContain('Software');
    expect(keys).toContain('DateTime');
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(latin(s.value.bytes)).toBe(
        '{\\rtf1\\ansi\\f0 hello {\\b bold} world\\par}');
    }
  });

  it('userprops/revtbl/rsidtbl/template/datastore + inline rsid cut', () => {
    const f = enc(
      '{\\rtf1\\ansi{\\*\\userprops{\\propname Project}{\\staticval x}}'
      + '{\\*\\revtbl {Unknown;} {nocoe;}}'
      + '{\\*\\rsidtbl \\rsid123 \\rsid456}'
      + '{\\*\\template C:\\\\Users\\\\nocoe\\\\Normal.dotm}'
      + '{\\*\\datastore <xml>secret</xml>}'
      + '\\rsid123  hello \\insrsid456  world\\par}');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.tags.some((t) => t.key === 'RevisionId')).toBe(true);
    expect(p.value.tags.some((t) => t.key === 'FileName')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(latin(s.value.bytes)).toBe(
        '{\\rtf1\\ansi hello  world\\par}');
      const again = parseMedia(s.value.bytes);
      expect(again.ok && again.value.findings).toEqual([]);
    }
  });

  it('annotation with author cut, unknown destination kept', () => {
    const f = enc(
      '{\\rtf1\\ansi hello{\\*\\annotation{\\*\\atnauthor nocoe}psst}'
      + '{\\*\\shpinst shape-stuff} world\\par}');
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(latin(s.value.bytes)).toBe(
        '{\\rtf1\\ansi hello{\\*\\shpinst shape-stuff} world\\par}');
    }
  });

  it('\\bin binary with braces inside does not break group parsing', () => {
    // \bin4 then 4 raw bytes: } { \ }
    const head = enc('{\\rtf1\\ansi{\\pict\\bin4 ');
    const bin = new Uint8Array([0x7d, 0x7b, 0x5c, 0x7d]);
    const tail = enc('}after\\par}');
    const f = new Uint8Array(head.length + bin.length + tail.length);
    f.set(head); f.set(bin, head.length); f.set(tail, head.length + bin.length);
    const p = parseMedia(f);
    expect(p.ok && p.value.warnings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(s.value.bytes).toEqual(f);
  });

  it('trailing junk cut, unbalanced braces refuse', () => {
    const f = enc(`{\\rtf1\\ansi hello\\par}trailing ${TOKEN}`);
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some(
      (x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(latin(s.value.bytes)).toBe('{\\rtf1\\ansi hello\\par}');
    const bad = enc('{\\rtf1\\ansi{\\info{\\author nocoe} hello');
    expect(sanitizeLossless(bad).ok).toBe(false);
  });

  it("hex-escaped token in author still caught via decoded tag", () => {
    // ghp_... with g written as \'67
    const hexed = `\\'67${TOKEN.slice(1)}`;
    const f = enc(
      `{\\rtf1\\ansi{\\info{\\author ${hexed}}}hello\\par}`);
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some(
      (x) => x.key === 'GitHubToken')).toBe(true);
    expect(p.ok && JSON.stringify(p.value)).not.toContain(TOKEN);
  });
});
