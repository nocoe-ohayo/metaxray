import { describe, it, expect } from 'vitest';
import { deflateSync } from 'node:zlib';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { audit } from '../../src/audit/index.js';
import { collectImageFiles } from '../../src/cli/cli.js';
import { formatExtension, formatLabel, formatMime } from '../../src/types.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const cat = (...parts: Uint8Array[]): Uint8Array<ArrayBuffer> => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const text = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const TOKEN = `ghp_${'A1'.repeat(18)}`;
const CONTENT = 'BT /F1 24 Tf 72 720 Td (hello page text) Tj ET';

const streamBody = (dict: string, data: string | Uint8Array,
  compress = false): Uint8Array => {
  const raw = typeof data === 'string' ? enc(data) : data;
  const payload = compress ? new Uint8Array(deflateSync(raw)) : raw;
  return cat(enc(`<< ${dict} /Length ${payload.byteLength}`
    + `${compress ? ' /Filter /FlateDecode' : ''} >>\nstream\n`),
    payload, enc('\nendstream'));
};

// Assemble objects + plain xref table + trailer. Returns bytes and
// the xref offset (for building incremental updates on top).
function buildPdf(objects: Map<number, string | Uint8Array>,
  trailer = '/Root 1 0 R', header = '%PDF-1.7\n%\xe2\xe3\xcf\xd3\n'):
  { bytes: Uint8Array<ArrayBuffer>; xrefAt: number } {
  const parts: Uint8Array[] = [enc(header)];
  let size = parts[0]!.byteLength;
  const offsets = new Map<number, number>();
  for (const num of [...objects.keys()].sort((a, b) => a - b)) {
    offsets.set(num, size);
    const body = objects.get(num)!;
    const chunk = cat(enc(`${num} 0 obj\n`),
      typeof body === 'string' ? enc(body) : body, enc('\nendobj\n'));
    parts.push(chunk);
    size += chunk.byteLength;
  }
  const xrefAt = size;
  const max = Math.max(...objects.keys());
  let xref = `xref\n0 ${max + 1}\n0000000000 65535 f \n`;
  for (let n = 1; n <= max; n++) {
    xref += offsets.has(n)
      ? `${String(offsets.get(n)!).padStart(10, '0')} 00000 n \n`
      : '0000000000 65535 f \n';
  }
  xref += `trailer\n<< /Size ${max + 1} ${trailer} >>\n`
    + `startxref\n${xrefAt}\n%%EOF\n`;
  parts.push(enc(xref));
  return { bytes: cat(...parts), xrefAt };
}

const XMP = `<?xpacket begin="\ufeff" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/"><rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
<rdf:Description rdf:about="" xmlns:dc="http://purl.org/dc/elements/1.1/"
 xmlns:xmp="http://ns.adobe.com/xap/1.0/" xmlns:pdf="http://ns.adobe.com/pdf/1.3/"
 xmlns:exif="http://ns.adobe.com/exif/1.0/"
 xmp:CreatorTool="Adobe InDesign 19.0" pdf:Producer="Adobe PDF Library"
 exif:GPSLatitude="37,46.500N" exif:GPSLongitude="122,25.167W">
<dc:creator><rdf:Seq><rdf:li>nocoe real name</rdf:li></rdf:Seq></dc:creator>
<dc:title><rdf:Alt><rdf:li xml:lang="x-default">secret title</rdf:li></rdf:Alt></dc:title>
</rdf:Description></rdf:RDF></x:xmpmeta><?xpacket end="w"?>`;

function leakyDoc(): Uint8Array {
  const objects = new Map<number, string | Uint8Array>([
    [1, `<< /Type /Catalog /Pages 2 0 R /Metadata 10 0 R `
      + `/Names << /EmbeddedFiles << /Names [(secret.txt) 11 0 R] >> `
      + `/JavaScript << /Names [(evil) 12 0 R] >> `
      + `/Dests << /Names [(chap1) [3 0 R /XYZ 0 700 0]] >> >> `
      + `/OpenAction 12 0 R `
      + `/AcroForm << /Fields [13 0 R] /XFA 14 0 R >> `
      + `/Outlines 15 0 R /PageMode /UseOutlines >>`],
    [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
    [3, `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] `
      + `/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> `
      + `/Annots [6 0 R 7 0 R] /Thumb 8 0 R >>`],
    [4, streamBody('', CONTENT)],
    [5, '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>'],
    [6, `<< /Type /Annot /Subtype /Text /Rect [10 10 30 30] `
      + `/Contents (note to self ${TOKEN}) /T (nocoe) /Subj (draft) `
      + `/NM (annot-uuid-1234) /CreationDate (D:20261220120000Z) `
      + `/M (D:20261221120000Z) >>`],
    [7, `<< /Type /Annot /Subtype /Link /Rect [0 0 100 20] `
      + `/A << /S /URI /URI (https://example.com/chap) >> >>`],
    [8, streamBody('/Width 2 /Height 2 /BitsPerComponent 8', 'thumbpixels!')],
    [9, `<< /Title (secret title) /Author (nocoe real name) `
      + `/Creator (Microsoft Word 16) /Producer (Acrobat Distiller) `
      + `/Keywords (draft, internal) /Subject (quarterly secrets) `
      + `/CreationDate (D:20261220120000+08'00') `
      + `/ModDate (D:20261222120000+08'00') /CustomThing (xyzzy) >>`],
    [10, streamBody('/Type /Metadata /Subtype /XML', XMP, true)],
    [11, `<< /Type /Filespec /F (secret.txt) /Desc (the real numbers) `
      + `/EF << /F 16 0 R >> >>`],
    [12, '<< /Type /Action /S /JavaScript /JS (app.alert("pwned")) >>'],
    [13, `<< /Type /Annot /Subtype /Widget /FT /Tx /T (passport_no) `
      + `/V (X1234567) /TU (enter your passport number) `
      + `/Rect [0 0 200 20] >>`],
    [14, streamBody('', '<xfa><passport_no>X1234567</passport_no></xfa>', true)],
    [15, '<< /Type /Outlines /First 17 0 R /Last 17 0 R /Count 1 >>'],
    [16, streamBody('/Type /EmbeddedFile /Params << /Size 24 '
      + '/CreationDate (D:20261220120000Z) /CheckSum <abcd1234> >>',
      `attached secret ${TOKEN}`)],
    [17, '<< /Title (chapter one) /Parent 15 0 R /Dest [3 0 R /XYZ 0 700 0] >>'],
  ]);
  return buildPdf(objects,
    '/Root 1 0 R /Info 9 0 R /ID [<0123456789abcdef0123456789abcdef> '
    + '<fedcba9876543210fedcba9876543210>]').bytes;
}

describe('pdf', () => {
  it('sniffs and audits the whole leak list', () => {
    const f = leakyDoc();
    expect(sniffFormat(f)).toBe('pdf');
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('pdf');
    const keys = r.value.tags.map((t) => t.key);
    for (const k of ['Title', 'Author', 'Creator', 'Producer',
      'CreationDate', 'ModDate', 'Keywords', 'XMP', 'EmbeddedFile',
      'JavaScript', 'AnnotationText', 'FormValue', 'Thumbnail',
      'DocumentID', 'FileName', 'PageCount']) {
      expect(keys, k).toContain(k);
    }
    expect(r.value.tags.find((t) => t.key === 'Author')?.value)
      .toContain('nocoe real name');
    // XMP gps folds into the one GPS finding, HIGH.
    const gps = r.value.findings.find((x) => x.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
    // Token in annotation + attachment caught, masked everywhere.
    const secret = r.value.findings.find((x) => x.key === 'GitHubToken');
    expect(secret?.severity).toBe('HIGH');
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    expect(r.value.coverage.unaccounted_nonzero_bytes).toBe(0);
    expect(formatLabel('pdf')).toBe('PDF');
    expect(formatMime('pdf')).toBe('application/pdf');
    expect(formatExtension('pdf')).toBe('pdf');
  });

  it('scrub rebuilds: metadata gone, page content byte-identical', async () => {
    const f = leakyDoc();
    const before = await audit(f);
    expect(before.ok).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok || !before.ok) return;
    const out = text(s.value.bytes);
    for (const gone of ['nocoe real name', 'secret title', 'Microsoft Word',
      'Acrobat Distiller', 'secret.txt', 'app.alert', 'X1234567',
      'thumbpixels', TOKEN, 'note to self', 'annot-uuid-1234',
      '0123456789abcdef', 'Adobe InDesign', 'passport number',
      '/Info', '/Metadata', '/EmbeddedFiles', '/JavaScript', '/XFA']) {
      expect(out, gone).not.toContain(gone);
    }
    // Visible structure stays: page text, outline, link, named dest.
    expect(out).toContain(CONTENT);
    expect(out).toContain('chapter one');
    expect(out).toContain('https://example.com/chap');
    expect(out).toContain('chap1');
    expect(out).toContain('passport_no'); // field exists, value cut
    const receipt = await verify(before.value, s.value.bytes);
    expect(receipt.ok).toBe(true);
    if (!receipt.ok) return;
    expect(receipt.value.integrity_verified).toBe(true);
    expect(receipt.value.post_scrub_residual_score).toBe(0);
    expect(receipt.value.retained_findings).toEqual([]);
    // xref offsets in the output really point at their objects.
    const m = /startxref\s*(\d+)/.exec(out);
    expect(out.slice(Number(m![1]), Number(m![1]) + 4)).toBe('xref');
    for (const om of out.matchAll(/(\d+) 0 obj/g)) {
      expect(out.indexOf(`${om[1]} 0 obj`)).toBe(om.index);
    }
    // Scrubbing the scrubbed file is a no-op score-wise.
    const again = sanitizeLossless(s.value.bytes);
    expect(again.ok).toBe(true);
  });

  it('incremental save: old revision still in file, scrub drops both', () => {
    const base = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R >>'],
      [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
      [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>'],
      [4, streamBody('', CONTENT)],
      [9, '<< /Title (old title) /Author (old author name) >>'],
    ]), '/Root 1 0 R /Info 9 0 R');
    // Append a revised Info object + xref section, like Word does.
    const revised = enc(`9 0 obj\n<< /Title (new title) `
      + `/Author (new author name) >>\nendobj\n`);
    const xrefAt = base.bytes.byteLength + revised.byteLength;
    const tail = enc(`xref\n9 1\n`
      + `${String(base.bytes.byteLength).padStart(10, '0')} 00000 n \n`
      + `trailer\n<< /Size 10 /Root 1 0 R /Info 9 0 R `
      + `/Prev ${base.xrefAt} >>\nstartxref\n${xrefAt}\n%%EOF\n`);
    const f = cat(base.bytes, revised, tail);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'IncrementalUpdate')).toBe(true);
    const authors = r.value.tags.filter((t) => t.key === 'Author')
      .map((t) => t.value);
    expect(authors).toContain('new author name');
    expect(authors).toContain('old author name');
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(text(s.value.bytes)).not.toContain('old author name');
    expect(text(s.value.bytes)).not.toContain('new author name');
    expect(text(s.value.bytes)).toContain(CONTENT);
  });

  it('object streams + xref stream (flate, png predictor) unpack', () => {
    // Catalog(1) + Info(9) compressed in ObjStm 20; xref is a stream.
    const catalog = '<< /Type /Catalog /Pages 2 0 R >>';
    const info = '<< /Title (compressed title) /Author (stm author) >>';
    const header = `1 0 9 ${catalog.length + 1} `;
    const stmData = enc(`${header}${catalog} ${info}`);
    const objects = new Map<number, string | Uint8Array>([
      [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
      [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>'],
      [4, streamBody('', CONTENT)],
      [20, streamBody(`/Type /ObjStm /N 2 /First ${header.length}`,
        stmData, true)],
    ]);
    // Build manually: plain objects, then xref stream object 21.
    const parts: Uint8Array[] = [enc('%PDF-1.5\n%\xe2\xe3\xcf\xd3\n')];
    let size = parts[0]!.byteLength;
    const offsets = new Map<number, number>();
    for (const num of [...objects.keys()].sort((a, b) => a - b)) {
      offsets.set(num, size);
      const body = objects.get(num)!;
      const chunk = cat(enc(`${num} 0 obj\n`),
        typeof body === 'string' ? enc(body) : body, enc('\nendobj\n'));
      parts.push(chunk);
      size += chunk.byteLength;
    }
    const xrefAt = size;
    // Entries 0..21, W [1 4 1], PNG-Up predictor rows.
    const rows: number[] = [];
    let prevRow = [0, 0, 0, 0, 0, 0];
    for (let n = 0; n <= 21; n++) {
      let row: number[];
      if (n === 1) row = [2, 0, 0, 0, 20, 0];
      else if (n === 9) row = [2, 0, 0, 0, 20, 1];
      else if (offsets.has(n)) {
        const o = offsets.get(n)!;
        row = [1, (o >>> 24) & 255, (o >>> 16) & 255, (o >>> 8) & 255, o & 255, 0];
      } else if (n === 21) {
        row = [1, (xrefAt >>> 24) & 255, (xrefAt >>> 16) & 255,
          (xrefAt >>> 8) & 255, xrefAt & 255, 0];
      } else row = [0, 0, 0, 0, 0, 0];
      rows.push(2, ...row.map((v, i) => (v - prevRow[i]!) & 255));
      prevRow = row;
    }
    const xrefStream = streamBody(
      '/Type /XRef /Size 22 /Root 1 0 R /Info 9 0 R /W [1 4 1] '
      + '/DecodeParms << /Predictor 12 /Columns 6 >>',
      new Uint8Array(rows), true);
    parts.push(cat(enc('21 0 obj\n'), xrefStream,
      enc(`\nendobj\nstartxref\n${xrefAt}\n%%EOF\n`)));
    const f = cat(...parts);
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.find((t) => t.key === 'Author')?.value)
      .toBe('stm author');
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(text(s.value.bytes)).not.toContain('stm author');
    expect(text(s.value.bytes)).toContain(CONTENT);
    const again = parseMedia(s.value.bytes);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('encrypted and signed: audit yes, scrub refuses', () => {
    const encDoc = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R >>'],
      [2, '<< /Type /Pages /Kids [] /Count 0 >>'],
      [5, '<< /Filter /Standard /V 2 /R 3 /O (ownerhash) /U (userhash) /P -4 >>'],
    ]), '/Root 1 0 R /Encrypt 5 0 R').bytes;
    const r = parseMedia(encDoc);
    expect(r.ok && r.value.tags.some((t) => t.key === 'Encrypted')).toBe(true);
    const s = sanitizeLossless(encDoc);
    expect(s.ok).toBe(false);
    if (!s.ok) expect(s.error.message).toContain('encrypted');

    const sigDoc = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R /AcroForm << /Fields [6 0 R] /SigFlags 3 >> >>'],
      [2, '<< /Type /Pages /Kids [] /Count 0 >>'],
      [6, '<< /FT /Sig /T (sig1) /V 7 0 R >>'],
      [7, '<< /Type /Sig /Filter /Adobe.PPKLite /ByteRange [0 100 200 100] '
        + '/Contents <deadbeef> /Name (signer name) >>'],
    ])).bytes;
    const r2 = parseMedia(sigDoc);
    expect(r2.ok && r2.value.tags.some((t) => t.key === 'Signature')).toBe(true);
    const s2 = sanitizeLossless(sigDoc);
    expect(s2.ok).toBe(false);
    if (!s2.ok) expect(s2.error.message).toContain('signed');
  });

  it('broken xref: audit still names the author, scrub refuses', () => {
    const good = leakyDoc();
    const broken = enc(text(good).replace(/startxref\s*\d+/,
      'startxref\n999999'));
    const r = parseMedia(broken);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'Author')).toBe(true);
    expect(sanitizeLossless(broken).ok).toBe(false);
  });

  it('comments and trailing junk are reported and dropped', () => {
    const base = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R >>'],
      [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
      [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>'],
      [4, streamBody('', CONTENT)],
    ]));
    const withHeader = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R >>'],
      [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
      [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>'],
      [4, streamBody('', CONTENT)],
    ]), '/Root 1 0 R', '%PDF-1.7\n% stash: hunter2 was here\n');
    void base;
    const withComment = cat(withHeader.bytes,
      enc(`trailing stash ${TOKEN}\n`));
    const r = parseMedia(withComment);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.tags.some((t) => t.key === 'PdfComment')).toBe(true);
    expect(r.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    expect(JSON.stringify(r.value)).not.toContain(TOKEN);
    const s = sanitizeLossless(withComment);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(text(s.value.bytes)).not.toContain('hunter2');
    expect(text(s.value.bytes)).not.toContain(TOKEN);
  });

  it('lying stream Length: scrub refuses instead of guessing', () => {
    const bad = streamBody('', CONTENT);
    const lying = enc(text(bad).replace(`/Length ${CONTENT.length}`,
      `/Length ${CONTENT.length + 500}`));
    const f = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R >>'],
      [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
      [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>'],
      [4, lying],
    ])).bytes;
    const r = parseMedia(f);
    expect(r.ok).toBe(true);
    if (r.ok) {
      expect(r.value.warnings.some((w) => w.includes('Length'))).toBe(true);
    }
    expect(sanitizeLossless(f).ok).toBe(false);
  });

  it('utf-16be info strings decode, clean pdf scores 0', () => {
    const name = 'nocoe';
    const utf16 = [0xfe, 0xff,
      ...[...name].flatMap((c) => [0, c.charCodeAt(0)])]
      .map((x) => x.toString(16).padStart(2, '0')).join('');
    const f = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R >>'],
      [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
      [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>'],
      [4, streamBody('', CONTENT)],
      [9, `<< /Author <${utf16}> >>`],
    ]), '/Root 1 0 R /Info 9 0 R').bytes;
    const r = parseMedia(f);
    expect(r.ok && r.value.tags.find((t) => t.key === 'Author')?.value)
      .toBe('nocoe');

    const clean = buildPdf(new Map<number, string | Uint8Array>([
      [1, '<< /Type /Catalog /Pages 2 0 R >>'],
      [2, '<< /Type /Pages /Kids [3 0 R] /Count 1 >>'],
      [3, '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R >>'],
      [4, streamBody('', CONTENT)],
    ])).bytes;
    const rc = parseMedia(clean);
    expect(rc.ok && rc.value.findings).toEqual([]);
    expect(sanitizeLossless(clean).ok).toBe(true);
  });

  it('cli collects pdf from a directory', async () => {
    const entry = (name: string) => ({
      name,
      isDirectory: () => false,
      isFile: () => true,
      isSymbolicLink: () => false,
    });
    const files = await collectImageFiles('docs', {
      readdir: async () => [entry('report.pdf'), entry('notes.txt'),
        entry('photo.jpg')],
      stat: async () => ({ isDirectory: () => false, isFile: () => true }),
    });
    expect(files).toEqual(['docs/photo.jpg', 'docs/report.pdf']);
  });
});
