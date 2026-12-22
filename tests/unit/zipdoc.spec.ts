import { describe, it, expect } from 'vitest';
import { deflateRawSync } from 'node:zlib';
import { parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { syntheticDocx } from '../../src/fixtures/synthetic.js';
import { crc32 } from '../../src/audit/formats/png.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const dec = (b: Uint8Array): string => new TextDecoder().decode(b);
const TOKEN = `ghp_${'A1'.repeat(18)}`;

interface ZipOpts {
  comment?: string;
  entryComment?: string;
  extra?: boolean;
  stamp?: boolean;
}
/** deflated zip like word/libreoffice actually write */
function makeDocZip(
  entries: Array<[string, string]>, opts: ZipOpts = {},
): Uint8Array {
  const local: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  for (const [name, text] of entries) {
    const data = enc(text);
    const comp = new Uint8Array(deflateRawSync(data));
    const nameBytes = enc(name);
    // UT extra field (0x5455): flag + mtime
    const extra = opts.extra
      ? new Uint8Array([0x55, 0x54, 5, 0, 1, 0x00, 0x5e, 0x6a, 0x69])
      : new Uint8Array(0);
    const head = new Uint8Array(30 + nameBytes.byteLength + extra.byteLength);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, 0x04034b50, true);
    dv.setUint16(4, 20, true);
    dv.setUint16(6, 0x0800, true);
    dv.setUint16(8, 8, true);
    dv.setUint16(10, opts.stamp ? 0x2800 : 0, true);
    dv.setUint16(12, opts.stamp ? 0x5c96 : 0x21, true);
    dv.setUint32(14, crc32(data), true);
    dv.setUint32(18, comp.byteLength, true);
    dv.setUint32(22, data.byteLength, true);
    dv.setUint16(26, nameBytes.byteLength, true);
    dv.setUint16(28, extra.byteLength, true);
    head.set(nameBytes, 30);
    head.set(extra, 30 + nameBytes.byteLength);
    local.push(head, comp);

    const comment = enc(opts.entryComment ?? '');
    const cen = new Uint8Array(46 + nameBytes.byteLength + extra.byteLength + comment.byteLength);
    const cv = new DataView(cen.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 8, true);
    cv.setUint16(12, opts.stamp ? 0x2800 : 0, true);
    cv.setUint16(14, opts.stamp ? 0x5c96 : 0x21, true);
    cv.setUint32(16, crc32(data), true);
    cv.setUint32(20, comp.byteLength, true);
    cv.setUint32(24, data.byteLength, true);
    cv.setUint16(28, nameBytes.byteLength, true);
    cv.setUint16(30, extra.byteLength, true);
    cv.setUint16(32, comment.byteLength, true);
    cv.setUint32(42, offset, true);
    cen.set(nameBytes, 46);
    cen.set(extra, 46 + nameBytes.byteLength);
    cen.set(comment, 46 + nameBytes.byteLength + extra.byteLength);
    central.push(cen);
    offset += head.byteLength + comp.byteLength;
  }
  const cdSize = central.reduce((a, c) => a + c.byteLength, 0);
  const comment = enc(opts.comment ?? '');
  const end = new Uint8Array(22 + comment.byteLength);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);
  ev.setUint16(20, comment.byteLength, true);
  end.set(comment, 22);
  const parts = [...local, ...central, end];
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
}

const docxEntries = (): Array<[string, string]> => [
  ['[Content_Types].xml', '<?xml version="1.0"?><Types><Override PartName="/word/document.xml" ContentType="x"/><Override PartName="/word/comments.xml" ContentType="y"/></Types>'],
  ['_rels/.rels', '<?xml version="1.0"?><Relationships><Relationship Id="rId1" Target="word/document.xml"/><Relationship Id="rId2" Target="docProps/core.xml"/></Relationships>'],
  ['word/document.xml', '<w:document><w:body><w:p w:rsidR="00AB"><w:r><w:t>hello body</w:t></w:r>'
    + '<w:commentRangeStart w:id="0"/><w:r><w:t>noted</w:t></w:r><w:commentRangeEnd w:id="0"/></w:p>'
    + '<w:ins w:author="nocoe" w:date="2026-12-22T05:00:00Z"><w:r><w:t>added</w:t></w:r></w:ins></w:body></w:document>'],
  ['word/_rels/document.xml.rels', '<Relationships><Relationship Id="rId1" Target="comments.xml"/><Relationship Id="rId2" Target="https://example.com/page" TargetMode="External"/></Relationships>'],
  ['word/comments.xml', `<w:comments><w:comment w:author="nocoe" w:date="2026-12-22T05:00:00Z"><w:p><w:r><w:t>oops ${TOKEN}</w:t></w:r></w:p></w:comment></w:comments>`],
  ['docProps/core.xml', '<cp:coreProperties><dc:creator>nocoe</dc:creator><cp:lastModifiedBy>nocoe</cp:lastModifiedBy><dcterms:created>2026-12-20T05:00:00Z</dcterms:created></cp:coreProperties>'],
  ['docProps/app.xml', '<Properties><Company>secret inc</Company><Manager>the boss</Manager><Template>C:\\Users\\nocoe\\Normal.dotm</Template><TotalTime>42</TotalTime></Properties>'],
];

describe('zipdoc (docx/xlsx/pptx/epub/odf)', () => {
  it('docx: props/comments/rsid/revision author caught, token masked', () => {
    const f = makeDocZip(docxEntries(), { stamp: true, extra: true, comment: 'archive note' });
    expect(sniffFormat(f)).toBe('docx');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    const keys = p.value.tags.map((t) => t.key);
    expect(keys).toContain('Author');
    expect(keys).toContain('Company');
    expect(keys).toContain('RevisionId');
    expect(keys).toContain('DateTime');
    expect(p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    expect(JSON.stringify(p.value)).not.toContain(TOKEN);
    expect(p.value.coverage.unaccounted_nonzero_bytes).toBe(0);
  });

  it('docx scrub: diary gone, body text stays, refs cleaned, re-audit clean', () => {
    const f = makeDocZip(docxEntries(), { stamp: true, extra: true, comment: 'archive note' });
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const text = dec(s.value.bytes);
    expect(text).not.toContain('nocoe');
    expect(text).not.toContain('secret inc');
    expect(text).not.toContain('comments.xml');
    expect(text).not.toContain('archive note');
    const p = parseMedia(s.value.bytes);
    expect(p.ok).toBe(true);
    if (!p.ok) return;
    expect(p.value.format).toBe('docx');
    expect(p.value.findings).toEqual([]);
    // body xml was re-stored, so its text is readable in the raw zip
    expect(text).toContain('hello body');
    expect(text).toContain('added');
    expect(text).toContain('https://example.com/page'); // hyperlink rel stays
  });

  it('synthetic demo docx leaks and scrubs clean', () => {
    const f = syntheticDocx();
    expect(sniffFormat(f)).toBe('docx');
    const p = parseMedia(f);
    expect(p.ok && p.value.findings.some((x) => x.key === 'GitHubToken')).toBe(true);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const after = parseMedia(s.value.bytes);
    expect(after.ok && after.value.findings).toEqual([]);
    expect(dec(s.value.bytes)).toContain('hello world');
    expect(dec(s.value.bytes)).not.toContain('Fake Author');
    expect(dec(s.value.bytes)).not.toContain('Normal.dotm');
  });

  it('plain zip is not claimed as a document', () => {
    const f = makeDocZip([['hello.txt', 'hi'], ['photo.jpg', 'not really']]);
    expect(sniffFormat(f)).toBeNull();
    expect(parseMedia(f).ok).toBe(false);
  });

  it('epub: opf creator/publisher/date/identifier, mimetype stays first', () => {
    const f = makeDocZip([
      ['mimetype', 'application/epub+zip'],
      ['META-INF/container.xml', '<container><rootfiles><rootfile full-path="OEBPS/content.opf"/></rootfiles></container>'],
      ['OEBPS/content.opf', '<package><metadata><dc:title>my book</dc:title>'
        + '<dc:creator>nocoe</dc:creator><dc:publisher>secret inc</dc:publisher>'
        + '<dc:date>2026-12-22</dc:date><dc:identifier id="BookID">urn:uuid:12345678-1234-1234-1234-123456789abc</dc:identifier>'
        + '<meta name="cover" content="cover-image"/></metadata></package>'],
      ['OEBPS/ch1.xhtml', '<html><body>chapter one text</body></html>'],
    ]);
    expect(sniffFormat(f)).toBe('epub');
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (p.ok) {
      const keys = p.value.tags.map((t) => t.key);
      expect(keys).toContain('Author');
      expect(keys).toContain('DocumentID');
    }
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const after = parseMedia(s.value.bytes);
    expect(after.ok && after.value.findings).toEqual([]);
    // mimetype entry name is the first name in the file
    expect(dec(s.value.bytes.subarray(30, 38))).toBe('mimetype');
    expect(dec(s.value.bytes)).toContain('my book');
    expect(dec(s.value.bytes)).not.toContain('nocoe');
  });

  it('odt: meta.xml emptied, annotations + tracked changes cut, settings dropped', () => {
    const f = makeDocZip([
      ['mimetype', 'application/vnd.oasis.opendocument.text'],
      ['content.xml', '<office:document-content><office:body><office:text>'
        + '<text:p>hello odt</text:p>'
        + '<office:annotation><dc:creator>nocoe</dc:creator><dc:date>2026-12-22</dc:date><text:p>secret note</text:p></office:annotation>'
        + '<text:tracked-changes><text:changed-region/></text:tracked-changes>'
        + '</office:text></office:body></office:document-content>'],
      ['meta.xml', '<office:document-meta><office:meta><meta:generator>FakeOffice/1.0</meta:generator>'
        + '<meta:initial-creator>nocoe</meta:initial-creator><dc:creator>nocoe</dc:creator>'
        + '<meta:editing-cycles>9</meta:editing-cycles>'
        + '<meta:user-defined meta:name="Client">secret inc</meta:user-defined>'
        + '</office:meta></office:document-meta>'],
      ['settings.xml', '<office:document-settings><config:config-item>printer stuff</config:config-item></office:document-settings>'],
      ['META-INF/manifest.xml', '<manifest:manifest><manifest:file-entry manifest:full-path="content.xml"/><manifest:file-entry manifest:full-path="settings.xml"/><manifest:file-entry manifest:full-path="meta.xml"/></manifest:manifest>'],
      ['Thumbnails/thumbnail.png', 'FAKEPNG'],
    ]);
    expect(sniffFormat(f)).toBe('odt');
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const text = dec(s.value.bytes);
    expect(text).toContain('hello odt');
    expect(text).not.toContain('nocoe');
    expect(text).not.toContain('secret note');
    expect(text).not.toContain('settings.xml');
    expect(text).not.toContain('thumbnail');
    const after = parseMedia(s.value.bytes);
    expect(after.ok && after.value.findings).toEqual([]);
  });

  it('xlsx + pptx sniff by main part', () => {
    const xlsx = makeDocZip([
      ['xl/workbook.xml', '<workbook/>'],
      ['docProps/core.xml', '<cp:coreProperties><dc:creator>nocoe</dc:creator></cp:coreProperties>'],
      ['xl/externalLinks/externalLink1.xml', '<externalLink/>'],
    ]);
    expect(sniffFormat(xlsx)).toBe('xlsx');
    const s = sanitizeLossless(xlsx);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(dec(s.value.bytes)).not.toContain('externalLink');
      expect(s.value.warnings.join(' ')).toContain('external links dropped');
    }
    const pptx = makeDocZip([
      ['ppt/presentation.xml', '<p:presentation/>'],
      ['ppt/commentAuthors.xml', '<p:cmAuthorLst><p:cmAuthor name="nocoe"/></p:cmAuthorLst>'],
    ]);
    expect(sniffFormat(pptx)).toBe('pptx');
  });

  it('duplicate entry + trailing junk flagged, scrub drops both', () => {
    const base = makeDocZip([
      ['word/document.xml', '<w:document><w:body>first copy</w:body></w:document>'],
      ['word/document.xml', '<w:document><w:body>shadow copy</w:body></w:document>'],
    ]);
    const f = new Uint8Array([...base, ...enc('TRAILING-STASH')]);
    const p = parseMedia(f);
    expect(p.ok).toBe(true);
    if (p.ok) {
      expect(p.value.tags.some((t) => t.key === 'DuplicateChunk')).toBe(true);
      expect(p.value.tags.some((t) => t.key === 'JunkBytes')).toBe(true);
    }
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) {
      expect(dec(s.value.bytes)).toContain('first copy');
      expect(dec(s.value.bytes)).not.toContain('shadow copy');
      expect(dec(s.value.bytes)).not.toContain('TRAILING-STASH');
    }
  });

  it('encrypted entry: audit flags it, scrub refuses', () => {
    const f = makeDocZip(docxEntries());
    // set encryption flag bit0 in first local + central header
    const g = new Uint8Array(f);
    g[6] = g[6]! | 1;
    const cdAt = g.findIndex((v, i) => v === 0x50 && g[i + 1] === 0x4b
      && g[i + 2] === 0x01 && g[i + 3] === 0x02);
    g[cdAt + 8] = g[cdAt + 8]! | 1;
    const p = parseMedia(g);
    expect(p.ok).toBe(true);
    if (p.ok) expect(p.value.tags.some((t) => t.key === 'Encrypted')).toBe(true);
    expect(sanitizeLossless(g).ok).toBe(false);
  });

  it('crc lying in a metadata part: flagged, scrub refuses', () => {
    const f = makeDocZip(docxEntries());
    const g = new Uint8Array(f);
    // corrupt core.xml crc in central directory
    const needle = enc('docProps/core.xml');
    let nameAt = -1;
    for (let i = g.byteLength - needle.byteLength; i >= 0; i--) {
      if (needle.every((v, k) => g[i + k] === v)) { nameAt = i; break; }
    }
    const cenAt = nameAt - 46;
    g[cenAt + 16] = g[cenAt + 16]! ^ 0xff;
    const p = parseMedia(g);
    expect(p.ok).toBe(true);
    if (p.ok) expect(p.value.tags.some((t) => t.key === 'CrcMismatch')).toBe(true);
    expect(sanitizeLossless(g).ok).toBe(false);
  });

  it('clean minimal docx: no findings, scrub keeps body', () => {
    const f = makeDocZip([
      ['[Content_Types].xml', '<Types/>'],
      ['word/document.xml', '<w:document><w:body><w:p><w:r><w:t>just text</w:t></w:r></w:p></w:body></w:document>'],
    ]);
    const p = parseMedia(f);
    expect(p.ok && p.value.findings).toEqual([]);
    const s = sanitizeLossless(f);
    expect(s.ok).toBe(true);
    if (s.ok) expect(dec(s.value.bytes)).toContain('just text');
  });
});
