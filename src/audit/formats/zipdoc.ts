import type { Format, ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { crc32 } from './png.js';
import { inflateRaw } from '../icc.js';

// Office documents are zips with a diary inside.
//
// docx/xlsx/pptx/epub/odt/ods/odp: the body is content, i
// dont scan it for secrets and i dont rewrite it. The leak
// is around it: docProps core/app/custom (author, company,
// manager, template path off your disk, edit minutes),
// comments + people (names, dates, the comment text),
// customXml, embedded objects, printer settings, external
// links to files on your drive, thumbnail of page one,
// settings rsids + attached template, revision author/date
// attributes + rsid attributes sprinkled through the body
// xml, epub opf creator/publisher/date/identifier, odf
// meta.xml + annotations + tracked changes. And the zip
// itself: entry timestamps, extra fields (ntfs/unix times,
// uid/gid), entry + archive comments, junk before/after.
//
// Scrub rebuilds the zip store-only-ish: kept entries keep
// their compressed bytes verbatim (no recompress, no
// inflate bomb), headers get 1980 timestamps and no extras
// or comments. Metadata parts are emptied to a valid shell
// or dropped with their rels/content-types/manifest refs
// cleaned up, body xml only loses author/date/rsid attrs
// and comment markers. Encrypted, unknown compression on a
// kept entry, crc lying, central/local disagreeing: scrub
// says no instead of guessing. Plain .zip is not claimed,
// only documents i can name from their parts.

export type ZipDocFormat =
  'docx' | 'xlsx' | 'pptx' | 'epub' | 'odt' | 'ods' | 'odp';

const MAX_ENTRIES = 4096;
const MAX_META_INFLATE = 4 * 1024 * 1024;
const MAX_PART_INFLATE = 16 * 1024 * 1024;
const UTF8 = new TextDecoder('utf-8');
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);

interface Entry {
  name: string;
  method: number;
  flags: number;
  crc: number;
  compSize: number;
  size: number;
  localOffset: number;
  dataOffset: number; // -1 until local header checked
  dosTime: number;
  dosDate: number;
  comment: string;
  extraIds: number[];
  externalAttrs: number;
  versionMadeBy: number;
}
interface Zip {
  entries: Entry[];
  cdOffset: number;
  eocdOffset: number;
  comment: string;
  warnings: string[];
  broken: string | null;
}

const u16 = (b: Uint8Array, o: number): number => b[o]! | (b[o + 1]! << 8);
const u32 = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;

function extraIds(b: Uint8Array, o: number, len: number): number[] {
  const ids: number[] = [];
  let p = o;
  while (p + 4 <= o + len) {
    ids.push(u16(b, p));
    p += 4 + u16(b, p + 2);
  }
  return ids;
}

/** zip64 sizes live in extra 0x0001, in field order, only
 *  for the fields that are 0xffffffff in the header. */
function zip64Sizes(
  b: Uint8Array, o: number, len: number,
  size: number, compSize: number, localOffset: number,
): { size: number; compSize: number; localOffset: number } {
  let p = o;
  while (p + 4 <= o + len) {
    const id = u16(b, p); const n = u16(b, p + 2);
    if (id === 0x0001) {
      let q = p + 4;
      const read64 = (): number => {
        const lo = u32(b, q); const hi = u32(b, q + 4); q += 8;
        return hi * 0x100000000 + lo;
      };
      if (size === 0xffffffff) size = read64();
      if (compSize === 0xffffffff) compSize = read64();
      if (localOffset === 0xffffffff) localOffset = read64();
    }
    p += 4 + n;
  }
  return { size, compSize, localOffset };
}

function readZip(b: Uint8Array): Zip | null {
  if (b.byteLength < 22) return null;
  // eocd: scan the tail, comment can be 64k. last plausible
  // record wins (comment could contain a fake signature).
  let eocd = -1;
  const floor = Math.max(0, b.byteLength - 22 - 0xffff);
  for (let i = b.byteLength - 22; i >= floor; i--) {
    if (u32(b, i) === 0x06054b50 && i + 22 + u16(b, i + 20) <= b.byteLength) {
      eocd = i;
      break;
    }
  }
  if (eocd < 0) return null;
  const count = u16(b, eocd + 10);
  const cdSize = u32(b, eocd + 12);
  const cdOffset = u32(b, eocd + 16);
  const commentLen = u16(b, eocd + 20);
  const z: Zip = {
    entries: [], cdOffset, eocdOffset: eocd,
    comment: UTF8.decode(b.subarray(eocd + 22, eocd + 22 + commentLen)),
    warnings: [], broken: null,
  };
  if (count > MAX_ENTRIES) {
    z.broken = `${count} entries, past my ${MAX_ENTRIES} cap`;
    return z;
  }
  if (cdOffset + cdSize > eocd) {
    z.broken = 'central directory overruns the file';
    return z;
  }
  let p = cdOffset;
  for (let i = 0; i < count; i++) {
    if (p + 46 > eocd || u32(b, p) !== 0x02014b50) {
      z.broken = 'central directory entry lying';
      return z;
    }
    const nameLen = u16(b, p + 28);
    const extraLen = u16(b, p + 30);
    const entryCommentLen = u16(b, p + 32);
    const nameAt = p + 46;
    const extraAt = nameAt + nameLen;
    const commentAt = extraAt + extraLen;
    if (commentAt + entryCommentLen > eocd) {
      z.broken = 'central directory entry overruns';
      return z;
    }
    const sizes = zip64Sizes(b, extraAt, extraLen,
      u32(b, p + 24), u32(b, p + 20), u32(b, p + 42));
    z.entries.push({
      name: UTF8.decode(b.subarray(nameAt, nameAt + nameLen)),
      method: u16(b, p + 10),
      flags: u16(b, p + 8),
      crc: u32(b, p + 16),
      compSize: sizes.compSize,
      size: sizes.size,
      localOffset: sizes.localOffset,
      dataOffset: -1,
      dosTime: u16(b, p + 12),
      dosDate: u16(b, p + 14),
      comment: UTF8.decode(b.subarray(commentAt, commentAt + entryCommentLen)),
      extraIds: extraIds(b, extraAt, extraLen),
      externalAttrs: u32(b, p + 38),
      versionMadeBy: u16(b, p + 4),
    });
    p = commentAt + entryCommentLen;
  }
  // local headers: data offset + name/method agreement.
  // central is what readers index by, local is what they
  // stream; if they disagree somebody is hiding something.
  for (const e of z.entries) {
    const o = e.localOffset;
    if (o + 30 > b.byteLength || u32(b, o) !== 0x04034b50) {
      z.broken ??= `local header missing for ${e.name}`;
      continue;
    }
    const nameLen = u16(b, o + 26);
    const extraLen = u16(b, o + 28);
    const localName = UTF8.decode(b.subarray(o + 30, o + 30 + nameLen));
    if (localName !== e.name) {
      z.broken ??= `local/central name disagree (${localName} vs ${e.name})`;
    }
    if (u16(b, o + 8) !== e.method) {
      z.broken ??= `local/central method disagree for ${e.name}`;
    }
    e.dataOffset = o + 30 + nameLen + extraLen;
    if (e.dataOffset + e.compSize > b.byteLength) {
      z.broken ??= `entry data overruns file: ${e.name}`;
    }
  }
  return z;
}

const ODF_MIMES: Record<string, ZipDocFormat> = {
  'application/vnd.oasis.opendocument.text': 'odt',
  'application/vnd.oasis.opendocument.spreadsheet': 'ods',
  'application/vnd.oasis.opendocument.presentation': 'odp',
};

function entryBytes(b: Uint8Array, e: Entry, maxOut: number): Uint8Array | null {
  if (e.dataOffset < 0 || e.flags & 1) return null;
  const raw = b.subarray(e.dataOffset, e.dataOffset + e.compSize);
  if (e.method === 0) return raw.byteLength <= maxOut ? new Uint8Array(raw) : null;
  if (e.method === 8) {
    if (e.size > maxOut) return null;
    return inflateRaw(raw, maxOut);
  }
  return null;
}

function detect(b: Uint8Array, z: Zip): ZipDocFormat | null {
  const names = new Set(z.entries.map((e) => e.name));
  if (names.has('word/document.xml')) return 'docx';
  if (names.has('xl/workbook.xml')) return 'xlsx';
  if (names.has('ppt/presentation.xml')) return 'pptx';
  const mime = z.entries.find((e) => e.name === 'mimetype');
  if (mime) {
    const bytes = entryBytes(b, mime, 256);
    const text = bytes ? UTF8.decode(bytes).trim() : '';
    if (text === 'application/epub+zip') return 'epub';
    const odf = ODF_MIMES[text];
    if (odf) return odf;
  }
  if (names.has('META-INF/container.xml')
      && z.entries.some((e) => e.name.endsWith('.opf'))) return 'epub';
  if (names.has('content.xml') && names.has('META-INF/manifest.xml')) return 'odt';
  return null;
}

export function sniffZipDoc(b: Uint8Array): ZipDocFormat | null {
  if (b.byteLength < 4 || u32(b, 0) !== 0x04034b50) return null;
  const z = readZip(b);
  return z && !z.broken ? detect(b, z) : null;
}

// ---- xml helpers (regex, no dom in a worker-free tab) ----

const unescapeXml = (s: string): string => s
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
  .replace(/&apos;/g, "'")
  .replace(/&#x([0-9a-fA-F]+);/g, (_, h: string) => String.fromCodePoint(parseInt(h, 16)))
  .replace(/&#(\d+);/g, (_, d: string) => String.fromCodePoint(Number(d)))
  .replace(/&amp;/g, '&');

const xmlText = (s: string): string =>
  unescapeXml(s.replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();

/** text of every <prefix:local>..</prefix:local> (any prefix) */
function elementTexts(xml: string, local: string): string[] {
  const re = new RegExp(
    `<(?:[A-Za-z0-9_-]+:)?${local}(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[A-Za-z0-9_-]+:)?${local}\\s*>`, 'g');
  return [...xml.matchAll(re)].map((m) => xmlText(m[1]!)).filter(Boolean);
}
function attrValues(xml: string, attr: string): string[] {
  const re = new RegExp(`\\s${attr.replace(':', '\\:')}=(?:"([^"]*)"|'([^']*)')`, 'g');
  return [...xml.matchAll(re)].map((m) => unescapeXml(m[1] ?? m[2] ?? ''));
}
const stripElements = (xml: string, names: string[]): string => {
  let out = xml;
  for (const n of names) {
    const q = n.replace(':', '\\:');
    out = out.replace(new RegExp(`<${q}(?:\\s[^>]*)?/>`, 'g'), '');
    out = out.replace(new RegExp(`<${q}(?:\\s[^>]*)?>[\\s\\S]*?</${q}\\s*>`, 'g'), '');
  }
  return out;
};
const stripAttrs = (xml: string, attrs: string[]): string => {
  let out = xml;
  for (const a of attrs) {
    out = out.replace(
      new RegExp(`\\s${a.replace(':', '\\:')}=(?:"[^"]*"|'[^']*')`, 'g'), '');
  }
  return out;
};

// ---- entry classification ----

type Action = 'keep' | 'drop' | 'empty' | 'scrub-xml' | 'refs';
interface Classified { kind: string; action: Action; shell?: string }

const XML_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n';
const SHELLS: Record<string, string> = {
  'docProps/core.xml': XML_DECL
    + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
    + ' xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"'
    + ' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>',
  'docProps/app.xml': XML_DECL
    + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"/>',
  'docProps/custom.xml': XML_DECL
    + '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/custom-properties"'
    + ' xmlns:vt="http://schemas.openxmlformats.org/officeDocument/2006/docPropsVTypes"/>',
  'meta.xml': XML_DECL
    + '<office:document-meta xmlns:office="urn:oasis:names:tc:opendocument:xmlns:office:1.0"'
    + ' xmlns:meta="urn:oasis:names:tc:opendocument:xmlns:meta:1.0"><office:meta/></office:document-meta>',
};

function classify(name: string, format: ZipDocFormat): Classified {
  const lower = name.toLowerCase();
  if (name === 'mimetype') return { kind: 'MIMETYPE', action: 'keep' };
  if (name === '[Content_Types].xml' || name.endsWith('.rels')
      || name === 'META-INF/manifest.xml') {
    return { kind: 'REFS', action: 'refs' };
  }
  if (SHELLS[name]) return { kind: 'PROPS', action: 'empty', shell: SHELLS[name] };
  if (/^docProps\/thumbnail\./i.test(name) || /^Thumbnails\//.test(name)) {
    return { kind: 'THUMBNAIL', action: 'drop' };
  }
  if (/customXml\//i.test(name)) return { kind: 'CUSTOM-XML', action: 'drop' };
  if (/\/(embeddings|activeX)\//i.test(name)) return { kind: 'EMBEDDED', action: 'drop' };
  if (/printerSettings\//i.test(name)) return { kind: 'PRINTER', action: 'drop' };
  if (/externalLinks\//i.test(name)) return { kind: 'EXTERNAL-LINK', action: 'drop' };
  if (/(^|\/)comments(Extended|Ids)?\.xml$/i.test(name)
      || /^ppt\/comments\//.test(name)
      || name === 'ppt/commentAuthors.xml'
      || /^xl\/comments\d*\.xml$/.test(name)
      || /^xl\/threadedComments\//.test(name)) {
    return { kind: 'COMMENTS', action: 'drop' };
  }
  if (/(^|\/)people\.xml$/i.test(name) || /^xl\/persons\//.test(name)) {
    return { kind: 'PEOPLE', action: 'drop' };
  }
  if (name === 'word/settings.xml' || name === 'settings.xml') {
    return { kind: 'SETTINGS', action: name === 'settings.xml' ? 'drop' : 'scrub-xml' };
  }
  if (name === 'META-INF/metadata.xml') return { kind: 'PROPS', action: 'drop' };
  if (name === 'xl/calcChain.xml') return { kind: 'CALC-CHAIN', action: 'drop' };
  if (format === 'epub' && name.endsWith('.opf')) {
    return { kind: 'OPF', action: 'scrub-xml' };
  }
  if (name === 'content.xml') return { kind: 'CONTENT', action: 'scrub-xml' };
  if (/^(word|xl|ppt)\/[^/]+\.xml$/i.test(name)
      || /^(word|xl|ppt)\/(header|footer|slides|notesSlides|charts|drawings)\/[^/]+\.xml$/i.test(name)) {
    const main = name === 'word/document.xml' || name === 'xl/workbook.xml'
      || name === 'ppt/presentation.xml';
    return { kind: main ? 'DOCUMENT' : 'PART', action: 'scrub-xml' };
  }
  if (lower.endsWith('/')) return { kind: 'DIR', action: 'keep' };
  return { kind: 'ENTRY', action: 'keep' };
}

const KNOWN_OOXML = /^(word|xl|ppt|docProps|customXml|_rels)\/|\[Content_Types\]\.xml$/i;

// ---- tag extraction per metadata carrier ----

interface Ctx {
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  format: ZipDocFormat;
  /** rel id -> target, from word/_rels/settings.xml.rels etc */
  relTargets: Map<string, string>;
}

const PROP_FIELDS: Array<[string, string]> = [
  // core.xml
  ['creator', 'Author'], ['lastModifiedBy', 'Author'],
  ['title', 'Title'], ['subject', 'Subject'], ['keywords', 'Keywords'],
  ['description', 'Comment'], ['category', 'Category'],
  ['created', 'DateTime'], ['modified', 'DateTime'],
  ['revision', 'RevisionId'], ['version', 'Version'],
  ['identifier', 'DocumentID'], ['language', 'Language'],
  // app.xml
  ['Company', 'Company'], ['Manager', 'Author'],
  ['Application', 'Software'], ['AppVersion', 'Version'],
  ['Template', 'FileName'], ['HyperlinkBase', 'FileName'],
  ['TotalTime', 'EditMinutes'], ['Pages', 'PageCount'],
  ['Words', 'WordCount'], ['Characters', 'CharCount'],
  // odf meta.xml / epub opf
  ['initial-creator', 'Author'], ['generator', 'Software'],
  ['creation-date', 'DateTime'], ['date', 'DateTime'],
  ['editing-duration', 'EditMinutes'], ['editing-cycles', 'RevisionId'],
  ['publisher', 'Company'], ['contributor', 'Author'],
];

function tagProps(ctx: Ctx, e: Entry, xml: string): void {
  for (const [local, key] of PROP_FIELDS) {
    if (key === 'Language') continue; // not a leak, dont flag
    // epub title is the book's name, visible structure like
    // pdf outlines. core.xml title is diary, that one flags.
    if (e.name.endsWith('.opf') && local === 'title') continue;
    for (const v of elementTexts(xml, local)) {
      if (v.includes('00000000-0000-0000-0000-000000000000')) continue;
      // revision 0 / TotalTime 0 is the empty state, not a diary
      if ((local === 'revision' || local === 'TotalTime'
        || local === 'editing-cycles') && v === '0') continue;
      addTag(ctx.sink, { key, offset: e.localOffset, length: 0, value: `${local}: ${v}` });
    }
  }
  // custom.xml: <property name="X"><vt:lpwstr>value</vt:lpwstr>
  for (const m of xml.matchAll(/<property[^>]*\bname="([^"]*)"[^>]*>([\s\S]*?)<\/property>/g)) {
    addTag(ctx.sink, {
      key: 'UserText', offset: e.localOffset, length: 0,
      value: `custom property ${unescapeXml(m[1]!)}: ${xmlText(m[2]!)}`,
    });
  }
  // odf user-defined + document statistics
  for (const m of xml.matchAll(/<meta:user-defined[^>]*meta:name="([^"]*)"[^>]*>([\s\S]*?)<\/meta:user-defined>/g)) {
    addTag(ctx.sink, {
      key: 'UserText', offset: e.localOffset, length: 0,
      value: `user-defined ${unescapeXml(m[1]!)}: ${xmlText(m[2]!)}`,
    });
  }
  const stats = /<meta:document-statistic[^>]*>/.exec(xml);
  if (stats) {
    addTag(ctx.sink, {
      key: 'WordCount', offset: e.localOffset, length: 0,
      value: `document statistics: ${xmlText(stats[0].replace(/<meta:document-statistic/, '')) || stats[0]}`,
    });
  }
  // epub opf meta elements: <meta name=".." content=".."/> and
  // <meta property="dcterms:modified">..</meta>. opf only:
  // odf meta.xml has meta:generator etc, already tagged above.
  if (!e.name.endsWith('.opf')) return;
  for (const m of xml.matchAll(/<meta[^>]*\bname="([^"]*)"[^>]*\bcontent="([^"]*)"[^>]*\/?>/g)) {
    addTag(ctx.sink, {
      key: 'UserText', offset: e.localOffset, length: 0,
      value: `opf meta ${unescapeXml(m[1]!)}: ${unescapeXml(m[2]!)}`,
    });
  }
  for (const v of elementTexts(xml, 'meta')) {
    if (v) addTag(ctx.sink, {
      key: 'DateTime', offset: e.localOffset, length: 0, value: `opf meta: ${v}`,
    });
  }
}

function tagBodyXml(ctx: Ctx, e: Entry, xml: string): void {
  const authors = new Set<string>();
  for (const a of ['w:author', 'w15:author', 'author']) {
    for (const v of attrValues(xml, a)) if (v) authors.add(v);
  }
  // odf annotations carry dc:creator inside content.xml
  if (e.name === 'content.xml') {
    for (const v of elementTexts(xml, 'creator')) authors.add(v);
    const annotations = (xml.match(/<office:annotation[\s>]/g) ?? []).length;
    if (annotations > 0) {
      addTag(ctx.sink, {
        key: 'AnnotationText', offset: e.localOffset, length: 0,
        value: `${annotations} annotation(s) in content.xml`,
      });
    }
    if (xml.includes('<text:tracked-changes')) {
      addTag(ctx.sink, {
        key: 'RevisionId', offset: e.localOffset, length: 0,
        value: 'tracked changes recorded in content.xml',
      });
    }
  }
  for (const v of authors) {
    addTag(ctx.sink, {
      key: 'Author', offset: e.localOffset, length: 0,
      value: `revision/comment author in ${e.name}: ${v}`,
    });
  }
  const dates = attrValues(xml, 'w:date');
  if (dates.length > 0) {
    addTag(ctx.sink, {
      key: 'DateTime', offset: e.localOffset, length: 0,
      value: `${dates.length} revision date(s) in ${e.name}, e.g. ${dates[0]}`,
    });
  }
  const rsids = (xml.match(/\sw:rsid\w*=/g) ?? []).length
    + (xml.match(/<w:rsid\s/g) ?? []).length;
  if (rsids > 0) {
    addTag(ctx.sink, {
      key: 'RevisionId', offset: e.localOffset, length: 0,
      value: `${rsids} rsid(s) in ${e.name} (editing-session fingerprint)`,
    });
  }
  const markers = (xml.match(/<w:comment(RangeStart|RangeEnd|Reference)[\s/>]/g) ?? []).length;
  if (markers > 0) {
    addTag(ctx.sink, {
      key: 'AnnotationText', offset: e.localOffset, length: 0,
      value: `${markers} comment marker(s) in ${e.name}`,
    });
  }
  if (e.name === 'word/settings.xml') {
    if (xml.includes('<w:docVars')) {
      addTag(ctx.sink, {
        key: 'UserText', offset: e.localOffset, length: 0,
        value: `docVars: ${xmlText(xml.slice(xml.indexOf('<w:docVars'), xml.indexOf('</w:docVars>')))}`,
      });
    }
    const tpl = /<w:attachedTemplate[^>]*r:id="([^"]*)"/.exec(xml);
    if (tpl) {
      const target = ctx.relTargets.get(tpl[1]!) ?? tpl[1]!;
      addTag(ctx.sink, {
        key: 'FileName', offset: e.localOffset, length: 0,
        value: `attached template: ${target}`,
      });
    }
  }
}

// ---- scrub transforms ----

function scrubBodyXml(name: string, xml: string): string {
  let out = xml;
  out = stripAttrs(out, [
    'w:author', 'w:date', 'w:initials', 'w15:author',
    'w:rsidR', 'w:rsidRPr', 'w:rsidDel', 'w:rsidP', 'w:rsidSect',
    'w:rsidTr', 'w:rsidTbl', 'w:rsidRDefault',
  ]);
  out = out.replace(/\sw:rsid\w*=(?:"[^"]*"|'[^']*')/g, '');
  out = stripElements(out, [
    'w:commentRangeStart', 'w:commentRangeEnd', 'w:commentReference',
    'w:rsids', 'w:docVars', 'w:attachedTemplate',
    'office:annotation', 'text:tracked-changes',
  ]);
  if (name.endsWith('.opf')) {
    // creator/contributor/publisher/date go, identifier is
    // required by readers so it becomes a zero uuid, title
    // stays (visible structure, like pdf outlines).
    out = stripElements(out, [
      'dc:creator', 'dc:contributor', 'dc:publisher', 'dc:date',
      'dc:description', 'dc:subject',
    ]);
    out = out.replace(
      /(<(?:[A-Za-z0-9_-]+:)?identifier(?:\s[^>]*)?>)[\s\S]*?(<\/(?:[A-Za-z0-9_-]+:)?identifier\s*>)/g,
      '$1urn:uuid:00000000-0000-0000-0000-000000000000$2');
    out = out.replace(/<meta[^>]*\bname="[^"]*"[^>]*\/?>/g, '');
    out = stripElements(out, ['meta']);
  }
  return out;
}

/** resolve a rel target against its owner part directory */
function resolveTarget(ownerDir: string, target: string): string {
  if (target.startsWith('/')) return target.slice(1);
  const parts = (ownerDir ? ownerDir.split('/') : []).concat(target.split('/'));
  const out: string[] = [];
  for (const part of parts) {
    if (part === '..') out.pop();
    else if (part !== '.' && part !== '') out.push(part);
  }
  return out.join('/');
}

function scrubRefs(name: string, xml: string, dropped: Set<string>): string {
  if (name === '[Content_Types].xml') {
    return xml.replace(/<Override[^>]*PartName="([^"]*)"[^>]*\/>/g,
      (m, part: string) => (dropped.has(part.replace(/^\//, '')) ? '' : m));
  }
  if (name === 'META-INF/manifest.xml') {
    return xml.replace(/<manifest:file-entry[^>]*manifest:full-path="([^"]*)"[^>]*\/>/g,
      (m, path: string) => (dropped.has(path) ? '' : m));
  }
  // .rels: owner is the part the rels file belongs to
  const owner = name === '_rels/.rels' ? ''
    : name.replace(/^(.*)\/_rels\/([^/]+)\.rels$/, '$1/$2');
  const ownerDir = owner.includes('/') ? owner.slice(0, owner.lastIndexOf('/')) : '';
  return xml.replace(/<Relationship[^>]*\/>/g, (m) => {
    const target = /\bTarget="([^"]*)"/.exec(m)?.[1];
    if (!target) return m;
    // file paths off the author's disk are never visible
    // structure, unlike http hyperlinks which stay.
    if (/^(file:|[A-Za-z]:[\\/]|\\\\)/i.test(unescapeXml(target))) return '';
    if (/^(https?|mailto):/i.test(target)) return m;
    return dropped.has(resolveTarget(ownerDir, unescapeXml(target))) ? '' : m;
  });
}

// ---- parse ----

interface Analyzed {
  format: ZipDocFormat;
  zip: Zip;
  classes: Map<Entry, Classified>;
  /** inflated text for entries we read, by entry */
  texts: Map<Entry, string>;
  dropped: Set<string>;
  tags: ReturnType<typeof finishTags>;
  warnings: string[];
  segments: Segment[];
  scrubBlocker: string | null;
}

function analyze(b: Uint8Array): Analyzed | null {
  const zip = readZip(b);
  if (!zip) return null;
  const format = detect(b, zip);
  if (!format) return null;
  const ctx: Ctx = {
    sink: newTagSink(), warnings: [...zip.warnings],
    format, relTargets: new Map(),
  };
  const classes = new Map<Entry, Classified>();
  const texts = new Map<Entry, string>();
  const seen = new Set<string>();
  const duplicates = new Set<Entry>();
  let scrubBlocker: string | null = zip.broken;

  for (const e of zip.entries) {
    classes.set(e, classify(e.name, format));
    if (seen.has(e.name)) {
      duplicates.add(e);
      addTag(ctx.sink, {
        key: 'DuplicateChunk', offset: e.localOffset, length: 0,
        value: `duplicate zip entry ${e.name} (readers disagree which copy wins)`,
      });
    }
    seen.add(e.name);
    if (e.name.startsWith('/') || e.name.split('/').includes('..')) {
      addTag(ctx.sink, {
        key: 'FileName', offset: e.localOffset, length: 0,
        value: `entry name escapes the package: ${e.name}`,
      });
      classes.set(e, { kind: 'ENTRY', action: 'drop' });
    }
    if (e.flags & 1) {
      addTag(ctx.sink, {
        key: 'Encrypted', offset: e.localOffset, length: 0,
        value: `encrypted entry ${e.name}; audit only, scrub refuses`,
      });
      scrubBlocker ??= `encrypted entry ${e.name}`;
    }
  }
  if (format === 'epub'
      && zip.entries.some((e) => e.name === 'META-INF/encryption.xml')) {
    addTag(ctx.sink, {
      key: 'Encrypted', offset: 0, length: 0,
      value: 'epub encryption.xml present (drm); scrub refuses',
    });
    scrubBlocker ??= 'epub encryption.xml present';
  }

  const dropped = new Set<string>();
  for (const e of zip.entries) {
    if (classes.get(e)!.action === 'drop' || duplicates.has(e)) dropped.add(e.name);
  }
  // duplicate names: first copy kept, later copies dropped,
  // so the name itself must not count as dropped for refs.
  for (const e of zip.entries) {
    if (!duplicates.has(e) && classes.get(e)!.action !== 'drop') {
      dropped.delete(e.name);
    }
  }

  // rel targets first (settings template path resolution)
  for (const e of zip.entries) {
    if (!e.name.endsWith('.rels')) continue;
    const bytes = entryBytes(b, e, MAX_META_INFLATE);
    if (!bytes) continue;
    const xml = UTF8.decode(bytes);
    texts.set(e, xml);
    for (const m of xml.matchAll(/<Relationship[^>]*>/g)) {
      const id = /\bId="([^"]*)"/.exec(m[0])?.[1];
      const target = /\bTarget="([^"]*)"/.exec(m[0])?.[1];
      if (id && target) ctx.relTargets.set(id, unescapeXml(target));
      if (target && /^(file:|[A-Za-z]:[\\/]|\\\\)/i.test(unescapeXml(target))) {
        addTag(ctx.sink, {
          key: 'FileName', offset: e.localOffset, length: 0,
          value: `external file reference: ${unescapeXml(target)}`,
        });
      }
    }
  }

  for (const e of zip.entries) {
    const c = classes.get(e)!;
    const readIt = c.action === 'empty' || c.action === 'scrub-xml'
      || c.kind === 'COMMENTS' || c.kind === 'PEOPLE'
      || c.kind === 'CUSTOM-XML' || c.kind === 'PROPS';
    if (readIt && !(e.flags & 1)) {
      const cap = c.action === 'scrub-xml' ? MAX_PART_INFLATE : MAX_META_INFLATE;
      const bytes = entryBytes(b, e, cap);
      if (!bytes) {
        ctx.warnings.push(
          `${format.toUpperCase()}: could not read ${e.name} `
          + `(method ${e.method}, ${e.size} bytes); not scanned`);
        if (c.action === 'scrub-xml' || c.action === 'empty') {
          scrubBlocker ??= `cannot read ${e.name} to scrub it`;
        }
      } else {
        if (crc32(bytes) !== e.crc) {
          addTag(ctx.sink, {
            key: 'CrcMismatch', offset: e.localOffset, length: 0,
            value: `crc mismatch in ${e.name}`,
          });
          scrubBlocker ??= `crc mismatch in ${e.name}`;
        }
        texts.set(e, UTF8.decode(bytes));
      }
    }
    const xml = texts.get(e);
    if (xml !== undefined) {
      if (c.kind === 'PROPS' || c.kind === 'OPF') tagProps(ctx, e, xml);
      else if (c.action === 'scrub-xml' || c.kind === 'COMMENTS' || c.kind === 'PEOPLE') {
        tagBodyXml(ctx, e, xml);
        if (c.kind === 'COMMENTS') {
          const text = elementTexts(xml, 't').join(' ');
          if (text) addTag(ctx.sink, {
            key: 'Comment', offset: e.localOffset, length: 0,
            value: `comment text in ${e.name}: ${text}`,
          });
        }
      } else if (c.kind === 'CUSTOM-XML') {
        addTag(ctx.sink, {
          key: 'UserText', offset: e.localOffset, length: 0,
          value: `custom xml ${e.name}: ${xmlText(xml)}`,
        });
      }
    }
    // carriers that are flagged by existing at all
    if (c.kind === 'THUMBNAIL') addTag(ctx.sink, {
      key: 'Thumbnail', offset: e.localOffset, length: 0,
      value: `embedded thumbnail ${e.name} (${e.size} bytes)`,
    });
    if (c.kind === 'EMBEDDED') addTag(ctx.sink, {
      key: 'EmbeddedObject', offset: e.localOffset, length: 0,
      value: `embedded object ${e.name} (${e.size} bytes)`,
    });
    if (c.kind === 'PRINTER') addTag(ctx.sink, {
      key: 'FileName', offset: e.localOffset, length: 0,
      value: `printer settings ${e.name} (printer/driver paths)`,
    });
    if (c.kind === 'EXTERNAL-LINK') addTag(ctx.sink, {
      key: 'FileName', offset: e.localOffset, length: 0,
      value: `external link ${e.name} (points at another file)`,
    });
    if (c.kind === 'SETTINGS' && e.name === 'settings.xml') addTag(ctx.sink, {
      key: 'UserText', offset: e.localOffset, length: 0,
      value: 'odf settings.xml (view/printer settings)',
    });
    if ((format === 'docx' || format === 'xlsx' || format === 'pptx')
        && c.kind === 'ENTRY' && !KNOWN_OOXML.test(e.name)) {
      addTag(ctx.sink, {
        key: 'UnknownElement', offset: e.localOffset, length: 0,
        value: `unknown part ${e.name} (${e.size} bytes), kept, not scanned`,
      });
    }
    if (c.action === 'keep' && e.method !== 0 && e.method !== 8 && !(e.flags & 1)) {
      ctx.warnings.push(
        `${format.toUpperCase()}: ${e.name} uses compression method `
        + `${e.method}, kept verbatim, not scanned`);
    }
    if (e.comment) addTag(ctx.sink, {
      key: 'Comment', offset: e.localOffset, length: 0,
      value: `zip entry comment on ${e.name}: ${e.comment}`,
    });
  }

  // zip-level diary: timestamps + extra fields, aggregated.
  const stamped = zip.entries.filter(
    (e) => !(e.dosDate === 0x21 && e.dosTime === 0)); // 1980-01-01 00:00
  if (stamped.length > 0) {
    const fmt = (e: Entry): string => {
      const d = e.dosDate; const t = e.dosTime;
      const pad = (n: number): string => String(n).padStart(2, '0');
      return `${1980 + (d >> 9)}-${pad((d >> 5) & 15)}-${pad(d & 31)} `
        + `${pad(t >> 11)}:${pad((t >> 5) & 63)}:${pad((t & 31) * 2)}`;
    };
    const sorted = [...stamped].sort(
      (x, y) => (x.dosDate - y.dosDate) || (x.dosTime - y.dosTime));
    addTag(ctx.sink, {
      key: 'DateTime', offset: zip.cdOffset, length: 0,
      value: `zip entry timestamps ${fmt(sorted[0]!)} .. `
        + `${fmt(sorted[sorted.length - 1]!)} (${stamped.length} entries)`,
    });
  }
  const extraKinds = new Map<number, number>();
  for (const e of zip.entries) {
    for (const id of e.extraIds) extraKinds.set(id, (extraKinds.get(id) ?? 0) + 1);
  }
  const EXTRA_NAMES: Record<number, string> = {
    0x5455: 'UT timestamp', 0x000a: 'NTFS timestamps',
    0x7875: 'unix uid/gid', 0x7855: 'unix uid/gid',
    0x756e: 'unix timestamps', 0x0001: 'zip64 sizes',
  };
  for (const [id, n] of extraKinds) {
    if (id === 0x0001) continue; // sizes, not a leak
    addTag(ctx.sink, {
      key: 'UnknownElement', offset: zip.cdOffset, length: 0,
      value: `zip extra field ${EXTRA_NAMES[id] ?? `0x${id.toString(16)}`} on ${n} entr${n === 1 ? 'y' : 'ies'}`,
    });
  }
  if (zip.comment) addTag(ctx.sink, {
    key: 'Comment', offset: zip.eocdOffset, length: 0,
    value: `zip archive comment: ${zip.comment}`,
  });
  const firstLocal = Math.min(...zip.entries.map((e) => e.localOffset));
  if (firstLocal > 0) {
    addTag(ctx.sink, {
      key: 'JunkBytes', offset: 0, length: firstLocal,
      value: `prefix bytes before zip: ${bytesPreview(b.subarray(0, firstLocal), 48)}`,
    });
  }
  const eocdEnd = zip.eocdOffset + 22 + enc(zip.comment).byteLength;
  if (eocdEnd < b.byteLength) {
    const tail = b.subarray(eocdEnd);
    if (tail.some((x) => x > 0x20)) addTag(ctx.sink, {
      key: 'JunkBytes', offset: eocdEnd, length: tail.byteLength,
      value: `trailing bytes: ${bytesPreview(tail, 48)}`,
    });
  }

  const segments: Segment[] = [];
  for (const e of zip.entries) {
    if (e.dataOffset < 0) continue;
    let end = e.dataOffset + e.compSize;
    if (e.flags & 0x08) { // data descriptor, maybe signed
      end += u32(b, end) === 0x08074b50 ? 16 : 12;
    }
    const c = classes.get(e)!;
    pushSegment(segments, {
      offset: e.localOffset, length: Math.min(end, b.byteLength) - e.localOffset,
      kind: c.kind, label: e.name,
      classification: c.action === 'drop' || c.action === 'empty'
        || c.kind === 'COMMENTS' || c.kind === 'PEOPLE' ? 'metadata' : 'structural',
    });
  }
  pushSegment(segments, {
    offset: zip.cdOffset, length: zip.eocdOffset - zip.cdOffset,
    kind: 'CENTRAL-DIR', label: 'zip central directory', classification: 'structural',
  });
  pushSegment(segments, {
    offset: zip.eocdOffset, length: Math.min(eocdEnd, b.byteLength) - zip.eocdOffset,
    kind: 'EOCD', label: 'zip end of central directory', classification: 'structural',
  });
  if (eocdEnd < b.byteLength) {
    pushSegment(segments, {
      offset: eocdEnd, length: b.byteLength - eocdEnd,
      kind: 'TRAILING', label: 'bytes after zip', classification: 'trailing',
    });
  }
  segments.sort((x, y) => x.offset - y.offset || y.length - x.length);

  return {
    format, zip, classes, texts, dropped,
    tags: finishTags(ctx.sink),
    warnings: capWarnings(ctx.warnings),
    segments, scrubBlocker,
  };
}

export function parseZipDoc(b: Uint8Array): Result<ParsedMedia> {
  const a = analyze(b);
  if (!a) return err('UNKNOWN_FORMAT', 'not a docx/xlsx/pptx/epub/odf document');
  if (a.zip.broken && a.zip.entries.length === 0) {
    return err('MALFORMED', `ZIP: ${a.zip.broken}`);
  }
  const coverage = computeCoverage(b, segmentIntervals(a.segments));
  const findings = classifyTags(a.tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  const warnings = [...a.warnings];
  if (a.zip.broken) warnings.push(`ZIP: ${a.zip.broken}; scrub refuses`);
  return ok({
    format: a.format as Format, segments: a.segments, tags: a.tags,
    findings, warnings: capWarnings(warnings), coverage,
  });
}

// ---- scrub: rebuild the zip ----

export function planZipDocScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const a = analyze(b);
  if (!a) return err('UNKNOWN_FORMAT', 'not a docx/xlsx/pptx/epub/odf document');
  if (a.scrubBlocker) {
    return err('MALFORMED',
      `${a.format.toUpperCase()}: ${a.scrubBlocker}; scrub refuses instead of guessing`);
  }
  const removed: string[] = [];
  const note = (kind: string): void => {
    if (!removed.includes(kind)) removed.push(kind);
  };
  interface OutEntry {
    name: string; method: number; crc: number;
    comp: Uint8Array; size: number;
  }
  const out: OutEntry[] = [];
  const seen = new Set<string>();
  for (const e of a.zip.entries) {
    const c = a.classes.get(e)!;
    if (seen.has(e.name)) { note('DUPLICATE-ENTRY'); continue; }
    seen.add(e.name);
    if (c.action === 'drop') { note(c.kind); continue; }
    if (c.action === 'empty') {
      const data = enc(c.shell!);
      out.push({ name: e.name, method: 0, crc: crc32(data), comp: data, size: data.byteLength });
      note(c.kind);
      continue;
    }
    if (c.action === 'scrub-xml' || c.action === 'refs') {
      const xml = a.texts.get(e)
        ?? (() => {
          const bytes = entryBytes(b, e, MAX_PART_INFLATE);
          return bytes ? UTF8.decode(bytes) : null;
        })();
      if (xml === null) {
        return err('MALFORMED',
          `${a.format.toUpperCase()}: cannot read ${e.name} to scrub it; refusing`);
      }
      if (crc32(enc(xml)) !== e.crc) {
        // utf8 round-trip changed bytes (invalid sequences):
        // rewriting would corrupt text i cant even decode.
        return err('MALFORMED',
          `${a.format.toUpperCase()}: ${e.name} is not clean utf-8; scrub refuses`);
      }
      const cleaned = c.action === 'refs'
        ? scrubRefs(e.name, xml, a.dropped)
        : scrubBodyXml(e.name, xml);
      if (cleaned !== xml) note(c.kind === 'REFS' ? 'REFS' : c.kind);
      const data = enc(cleaned);
      out.push({ name: e.name, method: 0, crc: crc32(data), comp: data, size: data.byteLength });
      continue;
    }
    // keep: compressed bytes verbatim, header rebuilt clean
    out.push({
      name: e.name, method: e.method, crc: e.crc,
      comp: b.subarray(e.dataOffset, e.dataOffset + e.compSize),
      size: e.size,
    });
  }
  // epub/odf: mimetype first, stored (it already is stored
  // in valid files; force method 0 by re-storing its bytes)
  const mimeIdx = out.findIndex((e) => e.name === 'mimetype');
  if (mimeIdx > 0) {
    const [mime] = out.splice(mimeIdx, 1);
    out.unshift(mime!);
    note('MIMETYPE-ORDER');
  }
  if (a.zip.comment || a.zip.entries.some((e) => e.comment)) note('ZIP-COMMENT');
  if (a.zip.entries.some((e) => e.extraIds.some((id) => id !== 0x0001))) {
    note('ZIP-EXTRA');
  }
  if (a.zip.entries.some((e) => !(e.dosDate === 0x21 && e.dosTime === 0))) {
    note('ZIP-TIMESTAMPS');
  }

  const local: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  for (const e of out) {
    const nameBytes = enc(e.name);
    const head = new Uint8Array(30 + nameBytes.byteLength);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, 0x04034b50, true);
    dv.setUint16(4, 20, true);
    dv.setUint16(6, 0x0800, true); // utf-8 names
    dv.setUint16(8, e.method, true);
    dv.setUint16(10, 0, true); // 1980-01-01 00:00:00
    dv.setUint16(12, 0x21, true);
    dv.setUint32(14, e.crc, true);
    dv.setUint32(18, e.comp.byteLength, true);
    dv.setUint32(22, e.size, true);
    dv.setUint16(26, nameBytes.byteLength, true);
    head.set(nameBytes, 30);
    local.push(head, e.comp);

    const cen = new Uint8Array(46 + nameBytes.byteLength);
    const cv = new DataView(cen.buffer);
    cv.setUint32(0, 0x02014b50, true);
    cv.setUint16(4, 20, true);
    cv.setUint16(6, 20, true);
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, e.method, true);
    cv.setUint16(12, 0, true);
    cv.setUint16(14, 0x21, true);
    cv.setUint32(16, e.crc, true);
    cv.setUint32(20, e.comp.byteLength, true);
    cv.setUint32(24, e.size, true);
    cv.setUint16(28, nameBytes.byteLength, true);
    cv.setUint32(42, offset, true);
    cen.set(nameBytes, 46);
    central.push(cen);
    offset += head.byteLength + e.comp.byteLength;
  }
  const cdSize = central.reduce((s, c) => s + c.byteLength, 0);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);
  ev.setUint16(8, out.length, true);
  ev.setUint16(10, out.length, true);
  ev.setUint32(12, cdSize, true);
  ev.setUint32(16, offset, true);
  const parts = [...local, ...central, end];
  const bytes = new Uint8Array(parts.reduce((s, p) => s + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { bytes.set(p, o); o += p.byteLength; }
  const warnings = [...a.warnings];
  if (a.dropped.has('xl/externalLinks/externalLink1.xml')
      || [...a.dropped].some((n) => n.includes('externalLinks'))) {
    warnings.push('external links dropped; formulas pointing at them will break');
  }
  return ok({ bytes, removed, warnings });
}
