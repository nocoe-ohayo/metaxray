import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, LATIN1, newTagSink, addTag, addTags, finishTags, capWarnings,
  MAX_SEGMENTS, previewText,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { xmpTags } from '../xmp.js';

// SVG metadata audit. This is a byte scanner, not an XML parser, on
// purpose: a real XML parser is exactly what XXE / billion-laughs
// attacks want, and we never need entity expansion to find metadata.
// Nothing here resolves entities, fetches external DTDs, or runs
// script. We scan the raw bytes (latin1, so string index == byte
// offset) for the carriers that leak: <metadata> (RDF/EXIF/XMP inside),
// <title>/<desc>, comments, DOCTYPE entity declarations, processing
// instructions, and editor-namespace attributes (inkscape:label,
// sodipodi:docname, ...). Drawing elements, <script>, <style> and
// <text> are visible content/function, not metadata: scrub leaves them
// byte-for-byte alone, and the scanner does not look inside
// script/style/CDATA, so a "<title>" string in a script is not
// mistaken for a metadata element (and never gets cut out of it).

const REMOVE_ELEMENTS = new Set(['metadata', 'title', 'desc']);
// Namespaced metadata vocabularies, wherever they appear (normally
// inside <metadata>, but a stray <dc:creator> still leaks).
const META_PREFIXES = new Set(['rdf', 'dc', 'cc', 'exif', 'xmp', 'xmpmm', 'photoshop', 'tiff']);
// Attribute prefixes that are editor state / metadata, not rendering.
const META_ATTR_PREFIXES = new Set([
  'inkscape', 'sodipodi', 'dc', 'cc', 'rdf', 'exif', 'xmp', 'xmpmm',
]);
const RAW_ELEMENTS = new Set(['script', 'style']);

interface Span { start: number; end: number; kind: string; label: string }

const utf8 = (b: Uint8Array): string =>
  new TextDecoder('utf-8', { fatal: false }).decode(b);

function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9a-fA-F]+|#\d+|amp|lt|gt|quot|apos);/g, (m, body: string) => {
    if (body === 'amp') return '&';
    if (body === 'lt') return '<';
    if (body === 'gt') return '>';
    if (body === 'quot') return '"';
    if (body === 'apos') return "'";
    const cp = body.startsWith('#x') ? parseInt(body.slice(2), 16) : parseInt(body.slice(1), 10);
    return Number.isFinite(cp) && cp >= 0 && cp <= 0x10ffff
      ? String.fromCodePoint(cp) : m;
  });
}
const innerText = (xml: string): string =>
  decodeEntities(xml.replace(/<[^>]*>/g, ' ')).replace(/\s+/g, ' ').trim();

/** End (exclusive) of a <!DOCTYPE ...> starting at i, honouring the
 *  [ internal subset ] and quoted strings inside it. -1 if unterminated. */
function doctypeEnd(text: string, i: number): number {
  let depth = 0; let quote = '';
  for (let j = i + 2; j < text.length; j++) {
    const c = text[j]!;
    if (quote) { if (c === quote) quote = ''; continue; }
    if (c === '"' || c === "'") quote = c;
    else if (c === '[') depth++;
    else if (c === ']') depth = Math.max(0, depth - 1);
    else if (c === '>' && depth === 0) return j + 1;
  }
  return -1;
}

/** Is this an SVG document? Prolog (xml decl / comments / PI /
 *  DOCTYPE) then an <svg> root. An HTML page with inline <svg> is
 *  not an SVG file and stays unknown-format. Bounded prolog scan. */
export function sniffSvg(b: Uint8Array): boolean {
  let i = 0;
  if (b.byteLength >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) i = 3;
  const text = LATIN1.decode(b.subarray(i, Math.min(b.byteLength, i + 256 * 1024)));
  let j = 0;
  for (;;) {
    while (j < text.length && /\s/.test(text[j]!)) j++;
    if (text.startsWith('<?', j)) {
      const end = text.indexOf('?>', j + 2);
      if (end < 0) return false;
      j = end + 2;
    } else if (text.startsWith('<!--', j)) {
      const end = text.indexOf('-->', j + 4);
      if (end < 0) return false;
      j = end + 3;
    } else if (/^<!doctype/i.test(text.slice(j, j + 9))) {
      const end = doctypeEnd(text, j);
      if (end < 0) return false;
      j = end;
    } else break;
  }
  return /^<([A-Za-z_][\w.-]*:)?svg(?=[\s/>])/.test(text.slice(j, j + 64));
}

interface OpenEl { name: string; local: string; removeSpan?: Span }

export function parseSvg(b: Uint8Array): Result<ParsedMedia> {
  const text = LATIN1.decode(b);
  const sink = newTagSink();
  const warnings: string[] = [];
  const spans: Span[] = [];       // metadata removal spans
  let trailing: Span | null = null;
  const stack: OpenEl[] = [];
  let rootSeen = false;
  let rootClosedAt = -1;
  let dimensions: { width: number; height: number } | undefined;
  let sawScript = false; let sawStyle = false;
  let externalRefs = 0; let embeddedImages = 0; let eventAttrs = 0;
  const entityRefs = new Set<string>();

  const inRemoved = (): boolean => stack.some((e) => e.removeSpan);
  const addSpan = (span: Span): void => { spans.push(span); };

  // Pull the human-meaningful fields out of a <metadata> block: XMP
  // GPS/owner/provenance via the shared packet scanner, plus the RDF
  // Dublin Core / geo fields Inkscape and friends actually write.
  const metadataTags = (start: number, end: number): void => {
    const slice = b.subarray(start, end);
    addTags(sink, xmpTags(slice, start, end - start));
    const xml = utf8(slice);
    const grab = (re: RegExp, key: string): void => {
      for (const m of xml.matchAll(re)) {
        const v = innerText(m[1] ?? '');
        if (v) addTag(sink, { key, value: v, offset: start, length: end - start });
      }
    };
    grab(/<dc:creator[^>]*>([\s\S]*?)<\/dc:creator>/g, 'Author');
    grab(/<dc:date[^>]*>([\s\S]*?)<\/dc:date>/g, 'CreateDate');
    grab(/<dc:rights[^>]*>([\s\S]*?)<\/dc:rights>/g, 'Copyright');
    grab(/<dc:title[^>]*>([\s\S]*?)<\/dc:title>/g, 'Title');
    grab(/<dc:description[^>]*>([\s\S]*?)<\/dc:description>/g, 'Description');
    grab(/CreatorTool\s*=\s*"([^"]*)"/g, 'Software');
    const lat = /<geo:lat[^>]*>([^<]+)</.exec(xml)?.[1]?.trim();
    const lon = /<geo:long[^>]*>([^<]+)</.exec(xml)?.[1]?.trim();
    if (lat && lon) {
      addTag(sink, { key: 'GPSPosition', value: `${lat}, ${lon}`,
        offset: start, length: end - start });
    }
  };

  const closeElement = (name: string, closeStart: number, closeEnd: number): void => {
    // Find the matching open element; anything still open above it is
    // unclosed (malformed) — its removal span ends where this close
    // tag starts, so scrub cannot eat the rest of the drawing.
    for (let k = stack.length - 1; k >= 0; k--) {
      if (stack[k]!.name !== name) continue;
      for (let m = stack.length - 1; m > k; m--) {
        const orphan = stack[m]!;
        if (orphan.removeSpan) {
          orphan.removeSpan.end = closeStart;
          addSpan(orphan.removeSpan);
          warnings.push(`SVG: unclosed <${orphan.name}>; scrub removes up to </${name}>.`);
        }
      }
      const el = stack[k]!;
      stack.length = k;
      if (el.removeSpan) {
        el.removeSpan.end = closeEnd;
        addSpan(el.removeSpan);
        if (el.local === 'metadata') metadataTags(el.removeSpan.start, closeEnd);
      }
      if (stack.length === 0 && rootSeen) rootClosedAt = closeEnd;
      return;
    }
    warnings.push(`SVG: stray closing tag </${name}> ignored.`);
  };

  let i = 0;
  if (b.byteLength >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) i = 3;
  while (i < text.length) {
    const lt = text.indexOf('<', i);
    if (lt < 0) break;
    // Custom entity references in kept text: after the DOCTYPE goes,
    // these are undefined. We never expand them (that is the XXE
    // hole); just remember to warn.
    if (!inRemoved()) {
      for (const m of text.slice(i, lt).matchAll(/&([A-Za-z_][\w.-]*);/g)) {
        if (!['amp', 'lt', 'gt', 'quot', 'apos'].includes(m[1]!)) entityRefs.add(m[1]!);
      }
    }
    i = lt;
    if (rootClosedAt >= 0) break; // trailing handled after the loop

    if (text.startsWith('<!--', i)) {
      const end = text.indexOf('-->', i + 4);
      const spanEnd = end < 0 ? text.length : end + 3;
      if (end < 0) warnings.push('SVG: unterminated comment; scrub removes to end of file.');
      if (!inRemoved()) {
        addSpan({ start: i, end: spanEnd, kind: 'COMMENT', label: 'XML comment' });
        addTag(sink, { key: 'Comment', offset: i, length: spanEnd - i,
          value: innerText(utf8(b.subarray(i + 4, end < 0 ? spanEnd : end))) || '(empty comment)' });
      }
      i = spanEnd; continue;
    }
    if (text.startsWith('<![CDATA[', i)) {
      const end = text.indexOf(']]>', i + 9);
      if (end < 0) { warnings.push('SVG: unterminated CDATA section.'); break; }
      i = end + 3; continue; // content is literal text, never scanned
    }
    if (/^<!doctype/i.test(text.slice(i, i + 9))) {
      const end = doctypeEnd(text, i);
      const spanEnd = end < 0 ? text.length : end;
      if (end < 0) warnings.push('SVG: unterminated DOCTYPE; scrub removes to end of file.');
      const body = text.slice(i, spanEnd);
      const hasEntity = /<!ENTITY/i.test(body);
      const hasExternal = /\b(SYSTEM|PUBLIC)\b/.test(body);
      if (!inRemoved()) {
        addSpan({ start: i, end: spanEnd, kind: 'DOCTYPE', label: 'DOCTYPE' });
        addTag(sink, {
          key: hasEntity || hasExternal ? 'XxeDoctype' : 'SvgDoctype',
          offset: i, length: spanEnd - i,
          value: hasEntity || hasExternal
            ? `DOCTYPE with ${hasEntity ? 'ENTITY declarations' : 'external DTD'}`
              + `${hasExternal ? ' (SYSTEM/PUBLIC)' : ''}: ${previewText(body, 120)}`
            : previewText(body, 120),
        });
      }
      i = spanEnd; continue;
    }
    if (text.startsWith('<!', i)) {
      // Bogus declaration (<!ENTITY ...> outside a DOCTYPE, etc.).
      const end = text.indexOf('>', i + 2);
      const spanEnd = end < 0 ? text.length : end + 1;
      if (!inRemoved()) {
        addSpan({ start: i, end: spanEnd, kind: 'DOCTYPE', label: 'markup declaration' });
        addTag(sink, { key: 'XxeDoctype', offset: i, length: spanEnd - i,
          value: `stray markup declaration: ${previewText(text.slice(i, spanEnd), 120)}` });
      }
      i = spanEnd; continue;
    }
    if (text.startsWith('<?', i)) {
      const end = text.indexOf('?>', i + 2);
      const spanEnd = end < 0 ? text.length : end + 2;
      const target = /^<\?([A-Za-z_][\w.-]*)/.exec(text.slice(i, i + 64))?.[1] ?? '';
      // The xml declaration itself is structural and stays. Every
      // other PI (xml-stylesheet with a local path, editor PIs) goes.
      if (!(target.toLowerCase() === 'xml' && !rootSeen && stack.length === 0)
          && !inRemoved()) {
        addSpan({ start: i, end: spanEnd, kind: 'PI', label: `<?${target}?>` });
        addTag(sink, { key: 'SvgProcessingInstruction', offset: i,
          length: spanEnd - i, value: previewText(text.slice(i, spanEnd), 120) });
      }
      i = spanEnd; continue;
    }
    if (text.startsWith('</', i)) {
      const m = /^<\/([A-Za-z_][\w:.-]*)\s*>/.exec(text.slice(i, i + 256));
      if (!m) { i += 2; continue; }
      closeElement(m[1]!, i, i + m[0].length);
      i += m[0].length; continue;
    }
    const m = /^<([A-Za-z_][\w:.-]*)/.exec(text.slice(i, i + 256));
    if (!m) { i += 1; continue; } // a literal '<' in text
    const name = m[1]!;
    const local = name.includes(':') ? name.slice(name.indexOf(':') + 1) : name;
    const prefix = name.includes(':') ? name.slice(0, name.indexOf(':')) : '';
    // Find the end of the start tag, honouring quoted attr values.
    let j = i + m[0].length; let quote = '';
    while (j < text.length) {
      const c = text[j]!;
      if (quote) { if (c === quote) quote = ''; }
      else if (c === '"' || c === "'") quote = c;
      else if (c === '>') break;
      j++;
    }
    if (j >= text.length) {
      warnings.push(`SVG: unterminated <${name}> tag at end of file.`);
      break;
    }
    const tagEnd = j + 1;
    const selfClosing = text[j - 1] === '/';
    const isRoot = !rootSeen && stack.length === 0;
    if (isRoot) {
      if (local !== 'svg') return err('UNKNOWN_FORMAT', 'SVG: root element is not <svg>', i);
      rootSeen = true;
    }

    const removed = !inRemoved()
      && (REMOVE_ELEMENTS.has(local) || META_PREFIXES.has(prefix));
    if (removed) {
      const kind = local === 'metadata' ? 'METADATA'
        : local === 'title' ? 'TITLE' : local === 'desc' ? 'DESC' : 'METADATA';
      const span: Span = { start: i, end: tagEnd, kind, label: `<${name}>` };
      if (local === 'metadata' || META_PREFIXES.has(prefix)) {
        addTag(sink, { key: 'SvgMetadata', offset: i, length: 0,
          value: `<${name}> element (RDF/EXIF/XMP carrier)` });
      }
      if (selfClosing) {
        addSpan(span);
        if (local === 'metadata') metadataTags(i, tagEnd);
      } else {
        stack.push({ name, local, removeSpan: span });
      }
      i = tagEnd; continue;
    }

    if (!inRemoved()) {
      // Attribute scan (only on kept elements): editor/metadata attrs
      // are removal spans inside the tag; rendering attrs stay.
      const attrText = text.slice(i + m[0].length, selfClosing ? j - 1 : j);
      const attrBase = i + m[0].length;
      for (const am of attrText.matchAll(
        /(\s+)([A-Za-z_][\w:.-]*)\s*(?:=\s*("[^"]*"|'[^']*'))?/g)) {
        const attrName = am[2]!;
        const attrPrefix = attrName.includes(':')
          ? attrName.slice(0, attrName.indexOf(':')) : '';
        const value = (am[3] ?? '').slice(1, -1);
        if (META_ATTR_PREFIXES.has(attrPrefix) || attrName === 'xml:base') {
          const start = attrBase + am.index!;
          addSpan({ start, end: start + am[0].length, kind: 'ATTR',
            label: `${attrName} attribute` });
          addTag(sink, { key: 'EditorAttribute', offset: start,
            length: am[0].length,
            value: `${attrName}="${decodeEntities(utf8(Uint8Array.from(value, (c) => c.charCodeAt(0))))}"` });
          continue;
        }
        if (/^on/i.test(attrName)) eventAttrs++;
        if ((attrName === 'href' || attrName === 'xlink:href') && value) {
          if (/^(https?:)?\/\//i.test(value) || /^file:/i.test(value)) externalRefs++;
          else if (/^data:image\//i.test(value)) embeddedImages++;
        }
        if (isRoot && (attrName === 'width' || attrName === 'height')) {
          const n = Number.parseFloat(value);
          if (Number.isFinite(n) && n > 0) {
            dimensions = { width: dimensions?.width ?? 0, height: dimensions?.height ?? 0 };
            if (attrName === 'width') dimensions.width = Math.round(n);
            else dimensions.height = Math.round(n);
          }
        }
        if (isRoot && attrName === 'viewBox' && !dimensions) {
          const parts = value.trim().split(/[\s,]+/).map(Number);
          if (parts.length === 4 && parts[2]! > 0 && parts[3]! > 0) {
            dimensions = { width: Math.round(parts[2]!), height: Math.round(parts[3]!) };
          }
        }
      }
    }

    if (selfClosing) {
      if (isRoot) rootClosedAt = tagEnd;
      i = tagEnd; continue;
    }
    stack.push({ name, local });
    i = tagEnd;
    if (RAW_ELEMENTS.has(local) && !inRemoved()) {
      // Script/style bodies are raw text: never scanned for metadata,
      // never scrubbed. (In XML a literal "</script>" in a string
      // really does end the element, so searching for it is correct.)
      if (local === 'script') sawScript = true; else sawStyle = true;
      const close = text.toLowerCase().indexOf(`</${name.toLowerCase()}`, i);
      if (close < 0) {
        warnings.push(`SVG: unclosed <${name}>; rest of file treated as its body.`);
        i = text.length;
        stack.pop();
        break;
      }
      i = close; // main loop handles the close tag
    }
  }

  if (!rootSeen) return err('UNKNOWN_FORMAT', 'SVG: no <svg> root element found');
  // Anything still open at EOF: removal spans run to EOF (or to the
  // root close, handled above); kept elements just mean malformed XML.
  for (const el of stack) {
    if (el.removeSpan) {
      el.removeSpan.end = text.length;
      addSpan(el.removeSpan);
      warnings.push(`SVG: unclosed <${el.name}>; scrub removes to end of file.`);
      if (el.local === 'metadata') metadataTags(el.removeSpan.start, text.length);
    }
  }
  if (rootClosedAt >= 0 && rootClosedAt < text.length) {
    const rest = text.slice(rootClosedAt);
    if (rest.trim() !== '') {
      trailing = { start: rootClosedAt, end: text.length, kind: 'TRAILING',
        label: 'bytes after </svg>' };
      addTag(sink, { key: 'TrailingData', offset: rootClosedAt,
        length: text.length - rootClosedAt,
        value: `${text.length - rootClosedAt} byte(s) after </svg>: ${previewText(rest.trim(), 80)}` });
    }
  }
  // Title/desc values: read them back from their spans now that the
  // spans are final (nested markup stripped, entities decoded).
  for (const span of spans) {
    if (span.kind !== 'TITLE' && span.kind !== 'DESC') continue;
    const raw = utf8(b.subarray(span.start, span.end));
    const value = innerText(raw.replace(/^<[^>]*>/, '').replace(/<\/[^>]*>$/, ''));
    addTag(sink, { key: span.kind === 'TITLE' ? 'Title' : 'Description',
      offset: span.start, length: span.end - span.start,
      value: value || '(empty)' });
  }
  if (sawScript || sawStyle || eventAttrs > 0) {
    warnings.push('SVG: <script>/<style>/event-handler content is kept as-is '
      + '(it is function, not metadata) — only share SVGs from people you trust.');
  }
  if (externalRefs > 0) {
    warnings.push(`SVG: ${externalRefs} external reference(s) (http/file href) kept; `
      + 'opening the file may fetch them.');
  }
  if (embeddedImages > 0) {
    warnings.push(`SVG: ${embeddedImages} embedded data: image(s) kept; their own `
      + 'EXIF is inside the base64 and not audited here.');
  }
  if (entityRefs.size > 0) {
    warnings.push('SVG: text uses custom entities ('
      + [...entityRefs].slice(0, 4).map((e) => `&${e};`).join(', ')
      + '); scrub removes the DOCTYPE that defines them, so strict XML '
      + 'parsers may reject the result. Entities are never expanded here.');
  }
  warnings.push('SVG: visible text, script and style are not metadata and are '
    + 'not scrubbed; <title>/<desc> removal also removes accessibility text.');

  // Segments: removal spans (metadata) + the gaps between them
  // (drawing). Spans separated only by whitespace merge, so a flood
  // of comments cannot blow the segment cap.
  const sorted = [...spans, ...(trailing ? [trailing] : [])]
    .sort((a, c) => a.start - c.start);
  const merged: Span[] = [];
  for (const span of sorted) {
    const last = merged[merged.length - 1];
    if (last && span.start <= last.end) {
      last.end = Math.max(last.end, span.end);
    } else if (last && last.kind !== 'TRAILING' && span.kind !== 'TRAILING'
        && /^\s*$/.test(text.slice(last.end, span.start))) {
      last.end = span.end;
      if (last.kind !== span.kind) last.kind = 'METADATA';
    } else merged.push({ ...span });
  }
  const segments: Segment[] = [];
  let cursor = 0;
  for (const span of merged) {
    if (span.start > cursor) {
      segments.push({ offset: cursor, length: span.start - cursor, kind: 'SVG',
        label: 'SVG drawing', classification: 'image' });
    }
    segments.push({ offset: span.start, length: span.end - span.start,
      kind: span.kind, label: span.label,
      classification: span.kind === 'TRAILING' ? 'trailing' : 'metadata' });
    cursor = Math.max(cursor, span.end);
  }
  if (cursor < text.length) {
    segments.push({ offset: cursor, length: text.length - cursor, kind: 'SVG',
      label: 'SVG drawing', classification: 'image' });
  }
  if (segments.length > MAX_SEGMENTS) {
    return err('MALFORMED', `SVG: more than ${MAX_SEGMENTS} metadata spans`);
  }
  const tags = finishTags(sink);
  const coverage = computeCoverage(b, segmentIntervals(segments));
  const findings = classifyTags(tags);
  const unacc = unaccountedFinding(coverage);
  if (unacc) findings.push(unacc);
  return ok({
    format: 'svg',
    ...(dimensions && dimensions.width > 0 && dimensions.height > 0
      ? { dimensions } : {}),
    segments, tags, findings, warnings: capWarnings(warnings), coverage,
  });
}
