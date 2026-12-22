import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// RTF audit + scrub plan.
//
// Word documents in a trench coat. The body text is content,
// not metadata, i dont scan it and i dont touch it. The
// header destinations are the leak: {\info} with author /
// company / manager / operator / dates / edit minutes,
// {\*\generator} naming the app + version, {\*\userprops}
// custom properties, {\*\revtbl} reviewer names,
// {\*\rsidtbl} + inline \rsidN revision-save ids (a
// fingerprint of your editing sessions), {\*\template} the
// attached template path off your disk, {\filetbl} file
// paths, {\*\datastore} custom xml data, and annotation
// groups with author names on them.
//
// Scrub cuts those groups whole and the inline rsid control
// words, everything else byte for byte, so the document
// opens the same minus the diary. Unknown \* destinations
// stay: some of them are shapes, and cutting a shape to
// scrub metadata would be lying about "content unchanged".
// Hyperlink urls stay too, visible structure, same call as
// pdf links. Unbalanced braces / \bin overrunning the file:
// scrub refuses, i cant tell where groups end.

const DROP_GROUPS: Record<string, string> = {
  info: 'Info', generator: 'Software', userprops: 'UserText',
  revtbl: 'Author', rsidtbl: 'RevisionId', annotation: 'AnnotationText',
  datastore: 'EmbeddedFile', filetbl: 'FileName', template: 'FileName',
};
const INFO_FIELDS: Record<string, string> = {
  title: 'Title', subject: 'Subject', author: 'Author',
  manager: 'Author', company: 'Company', operator: 'Author',
  category: 'Category', keywords: 'Keywords', comment: 'Comment',
  doccomm: 'Comment', hlinkbase: 'FileName', version: 'Version',
  id: 'DocumentID', edmins: 'EditMinutes', nofpages: 'PageCount',
  nofwords: 'WordCount', nofchars: 'CharCount',
  creatim: 'DateTime', revtim: 'DateTime',
  printim: 'DateTime', buptim: 'DateTime',
};
const RSID_WORDS = new Set([
  'rsid', 'insrsid', 'delrsid', 'charrsid', 'pararsid',
  'sectrsid', 'tblrsid', 'stylesrsid',
]);

export function sniffRtf(b: Uint8Array): boolean {
  let o = 0;
  if (b.byteLength >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) {
    o = 3; // bom, some writers
  }
  return LATIN1.decode(b.subarray(o, o + 5)) === '{\\rtf';
}

interface Span { offset: number; length: number; kind: string }
interface Walk {
  dropSpans: Span[];
  rsidSpans: Span[];
  rootEnd: number; // offset just past root group's closing brace
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  broken: string | null;
}

// Decode the plain text of an rtf span for tag values:
// \'hh bytes, \uN unicode (fallback char skipped per \uc),
// escaped braces, everything else control-shaped dropped.
function rtfText(s: string): string {
  let out = '';
  let ucSkip = 1;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === '{' || c === '}') continue;
    if (c !== '\\') { out += c; continue; }
    const next = s[i + 1] ?? '';
    if (next === "'" && /^[0-9a-fA-F]{2}$/.test(s.slice(i + 2, i + 4))) {
      out += String.fromCharCode(parseInt(s.slice(i + 2, i + 4), 16));
      i += 3;
      continue;
    }
    if (next === '{' || next === '}' || next === '\\') {
      out += next; i++; continue;
    }
    const m = /^\\([a-zA-Z]+)(-?\d+)? ?/.exec(s.slice(i));
    if (m) {
      if (m[1] === 'uc' && m[2] !== undefined) ucSkip = Number(m[2]);
      if (m[1] === 'u' && m[2] !== undefined) {
        let cp = Number(m[2]);
        if (cp < 0) cp += 65536;
        out += String.fromCharCode(cp);
        i += m[0].length - 1 + ucSkip;
        continue;
      }
      if (m[1] === 'par' || m[1] === 'line') out += ' ';
      i += m[0].length - 1;
      continue;
    }
    i++; // control symbol, skip both chars
  }
  return out.replace(/\s+/g, ' ').trim();
}

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    dropSpans: [], rsidSpans: [], rootEnd: b.byteLength,
    segments: [], sink: newTagSink(), warnings: [], broken: null,
  };
  const text = LATIN1.decode(b);
  let o = text.startsWith('\xef\xbb\xbf') ? 3 : 0;
  interface Frame {
    start: number;
    name: string | null; // first control word, once seen
    named: boolean;
    drop: boolean;
  }
  const stack: Frame[] = [];
  let dropDepth = 0;
  let rsidCount = 0;

  const closeGroup = (end: number): void => {
    const frame = stack.pop()!;
    if (frame.drop) {
      dropDepth--;
      if (dropDepth === 0) {
        w.dropSpans.push({
          offset: frame.start, length: end - frame.start,
          kind: frame.name!.toUpperCase(),
        });
        tagDropGroup(b, w, frame.name!, frame.start, end);
      }
    }
    if (stack.length === 0 && w.rootEnd === b.byteLength) {
      w.rootEnd = end;
    }
  };

  while (o < b.byteLength) {
    if (stack.length === 0 && o > 0 && w.rootEnd <= o) break;
    const c = b[o]!;
    if (c === 0x7b) { // {
      if (stack.length >= 512) {
        w.broken ??= 'group nesting past 512';
        w.warnings.push('RTF: group nesting past 512');
        break;
      }
      stack.push({ start: o, name: null, named: false, drop: false });
      o++;
      continue;
    }
    if (c === 0x7d) { // }
      if (stack.length === 0) {
        w.broken ??= 'closing brace with no group';
        w.warnings.push('RTF: closing brace with no group');
        break;
      }
      o++;
      closeGroup(o);
      continue;
    }
    if (c === 0x5c) { // backslash
      const rest = text.slice(o, o + 40);
      const word = /^\\([a-zA-Z]+)(-?\d+)?( )?/.exec(rest);
      const symbol = /^\\(\*|.|$)/.exec(rest);
      if (word) {
        const name = word[1]!;
        const frame = stack[stack.length - 1];
        if (frame && !frame.named) {
          frame.named = true;
          frame.name = name;
          if (DROP_GROUPS[name] !== undefined && dropDepth === 0) {
            frame.drop = true;
            dropDepth++;
          }
        }
        if (name === 'bin' && word[2] !== undefined) {
          const n = Number(word[2]);
          const dataStart = o + word[0].length;
          if (n < 0 || dataStart + n > b.byteLength) {
            w.broken ??= '\\bin overruns file';
            w.warnings.push('RTF: \\bin overruns file');
            o = b.byteLength;
            break;
          }
          o = dataStart + n;
          continue;
        }
        if (RSID_WORDS.has(name) && dropDepth === 0) {
          rsidCount++;
          w.rsidSpans.push({
            offset: o, length: word[0].length, kind: 'RSID',
          });
        }
        o += word[0].length;
        continue;
      }
      if (symbol) {
        // \* marks an ignorable destination, the real name is
        // the next control word, so dont name the group yet.
        // \'hh is a hex byte, \{ \} \\ are literal text.
        o += symbol[0].length;
        if (symbol[1] === "'") o += 2;
        continue;
      }
      o++;
      continue;
    }
    // plain text byte: group can no longer be named by a
    // later control word
    const frame = stack[stack.length - 1];
    if (frame && c > 0x20) frame.named = true;
    o++;
  }
  if (stack.length > 0 && !w.broken) {
    w.broken = 'unbalanced braces (group never closed)';
    w.warnings.push('RTF: unbalanced braces (group never closed)');
  }
  if (rsidCount > 0) {
    addTag(w.sink, {
      key: 'RevisionId', offset: w.rsidSpans[0]!.offset, length: 0,
      value: `${rsidCount} inline revision-save id(s) (editing-session fingerprint)`,
    });
  }
  // segments: document whole, drop groups + trailing on top
  pushSegment(w.segments, {
    offset: 0, length: Math.min(w.rootEnd, b.byteLength),
    kind: 'DOCUMENT', label: 'RTF document', classification: 'structural',
  });
  for (const s of w.dropSpans) {
    pushSegment(w.segments, {
      ...s, label: `RTF ${s.kind.toLowerCase()} group`,
      classification: 'metadata',
    });
  }
  if (w.rootEnd < b.byteLength) {
    const tail = b.subarray(w.rootEnd);
    pushSegment(w.segments, {
      offset: w.rootEnd, length: tail.byteLength,
      kind: 'TRAILING', label: 'bytes after RTF document',
      classification: 'trailing',
    });
    if (tail.some((x) => x > 0x20)) {
      addTag(w.sink, {
        key: 'JunkBytes', offset: w.rootEnd, length: tail.byteLength,
        value: `trailing bytes: ${bytesPreview(tail, 48)}`,
      });
    }
  }
  w.segments.sort((a, c) => a.offset - c.offset || c.length - a.length);
  return w;
}

function tagDropGroup(
  b: Uint8Array, w: Walk, name: string, start: number, end: number,
): void {
  const raw = LATIN1.decode(b.subarray(start, end));
  if (name === 'info') {
    // direct-child subfields only: {\author X}{\company Y}...
    // a regex eats the outer group first, so scan by depth.
    let tagged = 0;
    let depth = 0;
    for (let i = 0; i < raw.length; i++) {
      const c = raw[i]!;
      if (c === '\\') { i++; continue; }
      if (c === '{') {
        const m = /^\{\\([a-zA-Z]+)/.exec(raw.slice(i));
        if (depth === 1 && m && INFO_FIELDS[m[1]!] !== undefined) {
          // find this subfield group's matching brace
          let d = 0;
          let j = i;
          for (; j < raw.length; j++) {
            if (raw[j] === '\\') { j++; continue; }
            if (raw[j] === '{') d++;
            else if (raw[j] === '}' && --d === 0) break;
          }
          const field = m[1]!;
          const inner = raw.slice(i + m[0].length, j);
          const value = rtfText(inner);
          // numeric fields carry the number in the control
          // word itself ({\edmins12}), rtfText drops control
          // words, so fall back to the raw inner text
          const shown = value || inner.trim();
          if (shown) {
            addTag(w.sink, {
              key: INFO_FIELDS[field]!, offset: start + i,
              length: j - i + 1, value: `${field}: ${shown}`,
            });
            tagged++;
          }
          i = j;
          continue;
        }
        depth++;
        continue;
      }
      if (c === '}') depth--;
    }
    if (tagged === 0 && rtfText(raw)) {
      addTag(w.sink, {
        key: 'Comment', offset: start, length: end - start,
        value: rtfText(raw),
      });
    }
    return;
  }
  const key = DROP_GROUPS[name]!;
  const value = rtfText(raw);
  addTag(w.sink, {
    key, offset: start, length: end - start,
    value: value ? `${name}: ${value}` : `${name} group, ${end - start} bytes`,
  });
}

export function parseRtf(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffRtf(b)) return err('UNKNOWN_FORMAT', 'not RTF');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'rtf', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

export function planRtfScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `RTF: ${w.broken}; scrub refuses instead of guessing group ends`);
  }
  const removed: string[] = [];
  const cuts: Span[] = [...w.dropSpans, ...w.rsidSpans];
  for (const s of w.dropSpans) {
    if (!removed.includes(s.kind)) removed.push(s.kind);
  }
  if (w.rsidSpans.length > 0) removed.push('RSID');
  if (w.rootEnd < b.byteLength) removed.push('TRAILING');
  const bom = b.byteLength >= 3 && b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf;
  if (bom) removed.push('BOM');
  cuts.sort((a, c) => a.offset - c.offset);
  const parts: Uint8Array[] = [];
  let cursor = bom ? 3 : 0;
  for (const cut of cuts) {
    if (cut.offset < cursor) continue; // nested, already gone
    parts.push(b.subarray(cursor, cut.offset));
    cursor = cut.offset + cut.length;
  }
  parts.push(b.subarray(cursor, w.rootEnd));
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return ok({ bytes: out, removed, warnings: w.warnings });
}
