import type { ParsedMedia, Result, Segment, Tag } from '../../types.js';
import {
  ok, err, LATIN1, latin1Encode, newTagSink, addTag, addTags, finishTags,
  capWarnings, pushSegment,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, unaccountedFinding } from '../coverage.js';
import type { CoverageInterval } from '../coverage.js';
import { inflateZlib } from '../icc.js';
import { xmpTags } from '../xmp.js';

// PDF audit + scrub. The leak list is long and mostly boring, which
// is why people ship it: Author/Creator/Producer + dates in the Info
// dict, the XMP packet (creator, tool, history, sometimes gps),
// embedded files, document JavaScript, comment annotations with
// author names, filled form values (+ XFA xml with the same values
// again), page thumbnails, the trailer /ID fingerprint, and the
// classic: incremental saves. Edit a pdf, save, and the old version
// of every changed object is still in the file. Deleted text,
// old author, all of it, anyone with strings(1) can read it.
//
// Scrub rebuilds instead of blanking in place: only live objects
// (per the xref chain, newest revision wins) get written back,
// metadata carriers dropped or emptied, form/annotation values cut,
// then a fresh xref table + trailer with no Info and no /ID.
// Content streams, fonts and images copy byte for byte, so page
// text and rendering dont change. Object streams get unpacked to
// plain objects (same semantics, readers dont care).
//
// Encrypted or signed pdf: audit yes, scrub no. I cant decrypt it,
// and rebuilding a signed file silently voids the signature.
// Broken xref / lying stream lengths: same, refuse instead of
// guessing which objects are live. Outlines and link URIs stay,
// they are visible document structure, not metadata. Page text
// stays obviously, its the document.

const MAX_OBJECTS = 200_000;
const MAX_TOKENS = 1_000_000;
const MAX_DEPTH = 64;
const MAX_INFLATE = 64 * 1024 * 1024;

type PdfVal =
  | { t: 'dict'; map: Map<string, PdfVal> }
  | { t: 'array'; items: PdfVal[] }
  | { t: 'name'; v: string }
  | { t: 'str'; bytes: Uint8Array }
  | { t: 'num'; raw: string; v: number }
  | { t: 'bool'; v: boolean }
  | { t: 'null' }
  | { t: 'ref'; num: number; gen: number }
  | { t: 'kw'; v: string };
type Dict = Map<string, PdfVal>;

const isWs = (c: number): boolean =>
  c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32;
const isDelim = (c: number): boolean =>
  isWs(c) || '()<>[]{}/%'.includes(String.fromCharCode(c));

class Parser {
  pos: number;
  tokens = 0;
  constructor(readonly b: Uint8Array, start = 0, readonly end = b.byteLength) {
    this.pos = start;
  }
  skipWsComments(): void {
    while (this.pos < this.end) {
      const c = this.b[this.pos]!;
      if (isWs(c)) { this.pos++; continue; }
      if (c === 0x25) { // % comment to EOL
        while (this.pos < this.end && this.b[this.pos] !== 10
            && this.b[this.pos] !== 13) this.pos++;
        continue;
      }
      break;
    }
  }
  peekWord(): string {
    const save = this.pos;
    this.skipWsComments();
    let s = '';
    while (this.pos < this.end && !isDelim(this.b[this.pos]!)
        && s.length < 32) {
      s += String.fromCharCode(this.b[this.pos]!);
      this.pos++;
    }
    this.pos = save;
    return s;
  }
  word(): string {
    this.skipWsComments();
    let s = '';
    while (this.pos < this.end && !isDelim(this.b[this.pos]!)
        && s.length < 256) {
      s += String.fromCharCode(this.b[this.pos]!);
      this.pos++;
    }
    return s;
  }
  value(depth = 0): PdfVal | null {
    if (depth > MAX_DEPTH || ++this.tokens > MAX_TOKENS) return null;
    this.skipWsComments();
    if (this.pos >= this.end) return null;
    const c = this.b[this.pos]!;
    const two = LATIN1.decode(this.b.subarray(this.pos, this.pos + 2));
    if (two === '<<') {
      this.pos += 2;
      const map: Dict = new Map();
      for (;;) {
        this.skipWsComments();
        if (LATIN1.decode(this.b.subarray(this.pos, this.pos + 2)) === '>>') {
          this.pos += 2;
          return { t: 'dict', map };
        }
        if (this.pos >= this.end) return null;
        const key = this.value(depth + 1);
        if (!key || key.t !== 'name') return null;
        const val = this.value(depth + 1);
        if (!val) return null;
        map.set(key.v, val);
        if (map.size > 100_000) return null;
      }
    }
    if (c === 0x5b) { // [
      this.pos++;
      const items: PdfVal[] = [];
      for (;;) {
        this.skipWsComments();
        if (this.pos < this.end && this.b[this.pos] === 0x5d) {
          this.pos++;
          return { t: 'array', items };
        }
        const item = this.value(depth + 1);
        if (!item) return null;
        items.push(item);
        if (items.length > 1_000_000) return null;
      }
    }
    if (c === 0x2f) { // /Name, #xx escapes
      this.pos++;
      let name = '';
      while (this.pos < this.end && !isDelim(this.b[this.pos]!)) {
        if (this.b[this.pos] === 0x23 && this.pos + 2 < this.end) {
          const hex = LATIN1.decode(this.b.subarray(this.pos + 1, this.pos + 3));
          if (/^[0-9a-fA-F]{2}$/.test(hex)) {
            name += String.fromCharCode(parseInt(hex, 16));
            this.pos += 3;
            continue;
          }
        }
        name += String.fromCharCode(this.b[this.pos]!);
        this.pos++;
        if (name.length > 1024) return null;
      }
      return { t: 'name', v: name };
    }
    if (c === 0x28) { // (literal string)
      this.pos++;
      const out: number[] = [];
      let nest = 1;
      while (this.pos < this.end) {
        const ch = this.b[this.pos++]!;
        if (ch === 0x5c) { // backslash
          if (this.pos >= this.end) break;
          const e = this.b[this.pos++]!;
          if (e === 0x6e) out.push(10);
          else if (e === 0x72) out.push(13);
          else if (e === 0x74) out.push(9);
          else if (e === 0x62) out.push(8);
          else if (e === 0x66) out.push(12);
          else if (e === 0x28 || e === 0x29 || e === 0x5c) out.push(e);
          else if (e >= 0x30 && e <= 0x37) {
            let v = e - 0x30;
            for (let k = 0; k < 2 && this.pos < this.end; k++) {
              const d = this.b[this.pos]!;
              if (d < 0x30 || d > 0x37) break;
              v = v * 8 + (d - 0x30);
              this.pos++;
            }
            out.push(v & 0xff);
          } else if (e === 13) {
            if (this.b[this.pos] === 10) this.pos++;
          } else if (e !== 10) out.push(e);
          continue;
        }
        if (ch === 0x28) { nest++; out.push(ch); continue; }
        if (ch === 0x29) {
          nest--;
          if (nest === 0) return { t: 'str', bytes: new Uint8Array(out) };
          out.push(ch);
          continue;
        }
        out.push(ch);
        if (out.length > 16 * 1024 * 1024) return null;
      }
      return null;
    }
    if (c === 0x3c) { // <hex string>
      this.pos++;
      let hex = '';
      while (this.pos < this.end && this.b[this.pos] !== 0x3e) {
        const ch = this.b[this.pos++]!;
        if (!isWs(ch)) hex += String.fromCharCode(ch);
        if (hex.length > 32 * 1024 * 1024) return null;
      }
      if (this.pos >= this.end) return null;
      this.pos++;
      if (hex.length % 2) hex += '0';
      if (!/^[0-9a-fA-F]*$/.test(hex)) return null;
      const bytes = new Uint8Array(hex.length / 2);
      for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      }
      return { t: 'str', bytes };
    }
    const w = this.word();
    if (w === '') return null;
    if (w === 'true') return { t: 'bool', v: true };
    if (w === 'false') return { t: 'bool', v: false };
    if (w === 'null') return { t: 'null' };
    if (/^[+-]?(\d+\.?\d*|\.\d+)$/.test(w)) {
      // num num R = indirect reference, look ahead without eating
      // a following plain number that isnt one.
      const save = this.pos;
      const w2 = this.word();
      if (/^\d+$/.test(w2) && /^\d+$/.test(w)) {
        const save2 = this.pos;
        if (this.word() === 'R') {
          return { t: 'ref', num: Number(w), gen: Number(w2) };
        }
        this.pos = save2;
      }
      this.pos = save;
      return { t: 'num', raw: w, v: Number(w) };
    }
    return { t: 'kw', v: w };
  }
}

const asDict = (v: PdfVal | undefined): Dict | undefined =>
  v?.t === 'dict' ? v.map : undefined;
const asName = (v: PdfVal | undefined): string | undefined =>
  v?.t === 'name' ? v.v : undefined;
const asRef = (v: PdfVal | undefined): number | undefined =>
  v?.t === 'ref' ? v.num : undefined;
const asNum = (v: PdfVal | undefined): number | undefined =>
  v?.t === 'num' ? v.v : undefined;

/** PDF text string: UTF-16BE/LE with BOM, UTF-8 BOM, else latin1
 *  (PDFDocEncoding differs in a few slots, close enough to read). */
export function pdfText(bytes: Uint8Array): string {
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    return new TextDecoder('utf-16be').decode(bytes.subarray(2));
  }
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    return new TextDecoder('utf-16le').decode(bytes.subarray(2));
  }
  if (bytes.length >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb
      && bytes[2] === 0xbf) {
    return new TextDecoder('utf-8').decode(bytes.subarray(3));
  }
  return LATIN1.decode(bytes);
}
const strText = (v: PdfVal | undefined): string | undefined =>
  v?.t === 'str' ? pdfText(v.bytes) : undefined;

const indexOfBytes = (b: Uint8Array, needle: string, from = 0): number => {
  const n = new TextEncoder().encode(needle);
  outer: for (let i = from; i + n.length <= b.byteLength; i++) {
    for (let k = 0; k < n.length; k++) {
      if (b[i + k] !== n[k]) continue outer;
    }
    return i;
  }
  return -1;
};
const lastIndexOfBytes = (b: Uint8Array, needle: string): number => {
  let at = -1;
  for (let i = indexOfBytes(b, needle); i >= 0;
      i = indexOfBytes(b, needle, i + 1)) at = i;
  return at;
};

export function sniffPdf(b: Uint8Array): boolean {
  // Header is supposed to be at 0, readers scan the first 1k.
  const head = LATIN1.decode(b.subarray(0, Math.min(1024, b.byteLength)));
  return /%PDF-\d\.\d/.test(head);
}

interface PdfObject {
  num: number; gen: number;
  offset: number; length: number; // file extent, 0 when compressed
  value: PdfVal;
  stream?: { data: Uint8Array; dataOffset: number };
  compressed: boolean;
  kind: string;
  classification: Segment['classification'];
}
interface XrefEntry { type: 0 | 1 | 2; offset: number; gen: number; objStm: number; index: number }

interface Analysis {
  version: string;
  headerAt: number;
  objects: Map<number, PdfObject>;
  trailer: Dict;
  rootNum: number | undefined;
  infoNum: number | undefined;
  segments: Segment[];
  tags: Tag[];
  warnings: string[];
  intervals: CoverageInterval[];
  blockers: string[];
  removedKinds: string[];
  encrypted: boolean;
  signed: boolean;
  pageCount: number;
  hasCatalog: boolean;
  hasPages: boolean;
}

function streamBytes(obj: PdfObject): Uint8Array | null {
  if (!obj.stream) return null;
  const dict = asDict(obj.value);
  const filter = dict?.get('Filter');
  const filters = filter?.t === 'name' ? [filter.v]
    : filter?.t === 'array'
      ? filter.items.map((i) => asName(i)).filter((x): x is string => !!x)
      : [];
  if (filters.length === 0) return obj.stream.data;
  if (filters.length === 1
      && (filters[0] === 'FlateDecode' || filters[0] === 'Fl')) {
    return inflateZlib(obj.stream.data, MAX_INFLATE);
  }
  return null;
}

// PNG predictors for xref streams (DecodeParms /Predictor 10-15).
function unpredict(data: Uint8Array, columns: number): Uint8Array | null {
  if (columns <= 0) return null;
  const rowLen = columns + 1;
  if (data.byteLength % rowLen !== 0) return null;
  const out = new Uint8Array((data.byteLength / rowLen) * columns);
  let prev = new Uint8Array(columns);
  for (let r = 0; r < data.byteLength / rowLen; r++) {
    const filter = data[r * rowLen]!;
    const row = data.subarray(r * rowLen + 1, (r + 1) * rowLen);
    const cur = out.subarray(r * columns, (r + 1) * columns);
    for (let i = 0; i < columns; i++) {
      const left = i > 0 ? cur[i - 1]! : 0;
      const up = prev[i]!;
      const upLeft = i > 0 ? prev[i - 1]! : 0;
      let v = row[i]!;
      if (filter === 1) v = (v + left) & 0xff;
      else if (filter === 2) v = (v + up) & 0xff;
      else if (filter === 3) v = (v + ((left + up) >> 1)) & 0xff;
      else if (filter === 4) {
        const p = left + up - upLeft;
        const pa = Math.abs(p - left);
        const pb = Math.abs(p - up);
        const pc = Math.abs(p - upLeft);
        v = (v + (pa <= pb && pa <= pc ? left : pb <= pc ? up : upLeft)) & 0xff;
      } else if (filter !== 0) return null;
      cur[i] = v;
    }
    prev = new Uint8Array(cur);
  }
  return out;
}

function analyze(b: Uint8Array): Analysis {
  const segments: Segment[] = [];
  const sink = newTagSink();
  const warnings: string[] = [];
  const intervals: CoverageInterval[] = [];
  const blockers: string[] = [];
  const removedKinds: string[] = [];
  const objects = new Map<number, PdfObject>();
  let suppressedSegments = 0;
  const tag = (key: string, value: string, offset: number, length: number): void => {
    if (value.trim() !== '') addTag(sink, { key, value, offset, length });
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label = kind): void => {
    if (length <= 0) return;
    if (!pushSegment(segments, { offset, length, kind, label, classification })) {
      suppressedSegments++;
    }
    intervals.push({ offset, length, classification });
  };

  const headText = LATIN1.decode(b.subarray(0, Math.min(1024, b.byteLength)));
  const headMatch = /%PDF-(\d\.\d)/.exec(headText);
  const headerAt = headMatch ? headMatch.index : 0;
  const version = headMatch?.[1] ?? '1.7';
  if (headerAt > 0) {
    warnings.push(`PDF: ${headerAt} junk byte(s) before the %PDF header`);
    tag('JunkBytes', `${headerAt} byte(s) before the PDF header`, 0, headerAt);
    seg(0, headerAt, 'TRAILING', 'trailing', 'junk before header');
  }
  const headerLineEnd = (() => {
    let i = headerAt;
    while (i < b.byteLength && b[i] !== 10 && b[i] !== 13) i++;
    return i;
  })();
  seg(headerAt, headerLineEnd - headerAt, 'HEADER', 'structural',
    `PDF ${version} header`);

  // ---- xref chain --------------------------------------------------
  const entries = new Map<number, XrefEntry>();
  const trailer: Dict = new Map();
  const xrefExtents: Array<{ offset: number; length: number; kind: string }> = [];
  let xrefOk = true;
  let revisions = 0;

  // Parse one indirect object at a byte offset. Returns null on
  // anything unexpected; caller decides if thats fatal.
  const parseObjectAt = (offset: number, wantNum?: number):
    { num: number; gen: number; value: PdfVal; end: number;
      stream?: { data: Uint8Array; dataOffset: number };
      streamBad?: boolean } | null => {
    const p = new Parser(b, offset);
    const n1 = p.word();
    const n2 = p.word();
    if (!/^\d+$/.test(n1) || !/^\d+$/.test(n2) || p.word() !== 'obj') {
      return null;
    }
    const num = Number(n1);
    if (wantNum !== undefined && num !== wantNum) return null;
    const value = p.value();
    if (!value) return null;
    const save = p.pos;
    p.skipWsComments();
    let stream: { data: Uint8Array; dataOffset: number } | undefined;
    let streamBad = false;
    if (LATIN1.decode(b.subarray(p.pos, p.pos + 6)) === 'stream'
        && (p.pos + 6 >= b.byteLength || isWs(b[p.pos + 6]!))) {
      p.pos += 6;
      // stream keyword is followed by CRLF or LF (CR alone is not
      // a line ending here, it would be data).
      if (b[p.pos] === 13 && b[p.pos + 1] === 10) p.pos += 2;
      else if (b[p.pos] === 10) p.pos += 1;
      const dataOffset = p.pos;
      const dict = asDict(value);
      let len = asNum(dict?.get('Length'));
      const lenRef = asRef(dict?.get('Length'));
      if (len === undefined && lenRef !== undefined) {
        const target = entries.get(lenRef);
        if (target?.type === 1) {
          const lp = new Parser(b, target.offset);
          lp.word(); lp.word(); lp.word();
          len = asNum(lp.value() ?? undefined);
        }
      }
      let dataEnd: number;
      if (len !== undefined && Number.isInteger(len) && len >= 0
          && dataOffset + len <= b.byteLength) {
        dataEnd = dataOffset + len;
        // After the data: optional EOL then endstream. If its not
        // there, Length is lying and the stream boundary is a guess.
        let q = dataEnd;
        if (b[q] === 13 && b[q + 1] === 10) q += 2;
        else if (b[q] === 10 || b[q] === 13) q += 1;
        if (LATIN1.decode(b.subarray(q, q + 9)) !== 'endstream') {
          streamBad = true;
        } else {
          p.pos = q + 9;
        }
      } else {
        streamBad = true;
        dataEnd = dataOffset;
      }
      if (streamBad) {
        const at = indexOfBytes(b, 'endstream', dataOffset);
        dataEnd = at >= 0 ? at : b.byteLength;
        // Trim one EOL before endstream, its separator not data.
        if (dataEnd >= 2 && b[dataEnd - 2] === 13 && b[dataEnd - 1] === 10) {
          dataEnd -= 2;
        } else if (dataEnd >= 1 && (b[dataEnd - 1] === 10 || b[dataEnd - 1] === 13)) {
          dataEnd -= 1;
        }
        p.pos = at >= 0 ? at + 9 : b.byteLength;
      }
      stream = { data: b.subarray(dataOffset, dataEnd), dataOffset };
    } else {
      p.pos = save;
    }
    p.skipWsComments();
    if (p.word() !== 'endobj') {
      // Some writers omit endobj before xref; tolerate for audit,
      // but the extent is then fuzzy.
      if (streamBad) return null;
    }
    return {
      num, gen: Number(n2), value, end: p.pos,
      ...(stream ? { stream } : {}),
      ...(streamBad ? { streamBad } : {}),
    };
  };

  const mergeTrailer = (dict: Dict): void => {
    for (const [k, v] of dict) {
      if (!trailer.has(k)) trailer.set(k, v);
    }
  };

  // One xref section (table or stream) at offset. Entries already
  // present (newer revision) win. Returns trailer dict or null.
  const parseXrefAt = (offset: number): Dict | null => {
    if (offset < 0 || offset >= b.byteLength) return null;
    const p = new Parser(b, offset);
    if (p.peekWord() === 'xref') {
      p.word();
      for (;;) {
        p.skipWsComments();
        if (p.peekWord() === 'trailer') break;
        const first = p.word();
        const count = p.word();
        if (!/^\d+$/.test(first) || !/^\d+$/.test(count)) return null;
        const start = Number(first);
        const n = Number(count);
        if (n > MAX_OBJECTS) return null;
        for (let i = 0; i < n; i++) {
          const off = p.word();
          const gen = p.word();
          const kind = p.word();
          if (!/^\d+$/.test(off) || !/^\d+$/.test(gen)
              || (kind !== 'n' && kind !== 'f')) return null;
          const num = start + i;
          if (!entries.has(num)) {
            entries.set(num, kind === 'n'
              ? { type: 1, offset: Number(off), gen: Number(gen), objStm: 0, index: 0 }
              : { type: 0, offset: 0, gen: Number(gen), objStm: 0, index: 0 });
          }
        }
      }
      p.word(); // trailer
      const dictVal = p.value();
      const dict = asDict(dictVal ?? undefined);
      if (!dict) return null;
      xrefExtents.push({ offset, length: p.pos - offset, kind: 'XREF' });
      return dict;
    }
    // Xref stream: an indirect object whose dict says /Type /XRef.
    const obj = parseObjectAt(offset);
    if (!obj || !obj.stream) return null;
    const dict = asDict(obj.value);
    if (!dict || asName(dict.get('Type')) !== 'XRef') return null;
    const w = dict.get('W');
    if (w?.t !== 'array' || w.items.length !== 3) return null;
    const widths = w.items.map((i) => asNum(i) ?? -1);
    if (widths.some((x) => x < 0 || x > 8)) return null;
    const size = asNum(dict.get('Size')) ?? 0;
    let indexPairs: Array<[number, number]> = [[0, size]];
    const index = dict.get('Index');
    if (index?.t === 'array') {
      indexPairs = [];
      for (let i = 0; i + 1 < index.items.length; i += 2) {
        indexPairs.push([asNum(index.items[i]) ?? 0,
          asNum(index.items[i + 1]) ?? 0]);
      }
    }
    const fakeObj: PdfObject = {
      num: obj.num, gen: obj.gen, offset, length: obj.end - offset,
      value: obj.value, stream: obj.stream, compressed: false,
      kind: 'XREF', classification: 'structural',
    };
    let data = streamBytes(fakeObj);
    if (!data) return null;
    const parms = asDict(dict.get('DecodeParms'))
      ?? asDict(dict.get('DP'));
    const predictor = asNum(parms?.get('Predictor')) ?? 1;
    if (predictor >= 10) {
      const columns = asNum(parms?.get('Columns'))
        ?? widths.reduce((a, x) => a + x, 0);
      data = unpredict(data, columns);
      if (!data) return null;
    } else if (predictor !== 1) {
      return null;
    }
    const rowLen = widths.reduce((a, x) => a + x, 0);
    if (rowLen === 0) return null;
    let pos = 0;
    const field = (row: Uint8Array, at: number, width: number): number => {
      let v = 0;
      for (let i = 0; i < width; i++) v = v * 256 + row[at + i]!;
      return v;
    };
    for (const [start, count] of indexPairs) {
      if (count > MAX_OBJECTS) return null;
      for (let i = 0; i < count; i++) {
        if (pos + rowLen > data.byteLength) return null;
        const row = data.subarray(pos, pos + rowLen);
        pos += rowLen;
        const type = widths[0] === 0 ? 1 : field(row, 0, widths[0]!);
        const f2 = field(row, widths[0]!, widths[1]!);
        const f3 = field(row, widths[0]! + widths[1]!, widths[2]!);
        const num = start + i;
        if (entries.has(num)) continue;
        if (type === 1) {
          entries.set(num, { type: 1, offset: f2, gen: f3, objStm: 0, index: 0 });
        } else if (type === 2) {
          entries.set(num, { type: 2, offset: 0, gen: 0, objStm: f2, index: f3 });
        } else {
          entries.set(num, { type: 0, offset: 0, gen: f3, objStm: 0, index: 0 });
        }
      }
    }
    xrefExtents.push({ offset, length: obj.end - offset, kind: 'XREF' });
    return dict;
  };

  const eofCount = (() => {
    let n = 0;
    for (let i = indexOfBytes(b, '%%EOF'); i >= 0;
        i = indexOfBytes(b, '%%EOF', i + 5)) n++;
    return n;
  })();
  const lastEof = lastIndexOfBytes(b, '%%EOF');
  let startXref: number | undefined;
  if (lastEof >= 0) {
    const before = LATIN1.decode(
      b.subarray(Math.max(0, lastEof - 64), lastEof));
    const m = /startxref\s*(\d+)\s*$/.exec(before.trimEnd());
    if (m) startXref = Number(m[1]);
  }
  if (startXref === undefined) {
    xrefOk = false;
    warnings.push('PDF: no startxref/%%EOF found, xref is broken');
    blockers.push('PDF: broken xref (no startxref), refusing to scrub');
  } else {
    const visited = new Set<number>();
    let at: number | undefined = startXref;
    while (at !== undefined && !visited.has(at) && revisions < 64) {
      visited.add(at);
      revisions++;
      const dict = parseXrefAt(at);
      if (!dict) {
        xrefOk = false;
        warnings.push(`PDF: xref section at ${at} does not parse`);
        blockers.push('PDF: xref section does not parse, refusing to scrub');
        break;
      }
      mergeTrailer(dict);
      const hybrid = asNum(dict.get('XRefStm'));
      if (hybrid !== undefined && !visited.has(hybrid)) {
        visited.add(hybrid);
        const hdict = parseXrefAt(hybrid);
        if (hdict) mergeTrailer(hdict);
      }
      at = asNum(dict.get('Prev'));
    }
  }
  if (entries.size > MAX_OBJECTS) {
    blockers.push('PDF: too many objects, refusing to scrub');
  }

  // ---- load live objects -------------------------------------------
  const objStmCache = new Map<number, Map<number, PdfVal> | null>();
  const loadObjStm = (stmNum: number): Map<number, PdfVal> | null => {
    if (objStmCache.has(stmNum)) return objStmCache.get(stmNum)!;
    let result: Map<number, PdfVal> | null = null;
    const entry = entries.get(stmNum);
    if (entry?.type === 1) {
      const raw = parseObjectAt(entry.offset, stmNum);
      if (raw?.stream && !raw.streamBad) {
        const holder: PdfObject = {
          num: stmNum, gen: raw.gen, offset: entry.offset,
          length: raw.end - entry.offset, value: raw.value,
          stream: raw.stream, compressed: false,
          kind: 'OBJSTM', classification: 'structural',
        };
        if (!objects.has(stmNum)) objects.set(stmNum, holder);
        const dict = asDict(raw.value);
        const data = streamBytes(holder);
        const first = asNum(dict?.get('First'));
        const count = asNum(dict?.get('N'));
        if (data && first !== undefined && count !== undefined
            && first <= data.byteLength && count <= MAX_OBJECTS) {
          const head = new Parser(data, 0, first);
          const pairs: Array<[number, number]> = [];
          let bad = false;
          for (let i = 0; i < count; i++) {
            const n = head.word();
            const o = head.word();
            if (!/^\d+$/.test(n) || !/^\d+$/.test(o)) { bad = true; break; }
            pairs.push([Number(n), Number(o)]);
          }
          if (!bad) {
            result = new Map();
            for (let i = 0; i < pairs.length; i++) {
              const [num, rel] = pairs[i]!;
              const start = first + rel;
              const end = i + 1 < pairs.length
                ? first + pairs[i + 1]![1] : data.byteLength;
              if (start < first || start > data.byteLength
                  || end < start || end > data.byteLength) {
                result = null;
                break;
              }
              const p = new Parser(data, start, end);
              const v = p.value();
              if (!v) { result = null; break; }
              result.set(num, v);
            }
          }
        }
      }
    }
    objStmCache.set(stmNum, result);
    return result;
  };

  let loadFailures = 0;
  for (const [num, entry] of entries) {
    if (entry.type === 0 || num === 0) continue;
    if (objects.has(num)) continue;
    if (entry.type === 1) {
      const raw = parseObjectAt(entry.offset, num);
      if (!raw) {
        loadFailures++;
        warnings.push(`PDF: object ${num} at xref offset ${entry.offset} does not parse`);
        continue;
      }
      if (raw.streamBad) {
        blockers.push(`PDF: stream Length of object ${num} is lying, refusing to scrub`);
        warnings.push(`PDF: object ${num} stream Length does not match endstream`);
      }
      objects.set(num, {
        num, gen: raw.gen, offset: entry.offset,
        length: raw.end - entry.offset, value: raw.value,
        ...(raw.stream ? { stream: raw.stream } : {}),
        compressed: false, kind: 'OBJ', classification: 'structural',
      });
    } else {
      const stm = loadObjStm(entry.objStm);
      const v = stm?.get(num);
      if (!v) {
        loadFailures++;
        warnings.push(`PDF: compressed object ${num} in object stream ${entry.objStm} does not parse`);
        continue;
      }
      const holder = objects.get(entry.objStm);
      objects.set(num, {
        num, gen: 0, offset: holder?.offset ?? 0,
        length: holder?.length ?? 0, value: v,
        compressed: true, kind: 'OBJ', classification: 'structural',
      });
    }
  }
  if (loadFailures > 0) {
    blockers.push('PDF: some live objects do not parse, refusing to scrub');
  }
  if (!xrefOk && objects.size === 0) {
    // Broken xref audit fallback: scan object headers, last copy
    // wins, so the report still names the author etc. Scrub stays
    // refused (blocker above), this is read-only triage.
    const text = LATIN1.decode(b);
    const re = /(?:^|[\r\n])(\d{1,7}) (\d{1,5}) obj(?=[\s<(\[/])/g;
    let m: RegExpExecArray | null;
    let scanned = 0;
    while ((m = re.exec(text)) !== null && scanned < MAX_OBJECTS) {
      scanned++;
      const num = Number(m[1]);
      const offset = m.index + m[0].indexOf(m[1]!);
      const raw = parseObjectAt(offset, num);
      if (raw) {
        objects.set(num, {
          num, gen: raw.gen, offset, length: raw.end - offset,
          value: raw.value,
          ...(raw.stream ? { stream: raw.stream } : {}),
          compressed: false, kind: 'OBJ', classification: 'structural',
        });
      }
    }
    for (const obj of objects.values()) {
      const dict = asDict(obj.value);
      if (asName(dict?.get('Type')) === 'Catalog'
          && !trailer.has('Root')) {
        trailer.set('Root', { t: 'ref', num: obj.num, gen: obj.gen });
      }
    }
  }

  const rootNum = asRef(trailer.get('Root'));
  const infoNum = asRef(trailer.get('Info'));
  const encrypted = trailer.has('Encrypt');
  if (encrypted) {
    tag('Encrypted', 'trailer /Encrypt present, strings may be encrypted',
      lastEof >= 0 ? lastEof : 0, 5);
    blockers.push('PDF: encrypted, audit only, refusing to scrub');
    warnings.push('PDF: encrypted file, metadata strings may not be readable');
  }
  const idVal = trailer.get('ID');
  if (idVal?.t === 'array' && idVal.items.length > 0) {
    const first = idVal.items[0];
    if (first?.t === 'str' && first.bytes.some((x) => x !== 0)) {
      const hex = [...first.bytes]
        .map((x) => x.toString(16).padStart(2, '0')).join('');
      tag('DocumentID', hex, lastEof >= 0 ? lastEof : 0, 5);
      removedKinds.push('TRAILER-ID');
    }
  }

  // ---- roles --------------------------------------------------------
  const dictOf = (num: number | undefined): Dict | undefined =>
    num === undefined ? undefined : asDict(objects.get(num)?.value);
  const catalog = dictOf(rootNum);
  const hasCatalog = !!catalog
    && (asName(catalog.get('Type')) === 'Catalog' || catalog.has('Pages'));
  const pagesNum = asRef(catalog?.get('Pages'));
  const pagesDict = dictOf(pagesNum)
    ?? asDict(catalog?.get('Pages'));
  const hasPages = !!pagesDict;
  let pageCount = 0;
  {
    const count = asNum(pagesDict?.get('Count'));
    if (count !== undefined && count >= 0) pageCount = count;
    else {
      for (const obj of objects.values()) {
        if (asName(asDict(obj.value)?.get('Type')) === 'Page') pageCount++;
      }
    }
  }
  if (pageCount > 0) {
    addTag(sink, { key: 'PageCount', value: String(pageCount),
      offset: headerAt, length: 8 });
  }

  const metadataNum = asRef(catalog?.get('Metadata'));
  const thumbNums = new Set<number>();
  const contentNums = new Set<number>();
  for (const obj of objects.values()) {
    const dict = asDict(obj.value);
    if (asName(dict?.get('Type')) === 'Page') {
      const thumb = asRef(dict?.get('Thumb'));
      if (thumb !== undefined) thumbNums.add(thumb);
      const contents = dict?.get('Contents');
      if (contents?.t === 'ref') contentNums.add(contents.num);
      if (contents?.t === 'array') {
        for (const i of contents.items) {
          if (i.t === 'ref') contentNums.add(i.num);
        }
      }
    }
  }

  const ANNOT_SUBTYPES = new Set([
    'Text', 'Link', 'FreeText', 'Line', 'Square', 'Circle', 'Polygon',
    'PolyLine', 'Highlight', 'Underline', 'Squiggly', 'StrikeOut',
    'Stamp', 'Caret', 'Ink', 'Popup', 'FileAttachment', 'Sound',
    'Movie', 'Widget', 'Screen', 'PrinterMark', 'TrapNet', 'Watermark',
    '3D', 'Redact', 'Projection', 'RichMedia',
  ]);
  let signed = false;
  for (const obj of objects.values()) {
    const dict = asDict(obj.value);
    const type = asName(dict?.get('Type'));
    const subtype = asName(dict?.get('Subtype'));
    if (obj.num === infoNum) {
      obj.kind = 'INFO'; obj.classification = 'metadata';
    } else if (obj.num === metadataNum
        || (type === 'Metadata' && subtype === 'XML')) {
      obj.kind = 'XMP'; obj.classification = 'metadata';
    } else if (type === 'ObjStm') {
      obj.kind = 'OBJSTM';
    } else if (type === 'XRef') {
      obj.kind = 'XREF';
    } else if (type === 'EmbeddedFile') {
      obj.kind = 'EMBEDDED'; obj.classification = 'metadata';
    } else if (type === 'Filespec') {
      obj.kind = 'FILESPEC'; obj.classification = 'metadata';
    } else if (obj.num === rootNum) {
      obj.kind = 'CATALOG';
    } else if (type === 'Pages' || obj.num === pagesNum) {
      obj.kind = 'PAGES';
    } else if (type === 'Page') {
      obj.kind = 'PAGE';
    } else if (thumbNums.has(obj.num)) {
      obj.kind = 'THUMB'; obj.classification = 'metadata';
    } else if (dict?.has('FT')) {
      obj.kind = 'FIELD'; obj.classification = 'metadata';
    } else if (type === 'Annot'
        || (subtype !== undefined && ANNOT_SUBTYPES.has(subtype)
          && (dict?.has('Rect') || dict?.has('Contents')
            || dict?.has('F') || dict?.has('Border')))) {
      obj.kind = 'ANNOT'; obj.classification = 'metadata';
    } else if (contentNums.has(obj.num)
        || (type === 'XObject' && (subtype === 'Image' || subtype === 'Form'))) {
      obj.kind = 'CONTENT'; obj.classification = 'image';
    } else if (obj.stream) {
      obj.kind = 'STREAM';
    }
    if (type === 'Sig'
        || (dict?.has('ByteRange') && dict?.has('Contents')
          && (dict?.has('Filter') || dict?.has('SubFilter')))) {
      signed = true;
    }
  }
  if (signed) {
    tag('Signature', 'digital signature present, scrub would void it',
      headerAt, 8);
    blockers.push('PDF: signed, scrub would void the signature, refusing');
    warnings.push('PDF: signed document, audit only');
  }

  // Segments + coverage for live plain objects and xref sections.
  // Compressed objects share their object stream's extent.
  for (const obj of objects.values()) {
    if (!obj.compressed && obj.length > 0) {
      seg(obj.offset, obj.length, obj.kind, obj.classification,
        `${obj.kind.toLowerCase()} ${obj.num}`);
    }
  }
  for (const x of xrefExtents) {
    seg(x.offset, x.length, x.kind, 'structural', 'xref');
  }

  // ---- tags ---------------------------------------------------------
  const INFO_KEYS: Record<string, string> = {
    Title: 'Title', Author: 'Author', Subject: 'Subject',
    Keywords: 'Keywords', Creator: 'Creator', Producer: 'Producer',
    CreationDate: 'CreationDate', ModDate: 'ModDate',
    Trapped: 'Trapped',
  };
  const infoObj = infoNum !== undefined ? objects.get(infoNum) : undefined;
  const infoDict = asDict(infoObj?.value);
  if (infoDict) {
    for (const [key, val] of infoDict) {
      const text = strText(val) ?? asName(val);
      if (text === undefined || text.trim() === '') continue;
      // /Trapped /False (or /Unknown) says nothing about anyone.
      if (key === 'Trapped' && text !== 'True') continue;
      tag(INFO_KEYS[key] ?? `Info:${key}`, text,
        infoObj?.offset ?? 0, infoObj?.length ?? 0);
    }
    if (infoDict.size > 0) removedKinds.push('INFO');
  }

  // XMP packet: the packet itself plus the fields that must not
  // hide inside the generic finding (gps, owner, provenance), plus
  // creator/tool/title/dates spelled the xmp way.
  for (const obj of objects.values()) {
    if (obj.kind !== 'XMP' || !obj.stream) continue;
    removedKinds.push('XMP');
    const data = streamBytes(obj);
    tag('XMP', data
      ? `${data.byteLength} byte XMP packet`
      : 'XMP packet (compressed, not decoded)', obj.offset, obj.length);
    if (!data) continue;
    addTags(sink, xmpTags(data, obj.offset, obj.length));
    const xml = LATIN1.decode(data.subarray(0, Math.min(data.byteLength, 2 * 1024 * 1024)));
    const grab = (re: RegExp, key: string): void => {
      const m = re.exec(xml);
      const v = m?.[1]?.replace(/<[^>]+>/g, '').trim();
      if (v) tag(key, v, obj.offset, obj.length);
    };
    grab(/<dc:creator>[\s\S]*?<rdf:li[^>]*>([^<]+)</, 'Author');
    grab(/<dc:title>[\s\S]*?<rdf:li[^>]*>([^<]+)</, 'Title');
    grab(/xmp:CreatorTool="([^"]+)"/, 'Creator');
    grab(/<xmp:CreatorTool>([^<]+)</, 'Creator');
    grab(/pdf:Producer="([^"]+)"/, 'Producer');
    grab(/<pdf:Producer>([^<]+)</, 'Producer');
    grab(/xmp:CreateDate="([^"]+)"/, 'CreationDate');
    grab(/xmp:ModifyDate="([^"]+)"/, 'ModDate');
    grab(/xmpMM:DocumentID="([^"]+)"/, 'DocumentID');
    grab(/xmpMM:InstanceID="([^"]+)"/, 'DocumentID');
  }

  // Name trees: embedded files + document JavaScript live here.
  const nameTreeNames = (val: PdfVal | undefined, depth = 0): string[] => {
    if (depth > 16) return [];
    const dict = asDict(val)
      ?? (val?.t === 'ref' ? dictOf(val.num) : undefined);
    if (!dict) return [];
    const out: string[] = [];
    const names = dict.get('Names');
    const arr = names?.t === 'array' ? names.items
      : names?.t === 'ref'
        ? (() => { const v = objects.get(names.num)?.value;
            return v?.t === 'array' ? v.items : []; })()
        : [];
    for (let i = 0; i + 1 < arr.length; i += 2) {
      const name = strText(arr[i]);
      if (name) out.push(name);
    }
    const kids = dict.get('Kids');
    if (kids?.t === 'array') {
      for (const kid of kids.items) out.push(...nameTreeNames(kid, depth + 1));
    }
    return out.slice(0, 64);
  };
  const namesDict = asDict(catalog?.get('Names'))
    ?? dictOf(asRef(catalog?.get('Names')));
  if (namesDict?.has('EmbeddedFiles')) {
    const names = nameTreeNames(namesDict.get('EmbeddedFiles'));
    tag('EmbeddedFile',
      names.length > 0 ? names.join(', ') : 'embedded files present',
      objects.get(rootNum ?? -1)?.offset ?? 0, 0);
    removedKinds.push('EMBEDDED');
  }
  if (namesDict?.has('JavaScript')) {
    const names = nameTreeNames(namesDict.get('JavaScript'));
    tag('JavaScript',
      names.length > 0 ? `document scripts: ${names.join(', ')}`
        : 'document JavaScript present',
      objects.get(rootNum ?? -1)?.offset ?? 0, 0);
    removedKinds.push('JAVASCRIPT');
  }

  const isJsAction = (val: PdfVal | undefined, depth = 0): boolean => {
    if (!val || depth > 8) return false;
    const dict = asDict(val)
      ?? (val.t === 'ref' ? dictOf(val.num) : undefined);
    if (!dict) return false;
    if (asName(dict.get('S')) === 'JavaScript') return true;
    return isJsAction(dict.get('Next'), depth + 1);
  };

  for (const obj of objects.values()) {
    const dict = asDict(obj.value);
    if (!dict) continue;
    const type = asName(dict.get('Type'));
    const subtype = asName(dict.get('Subtype'));
    if (type === 'Filespec') {
      const name = strText(dict.get('UF')) ?? strText(dict.get('F'));
      if (name) tag('FileName', name, obj.offset, obj.length);
      const desc = strText(dict.get('Desc'));
      if (desc) tag('Description', desc, obj.offset, obj.length);
      removedKinds.push('EMBEDDED');
    }
    if (type === 'EmbeddedFile') {
      const parms = asDict(dict.get('Params'));
      const size = asNum(parms?.get('Size')) ?? obj.stream?.data.byteLength;
      tag('EmbeddedFile', `embedded file stream, ${size ?? 0} bytes`,
        obj.offset, obj.length);
      const created = strText(parms?.get('CreationDate'));
      if (created) tag('CreationDate', created, obj.offset, obj.length);
      const modified = strText(parms?.get('ModDate'));
      if (modified) tag('ModDate', modified, obj.offset, obj.length);
      removedKinds.push('EMBEDDED');
    }
    if (asName(dict.get('S')) === 'JavaScript' || dict.has('JS')) {
      const js = dict.get('JS');
      const text = strText(js)
        ?? (js?.t === 'ref' && objects.get(js.num)?.stream
          ? LATIN1.decode(streamBytes(objects.get(js.num)!)
              ?.subarray(0, 256) ?? new Uint8Array(0))
          : undefined);
      tag('JavaScript', text && text.trim() !== ''
        ? text.slice(0, 256) : 'JavaScript action',
        obj.offset, obj.length);
      removedKinds.push('JAVASCRIPT');
    }
    if (obj.kind === 'ANNOT') {
      const contents = strText(dict.get('Contents'));
      if (contents) {
        tag('AnnotationText', contents, obj.offset, obj.length);
        removedKinds.push('ANNOTATION');
      }
      const author = strText(dict.get('T'));
      if (author) {
        tag('Author', author, obj.offset, obj.length);
        removedKinds.push('ANNOTATION');
      }
      const subj = strText(dict.get('Subj'));
      if (subj) tag('Subject', subj, obj.offset, obj.length);
      const nm = strText(dict.get('NM'));
      if (nm) tag('AnnotID', nm, obj.offset, obj.length);
      const created = strText(dict.get('CreationDate'));
      if (created) tag('CreationDate', created, obj.offset, obj.length);
      const modified = strText(dict.get('M'));
      if (modified) tag('ModDate', modified, obj.offset, obj.length);
      if (isJsAction(dict.get('A')) || dict.has('AA')) {
        tag('JavaScript', 'annotation action script', obj.offset, obj.length);
        removedKinds.push('JAVASCRIPT');
      }
    }
    if (dict.has('FT')) {
      const fieldName = strText(dict.get('T')) ?? '?';
      const collect = (val: PdfVal | undefined): string[] => {
        const s = strText(val);
        if (s !== undefined) return s.trim() === '' ? [] : [s];
        if (val?.t === 'array') {
          return val.items.flatMap((i) => collect(i));
        }
        if (val?.t === 'name') return [val.v];
        return [];
      };
      for (const v of [...collect(dict.get('V')), ...collect(dict.get('DV'))]) {
        tag('FormValue', `${fieldName} = ${v}`, obj.offset, obj.length);
        removedKinds.push('FORM-VALUE');
      }
      const tooltip = strText(dict.get('TU'));
      if (tooltip) tag('FormTooltip', tooltip, obj.offset, obj.length);
    }
    if (dict.has('PieceInfo')) {
      tag('PieceInfo', 'private application data (PieceInfo)',
        obj.offset, obj.length);
      removedKinds.push('PIECEINFO');
    }
    if (obj.kind === 'THUMB') {
      tag('Thumbnail', `page thumbnail stream, ${obj.stream?.data.byteLength ?? 0} bytes`,
        obj.offset, obj.length);
      removedKinds.push('THUMB');
    }
    if (type === 'Page' && dict.has('Thumb')) {
      removedKinds.push('THUMB');
    }
    if (obj.num === rootNum) {
      if (isJsAction(dict.get('OpenAction'))) {
        tag('JavaScript', 'OpenAction runs JavaScript', obj.offset, obj.length);
        removedKinds.push('JAVASCRIPT');
      }
      if (dict.has('AA')) {
        tag('JavaScript', 'catalog additional actions (AA)',
          obj.offset, obj.length);
        removedKinds.push('JAVASCRIPT');
      }
      const acro = asDict(dict.get('AcroForm'))
        ?? dictOf(asRef(dict.get('AcroForm')));
      if (acro?.has('XFA')) {
        tag('FormValue', 'XFA form data (filled values in XML)',
          obj.offset, obj.length);
        removedKinds.push('FORM-VALUE');
      }
    }
    void subtype;
  }

  // ---- gaps: comments, superseded objects, trailing -----------------
  // Everything not covered by a live object / xref / header is a
  // gap. Whitespace gaps are structure. Comment lines are metadata
  // (people stash stuff there, and the binary-marker comment after
  // the header is the one legit exception). Old object copies in a
  // gap are superseded revisions. Anything else nonzero is
  // unaccounted and gets flagged as such.
  const covered: Array<[number, number]> = intervals
    .map((iv) => [iv.offset, iv.offset + iv.length] as [number, number])
    .sort((a, c) => a[0] - c[0]);
  const gaps: Array<[number, number]> = [];
  {
    let cursor = 0;
    for (const [start, end] of covered) {
      if (start > cursor) gaps.push([cursor, start]);
      cursor = Math.max(cursor, end);
    }
    if (cursor < b.byteLength) gaps.push([cursor, b.byteLength]);
  }
  const eofEnd = lastEof >= 0 ? lastEof + 5 : b.byteLength;
  let superseded = 0;
  let commentBytes = 0;
  const splitGaps: Array<[number, number]> = [];
  for (const [gs, ge] of gaps) {
    if (gs < eofEnd && ge > eofEnd) {
      splitGaps.push([gs, eofEnd], [eofEnd, ge]);
    } else splitGaps.push([gs, ge]);
  }
  for (const [gs, ge] of splitGaps) {
    if (gs >= eofEnd) {
      // After the final %%EOF: trailing stash, whatever it is.
      const tail = b.subarray(gs, ge);
      if (tail.some((x) => !isWs(x))) {
        seg(gs, ge - gs, 'TRAILING', 'trailing', 'bytes after %%EOF');
        tag('JunkBytes', `${ge - gs} byte(s) after the final %%EOF`, gs, ge - gs);
        removedKinds.push('TRAILING');
      } else {
        intervals.push({ offset: gs, length: ge - gs, classification: 'structural' });
      }
      continue;
    }
    let i = gs;
    let plainStart = gs;
    const flushPlain = (to: number): void => {
      if (to <= plainStart) return;
      const chunk = b.subarray(plainStart, to);
      const trimmed = LATIN1.decode(chunk).trim();
      if (chunk.every((x) => isWs(x))
          || /^(startxref\s*\d+|%%EOF|\d+)$/.test(trimmed)) {
        intervals.push({ offset: plainStart, length: to - plainStart,
          classification: 'structural' });
      }
      // Non-whitespace plain gap stays unaccounted on purpose,
      // unless the object scan below claims it.
    };
    while (i < ge) {
      if (b[i] === 0x25) { // % comment (%%EOF lines included)
        let j = i;
        while (j < ge && b[j] !== 10 && b[j] !== 13) j++;
        const line = LATIN1.decode(b.subarray(i, j));
        const isEof = line.startsWith('%%EOF');
        const isBinaryMarker = i < headerLineEnd + 64
          && b.subarray(i, j).some((x) => x > 127);
        if (isEof || isBinaryMarker) {
          flushPlain(i);
          intervals.push({ offset: i, length: j - i,
            classification: 'structural' });
          i = j;
          plainStart = j;
          continue;
        }
        flushPlain(i);
        seg(i, j - i, 'COMMENT', 'metadata', 'pdf comment');
        commentBytes += j - i;
        if (commentBytes <= 4096) {
          tag('PdfComment', line.slice(1).trim(), i, j - i);
        }
        removedKinds.push('COMMENT');
        i = j;
        plainStart = j;
        continue;
      }
      i++;
    }
    flushPlain(ge);
  }
  // Superseded / orphan object copies hiding in gaps.
  {
    const gapText = (gs: number, ge: number): string =>
      LATIN1.decode(b.subarray(gs, ge));
    for (const [gs, ge] of gaps) {
      if (gs >= eofEnd) continue;
      const text = gapText(gs, ge);
      const re = /(?:^|[\r\n])(\d{1,7}) (\d{1,5}) obj(?=[\s<(\[/])/g;
      let m: RegExpExecArray | null;
      while ((m = re.exec(text)) !== null) {
        const offset = gs + m.index + m[0].indexOf(m[1]!);
        const raw = parseObjectAt(offset, Number(m[1]));
        if (!raw || raw.end > ge + 16) continue;
        superseded++;
        seg(offset, Math.min(raw.end, ge) - offset, 'SUPERSEDED',
          'metadata', `old copy of object ${m[1]}`);
        if (superseded <= 8) {
          // Old Info copies are the juicy ones, name them.
          const dict = asDict(raw.value);
          const author = dict ? strText(dict.get('Author')) : undefined;
          const title = dict ? strText(dict.get('Title')) : undefined;
          if (author || title) {
            tag('Author', author ?? title ?? '', offset, raw.end - offset);
          }
        }
      }
    }
  }
  if (superseded > 0 || eofCount > 1) {
    tag('IncrementalUpdate',
      `${Math.max(revisions, eofCount)} revision(s), ${superseded} superseded object(s) still in the file (deleted content may remain readable)`,
      headerAt, 8);
    removedKinds.push('INCREMENTAL');
  }
  if (commentBytes > 4096) {
    warnings.push(`PDF: ${commentBytes} bytes of comments, only first ones listed`);
  }
  if (suppressedSegments > 0) {
    warnings.push(`PDF: ${suppressedSegments} more segments aggregated in report`);
  }

  return {
    version, headerAt, objects, trailer, rootNum, infoNum,
    segments, tags: finishTags(sink), warnings: capWarnings(warnings),
    intervals, blockers,
    removedKinds: [...new Set(removedKinds)],
    encrypted, signed, pageCount, hasCatalog, hasPages,
  };
}

export function parsePdf(b: Uint8Array): Result<ParsedMedia> {
  const a = analyze(b);
  const coverage = computeCoverage(b, a.intervals);
  const findings = classifyTags(a.tags);
  if (!a.hasCatalog) {
    findings.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingCatalog',
      preview: 'PDF: no document catalog (/Root)',
      remediation: 'File is truncated or not really a PDF' });
  } else if (!a.hasPages) {
    findings.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingPages',
      preview: 'PDF: catalog has no /Pages tree',
      remediation: 'File is truncated or not really a PDF' });
  }
  const unaccounted = unaccountedFinding(coverage);
  if (unaccounted) findings.push(unaccounted);
  return ok({
    format: 'pdf', segments: a.segments, tags: a.tags, findings,
    warnings: a.warnings, coverage,
  });
}

// ---- scrub: rebuild with live objects only --------------------------

function serialize(val: PdfVal, out: string[]): void {
  switch (val.t) {
    case 'dict': {
      out.push('<<');
      for (const [key, v] of val.map) {
        out.push(`/${escapeName(key)} `);
        serialize(v, out);
        out.push(' ');
      }
      out.push('>>');
      return;
    }
    case 'array': {
      out.push('[');
      for (const item of val.items) {
        serialize(item, out);
        out.push(' ');
      }
      out.push(']');
      return;
    }
    case 'name': out.push(`/${escapeName(val.v)}`); return;
    case 'str': {
      // Literal form when it reads like text (outline titles and
      // link URIs stay greppable), hex for binary strings.
      const printable = val.bytes.every(
        (x) => x === 9 || x === 10 || x === 13 || (x >= 32 && x < 127));
      if (printable) {
        let lit = '(';
        for (const x of val.bytes) {
          if (x === 0x28 || x === 0x29 || x === 0x5c) lit += '\\';
          lit += String.fromCharCode(x);
        }
        out.push(`${lit})`);
      } else {
        let hex = '<';
        for (const x of val.bytes) hex += x.toString(16).padStart(2, '0');
        out.push(`${hex}>`);
      }
      return;
    }
    case 'num': out.push(val.raw); return;
    case 'bool': out.push(val.v ? 'true' : 'false'); return;
    case 'null': out.push('null'); return;
    case 'ref': out.push(`${val.num} ${val.gen} R`); return;
    case 'kw': out.push(val.v); return;
  }
}
function escapeName(name: string): string {
  let out = '';
  for (const ch of name) {
    const c = ch.charCodeAt(0);
    out += c <= 32 || c >= 127 || '()<>[]{}/%#'.includes(ch)
      ? `#${c.toString(16).padStart(2, '0')}` : ch;
  }
  return out;
}

export function planPdfScrub(b: Uint8Array):
  Result<{ bytes: Uint8Array; removed: string[]; warnings: string[] }> {
  const a = analyze(b);
  if (a.blockers.length > 0) return err('MALFORMED', a.blockers[0]!);
  if (!a.hasCatalog || a.rootNum === undefined) {
    return err('MALFORMED', 'PDF: no document catalog, refusing to scrub');
  }
  if (!a.hasPages) {
    return err('MALFORMED', 'PDF: no /Pages tree, refusing to scrub');
  }
  const warnings: string[] = [
    'PDF: rebuilt with live objects only; outlines and link URIs kept (visible structure), page text unchanged',
  ];

  const dictOf = (num: number): Dict | undefined =>
    asDict(a.objects.get(num)?.value);
  const isJsAction = (val: PdfVal | undefined, depth = 0): boolean => {
    if (!val || depth > 8) return false;
    const dict = asDict(val)
      ?? (val.t === 'ref' ? dictOf(val.num) : undefined);
    if (!dict) return false;
    if (asName(dict.get('S')) === 'JavaScript') return true;
    return isJsAction(dict.get('Next'), depth + 1);
  };

  // Deep-transform one value: metadata keys out, recursively.
  // Returns a fresh value, originals stay untouched for the audit.
  const transform = (val: PdfVal, depth = 0): PdfVal => {
    if (depth > MAX_DEPTH) return val;
    if (val.t === 'array') {
      return { t: 'array', items: val.items.map((i) => transform(i, depth + 1)) };
    }
    if (val.t !== 'dict') return val;
    const src = val.map;
    const map: Dict = new Map();
    const isAnnot = !src.has('FT')
      && (asName(src.get('Type')) === 'Annot'
      || (src.has('Rect') && src.has('Subtype')
        && (src.has('Contents') || src.has('T') || src.has('Border'))));
    const isField = src.has('FT');
    const hadValue = src.has('V') || src.has('DV');
    for (const [key, v] of src) {
      // Gone everywhere: XMP pointer, private app data, thumbnails,
      // additional actions, embedded-file/javascript name trees,
      // XFA form xml, and the date keys (metadata wherever they sit).
      if (key === 'Metadata' || key === 'PieceInfo' || key === 'Thumb'
          || key === 'AA' || key === 'XFA'
          || key === 'CreationDate' || key === 'ModDate'
          || key === 'LastModified') continue;
      if (key === 'Names') {
        const names = transform(v, depth + 1);
        const nd = asDict(names);
        if (nd) {
          nd.delete('EmbeddedFiles');
          nd.delete('JavaScript');
          if (nd.size === 0) continue;
        }
        map.set(key, names);
        continue;
      }
      if (key === 'OpenAction' && isJsAction(v)) continue;
      if (key === 'A' && isJsAction(v)) continue;
      if (key === 'JS' && asName(src.get('S')) === 'JavaScript') continue;
      if (isAnnot && (key === 'Contents' || key === 'T' || key === 'Subj'
          || key === 'NM' || key === 'M')) continue;
      // Annotation appearance can render the comment text itself
      // (FreeText), field appearance renders the filled value.
      // Privacy wins over looks, and the warning says so.
      if (key === 'AP' && ((isAnnot && (src.has('Contents')
          || asName(src.get('Subtype')) === 'FreeText'
          || asName(src.get('Subtype')) === 'Text'))
          || (isField && hadValue))) continue;
      if (isField && (key === 'V' || key === 'DV' || key === 'TU')) continue;
      map.set(key, transform(v, depth + 1));
    }
    return { t: 'dict', map };
  };

  // Transformed live objects, minus the pure-metadata ones.
  const kept = new Map<number, { gen: number; value: PdfVal;
    stream?: Uint8Array }>();
  for (const obj of a.objects.values()) {
    if (obj.num === a.infoNum) continue;
    if (obj.kind === 'XMP' || obj.kind === 'EMBEDDED'
        || obj.kind === 'FILESPEC' || obj.kind === 'THUMB'
        || obj.kind === 'OBJSTM' || obj.kind === 'XREF') continue;
    let value = transform(obj.value);
    if (obj.stream) {
      const dict = asDict(value);
      if (dict) {
        // Direct Length: the old indirect length object can then
        // be garbage collected like everything else unreferenced.
        dict.set('Length', {
          t: 'num', raw: String(obj.stream.data.byteLength),
          v: obj.stream.data.byteLength,
        });
      } else {
        return err('MALFORMED',
          `PDF: stream object ${obj.num} has no dict, refusing to scrub`);
      }
    }
    kept.set(obj.num, {
      gen: obj.gen, value,
      ...(obj.stream ? { stream: obj.stream.data } : {}),
    });
  }

  // Garbage collect: only what the catalog reaches survives.
  // Embedded files, scripts, old thumbnails and orphan objects
  // become unreachable once their pointers are cut above.
  const reachable = new Set<number>();
  const visit = (val: PdfVal, depth = 0): void => {
    if (depth > MAX_DEPTH) return;
    if (val.t === 'ref') {
      if (reachable.has(val.num)) return;
      reachable.add(val.num);
      const target = kept.get(val.num);
      if (target) visit(target.value, depth + 1);
      return;
    }
    if (val.t === 'dict') {
      for (const v of val.map.values()) visit(v, depth + 1);
    } else if (val.t === 'array') {
      for (const item of val.items) visit(item, depth + 1);
    }
  };
  visit({ t: 'ref', num: a.rootNum, gen: 0 });
  if (!reachable.has(a.rootNum)) {
    return err('MALFORMED', 'PDF: catalog unreachable, refusing to scrub');
  }
  const liveNums = [...reachable]
    .filter((n) => kept.has(n))
    .sort((x, y) => x - y);
  const dropped = a.objects.size - liveNums.length;
  if (dropped > 0) {
    warnings.push(`PDF: dropped ${dropped} metadata/unreferenced object(s)`);
  }
  if (a.removedKinds.includes('ANNOTATION')
      || a.removedKinds.includes('FORM-VALUE')) {
    warnings.push('PDF: annotation text/author and form values removed; their appearance streams went too, so they may look plainer');
  }

  // Write it back: header, objects, plain xref table, trailer
  // with no Info and no /ID. latin1Encode, not TextEncoder: the
  // header binary comment and any non-ASCII keyword bytes came
  // from LATIN1.decode, and UTF-8 re-encoding expanded each of
  // them (the file grew again on every re-scrub).
  const enc = { encode: latin1Encode };
  const parts: Uint8Array[] = [];
  let size = 0;
  const push = (data: Uint8Array): void => {
    parts.push(data);
    size += data.byteLength;
  };
  push(enc.encode(`%PDF-${a.version}\n%\xe2\xe3\xcf\xd3\n`));
  const offsets = new Map<number, number>();
  for (const num of liveNums) {
    const obj = kept.get(num)!;
    offsets.set(num, size);
    const out: string[] = [];
    serialize(obj.value, out);
    push(enc.encode(`${num} ${obj.gen} obj\n${out.join('')}\n`));
    if (obj.stream) {
      push(enc.encode('stream\n'));
      push(obj.stream);
      push(enc.encode('\nendstream\n'));
    }
    push(enc.encode('endobj\n'));
  }
  const xrefAt = size;
  const maxNum = liveNums.length > 0 ? liveNums[liveNums.length - 1]! : 0;
  let xref = 'xref\n';
  let i = 0;
  const allNums = [0, ...liveNums];
  while (i < allNums.length) {
    let j = i;
    while (j + 1 < allNums.length && allNums[j + 1] === allNums[j]! + 1) j++;
    xref += `${allNums[i]} ${j - i + 1}\n`;
    for (let k = i; k <= j; k++) {
      const num = allNums[k]!;
      if (num === 0) {
        xref += '0000000000 65535 f \n';
      } else {
        const gen = kept.get(num)!.gen;
        xref += `${String(offsets.get(num)!).padStart(10, '0')} `
          + `${String(gen).padStart(5, '0')} n \n`;
      }
    }
    i = j + 1;
  }
  xref += `trailer\n<< /Size ${maxNum + 1} /Root ${a.rootNum} `
    + `${kept.get(a.rootNum)!.gen} R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  push(enc.encode(xref));

  const bytes = new Uint8Array(size);
  let at = 0;
  for (const part of parts) {
    bytes.set(part, at);
    at += part.byteLength;
  }
  return ok({ bytes, removed: a.removedKinds, warnings });
}
