import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview, LATIN1, latin1Encode,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// PNM audit + scrub plan. pbm/pgm/ppm (P1-P6) and pam (P7).
//
// The leak here is dumb and old: comments. A '#' line can sit
// anywhere whitespace can, in the header and (ascii variants)
// between the samples too, and writers really do put
// "# Creator: <name> <version>" in there. PAM is worse, its
// header takes arbitrary KEY value lines readers ignore, so
// AUTHOR / X-WHATEVER lines ride along unseen. Plus the usual
// stash slots: bytes after the raster, and the padding bits at
// the end of each P4 row (nobody renders them).
//
// Scrub rebuilds a canonical header and copies the raster byte
// for byte (binary) or re-emits the same sample values in
// plain decimal (ascii, where comments hide between samples,
// so verbatim copy would keep the leak). P4 pad bits zeroed,
// pixels dont change. A custom PAM TUPLTYPE is rendering
// semantics, not metadata i can cut: kept, tagged, warned.
// Truncated raster / duplicate PAM structural field / sample
// count lying: scrub refuses instead of guessing.

const KNOWN_TUPLTYPES = new Set([
  'BLACKANDWHITE', 'GRAYSCALE', 'RGB',
  'BLACKANDWHITE_ALPHA', 'GRAYSCALE_ALPHA', 'RGB_ALPHA',
]);

export function sniffPnm(b: Uint8Array): boolean {
  return b.byteLength >= 3 && b[0] === 0x50 // 'P'
    && b[1]! >= 0x31 && b[1]! <= 0x37
    && isWs(b[2]!);
}
const isWs = (c: number): boolean =>
  c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x0b || c === 0x0c;

interface Span { offset: number; length: number; kind: string }
interface Walk {
  subtype: number; // 1..7
  width: number; height: number; maxval: number; depth: number;
  tupltype: string | null;
  headerEnd: number; // raster starts here
  rasterLength: number; // bytes of raster actually present/expected
  samples: number[] | null; // ascii variants only
  comments: Span[];
  pamFields: Span[]; // unknown PAM header lines
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  broken: string | null;
  padBitsDirty: boolean;
}

// Skip whitespace and comments starting at o. Comments get
// recorded, they are the whole point. Returns new offset.
function skipWsComments(b: Uint8Array, o: number, w: Walk): number {
  for (;;) {
    while (o < b.byteLength && isWs(b[o]!)) o++;
    if (o < b.byteLength && b[o] === 0x23) { // '#'
      const start = o;
      while (o < b.byteLength && b[o] !== 0x0a) o++;
      if (o < b.byteLength) o++; // eat the newline too
      w.comments.push({ offset: start, length: o - start, kind: 'COMMENT' });
      const text = LATIN1.decode(b.subarray(start + 1, o)).trim();
      if (text) {
        addTag(w.sink, { key: 'Comment', offset: start, length: o - start, value: text });
      }
      continue;
    }
    return o;
  }
}

// Read one header integer token. Null when there isnt one.
function readInt(b: Uint8Array, o: number, w: Walk):
  { value: number; next: number } | null {
  o = skipWsComments(b, o, w);
  let value = 0;
  let digits = 0;
  while (o < b.byteLength && b[o]! >= 0x30 && b[o]! <= 0x39) {
    value = value * 10 + (b[o]! - 0x30);
    if (value > 1_000_000_000) return null; // dims dont get to be silly
    o++; digits++;
  }
  return digits > 0 ? { value, next: o } : null;
}

function walkPam(b: Uint8Array, w: Walk): void {
  // P7 header: KEY value lines until ENDHDR, comments allowed.
  const seen = new Map<string, string>();
  let o = 2;
  for (;;) {
    // one line
    let eol = o;
    while (eol < b.byteLength && b[eol] !== 0x0a) eol++;
    const lineEnd = eol < b.byteLength ? eol + 1 : eol;
    const raw = LATIN1.decode(b.subarray(o, eol)).replace(/\r$/, '');
    const line = raw.trim();
    if (o >= b.byteLength) {
      w.broken ??= 'PAM header has no ENDHDR';
      w.warnings.push('PNM: PAM header has no ENDHDR');
      w.headerEnd = b.byteLength;
      break;
    }
    if (line === 'ENDHDR') { w.headerEnd = lineEnd; break; }
    if (line.startsWith('#')) {
      w.comments.push({ offset: o, length: lineEnd - o, kind: 'COMMENT' });
      const text = line.slice(1).trim();
      if (text) {
        addTag(w.sink, { key: 'Comment', offset: o, length: lineEnd - o, value: text });
      }
    } else if (line !== '') {
      const sp = line.search(/\s/);
      const key = (sp < 0 ? line : line.slice(0, sp)).toUpperCase();
      const value = sp < 0 ? '' : line.slice(sp).trim();
      if (['WIDTH', 'HEIGHT', 'DEPTH', 'MAXVAL', 'TUPLTYPE'].includes(key)) {
        if (seen.has(key)) {
          // Two WIDTHs: readers disagree on which wins, so i
          // cant know the real raster size. refuse, dont guess.
          w.broken ??= `duplicate PAM ${key} field`;
          w.warnings.push(`PNM: duplicate PAM ${key} field`);
        }
        seen.set(key, value);
      } else {
        w.pamFields.push({ offset: o, length: lineEnd - o, kind: 'PAM-FIELD' });
        // Key as-is: an AUTHOR line should classify like one.
        addTag(w.sink, {
          key: /^[A-Za-z][A-Za-z0-9_-]*$/.test(key) ? key : 'UnknownPamField',
          offset: o, length: lineEnd - o, value: value || line,
        });
      }
    }
    o = lineEnd;
  }
  const num = (key: string): number => {
    const v = seen.get(key);
    return v !== undefined && /^\d+$/.test(v) ? Number(v) : 0;
  };
  w.width = num('WIDTH');
  w.height = num('HEIGHT');
  w.depth = num('DEPTH');
  w.tupltype = seen.get('TUPLTYPE') ?? null;
  w.maxval = num('MAXVAL');
  if (w.maxval === 0 && w.tupltype !== null
      && (w.tupltype === 'BLACKANDWHITE'
        || w.tupltype === 'BLACKANDWHITE_ALPHA')) {
    w.maxval = 1; // spec lets bw pam omit it
  }
  if (w.tupltype !== null && !KNOWN_TUPLTYPES.has(w.tupltype)) {
    addTag(w.sink, {
      key: 'TuplType', offset: 0, length: w.headerEnd,
      value: `custom TUPLTYPE "${w.tupltype}" (kept: rendering semantics)`,
    });
    w.warnings.push('PNM: custom PAM TUPLTYPE kept as-is (rendering semantics, not cut)');
  }
}

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    subtype: b[1]! - 0x30, width: 0, height: 0, maxval: 1, depth: 1,
    tupltype: null, headerEnd: 0, rasterLength: 0, samples: null,
    comments: [], pamFields: [], segments: [], sink: newTagSink(),
    warnings: [], broken: null, padBitsDirty: false,
  };
  if (w.subtype === 7) {
    walkPam(b, w);
  } else {
    w.depth = w.subtype === 3 || w.subtype === 6 ? 3 : 1;
    const width = readInt(b, 2, w);
    const height = width ? readInt(b, width.next, w) : null;
    if (!width || !height) {
      w.broken = 'header has no width/height';
      w.warnings.push('PNM: header has no width/height');
      w.headerEnd = b.byteLength;
      return finish(b, w);
    }
    w.width = width.value;
    w.height = height.value;
    let o = height.next;
    if (w.subtype !== 1 && w.subtype !== 4) {
      const maxval = readInt(b, o, w);
      if (!maxval) {
        w.broken = 'header has no maxval';
        w.warnings.push('PNM: header has no maxval');
        w.headerEnd = b.byteLength;
        return finish(b, w);
      }
      w.maxval = maxval.value;
      o = maxval.next;
    }
    if (w.subtype >= 4) {
      // Binary: exactly one whitespace byte, then raster. CRLF
      // counts as that one delimiter, writers do it all the time.
      if (o >= b.byteLength || !isWs(b[o]!)) {
        w.broken = 'no whitespace delimiter before binary raster';
        w.warnings.push('PNM: no whitespace delimiter before binary raster');
        w.headerEnd = b.byteLength;
        return finish(b, w);
      }
      o++;
      if (b[o - 1] === 0x0d && o < b.byteLength && b[o] === 0x0a) o++;
      w.headerEnd = o;
    } else {
      w.headerEnd = o;
    }
  }
  if (w.width <= 0 || w.height <= 0 || w.depth <= 0
      || w.maxval <= 0 || w.maxval > 65535) {
    w.broken ??= 'width/height/depth/maxval out of range';
    w.warnings.push(
      `PNM: bad header values ${w.width}x${w.height} depth ${w.depth} maxval ${w.maxval}`);
    return finish(b, w);
  }

  const pixels = w.width * w.height;
  if (w.subtype <= 3) {
    // Ascii raster: decimal samples, comments can hide between
    // them. P1 bits may run together with no whitespace at all.
    const want = pixels * w.depth;
    const samples: number[] = [];
    let o = w.headerEnd;
    let nonCanonical = 0;
    let overMax = 0;
    while (samples.length < want) {
      o = skipWsComments(b, o, w);
      if (o >= b.byteLength) break;
      if (w.subtype === 1) {
        const c = b[o]!;
        if (c !== 0x30 && c !== 0x31) {
          w.broken ??= 'P1 sample is not 0/1';
          w.warnings.push('PNM: P1 sample is not 0/1');
          break;
        }
        samples.push(c - 0x30);
        o++;
        continue;
      }
      const start = o;
      if (b[o] === 0x2b) o++; // '+' scanf-ism, canonicalised away
      let value = 0;
      let digits = 0;
      while (o < b.byteLength && b[o]! >= 0x30 && b[o]! <= 0x39) {
        value = value * 10 + (b[o]! - 0x30);
        if (value > 10_000_000) break;
        o++; digits++;
      }
      if (digits === 0) {
        w.broken ??= 'ascii raster has a non-numeric sample';
        w.warnings.push('PNM: ascii raster has a non-numeric sample');
        break;
      }
      const token = LATIN1.decode(b.subarray(start, o));
      if (token !== String(value)) nonCanonical++;
      if (value > w.maxval) overMax++;
      samples.push(value);
    }
    w.samples = samples;
    w.rasterLength = Math.max(0, o - w.headerEnd);
    if (samples.length < want) {
      w.broken ??= `ascii raster truncated (${samples.length}/${want} samples)`;
      w.warnings.push(
        `PNM: ascii raster truncated (${samples.length}/${want} samples)`);
    }
    if (nonCanonical > 0) {
      addTag(w.sink, {
        key: 'ReservedBytes', offset: w.headerEnd, length: w.rasterLength,
        value: `${nonCanonical} non-canonical sample token(s) (leading zeros / plus signs can hide bits)`,
      });
    }
    if (overMax > 0) {
      w.warnings.push(`PNM: ${overMax} sample(s) above maxval ${w.maxval}`);
    }
    // Whatever is left after the last sample is trailing. But
    // comments back there are still comments, read them first.
    const tailStart = skipWsComments(b, o, w);
    if (tailStart < b.byteLength) {
      const tail = b.subarray(tailStart);
      if (tail.some((x) => !isWs(x))) {
        addTag(w.sink, {
          key: 'JunkBytes', offset: tailStart, length: tail.byteLength,
          value: `trailing bytes after raster: ${bytesPreview(tail, 48)}`,
        });
      }
      w.rasterLength = tailStart - w.headerEnd;
    } else {
      w.rasterLength = b.byteLength - w.headerEnd;
    }
  } else {
    const bytesPerSample = w.maxval < 256 ? 1 : 2;
    const expected = w.subtype === 4
      ? Math.ceil(w.width / 8) * w.height
      : pixels * w.depth * bytesPerSample;
    const available = b.byteLength - w.headerEnd;
    if (available < expected) {
      w.broken ??= `raster truncated (${available}/${expected} bytes)`;
      w.warnings.push(`PNM: raster truncated (${available}/${expected} bytes)`);
      w.rasterLength = Math.max(0, available);
    } else {
      w.rasterLength = expected;
      if (available > expected) {
        const tail = b.subarray(w.headerEnd + expected);
        if (tail.some((x) => x !== 0)) {
          addTag(w.sink, {
            key: 'JunkBytes', offset: w.headerEnd + expected,
            length: tail.byteLength,
            value: `trailing bytes after raster: ${bytesPreview(tail, 48)}`,
          });
        }
      }
      if (w.subtype === 4 && w.width % 8 !== 0) {
        const rowBytes = Math.ceil(w.width / 8);
        const padMask = (1 << (rowBytes * 8 - w.width)) - 1;
        for (let y = 0; y < w.height; y++) {
          if ((b[w.headerEnd + y * rowBytes + rowBytes - 1]! & padMask) !== 0) {
            w.padBitsDirty = true;
            break;
          }
        }
        if (w.padBitsDirty) {
          addTag(w.sink, {
            key: 'ReservedBytes', offset: w.headerEnd, length: expected,
            value: 'nonzero P4 row padding bits (never rendered, can hide data)',
          });
        }
      }
    }
  }
  return finish(b, w);
}

function finish(b: Uint8Array, w: Walk): Walk {
  const spans: Array<Segment> = [];
  spans.push({
    offset: 0, length: Math.min(w.headerEnd, b.byteLength),
    kind: 'HEADER', label: `PNM header (P${w.subtype})`,
    classification: 'structural',
  });
  for (const c of w.comments) {
    spans.push({ ...c, label: 'PNM comment', classification: 'metadata' });
  }
  for (const f of w.pamFields) {
    spans.push({ ...f, label: 'unknown PAM header field', classification: 'metadata' });
  }
  if (w.rasterLength > 0) {
    spans.push({
      offset: w.headerEnd, length: w.rasterLength,
      kind: 'PIXELS', label: 'PNM raster', classification: 'image',
    });
  }
  const rasterEnd = w.headerEnd + w.rasterLength;
  if (rasterEnd < b.byteLength && w.headerEnd < b.byteLength) {
    spans.push({
      offset: rasterEnd, length: b.byteLength - rasterEnd,
      kind: 'TRAILING', label: 'bytes after PNM raster',
      classification: 'trailing',
    });
  }
  spans.sort((a, c) => a.offset - c.offset || c.length - a.length);
  for (const s of spans) pushSegment(w.segments, s);
  return w;
}

export function parsePnm(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffPnm(b)) return err('UNKNOWN_FORMAT', 'not PNM');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  const dims = w.width > 0 && w.height > 0
    ? { width: w.width, height: w.height } : undefined;
  return ok({
    format: 'pnm', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
    ...(dims ? { dimensions: dims, pixelUpperBound: dims } : {}),
  });
}

export function planPnmScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `PNM: ${w.broken}; scrub refuses instead of guessing the raster`);
  }
  const removed: string[] = [];
  if (w.comments.length > 0) removed.push('COMMENT');
  if (w.pamFields.length > 0) removed.push('PAM-FIELD');
  if (w.headerEnd + w.rasterLength < b.byteLength) removed.push('TRAILING');
  // latin1Encode: TUPLTYPE came from LATIN1.decode; UTF-8 would
  // expand non-ASCII bytes and grow the file on every re-scrub.
  const enc = { encode: latin1Encode };
  let head: string;
  if (w.subtype === 7) {
    head = `P7\nWIDTH ${w.width}\nHEIGHT ${w.height}\nDEPTH ${w.depth}\n`
      + `MAXVAL ${w.maxval}\n`
      + (w.tupltype !== null ? `TUPLTYPE ${w.tupltype}\n` : '')
      + 'ENDHDR\n';
  } else if (w.subtype === 1 || w.subtype === 4) {
    head = `P${w.subtype}\n${w.width} ${w.height}\n`;
  } else {
    head = `P${w.subtype}\n${w.width} ${w.height}\n${w.maxval}\n`;
  }
  const headBytes = enc.encode(head);
  let raster: Uint8Array;
  if (w.samples !== null) {
    // Same values, plain decimal, one row per line. Comments
    // and padding tricks between samples have nowhere to live.
    const perRow = w.width * w.depth;
    const rows: string[] = [];
    for (let i = 0; i < w.samples.length; i += perRow) {
      rows.push(w.samples.slice(i, i + perRow).join(' '));
    }
    raster = enc.encode(rows.join('\n') + '\n');
    // non-canonical tokens got rewritten above
    if (w.sink.tags.some((t) => t.key === 'ReservedBytes')) {
      removed.push('SAMPLE-TOKENS');
    }
  } else {
    raster = new Uint8Array(
      b.subarray(w.headerEnd, w.headerEnd + w.rasterLength));
    if (w.padBitsDirty) {
      const rowBytes = Math.ceil(w.width / 8);
      const padMask = (1 << (rowBytes * 8 - w.width)) - 1;
      for (let y = 0; y < w.height; y++) {
        const at = y * rowBytes + rowBytes - 1;
        raster[at] = raster[at]! & ~padMask;
      }
      removed.push('P4-PAD-BITS');
    }
  }
  const out = new Uint8Array(headBytes.byteLength + raster.byteLength);
  out.set(headBytes);
  out.set(raster, headBytes.byteLength);
  return ok({ bytes: out, removed, warnings: w.warnings });
}
