import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview, LATIN1, latin1Encode, maxDims,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// Radiance HDR (.hdr / .pic) audit + scrub plan.
//
// The header is plain text lines and Radiance tools write
// their command history into it as comments: paths, usernames,
// the whole pipeline. SOFTWARE= names the writer, unknown
// KEY=value lines ride along unseen, and a token in a comment
// is a token published. EXPOSURE/COLORCORR/PIXASPECT/
// PRIMARIES/GAMMA/FORMAT are rendering semantics, those stay
// (validated numeric, verbatim); everything else in the
// header goes. Pixel data is validated scanline by scanline
// (new-style RLE or flat) so trailing bytes after the last
// scanline are found and cut, pixels byte for byte.
//
// Old-style RLE (a 1,1,1,count pixel meaning "repeat the
// previous one") only shows up in flat scanlines and looks
// exactly like a near-black pixel, so flat data containing
// that pattern makes scrub refuse instead of guessing where
// the image ends. RLE packet counts that dont sum to the
// scanline length, truncated scanlines, a FORMAT i dont
// know: scrub refuses too.

const KEEP_VARS: Record<string, number> = {
  EXPOSURE: 1, COLORCORR: 3, PIXASPECT: 1, PRIMARIES: 8, GAMMA: 1,
};

export function sniffHdr(b: Uint8Array): boolean {
  if (b.byteLength < 8) return false;
  const head = LATIN1.decode(b.subarray(0, Math.min(16, b.byteLength)));
  return /^#\?(RADIANCE|RGBE)([\r\n ]|$)/.test(head);
}

interface Walk {
  width: number; height: number;
  keptLines: string[];
  resolutionLine: string;
  pixelStart: number; pixelEnd: number;
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  broken: string | null;
  removed: string[];
}

function walk(b: Uint8Array): Walk | { error: string } {
  const w: Walk = {
    width: 0, height: 0, keptLines: [], resolutionLine: '',
    pixelStart: 0, pixelEnd: 0, segments: [], sink: newTagSink(),
    warnings: [], broken: null, removed: [],
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    if (length > 0) {
      pushSegment(w.segments, { offset, length, kind, label, classification });
    }
  };
  const tag = (key: string, offset: number, length: number, value: string): void => {
    if (value.trim() !== '') addTag(w.sink, { key, offset, length, value });
  };

  // Header lines until the blank line, capped so a text file
  // with the right first line cant make us scan forever.
  const lines: Array<{ text: string; offset: number; length: number }> = [];
  let o = 0;
  for (;;) {
    if (o >= b.byteLength) return { error: 'HDR header has no blank line (truncated)' };
    if (o > 65536 || lines.length > 1024) {
      return { error: 'HDR header is over 64 KiB / 1024 lines, not trusting it' };
    }
    const nl = b.indexOf(0x0a, o);
    if (nl < 0) return { error: 'HDR header line is unterminated (truncated)' };
    const raw = LATIN1.decode(b.subarray(o, nl)).replace(/\r$/, '');
    lines.push({ text: raw, offset: o, length: nl + 1 - o });
    o = nl + 1;
    if (raw === '') break;
  }
  const magic = lines[0]!;
  if (!/^#\?(RADIANCE|RGBE)\s*$/.test(magic.text)) {
    tag('Comment', magic.offset, magic.length,
      `magic line carries extra text: ${magic.text}`);
    w.removed.push('MAGIC-JUNK');
  }
  seg(magic.offset, magic.length, 'HEADER', 'structural', 'HDR magic line');

  let formatSeen = 0;
  for (const line of lines.slice(1, -1)) {
    const text = line.text;
    if (text.startsWith('#')) {
      seg(line.offset, line.length, 'HEADER-LINE', 'metadata', 'HDR comment line');
      tag('Comment', line.offset, line.length, text.replace(/^#\s?/, ''));
      w.removed.push('COMMENT');
      continue;
    }
    const eq = text.indexOf('=');
    const key = eq > 0 ? text.slice(0, eq).trim().toUpperCase() : '';
    const value = eq > 0 ? text.slice(eq + 1).trim() : '';
    if (key === 'FORMAT') {
      formatSeen++;
      if (value === '32-bit_rle_rgbe' || value === '32-bit_rle_xyze') {
        seg(line.offset, line.length, 'HEADER-LINE', 'structural', 'HDR FORMAT');
        w.keptLines.push(`FORMAT=${value}`);
      } else {
        seg(line.offset, line.length, 'HEADER-LINE', 'metadata', 'HDR FORMAT');
        tag('Software', line.offset, line.length, `FORMAT=${value}`);
        w.broken = `FORMAT=${value} is not one i can validate`;
        w.warnings.push(`HDR: ${w.broken}`);
      }
      continue;
    }
    const floatCount = KEEP_VARS[key];
    if (floatCount !== undefined) {
      const nums = value.split(/\s+/).map(Number);
      const valid = nums.length === floatCount
        && nums.every((n) => Number.isFinite(n) && n > 0);
      if (valid) {
        seg(line.offset, line.length, 'HEADER-LINE', 'structural',
          `HDR ${key} (rendering)`);
        w.keptLines.push(`${key}=${value}`);
        continue;
      }
      seg(line.offset, line.length, 'HEADER-LINE', 'metadata', `HDR ${key}`);
      tag(key === 'GAMMA' ? 'Gamma' : `HdrVar:${key}`,
        line.offset, line.length, `${key}=${value} (not valid numbers, dropped)`);
      w.removed.push(key);
      continue;
    }
    seg(line.offset, line.length, 'HEADER-LINE', 'metadata',
      `HDR header line ${key || '(free text)'}`);
    if (key === 'SOFTWARE') {
      tag('Software', line.offset, line.length, value);
    } else if (key !== '') {
      tag(`HdrVar:${key}`, line.offset, line.length, value);
    } else {
      tag('Comment', line.offset, line.length, text);
    }
    w.removed.push(key || 'HEADER-TEXT');
  }
  if (formatSeen === 0) {
    w.warnings.push('HDR: no FORMAT line, readers assume 32-bit_rle_rgbe');
  } else if (formatSeen > 1) {
    w.broken = 'duplicate FORMAT lines';
    w.warnings.push('HDR: duplicate FORMAT lines');
  }
  const blank = lines[lines.length - 1]!;
  seg(blank.offset, blank.length, 'HEADER-LINE', 'structural', 'HDR blank line');

  // Resolution line: "-Y 48 +X 64" and friends. First axis is
  // the scanline count, second is pixels per scanline.
  const resNl = b.indexOf(0x0a, o);
  if (resNl < 0) return { error: 'HDR resolution line is missing (truncated)' };
  const resText = LATIN1.decode(b.subarray(o, resNl)).replace(/\r$/, '');
  const m = /^([+-])([XY])\s+(\d+)\s+([+-])([XY])\s+(\d+)\s*$/.exec(resText);
  if (!m || m[2] === m[5]) {
    return { error: `HDR resolution line "${resText.slice(0, 64)}" does not parse` };
  }
  w.resolutionLine = resText.trim();
  seg(o, resNl + 1 - o, 'RESOLUTION', 'structural', 'HDR resolution line');
  const scanlines = Number(m[3]);
  const lineLength = Number(m[6]);
  w.width = m[2] === 'X' ? scanlines : lineLength;
  w.height = m[2] === 'Y' ? scanlines : lineLength;
  if (scanlines <= 0 || lineLength <= 0) {
    w.broken = 'resolution has a zero axis';
    w.warnings.push('HDR: resolution has a zero axis');
  }
  w.pixelStart = resNl + 1;

  // Validate pixel data scanline by scanline.
  let p = w.pixelStart;
  const rleRange = lineLength >= 8 && lineLength <= 32767;
  for (let s = 0; s < scanlines && !w.broken; s++) {
    if (rleRange && p + 4 <= b.byteLength
        && b[p] === 2 && b[p + 1] === 2
        && ((b[p + 2]! << 8) | b[p + 3]!) === lineLength) {
      p += 4;
      for (let plane = 0; plane < 4 && !w.broken; plane++) {
        let decoded = 0;
        while (decoded < lineLength) {
          if (p >= b.byteLength) {
            w.broken = `scanline ${s} RLE data truncated`;
            break;
          }
          const count = b[p++]!;
          if (count === 0) {
            w.broken = `scanline ${s} has a zero RLE packet count`;
            break;
          }
          if (count > 128) {
            if (p >= b.byteLength) {
              w.broken = `scanline ${s} RLE run truncated`;
              break;
            }
            p++;
            decoded += count - 128;
          } else {
            if (p + count > b.byteLength) {
              w.broken = `scanline ${s} RLE literal truncated`;
              break;
            }
            p += count;
            decoded += count;
          }
        }
        if (!w.broken && decoded !== lineLength) {
          w.broken = `scanline ${s} plane ${plane} decodes to ${decoded}, expected ${lineLength}`;
        }
      }
    } else {
      // Flat scanline.
      const bytes = lineLength * 4;
      if (p + bytes > b.byteLength) {
        w.broken = `scanline ${s} truncated (flat ${bytes} bytes, ${b.byteLength - p} present)`;
        p = b.byteLength;
        break;
      }
      for (let i = p; i + 3 < p + bytes; i += 4) {
        if (b[i] === 1 && b[i + 1] === 1 && b[i + 2] === 1 && b[i + 3] !== 0) {
          w.broken = 'flat scanline contains a 1,1,1,count pixel (old-style RLE or near-black, cant tell)';
          w.warnings.push(
            'HDR: flat scanline contains a 1,1,1,count pixel; old-style RLE and a near-black pixel look identical, scrub refuses');
          break;
        }
      }
      p += bytes;
    }
  }
  if (w.broken && !w.warnings.some((x) => x.includes(w.broken!))) {
    w.warnings.push(`HDR: ${w.broken}`);
  }
  w.pixelEnd = Math.min(p, b.byteLength);
  seg(w.pixelStart, w.pixelEnd - w.pixelStart, 'PIXELS', 'image', 'HDR pixel data');
  if (!w.broken && w.pixelEnd < b.byteLength) {
    const tail = b.subarray(w.pixelEnd);
    seg(w.pixelEnd, tail.byteLength, 'TRAILING', 'trailing',
      'bytes after HDR pixels');
    if (tail.some((x) => x !== 0)) {
      tag('JunkBytes', w.pixelEnd, tail.byteLength,
        `trailing bytes: ${bytesPreview(tail, 48)}`);
    }
    w.removed.push('TRAILING');
  }
  w.segments.sort((a, c) => a.offset - c.offset);
  return w;
}

export function parseHdr(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffHdr(b)) return err('UNKNOWN_FORMAT', 'not HDR');
  const w = walk(b);
  if ('error' in w) return err('MALFORMED', w.error);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'hdr',
    ...(w.width > 0 && w.height > 0
      ? { dimensions: { width: w.width, height: w.height } } : {}),
    ...(maxDims(undefined, w.width, w.height)
      ? { pixelUpperBound: maxDims(undefined, w.width, w.height)! } : {}),
    segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

export function planHdrScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if ('error' in w) return err('MALFORMED', w.error);
  if (w.broken) {
    return err('MALFORMED',
      `HDR: ${w.broken}; scrub refuses instead of guessing where pixels end`);
  }
  // latin1Encode: kept header lines came from LATIN1.decode;
  // UTF-8 would expand non-ASCII bytes on every re-scrub.
  const head = latin1Encode(
    `#?RADIANCE\n${w.keptLines.map((l) => `${l}\n`).join('')}\n${w.resolutionLine}\n`);
  const pixels = b.subarray(w.pixelStart, w.pixelEnd);
  const out = new Uint8Array(head.byteLength + pixels.byteLength);
  out.set(head);
  out.set(pixels, head.byteLength);
  return ok({ bytes: out, removed: w.removed, warnings: w.warnings });
}
