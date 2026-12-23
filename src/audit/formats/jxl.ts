import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, addTags, finishTags, capWarnings,
  bytesPreview, LATIN1, maxDims, MAX_SEGMENTS,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { parseExif } from '../exif.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
} from '../provenance.js';

// JPEG XL audit + scrub plan.
//
// Two shapes: a naked codestream (FF 0A ...) with nowhere for
// container metadata to live, and the ISO box container. The
// container is where the diary is: Exif box (gps, serials,
// thumbnail), xml box (xmp), jumb (c2pa), brob (any of those
// brotli-compressed, so the token inside is invisible to a raw
// scan), uuid/unknown boxes, free-box padding with stuff in it.
// And jbrd, the nasty one: jpeg reconstruction data rebuilds
// the original .jpg byte for byte, metadata and all, so a
// "converted" photo still carries the whole original file's
// baggage. That box goes, always.
//
// Scrub is a whitelist rebuild: signature + ftyp canonical,
// jxll, the codestream box(es) verbatim, a verified c2pa jumb
// only when provenance is kept. No absolute offsets point into
// the container, so dropping boxes cant break the codestream.
// jxli frame index goes too (its offsets would lie after the
// drop; decoders dont need it), jhgm gain map goes with a
// warning (hdr rendering may change, privacy wins).
//
// Codestream-internal fields (icc, orientation, extra-channel
// names) are rendering data inside the bitstream. Cutting
// those means re-encoding, so they stay verbatim and the audit
// says so instead of pretending it looked. Same for trailing
// bytes glued onto a naked codestream: without decoding every
// frame there is no honest way to say where the image ends.

const SIGNATURE = new Uint8Array([
  0x00, 0x00, 0x00, 0x0c, 0x4a, 0x58, 0x4c, 0x20, 0x0d, 0x0a, 0x87, 0x0a,
]);
const FTYP = new Uint8Array([
  0x00, 0x00, 0x00, 0x14, 0x66, 0x74, 0x79, 0x70, // 20, 'ftyp'
  0x6a, 0x78, 0x6c, 0x20, 0x00, 0x00, 0x00, 0x00, // 'jxl ', minor 0
  0x6a, 0x78, 0x6c, 0x20,                         // compatible 'jxl '
]);

export function sniffJxl(b: Uint8Array): boolean {
  if (b.byteLength >= 2 && b[0] === 0xff && b[1] === 0x0a) return true;
  if (b.byteLength < SIGNATURE.byteLength) return false;
  return SIGNATURE.every((x, i) => b[i] === x);
}

const u32be = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
const allZero = (b: Uint8Array): boolean => b.every((x) => x === 0);

/** SizeHeader right after the FF 0A signature, lsb-first bits.
 *  Returns null when the prefix is too short or not a codestream. */
function codestreamDims(
  prefix: Uint8Array,
): { width: number; height: number } | null {
  if (prefix.byteLength < 3 || prefix[0] !== 0xff || prefix[1] !== 0x0a) {
    return null;
  }
  let bit = 16; // skip the signature
  const read = (n: number): number | null => {
    let v = 0;
    for (let i = 0; i < n; i++, bit++) {
      const byte = prefix[bit >> 3];
      if (byte === undefined) return null;
      v += ((byte >> (bit & 7)) & 1) * 2 ** i;
    }
    return v;
  };
  const readU32 = (): number | null => {
    const sel = read(2);
    if (sel === null) return null;
    const v = read([9, 13, 18, 30][sel]!);
    return v === null ? null : v + 1;
  };
  const small = read(1);
  if (small === null) return null;
  let height: number | null;
  if (small) {
    const v = read(5);
    height = v === null ? null : (v + 1) * 8;
  } else {
    height = readU32();
  }
  if (height === null || height <= 0) return null;
  const ratio = read(3);
  if (ratio === null) return null;
  let width: number | null;
  if (ratio !== 0) {
    const [num, den] = ([[1, 1], [12, 10], [4, 3], [3, 2], [16, 9],
      [5, 4], [2, 1]] as const)[ratio - 1]!;
    width = Math.floor((height * num) / den);
  } else if (small) {
    const v = read(5);
    width = v === null ? null : (v + 1) * 8;
  } else {
    width = readU32();
  }
  if (width === null || width <= 0) return null;
  return { width, height };
}

interface Box {
  offset: number; size: number; headerSize: number; type: string;
  keep: boolean; provenance: boolean;
}

interface Walk {
  naked: boolean;
  width: number; height: number;
  boxes: Box[];
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  broken: string | null;
  removed: string[];
}

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    naked: b[0] === 0xff && b[1] === 0x0a,
    width: 0, height: 0, boxes: [], segments: [], sink: newTagSink(),
    warnings: [], broken: null, removed: [],
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string,
    provenance = false): void => {
    if (length <= 0) return;
    if (w.segments.length >= MAX_SEGMENTS) {
      w.broken ??= 'too many boxes';
      return;
    }
    w.segments.push({
      offset, length, kind, label, classification,
      ...(provenance ? { provenance: true } : {}),
    });
  };
  const tag = (key: string, offset: number, length: number,
    value: string): void => {
    if (value.trim() !== '') addTag(w.sink, { key, offset, length, value });
  };
  const breakWith = (why: string): void => {
    w.broken ??= why;
    w.warnings.push(`JPEG XL: ${why}`);
  };
  w.warnings.push('JPEG XL: codestream-internal fields (ICC profile, '
    + 'orientation, extra-channel names) are rendering data, kept '
    + 'verbatim and not audited; container metadata boxes are audited.');

  if (w.naked) {
    const dims = codestreamDims(b.subarray(0, Math.min(16, b.byteLength)));
    if (dims) { w.width = dims.width; w.height = dims.height; }
    else breakWith('codestream size header does not parse (truncated?)');
    seg(0, b.byteLength, 'CODESTREAM', 'image', 'JPEG XL codestream');
    w.warnings.push('JPEG XL: naked codestream has no container '
      + 'metadata; trailing bytes after the last frame cant be told '
      + 'apart from codestream without decoding it.');
    return w;
  }

  let codestream: 'jxlc' | 'jxlp' | null = null;
  let jxlpNext = 0;
  let jxlpLastSeen = false;
  let levelSeen = false;
  const prefixParts: Uint8Array[] = [];
  let prefixLen = 0;
  const feedPrefix = (data: Uint8Array): void => {
    if (prefixLen >= 16) return;
    const take = data.subarray(0, 16 - prefixLen);
    prefixParts.push(take);
    prefixLen += take.byteLength;
  };

  let o = 0;
  let index = 0;
  while (o < b.byteLength) {
    if (b.byteLength - o < 8) {
      const tail = b.subarray(o);
      seg(o, tail.byteLength, 'TRAILING', 'trailing',
        'bytes after last JPEG XL box');
      if (!allZero(tail)) {
        tag('JunkBytes', o, tail.byteLength,
          `trailing bytes: ${bytesPreview(tail, 48)}`);
      }
      w.removed.push('TRAILING');
      break;
    }
    let size = u32be(b, o);
    const type = LATIN1.decode(b.subarray(o + 4, o + 8));
    let headerSize = 8;
    // Once the codestream is complete (jxlc seen, or jxlp marked
    // last), bytes that cant form a box are trailing junk glued
    // on the end, not a truncated box: cut them. Before that, a
    // lying size might be the codestream itself, so scrub refuses.
    const complete = codestream === 'jxlc' || jxlpLastSeen;
    const trailingTail = (): void => {
      const tail = b.subarray(o);
      seg(o, tail.byteLength, 'TRAILING', 'trailing',
        'bytes after last JPEG XL box');
      if (!allZero(tail)) {
        tag('JunkBytes', o, tail.byteLength,
          `trailing bytes: ${bytesPreview(tail, 48)}`);
      }
      w.removed.push('TRAILING');
    };
    if (size === 1) { // largesize
      if (b.byteLength - o < 16) {
        if (complete) { trailingTail(); break; }
        breakWith(`box ${type} at ${o} has a truncated largesize header`);
        seg(o, b.byteLength - o, 'TRAILING', 'trailing', 'truncated box');
        break;
      }
      const hi = u32be(b, o + 8);
      const lo = u32be(b, o + 12);
      size = hi * 2 ** 32 + lo;
      headerSize = 16;
    } else if (size === 0) {
      size = b.byteLength - o; // to end of file
    }
    if (size < headerSize || o + size > b.byteLength) {
      if (complete) { trailingTail(); break; }
      breakWith(size < headerSize
        ? `box ${type} at ${o} declares size ${size}, smaller than its header`
        : `box ${type} at ${o} declares ${size} bytes, `
          + `only ${b.byteLength - o} present`);
      seg(o, b.byteLength - o, 'TRAILING', 'trailing', 'truncated box');
      break;
    }
    const payload = b.subarray(o + headerSize, o + size);
    const box: Box = {
      offset: o, size, headerSize, type, keep: false, provenance: false,
    };
    w.boxes.push(box);
    const printable = /^[\x20-\x7e]{4}$/.test(type);
    const kind = printable ? type.trim() || type : '????';

    if (index === 0 && type === 'JXL ') {
      box.keep = true;
      seg(o, size, 'JXL', 'structural', 'JPEG XL signature box');
    } else if (index === 1 && type === 'ftyp') {
      box.keep = true;
      seg(o, size, 'ftyp', 'structural', 'JPEG XL file type box');
      if (payload.byteLength < 8
          || LATIN1.decode(payload.subarray(0, 4)) !== 'jxl ') {
        breakWith('ftyp major brand is not "jxl "');
      } else if (size !== FTYP.byteLength
          || !FTYP.every((x, i) => b[o + i] === x)) {
        tag('UnknownBoxftyp', o, size,
          `non-canonical ftyp (extra brands/version): ${bytesPreview(payload, 80)}`);
        w.removed.push('ftyp-extra');
      }
    } else if (type === 'JXL ' || type === 'ftyp') {
      seg(o, size, kind, 'metadata', `duplicate ${kind} box`);
      tag(`DuplicateChunk${kind}`, o, size,
        `second ${kind} box: ${bytesPreview(payload, 80)}`);
      w.removed.push(kind);
    } else if (type === 'jxll' && !levelSeen) {
      levelSeen = true;
      if (payload.byteLength === 1
          && (payload[0] === 5 || payload[0] === 10)) {
        box.keep = true;
        seg(o, size, 'jxll', 'structural',
          `JPEG XL level ${payload[0]} box`);
      } else {
        seg(o, size, 'jxll', 'metadata', 'invalid JPEG XL level box');
        tag('UnknownBoxjxll', o, size,
          `jxll payload is not one level byte (5/10): ${bytesPreview(payload, 40)}`);
        breakWith('jxll level box is malformed, dropping it could '
          + 'make a level-10 image undecodable');
      }
    } else if (type === 'jxlc' || type === 'jxlp') {
      const isDup = codestream !== null && codestream !== type
        || type === 'jxlc' && codestream === 'jxlc';
      if (isDup) {
        seg(o, size, type, 'metadata', `extra ${type} codestream box`);
        tag(`DuplicateChunk${type}`, o, size,
          `second codestream carrier (${payload.byteLength} bytes)`);
        w.removed.push(type);
      } else if (type === 'jxlc') {
        codestream = 'jxlc';
        box.keep = true;
        seg(o, size, 'jxlc', 'image', 'JPEG XL codestream box');
        feedPrefix(payload);
      } else {
        codestream = 'jxlp';
        if (payload.byteLength < 4) {
          breakWith('jxlp piece shorter than its 4-byte index');
          seg(o, size, 'jxlp', 'image', 'JPEG XL partial codestream');
        } else {
          const idx = u32be(payload, 0);
          const last = (idx & 0x80000000) !== 0;
          const n = idx & 0x7fffffff;
          if (jxlpLastSeen) {
            breakWith('jxlp piece after the piece marked last');
          } else if (n !== jxlpNext) {
            breakWith(`jxlp index ${n}, expected ${jxlpNext}`);
          }
          jxlpNext = n + 1;
          jxlpLastSeen = last;
          box.keep = true;
          seg(o, size, 'jxlp', 'image',
            `JPEG XL codestream piece ${n}${last ? ' (last)' : ''}`);
          feedPrefix(payload.subarray(4));
        }
      }
    } else if (type === 'Exif') {
      seg(o, size, 'Exif', 'metadata', 'EXIF box');
      w.removed.push('Exif');
      if (!allZero(payload)) {
        if (payload.byteLength < 4) {
          tag('MakerNote', o, size,
            `Exif box too short: ${bytesPreview(payload, 80)}`);
        } else {
          const tiffAt = 4 + u32be(payload, 0);
          if (tiffAt >= payload.byteLength) {
            tag('MakerNote', o, size,
              `Exif TIFF offset ${u32be(payload, 0)} points outside the box`);
            w.warnings.push('JPEG XL: Exif TIFF offset out of bounds');
          } else {
            const gap = payload.subarray(4, tiffAt);
            if (gap.byteLength > 0 && !allZero(gap)) {
              tag('JunkBytes', o + headerSize + 4, gap.byteLength,
                `bytes before EXIF TIFF header: ${bytesPreview(gap, 48)}`);
            }
            const r = parseExif(payload.subarray(tiffAt),
              o + headerSize + tiffAt);
            addTags(w.sink, r.tags);
            w.warnings.push(...r.warnings);
            if (r.hasThumbnail) {
              tag('Thumbnail', o, size, 'thumbnail inside EXIF box');
            }
            for (const hit of scanProvenance(payload)) {
              tag(provenanceTagKey(hit), o, size, provenanceTagValue(hit));
            }
            if (r.tags.length === 0) {
              tag('MakerNote', o, size,
                `Exif box: ${bytesPreview(payload, 80)}`);
            }
          }
        }
      }
    } else if (type === 'xml ') {
      seg(o, size, 'xml', 'metadata', 'XML/XMP box');
      w.removed.push('xml');
      if (!allZero(payload)) {
        tag('XMP', o, size, bytesPreview(payload, 200));
        addTags(w.sink, xmpTags(payload, o, size));
      }
    } else if (type === 'jumb') {
      const hits = scanProvenance(b.subarray(o, o + size),
        { dedicated: true });
      const c2pa = hits.find((h) => h.kind === 'c2pa');
      box.provenance = c2pa !== undefined;
      seg(o, size, 'jumb', 'metadata', 'JUMBF box', box.provenance);
      w.removed.push('jumb');
      if (hits.length > 0) {
        for (const hit of hits) {
          tag(provenanceTagKey(hit), o, size, provenanceTagValue(hit));
        }
      } else if (!allZero(payload)) {
        tag('UnknownBoxjumb', o, size,
          `JUMBF box, not a verified C2PA manifest: ${bytesPreview(payload, 80)}`);
      }
    } else if (type === 'brob') {
      seg(o, size, 'brob', 'metadata', 'Brotli-compressed box');
      w.removed.push('brob');
      const orig = payload.byteLength >= 4
        ? LATIN1.decode(payload.subarray(0, 4)) : '';
      if (['jxlc', 'jxlp', 'ftyp', 'jxll', 'JXL '].includes(orig)) {
        breakWith(`brob wrapping ${orig.trim()}, a box that is never `
          + 'compressed; not guessing');
      }
      tag('CompressedBox', o, size,
        `brob wrapping "${orig.trim() || '?'}" (${payload.byteLength} bytes, `
        + 'brotli-compressed metadata, contents not audited, dropped)');
      if (orig === 'jumb') {
        w.warnings.push('JPEG XL: brob-compressed jumb cant be '
          + 'verified as C2PA, so it is dropped even when provenance '
          + 'is kept.');
      }
    } else if (type === 'jbrd') {
      seg(o, size, 'jbrd', 'metadata', 'JPEG reconstruction box');
      w.removed.push('jbrd');
      tag('JpegReconstruction', o, size,
        `jbrd (${payload.byteLength} bytes) rebuilds the original JPEG `
        + 'byte for byte, its metadata included');
    } else if (type === 'jxli') {
      seg(o, size, 'jxli', 'metadata', 'frame index box');
      w.removed.push('jxli');
      tag('FrameIndex', o, size,
        `jxli frame index (${payload.byteLength} bytes); dropped, its `
        + 'offsets would lie after metadata removal');
    } else if (type === 'jhgm') {
      seg(o, size, 'jhgm', 'metadata', 'HDR gain map box');
      w.removed.push('jhgm');
      tag('GainMap', o, size,
        `jhgm HDR gain map (${payload.byteLength} bytes), not audited, dropped`);
      w.warnings.push('JPEG XL: HDR gain map box dropped; HDR '
        + 'rendering may change.');
    } else if (type === 'uuid') {
      seg(o, size, 'uuid', 'metadata', 'uuid box');
      w.removed.push('uuid');
      if (!allZero(payload)) {
        const hex = [...payload.subarray(0, Math.min(16, payload.byteLength))]
          .map((x) => x.toString(16).padStart(2, '0')).join('');
        tag('UnknownBoxuuid', o, size,
          `uuid ${hex}: ${bytesPreview(payload.subarray(16), 80)}`);
        for (const hit of scanProvenance(payload)) {
          tag(provenanceTagKey(hit), o, size, provenanceTagValue(hit));
        }
      }
    } else if (type === 'free' || type === 'skip') {
      seg(o, size, kind, 'metadata', `${kind} padding box`);
      w.removed.push(kind);
      if (!allZero(payload)) {
        tag('FreeBox', o, size,
          `${kind} box with nonzero payload: ${bytesPreview(payload, 120)}`);
      }
    } else {
      seg(o, size, kind, 'metadata', `unknown box ${kind}`);
      w.removed.push(kind);
      if (!allZero(payload)) {
        const safe = kind.replace(/[^A-Za-z0-9]/g, '');
        tag(`UnknownBox${safe}`, o, size,
          `${kind} box: ${bytesPreview(payload, 120)}`);
        for (const hit of scanProvenance(payload)) {
          tag(provenanceTagKey(hit), o, size, provenanceTagValue(hit));
        }
      }
    }
    o += size;
    index++;
  }

  if (index < 2 || w.boxes[1]?.type !== 'ftyp') {
    breakWith('container has no ftyp box in second position');
  }
  if (codestream === null) {
    breakWith('container has no codestream box (jxlc/jxlp)');
    tag('MissingImageData', 0, b.byteLength, 'no codestream box');
  } else {
    if (codestream === 'jxlp' && !jxlpLastSeen) {
      breakWith('jxlp pieces never mark a last piece');
    }
    const prefix = new Uint8Array(prefixLen);
    let at = 0;
    for (const p of prefixParts) { prefix.set(p, at); at += p.byteLength; }
    const dims = codestreamDims(prefix);
    if (dims) { w.width = dims.width; w.height = dims.height; }
    else breakWith('codestream does not start with FF 0A + a size '
      + 'header that parses');
  }
  return w;
}

export function parseJxl(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffJxl(b)) return err('UNKNOWN_FORMAT', 'not JPEG XL');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'jxl',
    ...(w.width > 0 && w.height > 0
      ? { dimensions: { width: w.width, height: w.height } } : {}),
    ...(maxDims(undefined, w.width, w.height)
      ? { pixelUpperBound: maxDims(undefined, w.width, w.height)! } : {}),
    segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

export function planJxlScrub(b: Uint8Array, keepProvenance: boolean): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `JPEG XL: ${w.broken}; scrub refuses instead of guessing`);
  }
  if (w.naked) {
    return ok({ bytes: new Uint8Array(b), removed: [], warnings: w.warnings });
  }
  const parts: Uint8Array[] = [SIGNATURE, FTYP];
  // jxll belongs right after ftyp wherever it sat before; the
  // codestream pieces and a kept c2pa jumb keep their order.
  const level = w.boxes.find((x) => x.type === 'jxll' && x.keep);
  if (level) parts.push(b.subarray(level.offset, level.offset + level.size));
  const removed = [...w.removed];
  for (const box of w.boxes) {
    if (box.type === 'JXL ' || box.type === 'ftyp' || box === level) continue;
    if (box.keep) {
      parts.push(b.subarray(box.offset, box.offset + box.size));
    } else if (box.provenance && keepProvenance) {
      parts.push(b.subarray(box.offset, box.offset + box.size));
      const at = removed.indexOf('jumb');
      if (at >= 0) removed.splice(at, 1);
    }
  }
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return ok({ bytes: out, removed, warnings: w.warnings });
}
