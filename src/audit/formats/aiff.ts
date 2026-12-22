import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  asciiAt, bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { id3ChunkTags } from './wav.js';

// AIFF/AIFC audit + scrub plan.
//
// WAV's big-endian cousin, same leak shape: NAME/AUTH/(c)/ANNO
// text chunks, COMT comments with timestamps, APPL application
// blobs, an ID3 tag stuffed in a chunk, unknown chunks. Plus
// two AIFF-specific slots: SSND has an offset field and the
// bytes before the audio starts are a stash, and audio past
// COMM's frame count is a stash too. Marker names in MARK are
// text; the markers themselves are loop points INST points at,
// so names get emptied, markers stay.
//
// Scrub keeps FVER/COMM/INST/MIDI/CHAN verbatim, MARK with
// empty names, SSND rebuilt with offset 0 and audio trimmed to
// the frame count (uncompressed only; AIFC compressed audio
// length cant be derived, kept whole). Everything else drops.
// MIDI chunk is performance data, kept as-is, said out loud.
// Chunk size overrunning the FORM, missing COMM/SSND, audio
// shorter than COMM promises: scrub refuses.

const KEEP = new Set(['FVER', 'COMM', 'INST', 'MIDI', 'CHAN']);
const TEXT_KEYS: Record<string, string> = {
  NAME: 'Title', AUTH: 'Author', '(c) ': 'Copyright', ANNO: 'Comment',
};
// AIFC compression types that are just audio encoding, no text.
const KNOWN_CODECS = new Set([
  'NONE', 'sowt', 'twos', 'raw ', 'fl32', 'fl64', 'in24', 'in32',
  'ulaw', 'alaw', 'ima4', 'MAC3', 'MAC6', 'QDM2', 'QDMC', '.mp3',
]);
const UNCOMPRESSED = new Set(['NONE', 'sowt', 'twos', 'raw ']);

const u16be = (b: Uint8Array, o: number): number => (b[o]! << 8) | b[o + 1]!;
const i16be = (b: Uint8Array, o: number): number => (u16be(b, o) << 16) >> 16;
const u32be = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;

export function sniffAiff(b: Uint8Array): boolean {
  return b.byteLength >= 12 && asciiAt(b, 0) === 'FORM'
    && (asciiAt(b, 8) === 'AIFF' || asciiAt(b, 8) === 'AIFC');
}

/** 80-bit IEEE extended float (sample rate). Integer part only
 *  matters here; rates are whole numbers in practice. */
function rate80(b: Uint8Array, o: number): number {
  const exp = ((b[o]! & 0x7f) << 8) | b[o + 1]!;
  if (exp === 0) return 0;
  let mantissa = 0;
  for (let i = 0; i < 8; i++) mantissa = mantissa * 256 + b[o + 2 + i]!;
  return mantissa * 2 ** (exp - 16383 - 63);
}

interface Chunk { id: string; offset: number; size: number; pad: number }
interface Walk {
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  chunks: Chunk[];
  aifc: boolean;
  comm: Chunk | null;
  ssnd: Chunk | null;
  audioAt: number;
  audioLength: number;
  broken: string | null;
}

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    segments: [], sink: newTagSink(), warnings: [], chunks: [],
    aifc: asciiAt(b, 8) === 'AIFC', comm: null, ssnd: null,
    audioAt: 0, audioLength: 0, broken: null,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    if (length > 0) pushSegment(w.segments, { offset, length, kind, label, classification });
  };
  const tag = (key: string, offset: number, length: number, value: string): void => {
    if (value) addTag(w.sink, { key, offset, length, value });
  };

  seg(0, 12, 'FORM', 'structural', `AIFF FORM header (${w.aifc ? 'AIFC' : 'AIFF'})`);
  const formSize = u32be(b, 4);
  if (formSize < 4) {
    w.broken = 'FORM size too small';
    w.warnings.push('AIFF: FORM size too small');
  }
  const formEnd = 8 + formSize;
  if (formEnd > b.byteLength) {
    w.warnings.push(`AIFF: FORM size ${formSize} overruns file`);
  }
  const limit = Math.min(formEnd, b.byteLength);

  let channels = 0;
  let frames = 0;
  let sampleSize = 0;
  let codec = 'NONE';
  const seen = new Set<string>();

  let o = 12;
  while (o + 8 <= limit) {
    const id = asciiAt(b, o);
    const size = u32be(b, o + 4);
    const dataAt = o + 8;
    if (dataAt + size > limit) {
      w.broken ??= `chunk ${id.trim()} size overruns FORM`;
      w.warnings.push(`AIFF: chunk ${id.trim()} size overruns FORM/file`);
      seg(o, limit - o, id.trim() || 'CHUNK', 'metadata', `AIFF chunk ${id}`);
      break;
    }
    const pad = size % 2 === 1 && dataAt + size < limit ? 1 : 0;
    const chunk: Chunk = { id, offset: o, size, pad };
    w.chunks.push(chunk);
    const duplicate = (id === 'COMM' || id === 'SSND') && seen.has(id);
    seen.add(id);
    if (pad && b[dataAt + size] !== 0) {
      tag('NonZeroPad', dataAt + size, 1, `pad byte after ${id.trim()} is not zero`);
    }
    const text = (): string =>
      LATIN1.decode(b.subarray(dataAt, dataAt + size)).replace(/\0+$/g, '').trim();

    if (duplicate) {
      seg(o, 8 + size + pad, id.trim(), 'metadata', `duplicate AIFF ${id.trim()} chunk`);
      tag('DuplicateChunk', o, 8 + size, `second ${id.trim()} chunk, ${size} bytes nobody plays`);
    } else if (id === 'COMM') {
      w.comm = chunk;
      seg(o, 8 + size + pad, 'COMM', 'structural', 'AIFF common chunk');
      if (size < 18) {
        w.broken ??= 'COMM chunk too short';
        w.warnings.push('AIFF: COMM chunk too short');
      } else {
        channels = i16be(b, dataAt);
        frames = u32be(b, dataAt + 2);
        sampleSize = i16be(b, dataAt + 6);
        const rate = rate80(b, dataAt + 8);
        if (rate > 0 && frames > 0) {
          tag('Duration', dataAt, 18, `${(frames / rate).toFixed(2)}s`);
        }
        if (w.aifc && size >= 22) {
          codec = asciiAt(b, dataAt + 18);
          const nameLen = size > 22 ? b[dataAt + 22]! : 0;
          const name = nameLen > 0
            ? LATIN1.decode(b.subarray(dataAt + 23,
              Math.min(dataAt + size, dataAt + 23 + nameLen))).trim()
            : '';
          if (!KNOWN_CODECS.has(codec)) {
            tag('CodecName', dataAt + 18, size - 18,
              `unknown AIFC compression ${codec.trim()}${name ? `: ${name}` : ''} (kept, cant decode it)`);
          }
        }
      }
    } else if (id === 'SSND') {
      w.ssnd = chunk;
      if (size < 8) {
        w.broken ??= 'SSND chunk too short';
        w.warnings.push('AIFF: SSND chunk too short');
        seg(o, 8 + size + pad, 'SSND', 'metadata', 'AIFF sound data chunk (short)');
      } else {
        const offset = u32be(b, dataAt);
        if (offset > size - 8) {
          w.broken ??= 'SSND offset past end of chunk';
          w.warnings.push('AIFF: SSND offset points past the chunk');
          seg(o, 8 + size + pad, 'SSND', 'metadata', 'AIFF sound data chunk (offset lying)');
        } else {
          seg(o, 16, 'SSND', 'structural', 'AIFF sound data header');
          if (offset > 0) {
            const stash = b.subarray(dataAt + 8, dataAt + 8 + offset);
            seg(dataAt + 8, offset, 'SSND-GAP',
              stash.some((x) => x !== 0) ? 'metadata' : 'structural',
              'bytes before AIFF audio (SSND offset)');
            if (stash.some((x) => x !== 0)) {
              tag('JunkBytes', dataAt + 8, offset,
                `bytes hiding before AIFF audio: ${bytesPreview(stash, 64)}`);
            }
          }
          w.audioAt = dataAt + 8 + offset;
          w.audioLength = size - 8 - offset;
          seg(w.audioAt, w.audioLength, 'AUDIO', 'image', 'AIFF audio data');
          if (pad) seg(dataAt + size, pad, 'PAD', 'structural', 'chunk pad byte');
        }
      }
    } else if (KEEP.has(id)) {
      seg(o, 8 + size + pad, id.trim(), id === 'MIDI' ? 'image' : 'structural',
        `AIFF ${id.trim()} chunk`);
      if (id === 'MIDI' && size > 0) {
        w.warnings.push('AIFF: MIDI chunk kept as-is (performance data, not scanned)');
      }
    } else if (id === 'MARK') {
      seg(o, 8 + size + pad, 'MARK', 'metadata', 'AIFF marker chunk');
      if (size >= 2) {
        const count = u16be(b, dataAt);
        let j = dataAt + 2;
        for (let i = 0; i < count && j + 7 <= dataAt + size; i++) {
          const nameLen = b[j + 6]!;
          const name = LATIN1.decode(b.subarray(j + 7,
            Math.min(dataAt + size, j + 7 + nameLen))).trim();
          tag('MarkerName', j, 7 + nameLen, name);
          j += 7 + nameLen + ((1 + nameLen) % 2);
        }
      }
    } else if (id === 'COMT') {
      seg(o, 8 + size + pad, 'COMT', 'metadata', 'AIFF comments chunk');
      if (size >= 2) {
        const count = u16be(b, dataAt);
        let j = dataAt + 2;
        for (let i = 0; i < count && j + 8 <= dataAt + size; i++) {
          const stamp = u32be(b, j); // seconds since 1904-01-01
          const len = u16be(b, j + 6);
          const value = LATIN1.decode(b.subarray(j + 8,
            Math.min(dataAt + size, j + 8 + len))).trim();
          const when = stamp > 0
            ? new Date((stamp - 2082844800) * 1000).toISOString().slice(0, 10)
            : '';
          tag('Comment', j, 8 + len, when ? `${value} (${when})` : value);
          j += 8 + len + (len % 2);
        }
      }
    } else if (id === 'ID3 ' || id === 'id3 ') {
      seg(o, 8 + size + pad, 'ID3', 'metadata', 'ID3 tag inside AIFF');
      id3ChunkTags(b, dataAt, size, w.sink, 'AIFF');
    } else if (TEXT_KEYS[id]) {
      seg(o, 8 + size + pad, id.trim() || '(c)', 'metadata', `AIFF ${id.trim()} chunk`);
      tag(TEXT_KEYS[id]!, o, 8 + size, text());
    } else if (id === 'APPL') {
      seg(o, 8 + size + pad, 'APPL', 'metadata', 'AIFF application chunk');
      tag('UnknownChunk', o, 8 + size,
        `APPL ${size >= 4 ? asciiAt(b, dataAt).trim() : ''} blob, ${size} bytes: `
        + bytesPreview(b.subarray(dataAt, dataAt + size), 48));
    } else if (id === 'AESD') {
      seg(o, 8 + size + pad, 'AESD', 'metadata', 'AIFF AES channel status');
      tag('UnknownChunk', o, 8 + size, `AES channel status, ${size} bytes`);
    } else {
      seg(o, 8 + size + pad, id.trim() || 'CHUNK', 'metadata', `unknown AIFF chunk ${id}`);
      tag('UnknownChunk', o, 8 + size,
        `unknown chunk ${id.trim()}, ${size} bytes: `
        + bytesPreview(b.subarray(dataAt, dataAt + size), 48));
    }
    o = dataAt + size + pad;
  }
  if (o < limit) {
    const left = b.subarray(o, limit);
    seg(o, limit - o, 'GAP', left.some((x) => x !== 0) ? 'metadata' : 'structural',
      'bytes after last AIFF chunk inside FORM');
    if (left.some((x) => x !== 0)) {
      tag('JunkBytes', o, limit - o,
        `bytes hiding inside FORM: ${bytesPreview(left, 64)}`);
    }
  }
  if (formEnd < b.byteLength) {
    seg(formEnd, b.byteLength - formEnd, 'TRAILING', 'trailing',
      'bytes after AIFF FORM');
    if (b.subarray(formEnd).some((x) => x !== 0)) {
      tag('JunkBytes', formEnd, b.byteLength - formEnd,
        `trailing bytes after FORM: ${bytesPreview(b.subarray(formEnd), 64)}`);
    }
  }
  if (!w.comm) w.warnings.push('AIFF: no COMM chunk');
  if (!w.ssnd) w.warnings.push('AIFF: no SSND chunk');

  // Uncompressed audio past the frame count is a stash; shorter
  // than promised is truncated. Compressed AIFC: cant derive.
  if (w.ssnd && w.comm && frames > 0 && channels > 0 && sampleSize > 0
      && (!w.aifc || UNCOMPRESSED.has(codec))) {
    const want = frames * channels * Math.ceil(sampleSize / 8);
    if (w.audioLength < want) {
      w.broken ??= 'audio shorter than COMM frame count';
      w.warnings.push('AIFF: audio shorter than COMM promises (truncated?)');
    } else if (w.audioLength > want) {
      const extra = b.subarray(w.audioAt + want, w.audioAt + w.audioLength);
      // Split the tail out of the AUDIO segment so the secret
      // scan sees it as the stash it is.
      const audioSeg = w.segments.find((x) => x.kind === 'AUDIO');
      if (audioSeg) audioSeg.length = want;
      seg(w.audioAt + want, extra.byteLength, 'SSND-TAIL', 'metadata',
        'AIFF audio bytes past the frame count');
      if (extra.some((x) => x !== 0)) {
        tag('JunkBytes', w.audioAt + want, extra.byteLength,
          `audio bytes past the frame count: ${bytesPreview(extra, 64)}`);
      }
      w.audioLength = want;
    }
  }
  return w;
}

export function parseAiff(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffAiff(b)) return err('UNKNOWN_FORMAT', 'not AIFF');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'aiff', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

const chunkBytes = (id: string, data: Uint8Array): Uint8Array => {
  const pad = data.byteLength % 2;
  const out = new Uint8Array(8 + data.byteLength + pad);
  for (let k = 0; k < 4; k++) out[k] = id.charCodeAt(k);
  new DataView(out.buffer).setUint32(4, data.byteLength, false);
  out.set(data, 8);
  return out;
};

export function planAiffScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `AIFF: ${w.broken}; scrub refuses instead of guessing where audio ends`);
  }
  if (!w.comm || !w.ssnd) {
    return err('MALFORMED', 'AIFF: missing COMM or SSND; scrub refuses');
  }
  const removed: string[] = [];
  const parts: Uint8Array[] = [];
  const seen = new Set<string>();
  for (const c of w.chunks) {
    const dataAt = c.offset + 8;
    const duplicate = (c.id === 'COMM' || c.id === 'SSND') && seen.has(c.id);
    seen.add(c.id);
    if (duplicate) { removed.push(`${c.id.trim()}-duplicate`); continue; }
    if (KEEP.has(c.id)) {
      parts.push(chunkBytes(c.id, b.subarray(dataAt, dataAt + c.size)));
      continue;
    }
    if (c.id === 'MARK' && c.size >= 2) {
      // Markers stay (INST loops point at them), names go empty.
      const count = u16be(b, dataAt);
      const rebuilt: number[] = [b[dataAt]!, b[dataAt + 1]!];
      let j = dataAt + 2;
      let named = false;
      for (let i = 0; i < count && j + 7 <= dataAt + c.size; i++) {
        const nameLen = b[j + 6]!;
        if (nameLen > 0) named = true;
        rebuilt.push(...b.subarray(j, j + 6), 0, 0); // empty pascal + pad
        j += 7 + nameLen + ((1 + nameLen) % 2);
      }
      parts.push(chunkBytes('MARK', new Uint8Array(rebuilt)));
      if (named) removed.push('MARK-names');
      continue;
    }
    if (c.id === 'SSND') {
      const head = new Uint8Array(8);
      // offset 0; blockSize kept, its just an alignment hint
      head.set(b.subarray(dataAt + 4, dataAt + 8), 4);
      const audio = b.subarray(w.audioAt, w.audioAt + w.audioLength);
      const data = new Uint8Array(8 + audio.byteLength);
      data.set(head);
      data.set(audio, 8);
      parts.push(chunkBytes('SSND', data));
      if (u32be(b, dataAt) > 0) removed.push('SSND-GAP');
      if (8 + u32be(b, dataAt) + w.audioLength < c.size) {
        removed.push('SSND-tail');
      }
      continue;
    }
    removed.push(c.id.trim() || 'CHUNK');
  }
  const bodyLength = 4 + parts.reduce((a, p) => a + p.byteLength, 0);
  const out = new Uint8Array(8 + bodyLength);
  out.set([0x46, 0x4f, 0x52, 0x4d], 0); // FORM
  new DataView(out.buffer).setUint32(4, bodyLength, false);
  out.set(b.subarray(8, 12), 8); // AIFF / AIFC
  let o = 12;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  if (w.segments.some((s) => s.kind === 'TRAILING')) removed.push('TRAILING');
  if (w.segments.some((s) => s.kind === 'GAP')) removed.push('GAP');
  return ok({ bytes: out, removed, warnings: w.warnings });
}
