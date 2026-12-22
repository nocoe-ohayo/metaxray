import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// AU (.au / .snd) audit + scrub plan.
//
// Sun/NeXT audio, older than wav. The header is 24 bytes and
// then there is an annotation field, free text, sitting
// between header and audio because the data-offset field
// says so. Writers put titles and comments there, nobody
// looks, players skip it. Thats the leak. Plus the usual:
// declared data size smaller than the file (trailing stash),
// and a partial frame at the end of the audio that no player
// will ever play.
//
// Scrub rewrites the header at 24 bytes, annotation gone,
// audio byte for byte, partial-frame tail cut. Byte-swapped
// dns. files stay byte-swapped, fields rewritten in their
// own endian. Data size 0xffffffff means "unknown, stream
// it": kept as unknown, but then trailing bytes are audio by
// definition and i cant tell stash from sound, said out
// loud. Unknown encoding: audio kept verbatim, warned, not
// scanned. Offset into the header / past eof / declared size
// past eof: scrub refuses instead of guessing.

// bytes per sample for encodings where a frame size is
// derivable. the rest (adpcm, dsp commands, emphasis) get
// kept whole, no partial-frame math i cant prove.
const BYTES_PER_SAMPLE: Record<number, number> = {
  1: 1, // g.711 mu-law
  2: 1, // 8-bit pcm
  3: 2, 4: 3, 5: 4, // 16/24/32-bit pcm
  6: 4, 7: 8, // float / double
  27: 1, // g.711 a-law
};

export function sniffAu(b: Uint8Array): boolean {
  if (b.byteLength < 24) return false;
  const magic = LATIN1.decode(b.subarray(0, 4));
  return magic === '.snd' || magic === 'dns.';
}

interface Walk {
  littleEndian: boolean;
  dataOffset: number;
  declaredSize: number; // 0xffffffff = unknown
  encoding: number;
  sampleRate: number;
  channels: number;
  audioStart: number;
  audioLength: number; // after partial-frame trim
  partialTail: number;
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  broken: string | null;
}

function walk(b: Uint8Array): Walk {
  const littleEndian = LATIN1.decode(b.subarray(0, 4)) === 'dns.';
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const u32 = (o: number): number => dv.getUint32(o, littleEndian);
  const w: Walk = {
    littleEndian,
    dataOffset: u32(4), declaredSize: u32(8), encoding: u32(12),
    sampleRate: u32(16), channels: u32(20),
    audioStart: 0, audioLength: 0, partialTail: 0,
    segments: [], sink: newTagSink(), warnings: [], broken: null,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    if (length > 0) {
      pushSegment(w.segments, { offset, length, kind, label, classification });
    }
  };
  seg(0, 24, 'HEADER', 'structural', 'AU header');
  if (w.dataOffset < 24) {
    w.broken = `data offset ${w.dataOffset} is inside the header`;
    w.warnings.push(`AU: data offset ${w.dataOffset} is inside the header`);
  } else if (w.dataOffset > b.byteLength) {
    w.broken = 'data offset past end of file';
    w.warnings.push('AU: data offset past end of file');
  }
  if (w.channels === 0 || w.sampleRate === 0) {
    w.warnings.push(
      `AU: channels=${w.channels} sampleRate=${w.sampleRate}, players will choke`);
  }
  const bps = BYTES_PER_SAMPLE[w.encoding];
  if (bps === undefined) {
    w.warnings.push(
      `AU: encoding ${w.encoding} not one i can frame-check, audio kept whole`);
  }
  if (w.broken) {
    // still account the rest of the file so coverage is honest
    seg(24, b.byteLength - 24, 'ANNOTATION', 'metadata', 'AU bytes after header');
    return w;
  }
  w.audioStart = w.dataOffset;
  if (w.dataOffset > 24) {
    const anno = b.subarray(24, w.dataOffset);
    seg(24, anno.byteLength, 'ANNOTATION', 'metadata', 'AU annotation');
    const text = LATIN1.decode(anno).replace(/\0+$/g, '').trim();
    if (text && /^[\x20-\x7e\r\n\t]+$/.test(text)) {
      addTag(w.sink, {
        key: 'Comment', offset: 24, length: anno.byteLength, value: text,
      });
    } else if (anno.some((x) => x !== 0)) {
      addTag(w.sink, {
        key: 'JunkBytes', offset: 24, length: anno.byteLength,
        value: `non-text annotation bytes: ${bytesPreview(anno, 48)}`,
      });
    }
  }
  const available = b.byteLength - w.audioStart;
  let audioLength: number;
  if (w.declaredSize === 0xffffffff) {
    audioLength = available;
    w.warnings.push(
      'AU: data size unknown (0xffffffff), trailing bytes count as audio');
  } else if (w.declaredSize > available) {
    w.broken = `declared data size ${w.declaredSize} past end of file (${available} present)`;
    w.warnings.push('AU: declared data size past end of file');
    audioLength = available;
  } else {
    audioLength = w.declaredSize;
    if (available > audioLength) {
      const tail = b.subarray(w.audioStart + audioLength);
      seg(w.audioStart + audioLength, tail.byteLength,
        'TRAILING', 'trailing', 'bytes after AU audio');
      if (tail.some((x) => x !== 0)) {
        addTag(w.sink, {
          key: 'JunkBytes', offset: w.audioStart + audioLength,
          length: tail.byteLength,
          value: `trailing bytes: ${bytesPreview(tail, 48)}`,
        });
      }
    }
  }
  if (bps !== undefined && w.channels > 0) {
    const frame = bps * w.channels;
    const partial = audioLength % frame;
    if (partial !== 0) {
      w.partialTail = partial;
      audioLength -= partial;
      addTag(w.sink, {
        key: 'ReservedBytes',
        offset: w.audioStart + audioLength, length: partial,
        value: `${partial} byte(s) of partial frame at end of audio (never played)`,
      });
    }
  }
  w.audioLength = audioLength;
  seg(w.audioStart, audioLength, 'AUDIO', 'image', 'AU audio');
  if (w.partialTail > 0) {
    seg(w.audioStart + audioLength, w.partialTail,
      'PARTIAL-FRAME', 'metadata', 'partial AU frame');
  }
  // segments were pushed header/annotation/trailing/audio,
  // sort so the report reads in file order
  w.segments.sort((a, c) => a.offset - c.offset);
  return w;
}

export function parseAu(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffAu(b)) return err('UNKNOWN_FORMAT', 'not AU');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'au', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

export function planAuScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `AU: ${w.broken}; scrub refuses instead of guessing where audio is`);
  }
  const removed: string[] = [];
  if (w.dataOffset > 24) removed.push('ANNOTATION');
  if (w.partialTail > 0) removed.push('PARTIAL-FRAME');
  if (w.declaredSize !== 0xffffffff
      && w.audioStart + w.declaredSize < b.byteLength) {
    removed.push('TRAILING');
  }
  const out = new Uint8Array(24 + w.audioLength);
  out.set(new TextEncoder().encode(w.littleEndian ? 'dns.' : '.snd'));
  const dv = new DataView(out.buffer);
  dv.setUint32(4, 24, w.littleEndian);
  dv.setUint32(8, w.declaredSize === 0xffffffff
    ? 0xffffffff : w.audioLength, w.littleEndian);
  dv.setUint32(12, w.encoding, w.littleEndian);
  dv.setUint32(16, w.sampleRate, w.littleEndian);
  dv.setUint32(20, w.channels, w.littleEndian);
  out.set(b.subarray(w.audioStart, w.audioStart + w.audioLength), 24);
  return ok({ bytes: out, removed, warnings: w.warnings });
}
