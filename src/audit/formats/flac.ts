import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment, previewText,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals } from '../coverage.js';

// FLAC audit + scrub plan.
//
// fLaC, then metadata blocks (1 byte last-flag+type, 3 bytes
// length), then audio frames. STREAMINFO (34 bytes, must be
// first) and SEEKTABLE are structural. VORBIS_COMMENT is where
// title/artist/comment live, PICTURE is cover art, APPLICATION
// and CUESHEET can carry whatever, PADDING is supposed to be
// zeros and sometimes is not.
//
// Scrub keeps STREAMINFO + SEEKTABLE + the audio bytes verbatim
// and drops the rest, fixing the last-block flag on whatever
// block ends up last. No re-encode, frames untouched.

const BLOCK_NAMES: Record<number, string> = {
  0: 'STREAMINFO', 1: 'PADDING', 2: 'APPLICATION', 3: 'SEEKTABLE',
  4: 'VORBIS_COMMENT', 5: 'CUESHEET', 6: 'PICTURE',
};
const MAX_BLOCKS = 256;
const MAX_COMMENTS = 1024;

// Vorbis keys -> tag keys the classifier already understands.
const KEY_MAP: Record<string, string> = {
  TITLE: 'Title', ARTIST: 'Artist', ALBUMARTIST: 'Artist',
  COMPOSER: 'Composer', PERFORMER: 'Artist', COPYRIGHT: 'Copyright',
  COMMENT: 'Comment', DESCRIPTION: 'Description', ALBUM: 'Album',
  GENRE: 'Genre', DATE: 'CreateDate', YEAR: 'CreateDate',
  ENCODER: 'Software', ENCODED_BY: 'Software', ISRC: 'SerialNumber',
  LOCATION: 'Comment', CONTACT: 'Comment', LICENSE: 'Copyright',
  ORGANIZATION: 'Owner', VERSION: 'Comment', TRACKNUMBER: 'Comment',
};

export function sniffFlac(b: Uint8Array): boolean {
  return b.byteLength >= 4 && b[0] === 0x66 && b[1] === 0x4c
    && b[2] === 0x61 && b[3] === 0x43; // fLaC
}

interface Block { type: number; offset: number; length: number; last: boolean }

function walkBlocks(b: Uint8Array): { blocks: Block[]; audioStart: number; warnings: string[] } {
  const blocks: Block[] = [];
  const warnings: string[] = [];
  let o = 4;
  while (o + 4 <= b.byteLength && blocks.length < MAX_BLOCKS) {
    const type = b[o]! & 0x7f;
    const last = (b[o]! & 0x80) !== 0;
    const len = (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!;
    if (type === 127) { warnings.push('FLAC: invalid metadata block type 127'); break; }
    if (o + 4 + len > b.byteLength) {
      warnings.push(`FLAC: ${BLOCK_NAMES[type] ?? type} block overruns file`);
      blocks.push({ type, offset: o, length: b.byteLength - o, last });
      return { blocks, audioStart: b.byteLength, warnings };
    }
    blocks.push({ type, offset: o, length: 4 + len, last });
    o += 4 + len;
    if (last) break;
  }
  if (blocks.length >= MAX_BLOCKS) warnings.push('FLAC: too many metadata blocks, stopped walking');
  else if (blocks.length === 0) warnings.push('FLAC: no metadata blocks');
  else if (!blocks[blocks.length - 1]!.last) warnings.push('FLAC: metadata blocks never marked last');
  return { blocks, audioStart: o, warnings };
}

const u32le = (b: Uint8Array, o: number): number =>
  (b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;

function parseVorbis(b: Uint8Array, blk: Block, sink: ReturnType<typeof newTagSink>, warnings: string[]): void {
  let o = blk.offset + 4;
  const end = blk.offset + blk.length;
  const dec = new TextDecoder('utf-8', { fatal: false });
  if (o + 4 > end) { warnings.push('FLAC: vorbis comment truncated'); return; }
  const vendorLen = u32le(b, o); o += 4;
  if (o + vendorLen + 4 > end) { warnings.push('FLAC: vorbis vendor string overruns block'); return; }
  const vendor = dec.decode(b.subarray(o, o + Math.min(vendorLen, 512)));
  if (vendor) addTag(sink, { key: 'Software', value: vendor, offset: o, length: vendorLen });
  o += vendorLen;
  const count = u32le(b, o); o += 4;
  if (count > MAX_COMMENTS) warnings.push(`FLAC: ${count} vorbis comments, reading first ${MAX_COMMENTS}`);
  for (let i = 0; i < Math.min(count, MAX_COMMENTS); i++) {
    if (o + 4 > end) { warnings.push('FLAC: vorbis comment list truncated'); return; }
    const len = u32le(b, o); o += 4;
    if (o + len > end) { warnings.push('FLAC: vorbis comment overruns block'); return; }
    const text = dec.decode(b.subarray(o, o + Math.min(len, 4096)));
    const eq = text.indexOf('=');
    if (eq > 0) {
      const rawKey = text.slice(0, eq).toUpperCase();
      const key = KEY_MAP[rawKey];
      addTag(sink, key
        ? { key, value: text.slice(eq + 1), offset: o, length: len }
        : { key: 'UserText', value: text, offset: o, length: len });
    } else if (text) {
      addTag(sink, { key: 'UserText', value: text, offset: o, length: len });
    }
    o += len;
  }
}

export function parseFlac(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffFlac(b)) return err('UNKNOWN_FORMAT', 'not FLAC');
  const { blocks, audioStart, warnings } = walkBlocks(b);
  const segments: Segment[] = [];
  const sink = newTagSink();
  pushSegment(segments, { offset: 0, length: 4, kind: 'FLAC', label: 'fLaC marker', classification: 'structural' });

  blocks.forEach((blk, i) => {
    const name = BLOCK_NAMES[blk.type] ?? `BLOCK${blk.type}`;
    const structural = blk.type === 0 || blk.type === 3;
    pushSegment(segments, {
      offset: blk.offset, length: blk.length, kind: name,
      label: `FLAC ${name.toLowerCase()} block`,
      classification: structural ? 'structural' : 'metadata',
      ...(i > 0 && blk.type === 0 ? { duplicate: true } : {}),
    });
    if (i === 0 && blk.type !== 0) warnings.push('FLAC: first block is not STREAMINFO');
    if (blk.type === 0 && blk.length !== 38) warnings.push('FLAC: STREAMINFO is not 34 bytes');
    if (blk.type === 4) parseVorbis(b, blk, sink, warnings);
    if (blk.type === 6) {
      addTag(sink, { key: 'EmbeddedObject', value: `cover art, ${blk.length - 4} bytes`, offset: blk.offset, length: blk.length });
    }
    if (blk.type === 2) {
      addTag(sink, { key: 'UnknownFrame', value: `application block, ${blk.length - 4} bytes`, offset: blk.offset, length: blk.length });
    }
    if (blk.type === 5) {
      addTag(sink, { key: 'Comment', value: `cuesheet, ${blk.length - 4} bytes`, offset: blk.offset, length: blk.length });
    }
    if (blk.type === 1) {
      // Padding should be zeros. Non-zero padding is a stash.
      let nonzero = 0;
      for (let j = blk.offset + 4; j < blk.offset + blk.length; j++) if (b[j] !== 0) nonzero++;
      if (nonzero > 0) {
        addTag(sink, { key: 'JunkBytes', value: `${nonzero} non-zero bytes hiding in padding`, offset: blk.offset, length: blk.length });
      }
    }
    if (blk.type > 6) {
      addTag(sink, { key: 'UnknownFrame', value: `reserved block type ${blk.type}, ${blk.length - 4} bytes`, offset: blk.offset, length: blk.length });
    }
  });

  if (audioStart < b.byteLength) {
    pushSegment(segments, {
      offset: audioStart, length: b.byteLength - audioStart, kind: 'AUDIO',
      label: 'FLAC audio frames', classification: 'image',
      preview: previewText(`${b.byteLength - audioStart} bytes`),
    });
  } else {
    warnings.push('FLAC: no audio frames');
  }

  const tags = finishTags(sink);
  return ok({
    format: 'flac', segments, tags,
    findings: classifyTags(tags),
    warnings: capWarnings(warnings),
    coverage: computeCoverage(b, segmentIntervals(segments)),
  });
}

export function planFlacScrub(b: Uint8Array): Result<{ bytes: Uint8Array; removed: string[]; warnings: string[] }> {
  const { blocks, audioStart, warnings } = walkBlocks(b);
  const keep = blocks.filter((blk, i) => (blk.type === 0 && i === 0) || blk.type === 3);
  if (keep.length === 0 || keep[0]!.type !== 0) {
    return err('MALFORMED', 'FLAC: no STREAMINFO to keep, refusing to scrub');
  }
  const removed = blocks.filter((blk) => !keep.includes(blk))
    .map((blk) => BLOCK_NAMES[blk.type] ?? `BLOCK${blk.type}`);
  const parts: Uint8Array[] = [b.subarray(0, 4)];
  keep.forEach((blk, i) => {
    const copy = new Uint8Array(b.subarray(blk.offset, blk.offset + blk.length));
    copy[0] = (copy[0]! & 0x7f) | (i === keep.length - 1 ? 0x80 : 0);
    parts.push(copy);
  });
  if (audioStart < b.byteLength) parts.push(b.subarray(audioStart));
  const total = parts.reduce((a, p) => a + p.byteLength, 0);
  const bytes = new Uint8Array(total);
  let o = 0;
  for (const p of parts) { bytes.set(p, o); o += p.byteLength; }
  return ok({ bytes, removed, warnings });
}
