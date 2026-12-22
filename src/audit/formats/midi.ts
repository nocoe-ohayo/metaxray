import type { ParsedMedia, Result, Segment } from '../../types.js';
import {
  ok, err, newTagSink, addTag, finishTags, capWarnings, pushSegment,
  asciiAt, bytesPreview, LATIN1,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';

// MIDI (SMF) audit + scrub plan.
//
// The notes are not the leak. The meta events are: track name,
// copyright, lyrics, markers, cue points, instrument/program/
// device names, free text, sequencer-specific blobs, SMPTE
// offset timecode. Plus two stash slots: unknown chunks
// between tracks (spec says skip them, so nobody looks), and
// non-minimal varlen delta encodings (leading 0x80 padding is
// a covert channel, one bit per byte). Bytes after end-of-track
// inside a track chunk too.
//
// Scrub drops those meta events and folds their delta time
// into the next kept event, so timing doesnt move. Kept events
// byte for byte, deltas rewritten minimal. Tempo/time/key
// signature, channel/port prefix, notes, controllers: kept,
// thats the music. SysEx is performance/patch data, kept
// as-is and not scanned, said out loud in a warning.
// Truncated event, data byte with the high bit set, running
// status with nothing before it: scrub refuses.

const TEXT_META: Record<number, string> = {
  0x01: 'Comment', 0x02: 'Copyright', 0x03: 'TrackName',
  0x04: 'InstrumentName', 0x05: 'Lyrics', 0x06: 'MarkerName',
  0x07: 'CuePoint', 0x08: 'ProgramName', 0x09: 'DeviceName',
};
const KEEP_META = new Set([0x20, 0x21, 0x2f, 0x51, 0x58, 0x59]);

const u16be = (b: Uint8Array, o: number): number => (b[o]! << 8) | b[o + 1]!;
const u32be = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;

export function sniffMidi(b: Uint8Array): boolean {
  return b.byteLength >= 14 && asciiAt(b, 0) === 'MThd'
    && u32be(b, 4) >= 6;
}

interface Event {
  delta: number;
  at: number; // event bytes start (status/meta/sysex), after delta
  end: number;
  keep: boolean;
}
interface Track { events: Event[]; hasEot: boolean }
interface Walk {
  segments: Segment[];
  sink: ReturnType<typeof newTagSink>;
  warnings: string[];
  format: number;
  division: number;
  tracks: Track[];
  broken: string | null;
  hasSysex: boolean;
}

function readVarlen(
  b: Uint8Array, o: number, limit: number,
): { value: number; bytes: number; minimal: boolean } | null {
  let value = 0;
  let bytes = 0;
  while (o + bytes < limit && bytes < 8) {
    const c = b[o + bytes]!;
    value = value * 128 + (c & 0x7f);
    bytes++;
    if (!(c & 0x80)) {
      // Minimal encoding has no leading zero group.
      let minimal = 1;
      for (let v = value; v >= 128; v = Math.floor(v / 128)) minimal++;
      return { value, bytes, minimal: bytes === minimal };
    }
  }
  return null;
}

const varlenBytes = (value: number): number[] => {
  const groups = [value % 128];
  for (let v = Math.floor(value / 128); v > 0; v = Math.floor(v / 128)) {
    groups.unshift(v % 128);
  }
  return groups.map((g, i) => (i < groups.length - 1 ? g | 0x80 : g));
};

function walk(b: Uint8Array): Walk {
  const w: Walk = {
    segments: [], sink: newTagSink(), warnings: [],
    format: u16be(b, 8), division: u16be(b, 12),
    tracks: [], broken: null, hasSysex: false,
  };
  const seg = (offset: number, length: number, kind: string,
    classification: Segment['classification'], label: string): void => {
    if (length > 0) pushSegment(w.segments, { offset, length, kind, label, classification });
  };
  const tag = (key: string, offset: number, length: number, value: string): void => {
    if (value) addTag(w.sink, { key, offset, length, value });
  };
  const declaredTracks = u16be(b, 10);
  const headerLen = u32be(b, 4);
  seg(0, 8 + Math.min(headerLen, b.byteLength - 8), 'HEADER', 'structural',
    'MIDI header');
  if (headerLen > 6) {
    const extra = b.subarray(14, Math.min(b.byteLength, 8 + headerLen));
    if (extra.some((x) => x !== 0)) {
      tag('JunkBytes', 14, extra.byteLength,
        `bytes hiding in oversized MThd: ${bytesPreview(extra, 48)}`);
    }
  }
  if (w.format > 2) {
    w.broken = `unknown SMF format ${w.format}`;
    w.warnings.push(`MIDI: unknown format type ${w.format}`);
  }
  if (w.division === 0) {
    w.broken ??= 'division is zero';
    w.warnings.push('MIDI: division is zero');
  }
  let nonMinimal = 0;
  let metaSegments = 0;

  let o = 8 + headerLen;
  if (o > b.byteLength) {
    w.broken ??= 'header overruns file';
    w.warnings.push('MIDI: MThd length overruns file');
    o = b.byteLength;
  }
  while (o + 8 <= b.byteLength) {
    const id = asciiAt(b, o);
    const len = u32be(b, o + 4);
    const dataAt = o + 8;
    if (dataAt + len > b.byteLength) {
      if (declaredTracks > 0 && w.tracks.length >= declaredTracks) {
        // All declared tracks are in; this isnt a chunk, its
        // junk glued after the last track.
        seg(o, b.byteLength - o, 'TRAILING', 'trailing',
          'bytes after last MIDI track');
        if (b.subarray(o).some((x) => x !== 0)) {
          tag('JunkBytes', o, b.byteLength - o,
            `trailing bytes: ${bytesPreview(b.subarray(o), 48)}`);
        }
        o = b.byteLength;
        break;
      }
      w.broken ??= `chunk ${id.trim()} overruns file`;
      w.warnings.push(`MIDI: chunk ${id.trim()} length overruns file`);
      seg(o, b.byteLength - o, id.trim() || 'CHUNK', 'metadata',
        `MIDI chunk ${id} (overrun)`);
      o = b.byteLength;
      break;
    }
    if (id !== 'MTrk') {
      seg(o, 8 + len, id.trim() || 'CHUNK', 'metadata',
        `unknown MIDI chunk ${id}`);
      tag('UnknownChunk', o, 8 + len,
        `unknown chunk ${id.trim()}, ${len} bytes: `
        + bytesPreview(b.subarray(dataAt, dataAt + len), 48));
      o = dataAt + len;
      continue;
    }
    seg(o, 8 + len, 'TRACK', 'image', 'MIDI track');
    const track: Track = { events: [], hasEot: false };
    w.tracks.push(track);
    const limit = dataAt + len;
    let j = dataAt;
    let running = 0;
    while (j < limit) {
      if (track.hasEot) {
        // Bytes after end-of-track: nobody plays them.
        seg(j, limit - j, 'AFTER-EOT', 'metadata', 'bytes after MIDI end-of-track');
        if (b.subarray(j, limit).some((x) => x !== 0)) {
          tag('JunkBytes', j, limit - j,
            `bytes after end-of-track: ${bytesPreview(b.subarray(j, limit), 48)}`);
        }
        break;
      }
      const delta = readVarlen(b, j, limit);
      if (!delta) {
        w.broken ??= 'unterminated delta-time varlen';
        w.warnings.push('MIDI: unterminated delta-time varlen');
        break;
      }
      if (!delta.minimal) nonMinimal++;
      const at = j + delta.bytes;
      if (at >= limit) {
        w.broken ??= 'track ends after delta time';
        w.warnings.push('MIDI: track ends after delta time, no event');
        break;
      }
      const status = b[at]!;
      if (status === 0xff) { // meta
        if (at + 1 >= limit) {
          w.broken ??= 'truncated meta event';
          w.warnings.push('MIDI: truncated meta event');
          break;
        }
        const type = b[at + 1]!;
        const mlen = readVarlen(b, at + 2, limit);
        if (!mlen || at + 2 + mlen.bytes + mlen.value > limit) {
          w.broken ??= 'meta event overruns track';
          w.warnings.push('MIDI: meta event overruns track');
          break;
        }
        if (!mlen.minimal) nonMinimal++;
        const end = at + 2 + mlen.bytes + mlen.value;
        const data = b.subarray(end - mlen.value, end);
        const keep = KEEP_META.has(type);
        if (type === 0x2f) track.hasEot = true;
        if (!keep) {
          // Bounded segment list: a lyric-per-syllable track must
          // not become 100k segments. Tags/findings aggregate,
          // scrub re-walks events and cuts every one regardless.
          if (metaSegments < 1024) {
            seg(j, end - j, `META-${type.toString(16).padStart(2, '0')}`,
              'metadata', `MIDI meta 0x${type.toString(16)}`);
            metaSegments++;
          }
          const text = LATIN1.decode(data).replace(/\0+$/g, '').trim();
          if (TEXT_META[type]) {
            tag(TEXT_META[type]!, j, end - j, text);
          } else if (type === 0x00) {
            tag('SequenceNumber', j, end - j,
              `sequence number ${mlen.value >= 2 ? u16be(data, 0) : '?'}`);
          } else if (type === 0x54) {
            tag('SmpteOffset', j, end - j,
              `SMPTE offset ${[...data].join(':')}`);
          } else if (type === 0x7f) {
            tag('UnknownChunk', j, end - j,
              `sequencer-specific blob, ${mlen.value} bytes: ${bytesPreview(data, 48)}`);
          } else {
            tag('UnknownChunk', j, end - j,
              `unknown meta 0x${type.toString(16)}, ${mlen.value} bytes: ${bytesPreview(data, 48)}`);
          }
        }
        track.events.push({ delta: delta.value, at, end, keep });
        running = 0;
        j = end;
      } else if (status === 0xf0 || status === 0xf7) { // sysex
        const slen = readVarlen(b, at + 1, limit);
        if (!slen || at + 1 + slen.bytes + slen.value > limit) {
          w.broken ??= 'sysex overruns track';
          w.warnings.push('MIDI: sysex overruns track');
          break;
        }
        if (!slen.minimal) nonMinimal++;
        const end = at + 1 + slen.bytes + slen.value;
        w.hasSysex = true;
        track.events.push({ delta: delta.value, at, end, keep: true });
        running = 0;
        j = end;
      } else { // channel event, maybe running status
        let statusByte = status;
        let dataStart = at;
        if (status < 0x80) {
          if (!running) {
            w.broken ??= 'running status with no prior status byte';
            w.warnings.push('MIDI: running status with no prior status byte');
            break;
          }
          statusByte = running;
        } else {
          if (status >= 0xf0) {
            w.broken ??= `system byte 0x${status.toString(16)} in track`;
            w.warnings.push('MIDI: system realtime/common byte inside track');
            break;
          }
          running = status;
          dataStart = at + 1;
        }
        const kind = statusByte & 0xf0;
        const dataLen = kind === 0xc0 || kind === 0xd0 ? 1 : 2;
        if (dataStart + dataLen > limit) {
          w.broken ??= 'channel event truncated';
          w.warnings.push('MIDI: channel event truncated');
          break;
        }
        let badData = false;
        for (let k = 0; k < dataLen; k++) {
          if (b[dataStart + k]! >= 0x80) badData = true;
        }
        if (badData) {
          w.broken ??= 'channel data byte has high bit set';
          w.warnings.push('MIDI: channel data byte has high bit set');
          break;
        }
        const end = dataStart + dataLen;
        track.events.push({ delta: delta.value, at, end, keep: true });
        j = end;
      }
    }
    if (!track.hasEot && !w.broken) {
      w.warnings.push('MIDI: track has no end-of-track meta');
    }
    o = dataAt + len;
  }
  if (o < b.byteLength) {
    seg(o, b.byteLength - o, 'TRAILING', 'trailing', 'bytes after last MIDI chunk');
    if (b.subarray(o).some((x) => x !== 0)) {
      tag('JunkBytes', o, b.byteLength - o,
        `trailing bytes: ${bytesPreview(b.subarray(o), 48)}`);
    }
  }
  if (w.tracks.length === 0) {
    w.warnings.push('MIDI: no tracks');
    w.broken ??= 'no tracks';
  } else if (declaredTracks !== w.tracks.length) {
    w.warnings.push(
      `MIDI: header says ${declaredTracks} tracks, file has ${w.tracks.length}`);
  }
  if (nonMinimal > 0) {
    tag('ReservedBytes', 0, 0,
      `${nonMinimal} non-minimal varlen encoding(s) (padding bits can hide data)`);
  }
  if (w.hasSysex) {
    w.warnings.push('MIDI: SysEx kept as-is (performance/patch data, not scanned)');
  }
  return w;
}

export function parseMidi(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffMidi(b)) return err('UNKNOWN_FORMAT', 'not MIDI');
  const w = walk(b);
  const tags = finishTags(w.sink);
  const coverage = computeCoverage(b, segmentIntervals(w.segments));
  const findings = classifyTags(tags);
  const un = unaccountedFinding(coverage);
  if (un) findings.push(un);
  return ok({
    format: 'midi', segments: w.segments, tags, findings,
    warnings: capWarnings(w.warnings), coverage,
  });
}

export function planMidiScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walk(b);
  if (w.broken) {
    return err('MALFORMED',
      `MIDI: ${w.broken}; scrub refuses instead of guessing the event stream`);
  }
  const removed: string[] = [];
  const parts: Uint8Array[] = [];
  const header = new Uint8Array(14);
  header.set([0x4d, 0x54, 0x68, 0x64], 0); // MThd
  const hdv = new DataView(header.buffer);
  hdv.setUint32(4, 6, false);
  hdv.setUint16(8, w.format, false);
  hdv.setUint16(10, w.tracks.length, false);
  hdv.setUint16(12, w.division, false);
  parts.push(header);
  if (u32be(b, 4) > 6) removed.push('MThd-extra');

  for (const track of w.tracks) {
    const data: Uint8Array[] = [];
    let pendingDelta = 0;
    for (const e of track.events) {
      pendingDelta += e.delta;
      if (!e.keep) {
        const type = b[e.at + 1]!;
        const name = `META-${type.toString(16).padStart(2, '0')}`;
        if (!removed.includes(name)) removed.push(name);
        continue;
      }
      data.push(new Uint8Array(varlenBytes(pendingDelta)),
        b.subarray(e.at, e.end));
      pendingDelta = 0;
    }
    if (!track.hasEot) {
      data.push(new Uint8Array(
        [...varlenBytes(pendingDelta), 0xff, 0x2f, 0x00]));
      removed.push('EOT-appended');
    }
    const dataLength = data.reduce((a, p) => a + p.byteLength, 0);
    const chunk = new Uint8Array(8 + dataLength);
    chunk.set([0x4d, 0x54, 0x72, 0x6b], 0); // MTrk
    new DataView(chunk.buffer).setUint32(4, dataLength, false);
    let at = 8;
    for (const p of data) { chunk.set(p, at); at += p.byteLength; }
    parts.push(chunk);
  }
  for (const s of w.segments) {
    if ((s.classification === 'metadata' || s.classification === 'trailing')
        && !s.kind.startsWith('META-') && !removed.includes(s.kind)) {
      removed.push(s.kind);
    }
  }
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return ok({ bytes: out, removed, warnings: w.warnings });
}
