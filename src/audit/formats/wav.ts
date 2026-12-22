import type { ParsedMedia, Result, Segment, Finding } from '../../types.js';
import {
  ok, err, bytesPreview, asciiAt, pushSegment, newTagSink, addTag, addTags,
  finishTags, capWarnings, LATIN1, MAX_SEGMENTS,
} from '../../types.js';
import { classifyTags } from '../classifier.js';
import { computeCoverage, segmentIntervals, unaccountedFinding } from '../coverage.js';
import { parseExif } from '../exif.js';
import { xmpTags } from '../xmp.js';

// WAV audit + scrub plan.
//
// RIFF/WAVE (also RIFX big-endian, RF64/BW64 with a ds64 chunk).
// The audio is fmt + fact + data (or wavl). Everything else is
// somebody's diary: LIST INFO (title/artist/engineer/software/
// date), bext (originator, UMID, origination date/time, coding
// history - broadcast recorders write all of it), iXML/axml
// (project/scene/take, sometimes GPS), an ID3 tag stuffed in a
// chunk, XMP in _PMX, cart chunk for radio, cue labels in
// LIST adtl, peak files, JUNK that is not zeros.
//
// Scrub keeps fmt/fact/data payload bytes exactly as they were
// (pad bytes zeroed, RIFF size rewritten) and drops the rest.
// No re-encode, samples untouched. RF64 stays RF64: ds64 sizes
// are recomputed for the smaller file, table entries for dropped
// chunks go away.
//
// Lying sizes are where this gets careful. A data chunk that
// claims more bytes than the file has may be swallowing a LIST
// chunk appended after the audio; keeping those bytes as "audio"
// and reporting clean would be a lie, so scrub refuses and says
// why. Same for a placeholder 0xFFFFFFFF data size outside RF64
// (unfinalized recording - finalize it first).

const MAX_SUBCHUNKS = 512;
const PLACEHOLDER = 0xffffffff;

export function sniffWav(b: Uint8Array): boolean {
  if (b.byteLength < 12) return false;
  const magic = asciiAt(b, 0);
  return (magic === 'RIFF' || magic === 'RIFX' || magic === 'RF64' || magic === 'BW64')
    && asciiAt(b, 8) === 'WAVE';
}

interface Chunk {
  id: string;          // raw fourcc, spaces kept ('fmt ')
  kind: string;        // trimmed, for segments / removed list
  offset: number;      // header start
  size: number;        // payload bytes (resolved via ds64 if placeholder)
  declaredSize: number;
  placeholder: boolean;
  pad: number;         // 0 or 1, present in file
  missingPad: boolean;
}
interface Ds64 {
  riffSize: bigint; dataSize: bigint; sampleCount: bigint;
  table: Array<{ id: string; size: bigint }>;
  chunk: Chunk;
}
interface Walk {
  magic: string; bigEndian: boolean; rf64: boolean;
  chunks: Chunk[]; ds64: Ds64 | null;
  riffEnd: number; trailingStart: number; // == file length if none
  overrun: Chunk | null;   // chunk whose payload crosses riffEnd/EOF
  warnings: string[]; extra: Finding[];
  tooMany: boolean; leftoverNonzero: boolean;
}

const u32 = (b: Uint8Array, o: number, be: boolean): number =>
  (be
    ? (b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!
    : b[o]! | (b[o + 1]! << 8) | (b[o + 2]! << 16) | (b[o + 3]! << 24)) >>> 0;
const u16 = (b: Uint8Array, o: number, be: boolean): number =>
  be ? (b[o]! << 8) | b[o + 1]! : b[o]! | (b[o + 1]! << 8);
const u64le = (b: Uint8Array, o: number): bigint =>
  BigInt(u32(b, o, false)) | (BigInt(u32(b, o + 4, false)) << 32n);

function walkWav(b: Uint8Array): Walk {
  const magic = asciiAt(b, 0);
  const bigEndian = magic === 'RIFX';
  const rf64 = magic === 'RF64' || magic === 'BW64';
  const warnings: string[] = [];
  const extra: Finding[] = [];
  const declaredRiff = u32(b, 4, bigEndian);
  let riffEnd = b.byteLength;
  if (rf64) {
    if (declaredRiff !== PLACEHOLDER) {
      warnings.push(`WAV: ${magic} RIFF size field is not 0xFFFFFFFF`);
    }
    // Real bound comes from ds64, read below once we find it; until
    // then walk to EOF (file is capped at 50 MiB anyway).
  } else if (declaredRiff === PLACEHOLDER) {
    warnings.push('WAV: RIFF size is a 0xFFFFFFFF placeholder (unfinalized recording?)');
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH', offset: 4, length: 4,
      key: 'RiffSizeMismatch', preview: 'RIFF size placeholder 0xFFFFFFFF, file was never finalized',
      remediation: 'Scrub rewrites the RIFF size; verify the audio plays' });
  } else if (8 + declaredRiff > b.byteLength) {
    warnings.push('WAV: RIFF size exceeds file size');
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH', offset: 4, length: 4,
      key: 'RiffSizeMismatch',
      preview: `RIFF size ${declaredRiff} exceeds file size ${b.byteLength - 8}`,
      remediation: 'Scrub rewrites the RIFF size; verify the audio plays' });
  } else {
    riffEnd = 8 + declaredRiff;
    if (riffEnd < 12) {
      warnings.push('WAV: RIFF size smaller than the WAVE header');
      riffEnd = Math.min(b.byteLength, 12);
    }
  }

  // ds64 must be the first chunk in RF64/BW64 and holds the real
  // 64-bit sizes. Read it before walking so placeholder chunk
  // sizes can be resolved.
  let ds64: Ds64 | null = null;
  const readDs64 = (offset: number, size: number, declared: number): void => {
    if (size < 28) {
      warnings.push('WAV: ds64 chunk too small for RF64 sizes');
      return;
    }
    const tableLen = u32(b, offset + 8 + 24, false);
    const table: Ds64['table'] = [];
    const fit = Math.min(tableLen, Math.floor((size - 28) / 12), 1024);
    if (tableLen > fit) warnings.push('WAV: ds64 chunk table truncated');
    for (let k = 0; k < fit; k++) {
      const at = offset + 8 + 28 + k * 12;
      table.push({ id: asciiAt(b, at), size: u64le(b, at + 4) });
    }
    ds64 = {
      riffSize: u64le(b, offset + 8),
      dataSize: u64le(b, offset + 16),
      sampleCount: u64le(b, offset + 24),
      table,
      chunk: { id: 'ds64', kind: 'ds64', offset, size, declaredSize: declared,
        placeholder: false, pad: size % 2, missingPad: false },
    };
    if (ds64.riffSize + 8n > BigInt(b.byteLength)) {
      warnings.push('WAV: ds64 RIFF size exceeds file size');
      extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH', offset, length: 8 + size,
        key: 'RiffSizeMismatch',
        preview: `ds64 RIFF size ${ds64.riffSize} exceeds file size ${b.byteLength - 8}`,
        remediation: 'File looks truncated; scrub refuses if the data chunk overruns' });
    } else if (ds64.riffSize + 8n < BigInt(b.byteLength)) {
      riffEnd = Number(ds64.riffSize) + 8;
    }
  };
  if (rf64 && b.byteLength >= 20 && asciiAt(b, 12) === 'ds64') {
    const size = u32(b, 16, false);
    if (20 + size <= b.byteLength) readDs64(12, size, size);
    else warnings.push('WAV: ds64 chunk overruns file');
  }

  const chunks: Chunk[] = [];
  let overrun: Chunk | null = null;
  let tooMany = false;
  let i = 12;
  while (i + 8 <= riffEnd) {
    if (chunks.length >= MAX_SEGMENTS) { tooMany = true; break; }
    const id = asciiAt(b, i);
    const declared = u32(b, i + 4, bigEndian);
    let size = declared;
    let placeholder = false;
    if (declared === PLACEHOLDER && rf64) {
      placeholder = true;
      const ds = ds64 as Ds64 | null; // assigned inside readDs64 closure
      if (id === 'data' && ds) size = Number(ds.dataSize);
      else {
        const entry = ds?.table.find((t) => t.id === id);
        if (entry) size = Number(entry.size);
      }
    }
    const chunk: Chunk = { id, kind: id.trim() || id, offset: i, size,
      declaredSize: declared, placeholder, pad: 0, missingPad: false };
    if (i + 8 + size > riffEnd) {
      // Payload crosses the RIFF bound (or EOF). Whatever this is,
      // its tail is not accounted chunk structure.
      warnings.push(`WAV: chunk ${chunk.kind} overruns ${riffEnd < b.byteLength ? 'RIFF size' : 'file'} at ${i}`);
      overrun = chunk;
      break;
    }
    chunk.pad = size % 2 === 1 && i + 8 + size < riffEnd ? 1 : 0;
    chunk.missingPad = size % 2 === 1 && chunk.pad === 0;
    if (chunk.missingPad) warnings.push(`WAV: chunk ${chunk.kind} missing pad byte`);
    if (id === 'ds64' && rf64 && !ds64 && i !== 12) {
      warnings.push('WAV: ds64 is not the first chunk (RF64 wants it first)');
      readDs64(i, size, declared);
      const ds = ds64 as Ds64 | null;
      if (ds) ds.chunk = chunk;
    }
    chunks.push(chunk);
    i += 8 + size + chunk.pad;
  }
  if (rf64 && !ds64) {
    warnings.push(`WAV: ${magic} file with no usable ds64 chunk`);
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH', offset: 0, length: 12,
      key: 'MissingDs64', preview: `${magic} header but no ds64 chunk with the 64-bit sizes`,
      remediation: 'Scrub converts it to plain RIFF with correct sizes' });
  }
  const trailingStart = overrun ? overrun.offset
    : i < riffEnd ? riffEnd : riffEnd;
  let leftoverNonzero = false;
  if (!overrun && i < riffEnd) {
    warnings.push(`WAV: ${riffEnd - i} leftover byte(s) inside RIFF size`);
    leftoverNonzero = b.subarray(i, riffEnd).some((x) => x !== 0);
  }
  return { magic, bigEndian, rf64, chunks, ds64, riffEnd,
    trailingStart: Math.min(trailingStart, b.byteLength),
    overrun, warnings, extra, tooMany, leftoverNonzero };
}

// ---- text helpers ---------------------------------------------------------

const UTF8_FATAL = new TextDecoder('utf-8', { fatal: true });
const UTF8 = new TextDecoder('utf-8', { fatal: false });
function decodeText(data: Uint8Array): string {
  const capped = data.subarray(0, 8192);
  let s: string;
  try { s = UTF8_FATAL.decode(capped); }
  catch { s = LATIN1.decode(capped); }
  return s.replace(/\0+$/g, '').trim();
}
const fixedText = (b: Uint8Array, o: number, len: number): string =>
  decodeText(b.subarray(o, o + len).subarray(0,
    (() => { const z = b.subarray(o, o + len).indexOf(0); return z < 0 ? len : z; })()));
const xmlUnescape = (s: string): string => s
  .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
  .replace(/&apos;/g, "'").replace(/&#(\d+);/g, (_, n: string) =>
    String.fromCodePoint(Math.min(0x10ffff, Number(n))))
  .replace(/&amp;/g, '&');

// ---- chunk content audit --------------------------------------------------

const INFO_KEYS: Record<string, string> = {
  INAM: 'Title', IART: 'Artist', IPRD: 'Album', IALB: 'Album',
  ICMT: 'Comment', ICOP: 'Copyright', ICRD: 'CreateDate', IYER: 'CreateDate',
  ISFT: 'Software', IENG: 'Artist', ICMS: 'Owner', ILBL: 'Owner',
  ISRC: 'SerialNumber', IKEY: 'Keywords', ISBJ: 'Subject', IGNR: 'Genre',
  IARL: 'Comment', ITRK: 'Comment', IPRT: 'Comment', IMED: 'Comment',
  ICNT: 'Comment', ILNG: 'Comment', ITCH: 'Artist', IMUS: 'Artist',
  IPRO: 'Artist', IWRI: 'Artist', IEDT: 'Artist', ITRC: 'Comment',
};

type Sink = ReturnType<typeof newTagSink>;

function parseList(b: Uint8Array, c: Chunk, be: boolean, sink: Sink,
  warnings: string[]): void {
  const start = c.offset + 8;
  const end = start + c.size;
  if (c.size < 4) {
    addTag(sink, { key: 'UnknownChunkLIST', value: `malformed LIST (${c.size} bytes)`,
      offset: c.offset, length: 8 + c.size });
    return;
  }
  const listType = asciiAt(b, start);
  let tagged = 0;
  let j = start + 4;
  let n = 0;
  while (j + 8 <= end && n < MAX_SUBCHUNKS) {
    const subId = asciiAt(b, j);
    const subSize = u32(b, j + 4, be);
    if (j + 8 + subSize > end) {
      warnings.push(`WAV: LIST/${listType.trim()} subchunk ${subId.trim()} overruns LIST`);
      break;
    }
    const data = b.subarray(j + 8, j + 8 + subSize);
    if (listType === 'INFO') {
      const value = decodeText(data);
      if (value) {
        const key = INFO_KEYS[subId];
        addTag(sink, key
          ? { key, value, offset: j, length: 8 + subSize }
          : { key: 'UserText', value: `${subId.trim()}=${value}`, offset: j, length: 8 + subSize });
        tagged++;
      }
    } else if (listType === 'adtl') {
      // labl/note: cue id + text. ltxt: 20-byte header + text.
      // file: id + media type + filename.
      const skip = subId === 'ltxt' ? 20 : subId === 'file' ? 8 : 4;
      const value = subSize > skip ? decodeText(data.subarray(skip)) : '';
      if (value) {
        addTag(sink, { key: subId === 'file' ? 'DocumentName' : 'Comment',
          value, offset: j, length: 8 + subSize });
        tagged++;
      }
    }
    j += 8 + subSize + (subSize % 2);
    n++;
  }
  if (n >= MAX_SUBCHUNKS) warnings.push('WAV: too many LIST subchunks, stopped reading');
  if (tagged === 0) {
    addTag(sink, { key: 'UnknownChunkLIST',
      value: `LIST/${listType.trim()} chunk, ${c.size} bytes: ${bytesPreview(b.subarray(start, end), 80)}`,
      offset: c.offset, length: 8 + c.size });
  }
}

function parseBext(b: Uint8Array, c: Chunk, be: boolean, sink: Sink,
  warnings: string[]): void {
  const o = c.offset + 8;
  const size = c.size;
  if (size < 602) warnings.push(`WAV: bext chunk is ${size} bytes, spec minimum is 602`);
  let tagged = 0;
  const field = (key: string, at: number, len: number): void => {
    if (at + len > size) return;
    const value = fixedText(b, o + at, len);
    if (value) { addTag(sink, { key, value, offset: o + at, length: len }); tagged++; }
  };
  field('Description', 0, 256);
  field('Artist', 256, 32);          // originator
  field('SerialNumber', 288, 32);    // originator reference
  const date = size >= 330 ? fixedText(b, o + 320, 10) : '';
  const time = size >= 338 ? fixedText(b, o + 330, 8) : '';
  if (date || time) {
    addTag(sink, { key: 'CreateDate', value: `${date} ${time}`.trim(),
      offset: o + 320, length: 18 });
    tagged++;
  }
  if (size >= 346) {
    // TimeReference: samples since midnight. That is a time of day
    // leak even when the date fields are blank.
    const lo = u32(b, o + 338, be); const hi = u32(b, o + 342, be);
    if (lo !== 0 || hi !== 0) {
      addTag(sink, { key: 'CreateDate',
        value: `bext timeReference ${hi ? `${hi}*2^32+` : ''}${lo} samples since midnight`,
        offset: o + 338, length: 8 });
      tagged++;
    }
  }
  if (size >= 412) {
    const umid = b.subarray(o + 348, o + 412);
    if (umid.some((x) => x !== 0)) {
      const hex = [...umid.subarray(0, 16)]
        .map((x) => x.toString(16).padStart(2, '0')).join('');
      addTag(sink, { key: 'SerialNumber', value: `UMID ${hex}…`,
        offset: o + 348, length: 64 });
      tagged++;
    }
  }
  if (size >= 602) {
    const reserved = b.subarray(o + 422, o + 602);
    if (reserved.some((x) => x !== 0)) {
      addTag(sink, { key: 'JunkBytes', value: 'non-zero bytes in bext reserved area',
        offset: o + 422, length: 180 });
      tagged++;
    }
    const history = decodeText(b.subarray(o + 602, o + size));
    if (history) {
      addTag(sink, { key: 'Software', value: history, offset: o + 602, length: size - 602 });
      tagged++;
    }
  }
  if (tagged === 0) {
    addTag(sink, { key: 'Comment', value: `bext chunk, ${size} bytes`,
      offset: c.offset, length: 8 + size });
  }
}

function parseXmlChunk(b: Uint8Array, c: Chunk, sink: Sink): void {
  const data = b.subarray(c.offset + 8, c.offset + 8 + c.size);
  const text = UTF8.decode(data.subarray(0, 262144));
  const grab = (re: RegExp, key: string): void => {
    const m = re.exec(text);
    if (m?.[1]?.trim()) {
      addTag(sink, { key, value: xmlUnescape(m[1].trim()),
        offset: c.offset, length: 8 + c.size });
    }
  };
  if (c.id === 'iXML') {
    grab(/<PROJECT>([^<]{1,200})<\/PROJECT>/i, 'Title');
    grab(/<SCENE>([^<]{1,200})<\/SCENE>/i, 'Comment');
    grab(/<TAKE>([^<]{1,200})<\/TAKE>/i, 'Comment');
    grab(/<TAPE>([^<]{1,200})<\/TAPE>/i, 'SerialNumber');
    grab(/<FILE_UID>([^<]{1,200})<\/FILE_UID>/i, 'SerialNumber');
    grab(/<USER>([^<]{1,200})<\/USER>/i, 'Artist');
    grab(/<NOTE>([^<]{1,500})<\/NOTE>/i, 'Comment');
    // Some field recorders stash coordinates in iXML.
    const lat = /<(?:GPS_?)?LATITUDE>([+-]?\d+(?:\.\d+)?)<\//i.exec(text)?.[1];
    const lon = /<(?:GPS_?)?LONGITUDE>([+-]?\d+(?:\.\d+)?)<\//i.exec(text)?.[1];
    if (lat && lon) {
      addTag(sink, { key: 'GPSPosition', value: `${lat}, ${lon}`,
        offset: c.offset, length: 8 + c.size });
    }
  } else { // axml (ADM)
    grab(/audioProgrammeName="([^"]{1,200})"/, 'Title');
    grab(/audioContentName="([^"]{1,200})"/, 'Comment');
    grab(/<name>([^<]{1,200})<\/name>/, 'Title');
  }
  addTag(sink, { key: 'XMLPacket',
    value: `${c.kind} XML, ${c.size} bytes: ${bytesPreview(data, 80)}`,
    offset: c.offset, length: 8 + c.size });
}

function parseCart(b: Uint8Array, c: Chunk, sink: Sink): void {
  const o = c.offset + 8;
  let tagged = 0;
  const field = (key: string, at: number, len: number): void => {
    if (at + len > c.size) return;
    const value = fixedText(b, o + at, len);
    if (value) { addTag(sink, { key, value, offset: o + at, length: len }); tagged++; }
  };
  field('Title', 4, 64);
  field('Artist', 68, 64);
  field('SerialNumber', 132, 64);   // cut ID
  field('Owner', 196, 64);          // client ID
  const start = c.size >= 470 ? `${fixedText(b, o + 452, 10)} ${fixedText(b, o + 462, 8)}`.trim() : '';
  if (start) {
    addTag(sink, { key: 'CreateDate', value: start, offset: o + 452, length: 18 });
    tagged++;
  }
  field('Software', 488, 64);       // producer app
  field('Comment', 1024, 1024);     // URL field, yes really
  if (tagged === 0) {
    addTag(sink, { key: 'Comment', value: `cart chunk, ${c.size} bytes`,
      offset: c.offset, length: 8 + c.size });
  }
}

// Minimal ID3v2 text-frame read for an 'ID3 ' chunk inside WAV
// (or AIFF, same trick). The whole chunk drops on scrub either
// way; this is so the audit can name what was in there (and the
// secret scan sees the text).
export function id3ChunkTags(
  b: Uint8Array, o: number, size: number,
  sink: ReturnType<typeof newTagSink>, where: string,
): void {
  const c = { offset: o - 8, size };
  const data = b.subarray(o, o + size);
  let tagged = 0;
  if (c.size >= 10 && asciiAt(data, 0, 3) === 'ID3') {
    const major = data[3]!;
    const tagSize = Math.min(c.size,
      10 + ((data[6]! & 0x7f) << 21 | (data[7]! & 0x7f) << 14
        | (data[8]! & 0x7f) << 7 | (data[9]! & 0x7f)));
    const frameKeys: Record<string, string> = {
      TIT2: 'Title', TPE1: 'Artist', TALB: 'Album', TCOM: 'Composer',
      COMM: 'Comment', TCON: 'Genre', TYER: 'CreateDate', TDRC: 'CreateDate',
      TENC: 'Software', TCOP: 'Copyright', USLT: 'Lyrics',
    };
    let j = 10;
    let n = 0;
    while (j + 10 <= tagSize && n < 256) {
      const id = asciiAt(data, j);
      if (!/^[A-Z0-9]{4}$/.test(id)) break;
      const len = major >= 4
        ? (data[j + 4]! & 0x7f) << 21 | (data[j + 5]! & 0x7f) << 14
          | (data[j + 6]! & 0x7f) << 7 | (data[j + 7]! & 0x7f)
        : u32(data, j + 4, true);
      if (len < 0 || j + 10 + len > tagSize) break;
      const key = frameKeys[id];
      if (key && len > 1) {
        const encByte = data[j + 10]!;
        let payload = data.subarray(j + 11, j + 10 + len);
        if (id === 'COMM' || id === 'USLT') {
          // encoding + language(3) + descriptor + NUL(s) + text
          payload = payload.subarray(3);
          const nul = encByte === 1 || encByte === 2
            ? (() => { for (let k = 0; k + 1 < payload.byteLength; k += 2) {
                if (payload[k] === 0 && payload[k + 1] === 0) return k + 2; } return -1; })()
            : payload.indexOf(0) + 1;
          if (nul > 0) payload = payload.subarray(nul);
        }
        const text = encByte === 1 || encByte === 2
          ? new TextDecoder(encByte === 2 ? 'utf-16be' : 'utf-16').decode(payload)
          : decodeText(payload);
        const value = text.replace(/\0+$/g, '').trim();
        if (value) {
          addTag(sink, { key, value, offset: o + j, length: 10 + len });
          tagged++;
        }
      }
      j += 10 + len;
      n++;
    }
  }
  if (tagged === 0) {
    addTag(sink, { key: 'EmbeddedObject', value: `ID3 tag inside ${where}, ${c.size} bytes`,
      offset: c.offset, length: 8 + c.size });
  }
}

// ---- parse ----------------------------------------------------------------

const KEEP_IDS = new Set(['fmt ', 'data', 'fact', 'wavl']);
const PADDING_IDS = new Set(['JUNK', 'PAD ', 'FILL', 'free']);
const KNOWN_META: Record<string, string> = {
  cue: 'cue points', smpl: 'sampler loops', inst: 'instrument',
  plst: 'playlist segments', levl: 'peak envelope', peak: 'peak data',
  link: 'linked-file list',
};

export function parseWav(b: Uint8Array): Result<ParsedMedia> {
  if (!sniffWav(b)) return err('UNKNOWN_FORMAT', 'not WAV');
  const w = walkWav(b);
  if (w.tooMany) return err('MALFORMED', `WAV: more than ${MAX_SEGMENTS} chunks`);
  const segments: Segment[] = [{
    offset: 0, length: 12, kind: w.magic, label: `${w.magic}/WAVE header`,
    classification: 'structural',
  }];
  const sink = newTagSink();
  const warnings = [...w.warnings];
  const extra: Finding[] = [...w.extra];
  const seen = new Set<string>();
  let fmt: Chunk | null = null;
  let audio: Chunk | null = null;

  for (const c of w.chunks) {
    const data = b.subarray(c.offset + 8, c.offset + 8 + c.size);
    const isDs64 = c.id === 'ds64' && w.rf64;
    const duplicate = (KEEP_IDS.has(c.id) || isDs64) && seen.has(c.id)
      || (c.id === 'data' && seen.has('wavl'))
      || (c.id === 'wavl' && seen.has('data'));
    if (KEEP_IDS.has(c.id) || isDs64) seen.add(c.id);
    const keep = !duplicate && (KEEP_IDS.has(c.id) || isDs64);
    // wavl with no data/slnt inside is not audio, whatever it calls itself.
    let wavlAudio = false;
    if (c.id === 'wavl' && keep) {
      let j = c.offset + 8;
      const end = j + c.size;
      let n = 0;
      while (j + 8 <= end && n < MAX_SUBCHUNKS) {
        const subId = asciiAt(b, j);
        const subSize = u32(b, j + 4, w.bigEndian);
        if (j + 8 + subSize > end) break;
        if (subId === 'data' || subId === 'slnt') wavlAudio = true;
        j += 8 + subSize + (subSize % 2);
        n++;
      }
    }
    const classification: Segment['classification'] =
      keep && c.id !== 'wavl' ? (c.id === 'data' ? 'image' : 'structural')
      : keep && wavlAudio ? 'image'
      : 'metadata';
    const kind = c.id === 'LIST' && c.size >= 4
      ? `LIST/${asciiAt(b, c.offset + 8).trim()}` : c.kind;
    if (!pushSegment(segments, {
      offset: c.offset, length: 8 + c.size + c.pad, kind,
      label: `${c.id.trim()} chunk`, classification,
      preview: c.id === 'data' || c.id === 'wavl' ? `${c.size} bytes` : bytesPreview(data),
      ...(duplicate ? { duplicate: true } : {}),
    })) return err('MALFORMED', `WAV: more than ${MAX_SEGMENTS} chunks`, c.offset);

    // Non-zero pad byte on a kept chunk is a 1-byte stash; scrub
    // zeroes it. On a dropped chunk it dies with the chunk.
    if (c.pad === 1 && b[c.offset + 8 + c.size] !== 0 && keep) {
      addTag(sink, { key: `NonZeroPad${c.kind}`,
        value: `pad byte 0x${b[c.offset + 8 + c.size]!.toString(16).padStart(2, '0')} after ${c.kind} chunk`,
        offset: c.offset + 8 + c.size, length: 1 });
    }

    if (duplicate) {
      addTag(sink, { key: `DuplicateChunk${c.kind}`,
        value: `second ${c.kind} chunk, ${c.size} bytes: ${bytesPreview(data, 80)}`,
        offset: c.offset, length: 8 + c.size });
      continue;
    }
    if (isDs64) {
      const want = 28 + (w.ds64?.table.length ?? 0) * 12;
      if (c.size > want && data.subarray(want).some((x) => x !== 0)) {
        addTag(sink, { key: 'JunkBytes', value: 'non-zero bytes past the ds64 table',
          offset: c.offset + 8 + want, length: c.size - want });
      }
      continue;
    }
    switch (c.id) {
      case 'fmt ': {
        fmt = c;
        if (c.size < 16) {
          warnings.push(`WAV: fmt chunk is ${c.size} bytes, minimum is 16`);
          extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
            offset: c.offset, length: 8 + c.size, key: 'MissingFmtChunk',
            preview: `fmt chunk too small (${c.size} bytes) to describe the audio`,
            remediation: 'Not a playable WAV; scrub refuses rather than guess' });
          break;
        }
        const channels = u16(b, c.offset + 10, w.bigEndian);
        const sampleRate = u32(b, c.offset + 12, w.bigEndian);
        if (channels === 0 || sampleRate === 0) {
          extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
            offset: c.offset, length: 8 + c.size, key: 'InvalidFmt',
            preview: `fmt says ${channels} channel(s) at ${sampleRate} Hz`,
            remediation: 'Broken fmt chunk; verify the file plays before sharing' });
        }
        // Extra fmt bytes past the declared cbSize are a stash
        // behind a trusted name. fmt stays byte-for-byte on scrub,
        // so this finding is honest about surviving.
        if (c.size > 18) {
          const cbSize = u16(b, c.offset + 24, w.bigEndian);
          if (18 + cbSize < c.size) {
            addTag(sink, { key: 'JunkBytes',
              value: `${c.size - 18 - cbSize} undeclared byte(s) past fmt cbSize`,
              offset: c.offset + 8 + 18 + cbSize, length: c.size - 18 - cbSize });
          } else if (18 + cbSize > c.size) {
            warnings.push('WAV: fmt cbSize overruns fmt chunk');
          }
        } else if (c.size === 17) {
          addTag(sink, { key: 'JunkBytes', value: 'fmt chunk is 17 bytes, one byte past the base format',
            offset: c.offset + 8 + 16, length: 1 });
        }
        break;
      }
      case 'data':
        audio = c;
        if (c.declaredSize === PLACEHOLDER && !w.rf64) {
          extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
            offset: c.offset, length: 8, key: 'DataSizePlaceholder',
            preview: 'data size is a 0xFFFFFFFF placeholder (unfinalized recording)',
            remediation: 'Finalize/repair the recording first; scrub will not guess where audio ends' });
        }
        break;
      case 'wavl': {
        if (wavlAudio) audio = c;
        // Name any non-audio subchunk hiding in the wave list.
        let j = c.offset + 8;
        const end = j + c.size;
        let n = 0;
        while (j + 8 <= end && n < MAX_SUBCHUNKS) {
          const subId = asciiAt(b, j);
          const subSize = u32(b, j + 4, w.bigEndian);
          if (j + 8 + subSize > end) {
            warnings.push('WAV: wavl subchunk overruns wavl');
            break;
          }
          if (subId !== 'data' && subId !== 'slnt') {
            addTag(sink, { key: `UnknownChunk${subId.trim()}`,
              value: `${subId.trim()} subchunk inside wavl, ${subSize} bytes: ${bytesPreview(b.subarray(j + 8, j + 8 + subSize), 80)}`,
              offset: j, length: 8 + subSize });
          }
          j += 8 + subSize + (subSize % 2);
          n++;
        }
        if (!wavlAudio) {
          addTag(sink, { key: 'UnknownChunkwavl',
            value: `wavl chunk with no data/slnt subchunk, ${c.size} bytes`,
            offset: c.offset, length: 8 + c.size });
        }
        break;
      }
      case 'fact':
        if (c.size !== 4) {
          addTag(sink, { key: 'JunkBytes',
            value: `fact chunk is ${c.size} bytes, spec says 4; scrub keeps the sample count only`,
            offset: c.offset, length: 8 + c.size });
        }
        break;
      case 'LIST': parseList(b, c, w.bigEndian, sink, warnings); break;
      case 'bext': parseBext(b, c, w.bigEndian, sink, warnings); break;
      case 'iXML': case 'axml': parseXmlChunk(b, c, sink); break;
      case 'Cart': parseCart(b, c, sink); break;
      case 'ID3 ': case 'id3 ': id3ChunkTags(b, c.offset + 8, c.size, sink, 'WAV'); break;
      case '_PMX': case 'XMP ': case 'xml ':
        addTag(sink, { key: 'XMP', value: bytesPreview(data, 200),
          offset: c.offset, length: 8 + c.size });
        addTags(sink, xmpTags(data, c.offset, 8 + c.size));
        break;
      case 'exif': case 'EXIF': {
        const r = parseExif(data, c.offset + 8);
        addTags(sink, r.tags);
        warnings.push(...r.warnings);
        if (r.tags.length === 0) {
          addTag(sink, { key: 'EmbeddedObject', value: `exif chunk, ${c.size} bytes`,
            offset: c.offset, length: 8 + c.size });
        }
        break;
      }
      default: {
        if (PADDING_IDS.has(c.id)) {
          // Padding is supposed to be zeros. Non-zero padding is a stash.
          let nonzero = 0;
          for (const x of data) if (x !== 0) nonzero++;
          if (nonzero > 0) {
            addTag(sink, { key: 'JunkBytes',
              value: `${nonzero} non-zero bytes hiding in ${c.kind} padding`,
              offset: c.offset, length: 8 + c.size });
          }
        } else if (KNOWN_META[c.kind]) {
          let detail = `${KNOWN_META[c.kind]}, ${c.size} bytes`;
          if ((c.id === 'cue ' || c.id === 'plst') && c.size >= 4) {
            detail = `${u32(b, c.offset + 8, w.bigEndian)} ${KNOWN_META[c.kind]}`;
          }
          if (c.id === 'peak' && c.size >= 8) {
            // Steinberg peak chunk: version, then a unix timestamp.
            const ts = u32(b, c.offset + 12, w.bigEndian);
            if (ts > 946684800 && ts < 4102444800) {
              addTag(sink, { key: 'CreateDate',
                value: new Date(ts * 1000).toISOString(),
                offset: c.offset + 12, length: 4 });
            }
          }
          if (c.id === 'link') detail = `linked files: ${bytesPreview(data, 120)}`;
          addTag(sink, { key: c.id === 'link' ? 'DocumentName' : 'Comment',
            value: detail, offset: c.offset, length: 8 + c.size });
        } else {
          addTag(sink, { key: `UnknownChunk${c.kind}`,
            value: `${c.size} bytes: ${bytesPreview(data, 120)}`,
            offset: c.offset, length: 8 + c.size });
        }
      }
    }
  }

  if (!fmt && w.overrun?.id !== 'fmt ') {
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH', offset: 0, length: 12,
      key: 'MissingFmtChunk', preview: 'no fmt chunk describing the audio',
      remediation: 'Not a playable WAV; scrub refuses rather than guess' });
  }
  if ((!audio && w.overrun?.id !== 'data' && w.overrun?.id !== 'wavl')
      || (audio !== null && audio.size === 0)) {
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH', offset: 0, length: 12,
      key: 'MissingDataChunk',
      preview: audio ? 'data chunk is empty' : 'no data chunk with audio',
      remediation: 'Not a playable WAV; scrub refuses rather than guess' });
  }
  if (w.overrun) {
    const c = w.overrun;
    const length = b.byteLength - c.offset;
    if (length > 0 && pushSegment(segments, {
      offset: c.offset, length, kind: 'TRAILING',
      label: `${c.kind} chunk overrunning the file`, classification: 'trailing',
      preview: bytesPreview(b.subarray(c.offset)),
    })) {
      extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH',
        offset: c.offset, length, key: 'TrailingBytes',
        preview: `${c.kind} chunk claims ${c.size} payload bytes, only ${Math.max(0, b.byteLength - c.offset - 8)} present`,
        remediation: c.id === 'data' || c.id === 'fmt '
          ? 'Truncated audio/format chunk; scrub refuses, repair the file first'
          : 'Scrub drops the overrunning chunk' });
      if (c.id === 'data' && c.declaredSize === PLACEHOLDER && !w.rf64) {
        extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
          offset: c.offset, length: 8, key: 'DataSizePlaceholder',
          preview: 'data size is a 0xFFFFFFFF placeholder (unfinalized recording)',
          remediation: 'Finalize/repair the recording first; scrub will not guess where audio ends' });
      }
    }
  } else if (w.trailingStart < b.byteLength) {
    const length = b.byteLength - w.trailingStart;
    if (pushSegment(segments, {
      offset: w.trailingStart, length, kind: 'TRAILING',
      label: 'Bytes after RIFF size', classification: 'trailing',
      preview: bytesPreview(b.subarray(w.trailingStart)),
    })) {
      extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH',
        offset: w.trailingStart, length, key: 'TrailingBytes',
        preview: bytesPreview(b.subarray(w.trailingStart)),
        remediation: 'Truncate to RIFF size (either mode)' });
    }
  }

  const tags = finishTags(sink);
  const coverage = computeCoverage(b, segmentIntervals(segments));
  const unaccounted = unaccountedFinding(coverage);
  return ok({
    format: 'wav', segments, tags,
    findings: [...classifyTags(tags), ...extra,
      ...(unaccounted ? [unaccounted] : [])],
    warnings: capWarnings(warnings), coverage,
  });
}

// ---- scrub ----------------------------------------------------------------

const writeChunk = (id: string, payload: Uint8Array, be: boolean,
  declaredSize = payload.byteLength): Uint8Array => {
  const pad = payload.byteLength % 2;
  const out = new Uint8Array(8 + payload.byteLength + pad);
  for (let k = 0; k < 4; k++) out[k] = id.charCodeAt(k);
  const dv = new DataView(out.buffer);
  dv.setUint32(4, declaredSize, !be);
  out.set(payload, 8);
  return out; // pad byte stays 0
};

export function planWavScrub(b: Uint8Array): Result<{
  bytes: Uint8Array; removed: string[]; warnings: string[];
}> {
  const w = walkWav(b);
  if (w.tooMany) return err('MALFORMED', `WAV: more than ${MAX_SEGMENTS} chunks`);
  const warnings = [...w.warnings];
  const fmt = w.chunks.find((c) => c.id === 'fmt ');
  const data = w.chunks.find((c) => c.id === 'data');
  const wavl = !data ? w.chunks.find((c) => c.id === 'wavl') : undefined;
  if (w.overrun && (w.overrun.id === 'data' || w.overrun.id === 'fmt '
      || w.overrun.id === 'wavl')) {
    return err('MALFORMED',
      `WAV: ${w.overrun.kind} chunk overruns the file, refusing to scrub (cannot tell where the audio ends)`);
  }
  if (!fmt || fmt.size < 16) {
    return err('MALFORMED', 'WAV: no usable fmt chunk, refusing to scrub');
  }
  const audioChunk = data ?? wavl;
  if (!audioChunk || audioChunk.size === 0) {
    return err('MALFORMED', 'WAV: no audio data chunk, refusing to scrub');
  }
  if (data && data.declaredSize === PLACEHOLDER && !w.rf64) {
    return err('MALFORMED',
      'WAV: data size is an unfinalized placeholder, refusing to scrub (finalize the recording first)');
  }
  if (w.rf64 && !w.ds64
      && w.chunks.some((c) => c.declaredSize === PLACEHOLDER)) {
    return err('MALFORMED',
      'WAV: RF64 placeholder sizes but no ds64 to resolve them, refusing to scrub');
  }

  const removed: string[] = [];
  const kept: Uint8Array[] = [];
  const keptIds = new Set<string>();
  const keptSizes = new Map<string, number>();
  const seen = new Set<string>();
  // RF64 with a usable ds64 stays RF64; without one it converts to
  // plain RIFF (the file is under the 50 MiB cap, sizes fit).
  const keepRf64 = w.rf64 && w.ds64 !== null;
  if (w.rf64 && !keepRf64) warnings.push(`WAV: ${w.magic} converted to plain RIFF (no ds64)`);
  let ds64At = -1; // index in kept[], sizes patched at the end

  for (const c of w.chunks) {
    const payload = b.subarray(c.offset + 8, c.offset + 8 + c.size);
    const duplicate = (KEEP_IDS.has(c.id) || c.id === 'ds64') && seen.has(c.id)
      || (c.id === 'data' && seen.has('wavl'))
      || (c.id === 'wavl' && seen.has('data'));
    if (KEEP_IDS.has(c.id) || c.id === 'ds64') seen.add(c.id);
    if (duplicate) { removed.push(c.kind); continue; }
    if (c.id === 'ds64' && keepRf64) {
      ds64At = kept.length;
      kept.push(new Uint8Array(0)); // placeholder, rebuilt below
      continue;
    }
    if (c.id === 'fmt ' || c.id === 'data') {
      keptIds.add(c.id); keptSizes.set(c.id, c.size);
      // Payload verbatim. RF64 data keeps its placeholder size
      // field; the real size lives in ds64.
      kept.push(writeChunk(c.id, payload, w.bigEndian,
        c.placeholder ? PLACEHOLDER : c.size));
      continue;
    }
    if (c.id === 'fact') {
      if (c.size >= 4) { keptIds.add(c.id); keptSizes.set(c.id, 4); kept.push(writeChunk('fact', payload.subarray(0, 4), w.bigEndian)); }
      else removed.push('fact');
      continue;
    }
    if (c.id === 'wavl') {
      const subs: Uint8Array[] = [];
      let j = c.offset + 8;
      const end = j + c.size;
      let n = 0;
      while (j + 8 <= end && n < MAX_SUBCHUNKS) {
        const subId = asciiAt(b, j);
        const subSize = u32(b, j + 4, w.bigEndian);
        if (j + 8 + subSize > end) break;
        if (subId === 'data' || subId === 'slnt') {
          subs.push(writeChunk(subId,
            b.subarray(j + 8, j + 8 + subSize), w.bigEndian));
        } else removed.push(`wavl/${subId.trim()}`);
        j += 8 + subSize + (subSize % 2);
        n++;
      }
      if (subs.length === 0) {
        return err('MALFORMED', 'WAV: wavl chunk has no audio subchunk, refusing to scrub');
      }
      const body = new Uint8Array(subs.reduce((a, p) => a + p.byteLength, 0));
      let o = 0;
      for (const p of subs) { body.set(p, o); o += p.byteLength; }
      keptIds.add(c.id); keptSizes.set(c.id, body.byteLength);
      kept.push(writeChunk('wavl', body, w.bigEndian));
      continue;
    }
    removed.push(c.id === 'LIST' && c.size >= 4
      ? `LIST/${asciiAt(b, c.offset + 8).trim()}` : c.kind);
  }
  if (w.overrun) removed.push(w.overrun.kind);
  else if (w.trailingStart < b.byteLength) removed.push('TRAILING');
  if (w.leftoverNonzero) removed.push('UNACCOUNTED');

  // ds64 goes first even if the input misplaced it.
  if (keepRf64 && ds64At > 0) {
    kept.splice(ds64At, 1);
    kept.unshift(new Uint8Array(0));
    ds64At = 0;
  }
  const bodyLen = () => 4 + kept.reduce((a, p) => a + p.byteLength, 0);
  if (keepRf64 && w.ds64) {
    // Table keeps only entries for chunks that survive, with the
    // size they have now. Iterate once: table length changes the
    // ds64 size, which changes riffSize, but not the table itself.
    const table = w.ds64.table.filter((t) => keptIds.has(t.id));
    const payload = new Uint8Array(28 + table.length * 12);
    const dv = new DataView(payload.buffer);
    const ds64ChunkLen = 8 + payload.byteLength + (payload.byteLength % 2);
    const riffSize = BigInt(bodyLen() - kept[ds64At]!.byteLength + ds64ChunkLen);
    dv.setBigUint64(0, riffSize, true);
    dv.setBigUint64(8, BigInt(data ? data.size : 0), true);
    dv.setBigUint64(16, w.ds64.sampleCount, true);
    dv.setUint32(24, table.length, true);
    table.forEach((t, k) => {
      const at = 28 + k * 12;
      for (let m = 0; m < 4; m++) payload[at + m] = t.id.charCodeAt(m);
      dv.setBigUint64(at + 4, BigInt(keptSizes.get(t.id) ?? 0), true);
    });
    kept[ds64At] = writeChunk('ds64', payload, false);
  }

  const header = new Uint8Array(12);
  const magic = keepRf64 ? w.magic : w.bigEndian ? 'RIFX' : 'RIFF';
  for (let k = 0; k < 4; k++) header[k] = magic.charCodeAt(k);
  new DataView(header.buffer).setUint32(4,
    keepRf64 ? PLACEHOLDER : bodyLen(), !w.bigEndian);
  header.set([0x57, 0x41, 0x56, 0x45], 8); // WAVE
  const bytes = new Uint8Array(12 + kept.reduce((a, p) => a + p.byteLength, 0));
  bytes.set(header);
  let o = 12;
  for (const p of kept) { bytes.set(p, o); o += p.byteLength; }
  return ok({ bytes, removed, warnings });
}
