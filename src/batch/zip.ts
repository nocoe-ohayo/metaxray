import type { Result } from '../types.js';
import { ok, err, formatExtension } from '../types.js';
import { crc32 } from '../audit/formats/png.js';
import type { BatchResult } from './batch.js';
import { renderBatchHtmlReport } from '../report/html.js';

// Batch export as a .zip, built entirely in the tab (zero upload,
// same as everything else here). No dependency: store-only ZIP
// (method 0, no compression) is ~80 lines and scrubbed media barely
// compresses anyway. Entry names are the security-sensitive part:
// input filenames are attacker-controlled, so every name is rebuilt
// from safe components (no ../, no absolute paths, no drive letters,
// no backslashes, no control chars) and de-duplicated case-
// insensitively, because the unzip target may be Windows/macOS.

export interface ZipEntry { name: string; data: Uint8Array }

const MAX_ENTRIES = 65535; // classic ZIP, no ZIP64
const MAX_NAME_BYTES = 512;

const RESERVED = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

/** One safe path component, or '' if nothing safe remains. */
function safeComponent(raw: string): string {
  // Strip control chars and Windows-illegal characters, trailing
  // dots/spaces (Windows silently eats those, which can collide).
  let s = raw.replace(/[\x00-\x1f\x7f<>:"|?*]/g, '_').replace(/[. ]+$/, '');
  if (s === '.' || s === '..') return '';
  if (RESERVED.test(s)) s = `_${s}`;
  return s;
}

/** Rebuild an untrusted filename as a safe relative zip entry name.
 *  Directory structure is dropped on purpose: a flat export cannot
 *  zip-slip, and batch inputs rarely share meaningful folders. */
export function safeEntryName(raw: string, fallback = 'file'): string {
  const base = raw.replace(/\\/g, '/').split('/').filter(Boolean).pop() ?? '';
  const cleaned = safeComponent(base.replace(/^[a-zA-Z]:/, ''));
  return cleaned === '' || cleaned === '.' ? fallback : cleaned;
}

/** Claim a unique name in `used` (case-insensitive), suffixing
 *  " (2)", " (3)", ... before the extension on collision. */
export function uniqueEntryName(name: string, used: Set<string>): string {
  if (!used.has(name.toLowerCase())) {
    used.add(name.toLowerCase());
    return name;
  }
  const dot = name.lastIndexOf('.');
  const stem = dot > 0 ? name.slice(0, dot) : name;
  const ext = dot > 0 ? name.slice(dot) : '';
  for (let n = 2; ; n++) {
    const candidate = `${stem} (${n})${ext}`;
    if (!used.has(candidate.toLowerCase())) {
      used.add(candidate.toLowerCase());
      return candidate;
    }
  }
}

function dosDateTime(d: Date): { time: number; date: number } {
  const year = Math.min(2107, Math.max(1980, d.getFullYear()));
  return {
    time: (d.getHours() << 11) | (d.getMinutes() << 5) | (d.getSeconds() >> 1),
    date: ((year - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate(),
  };
}

/** Store-only ZIP archive. Throws RangeError past classic-ZIP limits
 *  (no ZIP64); callers turn that into a structured error. */
export function makeZip(entries: ZipEntry[], when = new Date()): Uint8Array {
  if (entries.length > MAX_ENTRIES) {
    throw new RangeError(`too many entries for a classic zip (${entries.length})`);
  }
  const encoder = new TextEncoder();
  const { time, date } = dosDateTime(when);
  const local: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  let offset = 0;
  for (const entry of entries) {
    const nameBytes = encoder.encode(entry.name);
    if (nameBytes.byteLength > MAX_NAME_BYTES) {
      throw new RangeError(`zip entry name too long: ${entry.name.slice(0, 64)}…`);
    }
    if (entry.data.byteLength > 0xffffffff || offset > 0xffffffff) {
      throw new RangeError('file too large for a classic zip (no ZIP64)');
    }
    const crc = crc32(entry.data);
    const head = new Uint8Array(30 + nameBytes.byteLength);
    const dv = new DataView(head.buffer);
    dv.setUint32(0, 0x04034b50, true);      // local file header
    dv.setUint16(4, 20, true);              // version needed
    dv.setUint16(6, 0x0800, true);          // UTF-8 filename flag
    dv.setUint16(8, 0, true);               // method: store
    dv.setUint16(10, time, true);
    dv.setUint16(12, date, true);
    dv.setUint32(14, crc, true);
    dv.setUint32(18, entry.data.byteLength, true);
    dv.setUint32(22, entry.data.byteLength, true);
    dv.setUint16(26, nameBytes.byteLength, true);
    head.set(nameBytes, 30);
    local.push(head, entry.data);

    const cen = new Uint8Array(46 + nameBytes.byteLength);
    const cv = new DataView(cen.buffer);
    cv.setUint32(0, 0x02014b50, true);      // central directory
    cv.setUint16(4, 20, true);              // version made by
    cv.setUint16(6, 20, true);              // version needed
    cv.setUint16(8, 0x0800, true);
    cv.setUint16(10, 0, true);
    cv.setUint16(12, time, true);
    cv.setUint16(14, date, true);
    cv.setUint32(16, crc, true);
    cv.setUint32(20, entry.data.byteLength, true);
    cv.setUint32(24, entry.data.byteLength, true);
    cv.setUint16(28, nameBytes.byteLength, true);
    cv.setUint32(42, offset, true);         // local header offset
    cen.set(nameBytes, 46);
    central.push(cen);
    offset += head.byteLength + entry.data.byteLength;
  }
  const centralSize = central.reduce((a, c) => a + c.byteLength, 0);
  const end = new Uint8Array(22);
  const ev = new DataView(end.buffer);
  ev.setUint32(0, 0x06054b50, true);        // end of central directory
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);
  const out = new Uint8Array(offset + centralSize + end.byteLength);
  let o = 0;
  for (const part of [...local, ...central, end]) {
    out.set(part, o);
    o += part.byteLength;
  }
  return out;
}

export interface BatchZipOptions {
  /** Include metaxray-report.json + .html (default true). The report
   *  contains original metadata values — same warning as the JSON
   *  receipt export; it is for the owner, not for posting. */
  includeReport?: boolean;
  when?: Date;
}

/** Zip a finished batch: scrubbed files (safe, de-duplicated names,
 *  extension from the actual format) + report + a failures list so a
 *  file that did not scrub is never silently missing. */
export function buildBatchZip(result: BatchResult,
                              opts: BatchZipOptions = {}): Result<Uint8Array> {
  const used = new Set<string>();
  const entries: ZipEntry[] = [];
  const failures: string[] = [];
  for (const item of result.items) {
    if (item.ok && item.output && item.report) {
      const ext = formatExtension(item.report.format);
      const base = safeEntryName(item.name).replace(/\.[^.]*$/, '') || 'sanitized';
      const name = uniqueEntryName(`${base}.sanitized.${ext}`, used);
      entries.push({ name, data: item.output });
    } else {
      failures.push(`${item.name}\t${item.error?.code ?? 'FAILED'}\t`
        + `${item.error?.message ?? 'no output produced'}`);
    }
  }
  if (entries.length === 0 && failures.length === 0) {
    return err('MALFORMED', 'nothing to export: batch is empty');
  }
  const encoder = new TextEncoder();
  if (failures.length > 0) {
    entries.push({
      name: uniqueEntryName('metaxray-failures.txt', used),
      data: encoder.encode(
        'These files did NOT scrub and are not in this zip:\n\n'
        + failures.join('\n') + '\n'),
    });
  }
  if (opts.includeReport ?? true) {
    const receipt = {
      summary: result.summary,
      items: result.items.map(({ output: _o, report, verify, ...rest }) => ({
        ...rest,
        report: report
          ? { ...report, structural_segments: undefined, tags: undefined }
          : report,
        verify: verify ? { ...verify, output_report: undefined } : verify,
      })),
    };
    entries.push({
      name: uniqueEntryName('metaxray-report.json', used),
      data: encoder.encode(JSON.stringify(receipt, null, 2)),
    });
    entries.push({
      name: uniqueEntryName('metaxray-report.html', used),
      data: encoder.encode(renderBatchHtmlReport(result)),
    });
  }
  try {
    return ok(makeZip(entries, opts.when));
  } catch (e) {
    return err('TOO_LARGE', e instanceof Error ? e.message : String(e));
  }
}
