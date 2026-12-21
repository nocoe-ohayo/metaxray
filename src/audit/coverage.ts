import type { ByteCoverage, ByteRange, Finding, Segment } from '../types.js';

// Byte-coverage accounting. Each format parser enumerates the ranges it
// can explain (segments/chunks/boxes/item extents) with a class and a
// priority; whatever no range covers is unaccounted. Priority resolves
// nesting: an EXIF sub-chunk inside an ANMF frame, or a metadata item
// extent inside mdat, outranks the container range around it. Within
// one priority, metadata wins over trailing over image over structural,
// so overlapping claims never launder a carrier into "image data".
//
// Accounted is not the same as proven benign: entropy-coded scan data,
// quantization tables, codec config records and the like are accounted
// as image/structural wholesale, because their interiors are the
// picture. Coverage closes the gaps *between* known structures; it
// does not (and cannot) prove the structures themselves carry nothing.

export type CoverageClass = 'image' | 'structural' | 'metadata' | 'trailing';
export interface CoverageInterval {
  offset: number; length: number; classification: CoverageClass;
  /** Higher wins where ranges overlap. Default 0. */
  priority?: number;
}

const CLASS_ORDER: CoverageClass[] = ['metadata', 'trailing', 'image', 'structural'];
const MAX_REPORTED_RANGES = 64;

export function segmentIntervals(segments: Segment[]): CoverageInterval[] {
  return segments.map((s) => ({
    offset: s.offset, length: s.length, classification: s.classification,
    // ANMF sub-chunks sit inside the ANMF segment; they are the
    // more specific claim on those bytes.
    ...(s.kind.startsWith('ANMF/') ? { priority: 1 } : {}),
  }));
}

function countNonZero(b: Uint8Array, start: number, end: number): number {
  // Word-at-a-time: an unaccounted range can be most of a 50 MiB file.
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let n = 0;
  let i = start;
  for (; i + 4 <= end; i += 4) {
    const w = dv.getUint32(i, true);
    if (w !== 0) {
      n += (w & 0xff) !== 0 ? 1 : 0;
      n += (w & 0xff00) !== 0 ? 1 : 0;
      n += (w & 0xff0000) !== 0 ? 1 : 0;
      n += (w & 0xff000000) !== 0 ? 1 : 0;
    }
  }
  for (; i < end; i++) if (b[i] !== 0) n++;
  return n;
}

export function computeCoverage(
  b: Uint8Array, intervals: CoverageInterval[], maxRanges = MAX_REPORTED_RANGES,
): ByteCoverage {
  const total = b.byteLength;
  interface Event { at: number; priority: number; cls: CoverageClass; delta: number }
  const events: Event[] = [];
  let maxPriority = 0;
  for (const iv of intervals) {
    // A NaN offset/length (unknown TIFF type feeding readNums) used
    // to wedge the sweep below forever: NaN comparisons are all
    // false, so the event cursor never advanced.
    if (!Number.isFinite(iv.offset) || !Number.isFinite(iv.length)) continue;
    const start = Math.max(0, iv.offset);
    const end = Math.min(total, iv.offset + iv.length);
    if (end <= start) continue;
    const priority = iv.priority ?? 0;
    if (priority > maxPriority) maxPriority = priority;
    events.push({ at: start, priority, cls: iv.classification, delta: 1 });
    events.push({ at: end, priority, cls: iv.classification, delta: -1 });
  }
  events.sort((a, c) => a.at - c.at);
  // Active claim counts per priority level, per class.
  const active: Array<Record<CoverageClass, number>> = Array.from(
    { length: maxPriority + 1 },
    () => ({ image: 0, structural: 0, metadata: 0, trailing: 0 }));
  const totals: Record<CoverageClass, number> =
    { image: 0, structural: 0, metadata: 0, trailing: 0 };
  const ranges: ByteRange[] = [];
  let rangeCount = 0;
  let unaccounted = 0;
  let unaccountedNonZero = 0;
  let cursor = 0;
  let e = 0;
  const winner = (): CoverageClass | null => {
    for (let p = maxPriority; p >= 0; p--) {
      for (const cls of CLASS_ORDER) {
        if (active[p]![cls] > 0) return cls;
      }
    }
    return null;
  };
  const span = (from: number, to: number): void => {
    if (to <= from) return;
    const cls = winner();
    if (cls) { totals[cls] += to - from; return; }
    unaccounted += to - from;
    unaccountedNonZero += countNonZero(b, from, to);
    const last = ranges[ranges.length - 1];
    if (last && last.offset + last.length === from) {
      last.length += to - from;
    } else {
      rangeCount++;
      if (ranges.length < maxRanges) {
        ranges.push({ offset: from, length: to - from });
      }
    }
  };
  while (e < events.length) {
    const at = events[e]!.at;
    span(cursor, at);
    cursor = at;
    while (e < events.length && events[e]!.at === at) {
      const ev = events[e]!;
      active[ev.priority]![ev.cls] += ev.delta;
      e++;
    }
  }
  span(cursor, total);
  return {
    total_bytes: total,
    image_bytes: totals.image,
    structural_bytes: totals.structural,
    metadata_bytes: totals.metadata,
    trailing_bytes: totals.trailing,
    unaccounted_bytes: unaccounted,
    unaccounted_nonzero_bytes: unaccountedNonZero,
    unaccounted_pct: total > 0 ? (unaccounted / total) * 100 : 0,
    unaccounted_ranges: ranges,
    unaccounted_range_count: rangeCount,
  };
}

/** The finding for nonzero unaccounted bytes, or null when there are
 *  none (zero-filled gaps score nothing: scrub already emptied them). */
export function unaccountedFinding(coverage: ByteCoverage): Finding | null {
  if (coverage.unaccounted_nonzero_bytes === 0) return null;
  const first = coverage.unaccounted_ranges[0];
  return {
    ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
    offset: first?.offset ?? 0, length: coverage.unaccounted_bytes,
    key: 'UnaccountedBytes',
    preview: `${coverage.unaccounted_nonzero_bytes} nonzero byte(s) in `
      + `${coverage.unaccounted_range_count} range(s) no structure explains `
      + `(${coverage.unaccounted_bytes} unaccounted of ${coverage.total_bytes} bytes, `
      + `${coverage.unaccounted_pct.toFixed(2)}%)`,
    remediation: 'Scrub: Mode A zeroes/truncates unaccounted bytes; Mode B re-encodes',
  };
}
