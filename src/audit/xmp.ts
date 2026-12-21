import type { Tag } from '../types.js';
import { LATIN1 } from '../types.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
} from './provenance.js';

// XMP packet scanner for the fields whose severity must not hide inside
// the generic "XMP packet" MEDIUM finding: GPS coordinates are a HIGH
// location leak exactly like EXIF GPS, an owner name is a HIGH
// identity leak, and C2PA / AI-generation provenance (digitalSourceType,
// claim generator, AI CreatorTool) gets its own see-and-decide finding.
// The packet tag itself is still emitted by callers
// (META-XMP-005); these extracted tags ride alongside it and the
// classifier folds the GPS ones into the single aggregated GPS finding.
//
// Deliberately not a general XML parser: XMP GPS/owner properties are
// simple attribute or element values, and a bounded regex scan over the
// raw bytes cannot be made to allocate or recurse by hostile markup.

/** Scan at most this much of a packet; real XMP is far smaller, and a
 *  GPS property past the cap still leaves the packet itself reported. */
const MAX_SCAN_BYTES = 2 * 1024 * 1024;
/** Cap extracted tags per packet (repeated history entries etc.). */
const MAX_EXTRACTED = 16;

/** All values of an XMP property, attribute or element form, any prefix. */
function propertyValues(xml: string, name: string): string[] {
  const out: string[] = [];
  const attr = new RegExp(`${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, 'g');
  for (const m of xml.matchAll(attr)) out.push((m[1] ?? m[2] ?? '').trim());
  const elem = new RegExp(`<[^>]*:?${name}(?:\\s[^>]*)?>([^<]+)</`, 'g');
  for (const m of xml.matchAll(elem)) out.push(m[1]!.trim());
  // CDATA form: <exif:GPSLatitude><![CDATA[37,46.500N]]></...> —
  // the plain element regex stops at the '<' of the CDATA opener,
  // so the coordinate used to hide inside the generic XMP finding.
  const cdata = new RegExp(
    `<[^>]*:?${name}(?:\\s[^>]*)?>\\s*<!\\[CDATA\\[([^\\]]*)\\]\\]>`, 'g');
  for (const m of xml.matchAll(cdata)) out.push(m[1]!.trim());
  return out;
}

/**
 * XMP GPSCoordinate: "DDD,MM.mmmH" (degrees, decimal minutes,
 * hemisphere), e.g. 37,46.500N / 122,25.167W. Some writers emit plain
 * decimal degrees with or without the hemisphere letter, or DMS.
 * Returns decimal degrees, or null when unparseable/out of range.
 */
export function parseXmpCoordinate(raw: string, kind: 'lat' | 'lon'): number | null {
  const m = /^([+-]?\d+(?:\.\d+)?)(?:\s*,\s*(\d+(?:\.\d+)?))?(?:\s*,\s*(\d+(?:\.\d+)?))?\s*([NSEW])?$/i
    .exec(raw.trim());
  if (!m) return null;
  let dec = Math.abs(Number(m[1]));
  if (m[2] !== undefined) dec += Number(m[2]) / 60;
  if (m[3] !== undefined) dec += Number(m[3]) / 3600;
  const hemi = m[4]?.toUpperCase();
  if (hemi === 'S' || hemi === 'W') dec = -dec;
  else if (!hemi && Number(m[1]) < 0) dec = -dec;
  if (!Number.isFinite(dec) || Math.abs(dec) > (kind === 'lat' ? 90 : 180)) return null;
  return dec;
}

/** XMP GPSAltitude is an EXIF rational string "num/den" (or a decimal). */
function parseXmpAltitude(raw: string): number | null {
  const m = /^([+-]?\d+(?:\.\d+)?)(?:\s*\/\s*(\d+(?:\.\d+)?))?$/.exec(raw.trim());
  if (!m) return null;
  const den = m[2] === undefined ? 1 : Number(m[2]);
  if (den === 0) return null;
  const v = Number(m[1]) / den;
  return Number.isFinite(v) ? v : null;
}

/**
 * Extract GPS/owner tags from an XMP packet's raw bytes. `offset` and
 * `length` describe the carrier (segment/chunk/item/box) for reporting.
 * Coordinate tag values are "decimal (raw)" so both the human-readable
 * coordinate and the packet's own spelling survive into the report;
 * an unparseable coordinate keeps its raw value (the classifier treats
 * an unreadable coordinate claim as a leak, not as empty).
 */
// XMP may be UTF-16 (the spec allows it; some writers emit it).
// Latin-1 decoding that turns every keyword into N\0P\0S\0... and
// the GPS regex never fires, so detect BOM / NUL pattern first.
function decodePacket(data: Uint8Array): string {
  const head = data.subarray(0, Math.min(data.byteLength, 256));
  let encoding: string | null = null;
  if (head[0] === 0xff && head[1] === 0xfe) encoding = 'utf-16le';
  else if (head[0] === 0xfe && head[1] === 0xff) encoding = 'utf-16be';
  else if (head.byteLength >= 16) {
    let oddNul = 0; let evenNul = 0;
    for (let i = 0; i < head.byteLength; i++) {
      if (head[i] === 0) { if (i % 2) oddNul++; else evenNul++; }
    }
    if (oddNul > head.byteLength / 4 && evenNul === 0) encoding = 'utf-16le';
    else if (evenNul > head.byteLength / 4 && oddNul === 0) encoding = 'utf-16be';
  }
  if (encoding) {
    return new TextDecoder(encoding).decode(data.subarray(0, MAX_SCAN_BYTES));
  }
  return LATIN1.decode(data.subarray(0, MAX_SCAN_BYTES));
}

export function xmpTags(data: Uint8Array, offset: number, length: number): Tag[] {
  const xml = decodePacket(data);
  if (!/GPS|OwnerName|c2pa|digitalSourceType|claim_generator|CreatorTool/i.test(xml)) return [];
  const tags: Tag[] = [];
  const seen = new Set<string>();
  const push = (key: string, value: string): void => {
    const dedupe = `${key}:${value}`;
    if (seen.has(dedupe) || tags.length >= MAX_EXTRACTED) return;
    seen.add(dedupe);
    tags.push({ key, value, offset, length });
  };
  const coord = (name: string, key: string, kind: 'lat' | 'lon'): void => {
    for (const raw of propertyValues(xml, name)) {
      if (!raw) continue;
      const dec = parseXmpCoordinate(raw, kind);
      push(key, dec === null ? raw : `${dec.toFixed(6)} (${raw})`);
    }
  };
  coord('GPSLatitude', 'XMPGPSLatitude', 'lat');
  coord('GPSLongitude', 'XMPGPSLongitude', 'lon');
  for (const raw of propertyValues(xml, 'GPSAltitude')) {
    if (!raw) continue;
    const alt = parseXmpAltitude(raw);
    push('XMPGPSAltitude', alt === null ? raw : `${alt} (${raw})`);
  }
  for (const raw of propertyValues(xml, 'OwnerName')) {
    if (raw) push('CameraOwnerName', raw);
  }
  // Provenance riding in the packet. Note the packet is not a
  // dedicated provenance carrier: scrubbing XMP removes these with it
  // (keeping the packet would keep any GPS in it too), which the
  // summary/UI state plainly. Dedicated C2PA boxes are kept by default.
  for (const hit of scanProvenance(data)) {
    push(provenanceTagKey(hit), provenanceTagValue(hit));
  }
  for (const raw of propertyValues(xml, 'CreatorTool')) {
    if (!raw) continue;
    for (const hit of scanProvenance(new TextEncoder().encode(raw), { key: 'CreatorTool' })) {
      push(provenanceTagKey(hit), provenanceTagValue(hit));
    }
  }
  return tags;
}
