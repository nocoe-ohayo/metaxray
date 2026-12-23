import type { Finding, RuleId, Severity, Tag } from '../types.js';
import { previewText, MAX_FINDINGS } from '../types.js';

const RULES: Array<{ re: RegExp; ruleId: RuleId; severity: Severity; remediation: string }> = [
  // Provenance first: a C2PA manifest / AI parameter block is evidence
  // about origin, not a location leak. MEDIUM so it is impossible to
  // miss, and the remediation is a choice, not an order — Mode A keeps
  // dedicated provenance carriers unless the user opts to strip them.
  { re: /^C2PAManifest$/, ruleId: 'META-C2PA-011', severity: 'MEDIUM', remediation: 'Your choice: keep Content Credentials (default) or strip provenance to remove them' },
  { re: /^AIGenerationParams$/, ruleId: 'META-AI-012', severity: 'MEDIUM', remediation: 'Your choice: keep AI generation info (default) or strip provenance to remove prompt/parameters' },
  // GPS tags never reach this table: classifyTags folds every GPS field
  // (EXIF GPS IFD, XMP GPS, GPS text/©xyz) into ONE aggregated finding
  // whose severity depends on whether real coordinates are present.
  { re: /(XxeDoctype|EntityDeclaration)/i, ruleId: 'META-TEXT-009', severity: 'HIGH', remediation: 'Scrub removes the DOCTYPE; never open it in a parser that resolves external entities' },
  { re: /(SerialNumber|ImageUniqueID|UniqueFileID|Artist|Author|Composer|Copyright|Owner|Company|RevisionId|UUID|TrackUID|ISRC|DocumentID|AnnotID|CameraPosition)/i, ruleId: 'META-ID-002', severity: 'HIGH', remediation: 'Strip EXIF/XMP (either mode)' },
  { re: /(DateTime|CreateDate|ModifyDate|ModDate|OffsetTime|Creation|tIME|DateUTC|SmpteOffset)/i, ruleId: 'META-TIME-003', severity: 'MEDIUM', remediation: 'Strip metadata segments' },
  { re: /(Make|Model|Software|Lens|MakerNote|Firmware|VP8X-EXIF-flag|MuxingApp|WritingApp|^Creator$|^Producer$)/i, ruleId: 'META-DEV-004', severity: 'MEDIUM', remediation: 'Strip EXIF (either mode)' },
  { re: /(XMP|CreatorTool|DocumentID|InstanceID|History|XMLPacket|IPTC|PhotoshopIRB)/i, ruleId: 'META-XMP-005', severity: 'MEDIUM', remediation: 'Drop XMP packet/chunk' },
  { re: /Thumbnail/i, ruleId: 'META-THUMB-006', severity: 'MEDIUM', remediation: 'Strip embedded thumbnail' },
  { re: /(ICC|iCCP)/i, ruleId: 'META-ICC-007', severity: 'LOW', remediation: 'Drop ICC profile (may shift colors)' },
  // pHYs is just DPI, but Mode A deletes it, so report it (LOW) too.
  // Density/resolution is just DPI (PNG pHYs, TIFF X/YResolution), but
  // Mode A deletes it, so report it (LOW) too.
  { re: /^(pHYs|JFIFDensity|XResolution|YResolution|ResolutionUnit|SvgDoctype|Gamma|PixelAspectRatio|ColorCorrectionTable|ImageOrigin|SequenceNumber)$/i, ruleId: 'META-TEXT-009', severity: 'LOW', remediation: 'Strip density/resolution metadata' },
  // Empty ID3 tag shell: no fields leaked, but scrub cuts it, so report it.
  { re: /^(ID3v1Tag|ID3v2Tag|Tags|Attachments|Chapters|FrameIndex)$/, ruleId: 'META-TEXT-009', severity: 'LOW', remediation: 'Strip the empty metadata carrier' },
  // CRC 对不上 = 内容不可信，不能当干净文件放行
  { re: /^CrcMismatch/, ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH', remediation: 'Scrub rewrites chunk CRCs; verify image decodes' },
  { re: /(JavaScript|ScriptCommand|EmbeddedFile|JpegReconstruction|IncrementalUpdate|FormValue|Signature|Encrypted)/i, ruleId: 'META-TEXT-009', severity: 'HIGH', remediation: 'Scrub drops attachments/scripts/form values and old revisions; encrypted/signed files are audit-only' },
  // Free text is where people paste addresses, names and serials by hand.
  { re: /(Comment|Description|Title|Caption|Headline|Keywords|Subject|AnnotationText|PdfComment|PieceInfo|FormTooltip|Trapped|Info:|AncillaryChunk|UnknownChunk|UnknownBox|UnknownMarker|AppSegment|FreeBox|KeysBox|IlstBox|MimeItem|ItemName|ContentType|AggregatedTags|DuplicateChunk|ReservedBytes|NonZeroPad|PlainText|ApplicationExtension|UnknownExtension|UnknownTiffTag|DuplicateTiffTag|HostComputer|DocumentName|PageName|HandlerName|QuickTimeKey|SvgMetadata|EditorAttribute|SvgProcessingInstruction|UnknownFrame|PrivateFrame|UserText|JunkBytes|Lyrics|Album|Genre|ApeTag|Popularimeter|EmbeddedObject|UnknownElement|TrackName|ChapterName|LayerName|FileName|Filename|CodecName|InstrumentName|MarkerName|CuePoint|ProgramName|DeviceName)/i,
    ruleId: 'META-TEXT-009', severity: 'MEDIUM', remediation: 'Strip free-text / unknown metadata carriers' },
];

// Structural tags describing the container itself, not user data. They
// survive Mode A by design (ftyp brand, irot, dimensions), so flagging
// them would make a clean 0-score re-audit impossible.
const BENIGN_KEYS = new Set([
  'Brand', 'Rotation', 'Orientation', 'ImageWidth', 'ImageLength',
  'Duration', 'Bitrate', 'PageCount',
  'ExifIFD', 'InteropIFD', 'SubIFDs',
]);

/** Per rule+key, keep this many individual findings; the rest aggregate
 *  into one summary finding. A COM-chunk flood must not become a
 *  262k-row report (score already saturates at 100 long before). */
const MAX_PER_KEY = 16;

// ---- GPS aggregation -------------------------------------------------------
// A GPS IFD used to spray one HIGH per field (pointer, refs, DMS,
// decimal = 7 HIGHs for one location), and an empty/zeroed GPS IFD
// scored HIGH despite leaking no position at all. All GPS fields now
// fold into a single META-GPS-001 finding:
//   HIGH   real (non-zero) coordinates, or a coordinate claim that
//          cannot be parsed and so cannot be proven empty;
//   MEDIUM no coordinates, but other GPS payload (altitude, GPS
//          timestamp/date, direction, unknown GPS fields with data);
//   LOW    GPS structure only: pointer/version/refs and empty or
//          exactly-zero (0, 0) coordinates.

const isGpsTag = (key: string): boolean => /^GPS/i.test(key) || /^XMPGPS/i.test(key);

interface CoordPair { lat: number | undefined; lon: number | undefined; source: string }

const num = (s: string): number | null => {
  const v = Number(s);
  return s.trim() !== '' && Number.isFinite(v) ? v : null;
};

/** EXIF DMS value "37,46,30" (or a lone decimal) + hemisphere ref. */
function dmsToDecimal(value: string, ref: string | undefined): number | null {
  const parts = value.split(',').map((p) => num(p));
  if (parts.length === 0 || parts.length > 3 || parts.some((p) => p === null)) return null;
  let dec = Math.abs(parts[0]!) + (parts[1] ?? 0) / 60 + (parts[2] ?? 0) / 3600;
  const r = ref?.trim().toUpperCase();
  if (r === 'S' || r === 'W' || parts[0]! < 0) dec = -dec;
  return dec;
}

/** "37.775, -122.419" text or ISO 6709 "+37.7750-122.4190/" (©xyz). */
function parsePositionText(value: string): CoordPair | null {
  const nums = value.match(/[+-]?\d+(?:\.\d+)?/g)?.map(Number) ?? [];
  if (nums.length < 2 || nums.some((n) => !Number.isFinite(n))) return null;
  const [lat, lon] = nums as [number, number];
  if (Math.abs(lat) > 90 || Math.abs(lon) > 180) return null;
  return { lat, lon, source: 'GPSPosition' };
}

function gpsFinding(tags: Tag[]): Finding {
  const byKey = (key: string): Tag[] => tags.filter((t) => t.key === key);
  const pairs: CoordPair[] = [];
  // Coordinate claims we could not parse: not proven empty, so HIGH.
  let unparseable = false;

  // EXIF: decimal convenience tags are derived from the *first* DMS
  // pair only. Parse the DMS fields too, always: a duplicate/second
  // GPS IFD with real coordinates behind a first 0,0 pair used to
  // audit LOW because the decimal pair short-circuited the rest.
  const decLats = byKey('GPSLatitudeDecimal');
  const decLons = byKey('GPSLongitudeDecimal');
  for (let i = 0; i < Math.max(decLats.length, decLons.length); i++) {
    pairs.push({
      lat: decLats[i] ? num(decLats[i]!.value) ?? undefined : undefined,
      lon: decLons[i] ? num(decLons[i]!.value) ?? undefined : undefined,
      source: decLats[i]?.source ?? decLons[i]?.source ?? 'EXIF',
    });
  }
  const latRefs = byKey('GPSLatitudeRef');
  const lonRefs = byKey('GPSLongitudeRef');
  const dmsLats = byKey('GPSLatitude').map((t, i) => {
    const v = t.value.trim() === '' ? null
      : dmsToDecimal(t.value, (latRefs[i] ?? latRefs[0])?.value);
    if (v === null && t.value.trim() !== '') unparseable = true;
    return v;
  });
  const dmsLons = byKey('GPSLongitude').map((t, i) => {
    const v = t.value.trim() === '' ? null
      : dmsToDecimal(t.value, (lonRefs[i] ?? lonRefs[0])?.value);
    if (v === null && t.value.trim() !== '') unparseable = true;
    return v;
  });
  for (let i = 0; i < Math.max(dmsLats.length, dmsLons.length); i++) {
    pairs.push({ lat: dmsLats[i] ?? undefined, lon: dmsLons[i] ?? undefined, source: 'EXIF' });
  }
  // XMP: extractor values are "decimal (raw)"; a bare raw value means
  // the packet's coordinate did not parse.
  const xmpLats = byKey('XMPGPSLatitude').map((t) => num(t.value.split(' ')[0]!));
  const xmpLons = byKey('XMPGPSLongitude').map((t) => num(t.value.split(' ')[0]!));
  if ([...xmpLats, ...xmpLons].some((v) => v === null)) unparseable = true;
  for (let i = 0; i < Math.max(xmpLats.length, xmpLons.length); i++) {
    pairs.push({ lat: xmpLats[i] ?? undefined, lon: xmpLons[i] ?? undefined, source: 'XMP' });
  }
  // Destination coordinates leak a place too.
  const destLats = byKey('GPSDestLatitude');
  const destLons = byKey('GPSDestLongitude');
  const destLatRefs = byKey('GPSDestLatitudeRef');
  const destLonRefs = byKey('GPSDestLongitudeRef');
  for (let i = 0; i < Math.max(destLats.length, destLons.length); i++) {
    const destLat = destLats[i]; const destLon = destLons[i];
    const lat = destLat && destLat.value.trim() !== ''
      ? dmsToDecimal(destLat.value, (destLatRefs[i] ?? destLatRefs[0])?.value) : null;
    const lon = destLon && destLon.value.trim() !== ''
      ? dmsToDecimal(destLon.value, (destLonRefs[i] ?? destLonRefs[0])?.value) : null;
    if ((destLat && destLat.value.trim() !== '' && lat === null)
        || (destLon && destLon.value.trim() !== '' && lon === null)) unparseable = true;
    pairs.push({ lat: lat ?? undefined, lon: lon ?? undefined, source: 'EXIF dest' });
  }
  // Free-text position carriers (PNG GPSPosition, HEIC ©xyz).
  for (const t of byKey('GPSPosition')) {
    if (t.value.replace(/[.\s]/g, '') === '') continue;
    const p = parsePositionText(t.value);
    if (p) pairs.push(p);
    else unparseable = true;
  }

  // A pair leaks a position unless every present component is zero:
  // (0, 0) is the empty/null-island placeholder, but (37.7, 0) is a
  // real point on the prime meridian. A lone non-zero component is a
  // partial leak and still HIGH.
  const real = pairs.filter((p) =>
    (p.lat !== undefined && p.lat !== 0) || (p.lon !== undefined && p.lon !== 0));
  const hasZeroPair = pairs.some((p) => p.lat !== undefined || p.lon !== undefined);

  // Non-coordinate GPS payload: altitude, timestamps, direction, and
  // any unknown GPS field carrying data. Pointer/version/refs and the
  // coordinate fields themselves are structure, not payload.
  const STRUCTURAL = new Set([
    'GPSIFD', 'GPSVersionID', 'GPSStatus', 'GPSMeasureMode', 'GPSMapDatum',
    'GPSDifferential', 'GPSLatitude', 'GPSLongitude',
    'GPSLatitudeDecimal', 'GPSLongitudeDecimal', 'GPSDestLatitude',
    'GPSDestLongitude', 'XMPGPSLatitude', 'XMPGPSLongitude', 'GPSPosition',
  ]);
  const isEmptyValue = (t: Tag): boolean => {
    const v = t.value.trim();
    if (v === '' || /^[0.,\s]+$/.test(v)) return true;
    // Altitude values may carry the raw form: "0 (0/1)".
    return /Altitude$/.test(t.key) && num(v.split(' ')[0]!) === 0;
  };
  const payload = tags.filter((t) => !STRUCTURAL.has(t.key)
    && !/Ref$/.test(t.key) && !isEmptyValue(t));

  const fields = `${tags.length} GPS field${tags.length === 1 ? '' : 's'} aggregated`;
  let severity: Severity;
  let preview: string;
  if (real.length > 0 || unparseable) {
    severity = 'HIGH';
    const shown: string[] = [];
    for (const p of real) {
      const text = `${p.lat === undefined ? '?' : p.lat.toFixed(6)}, `
        + `${p.lon === undefined ? '?' : p.lon.toFixed(6)} (${p.source})`;
      if (!shown.includes(text)) shown.push(text);
    }
    if (unparseable) shown.push('unparseable GPS coordinate value');
    preview = `${shown.slice(0, 3).join('; ')}`
      + `${shown.length > 3 ? `; +${shown.length - 3} more` : ''} · ${fields}`;
  } else if (payload.length > 0) {
    severity = 'MEDIUM';
    const shown = payload.slice(0, 3)
      .map((t) => `${t.key}=${previewText(t.value, 32)}`).join('; ');
    preview = `no coordinates; ${shown}${payload.length > 3 ? `; +${payload.length - 3} more` : ''} · ${fields}`;
  } else {
    severity = 'LOW';
    preview = hasZeroPair
      ? `GPS coordinates empty/zero (no position leaked) · ${fields}`
      : `GPS structure present, no coordinates · ${fields}`;
  }
  return {
    ruleId: 'META-GPS-001', severity,
    offset: Math.min(...tags.map((t) => t.offset)),
    length: tags.reduce((a, t) => a + t.length, 0),
    key: 'GPSCoordinates', preview,
    remediation: 'Strip GPS metadata (EXIF/XMP, either mode)',
  };
}

export function classifyTags(tags: Tag[]): Finding[] {
  const out: Finding[] = [];
  const counts = new Map<string, number>();
  const aggregated = new Map<string, Finding & { extra: number }>();
  const gpsTags = tags.filter((t) => isGpsTag(t.key));
  let gpsInserted = false;
  for (const t of tags) {
    if (isGpsTag(t.key)) {
      // One aggregated GPS finding, at the first GPS field's position.
      if (!gpsInserted) { out.push(gpsFinding(gpsTags)); gpsInserted = true; }
      continue;
    }
    const r = RULES.find((x) => x.re.test(t.key));
    let f: Finding;
    if (r) {
      f = { ruleId: r.ruleId, severity: r.severity, offset: t.offset, length: t.length, key: t.key, preview: previewText(t.value), remediation: r.remediation };
    } else if (!BENIGN_KEYS.has(t.key)) {
      f = { ruleId: 'META-TEXT-009', severity: 'MEDIUM', offset: t.offset, length: t.length, key: t.key, preview: previewText(t.value), remediation: 'Strip unclassified metadata tag' };
    } else {
      continue;
    }
    const group = `${f.ruleId}:${f.key}:${f.severity}`;
    const n = (counts.get(group) ?? 0) + 1;
    counts.set(group, n);
    if (n <= MAX_PER_KEY) {
      out.push(f);
    } else {
      const agg = aggregated.get(group);
      if (agg) { agg.extra++; agg.length += f.length; }
      else aggregated.set(group, { ...f, extra: 1 });
    }
  }
  for (const agg of aggregated.values()) {
    const { extra, ...f } = agg;
    out.push({ ...f, preview: `+${extra} more ${f.key} findings aggregated` });
  }
  if (out.length <= MAX_FINDINGS) return out;
  const rank: Record<Severity, number> = { HIGH: 0, MEDIUM: 1, LOW: 2 };
  const sorted = [...out].sort((a, b) => rank[a.severity] - rank[b.severity]);
  const kept = sorted.slice(0, MAX_FINDINGS - 3);
  const tail = new Map<Severity, number>();
  for (const f of sorted.slice(MAX_FINDINGS - 3)) {
    tail.set(f.severity, (tail.get(f.severity) ?? 0) + 1);
  }
  for (const [severity, n] of tail) {
    kept.push({ ruleId: 'META-TEXT-009', severity, offset: 0, length: 0,
      key: 'AggregatedFindings', preview: `+${n} more ${severity} findings aggregated`,
      remediation: 'Strip metadata segments' });
  }
  return kept;
}
const WEIGHTS: Record<Severity, number> = { HIGH: 35, MEDIUM: 15, LOW: 5 };
export function residualScore(findings: Finding[]): number {
  let score = 0;
  for (const f of findings) {
    score += WEIGHTS[f.severity];
    if (score >= 100) return 100;
  }
  return score;
}
