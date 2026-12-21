import type { Finding, RuleId, Severity, Tag } from '../types.js';
import { previewText, MAX_FINDINGS } from '../types.js';

const RULES: Array<{ re: RegExp; ruleId: RuleId; severity: Severity; remediation: string }> = [
  { re: /^GPS/i, ruleId: 'META-GPS-001', severity: 'HIGH', remediation: 'Strip EXIF (either mode)' },
  { re: /(SerialNumber|ImageUniqueID|Artist|Copyright|Owner)/i, ruleId: 'META-ID-002', severity: 'HIGH', remediation: 'Strip EXIF/XMP (either mode)' },
  { re: /(DateTime|CreateDate|ModifyDate|OffsetTime|Creation|tIME)/i, ruleId: 'META-TIME-003', severity: 'MEDIUM', remediation: 'Strip metadata segments' },
  { re: /(Make|Model|Software|Lens|MakerNote|Firmware|VP8X-EXIF-flag)/i, ruleId: 'META-DEV-004', severity: 'MEDIUM', remediation: 'Strip EXIF (either mode)' },
  { re: /(XMP|CreatorTool|DocumentID|InstanceID|History|XMLPacket|IPTC|PhotoshopIRB)/i, ruleId: 'META-XMP-005', severity: 'MEDIUM', remediation: 'Drop XMP packet/chunk' },
  { re: /Thumbnail/i, ruleId: 'META-THUMB-006', severity: 'MEDIUM', remediation: 'Strip embedded thumbnail' },
  { re: /(ICC|iCCP)/i, ruleId: 'META-ICC-007', severity: 'LOW', remediation: 'Drop ICC profile (may shift colors)' },
  // pHYs is just DPI, but Mode A deletes it, so report it (LOW) too.
  { re: /^pHYs$/i, ruleId: 'META-TEXT-009', severity: 'LOW', remediation: 'Strip pHYs density chunk' },
  // Free text is where people paste addresses, names and serials by hand.
  { re: /(Comment|Description|Author|Title|Caption|Headline|Keywords|Subject|AncillaryChunk|UnknownChunk|UnknownBox|UnknownMarker|AppSegment|FreeBox|KeysBox|IlstBox|MimeItem|ItemName|ContentType|AggregatedTags|DuplicateChunk|ReservedBytes|NonZeroPad)/i,
    ruleId: 'META-TEXT-009', severity: 'MEDIUM', remediation: 'Strip free-text / unknown metadata carriers' },
];

// Structural tags describing the container itself, not user data. They
// survive Mode A by design (ftyp brand, irot, dimensions), so flagging
// them would make a clean 0-score re-audit impossible.
const BENIGN_KEYS = new Set([
  'Brand', 'Rotation', 'Orientation', 'ImageWidth', 'ImageLength',
  'ExifIFD', 'InteropIFD', 'SubIFDs',
]);

/** Per rule+key, keep this many individual findings; the rest aggregate
 *  into one summary finding. A COM-chunk flood must not become a
 *  262k-row report (score already saturates at 100 long before). */
const MAX_PER_KEY = 16;

export function classifyTags(tags: Tag[]): Finding[] {
  const out: Finding[] = [];
  const counts = new Map<string, number>();
  const aggregated = new Map<string, Finding & { extra: number }>();
  for (const t of tags) {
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
