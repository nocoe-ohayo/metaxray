import type { Finding, RuleId, Severity, Tag } from '../types.js';
import { previewText } from '../types.js';

const RULES: Array<{ re: RegExp; ruleId: RuleId; severity: Severity; remediation: string }> = [
  { re: /^GPS/i, ruleId: 'META-GPS-001', severity: 'HIGH', remediation: 'Strip EXIF (either mode)' },
  { re: /(SerialNumber|ImageUniqueID|Artist|Copyright|Owner)/i, ruleId: 'META-ID-002', severity: 'HIGH', remediation: 'Strip EXIF/XMP (either mode)' },
  { re: /(DateTime|CreateDate|ModifyDate|OffsetTime|Creation|tIME)/i, ruleId: 'META-TIME-003', severity: 'MEDIUM', remediation: 'Strip metadata segments' },
  { re: /(Make|Model|Software|Lens|MakerNote|Firmware|VP8X-EXIF-flag)/i, ruleId: 'META-DEV-004', severity: 'MEDIUM', remediation: 'Strip EXIF (either mode)' },
  { re: /(XMP|CreatorTool|DocumentID|InstanceID|History|XMLPacket|IPTC)/i, ruleId: 'META-XMP-005', severity: 'MEDIUM', remediation: 'Drop XMP packet/chunk' },
  { re: /Thumbnail/i, ruleId: 'META-THUMB-006', severity: 'MEDIUM', remediation: 'Strip EXIF; thumbnail may show uncropped regions' },
  { re: /(ICC|iCCP)/i, ruleId: 'META-ICC-007', severity: 'LOW', remediation: 'Drop ICC profile (may shift colors)' },
  // Free text is where people paste addresses, names and serials by hand.
  { re: /(Comment|Description|Author|Title|Caption|Headline|AncillaryChunk|UnknownChunk|AppSegment|FreeBox)/i,
    ruleId: 'META-TEXT-009', severity: 'MEDIUM', remediation: 'Strip free-text / unknown metadata carriers' },
];

export function classifyTags(tags: Tag[]): Finding[] {
  const out: Finding[] = [];
  for (const t of tags) {
    const r = RULES.find((x) => x.re.test(t.key));
    if (r) out.push({ ruleId: r.ruleId, severity: r.severity, offset: t.offset, length: t.length, key: t.key, preview: previewText(t.value), remediation: r.remediation });
  }
  return out;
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
