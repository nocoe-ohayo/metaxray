import type { AuditReport, Finding, Result } from '../types.js';
import { audit } from '../audit/index.js';

export interface VerifyReceipt {
  sha256_output: string;
  removed_findings: Finding[];
  retained_findings: Finding[];
  post_scrub_residual_score: number;
  high_risk_cleared: boolean;
  integrity_verified: boolean;
  output_report: AuditReport;
}
const keyOf = (f: Finding): string => `${f.ruleId}:${f.key}`;

/** Closed loop: re-audit sanitized bytes with the exact same engine (invariant I2). */
export async function verify(before: AuditReport, output: Uint8Array): Promise<Result<VerifyReceipt>> {
  const after = await audit(output);
  if (!after.ok) return after;
  // Multiset diff: two GPS findings before and one retained means exactly
  // one was removed, not zero (a plain key Set would hide that).
  const retainedCounts = new Map<string, number>();
  for (const f of after.value.findings) {
    retainedCounts.set(keyOf(f), (retainedCounts.get(keyOf(f)) ?? 0) + 1);
  }
  const removed: Finding[] = [];
  for (const f of before.findings) {
    const n = retainedCounts.get(keyOf(f)) ?? 0;
    if (n > 0) retainedCounts.set(keyOf(f), n - 1);
    else removed.push(f);
  }
  // Integrity = output re-parses, still carries image data, and shows no
  // structural damage (missing EOI/IEND, CRC mismatch). This is a
  // structural check by the same engine, not a pixel decode.
  const damaged = after.value.warnings.some((w) =>
    /no EOI|no IEND|CRC mismatch|overruns|missing pad/.test(w));
  const hasImage = after.value.structural_segments.some((s) => s.classification === 'image');
  return {
    ok: true,
    value: {
      // audit(output) already computed this hash as sha256_input.
      sha256_output: after.value.sha256_input,
      removed_findings: removed,
      retained_findings: after.value.findings,
      post_scrub_residual_score: after.value.residual_score,
      high_risk_cleared: after.value.findings.every((f) => f.severity !== 'HIGH'),
      integrity_verified: hasImage && !damaged,
      output_report: after.value,
    },
  };
}
