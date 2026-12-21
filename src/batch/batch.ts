import type { AuditError, AuditReport, Severity } from '../types.js';
import { audit } from '../audit/index.js';
import { sanitizeLossless } from '../sanitize/lossless.js';
import { verify, type VerifyReceipt } from '../verify/verify.js';

// Batch processing: audit (and optionally lossless-scrub + closed-loop
// re-audit) many files with bounded concurrency. One bad file never sinks
// the batch — failures are per-item structured errors, order is preserved.

export interface BatchInput { name: string; bytes: Uint8Array }
export interface BatchOptions {
  /** 'audit' = report only; 'lossless' = audit + Mode A scrub + verify. */
  mode?: 'audit' | 'lossless';
  keepIcc?: boolean;
  /** Keep dedicated C2PA/AI provenance carriers (default true). */
  keepProvenance?: boolean;
  /** Max files processed at once (default 4, clamped 1..16). */
  concurrency?: number;
  onProgress?: (done: number, total: number, name: string) => void;
}
export interface BatchItemResult {
  name: string;
  ok: boolean;
  report?: AuditReport;
  /** Sanitized bytes (lossless mode only). */
  output?: Uint8Array;
  removedSegments?: string[];
  warnings?: string[];
  verify?: VerifyReceipt;
  error?: AuditError;
}
export interface BatchSummary {
  total: number;
  succeeded: number;
  failed: number;
  totalBytesIn: number;
  totalBytesOut: number;
  findingsBySeverity: Record<Severity, number>;
  /** Files with at least one HIGH finding before scrubbing. */
  highRiskFiles: number;
  /** High-risk files whose re-audit shows zero HIGH findings
   *  (lossless mode). Never exceeds highRiskFiles: a file that was
   *  never high-risk cannot be "cleared". */
  clearedFiles: number;
  maxResidualScore: number;
  /** Nonzero bytes no structure explained, summed over audited files. */
  totalUnaccountedNonzeroBytes: number;
}
export interface BatchResult { items: BatchItemResult[]; summary: BatchSummary }

async function processOne(input: BatchInput, opts: BatchOptions): Promise<BatchItemResult> {
  const before = await audit(input.bytes);
  if (!before.ok) return { name: input.name, ok: false, error: before.error };
  if ((opts.mode ?? 'lossless') === 'audit') {
    return { name: input.name, ok: true, report: before.value };
  }
  const scrubbed = sanitizeLossless(input.bytes, {
    keepIcc: opts.keepIcc ?? false,
    keepProvenance: opts.keepProvenance ?? true,
  });
  if (!scrubbed.ok) return { name: input.name, ok: false, report: before.value, error: scrubbed.error };
  const receipt = await verify(before.value, scrubbed.value.bytes);
  if (!receipt.ok) return { name: input.name, ok: false, report: before.value, error: receipt.error };
  if (!receipt.value.integrity_verified) {
    // 输出结构坏了就别报 ok，也别把损坏的字节当成品发出去
    return { name: input.name, ok: false, report: before.value,
      removedSegments: scrubbed.value.removedSegments,
      warnings: scrubbed.value.warnings, verify: receipt.value,
      error: { code: 'MALFORMED',
        message: 'scrub output failed integrity check (structural damage)' } };
  }
  return {
    name: input.name, ok: true, report: before.value,
    output: scrubbed.value.bytes, removedSegments: scrubbed.value.removedSegments,
    warnings: scrubbed.value.warnings, verify: receipt.value,
  };
}

export async function processBatch(inputs: BatchInput[], opts: BatchOptions = {}): Promise<BatchResult> {
  const items: BatchItemResult[] = new Array<BatchItemResult>(inputs.length);
  const requested = opts.concurrency ?? 4;
  const concurrency = Number.isFinite(requested)
    ? Math.max(1, Math.min(16, Math.floor(requested))) : 4;
  let next = 0; let done = 0;
  const worker = async (): Promise<void> => {
    while (next < inputs.length) {
      const i = next++;
      const input = inputs[i]!;
      try {
        items[i] = await processOne(input, opts);
      } catch (e) {
        // Parsers are designed not to throw; if one does, isolate it per-file.
        items[i] = { name: input.name, ok: false,
          error: { code: 'MALFORMED', message: e instanceof Error ? e.message : String(e) } };
      }
      done++;
      try { opts.onProgress?.(done, inputs.length, input.name); }
      catch { /* a broken progress callback must not sink the batch */ }
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, inputs.length) }, worker));

  const summary: BatchSummary = {
    total: inputs.length, succeeded: 0, failed: 0,
    totalBytesIn: inputs.reduce((a, x) => a + x.bytes.byteLength, 0),
    totalBytesOut: 0,
    findingsBySeverity: { HIGH: 0, MEDIUM: 0, LOW: 0 },
    highRiskFiles: 0, clearedFiles: 0, maxResidualScore: 0,
    totalUnaccountedNonzeroBytes: 0,
  };
  for (const item of items) {
    if (item.ok) summary.succeeded++; else summary.failed++;
    // Audit-only mode produces no output; counting 0 would read as
    // "everything was deleted", so bytes-out mirrors bytes-in there.
    if (item.output) summary.totalBytesOut += item.output.byteLength;
    else if (item.ok && (opts.mode ?? 'lossless') === 'audit') {
      summary.totalBytesOut += item.report?.byte_size ?? 0;
    }
    if (item.report) {
      summary.maxResidualScore = Math.max(summary.maxResidualScore, item.report.residual_score);
      summary.totalUnaccountedNonzeroBytes +=
        item.report.byte_coverage.unaccounted_nonzero_bytes;
      let high = false;
      for (const f of item.report.findings) {
        summary.findingsBySeverity[f.severity]++;
        if (f.severity === 'HIGH') high = true;
      }
      if (high) {
        summary.highRiskFiles++;
        if (item.verify?.high_risk_cleared) summary.clearedFiles++;
      }
    }
  }
  return { items, summary };
}
