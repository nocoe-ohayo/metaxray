import type { AuditReport, Severity } from '../types.js';
import type { VerifyReceipt } from '../verify/verify.js';
import type { BatchSummary } from '../batch/batch.js';
import { escHtml } from './html.js';

// Share card: a 1200x630 SVG (the size every social preview wants) that is
// safe to post in public. Deliberately boring about *values*: no filename,
// no GPS coordinates, no previews, no hashes — only counts, scores and rule
// IDs. The whole point of the tool is not leaking metadata; the card you
// brag with must not leak it either.

const W = 1200;
const H = 630;
const BG = '#0d1117';
const PANEL = '#161b22';
const TEXT = '#e6edf3';
const MUTED = '#8b949e';
const GREEN = '#3fb950';
const RED = '#f85149';
const AMBER = '#d29922';
const BLUE = '#58a6ff';
const FONT = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace";

const sevColor = (s: Severity): string => (s === 'HIGH' ? RED : s === 'MEDIUM' ? AMBER : BLUE);
const scoreColor = (score: number): string => (score === 0 ? GREEN : score >= 50 ? RED : AMBER);
/** Every score rendered on a card is clamped to 0-100. A batch summary
 *  whose cleared count exceeds its high-risk count used to render a
 *  negative "cleared" score (-200/100); the card must never show a
 *  score outside the scale, whatever summary it is handed. */
export const clampScore = (score: number): number =>
  Number.isFinite(score) ? Math.min(100, Math.max(0, Math.round(score))) : 0;

function counts(r: AuditReport): Record<Severity, number> {
  const c: Record<Severity, number> = { HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of r.findings) c[f.severity]++;
  return c;
}

function frame(body: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="MetaXray share card">
<rect width="${W}" height="${H}" fill="${BG}"/>
<rect x="24" y="24" width="${W - 48}" height="${H - 48}" rx="18" fill="${PANEL}" stroke="#30363d"/>
<text x="64" y="96" font-family="${FONT}" font-size="44" font-weight="700" fill="${TEXT}">MetaXray</text>
<text x="64" y="134" font-family="${FONT}" font-size="21" fill="${MUTED}">What your photo was carrying — and proof it is gone.</text>
${body}
<text x="64" y="${H - 56}" font-family="${FONT}" font-size="20" fill="${GREEN}">0 bytes uploaded · audited &amp; scrubbed locally · re-audited with the same engine</text>
</svg>`;
}

function scoreBlock(x: number, label: string, score: number | null, sub: string): string {
  // null = not scrubbed yet. Showing a green 0 there read as "clean"
  // before anything was removed, so render a muted dash instead.
  const clamped = score === null ? null : clampScore(score);
  const shown = clamped === null ? '—' : String(clamped);
  const color = clamped === null ? MUTED : scoreColor(clamped);
  const barW = clamped === null ? 0 : Math.round(4 * clamped);
  return `<text x="${x}" y="216" font-family="${FONT}" font-size="20" fill="${MUTED}">${escHtml(label)}</text>
<text x="${x}" y="320" font-family="${FONT}" font-size="104" font-weight="700" fill="${color}">${shown}</text>
${score === null ? '' : `<text x="${x + shown.length * 64 + 8}" y="320" font-family="${FONT}" font-size="28" fill="${MUTED}">/100</text>`}
<rect x="${x}" y="344" width="400" height="14" rx="7" fill="#21262d"/>
<rect x="${x}" y="344" width="${barW}" height="14" rx="7" fill="${color}"/>
<text x="${x}" y="392" font-family="${FONT}" font-size="20" fill="${MUTED}">${escHtml(sub)}</text>`;
}

/** Card for one file. Pass the verify receipt to show the before/after. */
export function renderShareCardSvg(before: AuditReport, verify?: VerifyReceipt): string {
  const c = counts(before);
  const after = verify?.output_report;
  const rules = [...new Set(before.findings.map((f) => f.ruleId))].slice(0, 6);
  const chips = rules.map((id, i) => {
    const sev = before.findings.find((f) => f.ruleId === id)!.severity;
    const x = 64 + (i % 3) * 356;
    const y = 436 + Math.floor(i / 3) * 52;
    return `<rect x="${x}" y="${y}" width="330" height="40" rx="20" fill="#21262d" stroke="${sevColor(sev)}"/>
<text x="${x + 165}" y="${y + 27}" text-anchor="middle" font-family="${FONT}" font-size="19" fill="${TEXT}">${escHtml(id)} · ${sev}</text>`;
  }).join('\n');
  const body = [
    scoreBlock(64, `BEFORE · ${before.format.toUpperCase()} · ${before.byte_size} bytes`,
      before.residual_score,
      `${c.HIGH} high · ${c.MEDIUM} medium · ${c.LOW} low findings`),
    `<text x="560" y="300" font-family="${FONT}" font-size="56" fill="${MUTED}">&#8594;</text>`,
    after
      ? scoreBlock(680, `AFTER · re-audit · ${after.byte_size} bytes`,
          verify!.post_scrub_residual_score,
          verify!.high_risk_cleared ? 'high-risk cleared: yes' : 'high-risk cleared: NO')
      : scoreBlock(680, 'AFTER', null, 'not scrubbed yet'),
    chips,
  ].join('\n');
  return frame(body);
}

/** Card for a batch run. Counts only, same privacy rule. */
export function renderBatchShareCardSvg(s: BatchSummary): string {
  const f = s.findingsBySeverity;
  const body = [
    scoreBlock(64, `BATCH · ${s.total} files`, s.maxResidualScore,
      `worst file · ${f.HIGH} high · ${f.MEDIUM} medium · ${f.LOW} low`),
    `<text x="560" y="300" font-family="${FONT}" font-size="56" fill="${MUTED}">&#8594;</text>`,
    scoreBlock(680, 'CLEARED', s.highRiskFiles <= 0 ? 0
      : clampScore((100 * (s.highRiskFiles - s.clearedFiles)) / s.highRiskFiles),
      `${s.clearedFiles}/${s.highRiskFiles} high-risk files cleared`),
    `<text x="64" y="470" font-family="${FONT}" font-size="22" fill="${TEXT}">${s.succeeded} ok · ${s.failed} failed · ${s.totalBytesIn} &#8594; ${s.totalBytesOut} bytes</text>`,
  ].join('\n');
  return frame(body);
}
