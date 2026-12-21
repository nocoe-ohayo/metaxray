import type { AuditReport } from '../types.js';
import type { BatchResult } from '../batch/batch.js';
import type { VerifyReceipt } from '../verify/verify.js';
import { summarizeReport } from './summary.js';

// Standalone HTML audit report export. Self-contained: inline CSS, no
// scripts, no external resources, strict CSP — safe to *open* offline.
// It is NOT safe to share publicly: it contains the original metadata
// values (GPS, serials, previews, hashes). The share card is the
// public-safe export. Every file-derived string is HTML-escaped:
// metadata previews are attacker-controlled text.

export const escHtml = (s: string): string =>
  // Also strip bidi overrides / C0 controls: metadata text must not
  // visually spoof the report (e.g. U+202E reversing a filename).
  s.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069\ufeff]/g, '')
    .replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

const CSS = `
body{background:#0d1117;color:#e6edf3;font:14px/1.55 ui-monospace,SFMono-Regular,Menlo,monospace;margin:2rem auto;max-width:960px;padding:0 1rem}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem;border-bottom:1px solid #30363d;padding-bottom:.3rem}
table{border-collapse:collapse;width:100%;margin:.6rem 0}th,td{border:1px solid #30363d;padding:.35rem .5rem;text-align:left;vertical-align:top;word-break:break-all}
th{background:#161b22}.sev-HIGH{color:#ff7b72;font-weight:700}.sev-MEDIUM{color:#e3b341}.sev-LOW{color:#79c0ff}
.bar{display:flex;height:18px;border:1px solid #30363d;margin:.6rem 0;overflow:hidden}
.bar div{min-width:1px}.image{background:#238636}.metadata{background:#da3633}.structural{background:#6e7681}.trailing{background:#bf8700}
.warn{color:#e3b341}.ok{color:#3fb950}.bad{color:#ff7b72}.muted{color:#8b949e}
.score{font-size:1.6rem;font-weight:700}
.summary{border:1px solid #30363d;border-left:6px solid #8b949e;border-radius:8px;padding:12px 16px;margin:12px 0;background:#161b22}
.summary-danger{border-left-color:#f85149}.summary-caution{border-left-color:#d29922}
.summary-choice{border-left-color:#bc8cff}.summary-clean{border-left-color:#3fb950}
.headline{font-size:1.15rem;font-weight:700;margin:0 0 4px}.summary ul{margin:8px 0;padding-left:20px}
.preview{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px}.preview dt{color:#8b949e}.preview dd{margin:0;word-break:break-all}
`;

const shell = (title: string, body: string): string => `<!doctype html>
<html lang="en"><head><meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'" />
<title>${escHtml(title)}</title><style>${CSS}</style></head>
<body>${body}
<footer class="muted"><p>⚠ This report contains original metadata values — do not post it publicly; use the share card for that.<br/>
Generated locally by MetaXray — zero-upload metadata auditing.
Residual score = min(100, 35·HIGH + 15·MEDIUM + 5·LOW).
Out of scope: pixel steganography, sensor PRNU, visual content.</p></footer>
</body></html>`;

const MAX_HTML_ROWS = 500;
function segmentBar(r: AuditReport): string {
  const divs = r.structural_segments.slice(0, MAX_HTML_ROWS).map((s) =>
    `<div class="${s.classification}" style="flex:${Math.max(s.length, 1)}" title="${escHtml(s.label)} @${s.offset} ${s.length}B"></div>`).join('');
  return `<div class="bar">${divs}</div>
<p class="muted">■ image ■ metadata ■ structural ■ trailing (proportional to bytes; nested HEIC/AVIF boxes overlap)</p>`;
}

function summaryBlock(r: AuditReport): string {
  const sum = summarizeReport(r);
  return `<div class="summary summary-${sum.verdict}">
<p class="headline">${escHtml(sum.headline)}</p>
<p class="muted">${escHtml(sum.fileLine)}</p>
${sum.lines.length ? `<ul>${sum.lines.map((l) => `<li>${escHtml(l)}</li>`).join('')}</ul>` : ''}
${sum.preview.length ? `<dl class="preview">${sum.preview.map((item) =>
    `<dt>${escHtml(item.label)}</dt><dd>${escHtml(item.value)}</dd>`).join('')}</dl>` : ''}
</div>`;
}

function coverageLine(r: AuditReport): string {
  const c = r.byte_coverage;
  return `<p class="muted">Byte coverage: image ${c.image_bytes} · structural ${c.structural_bytes} · `
    + `metadata ${c.metadata_bytes} · trailing ${c.trailing_bytes} · `
    + `unaccounted ${c.unaccounted_bytes} (${c.unaccounted_pct.toFixed(2)}%, `
    + `${c.unaccounted_nonzero_bytes} nonzero in ${c.unaccounted_range_count} range(s))</p>`;
}

function findingsTable(r: AuditReport): string {
  if (r.findings.length === 0) return '<p class="ok">No findings.</p>';
  const rows = r.findings.slice(0, MAX_HTML_ROWS).map((f) =>
    `<tr><td>${f.ruleId}</td><td class="sev-${f.severity}">${f.severity}</td><td>${f.offset}</td><td>${f.length}</td><td>${escHtml(f.key)}</td><td>${escHtml(f.preview)}</td><td>${escHtml(f.remediation)}</td></tr>`).join('');
  const more = r.findings.length > MAX_HTML_ROWS
    ? `<tr><td colspan="7">…and ${r.findings.length - MAX_HTML_ROWS} more findings aggregated in JSON export</td></tr>` : '';
  return `<table><tr><th>Rule</th><th>Severity</th><th>Offset</th><th>Len</th><th>Key</th><th>Preview</th><th>Remediation</th></tr>${rows}${more}</table>`;
}

function segmentsTable(r: AuditReport): string {
  const rows = r.structural_segments.slice(0, MAX_HTML_ROWS).map((s) =>
    `<tr><td>${s.offset}</td><td>${s.length}</td><td>${escHtml(s.kind)}</td><td>${escHtml(s.label)}</td><td>${s.classification}</td><td>${escHtml(s.preview ?? '')}</td></tr>`).join('');
  const more = r.structural_segments.length > MAX_HTML_ROWS
    ? `<tr><td colspan="6">…and ${r.structural_segments.length - MAX_HTML_ROWS} more segments</td></tr>` : '';
  return `<table><tr><th>Offset</th><th>Len</th><th>Kind</th><th>Label</th><th>Class</th><th>Preview</th></tr>${rows}${more}</table>`;
}

export interface HtmlReportOptions {
  fileName?: string;
  verify?: VerifyReceipt;
  removedSegments?: string[];
}

/** Single-file report; includes before/after closure when verify is given. */
export function renderHtmlReport(report: AuditReport, opts: HtmlReportOptions = {}): string {
  const name = opts.fileName ?? 'media file';
  const dims = report.dimensions ? ` · ${report.dimensions.width}×${report.dimensions.height}` : '';
  let body = `<h1>MetaXray audit — ${escHtml(name)}</h1>
<p>${report.format}${dims} · ${report.byte_size} bytes · ${escHtml(report.timestamp_local)}<br/>
sha256 <code>${report.sha256_input}</code></p>
<p>Residual score <span class="score">${report.residual_score}/100</span></p>
${summaryBlock(report)}
${coverageLine(report)}
${segmentBar(report)}
${report.warnings.slice(0, 50).map((w) => `<p class="warn">⚠ ${escHtml(w)}</p>`).join('')}
<h2>Findings (${report.findings.length})</h2>${findingsTable(report)}
<h2>Structural segments (${report.structural_segments.length})</h2>${segmentsTable(report)}`;
  if (opts.verify) {
    const v = opts.verify;
    body += `<h2>After sanitization — closed-loop re-audit</h2>
<p>sha256 output <code>${v.sha256_output}</code><br/>
Removed segments: ${escHtml((opts.removedSegments ?? []).join(', ') || 'nothing')}<br/>
Findings removed: ${v.removed_findings.length} · retained: ${v.retained_findings.length}<br/>
Post-scrub residual score: <b>${v.post_scrub_residual_score}/100</b><br/>
High-risk cleared: <b class="${v.high_risk_cleared ? 'ok' : 'bad'}">${v.high_risk_cleared}</b> ·
structural integrity (re-parse only, not a pixel decode): <b class="${v.integrity_verified ? 'ok' : 'bad'}">${v.integrity_verified}</b></p>
<h3>Retained findings</h3>${findingsTable(v.output_report)}`;
  }
  return shell(`MetaXray audit — ${name}`, body);
}

/** Batch report: summary table + one section per file. */
export function renderBatchHtmlReport(batch: BatchResult, title = 'MetaXray batch audit'): string {
  const s = batch.summary;
  const rows = batch.items.map((item) => {
    if (!item.ok || !item.report) {
      return `<tr><td>${escHtml(item.name)}</td><td class="bad">error</td><td colspan="5">${escHtml(item.error?.code ?? '')}: ${escHtml(item.error?.message ?? 'unknown')}</td></tr>`;
    }
    const r = item.report;
    const high = r.findings.filter((f) => f.severity === 'HIGH').length;
    const cleared = item.verify ? String(item.verify.high_risk_cleared) : '—';
    return `<tr><td>${escHtml(item.name)}</td><td>${r.format}</td><td>${r.byte_size}</td><td>${item.output?.byteLength ?? '—'}</td><td>${r.residual_score}</td><td>${high}</td><td>${cleared}</td></tr>`;
  }).join('');
  let body = `<h1>${escHtml(title)}</h1>
<p>${s.total} files · ${s.succeeded} ok · ${s.failed} failed ·
${s.totalBytesIn} → ${s.totalBytesOut} bytes<br/>
Findings: ${s.findingsBySeverity.HIGH} HIGH / ${s.findingsBySeverity.MEDIUM} MEDIUM / ${s.findingsBySeverity.LOW} LOW ·
high-risk files: ${s.highRiskFiles} · cleared: ${s.clearedFiles} ·
max residual score: ${s.maxResidualScore}/100 ·
unaccounted nonzero bytes: ${s.totalUnaccountedNonzeroBytes}</p>
<table><tr><th>File</th><th>Format</th><th>Bytes in</th><th>Bytes out</th><th>Score</th><th>HIGH</th><th>Cleared</th></tr>${rows}</table>`;
  for (const item of batch.items) {
    if (item.report) {
      body += `<h2>${escHtml(item.name)}</h2>
<p>${item.report.format} · score ${item.report.residual_score}/100 · sha256 <code>${item.report.sha256_input}</code></p>
${summaryBlock(item.report)}
${coverageLine(item.report)}
${segmentBar(item.report)}${findingsTable(item.report)}`;
      if (item.verify) {
        body += `<p>Post-scrub score ${item.verify.post_scrub_residual_score}/100 ·
high-risk cleared: <b class="${item.verify.high_risk_cleared ? 'ok' : 'bad'}">${item.verify.high_risk_cleared}</b> ·
removed: ${escHtml((item.removedSegments ?? []).join(', ') || 'nothing')}</p>`;
      }
    }
  }
  return shell(title, body);
}
