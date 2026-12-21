import { audit } from './audit/index.js';
import { sanitizeLossless } from './sanitize/lossless.js';
import { sanitizeTranscode } from './sanitize/transcode.js';
import { verify } from './verify/verify.js';
import { syntheticJpeg } from './fixtures/synthetic.js';
import { processBatch, type BatchInput, type BatchResult } from './batch/batch.js';
import { renderHtmlReport, renderBatchHtmlReport, escHtml } from './report/html.js';
import { renderShareCardSvg, renderBatchShareCardSvg } from './report/card.js';
import { MAX_FILE_BYTES, type AuditReport } from './types.js';

const $ = <T extends HTMLElement>(id: string): T => document.getElementById(id) as T;
let current: Uint8Array | null = null;
let before: AuditReport | null = null;
let output: Uint8Array | null = null;
let receipt: unknown = null;
let batchInputs: BatchInput[] | null = null;
let batchResult: BatchResult | null = null;
let singleName = 'media file';
let lastVerify: Parameters<typeof renderHtmlReport>[1] = undefined;
let lastReceipt: import('./verify/verify.js').VerifyReceipt | undefined = undefined;
let outputMime = 'image/jpeg';
/** Monotonic ingest token: a slow audit must not overwrite a newer drop. */
let generation = 0;

const esc = escHtml;

function renderReport(title: string, r: AuditReport): string {
  const bar = r.structural_segments.map((s) =>
    `<div class="${s.classification}" style="flex:${Math.max(s.length, 1)}" title="${esc(s.kind)} @${s.offset} ${s.length}B"></div>`).join('');
  const rows = r.findings.map((f) =>
    `<tr><td>${f.ruleId}</td><td class="sev-${f.severity}">${f.severity}</td><td>${f.offset}</td><td>${esc(f.key)}</td><td>${esc(f.preview)}</td></tr>`).join('');
  return `<h2>${esc(title)}</h2>
    <p>${r.format} · ${r.byte_size} bytes · residual score <b>${r.residual_score}/100</b><br/>sha256 ${r.sha256_input}</p>
    <div class="bar">${bar}</div>
    ${r.warnings.map((w) => `<p class="warn">⚠ ${esc(w)}</p>`).join('')}
    <table><tr><th>Rule</th><th>Severity</th><th>Offset</th><th>Key</th><th>Preview</th></tr>${rows || '<tr><td colspan="5">No findings</td></tr>'}</table>`;
}

async function ingest(bytes: Uint8Array, name = 'media file'): Promise<void> {
  const gen = ++generation;
  current = bytes; output = null; receipt = null;
  batchInputs = null; batchResult = null; singleName = name; lastVerify = undefined; lastReceipt = undefined;
  const r = await audit(bytes);
  if (gen !== generation) return; // superseded by a newer ingest
  const el = $('results');
  if (!r.ok) { el.innerHTML = `<p class="warn">${esc(r.error.code)}: ${esc(r.error.message)}</p>`; return; }
  before = r.value;
  $('controls').hidden = false;
  ($('export-img') as HTMLButtonElement).disabled = true;
  ($('export-json') as HTMLButtonElement).disabled = true;
  ($('export-html') as HTMLButtonElement).disabled = false;
  ($('export-card') as HTMLButtonElement).disabled = false;
  el.innerHTML = renderReport(`Before — X-Ray (${name})`, before);
}

const MAX_BATCH_FILES = 100;
const MAX_BATCH_BYTES = 200 * 1024 * 1024;

async function ingestFiles(files: File[]): Promise<void> {
  if (files.length === 0) return;
  // Size-check from File metadata *before* reading anything into memory.
  const total = files.reduce((a, f) => a + f.size, 0);
  const tooBig = files.find((f) => f.size > MAX_FILE_BYTES);
  if (tooBig || files.length > MAX_BATCH_FILES || total > MAX_BATCH_BYTES) {
    $('results').innerHTML = `<p class="warn">${tooBig
      ? `${esc(tooBig.name)} is ${tooBig.size} bytes; the per-file limit is ${MAX_FILE_BYTES}.`
      : `Batch limit is ${MAX_BATCH_FILES} files / ${MAX_BATCH_BYTES} bytes total.`}</p>`;
    return;
  }
  if (files.length === 1) { await ingest(new Uint8Array(await files[0]!.arrayBuffer()), files[0]!.name); return; }
  const gen = ++generation;
  const loaded = await Promise.all(files.map(async (f) => ({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) })));
  if (gen !== generation) return;
  batchInputs = loaded;
  batchResult = null; current = null; before = null; output = null; receipt = null; lastReceipt = undefined;
  $('controls').hidden = false;
  ($('export-img') as HTMLButtonElement).disabled = true;
  ($('export-json') as HTMLButtonElement).disabled = true;
  ($('export-html') as HTMLButtonElement).disabled = true;
  ($('export-card') as HTMLButtonElement).disabled = true;
  $('results').innerHTML = `<p>${files.length} files queued for batch (Mode A lossless). Hit Sanitize &amp; re-audit.</p>`
    + `<table><tr><th>File</th><th>Bytes</th></tr>${batchInputs.map((x) => `<tr><td>${esc(x.name)}</td><td>${x.bytes.byteLength}</td></tr>`).join('')}</table>`;
}
$('file').addEventListener('change', async (e) => {
  await ingestFiles([...((e.target as HTMLInputElement).files ?? [])]);
});
$('sample').addEventListener('click', () => void ingest(syntheticJpeg(), 'synthetic sample'));
const drop = $('drop');
drop.addEventListener('dragover', (e) => { e.preventDefault(); drop.classList.add('over'); });
drop.addEventListener('dragleave', () => drop.classList.remove('over'));
drop.addEventListener('drop', async (e) => {
  e.preventDefault(); drop.classList.remove('over');
  await ingestFiles([...(e.dataTransfer?.files ?? [])]);
});
document.addEventListener('paste', async (e) => {
  await ingestFiles([...(e.clipboardData?.files ?? [])]);
});

$('sanitize').addEventListener('click', async () => {
  const btn = $('sanitize') as HTMLButtonElement;
  if (btn.disabled) return;
  btn.disabled = true;
  try {
  const el0 = $('results');
  if (batchInputs) {
    el0.innerHTML = '<p>Batch processing…</p>';
    batchResult = await processBatch(batchInputs, {
      mode: 'lossless',
      onProgress: (done, total, name) => { el0.innerHTML = `<p>Batch ${done}/${total} — ${esc(name)}</p>`; },
    });
    const s = batchResult.summary;
    receipt = { summary: s, items: batchResult.items.map(({ output: _o, ...rest }) => rest) };
    el0.innerHTML = `<h2>Batch — ${s.total} files</h2>
      <p>${s.succeeded} ok · ${s.failed} failed · ${s.totalBytesIn} → ${s.totalBytesOut} bytes ·
      HIGH findings ${s.findingsBySeverity.HIGH} · high-risk files ${s.highRiskFiles} · cleared ${s.clearedFiles}</p>`
      + batchResult.items.map((item) => item.report
        ? renderReport(item.name, item.report)
          + `<p>Post-scrub score ${item.verify?.post_scrub_residual_score}/100 · high-risk cleared: <b>${item.verify?.high_risk_cleared}</b></p>`
        : `<h2>${esc(item.name)}</h2><p class="warn">${esc(item.error?.code ?? '')}: ${esc(item.error?.message ?? '')}</p>`).join('');
    ($('export-json') as HTMLButtonElement).disabled = false;
    ($('export-html') as HTMLButtonElement).disabled = false;
    ($('export-card') as HTMLButtonElement).disabled = false;
    return;
  }
  if (!current || !before) return;
  const mode = (document.querySelector('input[name=mode]:checked') as HTMLInputElement).value;
  const el = $('results');
  let warnings: string[] = []; let extra = '';
  let removedSegments: string[] | undefined;
  if (mode === 'lossless') {
    const r = sanitizeLossless(current);
    if (!r.ok) { el.innerHTML += `<p class="warn">${esc(r.error.message)}</p>`; return; }
    output = r.value.bytes; warnings = r.value.warnings;
    removedSegments = r.value.removedSegments;
    outputMime = `image/${before.format}`;
    extra = `Removed: ${removedSegments.join(', ') || 'nothing'}`;
  } else {
    const mime = before.format === 'png' ? 'image/png' : before.format === 'webp' ? 'image/webp' : 'image/jpeg';
    const r = await sanitizeTranscode(current, mime);
    if (!r.ok) { el.innerHTML += `<p class="warn">${esc(r.error.message)}</p>`; return; }
    output = r.value.bytes; warnings = r.value.warnings;
    outputMime = r.value.mime;
    const psnr = Number.isFinite(r.value.psnrDb) ? `${r.value.psnrDb.toFixed(1)}dB` : 'n/a';
    extra = `Δ ${r.value.sizeDeltaBytes}B (${r.value.sizeDeltaPct.toFixed(1)}%) · ${r.value.latencyMs.toFixed(0)}ms · PSNR ${psnr}`;
  }
  const v = await verify(before, output);
  if (!v.ok) { el.innerHTML += `<p class="warn">Re-audit failed: ${esc(v.error.message)}</p>`; return; }
  lastReceipt = v.value;
  receipt = { before, verify: { ...v.value, output_report: undefined }, after: v.value.output_report };
  lastVerify = { fileName: singleName, verify: v.value,
    ...(removedSegments ? { removedSegments } : {}) };
  el.innerHTML = renderReport('Before — X-Ray', before)
    + `<p>${esc(extra)}</p>` + warnings.map((w) => `<p class="warn">⚠ ${esc(w)}</p>`).join('')
    + renderReport('After — re-audit (same engine)', v.value.output_report)
    + `<p>High-risk cleared: <b>${v.value.high_risk_cleared}</b> · integrity: <b>${v.value.integrity_verified}</b></p>`;
  ($('export-img') as HTMLButtonElement).disabled = false;
  ($('export-json') as HTMLButtonElement).disabled = false;
  } finally {
    btn.disabled = false;
  }
});

const download = (data: BlobPart, name: string, type: string): void => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([data], { type }));
  a.download = name; a.click();
  // Revoking synchronously can cancel the download in some browsers.
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
};
$('export-img').addEventListener('click', () => {
  if (!output) return;
  // Extension follows the *output* mime (Mode B may change format, e.g.
  // HEIC in -> JPEG out), not the input format.
  const ext = outputMime === 'image/jpeg' ? 'jpg' : outputMime.replace('image/', '');
  download(output as BlobPart, `sanitized.${ext}`, outputMime);
});
$('export-json').addEventListener('click', () => {
  if (receipt) download(JSON.stringify(receipt, null, 2), 'metaxray-receipt.json', 'application/json');
});
$('export-html').addEventListener('click', () => {
  if (batchResult) download(renderBatchHtmlReport(batchResult), 'metaxray-batch-report.html', 'text/html');
  else if (before) download(renderHtmlReport(before, lastVerify ?? { fileName: singleName }), 'metaxray-report.html', 'text/html');
});

$('export-card').addEventListener('click', async () => {
  const svg = batchResult ? renderBatchShareCardSvg(batchResult.summary)
    : before ? renderShareCardSvg(before, lastReceipt) : null;
  if (!svg) return;
  // Rasterize locally: SVG blob -> Image -> canvas -> PNG. Falls back to
  // downloading the SVG itself if canvas export is unavailable.
  try {
    const url = URL.createObjectURL(new Blob([svg], { type: 'image/svg+xml' }));
    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error('svg load failed'));
      img.src = url;
    });
    const canvas = document.createElement('canvas');
    canvas.width = 1200; canvas.height = 630;
    canvas.getContext('2d')!.drawImage(img, 0, 0, 1200, 630);
    URL.revokeObjectURL(url);
    const png = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, 'image/png'));
    if (!png) throw new Error('png encode failed');
    download(png, 'metaxray-card.png', 'image/png');
  } catch {
    download(svg, 'metaxray-card.svg', 'image/svg+xml');
  }
});

// One-click demo: ?demo=1 loads the synthetic sample and runs the full
// audit -> scrub -> re-audit loop, so a shared link shows the whole story
// without the visitor needing a file of their own.
if (new URLSearchParams(location.search).has('demo')) {
  void ingest(syntheticJpeg(), 'synthetic sample').then(() => {
    ($('sanitize') as HTMLButtonElement).click();
  });
}
