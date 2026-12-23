import { audit } from './audit/index.js';
import { sanitizeLossless } from './sanitize/lossless.js';
import { sanitizeTranscode } from './sanitize/transcode.js';
import { verify } from './verify/verify.js';
import { DEMO_SAMPLES } from './fixtures/synthetic.js';
import { processBatch, type BatchInput, type BatchResult } from './batch/batch.js';
import { buildBatchZip } from './batch/zip.js';
import { renderHtmlReport, renderBatchHtmlReport, escHtml } from './report/html.js';
import { renderShareCardSvg, renderBatchShareCardSvg } from './report/card.js';
import {
  MAX_FILE_BYTES, formatExtension, formatMime, type AuditReport,
} from './types.js';
import { summarizeReport } from './report/summary.js';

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

// Render caps: findings/segments are already aggregated at parse time,
// but a hostile file must still not freeze the tab with DOM rows.
const MAX_RENDER_FINDINGS = 200;
const MAX_RENDER_SEGMENTS = 512;
const MAX_RENDER_WARNINGS = 20;
function renderReport(title: string, r: AuditReport, maxFindings = MAX_RENDER_FINDINGS): string {
  const bar = r.structural_segments.slice(0, MAX_RENDER_SEGMENTS).map((s) =>
    `<div class="${s.classification}" style="flex:${Math.max(s.length, 1)}" title="${esc(s.kind)} @${s.offset} ${s.length}B"></div>`).join('');
  const rows = r.findings.slice(0, maxFindings).map((f) =>
    `<tr><td>${f.ruleId}</td><td class="sev-${f.severity}">${f.severity}</td><td>${f.offset}</td><td>${esc(f.key)}</td><td>${esc(f.preview)}</td></tr>`).join('');
  const moreFindings = r.findings.length > maxFindings
    ? `<tr><td colspan="5">…and ${r.findings.length - maxFindings} more findings (see JSON export)</td></tr>` : '';
  const moreWarnings = r.warnings.length > MAX_RENDER_WARNINGS
    ? `<p class="warn">…and ${r.warnings.length - MAX_RENDER_WARNINGS} more warnings</p>` : '';
  const cov = r.byte_coverage;
  const sum = summarizeReport(r);
  const summary = `<div class="summary summary-${sum.verdict}">
    <p class="headline">${esc(sum.headline)}</p>
    <p class="fileline">${esc(sum.fileLine)} · residual score ${r.residual_score}/100</p>
    ${sum.lines.length ? `<ul>${sum.lines.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>` : ''}
    ${sum.preview.length ? `<dl class="preview">${sum.preview.map((item) =>
      `<dt class="sev-${item.severity}">${esc(item.label)}</dt><dd>${esc(item.value)}</dd>`).join('')}</dl>` : ''}
  </div>`;
  return `<h2>${esc(title)}</h2>${summary}
    <p>${r.format} · ${r.byte_size} bytes · residual score <b>${r.residual_score}/100</b><br/>sha256 ${r.sha256_input}<br/>
    byte coverage: image ${cov.image_bytes} · structural ${cov.structural_bytes} · metadata ${cov.metadata_bytes} · trailing ${cov.trailing_bytes} · unaccounted ${cov.unaccounted_bytes} (${cov.unaccounted_pct.toFixed(2)}%, ${cov.unaccounted_nonzero_bytes} nonzero)</p>
    <div class="bar">${bar}</div>
    ${r.warnings.slice(0, MAX_RENDER_WARNINGS).map((w) => `<p class="warn">⚠ ${esc(w)}</p>`).join('')}${moreWarnings}
    <table><tr><th>Rule</th><th>Severity</th><th>Offset</th><th>Key</th><th>Preview</th></tr>${rows || '<tr><td colspan="5">No findings</td></tr>'}${moreFindings}</table>`;
}

function clearState(): void {
  current = null; before = null; output = null; receipt = null;
  batchInputs = null; batchResult = null; lastVerify = undefined; lastReceipt = undefined;
  $('controls').hidden = true;
}

async function ingest(bytes: Uint8Array, name = 'media file', gen = ++generation): Promise<void> {
  clearState();
  current = bytes; singleName = name;
  const r = await audit(bytes);
  if (gen !== generation) return; // superseded by a newer ingest
  const el = $('results');
  if (!r.ok) {
    // No stale before/controls may survive a failed audit: sanitizing
    // would pair the new bytes with the previous file's report.
    clearState();
    el.innerHTML = `<p class="warn">${esc(r.error.code)}: ${esc(r.error.message)}</p>`;
    return;
  }
  before = r.value;
  $('controls').hidden = false;
  ($('export-img') as HTMLButtonElement).disabled = true;
  ($('export-json') as HTMLButtonElement).disabled = true;
  ($('export-html') as HTMLButtonElement).disabled = false;
  ($('export-card') as HTMLButtonElement).disabled = false;
  ($('export-zip') as HTMLButtonElement).disabled = true;
  el.innerHTML = renderReport(`Before — X-Ray (${name})`, before);
}

const MAX_BATCH_FILES = 100;
const MAX_BATCH_BYTES = 200 * 1024 * 1024;

async function ingestFiles(files: File[]): Promise<void> {
  if (files.length === 0) return;
  const gen = ++generation;
  // Size-check from File metadata *before* reading anything into memory.
  const total = files.reduce((a, f) => a + f.size, 0);
  const tooBig = files.find((f) => f.size > MAX_FILE_BYTES);
  if (tooBig || files.length > MAX_BATCH_FILES || total > MAX_BATCH_BYTES) {
    clearState();
    $('results').innerHTML = `<p class="warn">${tooBig
      ? `${esc(tooBig.name)} is ${tooBig.size} bytes; the per-file limit is ${MAX_FILE_BYTES}.`
      : `Batch limit is ${MAX_BATCH_FILES} files / ${MAX_BATCH_BYTES} bytes total.`}</p>`;
    return;
  }
  if (files.length === 1) {
    const bytes = new Uint8Array(await files[0]!.arrayBuffer());
    if (gen !== generation) return;
    await ingest(bytes, files[0]!.name, gen);
    return;
  }
  const loaded = await Promise.all(files.map(async (f) => ({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) })));
  if (gen !== generation) return;
  ingestBatch(loaded);
}

function ingestBatch(loaded: BatchInput[]): void {
  clearState();
  batchInputs = loaded;
  $('controls').hidden = false;
  ($('export-img') as HTMLButtonElement).disabled = true;
  ($('export-json') as HTMLButtonElement).disabled = true;
  ($('export-html') as HTMLButtonElement).disabled = true;
  ($('export-card') as HTMLButtonElement).disabled = true;
  ($('export-zip') as HTMLButtonElement).disabled = true;
  $('results').innerHTML = `<p>${loaded.length} files queued for batch. Batch is Mode A lossless only (Mode B re-encode is single-file). Hit Sanitize &amp; re-audit.</p>`
    + `<table><tr><th>File</th><th>Bytes</th></tr>${batchInputs.map((x) => `<tr><td>${esc(x.name)}</td><td>${x.bytes.byteLength}</td></tr>`).join('')}</table>`;
}
$('file').addEventListener('change', async (e) => {
  await ingestFiles([...((e.target as HTMLInputElement).files ?? [])]);
});
// Demo gallery: samples are built in this tab from fake data.
// Clicking one runs the whole story (audit -> scrub -> re-audit),
// same as a ?demo= link, so a visitor with no file handy still
// sees findings appear and then get cleared.
function runDemo(id: string): void {
  if (id === 'all') {
    generation++;
    ingestBatch(DEMO_SAMPLES.map((d) => ({ name: d.name, bytes: d.build() })));
    ($('sanitize') as HTMLButtonElement).click();
    return;
  }
  const sample = DEMO_SAMPLES.find((d) => d.id === id) ?? DEMO_SAMPLES[0]!;
  void ingest(sample.build(), sample.name).then(() => {
    ($('sanitize') as HTMLButtonElement).click();
  });
}
const samplesEl = $('samples');
for (const d of DEMO_SAMPLES) {
  const btn = document.createElement('button');
  btn.textContent = d.label;
  if (d.id === 'photo') btn.id = 'sample'; // e2e + capture script click this one
  btn.addEventListener('click', () => runDemo(d.id));
  samplesEl.append(btn);
}
const allBtn = document.createElement('button');
allBtn.textContent = 'all of them (batch)';
allBtn.addEventListener('click', () => runDemo('all'));
samplesEl.append(allBtn);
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
  const gen = generation;
  const keepIcc = ($('keep-icc') as HTMLInputElement).checked;
  const keepProvenance = ($('keep-provenance') as HTMLInputElement).checked;
  try {
  const el0 = $('results');
  if (batchInputs) {
    const mode = (document.querySelector('input[name=mode]:checked') as HTMLInputElement).value;
    if (mode !== 'lossless') {
      // Never silently downgrade Mode B to Mode A for a batch.
      el0.innerHTML = '<p class="warn">Batch supports Mode A (lossless) only. Switch to Mode A, or drop files one at a time for Mode B re-encode.</p>';
      return;
    }
    const inputs = batchInputs;
    el0.innerHTML = '<p>Batch processing…</p>';
    const result = await processBatch(inputs, {
      mode: 'lossless', keepIcc, keepProvenance,
      onProgress: (done, total, name) => {
        if (gen === generation) el0.innerHTML = `<p>Batch ${done}/${total} — ${esc(name)}</p>`;
      },
    });
    if (gen !== generation) return; // newer drop superseded this batch
    batchResult = result;
    const s = batchResult.summary;
    receipt = { summary: s, items: batchResult.items.map(({ output: _o, report, verify: v, ...rest }) => ({
        ...rest,
        report: report ? { ...report, structural_segments: undefined, tags: undefined } : report,
        verify: v ? { ...v, output_report: undefined } : v,
      })) };
    el0.innerHTML = `<h2>Batch — ${s.total} files</h2>
      <p>${s.succeeded} ok · ${s.failed} failed · ${s.totalBytesIn} → ${s.totalBytesOut} bytes ·
      HIGH findings ${s.findingsBySeverity.HIGH} · high-risk files ${s.highRiskFiles} · cleared ${s.clearedFiles} · unaccounted nonzero bytes ${s.totalUnaccountedNonzeroBytes}</p>`
      + batchResult.items.map((item, idx) => item.report
        ? renderReport(item.name, item.report, 20)
          + `<p>Post-scrub score ${item.verify?.post_scrub_residual_score}/100 · high-risk cleared: <b>${item.verify?.high_risk_cleared}</b> · integrity: <b>${item.verify?.integrity_verified}</b>${item.error ? ` · <span class="warn">${esc(item.error.message)}</span>` : ''}</p>`
          + (item.output ? `<p><button data-batch-download="${idx}">Download sanitized ${esc(item.name)}</button></p>` : '')
        : `<h2>${esc(item.name)}</h2><p class="warn">${esc(item.error?.code ?? '')}: ${esc(item.error?.message ?? '')}</p>`).join('');
    ($('export-json') as HTMLButtonElement).disabled = false;
    ($('export-html') as HTMLButtonElement).disabled = false;
    ($('export-card') as HTMLButtonElement).disabled = false;
    ($('export-zip') as HTMLButtonElement).disabled = false;
    return;
  }
  if (!current || !before) return;
  const inputBytes = current; const inputReport = before;
  const mode = (document.querySelector('input[name=mode]:checked') as HTMLInputElement).value;
  const el = $('results');
  let warnings: string[] = []; let extra = '';
  let removedSegments: string[] | undefined;
  let scrubbedBytes: Uint8Array; let scrubbedMime = 'image/jpeg';
  if (mode === 'lossless') {
    const r = sanitizeLossless(inputBytes, { keepIcc, keepProvenance });
    if (!r.ok) { el.innerHTML += `<p class="warn">${esc(r.error.message)}</p>`; return; }
    scrubbedBytes = r.value.bytes; warnings = r.value.warnings;
    removedSegments = r.value.removedSegments;
    scrubbedMime = formatMime(inputReport.format); // AVIF stays image/avif, never heic
    extra = `Removed: ${removedSegments.join(', ') || 'nothing'}`;
  } else if (inputReport.format === 'svg' || inputReport.format === 'mp4'
      || inputReport.format === 'mov' || inputReport.format === 'mp3' || inputReport.format === 'flac'
      || inputReport.format === 'wav' || inputReport.format === 'ogg'
      || inputReport.format === 'mkv' || inputReport.format === 'webm'
      || inputReport.format === 'pdf' || inputReport.format === 'avi' || inputReport.format === 'psd' || inputReport.format === 'bmp'
      || inputReport.format === 'ico' || inputReport.format === 'tga' || inputReport.format === 'aiff' || inputReport.format === 'midi' || inputReport.format === 'pnm' || inputReport.format === 'au' || inputReport.format === 'rtf'
      || inputReport.format === 'exr' || inputReport.format === 'hdr' || inputReport.format === 'jxl' || inputReport.format === 'wma' || inputReport.format === 'wmv' || inputReport.format === 'asf' || inputReport.format === 'docx' || inputReport.format === 'xlsx' || inputReport.format === 'pptx' || inputReport.format === 'epub' || inputReport.format === 'odt' || inputReport.format === 'ods' || inputReport.format === 'odp') {
    el.innerHTML += '<p class="warn">Mode B re-encode is for raster photos. SVG/MP4/MOV/MP3/FLAC/WAV/OGG/MKV/WebM/PDF/AVI/PSD/BMP/ICO/TGA/AIFF/MIDI/PNM/AU/RTF/DOCX/XLSX/PPTX/EPUB/ODF/EXR/WMA/WMV/ASF/HDR/JPEG XL scrub is Mode A only (metadata cut, content bytes untouched).</p>';
    return;
  } else {
    const mime = inputReport.format === 'png' ? 'image/png' : inputReport.format === 'webp' ? 'image/webp' : 'image/jpeg';
    const r = await sanitizeTranscode(inputBytes, mime);
    if (gen !== generation) return;
    if (!r.ok) { el.innerHTML += `<p class="warn">${esc(r.error.message)}</p>`; return; }
    scrubbedBytes = r.value.bytes; warnings = r.value.warnings;
    if (keepProvenance && inputReport.findings.some(
      (f) => f.ruleId === 'META-C2PA-011' || f.ruleId === 'META-AI-012')) {
      warnings.push('Mode B re-encode cannot keep C2PA/AI provenance — it is dropped. Use Mode A to keep it.');
    }
    scrubbedMime = r.value.mime;
    const psnr = Number.isFinite(r.value.psnrDb) ? `${r.value.psnrDb.toFixed(1)}dB` : 'n/a';
    extra = `Δ ${r.value.sizeDeltaBytes}B (${r.value.sizeDeltaPct.toFixed(1)}%) · ${r.value.latencyMs.toFixed(0)}ms · PSNR ${psnr}`;
  }
  const v = await verify(inputReport, scrubbedBytes);
  if (gen !== generation) return;
  if (!v.ok) { el.innerHTML += `<p class="warn">Re-audit failed: ${esc(v.error.message)}</p>`; return; }
  if (!v.value.integrity_verified) {
    // 损坏的输出不给下载，免得用户拿着坏图还以为 scrub 成功了
    el.innerHTML += '<p class="warn">Scrub output failed the integrity check — not offering it as a download. The original may be truncated/corrupt.</p>';
    return;
  }
  output = scrubbedBytes; outputMime = scrubbedMime;
  lastReceipt = v.value;
  receipt = { before: inputReport, verify: { ...v.value, output_report: undefined }, after: v.value.output_report };
  lastVerify = { fileName: singleName, verify: v.value,
    ...(removedSegments ? { removedSegments } : {}) };
  el.innerHTML = renderReport('Before — X-Ray', inputReport)
    + `<p>${esc(extra)}</p>` + warnings.map((w) => `<p class="warn">⚠ ${esc(w)}</p>`).join('')
    + renderReport('After — re-audit (same engine)', v.value.output_report)
    + `<p>High-risk cleared: <b>${v.value.high_risk_cleared}</b> · structural integrity (re-parse only, not a pixel decode): <b>${v.value.integrity_verified}</b></p>`;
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
$('results').addEventListener('click', (e) => {
  const btn = (e.target as HTMLElement).closest<HTMLButtonElement>('[data-batch-download]');
  if (!btn || !batchResult) return;
  const item = batchResult.items[Number(btn.dataset.batchDownload)];
  if (!item?.output || !item.report) return;
  const ext = formatExtension(item.report.format); // avif -> .avif, heic -> .heic
  const base = item.name.replace(/\.[^.]*$/, '') || 'sanitized';
  download(item.output as BlobPart, `${base}.sanitized.${ext}`, formatMime(item.report.format));
});
$('export-img').addEventListener('click', () => {
  if (!output) return;
  // Extension follows the *output* mime (Mode B may change format, e.g.
  // HEIC/AVIF in -> JPEG out), not the input format.
  const ext = outputMime === 'image/jpeg' ? 'jpg'
    : outputMime === 'image/svg+xml' ? 'svg'
    : outputMime === 'video/mp4' ? 'mp4'
    : outputMime === 'video/quicktime' ? 'mov'
    : outputMime === 'audio/mpeg' ? 'mp3' : outputMime === 'audio/flac' ? 'flac'
    : outputMime === 'audio/wav' ? 'wav' : outputMime === 'audio/ogg' ? 'ogg'
    : outputMime === 'video/x-matroska' ? 'mkv' : outputMime === 'video/webm' ? 'webm'
    : outputMime === 'application/pdf' ? 'pdf'
    : outputMime === 'video/x-msvideo' ? 'avi'
    : outputMime === 'image/vnd.adobe.photoshop' ? 'psd'
    : outputMime === 'image/bmp' ? 'bmp'
    : outputMime === 'image/x-icon' ? 'ico'
    : outputMime === 'image/x-tga' ? 'tga'
    : outputMime === 'audio/aiff' ? 'aiff'
    : outputMime === 'audio/midi' ? 'mid'
    : outputMime === 'image/x-portable-anymap' ? 'pnm'
    : outputMime === 'audio/basic' ? 'au'
    : outputMime === 'image/jxl' ? 'jxl'
    : outputMime === 'image/vnd.radiance' ? 'hdr'
    : outputMime === 'audio/x-ms-wma' ? 'wma'
    : outputMime === 'video/x-ms-wmv' ? 'wmv'
    : outputMime === 'video/x-ms-asf' ? 'asf'
    : outputMime === 'image/x-exr' ? 'exr'
    : outputMime === 'application/rtf' ? 'rtf'
    : outputMime.includes('wordprocessingml') ? 'docx'
    : outputMime.includes('spreadsheetml') ? 'xlsx'
    : outputMime.includes('presentationml') ? 'pptx'
    : outputMime === 'application/epub+zip' ? 'epub'
    : outputMime.endsWith('opendocument.text') ? 'odt'
    : outputMime.endsWith('opendocument.spreadsheet') ? 'ods'
    : outputMime.endsWith('opendocument.presentation') ? 'odp'
    : outputMime.replace('image/', '');
  download(output as BlobPart, `sanitized.${ext}`, outputMime);
});
$('export-json').addEventListener('click', () => {
  if (!receipt) return;
  // Findings/tags/segments are capped at parse time, but never let a
  // receipt stringify into a tab-freezing blob: past the cap, export a
  // summary stub instead of throwing RangeError on a hostile file.
  const MAX_JSON_CHARS = 10_000_000;
  let json: string;
  try {
    json = JSON.stringify(receipt, null, 2);
  } catch {
    json = JSON.stringify({ error: 'receipt too large to serialize' });
  }
  if (json.length > MAX_JSON_CHARS) {
    json = JSON.stringify({
      error: 'receipt exceeds export cap; summary only',
      byte_size: before?.byte_size, format: before?.format,
      residual_score: before?.residual_score,
      findings: before?.findings.slice(0, 200),
    }, null, 2);
  }
  download(json, 'metaxray-receipt.json', 'application/json');
});
$('export-html').addEventListener('click', () => {
  if (batchResult) download(renderBatchHtmlReport(batchResult), 'metaxray-batch-report.html', 'text/html');
  else if (before) download(renderHtmlReport(before, lastVerify ?? { fileName: singleName }), 'metaxray-report.html', 'text/html');
});

$('export-zip').addEventListener('click', () => {
  if (!batchResult) return;
  const zip = buildBatchZip(batchResult);
  if (!zip.ok) {
    $('results').innerHTML += `<p class="warn">Zip export failed: ${esc(zip.error.message)}</p>`;
    return;
  }
  download(zip.value as BlobPart, 'metaxray-sanitized.zip', 'application/zip');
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

// One-click demo: ?demo=1 (photo), ?demo=ai|c2pa|gif|rtf, or
// ?demo=all for the batch. A shared link shows the whole story
// without the visitor needing a file of their own.
const demoParam = new URLSearchParams(location.search).get('demo');
if (demoParam !== null) runDemo(demoParam === '1' ? 'photo' : demoParam);

// PWA: cache the app shell so it opens offline after the first visit.
// Only on http(s) — the single-file build (file://) is already offline
// and has no sw.js next to it. Registration failure is not fatal.
if (location.protocol.startsWith('http') && 'serviceWorker' in navigator) {
  navigator.serviceWorker.register('./sw.js').catch(() => { /* still works online */ });
}
