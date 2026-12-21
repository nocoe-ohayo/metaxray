import { describe, it, expect } from 'vitest';
import { audit } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { processBatch } from '../../src/batch/batch.js';
import { renderHtmlReport, renderBatchHtmlReport, escHtml } from '../../src/report/html.js';
import { syntheticJpeg, syntheticHeic } from '../../src/fixtures/synthetic.js';

describe('html report', () => {
  it('renders standalone report with findings, CSP, no scripts/external refs', async () => {
    const r = await audit(syntheticHeic());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const html = renderHtmlReport(r.value, { fileName: 'photo.heic' });
    expect(html).toContain('<!doctype html>');
    expect(html).toContain("default-src 'none'");
    expect(html).toContain('META-GPS-001');
    expect(html).toContain(r.value.sha256_input);
    expect(html).toContain('4032×3024');
    expect(html).not.toContain('<script');
    expect(html).not.toMatch(/src=|href="http/);
  });

  it('includes closed-loop before/after section when verify receipt given', async () => {
    const b = syntheticJpeg();
    const before = await audit(b);
    expect(before.ok).toBe(true);
    if (!before.ok) return;
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    const v = await verify(before.value, s.value.bytes);
    expect(v.ok).toBe(true);
    if (!v.ok) return;
    const html = renderHtmlReport(before.value, { verify: v.value, removedSegments: s.value.removedSegments });
    expect(html).toContain('closed-loop re-audit');
    expect(html).toContain('High-risk cleared');
    expect(html).toContain(v.value.sha256_output);
  });

  it('escapes attacker-controlled metadata / filenames (no XSS)', async () => {
    const r = await audit(syntheticJpeg());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const evil = structuredClone(r.value);
    evil.findings[0]!.preview = '<script>alert(1)</script><img src=x onerror=alert(2)>';
    const html = renderHtmlReport(evil, { fileName: '"><svg onload=alert(3)>.jpg' });
    expect(html).not.toContain('<script>alert');
    expect(html).not.toContain('<img src=x');
    expect(html).not.toContain('<svg onload');
    expect(html).toContain('&lt;script&gt;');
    expect(escHtml(`a&b<c>"d'e`)).toBe('a&amp;b&lt;c&gt;&quot;d&#39;e');
  });

  it('renders batch summary + per-file sections, including errors', async () => {
    const batch = await processBatch([
      { name: 'a.jpg', bytes: syntheticJpeg() },
      { name: 'bad.bin', bytes: new Uint8Array([9, 9]) },
    ]);
    const html = renderBatchHtmlReport(batch);
    expect(html).toContain('2 files');
    expect(html).toContain('a.jpg');
    expect(html).toContain('bad.bin');
    expect(html).toContain('UNKNOWN_FORMAT');
    expect(html).not.toContain('<script');
  });
});
