import { describe, it, expect } from 'vitest';
import { DEMO_SAMPLES } from '../../src/fixtures/synthetic.js';
import { audit, parseMedia } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { processBatch } from '../../src/batch/batch.js';

// the demo gallery is the first thing a visitor touches, so every
// sample has to actually leak something, scrub clean, and re-audit
// with no high-risk findings left (c2pa/ai provenance is kept by
// default on purpose, that part is a choice not a leak).
describe('demo samples', () => {
  it('ids unique, names look like real files', () => {
    const ids = DEMO_SAMPLES.map((d) => d.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const d of DEMO_SAMPLES) expect(d.name).toMatch(/\.[a-z0-9]+$/);
  });

  for (const d of DEMO_SAMPLES) {
    it(`${d.id}: leaks, scrubs, re-audits clean of high risk`, async () => {
      const bytes = d.build();
      const before = await audit(bytes);
      expect(before.ok).toBe(true);
      if (!before.ok) return;
      expect(before.value.findings.length).toBeGreaterThan(0);
      expect(before.value.residual_score).toBeGreaterThan(0);
      const scrubbed = sanitizeLossless(bytes);
      expect(scrubbed.ok).toBe(true);
      if (!scrubbed.ok) return;
      const after = await audit(scrubbed.value.bytes);
      expect(after.ok).toBe(true);
      if (!after.ok) return;
      expect(after.value.findings.filter((f) => f.severity === 'HIGH')).toEqual([]);
      expect(after.value.residual_score).toBeLessThan(before.value.residual_score);
    });
  }

  it('photo + rtf samples really carry the fake token, masked in report', () => {
    for (const id of ['photo', 'rtf']) {
      const d = DEMO_SAMPLES.find((x) => x.id === id)!;
      const p = parseMedia(d.build());
      expect(p.ok).toBe(true);
      if (!p.ok) continue;
      expect(p.value.findings.some((f) => f.key === 'GitHubToken')).toBe(true);
      expect(JSON.stringify(p.value)).not.toContain('x'.repeat(36));
    }
  });

  it('ai sample keeps prompt by default, drops it with strip-provenance', () => {
    const d = DEMO_SAMPLES.find((x) => x.id === 'ai')!;
    const kept = sanitizeLossless(d.build());
    const stripped = sanitizeLossless(d.build(), { keepProvenance: false });
    expect(kept.ok && stripped.ok).toBe(true);
    if (!kept.ok || !stripped.ok) return;
    const latin = (b: Uint8Array): string => [...b].map((c) => String.fromCharCode(c)).join('');
    expect(latin(kept.value.bytes)).toContain('lighthouse');
    expect(latin(stripped.value.bytes)).not.toContain('lighthouse');
    expect(latin(stripped.value.bytes)).not.toContain('Fake Author');
  });

  it('all of them as a batch: every file ok, high risk cleared', async () => {
    const result = await processBatch(
      DEMO_SAMPLES.map((d) => ({ name: d.name, bytes: d.build() })),
      { mode: 'lossless' });
    expect(result.summary.total).toBe(DEMO_SAMPLES.length);
    expect(result.summary.failed).toBe(0);
    for (const item of result.items) {
      expect(item.verify?.high_risk_cleared).toBe(true);
      expect(item.verify?.integrity_verified).toBe(true);
    }
  });
});
