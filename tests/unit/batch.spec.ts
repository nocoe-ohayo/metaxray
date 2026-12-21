import { describe, it, expect } from 'vitest';
import { processBatch } from '../../src/batch/batch.js';
import { syntheticJpeg, syntheticPng, syntheticWebp, syntheticHeic } from '../../src/fixtures/synthetic.js';

describe('batch', () => {
  it('audits + scrubs + verifies mixed formats, isolates failures, preserves order', async () => {
    const progress: number[] = [];
    const r = await processBatch([
      { name: 'a.jpg', bytes: syntheticJpeg() },
      { name: 'b.png', bytes: syntheticPng() },
      { name: 'c.webp', bytes: syntheticWebp() },
      { name: 'd.heic', bytes: syntheticHeic() },
      { name: 'e.bin', bytes: new Uint8Array([1, 2, 3, 4]) },
    ], { concurrency: 2, onProgress: (done) => progress.push(done) });
    expect(r.items.map((i) => i.name)).toEqual(['a.jpg', 'b.png', 'c.webp', 'd.heic', 'e.bin']);
    expect(r.summary).toMatchObject({ total: 5, succeeded: 4, failed: 1, highRiskFiles: 4, clearedFiles: 4 });
    expect(r.summary.findingsBySeverity.HIGH).toBeGreaterThan(0);
    expect(r.summary.totalBytesOut).toBeLessThan(r.summary.totalBytesIn);
    expect(r.items[4]!.error?.code).toBe('UNKNOWN_FORMAT');
    for (const item of r.items.slice(0, 4)) {
      expect(item.ok).toBe(true);
      expect(item.output).toBeDefined();
      expect(item.verify?.high_risk_cleared).toBe(true);
    }
    expect(progress).toEqual([1, 2, 3, 4, 5]);
  });

  it('audit-only mode produces reports without outputs', async () => {
    const r = await processBatch([{ name: 'a.jpg', bytes: syntheticJpeg() }], { mode: 'audit' });
    expect(r.items[0]!.report?.format).toBe('jpeg');
    expect(r.items[0]!.output).toBeUndefined();
    expect(r.summary.clearedFiles).toBe(0);
  });

  it('empty batch is a no-op summary', async () => {
    const r = await processBatch([]);
    expect(r.summary).toMatchObject({ total: 0, succeeded: 0, failed: 0, maxResidualScore: 0 });
  });
});
