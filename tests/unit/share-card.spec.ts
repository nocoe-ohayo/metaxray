import { describe, expect, it } from 'vitest';
import { audit } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { syntheticJpeg } from '../../src/fixtures/synthetic.js';
import { renderShareCardSvg, renderBatchShareCardSvg } from '../../src/report/card.js';

describe('share card', () => {
  it('shows before/after scores and rule IDs, never metadata values', async () => {
    const bytes = syntheticJpeg();
    const before = await audit(bytes);
    if (!before.ok) throw new Error(before.error.message);
    const scrubbed = sanitizeLossless(bytes);
    if (!scrubbed.ok) throw new Error(scrubbed.error.message);
    const receipt = await verify(before.value, scrubbed.value.bytes);
    if (!receipt.ok) throw new Error(receipt.error.message);

    const svg = renderShareCardSvg(before.value, receipt.value);
    expect(svg).toContain('width="1200" height="630"');
    expect(svg).toContain('META-GPS-001');
    expect(svg).toContain('high-risk cleared: yes');
    expect(svg).toContain('0 bytes uploaded');
    // The card is meant to be posted publicly: no finding previews, no
    // hashes, no tag values may ride along.
    for (const f of before.value.findings) {
      if (f.preview.length > 3) expect(svg).not.toContain(f.preview);
    }
    expect(svg).not.toContain(before.value.sha256_input);
    for (const t of before.value.tags) {
      if (t.value.length > 3) expect(svg).not.toContain(t.value);
    }
  });

  it('batch card is counts only', () => {
    const svg = renderBatchShareCardSvg({
      total: 12, succeeded: 12, failed: 0, totalBytesIn: 1000, totalBytesOut: 800,
      findingsBySeverity: { HIGH: 5, MEDIUM: 3, LOW: 1 },
      highRiskFiles: 4, clearedFiles: 4, maxResidualScore: 100,
      totalUnaccountedNonzeroBytes: 0,
    });
    expect(svg).toContain('BATCH · 12 files');
    expect(svg).toContain('4/4 high-risk files cleared');
  });
});
