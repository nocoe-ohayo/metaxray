import { describe, it, expect } from 'vitest';
import { audit } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { verify } from '../../src/verify/verify.js';
import { computePsnr, computeRmse } from '../../src/sanitize/transcode.js';
import { syntheticJpeg, syntheticPng, syntheticWebp } from '../../src/fixtures/synthetic.js';

describe('closed-loop verify (I2)', () => {
  it.each([['jpeg', syntheticJpeg], ['png', syntheticPng], ['webp', syntheticWebp]] as const)(
    '%s: Mode A output re-audits with zero HIGH findings', async (_name, gen) => {
      const input = gen();
      const before = await audit(input);
      expect(before.ok).toBe(true);
      if (!before.ok) return;
      expect(before.value.findings.some((f) => f.severity === 'HIGH')).toBe(true);
      const s = sanitizeLossless(input);
      expect(s.ok).toBe(true);
      if (!s.ok) return;
      const v = await verify(before.value, s.value.bytes);
      expect(v.ok).toBe(true);
      if (!v.ok) return;
      expect(v.value.high_risk_cleared).toBe(true);
      expect(v.value.integrity_verified).toBe(true);
      expect(v.value.removed_findings.length).toBeGreaterThan(0);
      expect(v.value.post_scrub_residual_score).toBeLessThan(before.value.residual_score);
    });
  it('PSNR/RMSE math', () => {
    const a = new Uint8ClampedArray([0, 128, 255]);
    expect(computeRmse(a, a)).toBe(0);
    expect(computePsnr(a, a)).toBe(Infinity);
    const b = new Uint8ClampedArray([10, 128, 255]);
    expect(computePsnr(a, b)).toBeGreaterThan(30);
  });
});
