import { describe, it, expect } from 'vitest';
import { deflateSync } from 'node:zlib';
import { parseMedia, audit } from '../../src/audit/index.js';
import { scanSecretText } from '../../src/audit/secrets.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { summarizeReport } from '../../src/report/summary.js';
import { crc32, PNG_SIG } from '../../src/audit/formats/png.js';
import {
  syntheticPng, syntheticJpeg, syntheticWebp, syntheticGif,
  syntheticTiff, syntheticHeic, syntheticSample,
} from '../../src/fixtures/synthetic.js';

// tokens here are built by repeat(), never written out literal:
// a real-looking token in source trips secret scanners on push,
// and these are fake anyway.
const GH = `ghp_${'x'.repeat(36)}`;
const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0; for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const pngChunk = (type: string, data: Uint8Array): Uint8Array => {
  const out = new Uint8Array(12 + data.byteLength);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, data.byteLength, false);
  out.set(enc(type), 4); out.set(data, 8);
  dv.setUint32(8 + data.byteLength, crc32(out.subarray(4, 8 + data.byteLength)), false);
  return out;
};
const ihdr = (): Uint8Array => {
  const d = new Uint8Array(13); const dv = new DataView(d.buffer);
  dv.setUint32(0, 1, false); dv.setUint32(4, 1, false);
  d[8] = 8; d[9] = 2;
  return pngChunk('IHDR', d);
};
const idat = (): Uint8Array => pngChunk('IDAT',
  new Uint8Array([0x78, 0x9c, 0x63, 0x60, 0x60, 0x60, 0, 0, 0, 4, 0, 1]));
const png = (...chunks: Uint8Array[]): Uint8Array =>
  concat([PNG_SIG, ihdr(), ...chunks, idat(), pngChunk('IEND', new Uint8Array(0))]);
const text = (key: string, value: string): Uint8Array =>
  pngChunk('tEXt', enc(`${key}\0${value}`));
const secretFindings = (b: Uint8Array) => {
  const p = parseMedia(b);
  expect(p.ok).toBe(true);
  return p.ok ? p.value.findings.filter((f) => f.ruleId === 'META-SECRET-013') : [];
};

describe('secret scanner patterns', () => {
  it('masks a github token, never echoes it', () => {
    const hits = scanSecretText(`oops ${GH} sorry`);
    expect(hits).toHaveLength(1);
    expect(hits[0]!.key).toBe('GitHubToken');
    expect(hits[0]!.masked).toBe('ghp_...(40 chars)');
    expect(hits[0]!.masked).not.toContain('xxxx');
  });
  it('known prefixes all land, each masked', () => {
    const cases: Array<[string, string]> = [
      [`github_pat_${'A'.repeat(30)}`, 'GitHubToken'],
      [`AKIA${'A1'.repeat(8)}`, 'AwsAccessKey'],
      [`sk-ant-${'a'.repeat(30)}`, 'AnthropicKey'],
      [`sk-proj-${'a'.repeat(30)}`, 'OpenAiKey'],
      [`AIza${'a'.repeat(35)}`, 'GoogleApiKey'],
      [`xoxb-${'1'.repeat(12)}`, 'SlackToken'],
      [`sk_live_${'a'.repeat(24)}`, 'StripeKey'],
      [`eyJ${'a'.repeat(12)}.${'b'.repeat(12)}.${'c'.repeat(8)}`, 'Jwt'],
      ['-----BEGIN OPENSSH PRIVATE KEY-----', 'PrivateKey'],
      [`Authorization: Bearer ${'a'.repeat(24)}`, 'BearerToken'],
    ];
    for (const [raw, key] of cases) {
      const hits = scanSecretText(`x ${raw} y`);
      expect(hits.map((h) => h.key), raw.slice(0, 12)).toEqual([key]);
      expect(hits[0]!.severity).toBe('HIGH');
      expect(hits[0]!.masked).not.toMatch(/(.)\1{11,}/); // no long run of the body
    }
  });
  it('specific pattern beats the generic assignment around it', () => {
    const hits = scanSecretText(`api_key=${GH}`);
    expect(hits).toHaveLength(1);
    expect(hits[0]!.key).toBe('GitHubToken');
  });
  it('password assignments: real one yes, placeholders no', () => {
    expect(scanSecretText('password: hunter2hunter2')[0]?.key).toBe('GenericSecret');
    expect(scanSecretText('password=changeme123')).toHaveLength(0);
    expect(scanSecretText('api_key=your-key-here')).toHaveLength(0);
    expect(scanSecretText('api_key=xxxxxxxxxxxx')).toHaveLength(0);
    expect(scanSecretText('the password is hunter2')).toHaveLength(0);
  });
  it('url with password: host shown, password not', () => {
    const hits = scanSecretText('see https://nocoe:hunter2hunter2@files.example.net/x');
    expect(hits).toHaveLength(1);
    expect(hits[0]!.key).toBe('UrlPassword');
    expect(hits[0]!.masked).toContain('files.example.net');
    expect(hits[0]!.masked).not.toContain('hunter2');
    expect(scanSecretText('https://ns.adobe.com/xap/1.0/')).toHaveLength(0);
  });
  it('email is medium and masked; reserved domains are not leaks', () => {
    const hits = scanSecretText('mail me at nocoe.test@gmail.com ok');
    expect(hits).toHaveLength(1);
    expect(hits[0]!.severity).toBe('MEDIUM');
    expect(hits[0]!.masked).toBe('n***@gmail.com');
    expect(scanSecretText('someone@example.com')).toHaveLength(0);
  });
  it('card needs luhn + issuer, a digit serial is not a card', () => {
    const hits = scanSecretText('card 4242 4242 4242 4242 thanks');
    expect(hits).toHaveLength(1);
    expect(hits[0]!.masked).toBe('card ****4242 (16 digits)');
    expect(scanSecretText('card 4242 4242 4242 4241')).toHaveLength(0);
    expect(scanSecretText('serial 9999999999999995')).toHaveLength(0);
    expect(scanSecretText('shot 2026:12:21 05:00:00')).toHaveLength(0);
  });
});

describe('secrets in real files', () => {
  it('png comment token: high finding first, report json has no raw token', async () => {
    const b = png(text('Comment', `note to self ${GH} dont share`));
    const found = secretFindings(b);
    expect(found).toHaveLength(1);
    expect(found[0]!.severity).toBe('HIGH');
    expect(found[0]!.preview).toContain('ghp_...(40 chars)');
    const r = await audit(b);
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    // the whole point: paste this json anywhere, token stays masked.
    // tags and other findings quote the comment too, so check all of it.
    expect(JSON.stringify(r.value)).not.toContain(GH);
    expect(JSON.stringify(r.value)).not.toContain('x'.repeat(20));
    expect(r.value.findings[0]!.ruleId).toBe('META-SECRET-013');
  });
  it('scrub cuts it out and re-audit is clean', () => {
    const b = png(text('Comment', `note ${GH}`));
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(latin1(s.value.bytes)).not.toContain(GH);
    expect(secretFindings(s.value.bytes)).toHaveLength(0);
  });
  it('compressed zTXt comment still caught (decoded tag path)', () => {
    const z = pngChunk('zTXt', concat([
      enc('Comment\0'), new Uint8Array([0]), deflateSync(enc(`hidden ${GH}`)),
    ]));
    expect(secretFindings(png(z))).toHaveLength(1);
  });
  it('token stashed in trailing bytes after IEND', () => {
    const b = concat([png(), enc(`junk ${GH}`)]);
    const found = secretFindings(b);
    expect(found).toHaveLength(1);
    expect(found[0]!.preview).toContain('TRAILING');
  });
  it('same token in two chunks is one finding, not two', () => {
    const b = png(text('Comment', GH), text('Description', `again ${GH}`));
    expect(secretFindings(b)).toHaveLength(1);
  });
  it('email in jpeg comment is medium', () => {
    const seg = (marker: number, payload: Uint8Array): Uint8Array => {
      const out = new Uint8Array(4 + payload.byteLength);
      out[0] = 0xff; out[1] = marker;
      new DataView(out.buffer).setUint16(2, payload.byteLength + 2, false);
      out.set(payload, 4);
      return out;
    };
    const b = concat([
      new Uint8Array([0xff, 0xd8]),
      seg(0xe0, enc('JFIF\0\x01\x01\0\0\x01\0\x01\0\0')),
      seg(0xfe, enc('reach me: nocoe.test@gmail.com')),
      seg(0xc0, new Uint8Array([8, 0, 1, 0, 1, 1, 1, 0x11, 0])),
      seg(0xda, new Uint8Array([1, 1, 0, 0, 63, 0])),
      new Uint8Array([0x00, 0x3f, 0xff, 0x00, 0x7f, 0xff, 0xd9]),
    ]);
    const found = secretFindings(b);
    expect(found).toHaveLength(1);
    expect(found[0]!.severity).toBe('MEDIUM');
    expect(found[0]!.preview).toContain('n***@gmail.com');
  });
  it('token inside ai prompt: kept provenance keeps the secret, and says so', () => {
    const params = `a cat holding ${GH}\nNegative prompt: blurry\n`
      + 'Steps: 20, Sampler: Euler a, CFG scale: 7, Seed: 1, Model: fake';
    const b = png(text('parameters', params));
    const found = secretFindings(b);
    expect(found).toHaveLength(1);
    expect(found[0]!.remediation).toContain('strip provenance');
    // default scrub keeps provenance, so the secret survives: the
    // retained-findings warning has to name it, not stay silent.
    const kept = sanitizeLossless(b);
    expect(kept.ok).toBe(true);
    if (kept.ok) {
      expect(secretFindings(kept.value.bytes)).toHaveLength(1);
      expect(kept.value.warnings.join(' ')).toContain('GitHubToken');
    }
    const stripped = sanitizeLossless(b, { keepProvenance: false });
    expect(stripped.ok).toBe(true);
    if (stripped.ok) expect(secretFindings(stripped.value.bytes)).toHaveLength(0);
  });
  it('demo sample shows it, scrub clears it', () => {
    expect(secretFindings(syntheticSample())).toHaveLength(1);
    const s = sanitizeLossless(syntheticSample());
    expect(s.ok).toBe(true);
    if (s.ok) expect(secretFindings(s.value.bytes)).toHaveLength(0);
  });
  it('clean fixtures stay clean (no false alarms)', () => {
    for (const make of [syntheticPng, syntheticJpeg, syntheticWebp,
      syntheticGif, syntheticTiff, syntheticHeic]) {
      expect(secretFindings(make()), make.name).toHaveLength(0);
    }
  });
  it('summary leads with the credential, masked', async () => {
    const r = await audit(png(text('Comment', `note ${GH}`)));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const s = summarizeReport(r.value);
    expect(s.verdict).toBe('danger');
    expect(s.lines[0]).toContain('credential');
    expect(JSON.stringify(s)).not.toContain(GH);
    expect(JSON.stringify(s)).toContain('ghp_...(40 chars)');
  });
  it('a megabyte of junk text does not hang the scanner', () => {
    const junk = `${'a'.repeat(1024 * 1024)} @ ${'1'.repeat(100000)} ${GH}`;
    const t0 = Date.now();
    const found = secretFindings(png(text('Comment', junk)));
    expect(Date.now() - t0).toBeLessThan(5000);
    expect(found.map((f) => f.key)).toContain('GitHubToken');
  });
});
