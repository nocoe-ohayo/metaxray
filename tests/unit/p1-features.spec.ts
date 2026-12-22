import { describe, it, expect } from 'vitest';
import { parseMedia, sniffFormat, audit } from '../../src/audit/index.js';
import { scanProvenance } from '../../src/audit/provenance.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';
import { summarizeReport } from '../../src/report/summary.js';
import { renderHtmlReport } from '../../src/report/html.js';
import { formatExtension, formatMime, formatLabel } from '../../src/types.js';
import { runCli, parseArgs, VERSION, type CliDeps } from '../../src/cli/cli.js';
import {
  syntheticAvif, syntheticHeic, syntheticJpeg, syntheticPngAi,
  syntheticPngC2pa, syntheticJpegC2pa, buildJumbfManifest,
} from '../../src/fixtures/synthetic.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const latin1 = (b: Uint8Array): string => new TextDecoder('latin1').decode(b);
const patch = (b: Uint8Array, at: number, s: string): Uint8Array => {
  const out = new Uint8Array(b);
  out.set(enc(s), at);
  return out;
};
const rules = (b: Uint8Array): string[] => {
  const p = parseMedia(b);
  return p.ok ? p.value.findings.map((f) => f.ruleId) : [];
};

describe('P1-1 AVIF is its own format, not HEIC', () => {
  it('sniffs avif/avis brands as avif and heic brands as heic', () => {
    expect(sniffFormat(syntheticAvif())).toBe('avif');
    expect(sniffFormat(patch(syntheticAvif(), 8, 'avis'))).toBe('avif');
    expect(sniffFormat(syntheticHeic())).toBe('heic');
    const p = parseMedia(syntheticAvif());
    expect(p.ok && p.value.format).toBe('avif');
    expect(p.ok && p.value.dimensions).toEqual({ width: 4032, height: 3024 });
  });

  it('codec-neutral mif1 major: compatible brands decide', () => {
    // major mif1, compatible avif/mif1/miaf -> AVIF
    expect(sniffFormat(patch(syntheticAvif(), 8, 'mif1'))).toBe('avif');
    // major mif1, compatible heic -> HEIC
    const heicCompat = patch(patch(syntheticHeic(), 8, 'mif1'), 16, 'heic');
    expect(sniffFormat(heicCompat)).toBe('heic');
  });

  it('generic brand claiming HEIC but carrying an av01 item parses as AVIF', () => {
    // ftyp: major mif1, compatible heic; image item type is av01.
    const b = patch(patch(syntheticAvif(), 8, 'mif1'), 16, 'heic');
    const p = parseMedia(b);
    expect(p.ok && p.value.format).toBe('avif');
  });

  it('export naming follows AVIF: .avif / image/avif / AVIF label', () => {
    expect(formatExtension('avif')).toBe('avif');
    expect(formatMime('avif')).toBe('image/avif');
    expect(formatLabel('avif')).toBe('AVIF');
    expect(formatExtension('heic')).toBe('heic');
    expect(formatMime('heic')).toBe('image/heic');
  });

  it('AVIF lossless scrub keeps format, clears HIGH, warns as AVIF', () => {
    const b = syntheticAvif();
    const s = sanitizeLossless(b);
    expect(s.ok).toBe(true);
    if (!s.ok) return;
    expect(s.value.warnings.join(' ')).toContain('AVIF lossless scrub');
    expect(s.value.warnings.join(' ')).not.toContain('HEIC lossless');
    const after = parseMedia(s.value.bytes);
    expect(after.ok && after.value.format).toBe('avif');
    expect(after.ok && after.value.findings).toHaveLength(0);
    expect(latin1(s.value.bytes)).toContain('FAKE-AV01-IMAGE-BYTES');
  });
});

describe('P1-2 C2PA / AI provenance scanner', () => {
  it('recognises SD, ComfyUI, NovelAI, InvokeAI and generic JSON params', () => {
    const sd = scanProvenance(enc('a cat\nNegative prompt: blurry\nSteps: 20, Sampler: Euler a, Seed: 42, Model: m'));
    expect(sd[0]?.kind).toBe('ai');
    expect(sd[0]?.preview).toContain('a cat');
    expect(sd[0]?.preview).toContain('seed=42');

    const comfy = scanProvenance(enc(JSON.stringify({
      '3': { class_type: 'KSampler', inputs: { seed: 1 } },
      '6': { class_type: 'CLIPTextEncode', inputs: { text: 'a castle' } },
    })), { key: 'prompt' });
    expect(comfy[0]?.label).toContain('ComfyUI');
    expect(comfy[0]?.preview).toContain('a castle');

    const novel = scanProvenance(enc('{"prompt":"girl","uc":"bad","seed":7}'), { key: 'Comment' });
    expect(novel[0]?.label).toContain('NovelAI');

    const invoke = scanProvenance(enc('{"invokeai_metadata":{},"positive_prompt":"sea","seed":3}'));
    expect(invoke[0]?.label).toContain('InvokeAI');

    const generic = scanProvenance(enc('{"prompt":"x","seed":1,"steps":30}'));
    expect(generic[0]?.kind).toBe('ai');
  });

  it('recognises C2PA manifests; a mere mention is not a manifest', () => {
    const hit = scanProvenance(enc('c2pa.manifest claim_generator="Cam/1.0"'));
    expect(hit[0]?.kind).toBe('c2pa');
    expect(hit[0]?.preview).toContain('Cam/1.0');
    expect(scanProvenance(enc('we talked about c2pa yesterday'))).toHaveLength(0);
    // Dedicated carrier 还得是真 JUMBF 结构，光字样是冒充
    expect(scanProvenance(enc('jumb jumd c2pa c2pa.manifest secret'),
      { dedicated: true })).toHaveLength(0);
    expect(scanProvenance(buildJumbfManifest(),
      { dedicated: true })[0]?.kind).toBe('c2pa');
  });

  it('key-aware: parameters chunk and AI software signature', () => {
    expect(scanProvenance(enc('whatever'), { key: 'parameters' })[0]?.kind).toBe('ai');
    expect(scanProvenance(enc('NovelAI'), { key: 'Software' })[0]?.kind).toBe('ai');
    expect(scanProvenance(enc('FakeEditor'), { key: 'Software' })).toHaveLength(0);
  });
});

describe('P1-2 provenance findings: see it, then decide', () => {
  it('PNG SD parameters: META-AI-012, kept by default, stripped on request', () => {
    const b = syntheticPngAi();
    expect(rules(b)).toContain('META-AI-012');
    expect(rules(b)).toContain('META-ID-002'); // Author still reported

    const keep = sanitizeLossless(b); // default: keep provenance
    expect(keep.ok).toBe(true);
    if (!keep.ok) return;
    expect(latin1(keep.value.bytes)).toContain('lighthouse');
    expect(latin1(keep.value.bytes)).not.toContain('Fake Author');
    expect(rules(keep.value.bytes)).toEqual(['META-AI-012']);
    expect(keep.value.warnings.join(' ')).toContain('kept (your choice)');

    const strip = sanitizeLossless(b, { keepProvenance: false });
    expect(strip.ok).toBe(true);
    if (!strip.ok) return;
    expect(latin1(strip.value.bytes)).not.toContain('lighthouse');
    expect(rules(strip.value.bytes)).toHaveLength(0);
  });

  it('PNG caBX C2PA: META-C2PA-011, kept by default, stripped on request', () => {
    const b = syntheticPngC2pa();
    const p = parseMedia(b);
    expect(p.ok && p.value.findings).toHaveLength(1);
    expect(rules(b)).toEqual(['META-C2PA-011']);
    const keep = sanitizeLossless(b);
    expect(keep.ok && latin1(keep.value.bytes)).toContain('c2pa.manifest');
    const strip = sanitizeLossless(b, { keepProvenance: false });
    expect(strip.ok && latin1(strip.value.bytes)).not.toContain('c2pa.manifest');
    expect(strip.ok && rules(strip.value.bytes)).toHaveLength(0);
  });

  it('JPEG APP11 C2PA kept by default; private COM still removed', () => {
    const b = syntheticJpegC2pa();
    expect(rules(b)).toContain('META-C2PA-011');
    const keep = sanitizeLossless(b);
    expect(keep.ok).toBe(true);
    if (!keep.ok) return;
    expect(latin1(keep.value.bytes)).toContain('c2pa.manifest');
    expect(latin1(keep.value.bytes)).not.toContain('private comment');
    const strip = sanitizeLossless(b, { keepProvenance: false });
    expect(strip.ok && rules(strip.value.bytes)).toHaveLength(0);
  });

  it('XMP digitalSourceType is reported, and rides out with the packet', () => {
    const xmp = enc('http://ns.adobe.com/xap/1.0/\0<x:xmpmeta><rdf:Description '
      + 'Iptc4xmpExt:DigitalSourceType="http://cv.iptc.org/newscodes/digitalsourcetype/trainedAlgorithmicMedia"/>'
      + '</x:xmpmeta>');
    const seg = new Uint8Array(4 + xmp.byteLength);
    seg[0] = 0xff; seg[1] = 0xe1;
    new DataView(seg.buffer).setUint16(2, xmp.byteLength + 2, false);
    seg.set(xmp, 4);
    const b = new Uint8Array([...syntheticJpeg().subarray(0, 2), ...seg,
      ...syntheticJpeg().subarray(2)]);
    expect(rules(b)).toContain('META-AI-012');
    const keep = sanitizeLossless(b); // keepProvenance default true
    expect(keep.ok).toBe(true);
    if (!keep.ok) return;
    // Packet is not a dedicated carrier: keeping it would keep GPS too.
    expect(latin1(keep.value.bytes)).not.toContain('trainedAlgorithmicMedia');
    expect(rules(keep.value.bytes)).not.toContain('META-AI-012');
  });

  it('HEIF C2PA uuid box: reported, kept by default, zeroed on strip', () => {
    const base = syntheticHeic();
    const body = base.subarray(0, base.byteLength - 'TRAILING-FAKE'.length);
    const payload = buildJumbfManifest('FakeCred/1.0');
    const uuid = new Uint8Array([
      0xd8, 0xfe, 0xc3, 0xd6, 0x1b, 0x0e, 0x48, 0x3c,
      0x92, 0x97, 0x58, 0x28, 0x7e, 0x7e, 0xc4, 0x81,
    ]);
    const box = new Uint8Array(8 + 16 + payload.byteLength);
    new DataView(box.buffer).setUint32(0, box.byteLength, false);
    box.set(enc('uuid'), 4);
    box.set(uuid, 8);
    box.set(payload, 24);
    const b = new Uint8Array([...body, ...box]);
    expect(rules(b)).toContain('META-C2PA-011');
    const keep = sanitizeLossless(b);
    expect(keep.ok && latin1(keep.value.bytes)).toContain('c2pa.manifest');
    expect(keep.ok && latin1(keep.value.bytes)).not.toContain('FakeCam');
    const strip = sanitizeLossless(b, { keepProvenance: false });
    expect(strip.ok && latin1(strip.value.bytes)).not.toContain('c2pa.manifest');
    expect(strip.ok && rules(strip.value.bytes)).not.toContain('META-C2PA-011');
  });

  it('WebP unknown chunk with C2PA words is just an unknown chunk (scrubbed)', () => {
    const chunk = (type: string, data: Uint8Array): Uint8Array => {
      const pad = data.byteLength % 2;
      const out = new Uint8Array(8 + data.byteLength + pad);
      out.set(enc(type), 0);
      new DataView(out.buffer).setUint32(4, data.byteLength, true);
      out.set(data, 8);
      return out;
    };
    const body = new Uint8Array([
      ...enc('WEBP'),
      ...chunk('C2PA', enc('c2pa.manifest claim_generator="FakeCred/1.0"')),
      ...chunk('VP8L', new Uint8Array([0x2f, 0, 0, 0, 0])),
    ]);
    const header = new Uint8Array(8);
    header.set(enc('RIFF'), 0);
    new DataView(header.buffer).setUint32(4, body.byteLength, true);
    const b = new Uint8Array([...header, ...body]);
    // 字样冒充不给 provenance 保留资格：报未知、默认就删
    expect(rules(b)).toEqual(['META-TEXT-009']);
    const keep = sanitizeLossless(b);
    expect(keep.ok && latin1(keep.value.bytes)).not.toContain('c2pa.manifest');
    expect(keep.ok && rules(keep.value.bytes)).toHaveLength(0);
  });
});

describe('P1-3 plain-language summary', () => {
  it('danger verdict with GPS/device preview for the synthetic JPEG', async () => {
    const r = await audit(syntheticJpeg());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const sum = summarizeReport(r.value);
    expect(sum.verdict).toBe('danger');
    expect(sum.headline).toContain('Don’t share');
    expect(sum.lines.join(' ')).toContain('where the photo was taken');
    expect(sum.fileLine).toContain('JPEG photo');
    const labels = sum.preview.map((p) => p.label);
    expect(labels).toContain('Location (GPS)');
    expect(labels).toContain('Device');
    expect(sum.preview.find((p) => p.label === 'Device')?.value).toContain('FakeCam');
  });

  it('provenance-only file is a choice, not an alarm', async () => {
    const r = await audit(syntheticPngC2pa());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const sum = summarizeReport(r.value);
    expect(sum.verdict).toBe('choice');
    expect(sum.headline).toContain('You decide');
    expect(sum.lines.join(' ')).toContain('Content Credentials');
  });

  it('clean file says so; AVIF file line names AVIF', async () => {
    const stripped = sanitizeLossless(syntheticPngAi(), { keepProvenance: false });
    expect(stripped.ok).toBe(true);
    if (!stripped.ok) return;
    const clean = await audit(stripped.value.bytes);
    expect(clean.ok && summarizeReport(clean.value).verdict).toBe('clean');

    const avif = await audit(syntheticAvif());
    expect(avif.ok && summarizeReport(avif.value).fileLine).toContain('AVIF photo');
  });

  it('HTML report carries the summary above the table', async () => {
    const r = await audit(syntheticJpeg());
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const html = renderHtmlReport(r.value, { fileName: 'x.jpg' });
    expect(html).toContain('summary-danger');
    expect(html).toContain('Don’t share');
    expect(html).toContain('Location (GPS)');
  });
});

describe('P1-4 CLI', () => {
  const makeDeps = (files: Record<string, Uint8Array>) => {
    const written = new Map<string, Uint8Array>();
    let stdout = '';
    let stderr = '';
    const deps: CliDeps = {
      readFile: async (path) => {
        const data = files[path];
        if (!data) throw new Error(`ENOENT: ${path}`);
        return data;
      },
      writeFile: async (path, data) => { written.set(path, data); },
      ensureDir: async () => undefined,
      isDirectory: async (path) => path === 'assets',
      listFiles: async () => Object.keys(files).filter((f) => f.startsWith('assets/')),
      stdout: (t) => { stdout += t; },
      stderr: (t) => { stderr += t; },
    };
    return { deps, written, out: () => stdout, err: () => stderr };
  };

  it('scan: HIGH findings exit 1, provenance-only exits 0 by default', async () => {
    const a = makeDeps({ 'photo.avif': syntheticAvif() });
    expect(await runCli(['photo.avif'], a.deps)).toBe(1);
    expect(a.out()).toContain('AVIF photo');
    expect(a.out()).toContain('Don’t share');

    const b = makeDeps({ 'cred.png': syntheticPngC2pa() });
    expect(await runCli(['cred.png'], b.deps)).toBe(0);
    expect(b.out()).toContain('You decide');
    // ...but CI can gate on medium if it wants provenance gone.
    const c = makeDeps({ 'cred.png': syntheticPngC2pa() });
    expect(await runCli(['--fail-on', 'medium', 'cred.png'], c.deps)).toBe(1);
  });

  it('scrub: AVIF writes .avif, exit judges the scrubbed output', async () => {
    const a = makeDeps({ 'photo.avif': syntheticAvif() });
    expect(await runCli(['--scrub', '--out-dir', 'clean', 'photo.avif'], a.deps)).toBe(0);
    const out = a.written.get('clean/photo.sanitized.avif');
    expect(out).toBeDefined();
    expect(out && sniffFormat(out)).toBe('avif');
    expect(a.out()).toContain('photo.sanitized.avif');
  });

  it('scrub keeps provenance by default; --strip-provenance removes it', async () => {
    const keep = makeDeps({ 'ai.png': syntheticPngAi() });
    expect(await runCli(
      ['--scrub', '--fail-on', 'medium', '--out-dir', 'o', 'ai.png'], keep.deps)).toBe(1);
    expect(latin1(keep.written.get('o/ai.sanitized.png')!)).toContain('lighthouse');

    const strip = makeDeps({ 'ai.png': syntheticPngAi() });
    expect(await runCli(
      ['--scrub', '--strip-provenance', '--fail-on', 'medium', '--out-dir', 'o', 'ai.png'],
      strip.deps)).toBe(0);
    expect(latin1(strip.written.get('o/ai.sanitized.png')!)).not.toContain('lighthouse');
  });

  it('--json emits a parseable report with summary and exit code', async () => {
    const a = makeDeps({ 'photo.avif': syntheticAvif() });
    expect(await runCli(['--json', 'photo.avif'], a.deps)).toBe(1);
    const parsed = JSON.parse(a.out()) as {
      exitCode: number;
      results: Array<{ summary: { verdict: string }; report: { format: string } }>;
    };
    expect(parsed.exitCode).toBe(1);
    expect(parsed.results[0]?.report.format).toBe('avif');
    expect(parsed.results[0]?.summary.verdict).toBe('danger');
  });

  it('directories expand; usage/IO errors exit 2; help/version exit 0', async () => {
    const a = makeDeps({
      'assets/a.png': syntheticPngC2pa(),
      'assets/b.jpg': syntheticJpeg(),
    });
    expect(await runCli(['assets'], a.deps)).toBe(1);
    expect(a.out()).toContain('2 file(s)');

    const missing = makeDeps({});
    expect(await runCli(['nope.jpg'], missing.deps)).toBe(2);

    const usage = makeDeps({});
    expect(await runCli(['--bogus', 'x.jpg'], usage.deps)).toBe(2);
    expect(usage.err()).toContain('unknown option');

    const help = makeDeps({});
    expect(await runCli(['--help'], help.deps)).toBe(0);
    expect(help.out()).toContain('npx metaxray');

    const version = makeDeps({});
    expect(await runCli(['--version'], version.deps)).toBe(0);
    expect(version.out()).toContain(`metaxray ${VERSION}`);
  });

  it('--max-score gates on the residual score', async () => {
    const a = makeDeps({ 'cred.png': syntheticPngC2pa() }); // score 15
    expect(await runCli(['--max-score', '10', 'cred.png'], a.deps)).toBe(1);
    const b = makeDeps({ 'cred.png': syntheticPngC2pa() });
    expect(await runCli(['--max-score=20', 'cred.png'], b.deps)).toBe(0);
  });

  it('parseArgs rejects bad flag values', () => {
    expect(parseArgs(['--fail-on', 'critical', 'x.jpg']).ok).toBe(false);
    expect(parseArgs(['--max-score', '999', 'x.jpg']).ok).toBe(false);
    expect(parseArgs([]).ok).toBe(false);
    const ok = parseArgs(['scan', '--json', 'x.jpg']);
    expect(ok.ok && 'options' in ok && ok.options.json).toBe(true);
  });
});
