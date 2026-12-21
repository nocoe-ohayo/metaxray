import { audit } from '../src/audit/index.js';
import { crc32 } from '../src/audit/formats/png.js';
import { sanitizeLossless } from '../src/sanitize/lossless.js';
import { syntheticJpeg, syntheticPng, syntheticWebp, syntheticGif, syntheticTiff } from '../src/fixtures/synthetic.js';

// Synthetic-corpus benchmark: audit+scrub latency and size delta per format.
// Small = raw synthetic sample; *-large = same metadata wrapped around a
// ~2 MiB image payload, closer to a real photo (CRC / scan / copy costs).
// Each number is the median of ROUNDS rounds after a warmup round, so a
// single GC pause or JIT hiccup does not become the headline figure.

const PAYLOAD = 2 * 1024 * 1024;
const ROUNDS = 5;

const concat = (parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.byteLength; }
  return out;
};

function largeJpeg(): Uint8Array {
  const base = syntheticJpeg();
  // Splice entropy-coded bytes (no 0xFF, so no fake markers) before EOI.
  let eoi = -1;
  for (let i = base.byteLength - 2; i >= 0; i--) {
    if (base[i] === 0xff && base[i + 1] === 0xd9) { eoi = i; break; }
  }
  const scan = new Uint8Array(PAYLOAD).fill(0x5a);
  return concat([base.subarray(0, eoi), scan, base.subarray(eoi)]);
}

function largePng(): Uint8Array {
  const base = syntheticPng();
  const iend = base.byteLength - 12 - 'TRAILING'.length; // IEND chunk + trailing
  const data = new Uint8Array(PAYLOAD).fill(0x5a);
  const chunk = new Uint8Array(12 + PAYLOAD);
  const dv = new DataView(chunk.buffer);
  dv.setUint32(0, PAYLOAD, false);
  chunk.set(new TextEncoder().encode('IDAT'), 4);
  chunk.set(data, 8);
  dv.setUint32(8 + PAYLOAD, crc32(chunk.subarray(4, 8 + PAYLOAD)), false);
  return concat([base.subarray(0, iend), chunk, base.subarray(iend)]);
}

function largeWebp(): Uint8Array {
  const base = syntheticWebp();
  const tail = 'TAIL'.length;
  const chunk = new Uint8Array(8 + PAYLOAD);
  chunk.set(new TextEncoder().encode('VP8L'), 0);
  new DataView(chunk.buffer).setUint32(4, PAYLOAD, true);
  chunk.fill(0x5a, 8);
  const out = concat([base.subarray(0, base.byteLength - tail), chunk, base.subarray(base.byteLength - tail)]);
  const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
  dv.setUint32(4, dv.getUint32(4, true) + chunk.byteLength, true);
  return out;
}

const corpus: Array<[string, () => Uint8Array]> = [
  ['jpeg', syntheticJpeg], ['png', syntheticPng], ['webp', syntheticWebp],
  ['gif', syntheticGif], ['tiff', syntheticTiff],
  ['jpeg-large', largeJpeg], ['png-large', largePng], ['webp-large', largeWebp],
];

for (const [name, gen] of corpus) {
  const input = gen();
  const n = input.byteLength > 100_000 ? 50 : 500;
  const run = async (): Promise<number> => {
    const t0 = performance.now();
    for (let i = 0; i < n; i++) { await audit(input); sanitizeLossless(input); }
    return (performance.now() - t0) / n;
  };
  await run(); // warmup: JIT + first-touch allocations
  const samples: number[] = [];
  for (let r = 0; r < ROUNDS; r++) samples.push(await run());
  samples.sort((a, b) => a - b);
  const median = samples[Math.floor(ROUNDS / 2)]!;
  const s = sanitizeLossless(input);
  const out = s.ok ? s.value.bytes.byteLength : -1;
  console.log(JSON.stringify({
    format: name, inputBytes: input.byteLength, outputBytes: out,
    auditScrubMsPerFile: Number(median.toFixed(3)),
    minMsPerFile: Number(samples[0]!.toFixed(3)),
  }));
}
