// Regenerate docs/demo.gif, docs/screenshot.png, docs/social-preview.png
// and docs/share-card.png from the production build + synthetic sample.
// Usage: npm run build && node scripts/capture-demo.mjs
// (GIF assembly needs ffmpeg on PATH.)
import { spawn, execFileSync } from 'node:child_process';
import { mkdirSync, writeFileSync } from 'node:fs';
import { chromium } from 'playwright';

const PORT = 5174;
const server = spawn('npx', ['vite', 'preview', '--host', '127.0.0.1', '--port', String(PORT), '--strictPort'],
  { stdio: 'ignore' });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
try {
  for (let i = 0; i < 50; i++) {
    try { if ((await fetch(`http://127.0.0.1:${PORT}/`)).ok) break; } catch { /* not up yet */ }
    await sleep(200);
  }
  mkdirSync('docs', { recursive: true });
  mkdirSync('/tmp/metaxray-capture', { recursive: true });
  const browser = await chromium.launch();

  // --- demo video -> GIF ---
  const ctx = await browser.newContext({
    viewport: { width: 1100, height: 760 },
    recordVideo: { dir: '/tmp/metaxray-capture', size: { width: 1100, height: 760 } },
  });
  const page = await ctx.newPage();
  await page.goto(`http://127.0.0.1:${PORT}/`);
  await sleep(900);
  await page.click('#sample');
  await sleep(1600);
  await page.evaluate(() => window.scrollTo({ top: 420, behavior: 'smooth' }));
  await sleep(1400);
  await page.evaluate(() => window.scrollTo({ top: 0, behavior: 'smooth' }));
  await sleep(700);
  await page.click('#sanitize');
  await sleep(1800);
  await page.evaluate(() => window.scrollTo({ top: 900, behavior: 'smooth' }));
  await sleep(1600);
  await ctx.close(); // flushes the video

  // --- stills ---
  const still = await browser.newPage({ viewport: { width: 1100, height: 900 } });
  await still.goto(`http://127.0.0.1:${PORT}/?demo=1`);
  await still.waitForSelector('text=High-risk cleared');
  await sleep(400);
  await still.screenshot({ path: 'docs/screenshot.png', fullPage: true });

  // Social preview + share-card example: render the actual card the app
  // exports for the synthetic sample, so the preview can never drift
  // from the product.
  writeFileSync('/tmp/metaxray-capture/card.mts', `
    import { audit } from '${process.cwd()}/src/audit/index.ts';
    import { sanitizeLossless } from '${process.cwd()}/src/sanitize/lossless.ts';
    import { verify } from '${process.cwd()}/src/verify/verify.ts';
    import { syntheticJpeg } from '${process.cwd()}/src/fixtures/synthetic.ts';
    import { renderShareCardSvg } from '${process.cwd()}/src/report/card.ts';
    const bytes = syntheticJpeg();
    const before = (await audit(bytes)).value;
    const out = sanitizeLossless(bytes).value.bytes;
    const receipt = (await verify(before, out)).value;
    process.stdout.write(renderShareCardSvg(before, receipt));
  `);
  const cardSvg = execFileSync('npx', ['tsx', '/tmp/metaxray-capture/card.mts'], { encoding: 'utf8' });
  const card = await browser.newPage({ viewport: { width: 1200, height: 630 } });
  await card.setContent(`<body style="margin:0">${cardSvg}</body>`);
  await card.screenshot({ path: 'docs/social-preview.png' });
  await card.screenshot({ path: 'docs/share-card.png' });
  await browser.close();

  // --- webm -> gif (palette pass keeps text readable and size sane) ---
  const { readdirSync } = await import('node:fs');
  const webm = readdirSync('/tmp/metaxray-capture').find((f) => f.endsWith('.webm'));
  execFileSync('ffmpeg', ['-y', '-i', `/tmp/metaxray-capture/${webm}`,
    '-vf', 'fps=8,scale=800:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=96[p];[b][p]paletteuse=dither=bayer',
    'docs/demo.gif'], { stdio: 'inherit' });
  console.log('wrote docs/demo.gif docs/screenshot.png docs/social-preview.png docs/share-card.png');
} finally {
  server.kill();
}
