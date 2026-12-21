// Build dist/metaxray.html: the whole workbench in ONE file you can
// double-click, AirDrop, or attach to a chat. No server, no install.
//
// Trade-off, stated plainly: inlining the script means this file's CSP
// needs script-src 'unsafe-inline' (the hosted build keeps 'self').
// connect-src 'none' is unchanged, so the zero-upload guarantee is the
// same; what you lose is protection against someone tampering with the
// file itself — so only run copies from a source you trust, same as any
// downloaded program.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const dist = new URL('../dist/', import.meta.url).pathname;
let html = readFileSync(join(dist, 'index.html'), 'utf8');
const assets = readdirSync(join(dist, 'assets'));
const js = assets.find((f) => f.endsWith('.js'));
const css = assets.find((f) => f.endsWith('.css'));
if (!js) throw new Error('no JS asset in dist/assets — run npm run build first');

html = html
  .replace(/<script[^>]*src="[^"]*"[^>]*><\/script>/,
    () => `<script type="module">\n${readFileSync(join(dist, 'assets', js), 'utf8')}\n</script>`)
  .replace(/<link[^>]*rel="stylesheet"[^>]*>/,
    () => css ? `<style>\n${readFileSync(join(dist, 'assets', css), 'utf8')}\n</style>` : '')
  .replace("script-src 'self'", "script-src 'unsafe-inline'")
  // og:image points at the repo; a local file has no use for it.
  .replace(/<meta property="og:image"[^>]*>\n?/, '')
  // PWA bits point at sibling files a lone html doesn't have.
  .replace(/<link rel="(?:manifest|icon|apple-touch-icon)"[^>]*>\n?/g, '');

const out = join(dist, 'metaxray.html');
writeFileSync(out, html);
console.log(`wrote ${out} (${Buffer.byteLength(html, 'utf8')} bytes, self-contained)`);
