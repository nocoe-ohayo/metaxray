import { defineConfig } from 'vite';

// No plugins, no CDN, no external assets: the bundle must stay auditable
// and work fully offline under the strict CSP in index.html.
export default defineConfig({
  // Relative asset paths: the same build must work at a domain root,
  // under a GitHub Pages subpath (/metaxray/), and from file://.
  base: './',
  server: { host: '127.0.0.1' },
  preview: { host: '127.0.0.1', port: 5173, strictPort: true },
  build: { target: 'es2022', sourcemap: false },
});
