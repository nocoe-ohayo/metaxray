#!/usr/bin/env node
import { readFile, writeFile, mkdir, stat, readdir } from 'node:fs/promises';
import { runCli, type CliDeps } from './cli.js';

// Node entry point for `npx metaxray` / the `metaxray` bin. All logic
// lives in cli.ts (unit-tested with fake deps); this file only wires
// the real filesystem and process streams.

const IMAGE_EXT = /\.(jpe?g|png|webp|heic|heif|avif)$/i;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'dist-cli']);

async function listFiles(dir: string): Promise<string[]> {
  const out: string[] = [];
  const walk = async (current: string): Promise<void> => {
    const entries = await readdir(current, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      const path = current.endsWith('/') ? `${current}${entry.name}` : `${current}/${entry.name}`;
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) await walk(path);
      } else if (entry.isFile() && IMAGE_EXT.test(entry.name)) {
        out.push(path);
      }
    }
  };
  await walk(dir);
  return out;
}

const deps: CliDeps = {
  readFile: (path) => readFile(path),
  writeFile: (path, data) => writeFile(path, data),
  ensureDir: async (path) => { await mkdir(path, { recursive: true }); },
  isDirectory: async (path) => (await stat(path)).isDirectory(),
  listFiles,
  stdout: (text) => { process.stdout.write(text); },
  stderr: (text) => { process.stderr.write(text); },
};

process.exitCode = await runCli(process.argv.slice(2), deps);
