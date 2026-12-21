#!/usr/bin/env node
import { readFile, writeFile, mkdir, stat, lstat, readdir, realpath } from 'node:fs/promises';
import { runCli, collectImageFiles, type CliDeps } from './cli.js';

// Node entry point for `npx metaxray` / the `metaxray` bin. All logic
// lives in cli.ts (unit-tested with fake deps); this file only wires
// the real filesystem and process streams.

const deps: CliDeps = {
  readFile: (path) => readFile(path),
  fileSize: async (path) => (await stat(path)).size,
  // wx: 已存在就失败，绝不覆盖、也不顺着 symlink 写到别处去
  writeFile: (path, data) => writeFile(path, data, { flag: 'wx' }),
  ensureDir: async (path) => { await mkdir(path, { recursive: true }); },
  exists: async (path) => {
    try { await lstat(path); return true; } catch { return false; }
  },
  isDirectory: async (path) => (await stat(path)).isDirectory(),
  listFiles: (dir) => collectImageFiles(dir, {
    readdir: (d) => readdir(d, { withFileTypes: true }), stat, realpath,
  }),
  stdout: (text) => { process.stdout.write(text); },
  stderr: (text) => { process.stderr.write(text); },
};

process.exitCode = await runCli(process.argv.slice(2), deps);
