import { describe, it, expect } from 'vitest';
import { readFileSync } from 'node:fs';
import { VERSION } from '../../src/cli/cli.js';

// cli prints its own VERSION, npm prints package.json. if they drift,
// bug reports lie. keep them equal.
describe('version', () => {
  it('cli VERSION matches package.json', () => {
    const pkg = JSON.parse(readFileSync(new URL('../../package.json', import.meta.url), 'utf8'));
    expect(VERSION).toBe(pkg.version);
    expect(pkg.bin.metaxray).toBe('dist-cli/cli/main.js');
    expect(pkg.files).toContain('dist-cli');
  });
});
