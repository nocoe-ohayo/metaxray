// Minimal Node.js surface for the CLI entry point. The project has
// zero runtime dependencies and no @types/node; the browser build
// never imports src/cli, and the CLI build (tsconfig.cli.json) only
// needs these declarations to typecheck.
declare module 'node:fs/promises' {
  export function readFile(path: string): Promise<Uint8Array>;
  export function writeFile(
    path: string, data: Uint8Array, opts?: { flag: string },
  ): Promise<void>;
  export function mkdir(path: string, opts: { recursive: boolean }): Promise<unknown>;
  export function stat(
    path: string,
  ): Promise<{ isDirectory(): boolean; isFile(): boolean; size: number }>;
  export function lstat(path: string): Promise<unknown>;
  export function realpath(path: string): Promise<string>;
  export function readdir(
    path: string, opts: { withFileTypes: true },
  ): Promise<Array<{
    name: string; isDirectory(): boolean; isFile(): boolean;
    isSymbolicLink(): boolean;
  }>>;
}

declare const process: {
  argv: string[];
  exitCode: number | undefined;
  stdout: { write(text: string): void };
  stderr: { write(text: string): void };
};

// 测试里造 zlib 压缩的 iCCP/zTXt 用，运行时是真 node:zlib
declare module 'node:zlib' {
  export function deflateSync(data: Uint8Array): Uint8Array;
  export function deflateRawSync(data: Uint8Array): Uint8Array;
}

// version.spec 读 package.json 用
declare module 'node:fs' {
  export function readFileSync(path: URL, encoding: 'utf8'): string;
}
