// Minimal Node.js surface for the CLI entry point. The project has
// zero runtime dependencies and no @types/node; the browser build
// never imports src/cli, and the CLI build (tsconfig.cli.json) only
// needs these declarations to typecheck.
declare module 'node:fs/promises' {
  export function readFile(path: string): Promise<Uint8Array>;
  export function writeFile(path: string, data: Uint8Array): Promise<void>;
  export function mkdir(path: string, opts: { recursive: boolean }): Promise<unknown>;
  export function stat(path: string): Promise<{ isDirectory(): boolean }>;
  export function readdir(
    path: string, opts: { withFileTypes: true },
  ): Promise<Array<{ name: string; isDirectory(): boolean; isFile(): boolean }>>;
}

declare const process: {
  argv: string[];
  exitCode: number | undefined;
  stdout: { write(text: string): void };
  stderr: { write(text: string): void };
};
