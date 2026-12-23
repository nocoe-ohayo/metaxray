import { audit } from '../audit/index.js';
import { sanitizeLossless } from '../sanitize/lossless.js';
import { verify } from '../verify/verify.js';
import { summarizeReport, type PlainSummary } from '../report/summary.js';
import {
  formatExtension, MAX_FILE_BYTES,
  type AuditReport, type Finding, type Severity,
} from '../types.js';

// MetaXray CLI: the same audit/scrub engine as the web workbench, for
// terminals and CI. Local files only, zero upload, zero dependencies.
//
//   npx metaxray photo.jpg                 # scan, plain-language verdict
//   npx metaxray --json assets/            # machine-readable, for CI
//   npx metaxray --scrub --out-dir clean/ photo.avif
//
// Exit codes (CI contract):
//   0  no finding at/above --fail-on (default: high) and score within
//      --max-score when given
//   1  threshold exceeded (with --scrub: judged on the scrubbed output)
//   2  usage error, unreadable file, or unparseable image
//
// C2PA / AI provenance is kept by --scrub unless --strip-provenance is
// given: it is evidence about origin, so removing it is an explicit
// choice, never the default.

export const VERSION = '1.24.0';

export type FailOn = 'high' | 'medium' | 'low' | 'never';

export interface CliOptions {
  files: string[];
  json: boolean;
  failOn: FailOn;
  maxScore?: number;
  scrub: boolean;
  outDir?: string;
  keepIcc: boolean;
  stripProvenance: boolean;
  quiet: boolean;
}

export interface CliDeps {
  readFile(path: string): Promise<Uint8Array>;
  /** Size before reading: a multi-GB file must not be slurped into
   *  memory just to discover it exceeds the 50 MiB audit cap. */
  fileSize?(path: string): Promise<number>;
  writeFile(path: string, data: Uint8Array): Promise<void>;
  ensureDir(path: string): Promise<void>;
  /** 输出路径是否已存在（symlink 本身也算）。没有就只靠本轮去重。 */
  exists?(path: string): Promise<boolean>;
  isDirectory(path: string): Promise<boolean>;
  /** Recursive image-file listing for a directory argument. */
  listFiles(dir: string): Promise<string[]>;
  stdout(text: string): void;
  stderr(text: string): void;
}

export const HELP = `metaxray ${VERSION} — see what your photo carries, scrub it locally, prove it is gone.
Zero upload. Formats: JPEG, PNG, WebP, HEIC, AVIF, GIF, TIFF, SVG, MP4, MOV, MP3, FLAC, WAV, OGG, MKV, WebM, PDF, AVI, PSD, BMP, ICO, TGA, AIFF, MIDI, PNM, AU, RTF, DOCX, XLSX, PPTX, EPUB, ODT, ODS, ODP, EXR, WMA, WMV, ASF, HDR, JPEG XL.
Finds GPS, serials, thumbnails, hidden bytes, C2PA/AI prompts, and
tokens/keys/emails hiding in metadata (masked in the report).

Usage:
  metaxray [scan] <file-or-dir...> [options]
  npx metaxray photo.jpg
  npx metaxray --json assets/                 # CI-friendly report
  npx metaxray --scrub --out-dir clean/ *.jpg # write sanitized copies

Options:
  --json                  JSON report (contains metadata values — do not post publicly)
  --fail-on <level>       exit 1 when a finding is at/above: high (default), medium, low, never
  --max-score <0-100>     exit 1 when the residual score exceeds this
  --scrub                 also write Mode A sanitized copies and re-audit them
  --out-dir <dir>         scrub output directory (default: metaxray-sanitized)
  --keep-icc              keep the ICC colour profile when scrubbing
  --strip-provenance      remove C2PA Content Credentials / AI prompt+parameters
                          (kept by default — provenance is your call)
  -q, --quiet             one line per file
  -h, --help              this help
  -v, --version           version

Exit codes: 0 = within thresholds, 1 = threshold exceeded, 2 = usage/IO/parse error.
With --scrub the exit code judges the scrubbed output, not the original.
`;

const SEV_RANK: Record<Severity, number> = { HIGH: 3, MEDIUM: 2, LOW: 1 };
const FAIL_RANK: Record<FailOn, number> = { high: 3, medium: 2, low: 1, never: 99 };

export function exceedsThreshold(
  findings: Finding[], score: number, failOn: FailOn, maxScore?: number,
): boolean {
  if (maxScore !== undefined && score > maxScore) return true;
  return findings.some((f) => SEV_RANK[f.severity] >= FAIL_RANK[failOn]);
}

export function parseArgs(argv: string[]):
  | { ok: true; options: CliOptions }
  | { ok: false; error: string }
  | { ok: true; help: true }
  | { ok: true; version: true } {
  const options: CliOptions = {
    files: [], json: false, failOn: 'high', scrub: false,
    keepIcc: false, stripProvenance: false, quiet: false,
  };
  const args = [...argv];
  if (args[0] === 'scan') args.shift();
  let onlyFiles = false;
  let scrubExplicit = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (onlyFiles || !arg.startsWith('-') || arg === '-') {
      options.files.push(arg);
      continue;
    }
    const [flag, inline] = arg.includes('=')
      ? [arg.slice(0, arg.indexOf('=')), arg.slice(arg.indexOf('='))] as const
      : [arg, undefined] as const;
    const value = (): string | null => {
      if (inline !== undefined) return inline.slice(1) || null;
      const next = args[i + 1];
      // A following flag is not a value: --out-dir --json used to
      // create a directory literally named --json, and a missing
      // --max-score value became Number(null) === 0.
      if (next === undefined || next.startsWith('--')) return null;
      i++;
      return next;
    };
    // 布尔 flag 带 =false/0/no 得真的关掉。以前 --scrub=false
    // 照样 scrub，inline 值直接被无视了，坑。
    const boolVal = (): boolean | null => {
      if (inline === undefined) return true;
      const v = inline.slice(1).toLowerCase();
      if (['true', '1', 'yes'].includes(v)) return true;
      if (['false', '0', 'no'].includes(v)) return false;
      return null;
    };
    const boolOrErr = (): boolean | { error: string } => {
      const v = boolVal();
      return v === null ? { error: `${flag} takes true/false, got ${inline!.slice(1)}` } : v;
    };
    switch (flag) {
      case '--': onlyFiles = true; break;
      case '-h': case '--help': {
        const v = boolOrErr();
        if (typeof v !== 'boolean') return { ok: false, error: v.error };
        if (v) return { ok: true, help: true };
        break;
      }
      case '-v': case '--version': {
        const v = boolOrErr();
        if (typeof v !== 'boolean') return { ok: false, error: v.error };
        if (v) return { ok: true, version: true };
        break;
      }
      case '--json': case '--scrub': case '--keep-icc':
      case '--strip-provenance': case '--keep-provenance':
      case '-q': case '--quiet': {
        const v = boolOrErr();
        if (typeof v !== 'boolean') return { ok: false, error: v.error };
        if (flag === '--json') options.json = v;
        else if (flag === '--scrub') { options.scrub = v; scrubExplicit = true; }
        else if (flag === '--keep-icc') options.keepIcc = v;
        else if (flag === '--strip-provenance') options.stripProvenance = v;
        else if (flag === '--keep-provenance') options.stripProvenance = !v;
        else options.quiet = v;
        break;
      }
      case '--fail-on': {
        const v = value()?.toLowerCase();
        if (v !== 'high' && v !== 'medium' && v !== 'low' && v !== 'never') {
          return { ok: false, error: '--fail-on needs one of: high, medium, low, never' };
        }
        options.failOn = v;
        break;
      }
      case '--max-score': {
        const raw = value();
        const v = raw === null ? Number.NaN : Number(raw);
        if (!Number.isFinite(v) || v < 0 || v > 100) {
          return { ok: false, error: '--max-score needs a number between 0 and 100' };
        }
        options.maxScore = v;
        break;
      }
      case '--out-dir': {
        const v = value();
        if (!v) return { ok: false, error: '--out-dir needs a directory path' };
        options.outDir = v;
        // --scrub=false 明说了不 scrub，out-dir 不能又给打开
        if (!scrubExplicit) options.scrub = true;
        break;
      }
      default:
        return { ok: false, error: `unknown option: ${flag}` };
    }
  }
  if (options.files.length === 0) {
    return { ok: false, error: 'no files given' };
  }
  return { ok: true, options };
}

interface FileResult {
  file: string;
  ok: boolean;
  report?: AuditReport;
  summary?: PlainSummary;
  scrub?: {
    output: string;
    removedSegments: string[];
    warnings: string[];
    postScrubScore: number;
    retainedFindings: Finding[];
    highRiskCleared: boolean;
    integrityVerified: boolean;
  };
  error?: { code: string; message: string };
}

const MAX_CLI_FILES = 1000;
const baseName = (path: string): string =>
  path.split(/[\\/]/).pop() ?? path;
const joinPath = (dir: string, name: string): string =>
  dir.endsWith('/') || dir.endsWith('\\') ? `${dir}${name}` : `${dir}/${name}`;

// 目录递归收集图片。symlink 要跟：以前 Dirent.isFile() 对 symlink
// 是 false，链接进来的照片全被静默跳过。目录 symlink 防环
// （realpath 记一下），坏链跳过。
export interface DirEntryLike {
  name: string;
  isDirectory(): boolean;
  isFile(): boolean;
  isSymbolicLink(): boolean;
}
export interface ListFsLike {
  readdir(dir: string): Promise<DirEntryLike[]>;
  stat(path: string): Promise<{ isDirectory(): boolean; isFile(): boolean }>;
  realpath?(path: string): Promise<string>;
}
const IMAGE_EXT = /\.(jpe?g|png|webp|heic|heif|avif|gif|tiff?|svg|mp4|m4v|mov|mp3|flac|wav|ogg|oga|opus|mkv|mka|mks|webm|pdf|avi|psd|bmp|ico|cur|tga|icb|vda|vst|aiff|aif|aifc|mid|midi|kar|pnm|pbm|pgm|ppm|pam|au|snd|rtf|docx|xlsx|pptx|epub|odt|ods|odp|exr|wma|wmv|asf|hdr|pic|jxl)$/i;
const SKIP_DIRS = new Set(['node_modules', '.git', 'dist', 'dist-cli']);
export async function collectImageFiles(
  dir: string, fs: ListFsLike, maxFiles = MAX_CLI_FILES + 1,
): Promise<string[]> {
  const out: string[] = [];
  const seenDirs = new Set<string>();
  const walk = async (current: string, depth = 0): Promise<void> => {
    // Stop at the cap instead of collecting a whole huge tree first;
    // depth cap keeps pathological nesting off the stack.
    if (out.length >= maxFiles || depth > 64) return;
    if (fs.realpath) {
      try {
        const real = await fs.realpath(current);
        if (seenDirs.has(real)) return;
        seenDirs.add(real);
      } catch { return; }
    }
    const entries = await fs.readdir(current);
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (out.length >= maxFiles) return;
      const path = current.endsWith('/') ? `${current}${entry.name}` : `${current}/${entry.name}`;
      let isDir = entry.isDirectory();
      let isFile = entry.isFile();
      if (entry.isSymbolicLink()) {
        try {
          const st = await fs.stat(path);
          isDir = st.isDirectory(); isFile = st.isFile();
        } catch { continue; } // 坏链
      }
      if (isDir) {
        if (!SKIP_DIRS.has(entry.name)) await walk(path, depth + 1);
      } else if (isFile && IMAGE_EXT.test(entry.name)) {
        out.push(path);
      }
    }
  };
  await walk(dir);
  return out;
}

async function processFile(
  file: string, options: CliOptions, deps: CliDeps,
  claimedOutputs: Set<string>,
): Promise<FileResult> {
  let bytes: Uint8Array;
  try {
    if (deps.fileSize) {
      const size = await deps.fileSize(file);
      if (size > MAX_FILE_BYTES) {
        return { file, ok: false, error: { code: 'TOO_LARGE',
          message: `File exceeds ${MAX_FILE_BYTES} byte limit (${size} bytes)` } };
      }
    }
    bytes = await deps.readFile(file);
  } catch (e) {
    return { file, ok: false, error: { code: 'IO', message: e instanceof Error ? e.message : String(e) } };
  }
  const audited = await audit(bytes);
  if (!audited.ok) return { file, ok: false, error: audited.error };
  const report = audited.value;
  const result: FileResult = { file, ok: true, report, summary: summarizeReport(report) };
  if (!options.scrub) return result;

  const scrubbed = sanitizeLossless(bytes, {
    keepIcc: options.keepIcc,
    keepProvenance: !options.stripProvenance,
  });
  if (!scrubbed.ok) return { ...result, ok: false, error: scrubbed.error };
  const receipt = await verify(report, scrubbed.value.bytes);
  if (!receipt.ok) return { ...result, ok: false, error: receipt.error };
  if (!receipt.value.integrity_verified) {
    // 输出坏了就报错、不写文件，别报 ok
    return { ...result, ok: false, error: { code: 'MALFORMED',
      message: 'scrub output failed integrity check (structural damage); not written' } };
  }
  const outDir = options.outDir ?? 'metaxray-sanitized';
  const stem = baseName(file).replace(/\.[^.]*$/, '') || 'sanitized';
  // Extension follows the actual format: AVIF in -> .avif out.
  // 同名不覆盖：a/photo.jpg 和 b/photo.jpg 各一份，输出目录里
  // 已有的文件（包括 symlink）也不动，自动加 -2/-3。
  const ext = formatExtension(report.format);
  let output = joinPath(outDir, `${stem}.sanitized.${ext}`);
  for (let n = 2; claimedOutputs.has(output)
      || (deps.exists ? await deps.exists(output) : false); n++) {
    output = joinPath(outDir, `${stem}.sanitized-${n}.${ext}`);
  }
  claimedOutputs.add(output);
  try {
    await deps.ensureDir(outDir);
    await deps.writeFile(output, scrubbed.value.bytes);
  } catch (e) {
    return { ...result, ok: false, error: { code: 'IO', message: e instanceof Error ? e.message : String(e) } };
  }
  result.scrub = {
    output,
    removedSegments: scrubbed.value.removedSegments,
    warnings: scrubbed.value.warnings,
    postScrubScore: receipt.value.post_scrub_residual_score,
    retainedFindings: receipt.value.retained_findings,
    highRiskCleared: receipt.value.high_risk_cleared,
    integrityVerified: receipt.value.integrity_verified,
  };
  return result;
}

// Filenames and metadata keys are attacker-controlled: strip C0/C1
// controls and bidi overrides so a crafted name cannot inject ANSI
// escapes or spoof lines in terminal output.
const termSafe = (text: string): string =>
  text.replace(/[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]/g, '?');

function renderText(results: FileResult[], options: CliOptions): string {
  const out: string[] = [];
  for (const r of results) {
    if (!r.ok || !r.report || !r.summary) {
      out.push(`${r.file}: ERROR ${r.error?.code ?? ''} ${r.error?.message ?? 'unknown error'}`);
      continue;
    }
    const effective = r.scrub
      ? { findings: r.scrub.retainedFindings, score: r.scrub.postScrubScore }
      : { findings: r.report.findings, score: r.report.residual_score };
    const failed = exceedsThreshold(
      effective.findings, effective.score, options.failOn, options.maxScore);
    out.push(`${failed ? 'FAIL' : 'ok  '} ${r.file} — ${r.summary.headline}`);
    out.push(`     ${r.summary.fileLine} · residual score ${r.report.residual_score}/100`
      + (r.scrub ? ` -> ${r.scrub.postScrubScore}/100 after scrub` : ''));
    if (options.quiet) continue;
    for (const line of r.summary.lines) out.push(`     - ${line}`);
    for (const item of r.summary.preview) {
      out.push(`     ${item.label}: ${item.value}`);
    }
    for (const f of r.report.findings) {
      out.push(`     ${f.severity.padEnd(6)} ${f.ruleId} ${f.key} @${f.offset} (${f.length}B) ${f.preview}`);
    }
    if (r.scrub) {
      out.push(`     scrubbed -> ${r.scrub.output}`
        + ` (removed: ${r.scrub.removedSegments.join(', ') || 'nothing'};`
        + ` high-risk cleared: ${r.scrub.highRiskCleared})`);
      for (const w of r.scrub.warnings) out.push(`     warning: ${w}`);
      if (r.scrub.retainedFindings.length > 0) {
        out.push('     retained after scrub: '
          + r.scrub.retainedFindings.map((f) => `${f.ruleId} ${f.key}`).join(', '));
      }
    }
  }
  const failedCount = results.filter((r) => r.ok && r.report && exceedsThreshold(
    r.scrub ? r.scrub.retainedFindings : r.report.findings,
    r.scrub ? r.scrub.postScrubScore : r.report.residual_score,
    options.failOn, options.maxScore)).length;
  const errorCount = results.filter((r) => !r.ok).length;
  out.push(`metaxray: ${results.length} file(s), ${failedCount} over threshold, ${errorCount} error(s)`);
  return out.map(termSafe).join('\n') + '\n';
}

/** Run the CLI. Returns the process exit code; never throws. */
export async function runCli(argv: string[], deps: CliDeps): Promise<number> {
  const parsed = parseArgs(argv);
  if (!parsed.ok) {
    deps.stderr(`metaxray: ${parsed.error}\n\n${HELP}`);
    return 2;
  }
  if ('help' in parsed) { deps.stdout(HELP); return 0; }
  if ('version' in parsed) { deps.stdout(`metaxray ${VERSION}\n`); return 0; }
  const options = parsed.options;

  const files: string[] = [];
  for (const input of options.files) {
    let isDir = false;
    try {
      isDir = await deps.isDirectory(input);
    } catch {
      isDir = false; // readFile below reports the real IO error
    }
    if (isDir) {
      try {
        files.push(...await deps.listFiles(input));
      } catch (e) {
        deps.stderr(`metaxray: cannot list ${input}: ${e instanceof Error ? e.message : String(e)}\n`);
        return 2;
      }
    } else {
      files.push(input);
    }
  }
  if (files.length === 0) {
    deps.stderr('metaxray: no image files found in the given paths\n');
    return 2;
  }
  if (files.length > MAX_CLI_FILES) {
    deps.stderr(`metaxray: ${files.length} files exceeds the ${MAX_CLI_FILES}-file cap\n`);
    return 2;
  }

  const results: FileResult[] = [];
  const claimedOutputs = new Set<string>();
  for (const file of files) {
    results.push(await processFile(file, options, deps, claimedOutputs));
  }
  const anyError = results.some((r) => !r.ok);
  const anyOver = results.some((r) => r.ok && r.report && exceedsThreshold(
    r.scrub ? r.scrub.retainedFindings : r.report.findings,
    r.scrub ? r.scrub.postScrubScore : r.report.residual_score,
    options.failOn, options.maxScore));
  const exitCode = anyError ? 2 : anyOver ? 1 : 0;

  if (options.json) {
    deps.stdout(JSON.stringify({
      tool: 'metaxray',
      version: VERSION,
      failOn: options.failOn,
      ...(options.maxScore !== undefined ? { maxScore: options.maxScore } : {}),
      exitCode,
      results: results.map((r) => ({
        file: r.file,
        ok: r.ok,
        ...(r.summary ? { summary: r.summary } : {}),
        ...(r.report ? { report: r.report } : {}),
        ...(r.scrub ? { scrub: r.scrub } : {}),
        ...(r.error ? { error: r.error } : {}),
      })),
    }, null, 2) + '\n');
  } else {
    deps.stdout(renderText(results, options));
  }
  return exitCode;
}
