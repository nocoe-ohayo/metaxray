# MetaXray

**Your photo knows where you live. MetaXray shows you exactly what it
carries, strips it, and proves it's gone — without uploading a single byte.**
**你的照片知道你住哪。MetaXray 把它藏的东西全摊开给你看，删干净，再证明删干净了——全程零上传。**

[![CI](https://github.com/nocoe-ohayo/metaxray/actions/workflows/ci.yml/badge.svg)](https://github.com/nocoe-ohayo/metaxray/actions/workflows/ci.yml)
[![CodeQL](https://github.com/nocoe-ohayo/metaxray/actions/workflows/codeql.yml/badge.svg)](https://github.com/nocoe-ohayo/metaxray/actions/workflows/codeql.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![TypeScript strict](https://img.shields.io/badge/TypeScript-strict-3178c6.svg)](tsconfig.json)
[![Runtime dependencies](https://img.shields.io/badge/runtime%20dependencies-0-brightgreen.svg)](package.json)
[![Zero upload](https://img.shields.io/badge/upload-0%20bytes-success.svg)](#guarantees--limits)

### ▶ [Try it in 10 seconds — live demo](https://nocoe-ohayo.github.io/metaxray/?demo=1)

No install, no file needed: the demo link loads a synthetic photo with
fake GPS/serial/XMP and runs the full audit → scrub → re-audit loop.
Or grab the **single-file build** (`npm run single` → `dist/metaxray.html`,
~83 KiB uncompressed, ~29 KiB gzipped) and double-click it — works offline. (Its CSP is slightly weaker
than the hosted build: inlining the script requires
`script-src 'unsafe-inline'`; `connect-src 'none'` is unchanged, so the
zero-upload guarantee is the same.)

![MetaXray demo: synthetic sample audited at residual score 100/100 with GPS/XMP/trailing findings, scrubbed, then re-audited at 0/100](docs/demo.gif)

Most "remove EXIF" tools make you upload the very photo you're trying to
protect, and the ones built into social apps quietly leave XMP packets,
PNG text chunks, WebP EXIF chunks, embedded thumbnails (which can show
the part you cropped out!), or bytes appended after the image ends.
MetaXray enumerates container segments/chunks/boxes with byte offsets
(not the inside of entropy-coded scan data, WebP animation sub-chunks, or
HEIF item payloads), scrubs at the byte level or by re-encoding, then
**re-audits the output with the same engine** — "removed" is an
executable assertion, not marketing. A Playwright test (Chromium,
load → sample → Mode A sanitize; localhost/blob/data URLs allowed)
asserts zero outbound requests; the page itself ships CSP
`connect-src 'none'`.

**Share card**: after a scrub, export a 1200×630 PNG card (scores and
rule IDs only — no filename, no coordinates, nothing to leak) and post
your before/after:

![MetaXray share card example: 100/100 before, 0/100 after re-audit, 0 bytes uploaded](docs/share-card.png)

Formats: **JPEG · PNG · WebP · HEIC/HEIF**, single file or batch.
Full threat model (A1–A4), invariants (I1–I3), and honest non-goals:
[`SPEC.md`](SPEC.md). 中文推广文案在 [`docs/promo/`](docs/promo/)。

## Why

"Remove EXIF" tools usually ask you to upload the very photo you're trying
to protect, and platform strippers routinely leave XMP packets, PNG text
chunks, WebP EXIF chunks, embedded thumbnails, or trailing bytes behind.
MetaXray enumerates container segments/chunks/boxes with byte offsets,
shows what it found,
scrubs it, then re-audits the output with the same engine so the claim
"removed" is an executable assertion, not marketing.

## Modes

- **Mode A — Lossless scrub**: drops metadata segments/chunks at the byte
  level; pixels untouched. Warns if EXIF orientation would be lost.
  Every byte is accounted for (image / structural / metadata / trailing /
  unaccounted): nonzero bytes no structure explains — gaps inside HEIC
  `mdat`, RIFF/PNG leftovers, JPEG marker fill — are reported
  (`META-UNACCOUNTED-010`) and zeroed or truncated by the scrub.
- **Mode B — Re-encode**: decodes (orientation baked in), redraws on a
  fresh canvas, re-encodes; reports size delta, latency, PSNR/RMSE.
  Declared dimensions over 40 MP are refused *before* decoding (each
  live RGBA buffer is 4 bytes/pixel and several are alive at once);
  the decoded bitmap is re-checked in case the header understated it.
- **HEIC/HEIF**: ISO-BMFF box walker — Exif/XMP items located via
  meta/iinf+iloc, udta ©xyz GPS, mvhd timestamps, colr ICC, trailing bytes.
  Lossless scrub zeroes metadata payloads in place (iloc offsets preserved).
- **Batch**: drop multiple files; bounded-concurrency Mode A audit +
  scrub + re-audit with per-file errors, a summary, and a download
  button per sanitized file. (Mode B re-encode is single-file only;
  the UI says so instead of silently downgrading.)
- **HTML/JSON report export**: standalone script-free report (single or
  batch). ⚠ It contains the original metadata values (GPS, serials,
  hashes) — **not** safe to post publicly. The share card (scores and
  rule IDs only) is the public-safe export.

## What it catches

| Rule | Severity | Examples |
|---|---|---|
| `META-GPS-001` | HIGH | GPS coordinates/timestamps, `©xyz`, GPS text chunks |
| `META-ID-002` | HIGH | camera/lens serials, owner, `ImageUniqueID` |
| `META-TIME-003` | MEDIUM | capture/modify timestamps, PNG `tIME`, HEIC `mvhd` |
| `META-DEV-004` | MEDIUM | make/model/software/lens/MakerNote |
| `META-XMP-005` | MEDIUM | XMP packets (incl. ExtendedXMP), edit history, document IDs |
| `META-THUMB-006` | MEDIUM | embedded thumbnails (EXIF, JFIF/JFXX, MPF index, HEIF thmb items) |
| `META-ICC-007` | LOW | ICC profiles (dropping may shift colors; "Keep ICC" checkbox to retain) |
| `META-TRAIL-008` | HIGH | bytes appended after EOI / IEND / RIFF / last box |
| `META-TEXT-009` | MEDIUM | comments, free text (any unclassified text key), unknown ancillary/APPn/chunks/boxes/items, padding boxes, duplicate singleton chunks (2nd IHDR/PLTE/gAMA/VP8X/ANIM…), nonzero WebP pad/reserved bytes, pHYs (LOW) |
| `META-UNACCOUNTED-010` | HIGH | nonzero bytes no segment/chunk/box/item extent explains (HEIC `mdat` gaps, container leftovers, marker fill) |

Residual score = `min(100, 35·HIGH + 15·MEDIUM + 5·LOW)`. Unknown metadata
carriers are guilty until proven innocent: if MetaXray cannot prove a
segment/chunk/box is rendering data, it reports and removes it.


> **Byte coverage, honestly:** the audit attributes every byte to
> image / structural / metadata / trailing / unaccounted, and the
> report (UI, JSON, HTML) shows the counts. "Accounted" is not
> "proven benign": entropy-coded scan data, quantization/Huffman
> table contents, codec config records (hvcC/av1C…), sample-entry
> interiors, and dimensions themselves are accounted wholesale
> because their interiors *are* the picture — they remain theoretical
> encoding channels, which is what Mode B re-encode is for. Coverage
> closes the gaps *between* known structures. Zero-filled gaps are
> counted as unaccounted but not scored (that is the state a scrub
> leaves behind). HEIC image sequences whose sample layout cannot be
> mapped exactly (e.g. fragmented `moof`) get `mdat` accounted
> wholesale with a warning, rather than zeroing unmapped frames.
>
> **Honest limit:** re-audit uses the same engine that scrubbed, so a
> carrier the parser cannot recognize would be missed twice — a 0 score
> means "nothing this engine knows remains", not a proof of absolute
> cleanliness. Unknown carriers are reported+removed to narrow that gap,
> and for high-stakes photos cross-check the output with `exiftool`.

## Architecture

```text
src/audit/      offset-aware JPEG/PNG/WebP/HEIC scanners, bounded EXIF
                parser, deterministic classifier, SHA-256 audit report
src/sanitize/   Mode A byte-level scrub · Mode B canvas re-encode + PSNR
src/verify/     closed-loop re-audit with the same engine (invariant I2)
src/batch/      bounded-concurrency multi-file audit/scrub/verify
src/report/     standalone script-free HTML report export
src/fixtures/   in-memory synthetic samples (fake GPS/serial/XMP, no PII)
tests/          vitest unit suite + Playwright zero-exfiltration e2e
```

Full threat model (A1–A4), invariants (I1–I3), and non-goals: `SPEC.md`.

## Run

```sh
npm install
npm run dev        # http://127.0.0.1:5173
npm test           # unit tests (vitest)
npm run typecheck  # tsc strict
npm run check      # typecheck + unit + production build
npm run bench      # synthetic-corpus benchmark
npm run single     # one self-contained dist/metaxray.html (~83 KiB uncompressed)
npm run demo       # build + open the ?demo=1 auto-run sample
npx playwright install --only-shell chromium   # one-time, for e2e
npm run test:e2e   # zero-exfiltration e2e against the production build
```

Drop a file, paste from clipboard, or click **Load synthetic sample** —
an in-memory JPEG with fake GPS/serial/XMP/trailing payload, no real PII.

## Guarantees & limits

- CSP `connect-src 'none'` (plus `form-action 'none'`), zero runtime
  dependencies, zero telemetry. A Playwright e2e test (Chromium only)
  intercepts requests/WebSockets across load → sample → Mode A sanitize
  against the production build and asserts zero outbound traffic
  (localhost/blob/data allowed) and zero CSP violations
  (`npm run test:e2e`, passing). Export clicks and Mode B are not
  covered by that test.
- Bounded parsing: 50 MiB cap, ≤4096 segments/chunks/boxes (same-kind
  runs coalesce), ≤4096 tags, ≤1024 findings (repeats aggregate),
  IFD depth/tag limits, cyclic-pointer guard.
- Out of scope (no claims made): pixel steganography, PRNU, quantization
  fingerprints in lossless mode, visual content, video/audio containers.
  See `SPEC.md` for the full threat model.

## Security & contributing

Found metadata that survives scrubbing unreported, a parser crash, or any
outbound request? That is a security bug — please report it privately per
[`SECURITY.md`](SECURITY.md), with synthetic samples only. Contributions
welcome; the ground rules (zero exfiltration, bounded parsing, report
what you scrub) are in [`CONTRIBUTING.md`](CONTRIBUTING.md). Release
history: [`CHANGELOG.md`](CHANGELOG.md).

## License

[MIT](LICENSE)

## nocoe 的 Android 安全工具箱

- **MetaXray**（本仓库）— 零上传图片元数据审计/清洗，浏览器本地跑，复查 100→0
- [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) — 国产 Android SDK 指纹库 + 检测 CLI，56 个 SDK
- [APKHawk](https://github.com/nocoe-ohayo/apkhawk) — 零依赖 APK 安全扫描 CLI，30 条规则，SARIF 输出
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 13 个 Agent Skills，让 AI 像 Android 安全研究员一样审计 APK
- [VulnTriage MCP](https://github.com/nocoe-ohayo/vulntriage-mcp) — 确定性漏洞分级 MCP 工具：评分/CVSS/查重/Jira 草稿
