# Changelog

All notable changes to MetaXray are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- GIF and TIFF are first-class formats. GIF: block walker over
  comment/plain-text/application extensions, including XMP
  (`XMP Data`, GPS extracted and graded HIGH) and ICC (`ICCRGBG1`,
  structure-checked for keep-ICC); NETSCAPE/ANIMEXTS loop blocks,
  graphic control (canonicalised) and image blocks are rendering and
  stay; missing trailer and unknown block introducers are findings.
  TIFF (classic and BigTIFF, either byte order): every IFD entry
  classified, Exif/GPS/Interop/SubIFD trees walked, XMLPacket XMP
  extracted, thumbnail pages/SubIFDs/unknown tags reported, byte
  coverage over header/IFDs/tag values/strip+tile data so stale-IFD
  gaps surface as unaccounted; Mode A rebuilds a classic TIFF from
  rendering tags only with strip/tile payloads copied byte-for-byte,
  and refuses when image extents cannot be located faithfully.
  Wired through UI accept list, CLI directory scan (`.gif`/`.tif`/
  `.tiff`), Mode B animation warning and benchmarks. 19 new unit
  tests (178 total), including hostile cyclic/implausible/OOB TIFFs.

- AVIF is a first-class format, no longer mislabelled HEIC: ftyp brand
  classification (`avif`/`avis`/MA1A/MA1B, codec-neutral `mif1` decided
  by compatible brands then `av01`/`hvc1` item type), `.avif` /
  `image/avif` export naming, AVIF wording in UI/scrub warnings.
- C2PA / AI-generation provenance detection (`META-C2PA-011`,
  `META-AI-012`): Content Credentials manifests (JPEG APP11 JUMBF, PNG
  `caBX`, HEIF/AVIF C2PA uuid box, XMP digitalSourceType) and SD /
  ComfyUI / NovelAI / InvokeAI prompt+parameters, previewed in the
  report. Dedicated provenance carriers are kept by default — removing
  proof of origin is the user's explicit choice (UI checkbox, CLI
  `--strip-provenance`), never automatic.
- Plain-language leak summary: one-sentence verdict, what a stranger
  would learn, and a preview of the actual values, in the UI, HTML
  report and CLI — not just the findings table.
- Node CLI (`npx metaxray`, `src/cli/`): scan files/directories,
  `--json`, `--scrub --out-dir`, `--fail-on` / `--max-score` with CI
  exit codes 0/1/2, zero runtime dependencies. Package is now
  publishable (`bin` + `files` + `prepublishOnly`); version 0.3.0.

### Fixed

- Laundering round: provenance words alone no longer earn keep-by-default
  (C2PA must be a structurally valid JUMBF manifest in a dedicated
  carrier — split APP11 segments are reassembled — and AI parameters
  must match a real parameter structure, compressed text included);
  HEIC/AVIF `aART`/`prft`/`Exif` box/nested `meta`/`dref` `url` now get
  findings and are scrubbed, and an empty `moof` no longer makes `mdat`
  wholesale-trusted; JPEG without EOI and PNG CRC mismatch / missing
  IEND are findings, not a clean 0 (scrub appends EOI/IEND and rewrites
  CRCs); PNG `tRNS` must fit the palette and position, `hIST` is
  reported and dropped; out-of-sequence / DRI-less JPEG restart markers
  are reported and normalised; "Keep ICC" only keeps structurally valid
  ICC profiles (JPEG segments reassembled, PNG iCCP inflated and
  checked); iloc extents overlapping image/structural data are clipped
  instead of zeroing the photo; scrub output that fails the integrity
  check is an error in batch/CLI/UI, never "ok"; Mode B's 40 MP guard
  uses the largest declared size anywhere (duplicate SOF/VP8X, fcTL,
  grid, tkhd, DNL...) and refuses unknown formats / missing dimensions
  instead of decoding blind; CLI `--scrub=false` really means no scrub,
  same-basename outputs get `-2`/`-3` instead of overwriting (existing
  files and symlinks included), and directory scans follow symlinks.
- GPS findings aggregate into one META-GPS-001 per file (was one HIGH
  per GPS field — seven for a single location), graded by content:
  HIGH for real coordinates, MEDIUM for altitude/timestamp-only GPS,
  LOW for empty/zero coordinates or GPS structure alone. GPS inside
  XMP (JPEG/PNG/WebP/HEIC packets, EXIF XMLPacket, HEIC meta/xml) is
  extracted, shown as decimal coordinates, and graded HIGH like EXIF
  GPS instead of hiding in the MEDIUM packet finding; XMP OwnerName
  likewise surfaces as CameraOwnerName. EXIF 0xa430 now parses as
  CameraOwnerName (was the raw `IFD00xa430` at MEDIUM) and grades HIGH
  under META-ID-002, as do Artist/Author tags. Share-card scores are
  clamped to 0-100, and batch `clearedFiles` no longer counts files
  that were never high-risk (which rendered a -200 cleared score).


- Byte-coverage accounting: every byte is attributed to image /
  structural / metadata / trailing, and nonzero bytes no structure
  explains (HEIC `mdat`/`idat` gaps between item extents, RIFF/PNG
  leftovers, JPEG marker fill) are reported as META-UNACCOUNTED-010
  (HIGH) and zeroed/truncated by Mode A; counts and percentage ride
  in the UI, JSON receipt (`byte_coverage`), and HTML report. HEIC
  image-sequence sample extents (stco/stsz/stsc) count as image data;
  unmappable/fragmented layouts account `mdat` wholesale with a
  warning instead of zeroing frames. Mode B now refuses declared
  dimensions over 40 MP *before* decoding (was 100 MP, checked only
  after decode) and re-checks the decoded bitmap. Duplicate singleton
  chunks (PNG IHDR/PLTE/rendering ancillaries, WebP VP8X/ANIM/image
  chunks) are reported and dropped, first copy kept — a second IHDR
  no longer rewrites colour type/dimensions. Nonzero WebP pad bytes
  and VP8X reserved bytes/flag bits are reported and zeroed; JPEG
  DAC/DHP/EXP fixed forms are validated and rebuilt canonical;
  count-driven HEIC box tails and reserved FullBox flags likewise.

- Second adversarial round: segment/chunk floods (262k empty COM) now
  coalesce and cap at 4096 segments / 4096 tags / 1024 aggregated
  findings; UI/HTML rendering and JSON export are capped. Progressive
  JPEG inter-scan APPn/COM, unknown JPEG markers, malformed
  SOF/DQT/DHT/SOS headers, PNG critical-chunk lengths (IHDR/PLTE/IEND,
  colour-type-aware tRNS, short fdAT), WebP ANMF sub-chunks and
  VP8X/ANIM lengths, HEIC nested unknown boxes, duplicate infe/iloc,
  idat-referenced items, infe content_type/tails, fixed-box tails,
  grid excess, and size-0 mdat trailing bytes are reported and
  removed/zeroed/rebuilt canonical. EXIF SubIFDs are walked,
  implausible counts reported, tag/warning caps enforced, malformed
  EXIF produces a finding instead of a clean score.

- Carriers that survived Mode A while re-audit reported 0: JFIF APP0
  thumbnails / oversized JFIF, non-canonical Adobe APP14, PNG rendering
  ancillaries at non-spec lengths, unknown PNG critical chunks, HEIC
  unknown top-level boxes, `keys`/`ilst`, non-XML mime / thumbnail /
  unknown-type HEIF items, and `infe` item names are now reported and
  removed/zeroed. Unclassified tags (e.g. PNG `HomeAddress`) classify as
  META-TEXT-009 instead of passing clean; `pHYs` is reported (LOW).
- HEIC `colr` with `nclx`/`nclc` primaries is no longer zeroed (only
  ICC-carrying `prof`/`rICC`); retained `irot` rotation is warned about.
- Batch: per-file download buttons for sanitized outputs; Mode B with a
  batch now says so instead of silently using Mode A. "Keep ICC"
  checkbox wired to Mode A/batch. UI ingest/sanitize race guards
  (generation checks, stale state cleared on failed/oversized ingest).
- Honest wording: HTML/JSON reports warn they contain original metadata
  values (share card is the public-safe export); share card before
  scrubbing shows "—", not a green 0; integrity is labelled structural
  re-parse only; README e2e/single-file-CSP/enumeration claims scoped.

## [0.2.0] - 2026-12-21

### Added

- Rule `META-TEXT-009` (MEDIUM): free-text and unknown metadata carriers
  (JPEG COM, PNG text Author/Title/…, unknown PNG ancillary chunks,
  unknown WebP chunks, unknown JPEG APPn segments, HEIC `free`/`skip`
  padding boxes) are now reported, not just dropped.
- JFXX thumbnail, ExtendedXMP, and MP Extension (MPF) detection in JPEG;
  `keepIcc` now keeps only actual `ICC_PROFILE` APP2 segments.
- VP8/VP8L dimension parsing for simple (non-VP8X) WebP files.
- Repository hardening: CI (Node 20/22 + Playwright zero-exfiltration e2e),
  CodeQL, Dependabot, issue/PR templates, SECURITY / CONTRIBUTING /
  CODE_OF_CONDUCT, MIT license.

### Fixed

- HEIC: a nested container leftover no longer truncates the file at that
  offset (it is zeroed in place; only top-level trailing bytes truncate).
- HEIC: `iloc` items with `data_reference_index != 0` or
  `construction_method != 0` are no longer parsed/zeroed as if their
  extents were absolute file offsets.
- WebP: a chunk crossing the RIFF boundary is treated as trailing payload
  instead of overlapping it; missing pad bytes are warned and clamped.
- EXIF: TIFF type sizes for SBYTE/SSHORT/SLONG/SRATIONAL/FLOAT/DOUBLE and
  signed value decoding; XMLPacket/IPTC/XP* tag names; stored ASCII tag
  values capped so hostile strings cannot bloat the JSON receipt.
- Mode B transcode never throws (structured errors), clamps quality to
  0.70–1.00, caps decoded pixels at 100 MP, reports the browser's actual
  output MIME, and warns on animation flattening / JPEG alpha flattening /
  unmeasured PSNR.
- Verify: `removed_findings` is a multiset diff; `integrity_verified`
  requires image data and no structural-damage warnings.
- Batch: NaN concurrency and throwing progress callbacks no longer sink
  the batch; audit-only `totalBytesOut` mirrors bytes-in.
- UI: ingest race guard, pre-read file/batch size limits, export filename
  follows the output MIME, deferred blob-URL revocation.

## [0.1.0] - 2026-12-21

### Added

- Offset-aware JPEG/PNG/WebP/HEIC structural scanners, bounded EXIF/GPS
  parser, deterministic rules META-GPS-001 … META-TRAIL-008, residual score.
- Mode A lossless byte-level scrubbing (HEIC payloads zeroed in place to
  preserve `iloc` offsets) and Mode B canvas re-encode with PSNR/RMSE.
- Closed-loop re-audit verification with JSON receipt; batch processing;
  standalone HTML report export; in-memory synthetic samples.
- Strict CSP (`connect-src 'none'`), zero runtime dependencies, and a
  Playwright e2e test asserting zero outbound requests.
