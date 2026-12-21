# Changelog

All notable changes to MetaXray are documented here.
Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/);
versioning follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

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
