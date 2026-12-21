# MetaXray — Specification

Verifiable, zero-exfiltration, dual-mode client-side media metadata auditing
and sanitization workbench. TypeScript strict mode, browser runtime
(Canvas / Web Crypto), Node test harness. Zero runtime dependencies.

## Threat model

- **A1 Network observer / malicious sanitization service** — harvests media
  uploaded to cloud metadata removers. Mitigated by 100% local processing,
  CSP `connect-src 'none'`, no CDN/telemetry, and a Playwright
  network-interception test asserting zero outbound requests (I1).
- **A2 Incomplete platform stripper** — removes primary EXIF but leaves XMP,
  PNG text chunks, WebP EXIF/XMP chunks, thumbnails, MakerNotes. Mitigated
  by offset-aware structural scanners for JPEG/PNG/WebP that enumerate
  container segments/chunks/boxes (not scan-data or item-payload
  interiors), not just EXIF. HEIC/HEIF metadata hides in
  meta/iinf+iloc items inside mdat, udta, and mvhd timestamps — all walked.
- **A3 Malformed/adversarial input** — truncated headers, cyclic IFD
  pointers, overflow lengths, decompression bombs. Mitigated by bounded
  parsing (I3): 50 MiB cap, ≤ 4096 segments/chunks/boxes per file
  (consecutive same-kind runs coalesce), ≤ 4096 tags, ≤ 1024 findings
  (repeats aggregate), IFD depth ≤ 4, visited-offset set,
  bounds-checked reads, structured `Result<T, AuditError>` (no throws, no
  empty catch). Compressed PNG text (`zTXt`) is reported, never inflated
  during audit.
- **A4 Forensic analyst** — inspects output with exiftool/hex editors.
  Mitigated by closed-loop re-audit with the same engine (I2) and explicit
  residual reporting instead of overclaiming.

## Invariants

- **I1 Zero exfiltration**: no media/filename/hash/metadata leaves the
  browser. CSP in `index.html`; e2e test `tests/e2e/zero-exfil.spec.ts`.
- **I2 Deterministic re-audit closure**: `verify()` re-audits sanitized
  bytes with the exact same parser; Mode A reports anything it could not
  remove; tests assert zero HIGH findings after scrubbing all four formats.
  Known blind spot: same-engine closure cannot catch a carrier the parser
  does not recognize (missed in both passes); mitigated by reporting and
  removing unknown carriers, and users are told to cross-check with
  exiftool for high-stakes cases. A 0 score is not an absolute guarantee.
- **I3 Safe bounded parsing**: see A3 above.

## Leakage taxonomy

1. **Eliminable container metadata** — EXIF IFDs, GPS, MakerNotes, XMP,
   IPTC, JPEG APPn/COM, PNG tEXt/iTXt/zTXt/eXIf/tIME, WebP EXIF/XMP chunks,
   embedded thumbnails, trailing bytes after EOI/IEND/RIFF, HEIF Exif/XMP
   items, udta ©xyz/©day, uuid boxes, mvhd/tkhd/mdhd timestamps.
2. **Policy-dependent** — ICC profiles (dropping may shift colors; opt-in
   keep), Orientation (Mode A warns; Mode B bakes rotation into pixels),
   DPI/resolution tags.
3. **Out of scope** — pixel-domain steganography, PRNU, quantization-table
   fingerprints (lossless mode), dimensions/aspect, invisible watermarks,
   visual content, OS/filesystem metadata. MetaXray makes **no** claim
   against these.

## Rules

| Rule | Severity | Trigger |
|---|---|---|
| META-GPS-001 | HIGH | any GPS field |
| META-ID-002 | HIGH | serial numbers, owner, ImageUniqueID |
| META-TIME-003 | MEDIUM | capture/modify timestamps, offsets |
| META-DEV-004 | MEDIUM | make/model/software/lens/MakerNote |
| META-XMP-005 | MEDIUM | XMP history/creator/IDs |
| META-THUMB-006 | MEDIUM | embedded thumbnail |
| META-ICC-007 | LOW | ICC profile |
| META-TRAIL-008 | HIGH | bytes past logical EOF |
| META-TEXT-009 | MEDIUM (pHYs: LOW) | free-text / unclassified tags / unknown metadata carriers (COM, text chunks, unknown ancillary/APPn/chunks/boxes/items, padding boxes) |

Residual score = `min(100, 35·HIGH + 15·MEDIUM + 5·LOW)`.

## Modes

- **Mode A — Lossless structural scrubbing**: byte-level segment/chunk
  removal; pixel bitstream untouched. WebP VP8X feature flags are cleared
  and RIFF size recomputed. HEIC cannot drop boxes (iloc holds absolute
  offsets into mdat), so metadata payloads are zeroed in place and trailing
  bytes truncated; box sizes/offsets are preserved.
- **Batch**: `processBatch()` audits/scrubs/verifies many files with bounded
  concurrency; per-file structured errors, order preserved, summary counts.
- **HTML report**: `renderHtmlReport()` / `renderBatchHtmlReport()` emit a
  standalone, script-free, CSP-locked HTML receipt; all file-derived text
  is HTML-escaped (metadata previews are attacker-controlled).
- **Mode B — Re-encode**: `createImageBitmap({imageOrientation:'from-image'})`
  → fresh canvas → JPEG/PNG/WebP. Reports size delta, latency, PSNR/RMSE;
  warns below 35 dB.

## Non-goals / known limits

- HEIC/HEIF/AVIF brands are parsed via the ISO-BMFF box walker
  (`src/audit/formats/isobmff.ts`); other ISO-BMFF brands (mp4/mov video,
  audio) are rejected, not guessed. Multi-extent HEIF items are scrubbed
  but their content is not parsed. ISO-BMFF has no EOF marker, so appended
  payload after ftyp+mdat is reported as trailing bytes (a truncated final
  box looks identical; both are flagged).
- HEIC Mode B depends on browser HEIC decode support; Mode A always works.
- Mode A cannot fix orientation; it warns instead of silently rotating.
- Unknown carriers are guilty until proven innocent: unknown PNG
  ancillary/critical chunks, spec-length-violating rendering ancillaries,
  unknown WebP chunks, unknown/oversized JPEG APPn segments (incl. JFIF
  thumbnails and non-canonical APP14), unknown HEIC top-level boxes,
  non-image HEIF items (non-XML mime, thumbnails, unknown types),
  `keys`/`ilst`, infe item names, and HEIC `free`/`skip` padding are
  reported (META-TEXT-009) and removed/zeroed. Rendering data at spec
  length (tRNS/gAMA/cHRM/sRGB/APNG, canonical JFIF/APP14, HEIC
  nclx/nclc colr, irot) is retained.
- HEIF items referenced outside the file (`iloc` data_reference_index != 0
  or construction_method != 0) are reported as warnings and never parsed
  or zeroed — their extents are not file offsets.
- `integrity_verified` is a structural check (output re-parses, carries
  image data, no missing-EOI/IEND or CRC damage), not a pixel decode.
- Synthetic fixtures are structurally valid containers for the audit engine;
  the JPEG/PNG/WebP pixel payloads are minimal placeholders, so Mode B
  fidelity numbers require real photos.
