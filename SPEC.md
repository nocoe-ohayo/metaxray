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
  by offset-aware structural scanners for JPEG/PNG/WebP/GIF/TIFF that
  enumerate container segments/chunks/boxes/blocks/IFD entries (not
  scan-data or item-payload interiors), not just EXIF. HEIC/HEIF
  metadata hides in meta/iinf+iloc items inside mdat, udta, and mvhd
  timestamps — all walked.
- **A3 Malformed/adversarial input** — truncated headers, cyclic IFD
  pointers, overflow lengths, decompression bombs. Mitigated by bounded
  parsing (I3): 50 MiB cap, ≤ 4096 segments/chunks/boxes per file
  (consecutive same-kind runs coalesce), ≤ 4096 tags, ≤ 1024 findings
  (repeats aggregate), IFD depth ≤ 4, visited-offset set,
  bounds-checked reads, structured `Result<T, AuditError>` (no throws, no
  empty catch). Compressed PNG text (`zTXt`) is reported, never inflated
  during audit. Mode B refuses declared dimensions over 40 MP before
  `createImageBitmap` allocates anything, and re-checks the decoded
  bitmap (headers can understate); 40 MP is ~160 MiB per RGBA buffer
  with several buffers live at once.
- **A4 Forensic analyst** — inspects output with exiftool/hex editors.
  Mitigated by closed-loop re-audit with the same engine (I2) and explicit
  residual reporting instead of overclaiming.

## Invariants

- **I1 Zero exfiltration**: no media/filename/hash/metadata leaves the
  browser. CSP in `index.html`; e2e test `tests/e2e/zero-exfil.spec.ts`.
- **I2 Deterministic re-audit closure**: `verify()` re-audits sanitized
  bytes with the exact same parser; Mode A reports anything it could not
  remove; tests assert zero HIGH findings after scrubbing all seven formats.
  Known blind spot: same-engine closure cannot catch a carrier the parser
  does not recognize (missed in both passes); mitigated by reporting and
  removing unknown carriers, and users are told to cross-check with
  exiftool for high-stakes cases. A 0 score is not an absolute guarantee.
- **I3 Safe bounded parsing**: see A3 above.

## Leakage taxonomy

1. **Eliminable container metadata** — EXIF IFDs, GPS, MakerNotes, XMP,
   IPTC, JPEG APPn/COM, PNG tEXt/iTXt/zTXt/eXIf/tIME, WebP EXIF/XMP chunks,
   GIF comment/plain-text/application extensions (incl. XMP Data and
   ICCRGBG1), TIFF metadata tags/XMLPacket/IPTC/Photoshop IRB/Exif+GPS
   sub-IFDs/thumbnail pages/SubIFDs/unknown tags, embedded thumbnails,
   trailing bytes after EOI/IEND/RIFF/GIF trailer, HEIF Exif/XMP
   items, udta ©xyz/©day, uuid boxes, mvhd/tkhd/mdhd timestamps.
2. **Policy-dependent** — ICC profiles (dropping may shift colors; opt-in
   keep), Orientation (Mode A warns; Mode B bakes rotation into pixels),
   DPI/resolution tags, and C2PA / AI-generation provenance (evidence
   about origin: reported under META-C2PA-011 / META-AI-012, dedicated
   carriers kept by default, stripped only on explicit user choice;
   provenance inside XMP/EXIF packets is removed with the packet, and
   Mode B re-encode drops it with a warning).
3. **Out of scope** — pixel-domain steganography, PRNU, quantization-table
   fingerprints (lossless mode), dimensions/aspect, invisible watermarks,
   visual content, OS/filesystem metadata. MetaXray makes **no** claim
   against these.

## Rules

| Rule | Severity | Trigger |
|---|---|---|
| META-GPS-001 | HIGH / MEDIUM / LOW | all GPS fields (EXIF GPS IFD, XMP GPS, ©xyz, GPS text) aggregated into one finding: HIGH for real coordinates, MEDIUM for altitude/timestamp-only GPS, LOW for empty/zero coordinates or GPS structure alone |
| META-ID-002 | HIGH | serial numbers, camera owner name (EXIF 0xa430, XMP OwnerName), artist/author, ImageUniqueID |
| META-TIME-003 | MEDIUM | capture/modify timestamps, offsets |
| META-DEV-004 | MEDIUM | make/model/software/lens/MakerNote |
| META-XMP-005 | MEDIUM | XMP history/creator/IDs (GPS/owner fields inside XMP are extracted and graded under META-GPS-001 / META-ID-002) |
| META-THUMB-006 | MEDIUM | embedded thumbnail |
| META-ICC-007 | LOW | ICC profile |
| META-TRAIL-008 | HIGH | bytes past logical EOF |
| META-TEXT-009 | MEDIUM (pHYs: LOW) | free-text / unclassified tags / unknown metadata carriers (COM, text chunks, unknown ancillary/APPn/chunks/boxes/items, padding boxes, duplicate singleton chunks, nonzero pad/reserved bytes) |
| META-UNACCOUNTED-010 | HIGH | nonzero bytes no segment/chunk/box/item-or-sample extent explains |
| META-C2PA-011 | MEDIUM | C2PA manifest / Content Credentials (structure-verified JUMBF or strong manifest markers); kept by default, stripped only on request |
| META-AI-012 | MEDIUM | AI generation parameters (SD/ComfyUI/NovelAI/InvokeAI prompts+settings, IPTC digitalSourceType); kept by default, stripped only on request |
| META-SECRET-013 | HIGH (email: MEDIUM) | credential-shaped text in metadata/trailing/unaccounted bytes or decoded tag values: GitHub/AWS/OpenAI/Anthropic/Google/Slack/Stripe keys, private-key blocks, JWTs, bearer tokens, URLs with passwords, password=/api_key= assignments, Luhn-valid card numbers, email addresses. Report shows a masked form only and redacts the raw value from tag values and previews |

Residual score = `min(100, 35·HIGH + 15·MEDIUM + 5·LOW)`.

## Byte coverage

Every audit attributes each byte of the file to image, structural,
metadata, or trailing, based on the enumerated segments/chunks/boxes
plus HEIF item extents (`iloc`) and image-sequence sample extents
(`stco`/`co64` + `stsz`/`stz2` + `stsc`). Bytes no structure explains
are **unaccounted**: HEIC `mdat`/`idat` gaps between extents, leftover
bytes inside a RIFF size or after the last PNG chunk, JPEG marker fill
bytes. Nonzero unaccounted bytes produce META-UNACCOUNTED-010 (HIGH);
Mode A zeroes them in place (HEIC, where offsets must not shift) or
drops/truncates them (JPEG/PNG/WebP rebuilds). Zero unaccounted bytes
are counted in `byte_coverage` (UI, JSON receipt, HTML report) but not
scored — a scrubbed HEIC gap is still structurally unaccounted, just
empty. If a sequence's sample layout cannot be mapped exactly
(fragmented `moof`, inconsistent tables), `mdat` is accounted wholesale
as image data with a warning and its gaps are *not* zeroed: destroying
unmapped frames would be worse than the gap channel, and the audit
says so instead of claiming coverage it does not have.

Accounted is not proven benign. Entropy-coded scan data, DQT/DHT
table contents, codec configuration records (`hvcC`/`av1C`/`avcC`) and
sample-entry interiors, ICC profiles kept by opt-in, grid/ispe values,
and dimensions/aspect are accounted wholesale because their interiors
are the picture; they remain theoretical encoding channels (see
out-of-scope list). Coverage proves there are no unexplained gaps
between known structures, nothing more.

## Modes

- **Mode A — Lossless structural scrubbing**: byte-level segment/chunk
  removal; pixel bitstream untouched. WebP VP8X feature flags are cleared
  and RIFF size recomputed. HEIC cannot drop boxes (iloc holds absolute
  offsets into mdat), so metadata payloads are zeroed in place and trailing
  bytes truncated; box sizes/offsets are preserved. Duplicate singleton
  chunks (PNG IHDR/PLTE/rendering ancillaries, WebP VP8X/ANIM/image
  chunks) keep only the first copy; nonzero WebP pad bytes and VP8X
  reserved bytes/flag bits are zeroed; JPEG DAC/DHP/EXP must tile their
  fixed forms exactly or are rebuilt canonical. GIF keeps header/colour
  tables, canonical graphic-control and NETSCAPE/ANIMEXTS loop blocks and
  image blocks; every other extension drops. TIFF is rebuilt from
  rendering tags only (strip/tile payloads copied byte-for-byte, offsets
  recomputed, BigTIFF rewritten as classic); unlocatable strip/tile
  extents are a structured scrub error, never a guess.
- **Batch**: `processBatch()` audits/scrubs/verifies many files with bounded
  concurrency; per-file structured errors, order preserved, summary counts.
- **CLI**: `npx metaxray` (`src/cli/`, plain tsc emit, zero runtime
  dependencies) scans files/directories with the same engine, prints the
  plain-language summary, optionally `--scrub`s to an output directory,
  and exits 0/1/2 for CI (`--fail-on`, `--max-score`; scrubbed output is
  what gets judged). `--json` emits the full report plus summary.
- **Plain-language summary**: `summarizeReport()` turns findings into a
  one-sentence verdict (clean / choice / caution / danger), plain lines
  about what a stranger would learn, and a preview of actual values;
  rendered in the UI, HTML report and CLI above the findings table.
- **HTML report**: `renderHtmlReport()` / `renderBatchHtmlReport()` emit a
  standalone, script-free, CSP-locked HTML receipt; all file-derived text
  is HTML-escaped (metadata previews are attacker-controlled).
- **Mode B — Re-encode**: declared dimensions are checked against the
  40 MP cap before decoding, then
  `createImageBitmap({imageOrientation:'from-image'})`
  → fresh canvas → JPEG/PNG/WebP, with the decoded size re-checked.
  Reports size delta, latency, PSNR/RMSE; warns below 35 dB.

## Non-goals / known limits

- HEIC and AVIF are distinct formats over one ISO-BMFF box walker
  (`src/audit/formats/isobmff.ts`): `avif`/`avis`/MA1A/MA1B brands are
  AVIF, HEVC brands are HEIC, and codec-neutral `mif1`/`mif2`/`msf1`/
  `miaf` majors are decided by compatible brands, then by image item
  type (`av01` vs `hvc1`). AVIF audits, downloads (`.avif`,
  `image/avif`) and CLI output never use the HEIC name. Other ISO-BMFF
  brands (mp4/mov video, audio) are rejected, not guessed. Multi-extent HEIF items are scrubbed
  but their content is not parsed. ISO-BMFF has no EOF marker, so appended
  payload after ftyp+mdat is reported as trailing bytes (a truncated final
  box looks identical; both are flagged).
- HEIC/AVIF Mode B depends on browser decode support (output is JPEG);
  Mode A always works and preserves the format. Same for TIFF (most
  browsers cannot decode it; animated GIF flattens to the first frame).
- Mode A cannot fix orientation; it warns instead of silently rotating.
  (TIFF orientation is a rendering tag in the page IFD and is kept,
  like HEIC irot.)
- Unknown carriers are guilty until proven innocent: unknown PNG
  ancillary/critical chunks, spec-length-violating rendering ancillaries,
  unknown WebP chunks, unknown/oversized JPEG APPn segments (incl. JFIF
  thumbnails and non-canonical APP14), unknown HEIC top-level boxes,
  non-image HEIF items (non-XML mime, thumbnails, unknown types),
  `keys`/`ilst`, infe item names, and HEIC `free`/`skip` padding are
  reported (META-TEXT-009) and removed/zeroed. So are duplicate
  singleton chunks, nonzero WebP pad/reserved bytes, malformed JPEG
  DAC/DHP/EXP segments, count-driven HEIC box tails (stts/stsz/stco/
  elst/ipma/… past their last entry), and nonzero reserved FullBox
  flag bytes. Rendering data at spec length (tRNS/gAMA/cHRM/sRGB/APNG,
  canonical JFIF/APP14, HEIC nclx/nclc colr, irot) is retained; for
  duplicates the first copy is the one retained, and a second IHDR
  never rewrites the colour type or dimensions. Same rule for GIF
  extensions (only canonical GCE/loop blocks are rendering) and TIFF
  tags (unknown tags, SubIFDs and reduced-resolution pages drop; that
  can break exotic codec-private tags or a mask SubIFD, and the scrub
  says so).
- HEIF items referenced outside the file (`iloc` data_reference_index != 0
  or construction_method != 0) are reported as warnings and never parsed
  — their extents are not file offsets. Bytes sitting unreferenced in
  this file's `mdat` are still unaccounted and zeroed; referenced image
  extents are never touched by gap zeroing.
- `integrity_verified` is a structural check (output re-parses, carries
  image data, no missing-EOI/IEND or CRC damage), not a pixel decode.
- Synthetic fixtures are structurally valid containers for the audit engine;
  the JPEG/PNG/WebP pixel payloads are minimal placeholders, so Mode B
  fidelity numbers require real photos.
