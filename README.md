# metaxray

check what your photos leak (gps etc) and scrub it, runs in browser.

i made this because phone photos carry way more than the picture —
gps coordinates, camera serial numbers, timestamps, sometimes a little
embedded thumbnail of the part you cropped out. and most "remove exif"
sites want you to upload the photo to their server first, which kind of
defeats the point. so this one does everything locally in your browser.
nothing gets uploaded, there's no server to upload to. the page ships
CSP `connect-src 'none'` and there's a playwright test that fails if
the page tries to talk to the network.

**[try the demo](https://nocoe-ohayo.github.io/metaxray/?demo=1)** —
no file needed, it loads a fake photo with made-up gps/serial/xmp and
runs the whole check → scrub → check again loop. or build the
single-file version (`npm run single`, one html file, ~143 KiB) and
double-click it offline. its CSP is a bit weaker than the hosted one
(inlining the script needs `script-src 'unsafe-inline'`) but
`connect-src 'none'` stays, so still no uploading anything.

![demo: fake sample scores 100/100, gets scrubbed, re-checks at 0/100](docs/demo.gif)

[![CI](https://github.com/nocoe-ohayo/metaxray/actions/workflows/ci.yml/badge.svg)](https://github.com/nocoe-ohayo/metaxray/actions/workflows/ci.yml)
178 unit tests right now, plus the no-network e2e. MIT licensed.

## what it does

works on jpeg, png, webp, heic, avif, gif and tiff (avif gets
recognised by its ftyp brands and saved back as `.avif`, not
mislabelled heic). one file or a batch. browser or cli, same engine.

it walks the container structure (segments/chunks/boxes, with byte
offsets), tells you what it found in plain words first — like "don't
share this yet, it gives away more than the picture" plus the actual
coordinates/device/prompt it saw — then scrubs, then re-checks the
output with the same engine. that last part matters to me: "removed"
should be something the tool proves, not just claims.

two ways to scrub:

- **mode a, lossless** — cuts the metadata segments/chunks out at the
  byte level, pixels untouched. warns you if exif orientation would be
  lost (your photo might come out sideways, that's why). every byte
  gets accounted for as image / structural / metadata / trailing /
  unaccounted, and nonzero bytes nothing explains get reported and
  zeroed or truncated.
- **mode b, re-encode** — decodes, bakes orientation in, redraws on a
  fresh canvas, re-encodes. reports size change and psnr/rmse so you
  know what it cost. declared sizes over 40 MP get refused before
  decoding (rgba buffers are big and several are alive at once).
  single-file only, the ui says so instead of silently downgrading.

heic/avif are iso-bmff, so there's a box walker: exif/xmp items via
meta/iinf+iloc, `©xyz` gps, mvhd timestamps, icc, trailing bytes.
scrubbing zeroes metadata payloads in place so iloc offsets stay valid.

gif and tiff are the two formats people forget carry metadata too.
gif comments/plain-text/application extensions get walked block by
block — including the xmp (`XMP Data`) and icc (`ICCRGBG1`)
application extensions, gps and all — while the netscape loop block,
graphic control and image data stay. tiff is basically the exif
container with the photo still attached, so the walker classifies
every ifd entry (make/model/dates/artist, xmlpacket, iptc, photoshop
irb, exif/gps sub-ifds, thumbnail pages and subifds, unknown tags)
and mode a rebuilds a fresh tiff from the rendering tags only, strip/
tile payloads copied byte-for-byte, every offset recomputed. bigtiff
audits the same and scrubs down to classic tiff. gaps no structure
explains count as unaccounted, same as everywhere else — edited
tiffs love leaving the old ifd sitting in a gap.

c2pa content credentials and ai generation info (stable diffusion
parameters, comfyui prompt/workflow, novelai, invokeai) get their own
findings but are **kept by default** — that's proof of where an image
came from, not a leak, so removing it is your call (checkbox in the
ui, `--strip-provenance` in the cli). it has to be a real manifest /
real parameter structure though, writing "c2pa" in a random segment
earns nothing. provenance hiding inside xmp/exif packets goes away
with the packet, since keeping the packet would keep any gps in it.
mode b always drops provenance and says so.

you can also export a share card (1200×630 png, scores and rule ids
only — no filename, no coordinates) for posting before/after, and
html/json reports. careful with the reports: they contain the actual
metadata values, so don't post those publicly. the share card is the
safe one.

## what it catches

score is `min(100, 35·HIGH + 15·MEDIUM + 5·LOW)`. unknown metadata
carriers are guilty until proven innocent: if it can't prove a
segment/chunk/box is rendering data, it reports it and removes it.

- `META-GPS-001` — gps from exif, xmp, `©xyz`, plain text, all rolled
  into one finding with the coordinates. HIGH for a real position,
  MEDIUM for altitude/timestamp only, LOW for empty/zero coords.
- `META-ID-002` HIGH — camera/lens serials, owner name, artist/author,
  `ImageUniqueID`.
- `META-TRAIL-008` HIGH — bytes appended after the image supposedly ends.
- `META-UNACCOUNTED-010` HIGH — nonzero bytes no structure explains
  (gaps in heic `mdat`, container leftovers, marker fill...).
- `META-TIME-003` MEDIUM — capture/modify timestamps, png `tIME`, heic `mvhd`.
- `META-DEV-004` MEDIUM — make/model/software/lens/makernote.
- `META-XMP-005` MEDIUM — xmp packets, edit history, document ids.
- `META-THUMB-006` MEDIUM — embedded thumbnails (exif, jfif/jfxx, mpf, heif thmb).
- `META-TEXT-009` MEDIUM — comments, free text, unknown
  ancillary/APPn/chunks/boxes, padding boxes, duplicate singleton
  chunks, nonzero webp pad bytes. `pHYs` is LOW.
- `META-C2PA-011` / `META-AI-012` MEDIUM — provenance and ai
  generation info, kept unless you say strip (see above).
- `META-ICC-007` LOW — icc profiles. dropping one can shift colors;
  "keep icc" only keeps structurally valid profiles, a fake one counts
  as an unknown carrier.

## rough edges / honest limits

stuff i know is not perfect:

- the re-check uses the same engine that did the scrubbing, so a
  carrier the parser doesn't recognise gets missed twice. 0/100 means
  "nothing this engine knows about is left", not a proof of absolute
  cleanliness. for a photo that really matters, cross-check the output
  with `exiftool`.
- "byte accounted for" isn't "proven harmless". scan data, huffman/
  quantization tables, codec config records — their insides are the
  picture, so they're counted wholesale. in theory stuff could hide in
  there, that's what mode b re-encode is for. coverage closes the gaps
  *between* known structures.
- tiff scrubbing drops unknown tags, subifds and reduced-resolution
  thumbnail pages. that's the guilty-until-proven-innocent rule, but
  it can break exotic codec-private tags or a transparency-mask
  subifd. a tiff whose strip/tile extents can't be located exactly
  gets a scrub error instead of a guess. mode b for tiff depends on
  the browser decoding it, which most don't; mode a always works.
- heic sequences whose sample layout can't be mapped exactly
  (fragmented `moof` etc) get `mdat` counted wholesale with a warning
  instead of risking zeroing actual frames.
- the no-network e2e is chromium only and covers load → sample →
  mode a scrub. export clicks and mode b aren't covered by it yet.
- not trying to catch: pixel steganography, sensor prnu, quantization
  fingerprints in lossless mode, what's visibly in the photo,
  video/audio containers. full threat model is in [SPEC.md](SPEC.md)
  if you want the long version.

parsing is bounded everywhere (50 MiB cap, segment/tag/finding limits,
cyclic pointer guard) because the input is hostile by assumption —
it's a file someone handed you.

## run it

```sh
npm install
npm run dev        # http://127.0.0.1:5173
npm test           # 178 unit tests (vitest)
npm run typecheck
npm run check      # typecheck + tests + production build
npm run single     # one self-contained dist/metaxray.html
npm run bench      # synthetic-corpus benchmark
npx playwright install --only-shell chromium   # one-time, for e2e
npm run test:e2e   # zero-exfiltration e2e against the production build
```

drop a file in, paste from clipboard, or hit **load synthetic
sample** — a made-up jpeg with fake gps/serial/xmp/trailing junk, no
real anyone's data.

## cli

same engine in a terminal, handy for ci:

```sh
npx metaxray photo.avif                      # verdict + findings
npx metaxray --json assets/                  # machine-readable
npx metaxray --scrub --out-dir clean/ *.jpg  # scrubbed copies + re-check
npx metaxray --scrub --strip-provenance ai.png
```

exit codes: `0` fine, `1` something at/above `--fail-on` (default
`high`, there's also `--max-score`), `2` usage/io/parse error. with
`--scrub` the exit code judges the scrubbed output, so
`npx metaxray --scrub --fail-on medium assets/` fails your build if
anything medium-or-worse survives scrubbing. from a checkout:
`npm run cli -- photo.jpg`.

## how it's put together

```text
src/audit/      jpeg/png/webp/heic/avif/gif/tiff scanners, exif parser,
                c2pa/ai provenance scanner, classifier
src/sanitize/   mode a byte-level scrub, mode b canvas re-encode
src/verify/     re-audit the output with the same engine
src/batch/      multi-file audit/scrub/verify, bounded concurrency
src/report/     plain-language summary, html report, share card
src/cli/        node cli on the same engine
src/fixtures/   synthetic samples (fake gps/serial/xmp, no real data)
tests/          vitest unit tests + playwright no-network e2e
```

zero runtime dependencies, typescript strict. [SPEC.md](SPEC.md) has
the threat model and invariants, [CHANGELOG.md](CHANGELOG.md) the
release history.

## found a hole?

if metadata survives scrubbing without being reported, the parser
crashes on something, or the page makes any outbound request at all —
that's a security bug, please tell me privately, see
[SECURITY.md](SECURITY.md). synthetic samples only, never attach a
real photo. prs welcome too, ground rules in
[CONTRIBUTING.md](CONTRIBUTING.md) (short version: no network, bounded
parsing, report what you scrub).

## license

[MIT](LICENSE)

## other stuff i made

- [cn-sdk-atlas](https://github.com/nocoe-ohayo/cn-sdk-atlas) — database of chinese android sdks + a detector cli, 63 sdks so far
- [apkhawk](https://github.com/nocoe-ohayo/apkhawk) — apk security scanner cli, no dependencies, 41 rules, sarif output
- [android-vuln-hunter-skills](https://github.com/nocoe-ohayo/android-vuln-hunter-skills) — 16 agent skills for auditing apks
- [vulntriage-mcp](https://github.com/nocoe-ohayo/vulntriage-mcp) — vuln triage mcp tools: scoring, cvss, dedupe, jira drafts
