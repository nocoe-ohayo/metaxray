# Show HN draft (post only after the demo link is live)

## Title
Show HN: MetaXray – see what metadata your photo carries, strip it locally, prove it's gone

## URL
https://nocoe-ohayo.github.io/metaxray/?demo=1

## First comment
Hi HN — I built this after checking a photo I was about to post and
finding GPS coordinates precise to my building, plus a camera serial
number. The top "remove EXIF online" results all wanted me to upload
the photo first, which felt backwards.

MetaXray runs entirely in the tab (CSP connect-src 'none', zero runtime
dependencies, and a Playwright test that intercepts all traffic and
asserts zero outbound requests):

- Offset-aware structural scanners for JPEG/PNG/WebP/HEIC: every
  segment/chunk/box listed with byte offsets, including XMP packets,
  PNG text chunks, embedded thumbnails (which can retain the part you
  cropped out), and trailing bytes after EOI/IEND.
- Two scrub modes: lossless byte-level segment removal, or re-encode
  with orientation baked in + PSNR reported.
- Closed loop: the output is re-audited by the same engine and you get
  a JSON receipt. "Removed" is an assertion, not a claim.
- HEIC was the fun part: Exif/XMP items live in mdat behind iloc
  absolute offsets, so lossless scrubbing zeroes payloads in place
  instead of deleting boxes.

The demo link loads a synthetic sample with fake GPS and runs the whole
loop, no file needed. There's also a ~71 KiB single-file build (uncompressed;
~25 KiB gzipped) for offline use.

Honest non-goals (in SPEC.md): pixel steganography, PRNU, quantization
fingerprints in lossless mode. If you find metadata that survives
unreported, that's a security bug to me — please file it.

Repo: https://github.com/nocoe-ohayo/metaxray (MIT)
