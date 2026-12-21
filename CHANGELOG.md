# changelog

## 1.0.0

ok first real release. before this it was just me pushing stuff.

- `npx metaxray photo.jpg` works now (well, after i hit publish).
  scan, `--json` for ci, `--scrub --out-dir clean/` writes clean copies.
- web version can install as app. open once, then offline also works.
  still zero upload, csp still `connect-src 'none'`.
- jpeg png webp heic avif gif tiff. c2pa / ai info kept unless you say delete.
- exit codes: 1 = found bad stuff, 2 = file broken or you typed wrong.
