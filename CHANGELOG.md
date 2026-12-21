# changelog

## 1.1.0

- svg now. metadata/title/desc/comments/editor attrs cut, doctype
  with entities flagged (xxe stuff), script/style/drawing untouched.
- mp4/mov now. udta/meta gps + encoder + timestamps cut by renaming
  boxes to free and zeroing them in place. offsets dont move, video
  still plays. tested with real ffmpeg files, decode still ok.
- batch export zip. scrubbed files + report, names sanitized so
  ../../evil.jpg cant zip-slip you. built in tab, no upload.

## 1.0.0

ok first real release. before this it was just me pushing stuff.

- `npx metaxray photo.jpg` works now (well, after i hit publish).
  scan, `--json` for ci, `--scrub --out-dir clean/` writes clean copies.
- web version can install as app. open once, then offline also works.
  still zero upload, csp still `connect-src 'none'`.
- jpeg png webp heic avif gif tiff. c2pa / ai info kept unless you say delete.
- exit codes: 1 = found bad stuff, 2 = file broken or you typed wrong.
