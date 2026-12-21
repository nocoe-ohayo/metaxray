# metaxray

```sh
npx metaxray photo.jpg
```

or in the browser: https://nocoe-ohayo.github.io/metaxray/?demo=1
(fake photo, fake gps/serial/xmp, nothing to upload)

checks what a photo leaks — gps, serials, timestamps, thumbnails,
trailing junk — then scrubs it and re-checks the output.
all local. page ships CSP `connect-src 'none'`, and a playwright
test fails if it tries the network.

![demo](docs/demo.gif)

jpeg / png / webp / heic / avif / gif / tiff. one file or a batch.
browser or cli, same engine. 178 unit tests + no-network e2e.

## scrubbing

- mode a (lossless): cuts metadata segments/chunks/boxes at byte
  level, pixels untouched. warns if exif orientation gets lost.
  every byte accounted for; unexplained nonzero bytes get reported
  and zeroed/truncated.
- mode b (re-encode): decode, bake orientation in, redraw, encode.
  reports size change + psnr/rmse. >40 MP declared = refused.
  single file only.

gif comments/xmp/icc extensions and tiff ifds (incl. gps sub-ifd,
thumbnail pages, unknown tags) get walked too, not just jpeg exif.
heic/avif: box walker, metadata zeroed in place so offsets stay valid.

c2pa / ai generation info (sd, comfyui, novelai, invokeai) is
reported but kept by default. strip it with the ui checkbox or
`--strip-provenance`. mode b always drops it.

score: `min(100, 35·HIGH + 15·MEDIUM + 5·LOW)`
gps / serials / trailing bytes / unaccounted bytes are HIGH.
timestamps, device, xmp, thumbnails, free text MEDIUM. icc LOW.
unknown carriers: reported and removed unless proven rendering data.

share card export (1200×630, scores only, no coords/filename) is
the safe one to post. html/json reports contain actual values.

limitation: the re-check is the same parser, so 0/100 means nothing
it knows about is left — cross-check important photos with exiftool.

## run

```sh
npm install
npm run dev        # http://127.0.0.1:5173
npm test           # 178 tests
npm run check      # typecheck + tests + build
npm run single     # dist/metaxray.html, works offline
npm run test:e2e   # needs: npx playwright install --only-shell chromium
```

## cli

```sh
npx metaxray photo.avif
npx metaxray --json assets/
npx metaxray --scrub --out-dir clean/ *.jpg
npx metaxray --scrub --strip-provenance ai.png
npm run cli -- photo.jpg   # from a checkout
```

exit 0 ok, 1 at/above `--fail-on` (default `high`), 2 usage/io/parse.
with `--scrub`, exit code judges the scrubbed output.

zero runtime deps, typescript strict, 50 MiB input cap.
[SPEC.md](SPEC.md) threat model · [SECURITY.md](SECURITY.md) report a hole (synthetic samples only) · MIT
