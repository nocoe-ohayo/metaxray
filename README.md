# metaxray

```sh
npx metaxray photo.jpg
# or keep it:  npm install -g metaxray
```

or just open this. no upload.
https://nocoe-ohayo.github.io/metaxray/?demo=1

your photo has gps inside. also serial number. also thumbnail
you deleted?? still there bro. this thing find them and cut them.

jpeg png webp heic avif gif tiff. ok all of them now.
228 tests. i test a lot because parser bug = leak still there.

![demo](docs/demo.gif)

mode a: cut metadata bytes only. pixels dont change.
mode b: re-encode whole image. slower. sometimes need it.

c2pa / ai info i keep it default. you want delete, tick the box.
`--strip-provenance` also can.

score is simple. high = 35, medium = 15, low = 5. cap 100.
gps is high obviously.

one thing. re-check use same parser. so 0/100 is not god mode.
important photo, use exiftool check again. dont blame me.

## run it

```sh
npm install
npm run dev
npm test
npm run single     # one html file, offline ok
```

web version is also a pwa. open it once, install it, then it works
offline. no account, nothing phoning home.

cli:

```sh
npx metaxray --json assets/
npx metaxray --scrub --out-dir clean/ *.jpg
```

exit 1 = found something bad. exit 2 = file broken or you type wrong.

no runtime deps. 50MB limit. bigger than that, no.

