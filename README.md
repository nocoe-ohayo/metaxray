# metaxray

English | [简体中文](README.zh-CN.md)

your photo is snitching on you.

gps inside. serial number inside. thumbnail you cropped out,
still inside. and sometimes?? a github token somebody pasted
into a comment and forgot. or an api key sitting in the ai
prompt saved inside the png. anyone who downloads the file
can read that stuff. thats just how metadata works.

this thing finds it and cuts it out. no upload, runs in
your tab or your terminal.

```sh
npx metaxray photo.jpg
# or keep it:  npm install -g metaxray
```

or just open this and click a sample. photo with fake gps +
fake token, ai png with the prompt still in it, c2pa jpeg,
gif with gps in the xmp, rtf with author/company/token.
made in your tab, watch them get caught then scrubbed.
https://nocoe-ohayo.github.io/metaxray/?demo=1
(?demo=ai, ?demo=docx, ?demo=all for the batch, same idea)

real output, demo samples, trimmed:

```text
$ npx metaxray --scrub fake-photo.jpg fake-doc.docx
ok   fake-photo.jpg — Don’t share this yet — it gives away more than the picture.
     JPEG photo · 1×1 · 458 B · residual score 100/100 -> 0/100 after scrub
     Secret inside: GitHub token: ghp_...(40 chars) - in tag Comment
     Location (GPS): 37.775000, 122.419444 (EXIF) · 7 GPS fields aggregated
     Hidden trailing bytes: 21 bytes: TRAILING-FAKE-PAYLOAD
     scrubbed -> clean/fake-photo.sanitized.jpg (removed: APP1, APP1, COM, TRAILING; high-risk cleared: true)
ok   fake-doc.docx — Don’t share this yet — it gives away more than the picture.
     DOCX document · 5.8 KiB · residual score 100/100 -> 0/100 after scrub
     Secret inside: GitHub token: ghp_...(40 chars) - in tag Comment
     Author: revision/comment author in word/comments.xml: Fake Author
     Free text: external file reference: file:///C:/Users/fake/Documents/Normal.dotm
```


jpeg png webp heic avif gif tiff svg mp4 mov mp3 flac wav ogg
mkv webm pdf avi psd bmp ico tga aiff midi pnm au rtf docx xlsx
pptx epub odt ods odp exr wma wmv asf hdr jxl. ok all of them
now. really this time. probably.
svg: metadata/title/desc/comments cut, script and drawing stay.
mp4/mov: gps in udta/meta cut, boxes renamed free + zeroed, so
chunk offsets dont move and video still plays.
mp3: id3v2 head + id3v1 tail cut whole. title/artist/comments/
lyrics/cover art, also priv/ufid frames nobody looks at. token
hiding in a comment gets caught same as photos. audio frames
byte for byte same, still plays. xing/lame header frame stays
tho, it can name your encoder. cant cut it without touching
audio, so i warn you instead.
flac: vorbis comments + cover art + application/cuesheet blocks
cut, streaminfo/seektable/audio frames stay byte for byte.
padding is supposed to be zeros, if something is hiding in
there i report that too.
wav: list info, bext (originator/umid/date your recorder wrote),
ixml/axml (project/scene/take, sometimes gps), id3 stuffed in a
chunk, cart, cue labels, unknown chunks, all cut. fmt+data bytes
dont change, still plays. rf64 stays rf64, ds64 sizes get fixed.
data size lying, or placeholder size from a recording nobody
finalized: scrub says no instead of guessing where audio ends.
ogg: vorbis/opus/theora/speex/flac-in-ogg. tags packet swapped
for an empty one, cover art in METADATA_BLOCK_PICTURE included,
stream re-paged with fresh crcs, audio packets byte for byte,
granules stay where they were so seeking still works. page crc
lying, multiplexed streams, codec i dont know: scrub says no
instead of guessing. chained songs (one after another) fine.
mkv/webm: title, muxing/writing app (encoder + version), date,
segment uuid, track names, tags (artist/comment/location gps),
attachments, chapter names, all cut. metadata elements become
same-length Void elements in place, so cues/seekhead offsets
never move and cluster bytes dont change. still plays, seeking
still works. chapters go too, names are metadata, sorry.
size lying into its siblings, or garbage inside a cluster where
stash and frames look the same: scrub says no instead of guessing.
pdf: author/creator/producer/dates, xmp packet (gps in there
counts), embedded files, document javascript, comment
annotations with your name on them, filled form values + the xfa
xml copy of them, page thumbnails, trailer id. and the classic:
incremental saves. edit, save, old version of everything you
changed is still in the file. deleted text included. scrub
rebuilds with live objects only, so old revisions are just gone.
content streams byte for byte, page text same, outlines and link
uris stay (visible structure, not metadata). encrypted or signed:
audit yes, scrub no. i cant decrypt it and im not silently
voiding your signature bro. broken xref / lying stream length:
scrub says no instead of guessing which objects are live.
avi: LIST INFO tags (title/artist/engineer/software/date),
stream names, id3/xmp chunks stuffed in, unknown chunks, junk
padding that isnt zero. metadata chunks get renamed JUNK and
zeroed in place, same length, so idx1 offsets never move and
movi bytes dont change. still plays, seeking still works.
ffmpeg reserves index space as JUNK with a little template in
it, thats not a stash, i dont flag it. chunk size lying past
its parent: scrub says no instead of guessing.
psd: photoshop files leak like a diary. exif/xmp/iptc caption,
embedded jpeg thumbnail, url, writer name in version info,
alpha + layer names (unicode copy too). resources cut to a
rendering whitelist, layer names zeroed in place, merged
image bytes dont change. paths go too, path name is text,
sorry. psb big-doc version: audit partial, scrub says no.
bmp: too dumb to leak, except v5 embeds an icc profile or
links one by filename (a path off your disk), the gap before
the pixels is a stash slot, trailing bytes too, ppm is dpi.
rebuild header+palette+pixels, gap/trailing/profile dont get
copied, pixels verbatim. ico: favicon is a bag of pngs, png
rules apply inside, token in a text chunk gets caught. dib
entries get ppm zeroed. directory rebuilt, offsets fixed.
tga: no magic bytes, so i only claim it when the footer
signature is there or the pixels land exactly on eof. v1 file
with junk glued after the pixels looks like random binary to
me, unknown format, honest. v2 extension area is the leak:
author, four comment lines, date, job name, software+version,
postage-stamp thumbnail of the whole picture. developer area
blobs too, image id field too. scrub rebuilds header +
colormap + pixels verbatim, all that stuff dropped, gamma in
the extension goes too (warned). unused colormap on a
truecolor file is a stash slot, dropped. rle count lying or
extension offset pointing into the pixels: scrub says no.
aiff/aifc: wav's big-endian cousin. name/auth/copyright/anno
text, comt comments with timestamps, appl blobs, id3 stuffed
in a chunk, unknown chunks, all cut. ssnd offset gap before
the audio is a stash slot, audio past comm's frame count too,
both cut (compressed aifc audio kept whole, cant derive its
length). marker names emptied but markers stay, inst loops
point at them. midi chunk is performance data, kept as-is,
not scanned, saying it out loud. audio bytes verbatim.
midi: notes arent the leak, meta events are. track name,
copyright, lyrics, markers, cue points, instrument/program/
device names, free text, sequencer blobs, smpte offset, all
cut, delta time folded into the next kept event so timing
doesnt move. unknown chunks between tracks and bytes after
end-of-track cut too. non-minimal varlen padding can hide
bits, reported and rewritten minimal. tempo/time/key sig
stay, thats the music. sysex is patch data, kept as-is, not
scanned, warned. broken event stream: scrub says no.
pnm: pbm/pgm/ppm/pam, the dumb old ones. comments can sit
anywhere whitespace can, header and between ascii samples
too, and writers really do write "# Creator: <name>" in
there. pam header takes arbitrary KEY value lines readers
ignore, author lines ride along unseen. scrub rebuilds a
canonical header, raster byte for byte (ascii samples
re-emitted, same values, comments have nowhere to live),
p4 row pad bits zeroed, trailing junk cut. custom pam
tupltype is rendering semantics, kept and tagged, not cut.
truncated raster or duplicate pam width: scrub says no.
au: sun/next audio, older than wav. 24 byte header, then a
free-text annotation field before the audio because the
data-offset field says so. titles/comments live there,
players skip it, nobody looks. cut. trailing stash past
the declared size cut, partial frame at the end cut,
audio byte for byte. byte-swapped dns. stays byte-swapped.
data size unknown (streaming): kept unknown, but trailing
bytes count as audio then, cant tell stash from sound,
warned. unknown encoding kept whole, warned. offset lying:
scrub says no.
rtf: word doc in a trench coat. body text is content, i
dont scan it, dont touch it. header destinations are the
diary: info (author/company/manager/dates/edit minutes),
generator (app + version), userprops, revtbl reviewer
names, rsidtbl + inline rsid revision ids, template path
off your disk, filetbl paths, datastore custom xml,
annotation groups with author names. all cut, rest byte
for byte. unknown destinations stay, some are shapes.
hyperlink urls stay, visible structure. unbalanced braces
or bin lying: scrub says no.
docx/xlsx/pptx/epub/odt/ods/odp: office docs are zips with a
diary inside. docProps (author/company/manager/template path/
edit minutes), comments + people, customXml, embedded objects,
printer settings, external links, page-one thumbnail, settings
rsids + attached template, revision author/date + rsid attrs
through the body xml, epub creator/publisher/identifier, odf
meta + annotations + tracked changes. and the zip itself:
entry timestamps, extra fields, comments. scrub rebuilds the
zip, kept entries keep their compressed bytes verbatim,
metadata parts emptied or dropped with their refs cleaned,
body text same. plain .zip i dont claim, only documents i
can name. encrypted / crc lying / central-vs-local disagree:
scrub says no.
exr: render files leak in header attributes. owner, comments,
capDate, preview thumbnail, idManifest, worldToCamera (where
the camera stood), and longitude/latitude/altitude are just
gps with float spelling. custom pipeline attributes too,
writer, farm paths, whatever. scrub keeps a rendering
whitelist verbatim (channels, windows, compression,
chromaticities, gamma), drops every other attribute, rewrites
the chunk offset table, copies pixel chunks byte for byte.
gaps between chunks and trailing junk dont get copied.
channel/layer names stay, they are structure, renaming them
breaks compositing. multi-part/deep: first header audited,
scrub says no. chunk offset pointing into the header, chunks
overlapping, duplicate attributes: scrub says no.
wma/wmv/asf: header objects are the diary. content
description (title/author/copyright/description/rating),
extended content description (album/composer/genre,
WM/EncodingSettings naming your encoder, WM/Picture cover
art, unique file id, custom WM/* stuff), codec list,
marker chapter names, script commands (urls that fire at
timestamps, yes really), metadata objects, stream names,
language list, file-id guid + creation date. scrub is in
place: metadata objects become same-length padding with
zeroed payloads, so packet/index offsets never move and it
still plays. structural objects are a whitelist, anything
not on it becomes padding, exotic streaming objects
included, sorry. aspectratio entries stay, thats rendering.
data packets are not scanned, payload-level script commands
can still be in there, warned. encrypted: audit yes,
scrub no.
hdr: radiance header is plain text and the tools write
their command history into it as comments. paths, usernames,
whole pipeline. SOFTWARE= names the writer, unknown
KEY=value lines ride along unseen. scrub keeps the rendering
lines (FORMAT, EXPOSURE, COLORCORR, PIXASPECT, PRIMARIES,
GAMMA, numbers validated), drops comments/software/unknown
vars, validates every scanline (rle packets must sum to the
line length, flat lines too) so trailing junk after the
last scanline gets found and cut. pixels byte for byte.
flat data with a 1,1,1,count pixel: old-style rle and a
near-black pixel look identical, scrub says no instead of
guessing where the image ends.
jxl: jpeg xl container is boxes, diary included. Exif box
(gps/serial/thumbnail), xml box (xmp), brob (same stuff
brotli-compressed, token inside invisible to a raw scan),
uuid/unknown/free padding. and jbrd, the nasty one: jpeg
reconstruction data rebuilds your original .jpg byte for
byte, metadata and all. converted photo, original baggage.
scrub rebuilds whitelist only: signature/ftyp canonical,
jxll, codestream boxes verbatim, verified c2pa jumb only if
you keep provenance. jxli frame index goes (its offsets
would lie after the drop), jhgm gain map goes too, hdr
rendering may change, sorry. naked codestream (no
container) passes through untouched, nothing to cut.
icc/orientation/channel names live inside the codestream,
rendering data, kept and warned, not audited. box size
lying before the codestream is complete, jxlp pieces out
of order or never marked last: scrub says no.
488 tests. i test a lot because parser bug = leak still there.

![demo](docs/demo.gif)

new: it also hunts secrets hiding in metadata. github/aws/
openai/anthropic/google/slack/stripe keys, private keys, jwts,
passwords inside urls, `password=` somebody typed in a comment,
card numbers, emails. report only shows masked version like
`ghp_...(40 chars)` and it scrubs the raw thing out of the
report itself too. screenshot the report, paste the json in an
issue, you wont re-leak the token you just found. if its in
there: rotate it first, then scrub. scrubbing alone doesnt
unpublish it.

mode a: cut metadata bytes only. pixels dont change.
mode b: re-encode whole image. slower. sometimes need it.

c2pa / ai info i keep it default. you want delete, tick the box.
`--strip-provenance` also can. careful tho: if a token is hiding
inside the ai prompt, keeping provenance keeps the token. it
warns you, but still. read the warning bro.

score is simple. high = 35, medium = 15, low = 5. cap 100.
gps is high obviously. token is high too, obviously-er.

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

batch many files, export one zip. scrubbed files + report inside.
zip is built in your tab too. still no upload.

cli:

```sh
npx metaxray --json assets/
npx metaxray --scrub --out-dir clean/ *.jpg
```

exit 1 = found something bad. exit 2 = file broken or you type wrong.
so yes, ci can fail your build because a screenshot has a token in it.
thats the point.

no runtime deps. 50MB limit. bigger than that, no.
