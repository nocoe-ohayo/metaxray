# changelog

## 1.24.1

- fuzz round over every format (truncations, byte flips, lying
  length fields, duplicated/swapped segments, marker planted in
  metadata). found real ones: a uuid box's 16-byte usertype
  counted as header, so mp4/heic/avif scrub zeroed the payload
  and left the identifier (mp4 needed a second pass, heic
  re-audited clean with it still there). unknown ancillary
  chunks inside an icon png survived scrub, standalone png
  dropped them. pdf/pnm/hdr header rebuilds re-encoded latin1
  bytes as utf-8, so non-ascii bytes expanded and the file
  grew again on every re-scrub (pdf binary comment too).
  report ranges could point past eof (iloc extents, truncated
  bmp dib). all fixed, 497 tests now.

## 1.24.0

- jpeg xl now (.jxl, naked codestream + box container).
  container diary: Exif box (gps/make/model/software/
  thumbnail, junk in the tiff offset gap too), xml box xmp
  (gps + secret scan), jumb c2pa (structure-verified, kept
  only with provenance; fake jumb and brob-compressed jumb
  dropped), brob brotli-compressed metadata boxes, uuid/
  unknown/free/skip boxes, duplicate codestream carriers,
  non-canonical ftyp, trailing bytes after the last box.
  and jbrd jpeg reconstruction data, which rebuilds the
  original .jpg byte for byte, metadata included: HIGH,
  always dropped.
- scrub is a whitelist rebuild: signature/ftyp canonical,
  jxll (moved right after ftyp), jxlc/jxlp codestream
  verbatim in order. jxli frame index and jhgm gain map
  dropped with warnings. naked codestream passes through
  byte-identical. codestream-internal icc/orientation/
  extra-channel names kept verbatim, warned, not audited.
  box size lying before the codestream is complete, jxlp
  index out of order / no last piece / piece after last,
  malformed jxll, no codestream: scrub refuses.
- verified with real ffmpeg libjxl 64x48 (naked codestream
  wrapped in a container with exif/xmp/jbrd injected):
  scrubbed to 0 findings, framemd5 of decoded pixels
  identical. 488 tests now.

## 1.23.0

- hdr now (.hdr/.pic, radiance rgbe/xyze). header comments
  (radiance tools write command history there: paths,
  usernames), SOFTWARE=, unknown KEY=value lines, free-text
  header lines, trailing bytes after the last scanline.
  secret scan on all of it, token in a comment caught.
- scrub keeps validated rendering lines verbatim (FORMAT,
  EXPOSURE, COLORCORR, PIXASPECT, PRIMARIES, GAMMA), drops
  the rest, copies pixel scanlines byte for byte. every
  scanline is validated first (rle packets sum to the line
  length, flat lines in full, column-major resolutions too)
  so the trailing cut lands exactly at the image end.
  flat data containing a 1,1,1,count pixel (old-style rle
  vs near-black, indistinguishable), rle counts lying,
  truncated scanlines, unknown/duplicate FORMAT: scrub
  refuses. invalid rendering values are dropped, not kept.
- verified with real ffmpeg hdr (64x48 rle + 4x2 flat,
  software/comment injected): scrubbed to 0, framemd5 of
  decoded pixels identical. 479 tests now.

## 1.22.0

- wma/wmv/asf now. header objects: content description,
  extended content description (WM/* incl. EncodingSettings,
  Picture cover art, UniqueFileIdentifier, custom fields),
  codec list, markers, script commands, metadata objects,
  stream names, language list, file-id guid (also in the
  data/simple-index objects) + creation date. utf-16 strings
  are decoded into tags so a token in a description gets
  caught even though the raw bytes are utf-16. unknown
  header objects get their utf-16 strings extracted too.
  format name comes from the streams: video -> wmv, audio
  only -> wma, neither -> asf.
- scrub is in place: non-whitelist objects become same-length
  Padding with zeroed payloads, file-id/creation-date/stream
  names/language strings zeroed, metadata AspectRatioX/Y
  kept and other entries zeroed, nonzero padding + trailing
  junk zeroed. packets and index byte for byte, offsets
  never move. data packets not scanned (payload script
  commands / payload extensions warned, not audited).
  encrypted stream, object size lying past its parent,
  header object count lying: scrub refuses. the unix-epoch
  FILETIME placeholder ffmpeg writes is not a date finding.
- verified with real ffmpeg wma + wmv (title/artist/comment/
  encoder): scrubbed 100 -> 0, framemd5 of decoded audio and
  video identical, ffprobe metadata gone, aspect ratio kept.
  472 tests now.

## 1.21.0

- exr now. header attributes are the diary: owner, comments,
  capDate/utcOffset, preview thumbnail, idManifest,
  worldToCamera/worldToNDC, camera attrs (focus/expTime/
  aperture/isoSpeed), framesPerSecond, writer, and any
  custom attribute the pipeline wrote. longitude/latitude/
  altitude feed the same gps finding as exif, labelled (EXR)
  not (EXIF). secret scan on all of it, token in comments
  caught. channel reserved bytes reported too.
- scrub keeps a rendering whitelist verbatim (channels,
  compression, data/display windows, lineOrder, pixel aspect,
  screen window, tiles, chromaticities, adoptedNeutral,
  whiteLuminance, envmap, gamma), drops every other
  attribute, rewrites the chunk offset table, copies pixel
  chunks byte for byte in table order. gaps between chunks
  and trailing bytes are not copied. channel/layer names
  stay (structure). multi-part/deep: first part header
  audited only, scrub refuses. chunk offset into header/
  table, overlapping chunks, chunk y/tile lying, duplicate
  attributes/channels, unknown compression: scrub refuses.
- cli --help format list was stale (stopped at ico), fixed.
- verified with real ffmpeg exr (none/rle/zip16, half):
  owner/gps/token injected, scrubbed to 0, framemd5 of the
  decoded pixels identical before/after. tiled is synthetic
  tests only, ffmpeg cant write tiled. 464 tests now.

## 1.20.0

- docs/launch.md: launch drafts in my voice, different
  per platform (x, show hn, reddit, product hunt,
  v2ex/掘金, shorts script). drafts only, nothing posted.
- readme first screen gets real cli output from the demo
  samples (photo + docx, 100 -> 0), en + zh. trimmed,
  but every line is from an actual run.
  455 tests, same as 1.19.0.

## 1.19.0

- docx/xlsx/pptx/epub/odt/ods/odp now. office docs are
  zips with a diary: docProps core/app/custom (author,
  company, manager, template path, edit minutes), comments
  + people, customXml, embedded objects, printer
  settings, external links, thumbnail, settings rsids +
  attached template, revision author/date + rsid attrs in
  the body xml, epub opf creator/publisher/date/
  identifier, odf meta.xml + annotations + tracked
  changes + settings. zip level too: entry timestamps,
  extra fields (ut/ntfs/unix uid-gid), entry + archive
  comments, duplicate entries, prefix/trailing junk.
  secret scan on all of it, token in a comment caught.
- scrub rebuilds the zip with 1980 timestamps, no extras
  or comments. kept entries keep compressed bytes
  verbatim, props emptied to a valid shell, comments/
  customXml/embeddings dropped with rels/content-types/
  manifest refs cleaned, body xml loses only author/
  date/rsid attrs + comment markers. epub identifier
  becomes a zero uuid (readers require one), title stays.
  plain .zip not claimed. encrypted, crc lying, central
  vs local disagreeing, epub drm: scrub says no.
- demo gallery gets a docx sample (?demo=docx).
- verified with real libreoffice docx + odt: author
  injected, scrubbed, converted back to text identical,
  author gone from every part. 455 tests now.

## 1.18.0

- demo is a gallery now, not one sample. photo (fake gps +
  fake token), ai png (prompt/seed/author), c2pa jpeg,
  gif (gps in xmp), rtf (author/company/token/rsid), or
  all of them as a batch. click one and it runs audit ->
  scrub -> re-audit by itself. samples built in the tab,
  nothing fetched, nothing uploaded.
- ?demo=1 still works, plus ?demo=ai|c2pa|gif|rtf|all.
  443 tests now.

## 1.17.0

- rtf now. info fields (author/company/manager/operator/
  title/dates/edit minutes/document id), generator,
  userprops, revtbl reviewer names, rsidtbl + inline rsid
  revision ids, template path, filetbl paths, datastore
  custom xml, annotation groups, trailing bytes. secret
  scan on all of it, hex-escaped token in author caught
  via the decoded tag.
- scrub cuts those groups + inline rsids, body byte for
  byte. unknown destinations stay (some are shapes),
  hyperlink urls stay (visible structure), body text not
  scanned. unbalanced braces / \bin overrun: refuses.
- verified with a real libreoffice rtf (generator/info/
  userprops cut, converted back to text identical).
  434 tests now.

## 1.16.0

- au now. sun/next .au/.snd, annotation free-text field
  between header and audio, trailing bytes past declared
  size, partial frame at end of audio. secret scan on the
  annotation, token in there gets caught.
- scrub: header back to 24 bytes, annotation/trailing/
  partial frame cut, audio byte for byte. dns. byte-swapped
  stays byte-swapped. unknown data size (0xffffffff) kept
  unknown + warned (trailing bytes are audio then). unknown
  encoding kept whole + warned, no frame math i cant prove.
  offset inside header / declared size past eof: refuses.
- verified with a real ffmpeg au (its header is 32 bytes
  with zero padding, annotation + token injected): scrubbed
  to 24-byte header, framemd5 identical. 427 tests now.

## 1.15.0

- pnm now. pbm/pgm/ppm/pam. comments anywhere whitespace
  goes (header + between ascii samples), pam arbitrary
  header fields (author lines readers ignore), trailing
  bytes, p4 row pad bits, non-canonical ascii sample tokens
  (leading zeros / plus signs). secret scan runs on all of it.
- scrub rebuilds canonical header, binary raster byte for
  byte, ascii samples re-emitted same values, pad bits
  zeroed. custom pam tupltype kept + tagged (rendering
  semantics). truncated raster / duplicate pam structural
  field: scrub refuses.
- verified with a real PIL ppm (creator comment + token
  injected, pixels identical after, token gone) and a real
  ffmpeg pam (scrub byte-identical, framemd5 same). 420 tests now.

## 1.14.0

- midi now. meta text events (track name, copyright, lyrics,
  markers, cue points, instrument/program/device names, free
  text), sequencer-specific blobs, smpte offset, sequence
  number, unknown meta, unknown chunks between tracks, bytes
  after end-of-track, oversized mthd, trailing junk. secret
  scan runs on all of it.
- scrub folds dropped events' delta time into the next kept
  event (timing doesnt move), kept events byte for byte,
  deltas rewritten minimal (non-minimal varlen padding is a
  covert channel, reported). tempo/time/key signature stay.
  sysex kept as-is, not scanned, warned. missing end-of-track
  appended, header track count fixed.
- broken event stream (running status first, high-bit data
  byte, meta overrunning its track): scrub refuses. no midi
  player on this box to verify playback with, so verified at
  the byte level instead: scrubbed output is exactly header +
  tempo + notes at the same deltas. 412 tests now.

## 1.13.0

- aiff/aifc now. name/auth/(c)/anno text, comt comments with
  timestamps, appl blobs, aesd, id3-in-a-chunk (frames named,
  shared reader with wav), unknown + duplicate chunks,
  trailing bytes. secret scan runs on all of it.
- ssnd offset gap and audio past comm's frame count are stash
  slots, cut; compressed aifc audio kept whole (length cant
  be derived), unknown codec named and warned, not hidden.
  marker names emptied, markers kept for inst loops. midi
  chunk kept as-is and said out loud.
- scrub keeps fver/comm/inst/chan verbatim, audio byte for
  byte. tested with a real ffmpeg aiff (title/comment+token),
  framemd5 identical after, ffprobe tags gone. chunk overrun /
  truncated audio / missing comm+ssnd: scrub refuses.
  404 tests now.

## 1.12.0

- tga now. no magic bytes: claimed only with the v2 footer
  signature or when the pixel stream lands exactly on eof
  (rle packets counted). v1 + trailing junk = unknown format,
  said out loud instead of guessing.
- extension area audited field by field: author, comments,
  date/time, job name, software+version, gamma/aspect,
  postage-stamp thumbnail, color correction/scanline tables.
  developer entries, image id field, unused colormap, gap and
  trailing bytes too. secret scan runs on all of it.
- scrub rebuilds header (id/origin/interleaving gone) +
  colormap + pixels verbatim, drops extension/developer/
  footer. verified with real PIL + ffmpeg tgas, scrubbed file
  reopens in PIL with identical pixels, token gone. rle count
  lying / offsets into pixels: scrub refuses. 396 tests now.

## 1.11.0

- bmp now. v5 embedded icc profile, linked profile filename
  (a path off your disk), gap between header/palette and
  pixels, trailing bytes, reserved fields, ppm dpi. scrub
  rebuilds header+dib+palette+pixels, cstype back to srgb,
  pixels verbatim. pixel offset inside the header or truncated
  pixels: scrub refuses.
- ico/cur now. png entries parsed with the real png parser
  (tags keep file offsets, secret scan sees inside), dib
  entries checked for ppm. scrub cuts png metadata chunks,
  zeroes dib ppm, rebuilds the directory with fresh offsets.
  overlapping/out-of-bounds entries: scrub refuses. verified
  scrubbed bmp+ico still open in PIL, token gone.
- 387 tests now.

## 1.10.0

- psd now. image resources: exif (gps counts), xmp, iptc
  caption/byline, embedded jpeg thumbnail, url + workflow url,
  copyright flag, version info writer name, alpha channel
  names, slices, print info, resolution, saved paths, unknown
  resources. layer names + the luni unicode copy. secret scan
  runs on all of it.
- scrub keeps header, colour-mode data, a rendering whitelist
  of resources (halftone/transfer/duotone, global angle/
  altitude, pixel aspect), layer section with names zeroed in
  place, merged image data byte for byte. trailing bytes after
  raw/rle image data truncated. verified a scrubbed psd still
  opens in PIL with identical pixels.
- psb (version 2): partial audit, scrub refuses. section or
  layer sizes lying past the file: scrub refuses. 378 tests now.

## 1.9.0

- avi now. LIST INFO (title/artist/engineer/software/date/
  copyright/comments), stream names, strd codec data, id3/xmp
  chunks stuffed into the riff, unknown chunks/lists, non-zero
  JUNK padding, avih reserved fields, trailing bytes. secret
  scan runs on all of it. AVIX OpenDML continuation segments
  walked too.
- scrub renames metadata chunks to JUNK and zeroes them in
  place, same length: idx1/indx offsets never move, movi bytes
  dont change. ffmpeg's reserved-index JUNK template is muxer
  scaffolding, not a stash, not flagged. tested with a real
  ffmpeg avi (title/artist/comment/software), framemd5 for
  video+audio identical after, ffprobe tags gone.
- chunk size lying past its parent / RIFF size past the file:
  audit flags it, scrub refuses. 370 tests now.

## 1.8.0

- pdf now. info dict (author/creator/producer/dates/keywords +
  custom keys like PTEX.Fullbanner), xmp packet (creator/tool,
  gps counts as gps), embedded files, document javascript +
  openaction/aa scripts, annotation text/author/dates, filled
  form values and the xfa xml copy, page thumbnails, pieceinfo,
  trailer /ID, comments, junk after %%EOF. secret scan runs on
  all of it, attachment data included.
- incremental saves get called out: superseded object copies are
  still in the file, deleted text included. scrub rebuilds with
  live objects only (xref chain, newest wins; object streams and
  xref streams unpacked, png predictors too), metadata carriers
  dropped, annotation/form values + their appearance streams cut,
  fresh xref + trailer with no info and no id. content streams
  byte for byte. outlines/link uris kept, visible structure.
- encrypted or signed: audit yes, scrub refuses (cant decrypt,
  wont silently void a signature). broken xref / lying stream
  length: audit falls back to scanning objects, scrub refuses.
  tested with real matplotlib, libreoffice, pdftex and chromium
  pdfs, pdftotext identical after, pdfinfo clean. 359 tests now.

## 1.7.0

- mkv/webm now. title, muxing/writing app, dateutc, segment
  uuid/filename, track names + uids, tags (artist/comment/
  encoder, location tag counts as gps), attachments, chapter
  names. secret scan runs on all of it, attachment data included.
- scrub swaps metadata elements for same-length Void in place:
  cues/seekhead offsets never move, cluster bytes dont change,
  trackuid zeroed (mandatory element, cant just delete it),
  crc-32 over a touched scope voided, untouched scopes keep
  theirs. unknown-size segment/cluster (live recordings) fine,
  tags after the cluster caught. tested with real ffmpeg
  mkv/webm/opus+subtitle files, decoded frames identical after,
  seeking still works.
- size lying into its siblings / garbage inside a cluster:
  scrub refuses instead of guessing. truncated tail still
  scrubs. 349 tests now.

## 1.6.0

- ogg now. vorbis/opus/theora/speex/flac-in-ogg: comment tags,
  vendor/encoder strings, cover art hiding in
  METADATA_BLOCK_PICTURE, non-zero padding after the comments,
  garbage bytes between pages. secret scan runs on all of it.
- scrub swaps the tags packet for an empty one and re-pages the
  stream: same serial, sequence renumbered, page crcs redone,
  audio packets byte for byte, granule positions kept on the
  packets they belong to (getting that wrong trims real samples,
  pcm hash caught it). tested with real ffmpeg vorbis/opus/
  flac-in-ogg, decoded pcm identical after, chained too.
- page crc mismatch / multiplexed streams / unknown codec:
  audit flags it, scrub refuses instead of laundering corrupt
  data into a clean-looking file. 328 tests now.

## 1.5.0

- wav now. list info, bext (originator/umid/origination date +
  timeReference/coding history), ixml/axml (project/scene/take/
  file uid, gps if the recorder wrote it), id3-in-a-chunk, xmp
  in _pmx, cart, cue labels in list adtl, peak timestamp, junk
  padding that is not zeros, unknown chunks. secret scan runs on
  all of it, same masked report.
- scrub keeps fmt/fact/data payload bytes exactly, drops the
  rest, rewrites the riff size, zeroes odd-chunk pad bytes.
  tested with real ffmpeg files (bext + list info), decoded pcm
  hash identical after.
- rf64/bw64 stay rf64/bw64: ds64 riff/data sizes recomputed,
  sample count kept, table entries for dropped chunks removed.
  rifx big-endian works too. wavl audio subchunks survive,
  anything else hiding in wavl drops.
- lying data size / unfinalized placeholder size: scrub refuses
  instead of guessing where the audio ends and calling it clean.
  duplicate fmt/data drop, first one wins. 314 tests now.

## 1.4.0

- flac now. vorbis comments + cover art + application/cuesheet
  blocks cut, streaminfo/seektable/audio frames byte for byte.
  non-zero padding reported as a stash.

## 1.3.0

- mp3 now. id3v2 (2.2/2.3/2.4) frames audited: title/artist/
  composer/comments/lyrics/cover art, plus priv/ufid/popm and
  whatever unknown frames are in there. id3v1 + tag+ + ape tail
  too. secret scan runs on the tag text, same masked report.
- scrub cuts the whole id3v2 head and id3v1/ape tail, junk
  between frames too. audio frame bytes dont change at all,
  still plays. tested with real ffmpeg files (vbr, cover art),
  decode still ok.
- lying tag sizes / truncated frames dont crash it and dont
  sneak tag bytes into the "audio" part. if the size lies big
  and swallows the song, frames get recovered from the padding.
- xing/lame header frame stays, its an audio frame. it can name
  your encoder, audit warns you. 286 tests now.

## 1.2.0

- secrets in metadata now. tokens/keys/private keys/jwts/password
  urls/card numbers/emails hiding in comments, text chunks, xmp,
  ai prompts, trailing junk, even the unaccounted byte gaps.
  new rule META-SECRET-013, high (email is medium).
- report masks them (`ghp_...(40 chars)`) and redacts the raw
  value out of tag values + previews, so the report itself doesnt
  re-leak the thing. yes that includes truncated previews.
- token inside a kept c2pa/ai carrier: scrub warns it survived
  instead of pretending clean. strip provenance to actually cut it.
- demo sample now has a fake token in the comment too. click it,
  watch it get caught. 270 tests now.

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
