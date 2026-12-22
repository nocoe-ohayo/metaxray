# launch drafts

drafts only. nothing here is posted yet. i pick one, check
the demo link works, then post it myself.

numbers i can say out loud: 34 formats, 455 tests, zero
upload (csp connect-src 'none', check it yourself), no
runtime deps, 50mb limit. demo samples are fake gps /
fake token / fake author, built in your tab.

demo link: https://nocoe-ohayo.github.io/metaxray/?demo=1
repo: https://github.com/nocoe-ohayo/metaxray

before posting anything:
- open the demo link in a private window, click every sample
- make sure docs/demo.gif still matches the current ui
- if a number changed since this draft, fix the draft first

---

## x (short, one idea)

your photo is snitching on you.

gps inside. serial inside. the thumbnail you cropped out,
still inside. sometimes a github token somebody pasted in
a comment and forgot.

made a thing that finds it and cuts it out. runs in your
tab, zero upload. click the sample, watch it get caught:
https://nocoe-ohayo.github.io/metaxray/?demo=1

## x (the docx angle, different day)

sent a docx to someone today?

it probably has your name, your company, your manager,
the template path off your disk, every comment author,
and revision ids from every editing session. word writes
all of that in by default.

metaxray reads it and cuts it out, locally:
https://nocoe-ohayo.github.io/metaxray/?demo=docx

## show hn

title: Show HN: MetaXray – see what metadata your files
leak, scrub it locally, prove it's gone

body:
hi, i'm nocoe. i kept finding stuff hiding in files people
share: gps in photos, serial numbers, ai prompts with api
keys in png text chunks, author/company/template paths in
docx, comments with tokens in them.

metaxray audits 34 formats (jpeg/png/heic/mp4/mp3/pdf/
docx/epub/...) and scrubs the metadata without touching
the content bytes. everything runs in the tab or the
terminal, zero upload, csp connect-src 'none' if you want
to check. after scrubbing it re-audits with the same
parser and shows the score before/after.

honest limits: re-check uses the same parser, so 0/100 is
not god mode. encrypted/signed files are audit-only.
c2pa/ai provenance is kept by default, deleting it is
your call.

demo (fake gps + fake token, built in your tab):
https://nocoe-ohayo.github.io/metaxray/?demo=1
code: https://github.com/nocoe-ohayo/metaxray

## reddit (r/privacy style, no hype)

title: i made a local tool that shows what metadata your
photos/documents leak before you share them

body: drop a file in, it lists gps/serials/author/comments/
timestamps/whatever is actually in there, scrubs it
without re-encoding, then re-checks and shows the result.
nothing is uploaded, it works offline after first load.
there are fake samples on the page if you dont want to
use a real file first. feedback welcome, especially files
it gets wrong.
https://nocoe-ohayo.github.io/metaxray/?demo=all

## product hunt

tagline: see what your files leak. scrub it locally.
prove it's gone.

first comment: hi, nocoe here. photos leak gps, docx
leaks your name/company/template path, pngs leak ai
prompts. metaxray finds it, cuts it out in your browser
(zero upload), and re-audits so you can see the score go
to 0. 34 formats, cli too if you want ci to fail on a
screenshot with a token in it.

## v2ex / 掘金（中文，换个说法）

标题：你发的照片和 docx，到底带了多少东西出去

正文：照片里有 gps、序列号、裁掉的缩略图。docx 里有
作者、公司、经理、你硬盘上的模板路径、批注作者、每次
编辑的 revision id。png 里可能有 ai prompt，prompt 里
可能有 api key。这些都是默认写进去的，下载的人都能读。

我做了个本地工具，拖进去就能看清单，清洗不重编码、
不动内容字节，清完用同一个解析器复查给你看分数。
零上传，断网也能用。页面上有假 gps/假 token 的示例，
不用拿真文件试：
https://nocoe-ohayo.github.io/metaxray/?demo=1

## youtube shorts / tiktok 脚本（真录屏，不做假的）

0-3s: 打开 demo 链接，点 photo 示例。字幕：your photo
is snitching on you
3-8s: 指 gps + token 两行 HIGH。字幕：gps. and a github
token. in a comment.
8-13s: 等它自动 scrub，分数 100 -> 0。字幕：cut out
locally. zero upload.
13-18s: 点 docx 示例。字幕：docx leaks your name too.
18-22s: 仓库页面 + demo 链接。字幕：link in description

录的时候用真桌面真浏览器，不拼截图。phonk 自己挑。
