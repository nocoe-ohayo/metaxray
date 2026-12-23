# metaxray

[English](README.md) | 简体中文

你的照片在告密。

GPS 在里面。序列号在里面。你裁掉的缩略图，还在里面。
有时候更离谱：有人把 GitHub token 粘进注释忘了删，
或者 API key 躺在 PNG 里存的 AI 提示词里。谁下载了文件
谁就能读。元数据就这德行。

这个东西负责把它们找出来、切掉。不上传，在你的标签页
或者终端里跑。

```sh
npx metaxray photo.jpg
# 想留着用：npm install -g metaxray
```

也可以直接打开这个点示例。带假 GPS + 假 token 的照片、
prompt 还在里面的 AI png、c2pa jpeg、GPS 藏在 xmp 里的
gif、带作者/公司/token 的 rtf。都在你标签页里现做，
看它们被抓再被清掉：
https://nocoe-ohayo.github.io/metaxray/?demo=1
（?demo=ai、?demo=docx、?demo=all 批量版，同一个意思）

真实输出，示例文件，节选：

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
pptx epub odt ods odp exr wma wmv asf hdr jxl。行，全齐了。这次是真的。大概。
svg：metadata/title/desc/注释切掉，脚本和图本身留着。
mp4/mov：udta/meta 里的 GPS 切掉，box 改名 free 再清零，
chunk 偏移不动，视频照样能播。
mp3：id3v2 头 + id3v1 尾整段切。标题/歌手/注释/歌词/封面，
还有没人看的 priv/ufid 帧。token 藏注释里跟照片一个待遇。
音频帧逐字节不变，照样能听。xing/lame 头那一帧得留着，
它能报出你用的编码器。切它就得动音频，所以我只警告。
flac：vorbis 注释、封面、application/cuesheet 块切掉，
streaminfo/seektable/音频帧逐字节留着。padding 本该全是零，
里面藏了东西我也会报。
wav：list info、bext（录音机写的 originator/umid/日期）、
ixml/axml（project/scene/take，有时候还有 gps）、塞在 chunk
里的 id3、cart、cue 标签、不认识的 chunk，全切。fmt+data
字节不变，照样能听。rf64 还是 rf64，ds64 尺寸会修好。
data 尺寸撒谎、或者录音没 finalize 留了个占位尺寸：scrub
直接说不，不猜音频在哪结束。先把文件 finalize 了 bro。
ogg：vorbis/opus/theora/speex/flac-in-ogg 都行。tags 包换成
空包，METADATA_BLOCK_PICTURE 里的封面也一起没，流重新分页、
crc 重算，音频包逐字节不变，granule 还在原位所以拖进度条
没事。页 crc 撒谎、多路复用流、不认识的 codec：scrub 直接
说不，不猜。一首接一首的 chained 没问题。
mkv/webm：标题、muxing/writing app（编码器加版本号）、日期、
segment uuid、轨道名、tags（歌手/注释/location gps）、附件、
章节名，全切。元数据元素原地换成等长的 Void 元素，cues 和
seekhead 的偏移不动，cluster 字节不变。照样能播，拖进度条
也没事。章节一起没，名字也是元数据，抱歉。
尺寸撒谎串到兄弟元素、或者 cluster 里有垃圾分不清是藏的东西
还是帧：scrub 直接说不，不猜。
pdf：author/creator/producer/日期、xmp 包（里面有 gps 也算）、
嵌入附件、文档 javascript、带你名字的批注、填好的表单值 +
xfa xml 里那份副本、页面缩略图、trailer id。还有经典款：
增量保存。改完保存，你改过的东西旧版本全还在文件里，删掉的
文字也在。scrub 只用活对象重建，旧版本直接没。内容流逐字节
不变，页面文字一样，目录和链接 uri 留着（那是看得见的结构，
不是元数据）。加密或者签了名的：能查，不能洗。我解不开密，
也不会一声不吭把你签名作废 bro。xref 坏了 / stream 长度撒谎：
scrub 直接说不，不猜哪些对象是活的。
avi：LIST INFO 标签（标题/歌手/工程师/软件/日期）、轨道名、
塞进去的 id3/xmp chunk、不认识的 chunk、不是零的 junk 填充。
元数据 chunk 原地改名 JUNK 再清零，长度不变，所以 idx1 的
偏移不动，movi 字节不变。照样能播，拖进度条也没事。ffmpeg
会拿 JUNK 预留索引空间，里面有个小模板，那不是藏东西，我
不报。chunk 尺寸撒谎串出父级：scrub 直接说不，不猜。
psd：photoshop 文件跟日记一样能泄。exif/xmp/iptc 标题、
嵌入的 jpeg 缩略图、url、version info 里的作者名、alpha
和图层名（unicode 那份副本也算）。resources 只留渲染白名
单，图层名原地清零，合并图像字节不变。路径一起没，路径
名也是文字，抱歉。psb 大文件版：能查一部分，scrub 说不。
bmp：笨到没什么可泄，除了 v5 能嵌 icc profile、还能按
文件名 link 一个（你硬盘上的路径），像素前面的 gap 是藏
东西的好地方，尾巴字节也是，ppm 就是 dpi。重建 header+
调色板+像素，gap/尾巴/profile 不复制，像素逐字节。ico：
favicon 就是一袋 png，里面按 png 规则查，text chunk 里
的 token 照抓。dib 条目 ppm 清零。目录重建，偏移修好。
tga：没有 magic，所以只有 footer 签名在、或者像素正好落
在文件尾，我才认它。v1 文件像素后面粘了垃圾，在我看来跟
随机二进制没区别，unknown format，老实说。v2 的 extension
area 才是泄漏点：作者、四行注释、日期、job 名、软件加版
本、还有一整张图的 postage-stamp 缩略图。developer area
的 blob、image id 字段也算。scrub 重建 header+调色板+像
素逐字节，那些全丢，extension 里的 gamma 也一起没（会警
告）。truecolor 文件里没人用的调色板是藏东西的槽，丢。
rle 计数撒谎、或者 extension 偏移指进像素里：scrub 说不。
aiff/aifc：wav 的大端表亲。name/auth/copyright/anno 文字、
带时间戳的 comt 注释、appl blob、塞在 chunk 里的 id3、不
认识的 chunk，全切。ssnd offset 前面那段 gap 是藏东西的
槽，超过 comm 帧数的音频尾巴也是，都切（压缩 aifc 的音
频整段留，长度推不出来）。marker 名字清空但 marker 本身
留着，inst 的 loop 还指着它们。midi chunk 是演奏数据，原
样留、不扫描，明说。音频字节逐字节不变。
midi：音符不泄，meta 事件泄。track name、版权、歌词、
marker、cue point、乐器/program/device 名字、自由文字、
sequencer blob、smpte offset，全切，delta 时间折进下一个
保留的事件，所以时序不动。轨道之间的未知 chunk、end-of-
track 后面的字节也切。非最小编码的 varlen padding 能藏
bit，会报、会重写成最小。tempo/拍号/调号留着，那是音乐
本身。sysex 是音色数据，原样留、不扫描、会警告。事件流
坏了：scrub 说不。
pnm：pbm/pgm/ppm/pam，老古董。注释能塞在任何有空白的
地方，header 里行，ascii 采样点中间也行，写入器还真会
往里写 "# Creator: <名字>"。pam 的 header 能塞任意
KEY value 行，读取器直接忽略，author 行就这么混过去了。
scrub 重建一个标准 header，光栅逐字节不变（ascii 采样
重新输出，值一样，注释没地方躲），p4 每行的 pad bit
清零，尾巴垃圾切掉。自定义 pam tupltype 是渲染语义，
留着并打标，不切。光栅截断、pam 里两个 width：scrub 说不。
au：sun/next 的音频，比 wav 还老。24 字节 header，后面
跟着一个自由文本 annotation 字段，data-offset 指到哪
音频才从哪开始。标题/注释就住那，播放器直接跳过，没人
看。切。声明尺寸之外的尾巴切，结尾半帧切，音频逐字节
不变。字节序反的 dns. 保持反着。data size 未知（流式）：
保持未知，但那样尾巴字节算音频，分不清藏的东西和声音，
会警告。不认识的 encoding 整段留、警告。offset 撒谎：
scrub 说不。
rtf：披着皮的 word 文档。正文是内容，我不扫描、不动。
header 里那些 destination 才是日记：info（author/
company/manager/日期/编辑分钟数）、generator（应用加
版本号）、userprops、revtbl 里的审阅者名字、rsidtbl
加正文里内嵌的 rsid 修订 id、你硬盘上的 template 路径、
filetbl 路径、datastore 自定义 xml、带作者名的批注组。
全切，其余逐字节不变。不认识的 destination 留着，有些
是形状。超链接 url 留着，看得见的结构。括号不配平、
bin 撒谎：scrub 说不。
docx/xlsx/pptx/epub/odt/ods/odp：办公文档就是带日记的 zip。
docProps（作者/公司/经理/模板路径/编辑分钟数）、批注+人员、
customXml、嵌入对象、打印机设置、外部链接、第一页缩略图、
settings 里的 rsid+附加模板、正文 xml 里散落的修订作者/日期
+rsid 属性、epub 的作者/出版社/标识符、odf 的 meta+批注+
修订记录。还有 zip 本身：条目时间戳、extra 字段、注释。
清洗重建 zip，保留条目的压缩字节逐字节不变，元数据部件清空
或删掉并清理引用，正文不变。普通 .zip 我不认，只认能叫出
名字的文档。加密/crc 说谎/中央目录和本地头对不上：拒绝清洗。
exr：渲染文件泄在 header 属性里。owner、comments、
capDate、preview 缩略图、idManifest、worldToCamera（相机
当时站哪），还有 longitude/latitude/altitude，那就是换了
float 写法的 gps。管线自己写的自定义属性也算，writer、
农场路径，什么都有。清洗只留渲染白名单逐字节（channels、
窗口、compression、chromaticities、gamma），其他属性全
丢，chunk 偏移表重写，像素 chunk 逐字节复制。chunk 之间
的 gap 和尾巴垃圾不复制。channel/图层名留着，那是结构，
改名合成就坏了。multi-part/deep：只查第一个 header，
scrub 说不。chunk 偏移指回 header、chunk 互相重叠、属性
重复：scrub 说不。
wma/wmv/asf：header 对象就是日记。content description
（title/author/copyright/description/rating）、extended
content description（album/composer/genre、
WM/EncodingSettings 报你编码器、WM/Picture 封面、unique
file id、自定义 WM/*）、codec list、marker 章节名、
script command（到时间点自动触发的 url，真的）、
metadata 对象、stream name、language list、file-id guid
加创建时间。清洗是原地的：元数据对象换成等长 padding
再清零，packet/index 偏移不动，照样能播。结构对象是白
名单，不在名单上的全变 padding，冷门 streaming 对象也
一起，抱歉。aspectratio 条目留着，那是渲染。data
packet 不扫描，payload 里的 script command 可能还在，
会警告。加密的：能查，不能洗。
hdr：radiance 的 header 是纯文本，工具还会把命令历史
写成注释塞进去。路径、用户名、整条管线。SOFTWARE= 报
写入器，不认识的 KEY=value 行没人看就这么混过去。清洗
留渲染行（FORMAT、EXPOSURE、COLORCORR、PIXASPECT、
PRIMARIES、GAMMA，数字验过），注释/software/未知变量
全丢，每条 scanline 都验（rle 包计数必须凑满行长，flat
也一样），所以最后一条 scanline 后面的尾巴垃圾能找出来
切掉。像素逐字节不变。flat 数据里有 1,1,1,count 像素：
老式 rle 和近黑像素长得一模一样，scrub 说不，不猜图像
在哪结束。
jxl：jpeg xl 容器就是一堆 box，日记也在里面。Exif box
（gps/序列号/缩略图）、xml box（xmp）、brob（同样的东西
brotli 压过，token 藏里面原始扫描看不见）、uuid/未知/
free 填充。还有 jbrd，最阴的：jpeg 重建数据能把你原来
的 .jpg 逐字节重建出来，元数据全在。照片转了格式，
包袱还在。清洗只留白名单：signature/ftyp 规范化、jxll、
codestream box 逐字节，验过的 c2pa jumb 只在你留
provenance 时留。jxli 帧索引丢（偏移会撒谎），jhgm
gain map 也丢，hdr 渲染可能变，抱歉。裸 codestream
（没容器）原样通过，没东西可切。icc/方向/通道名在
codestream 里面，是渲染数据，留着并警告，不审计。
codestream 没完整前 box size 撒谎、jxlp 顺序乱或没标
last：scrub 说不。
488 个测试。测得多是因为解析器有 bug = 泄漏还在。

![demo](docs/demo.gif)

新加的：它还抓藏在元数据里的密钥。github/aws/openai/
anthropic/google/slack/stripe 的 key、私钥、jwt、url 里
的密码、注释里有人打的 `password=`、卡号、邮箱。报告里
只显示打码版，比如 `ghp_...(40 chars)`，报告本身里也会把
原文 scrub 掉。截图发报告、把 json 粘进 issue，不会把刚
找到的 token 再泄一遍。要是真在里面：先 rotate，再 scrub。
光 scrub 不等于没发过。

模式 A：只切元数据字节，像素不变。
模式 B：整张图重编码。慢一点，有时候需要。

c2pa / AI 信息我默认留着。想删就勾选框，`--strip-provenance`
也行。小心：token 要是藏在 AI 提示词里，留 provenance 就
等于留 token。它会警告你，但还是。看警告啊 bro。

分数很简单。high = 35，medium = 15，low = 5，上限 100。
GPS 是 high，这不用说。token 也是 high，更不用说。

一件事。复查用的是同一个解析器。所以 0/100 不是无敌。
重要的照片，用 exiftool 再查一遍。别怪我。

## 跑起来

```sh
npm install
npm run dev
npm test
npm run single     # 单个 html 文件，离线能用
```

网页版也是个 pwa。打开一次、装上，之后离线能用。
没账号，不往外打电话。

批量处理一堆文件，导出一个 zip。scrub 好的文件 + 报告
都在里面。zip 也是在你的标签页里打包的。还是不上传。

cli：

```sh
npx metaxray --json assets/
npx metaxray --scrub --out-dir clean/ *.jpg
```

exit 1 = 找到坏东西了。exit 2 = 文件坏了或者你打错了。
所以对，CI 能因为一张截图里有 token 就把构建挂了。
这正是目的。

没运行时依赖。50MB 上限。再大就不行。
