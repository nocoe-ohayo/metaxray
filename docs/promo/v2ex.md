# V2EX 发帖稿（节点建议：分享创造 / 隐私）

## 标题
做了个零上传的照片元数据清理工具，删完还会自己复验一遍 [开源]

## 正文
起因很简单：想发张原图，查了下 EXIF，GPS 精确到小区。搜在线删 EXIF 的工具，清一色要上传——为了删隐私先交隐私，实在下不去手。

于是写了 MetaXray，纯浏览器本地运行：

- JPEG / PNG / WebP / HEIC 逐段解析，GPS、序列号、XMP 编辑历史、内嵌缩略图、EOI 后追加字节都报，带字节偏移
- 无损清理（字节层摘段，像素不动）或重编码（带 PSNR 数字）
- 关键是闭环：删完用同一套引擎重新审计，输出 JSON 回执，残留评分 100 → 0 眼见为实
- CSP `connect-src 'none'` + Playwright 零出站请求测试，自己开 Network 面板也能验
- 批量处理、HTML 报告、分享卡（只有分数和规则 ID，不带坐标文件名）

在线 demo（点开自动跑合成样本，不用准备文件）：
https://nocoe-ohayo.github.io/metaxray/?demo=1

GitHub（MIT，零运行时依赖）：
https://github.com/nocoe-ohayo/metaxray

局限也写在 SPEC 里了：像素隐写、PRNU 这些不碰，不吹。
求拍砖，尤其是"删不干净"的样本——那种对我就是安全 bug。
