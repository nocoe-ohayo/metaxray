# 发布清单（nocoe 确认后再执行，本文档不自动发布任何东西）

## 上线前（仓库侧，一次性）
- [ ] 仓库设为公开，确认 README 里 demo.gif / share-card.png 正常显示
- [ ] Settings → Pages → Source 选 **GitHub Actions**（pages.yml 已备好），
      等部署绿了再点 demo 链接验证 `?demo=1` 自动跑完
- [ ] Settings → Social preview 上传 `docs/social-preview.png`（1280×630）
- [ ] About 填描述 + 网站链接（demo 地址），Topics 加：
      `exif` `metadata` `privacy` `jpeg` `png` `webp` `heic` `gps`
      `zero-upload` `client-side` `forensics` `typescript`
- [ ] 发 Release v0.2.0，附件带单文件版 `dist/metaxray.html`
      （`npm run single` 生成），Release notes 写清单文件版 CSP 差异
- [ ] 自己用一张真实照片走一遍：审计 → 清理 → 复验 → 导出分享卡

## 发布当天（集中在同一天，Trending 看增速）
- [ ] 掘金：`juejin.md`，配 demo.gif + share-card.png
- [ ] V2EX：`v2ex.md`，节点「分享创造」
- [ ] Show HN：`hn.md`，链接用 demo 地址（不是仓库），发完立刻贴首评
- [ ] 可选：X / B站发 20 秒录屏（demo.gif 的原视频重录竖屏版）；
      Reddit r/privacy、r/selfhosted（注意各版自推规则，先参与再发）

## 发布后一周
- [ ] issue 当天回；"删不干净"类报告按安全 bug 优先修并致谢报告者
- [ ] 提交 awesome 列表：awesome-privacy、awesome-selfhosted（工具类）、
      awesome-typescript（按各列表格式提 PR，别群发）
- [ ] 看 demo 页有没有人提"想要 XX 格式"——GIF/AVIF 是下一批候选

## 红线
- 不刷 star、不买量、不多账号自顶
- 宣传口径只说可验证的：零上传有测试、删干净有复验；
  不说"绝对匿名"（像素层通道不在范围内，SPEC 写明）
