# vscan v0.8.0

Windows 图形化公网资产漏洞扫描器，首个公开版本。

## 亮点

- 原生 Win32 单文件，双击即用，不依赖 .NET / WebView2 / VC++ 运行库
- 端口探测 → 服务指纹 → nuclei 模板检测，模板库 14975 条
- 去重 + 三级确认 + 风险分（严重度/CVSS/EPSS/KEV）
- 八段式复现报告，导出 DOCX / PDF / HTML / TXT / JSON
- 自建 OAST 回连，抓盲 SSRF / 盲 RCE，不接第三方平台
- 认证扫描：Cookie / Header / Basic / Bearer

## 附件

| 文件 | 说明 |
|---|---|
| vscan.exe | Win10 / Win11 x64，功能完整 |
| vscan-win7-amd64.exe | Win7 SP1+ x64，需 KB4474419 + KB4490628；仅资产发现 |
| vscan-win7-386.exe | 32 位系统，同上 |
| SHA256SUMS.txt | 校验值 |

## 首次运行

首次扫描会自动下载 nuclei 引擎（约 45MB）与模板库（约 66MB，解压 14975 个模板），需要能访问 github.com 与 codeload.github.com（内置 ghproxy 镜像回退）。下载完成后走本地缓存，离线可用。

数据目录：exe 同级 `data\`，不可写则回落 `%ProgramData%\vscan\data`。

## 已知限制

- Win7/8 上 nuclei 3.x 内核无法运行，自动降级为资产发现与指纹
- PDF 依赖系统 Edge / Chrome，缺失时降级为 HTML 打印
- 只有 TCP connect 扫描，无 SYN 半开，不支持 IPv6

## 授权

仅限已获书面授权的资产。未授权扫描的后果由使用者承担，详见 LICENSE 与 SECURITY.md。
