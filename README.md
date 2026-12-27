# vscan

面向**公网资产**的 Windows 图形化漏洞扫描器。原生 Win32 界面、单文件 exe、检测内核用官方 nuclei，结果直接输出成可提交 SRC 的漏洞报告。

> 仅限授权范围内使用。开始前请确认你对目标有书面授权，见 [SECURITY.md](SECURITY.md)。

## 特性

- **原生界面，零依赖**：Win32（lxn/walk）纯 Go 实现，不需要 .NET、WebView2、VC++ 运行库，双击即用
- **真扫描，不是演示**：TCP connect 探测 → 服务指纹 → nuclei 模板批量检测，模板 14975 条
- **结果可信**：同模板同 URL 去重，三级确认（确认/疑似/信息），风险分融合 CVSS + EPSS + KEV
- **报告能交**：八段式复现流程（前置条件/请求/响应/命中片段/判定依据/步骤/修复），DOCX + PDF + HTML + TXT + JSON
- **带外检测**：自建 OAST 回连（HTTP + 可选 DNS），抓盲 SSRF / 盲 RCE，不依赖第三方平台
- **认证扫描**：Cookie / 自定义 Header / Basic / Bearer
- **可接入自己的漏洞库**：支持 nuclei 模板目录、xray / afrog POC 一键转换，以及按路径与响应特征判定的自建条目（JSON / YAML / JSONL）
- **第三方库联网同步**：把任意 http/https 上的库文件加进源列表，点“同步”即合并到本地，来源与条数可见
- **默认管理员**：asInvoker + 运行时自提权，`--no-elevate` 可降权
- **兼容到位**：Win10/11 主版，另有 Win7/8 兼容版（amd64 + 386）

## 下载

| 文件 | 适用 | 说明 |
|---|---|---|
| `vscan.exe` | Win10 / Win11 x64 | 功能完整 |
| `vscan-win7-amd64.exe` | Win7 SP1 及以上 x64 | 需 KB4474419 + KB4490628；Win7 上只做资产发现；**自 v0.9.0 起 Win7 线冻结在 v0.8.0** |
| `vscan-win7-386.exe` | 32 位 Win7 / Win8 / Win10 | 同上，并发自动降到 300 |

校验：`Get-FileHash .\vscan.exe -Algorithm SHA256`，与 `SHA256SUMS.txt` 比对。

## 快速开始

1. 把 exe 放到一个有写权限的目录（例如 `C:\Tools\vscan`），双击运行，UAC 提示点"是"
2. **任务配置**：填目标（域名 / IP / CIDR，一行一个）、端口策略、扫描深度
3. **认证 / 回连**（可选）：需要登录态就填 Cookie 或 Header；要抓盲打漏洞就开回连，公网目标记得把"回连地址"填成公网 IP
4. 点 **开始**。首次会自动下载 nuclei 引擎（约 45MB）与模板库（约 66MB，解压后 14975 个模板），之后走本地缓存
5. 结果页按风险分排序，**导出报告**勾选需要的格式

数据目录：优先 exe 同级 `data\`，不可写则回落 `%ProgramData%\vscan\data`（报告在 `data\reports\<时间戳>\`）。

## 参数说明

### 端口策略

| 档位 | 内容 | 适用 |
|---|---|---|
| Web 常用 | 80/443/8080/8443/8000/8888/9000/9090 等 14 个 | 快速看 Web 面 |
| Top100 | 最常见的 100 个端口 | 常规体检 |
| Top1000 | 1000 个常见端口 | 全面排查 |
| 全端口 | 1–65535 | 慢，且容易触发 IDS 告警 |
| 自定义 | `80,443,8000-8100,9000` | 已知业务端口 |

### 扫描深度

| 档位 | 模板范围 | 单 URL 实测耗时 |
|---|---|---|
| 标准 | 排除 info 级 | ~94 秒 |
| 快速 | medium 以上 + 高风险标签（cve/rce/sqli/ssrf/unauth…） | ~66 秒 |
| 完整 | 全部模板（含 info） | 视目标而定 |

耗时在云主机对本地 python http.server 测得，实际取决于目标响应速度与命中数。

### 认证

| 方式 | 填什么 | 发出去的头 |
|---|---|---|
| Cookie | `SESSION=abc; uid=1` | `Cookie: SESSION=abc; uid=1` |
| 自定义 Header | 一行一个 `X-Api-Key: xxx` | 原样 |
| Basic | 用户名 + 密码 | `Authorization: Basic base64(...)` |
| Bearer | token | `Authorization: Bearer ...` |

凭据只随请求发送，不落盘、不回显，日志里只有"Cookie + Bearer"这种摘要。

### 回连（OAST）

盲打漏洞没有回显，只能靠目标反连确认。开启后本地起监听：

- HTTP 默认 `0.0.0.0:18989`，路径即 token，记录方法/URI/UA/XFF/Referer/Body/来源 IP
- DNS 可选 53/UDP（需管理员且端口空闲，占用则自动降级为仅 HTTP）
- 注入维度：查询参数（url/next/redirect/host/callback/file/image/target）、请求头（Referer、X-Forwarded-Host、X-Original-URL）、表单体
- 收到回连即产出「盲打型漏洞」高危项，证据含来源 IP 与请求明细

**注意**：目标必须能访问你填的回连地址。内网 IP 对公网目标无效。

## 漏洞库（v0.9.0）

三种接入方式，都在“漏洞库”页里配，配置落在 `data\vdb\config.json`。

### 1. 自己的 / 第三方 nuclei 模板
“添加目录”或“添加文件”即可，扫描时作为额外的 `-t` 传给 nuclei，与内置模板并行生效。
目录默认 `data\vdb\templates\`。

### 2. 第三方 POC 导入（xray / afrog → nuclei）
“导入 POC 目录”或“导入 POC 压缩包”，自动识别三种格式：

| 输入 | 处理 |
|---|---|
| nuclei 模板 | 原样拷入模板目录 |
| xray POC（`rules: r0.request + expression`） | 抽出 method/path/headers/body 与 `expression`，转成 nuclei raw http 模板 |
| afrog POC（`rule: r0.request + expression`） | 同上 |
| 只有状态码判定（如 `response.status == 200`） | **跳过**，避免把正常 200 页面全判成漏洞 |

转换会保留原始表达式写进 description，方便回溯；转换产物带 `imported` 标签，快速模式下也会被执行。

### 3. 自建漏洞库（不依赖 nuclei 语法）
写 JSON / YAML / JSONL 就行，“生成示例条目”会给一份可直接改的模板：

```json
[
  {
    "id": "demo-admin-page",
    "name": "管理后台直接暴露（示例）",
    "severity": "中危",
    "tags": ["panel", "exposure"],
    "match": {
      "path": ["/admin"],
      "status": [200],
      "body_contains": ["后台管理"],
      "title_regex": ["(?i)admin|后台"]
    },
    "remediation": "管理后台限制来源 IP，加二次认证，改默认路径。",
    "references": ["https://example.com/notice"],
    "repro": "浏览器访问 /admin 出现后台登录页即成立。"
  }
]
```

`match` 支持 `path` / `status` / `body_contains` / `body_regex` / `header_regex` / `title_regex` / `server_regex`，字段之间是“与”。条目只做单次 GET 探测，不跑破坏性 payload；状态码与内容证据同时成立判“确认”，只有内容证据判“疑似”。

### 4. 远程 / 第三方库源
把库文件地址贴进“远程 / 第三方漏洞库源”，点“同步全部”。只做只读拉取，拉下来经校验后存放在 `data\vdb\remote\`，解析不出条目会自动丢弃并报原因。

结果页新增“来源”列，报告里也会标注（内置模板 / 自定义模板 / 自建库：文件名 / 远程库）。

## 报告

每条漏洞按补天 / 360 漏洞云的习惯展开成八段，导出格式：

- **DOCX**：纯 Go 写 OOXML，Word / WPS 直接打开可编辑，A4 排版、代码块灰底、漏洞间自动分页
- **PDF**：调系统 Edge / Chrome 无头打印，不引第三方运行时；没有浏览器时降级提示用 HTML 打印
- **HTML**：可直接浏览器打开，也是 PDF 的排版源
- **TXT**：贴进 SRC 提交框
- **JSON**：给脚本处理

脱敏覆盖手机号、证件、银行卡、邮箱、令牌、Cookie、Authorization，只作用于导出视图，库里保留原文，可勾选额外生成 `_raw` 未脱敏副本。

## 兼容性

| 系统 | 支持 | 备注 |
|---|---|---|
| Win11 / Win10 | ✅ 完整 | 主版本 |
| Win8.1 / Win8 | ⚠️ 资产发现 | nuclei 3.x 需 Win10+ |
| Win7 SP1 | ⚠️ 资产发现 | 需 KB4474419、KB4490628；HTTPS 老站需 KB3140245 |
| Server 2012 R2 及以上 | ✅ 完整 | 同 Win10 内核 |

## 构建

```bash
bash build.sh        # 主线：Go 1.23，Win10/11 amd64
bash build-win7.sh   # 兼容线：Go 1.20.14，amd64 + 386
```

依赖：Go 1.23（主线）、Go 1.20.14（Win7 线）、`goversioninfo`（版本信息与图标）。

```bash
go install github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.4.0
```

CI 见 `.github/workflows/build.yml`，推 `v*` tag 会自动构建三个 exe 并挂到 Release。

## 目录结构

```
main.go              入口：提权、工作目录、数据目录、启动 UI
ui.go / model.go     界面与结果表模型
winver_windows.go    系统版本识别（Win7 兼容）
internal/scan/       引擎：端口、指纹、nuclei、模板、去重评分、认证、回连注入
internal/oast/       自建回连监听（HTTP + DNS）
internal/report/     报告：八段式复现、DOCX、PDF、HTML、TXT、JSON、脱敏
cmd/selftest/        无界面自测（Linux/Windows 均可跑）
cmd/reporttest/      报告生成离线验证
assets/              图标
scripts/             Defender 加白、签名、自签名证书
docs/DEVLOG.md       开发日志（M1 → M7 的实现细节与踩坑）
```

## 已知限制

- 只有 TCP connect 扫描，没有 SYN 半开；不支持 IPv6
- Win7/8 无法运行 nuclei 内核，只做资产发现与指纹
- PDF 依赖系统浏览器；缺失时用 HTML 打印
- 全端口扫描会触发目标 IDS，也会显著增加耗时

## 授权与许可

代码 MIT，见 [LICENSE](LICENSE)。**使用限制写在 LICENSE 末尾与 [SECURITY.md](SECURITY.md)**：仅限已获授权的资产。未授权扫描的后果由使用者承担。
