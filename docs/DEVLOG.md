# 开发日志（M1 → M7）

公网资产漏洞扫描器 · 第 7 阶段：信任度与杀软敏感度

## 现在能真干活了

M2 换掉模拟数据的真实链路仍然是这样：

```
目标（域名 / IP / CIDR）
  → 端口探测（TCP connect，多并发）
  → 服务指纹（HTTP/HTTPS 判定、Server、Title、TLS 证书、banner）
  → 只把 HTTP 服务送进 nuclei
  → nuclei 模板检测（批量单进程，模板只加载一次）
  → 结果入表 / 出报告
```

## M3 新增：去重、三级确认、风险加权

结果不再"命中一条列一条"，而是收尾统一处理：

1. **去重**：同一模板 + 同一 URL 的多次匹配合并为一条，保留响应体更完整的那条。实测 12 次命中压到 2 条。
2. **三级确认**
   - `确认`：有 CVE 编号，或命中 cve/rce/sqli/xss/lfi/ssrf/upload/default-login/unauth/exposure/misconfig/takeover 等验证型标签，或严重/高危级。nuclei 的模板本身就是响应级验证，这类默认可信。
   - `疑似`：标题带 possible / potential / 可能 / 疑似 / 潜在，或中低危但没有验证型标签。
   - `信息`：info 级，或技术识别/指纹类（tech、detect、fingerprint、wappalyzer、discovery）模板。
3. **风险分（0–100）**
   ```
   基础分 = 严重度权重×45 + CVSS/10×25 + EPSS×20 + KEV 命中 10
   风险分 = 基础分 × 状态系数（确认 1.0 / 疑似 0.65 / 信息 0.35）
   ```
   严重度权重：严重 1.0、高危 0.82、中危 0.55、低危 0.3、信息 0.08。排序按风险分降序，同分按严重度。

情报来自本地缓存，24 小时过期才重拉，拉不到就降级成"只用 CVSS"，不阻断扫描：

| 数据源 | 地址 | 实测 |
|---|---|---|
| CISA KEV | `cisa.gov/.../known_exploited_vulnerabilities.json` | 1867 条已利用漏洞 |
| EPSS | `epss.cyentia.com/epss_scores-current.csv.gz` | 434534 条 CVE 概率 |

评分自检（不联网，纯逻辑）：

```
go build -o selftest ./cmd/selftest && ./selftest triage
输入 6 条 -> 去重后 5 条
 99.4  严重  确认  远程命令执行        epss=0.97 kev=true
 58.4  高危  确认  SQL 注入
 24.9  中危  疑似  可能的 XSS
 21.3  低危  确认  目录列表
  1.3  信息  信息  Wappalyzer 技术识别
```

报告里同步加了 `风险分`、`EPSS`、`KEV` 三个字段，TXT 与 HTML 都有。

## M7 新增：版本信息、图标、签名与白名单

### 让文件本身"像正规软件"

之前只有 manifest。现在三个 exe 都带完整资源（`python` 解析 PE 资源目录可见 `RT_ICON / RT_GROUP_ICON / RT_VERSION / RT_MANIFEST` 四类）：

| 字段 | 值 |
|---|---|
| CompanyName | vscan project |
| ProductName | vscan 漏洞扫描器 |
| FileDescription | vscan 公网资产漏洞扫描器 |
| FileVersion / ProductVersion | 0.7.0.0 |
| OriginalFilename | vscan.exe |
| LegalCopyright | © 2026 vscan project |

图标是 `assets/app.ico`（16/32/48/64/128/256 六档，深蓝圆角 + 盾牌 + 放大镜），由 `assets/icon.png` 生成，`versioninfo.json` 指定路径，`versioninfo.sh` 一次产出对应架构的 syso。

### 为什么会被杀软盯上（先讲原理再讲处置）

误报不是因为藏了后门，而是行为特征叠加：

1. **Go 静态编译的单文件**——没有 MSVC 运行库依赖，体积 10MB 上下，启发式引擎对这类"无依赖大二进制"天然警惕；
2. **全端口 TCP 探测**——连接扫描的包速率与目标分散度很像蠕虫横向；
3. **运行时下载 nuclei.exe 与模板库**——"释放并执行外部二进制"是典型恶意行为链的一环；
4. **默认请求管理员权限**——提权行为本身会被打分。

所以加固方向不是"藏"，是让每一步都可解释、可签名、可加白。

### 已做的降敏措施

- 不 UPX、不混淆、不加密字符串、不加壳——被壳保护的程序在引擎评分里几乎是必杀项；
- 主 exe 只做 UI、调度与报告，检测逻辑交给**官方原版 nuclei.exe**（独立进程、未修改、可单独校验哈希）；
- 没有进程注入、没有反射加载、没有内存马、没有自改代码；
- 启动不联网、不自动扫描，所有外联都发生在你点了"开始"或"库更新"之后；
- 数据目录用 `%ProgramData%\vscan\data` 回落，不写系统目录、不建自启动、不写注册表 Run 键。

### 三个可选脚本（都在 `scripts/`）

| 脚本 | 作用 | 风险 |
|---|---|---|
| `defender-exclude.ps1` | 把程序目录、data 目录、vscan.exe、nuclei.exe 加进 Defender 排除 | 该目录内的文件不再被实时查杀，只在自己机器上用 |
| `sign.ps1` | 用现有证书（指纹或 pfx）给 dist 下所有 exe 做 SHA256 签名 + 时间戳 | 无；没证书会直接报错退出 |
| `make-selfsigned.ps1` | 生成自签名代码签名证书、导出 pfx、调 sign.ps1 签名 | 对方不信任自签证书，SmartScreen 仍提示，需要目标机导入根证书与受信任发布者 |

用法：

```
# 加白（管理员）
powershell -ExecutionPolicy Bypass -File scripts\defender-exclude.ps1 -Path "C:\Tools\vscan"

# 有正式证书时
powershell -ExecutionPolicy Bypass -File scripts\sign.ps1 -Pfx cert.pfx -Password 你的密码

# 内网自签
powershell -ExecutionPolicy Bypass -File scripts\make-selfsigned.ps1
```

### 真被拦了怎么处理

1. 先用 `Get-FileHash` 记录 exe 的 SHA256，作为申诉与比对依据；
2. Defender：`Windows 安全中心 → 病毒和威胁防护 → 保护历史记录 → 允许在设备上运行`；
3. 360 / 火绒：把 exe 与 `data\bin\nuclei.exe` 加入信任区，或提交"误报申诉"（附哈希与用途说明）；
4. 长期方案是买 OV/EV 代码签名证书——EV 证书能立刻消掉 SmartScreen 的"未知发布者"，也是企业分发的唯一稳妥做法。

### 关于"拆分主 exe 与 core"

原计划是把引擎拆成独立 core.exe 降低主程序可疑度。实际情况是**已经天然分层**：主 exe 只做 UI 与调度，真正的扫描内核是官方 nuclei.exe，两者通过命令行与 JSONL 通信。再拆一层只会增加文件数量和维护成本，对误报率没有帮助，所以不做。

## M6 新增：Win7 / Win8 兼容 + x86 版本

| 产物 | 工具链 | 机器类型 | 适用系统 |
|---|---|---|---|
| `dist/vscan.exe` | Go 1.23 | amd64 (PE32+) | Win10 / Win11 |
| `dist/vscan-win7-amd64.exe` | Go 1.20.14 | amd64 (PE32+) | Win7 SP1 / 8 / 8.1 / 10 / 11 |
| `dist/vscan-win7-386.exe` | Go 1.20.14 | 386 (PE32) | 32 位 Win7 / Win8 / 10 |

Go 1.21 起官方不再支持 Win7，所以兼容版必须用 **Go 1.20.14** 编译，`go.mod` 的 `go` 指令也降到了 1.20（不影响用新版 Go 构建主线）。三个 exe 的 PE 头都写的是 `OS 6.1 / Subsystem 6.1`，GUI 子系统，Win7 不会因为版本号拒绝加载。

### Win7 上必须装的两个补丁

Go 1.20 的二进制依赖 SHA-2 签名支持，纯净版 Win7 SP1 会报"不是有效的 Win32 应用程序"或直接无响应：

1. **KB4474419**（SHA-2 代码签名支持，必须先装）
2. **KB4490628**（服务堆栈更新，装 KB4474419 的前置）

装完重启即可。另外 Win7 默认只开 TLS 1.0/1.1，扫 HTTPS 目标时如果对方只支持 TLS 1.2，需要给系统打 **KB3140245** 并开启 TLS 1.2 客户端协议（本工具自身的出站请求已把 `MinVersion` 放宽到 TLS 1.0，能兼容很老的服务器）。

### 兼容处理清单

- **manifest 分两套**：`app.manifest`（含 2016 的 `dpiAwareness`，Win10/11 用）和 `app-win7.manifest`（只有 2005 的 `dpiAware=true`，避免老系统解析未知节点）。都没有调用 `SetProcessDpiAwarenessContext` 这类 Win10 才有的 API。
- **TLS 下限放宽**：指纹探测与回连注入的 `http.Transport` 统一 `MinVersion: TLS10`，能扫 Win2003 时代只支持 TLS 1.0 的老服务。
- **32 位降并发**：`GOARCH=386` 时并发上限自动压到 300（32 位进程用户态地址空间只有 2GB，全端口扫大段会 OOM）。
- **系统版本自检**：启动时读注册表（Win7 没有 `CurrentMajorVersionNumber`，回落 `CurrentVersion`），状态栏显示"Windows 7 专业版（6.1）｜ 管理员：是"。

### 一个必须说清的限制

nuclei 3.x 的内核是 Go 1.21+ 编译的，**在 Win7 上起不来**。所以兼容版在 Win7/8 上会自动降级：只做资产展开、端口探测、服务指纹与导出，跳过模板检测，并在日志里明确告知。想跑完整漏洞检测，用 Win10/11 的那份 exe。

（可选补救：把 nuclei 换成 2.9.x 也能在 Win7 跑，但参数与模板语法差异较大，暂时没做，需要的话单独评估。）

### 构建

```
bash build.sh        # 主线（Go 1.23，Win10/11，amd64）
bash build-win7.sh   # 兼容线（Go 1.20.14，amd64 + 386）
```

`build-win7.sh` 会用 `/home/user/toolchains/go1.20.14/bin/go`，分别给两个架构生成 rsrc（`rsrc_windows_amd64.syso` / `rsrc_windows_386.syso`），再各编一次。

## M5 新增：认证扫描 + 本地自建 OAST

### 认证（新增「认证 / 回连」页）

四种凭据可叠加使用，统一转成请求头，同时作用于指纹探测、nuclei 检测和回连注入：

| 方式 | 填入内容 | 实际发送的头 |
|---|---|---|
| Cookie | `SESSION=abc; uid=1`（可省 `Cookie:` 前缀） | `Cookie: SESSION=abc; uid=1` |
| 自定义 Header | 一行一个，`X-Api-Key: xxx` | 原样透传 |
| Basic | 用户名 + 密码（密码框掩码） | `Authorization: Basic base64(user:pass)` |
| Bearer | 仅填 token（自动补 `Bearer `） | `Authorization: Bearer xxx` |

nuclei 侧通过重复 `-H` 传入，凭据不进模板、不落盘；日志只打「Cookie + Header×2 + Bearer」这种摘要，不回显值。

### 自建回连（不依赖 interactsh 等外部平台）

盲打型漏洞（盲 SSRF、盲 RCE、盲 XSS、日志注入）没有回显，只能靠"目标主动来找你"确认。本工具自己起监听：

- **HTTP**：默认 `0.0.0.0:18989`，路径即 token（`/vs1a2b3c4d`），记录方法、URI、UA、XFF、Referer、Body 片段、来源 IP。
- **DNS**：可选 53/UDP，最小化实现 QNAME 解析 + A 记录应答（回 127.0.0.1），服务端解析类漏洞（如 Log4j 的 `${jndi:ldap://}` 前置解析、XXE 外带）会留下查询记录。端口被占或非管理员时自动降级为仅 HTTP，不整单失败。
- **注入维度**（每个 HTTP 服务 3 个请求，最多 120 个服务）：
  1. 查询参数：`url/next/redirect/host/callback/file/image/target` 全部填 payload
  2. 请求头：`Referer`、`X-Forwarded-Host`、`X-Original-URL`
  3. 表单体：同名字段以 `application/x-www-form-urlencoded` POST
- **归因**：token 由目标 URL 的 FNV-1a 哈希派生，回连记录能直接映射回具体资产，不会张冠李戴。
- **判定**：收到回连即产出「盲打型漏洞：目标向回连地址发起请求」，等级高危、状态确认，证据里带来源 IP 与请求明细，报告里同样走六段式。

限制：目标必须能访问你填的回连地址。公网扫描时把「回连地址」填成公网 IP（或做了端口映射的域名），留空则自动探测本机出口 IP——内网 IP 对公网目标无效。

### 实测

本地起一个会 `urlopen(参数)` 的模拟 SSRF 服务（18097），开 OAST 扫描：

```
回连监听已就绪：http://127.0.0.1:18989/probe
回连注入完成：1 个 HTTP 服务
等待回连证据（最多 8 秒）…
回连命中：http ｜ http://127.0.0.1:18097/ ｜ 127.0.0.1
=== 最终结果 1 条（按风险分排序）===
   56.9 高危/确认 盲打型漏洞：目标向回连地址发起请求 http://127.0.0.1:18097/
```

DNS 应答单测：`go test ./internal/oast/ -run DNS` → PASS。

> 注意：OAST 监听端口是入站端口，Windows 防火墙首次会弹允许提示；只监听你显式开启的这一次扫描，扫描结束即关闭。

## M4 新增：自动复现流程 + 真 DOCX / PDF

报告不再是"一张表 + 占位符"，每条漏洞都按补天 / 360 漏洞云的提交习惯展开成六段：

| 段落 | 内容来源 |
|---|---|
| 一、漏洞概述 | 模板 description，缺失时用"模板 + 资产 + 等级"合成 |
| 二、前置条件 | 由标签推导：是否需认证、是否有默认口令、是否版本相关，并声明复现请求上限 |
| 三、复现请求 | 优先用 nuclei 的 `curl-command`，缺失时从请求行 + Host 重建；附原始 HTTP 请求 |
| 四、响应与命中片段 | 自动从响应体挑 title / uid=0 / SQL syntax / Index of / token 等特征行作为证据 |
| 五、判定依据 | 模板命中 + CVE + CVSS/EPSS/KEV + 风险分构成 + 疑似项的人工复核提示 |
| 六、复现步骤 | 6 步可执行动作：访问 → 执行 cURL → 对比特征 → 排除误报 → 存证 → 提交 |
| 七、修复建议 | 按 sqli/xss/rce/lfi/ssrf/upload/default-login/listing/headers/git/backup/env/takeover 等 20+ 类给中文处置项，再附模板官方建议 |
| 八、参考资料 | 模板 references |

三种格式都真实生成，不再写 `_TODO.txt`：

- **DOCX**：纯 Go 写 OOXML（zip + document.xml + styles.xml），Word / WPS 直接打开可编辑。A4、页边距、标题层级、灰底等宽代码块、表格边框都已设好，漏洞之间自动分页。实测 6.3KB，168 个段落、4 张表。
- **PDF**：调用系统自带 Edge / Chrome / Chromium 无头打印（`--headless=new --print-to-pdf`），不引入任何第三方运行时、不外传内容；已加 `--no-pdf-header-footer` 去掉浏览器页眉页脚。找不到浏览器时降级提示"用 HTML 打印"，不影响其它格式。实测 A4 两页 134KB，中文排版正常。
- **HTML / TXT / JSON**：保留，HTML 同时是 PDF 的排版源，CSS 里做了分页控制（`page-break-before`、`page-break-after: avoid`）。

脱敏从"只改标题和 URL"扩展到全部字段：请求行、响应体、Cookie、Authorization、令牌、手机号、证件、邮箱都过一遍，且**只作用于导出视图**，数据库里的原始结果不动，勾选"同时生成未脱敏副本"还能出 `_raw`。

代码结构变化：报告相关代码抽到 `internal/report` 包（`Write / HTML / PlainText`），这样在 Linux 上就能跑 `cmd/reporttest` 做离线验证，不必等 Windows。

## 首次使用

点工具条上的 **库更新**，先把引擎和模板库拉下来（约 55MB，一次就够）：

1. `nuclei` 引擎 → `data\bin\nuclei.exe`（v3.11.1，带 sha256 校验）
2. 官方模板库 → `data\templates\`（约 1.5 万个模板，66MB）

不点也行，点“开始”时会自动补下载，只是要等。

## 扫描参数说明

| 参数 | 说明 |
|---|---|
| 端口策略 | Web 常用 / Top100 / Top1000 / 全端口 / 自定义（`8080,9000-9100`） |
| 扫描深度 | **标准**（low 及以上，不含信息级）/ **快速**（medium 及以上 + 高风险标签）/ **完整**（全模板 + 信息级） |
| 最大主机数 | CIDR 展开上限，默认 1024，超了直接报错不偷偷截断 |
| 请求速率 | nuclei 的 `-rl`，默认 150 rps |
| 包含信息级 | 关掉能显著提速（信息级模板数量最多、最耗时） |

## 实测速度（云主机上对本机测试站）

| 场景 | 耗时 |
|---|---|
| 端口 + 指纹（单目标 1 端口） | < 1 秒 |
| 标准档，1 个 URL | 约 1.5 分钟 |
| 标准档，2 个 URL | 约 4.6 分钟 |
| 快速档，2 个 URL | 约 3 分钟 |
| 完整档（含信息级），1 个 URL | 约 12 分钟（旧参数，已优化掉） |

瓶颈在请求数（上万模板 × 每个目标），不在程序本身。想更快就调高请求速率或关掉信息级。

## 为什么抗住了几个坑

| 坑 | 处理 |
|---|---|
| nuclei 自带模板更新静默失败、落盘位置不受控 | 改成自己拉官方仓库 tarball（`codeload.github.com`），可校验、可计数、有镜像回退 |
| 逐个 URL 起 nuclei 进程，每次都要解析上万模板 | 改成批量单进程 `-l targets.txt`，模板只加载一次 |
| 带 OAST 的模板在等回连，把整轮拖到十几分钟 | 加 `-ni` 关掉 interactsh（OAST 在 M5 自建） |
| 同一模板多处匹配产生重复行 | 加 `-spm`，同一模板命中第一个就停 |
| headless / code / javascript 模板需要浏览器或解释器 | 加 `-pt http`，只跑 HTTP 协议模板 |
| 子进程弹黑框 | 用 `SysProcAttr{HideWindow: true}` |
| 通过 `-sj` 拿真实进度 | 解析 nuclei 的 stats JSONL，进度条是真实百分比 |

## 已验证（Linux 端实测）

- 端口探测 → 指纹 → 批量 nuclei → JSONL 解析 → 结果回调，全链路跑通
- 引擎自动下载：45MB zip、sha256 校验、解压、执行，全部成功
- 模板库自动拉取：14975 个模板落盘，66MB
- 真实模板命中：`dir-listing`、`http-missing-security-headers`、`tech-detect` 均可正常识别

## 未验证

- Windows 真机上的完整链路（需要你的网络能到 GitHub；不通会自动换镜像，都失败会有明确日志）
- 界面在提权后的下载进度展示

## 已知限制

- SYN 半开仍未实现（M5），选它会给提示并回落 TCP connect
- 认证扫描、OAST 勾选框还没接后端（M5）
- OAST 相关漏洞（盲注、盲 SSRF）本阶段检不出
- 结果未做去重与三级确认（M3）
- PDF / DOCX 导出仍是占位（M4）

## 源码结构

```
main.go                     入口：提权、数据目录、启动
ui.go                       主窗口、四个页面、事件流
model.go                    结果表模型
report.go                   脱敏规则、HTML/TXT/JSON 导出
windows_helpers.go          IsAdmin / ElevateSelf / MsgBox
internal/scan/ports.go      端口预设与表达式解析
internal/scan/probe.go      CIDR 展开、TCP 端口探测
internal/scan/fingerprint.go HTTP/HTTPS 判定、标题、banner
internal/scan/nuclei.go     引擎安装校验、批量检测、JSONL 解析
internal/scan/templates.go  官方模板库拉取与解压
internal/scan/engine.go     四阶段编排
cmd/selftest/main.go        无界面自测工具
app.manifest                清单
build.sh                    交叉编译脚本
```

## 自测（Linux / macOS 可用）

```bash
go run ./cmd/selftest update ./data          # 下引擎和模板
go run ./cmd/selftest 127.0.0.1 8080 ./data fast
```

## M9：接入用户自己的 / 第三方漏洞库（v0.9.0）

目标：把“只能跑内置模板”放开成三入口，同时不要求用户学 nuclei 语法。

1. 新增 `internal/vdb`：条目模型（path/status/body_contains/body_regex/header_regex/title_regex/server_regex）、加载器（JSON / YAML / JSONL / `{entries:[]}` 包装）、正则编译、被动匹配器、POC 转换器、远程同步、配置持久化。
2. 被动匹配器按条目前往目标发单次 GET，同一路径做响应缓存，避免 N 条目打 N 次；命中保留请求行与响应头/体作为复现证据。
3. POC 转换：xray / afrog 共用 `rules` / `rule` → `request` + `expression` 结构；从 expression 抽 status / bcontains / bmatches / headers 判定，生成 nuclei raw http 模板。
   - 踩坑：headers 写成 `- "K: V"` 序列时 nuclei 校验报 `cannot unmarshal !!seq into map[string]string`，必须输出 map。改完 `nuclei -validate` 通过。
   - 踩坑：只带 status 的 POC 会转出“200 即命中”的模板，实测会把任意正常页判成漏洞，因此直接拒绝转换并给出原因。
4. 引擎接入：指纹阶段后新增“漏洞库匹配”阶段（66%），与 nuclei 阶段独立；Win7 上也能跑（纯 Go，不依赖 nuclei）。
5. 深度过滤坑：快速模式的 `-tags` 白名单会把导入模板全部过滤掉，实测命中数为 0；白名单补 `imported` 后恢复。
6. 结果来源：nuclei 结果按 `template-path` 判定内置/自定义；库结果按条目来源标注本地文件或远程文件。结果表加“来源”列，TXT/HTML/DOCX/PDF/JSON 报告同步带出。
7. 验证：单测（加载、非法条目、对本机 HTTP 服务的命中、转换与跳过）+ 端到端（本地 18099 服务，库命中 38.5 分，转换模板命中 56.9 分）+ `nuclei -validate` 全绿。
