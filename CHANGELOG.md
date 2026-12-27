# 更新日志

## v0.9.0

本版只出 Win10/11 完整版；Win7 / Win8 兼容线冻结在 v0.8.0。

### 新增：可接入用户自己的 / 第三方漏洞库
- “漏洞库”页：自定义 nuclei 模板来源（目录、文件）、自建库来源、远程库源、扫描开关，全部落盘到 `data/vdb/config.json`
- 自定义模板作为额外 `-t` 传给 nuclei，与内置模板并行；结果按模板路径标注来源
- 第三方 POC 导入：识别 nuclei / xray / afrog 三种 YAML，xray 与 afrog 自动转 nuclei raw http 模板，转换失败会给出原因而不是静默丢弃
- 只有状态码判定（`response.status == 200`）的 POC 一律跳过，避免整站误报
- 自建漏洞库：JSON / YAML / JSONL，条件支持 path / status / body_contains / body_regex / header_regex / title_regex / server_regex
- 自建库被动匹配：每个 HTTP 服务按条目发单次 GET（可限流），命中带请求/响应原文作为复现证据；状态码 + 内容证据判确认，仅内容证据判疑似
- 远程 / 第三方库源：任意 http/https 库文件，一键同步，只读拉取，解析失败自动丢弃并说明原因
- 快速模式标签白名单加入 `imported`，导入的模板不会被深度过滤掉

### 结果与报告
- Finding 增加来源字段；结果表新增“来源”列；TXT / HTML / DOCX / PDF / JSON 报告均标注来源
- 自建库条目的判定依据改为“实际响应内容命中”，不再是模板匹配措辞

### 工程
- 新增 `internal/vdb` 包：条目加载、条件匹配、POC 转换、远程同步、配置持久化
- 新增单元测试：库加载与非法条目拒绝、对本地 HTTP 服务的命中断言、xray/afrog 转换与“仅状态码跳过”
- 自检工具新增 `vdb <dir>` 与 `import <src> <out>` 子命令
- CI 发布附件收敛为完整版 exe + SHA256SUMS，Win7 产物仅作为构建校验

## v0.8.0

首个可公开发布版本。功能按里程碑累积：

### 扫描能力
- 目标支持域名、IP、CIDR（CIDR 自动展开）
- 端口策略五档：Web 常用 / Top100 / Top1000 / 全端口 / 自定义表达式（`80,443,8000-8100`）
- TCP connect 探测 + 服务指纹（HTTP/HTTPS 判定、Server、Title、TLS 证书、banner）
- 检测内核为官方 nuclei v3.11.1，模板库 14975 条，自行从 GitHub 拉取并校验 SHA256
- 扫描深度三档：标准 / 快速（高频标签 + medium 以上）/ 完整（含 info）
- 认证扫描：Cookie、自定义 Header、Basic、Bearer
- 自建 OAST 回连：HTTP 高位端口 + 可选 DNS 53/UDP，检测盲 SSRF / 盲 RCE

### 结果处理
- 同模板同 URL 去重
- 三级确认：确认 / 疑似 / 信息
- 风险分 = 严重度 45% + CVSS 25% + EPSS 20% + KEV 10%，乘状态系数
- CISA KEV 与 EPSS 情报本地缓存 24 小时，拉不到自动降级

### 报告
- 八段式：概述 / 前置条件 / 复现请求 / 响应与命中片段 / 判定依据 / 复现步骤 / 修复建议 / 参考
- 格式：HTML、TXT、JSON、DOCX（纯 Go OOXML）、PDF（系统 Edge/Chrome 无头打印）
- 敏感信息脱敏：手机号、证件、银行卡、邮箱、令牌、Cookie、Authorization，可选生成未脱敏副本

### 客户端
- 原生 Win32（lxn/walk），无 WebView2、无 .NET、无外部运行时
- 默认管理员（asInvoker + ShellExecute runas 自提权，可 `--no-elevate`）
- 完整版本信息与图标，manifest 含 Common Controls 6、DPI 感知、Win7-Win11 兼容声明
- Win7/8 兼容版（Go 1.20.14，amd64 + 386），Win7 上自动降级为资产发现
- 提供 Defender 加白、签名、自签名证书三个 PowerShell 脚本

## 已知限制

- Win7/8 无法运行 nuclei 3.x 内核，只做资产发现与指纹
- PDF 依赖系统 Edge/Chrome/Chromium，缺失时降级提示用 HTML 打印
- OAST 需要目标是能访问你填的回连地址（公网扫描要填公网 IP 或映射域名）
- 不支持 IPv6 与 SYN 半开（只有 connect 扫描）
