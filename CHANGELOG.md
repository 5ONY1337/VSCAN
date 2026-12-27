# 更新日志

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
