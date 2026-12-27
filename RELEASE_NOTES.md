# vscan v0.9.0

**本版只出 Win10 / Win11 完整版。** Win7 / Win8 兼容版停在 v0.8.0，不再随大版本更新。

## 这个版本在做什么

v0.8.0 只能跑内置的 nuclei 模板库。实际用起来很快会遇到两种情况：手上有自己的 POC，或者订阅了别人的 POC 库，但都进不来。0.9.0 把入口补上，且不要求你学 nuclei 模板语法。

三种接入方式：

1. **自己的 nuclei 模板**：目录或单个文件直接加进来，扫描时与内置 14975 条一起跑
2. **第三方 POC**：xray、afrog 的 YAML 直接导入，自动转成 nuclei 模板（请求方法/路径/头/体 + 判定条件），只有状态码判定的会被拒，避免整站误报
3. **自建库**：写 JSON / YAML / JSONL 描述“打哪个路径、响应里出现什么就算命中”，程序按条目做单次 GET 验证，命中带请求响应原文

另外支持远程库源：把库文件 URL 加进去，点一下同步就合并到本地，来源与条数都可见。

## 附件

| 文件 | 说明 |
|---|---|
| vscan.exe | Win10 / Win11 x64，完整功能 |
| SHA256SUMS.txt | 校验值 |
| vscan-v0.9.0-source.zip | 源码包（对应 tag v0.9.0） |

Win7 / Win8 版本请到 v0.8.0 的 Release 下载。

## 怎么用（漏洞库）

1. 打开“漏洞库”页
2. 加模板：`添加目录` / `添加文件`，或 `导入 POC 目录` / `导入 POC 压缩包`
3. 加自建库：`生成示例条目` 拿一份模板，改 id / name / match 即可；支持 json / yaml / jsonl
4. 加远程源：填库文件 URL（http/https），点 `同步全部`
5. 需要关掉被动匹配就取消“启用自建库被动匹配”

配置落在 `data\vdb\config.json`；模板在 `data\vdb\templates\`，自建库在 `data\vdb\library\`，远程拉取在 `data\vdb\remote\`。

## 判定口径

- 自建库条目只做单次 GET，不跑破坏性 payload
- 状态码 + 内容证据同时成立 → 确认
- 只有内容证据 → 疑似（避免自定义错误页误判）
- 转换来的 POC 保留原始 expression 到 description，便于回溯

## 已知限制

- xray / afrog 的转换只覆盖 HTTP 请求与 `response.status` / `body.bcontains` / `body.bmatches` / 头部包含，其余表达式会被跳过并写明原因
- 自建库不支持多步交互（登录后二次请求、需先发包再验证），这类请写成 nuclei 模板
- Win7 / Win8 仍然只能做资产发现与指纹，这是 nuclei 3.x 的系统要求决定的

## 授权

仅限已获书面授权的资产。未授权扫描的后果由使用者承担，详见 LICENSE 与 SECURITY.md。
