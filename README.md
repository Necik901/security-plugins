# 安全插件

八个能独立跑起来的安全小工具。每个都只解决一个具体问题，输出一段能直接看懂的结论。

![零依赖](https://img.shields.io/badge/dependencies-0-b83a2b) ![Node](https://img.shields.io/badge/node-%3E%3D18-1a1a19)

## 为什么是八个零依赖小工具

安全自查的门槛往往不是"没有工具"，而是"为了查一次要装一堆东西"。这里每个工具都是单个文件 + Node 内置模块，克隆下来直接跑，不执行 `npm install`，不产生 `node_modules`。

能离线就离线：图片清洗、密钥扫描、密码库、局域网盘点全程不出本机。必须联网的只有两个 —— 依赖漏洞查 OSV、密码查 HIBP —— 且都只发送最小必要信息。

## 工具目录

| # | 工具 | 一行说明 | 运行 |
| --- | --- | --- | --- |
| 01 | [网站安全头体检器](01-security-headers/) | 十项响应头打分配置建议 | `node 01-security-headers/headers.js example.com` |
| 02 | [图片元数据清洗器](02-image-metadata/) | 去掉 EXIF 与 GPS，浏览器内完成 | 打开 `02-image-metadata/index.html` |
| 03 | [敏感信息扫描器](03-secret-scan/) | 扫目录与 git 历史找硬编码密钥 | `node 03-secret-scan/scan.js . --git` |
| 04 | [依赖漏洞看板](04-dependency-audit/) | 按严重性列漏洞和最小修复版本 | `node 04-dependency-audit/osv.js` |
| 05 | [钓鱼域名检测](05-phishing-check/) | 同形字与品牌相似度打分 | `node 05-phishing-check/phishing.js a.xyz` |
| 06 | [密码泄露自查](06-password-pwned/) | k-anonymity 查 HIBP，明文不出本机 | `node 06-password-pwned/pwned.js` |
| 07 | [本地密码库](07-local-vault/) | scrypt + AES-256-GCM 单文件加密库 | `node 07-local-vault/vault.js init` |
| 08 | [局域网设备盘点](08-lan-inventory/) | 读 ARP 表，识别厂商与风险端口 | `node 08-lan-inventory/lan.js` |

## 快速开始

工作台页面（卡片式入口，浏览器打开即可）：

```bash
node serve.js
# 或直接双击 index.html
```

单个工具直接跑，例如：

```bash
node 01-security-headers/headers.js github.com
node 03-secret-scan/scan.js . --git
node 05-phishing-check/phishing.js github-login.xyz
```

也可以用 npm scripts：

```bash
npm run headers -- github.com
npm run scan
npm run deps
```

## 使用说明在哪

**先看总说明书：[manual.html](manual.html)（推荐，带目录侧栏与搜索）· [MANUAL.pdf](MANUAL.pdf)（发给别人用）· [MANUAL.md](MANUAL.md)（纯文本原稿）** —— 一页覆盖八个工具的准备、最短命令、参数表、输出怎么读、三个组合用法、排错速查和边界说明，第一次上手照它抄就行。

需要单个工具的细节时，再往下看。每个工具目录下都有一份 `README.md`，结构统一：

**需要什么 → 快速开始 → 参数表 → 输出怎么读 → 常见用法 → 排错 → 边界**

命令行工具还可以直接在终端里问：

```bash
node 01-security-headers/headers.js --help
node 03-secret-scan/scan.js --help
node 04-dependency-audit/osv.js --help
node 05-phishing-check/phishing.js --help
node 06-password-pwned/pwned.js --help
node 07-local-vault/vault.js --help
node 08-lan-inventory/lan.js --help
```

工作台页面（`index.html`）每张卡片下方也有「使用说明 →」直达链接。

## 共同约定

- **`--json`**：所有命令行工具都支持，便于接进流水线或自己写看板。
- **退出码**：发现高危项返回 `1`，连接/参数错误返回 `2`，可以直接当 CI 关卡或 pre-commit 钩子。
- **脱敏**：涉及密钥的输出一律只显示首尾，中间打码 —— 报告本身不能成为新的泄露源。
- **零依赖**：只用 Node 内置模块，Node 18+ 即可运行。

## 注意事项

这些工具是"体检"，不是"治疗"，也不是渗透测试工具：

- 分数低、命中多都只是线索，需要人工确认。
- 只反映**已知**问题（已知漏洞、已知弱口令、已知规则）。
- 请只对自己的资产、自己的代码、自己的网络使用。未经授权扫描他人系统在多数司法辖区是违法的。

## License

MIT
