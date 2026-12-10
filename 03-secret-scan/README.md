# 敏感信息扫描器 · 使用说明

扫代码目录或 git 提交历史，找硬编码的密钥、私钥、身份证号、手机号。命中的值一律打码输出。

## 需要什么

- Node 18 或更高
- 要扫的目录；如果要扫历史，目录必须是 git 仓库且本机有 `git`
- 不需要 `npm install`

## 快速开始

```bash
# 1. 先扫当前文件
node 03-secret-scan/scan.js .

# 2. 再扫完整提交历史（很多人只做第一步，结果密钥还躺在历史里）
node 03-secret-scan/scan.js . --git
```

输出：

```
敏感信息扫描
────────────────────────────────────────────────────────────────
目录    D:\work\api
文件    128 个，另扫 git 历史新增行 4021
耗时    96ms

命中    3 处   严重 2   高危 1

严重  AWS Access Key
      D:\work\api\src\config.js:14
      AKIA******PLE
```

```bash
node 03-secret-scan/scan.js --help   # 查看全部参数
```

## 选项

| 选项 | 作用 |
| --- | --- |
| `[目录]` | 要扫的目录，默认当前目录 |
| `--git` | 追加扫描 `git log --all -p` 里所有新增行 |
| `--json` | 输出结构化结果 |
| `--quiet` | 不打印报告，只用退出码（适合挂钩子） |
| `-h, --help` | 显示说明 |

## 结果怎么处理

按严重性分四档，命中严重或高危时退出码为 1：

| 严重度 | 规则示例 |
| --- | --- |
| 严重 | 私钥文件内容、AWS Access Key / Secret、GitHub Token、Slack Token、Stripe Key |
| 高危 | 阿里云 / 腾讯云密钥、Google API Key、身份证号（带校验位验证） |
| 中危 | JWT、疑似硬编码密钥赋值、高熵字符串 |
| 低危 | 手机号 |

处理顺序很重要：

1. **先人工确认真伪** —— 命中不等于真密钥，可能是测试样例。
2. **确认是真的 → 立刻去服务商侧轮换**，再清理代码。只删代码不算修好，密钥已经可见过了。
3. **进了 git 历史 → 需要改写历史**（`git filter-repo`），并假定它已泄露。
4. 是测试假值 → 在规则里加例外，避免下次继续刷屏。

## 常见用法

```bash
# 挂成 pre-commit 钩子：有高危就不许提交
node 03-secret-scan/scan.js . --quiet || exit 1

# 导出 JSON 自己写看板
node 03-secret-scan/scan.js . --git --json > findings.json

# 只扫某个子目录
node 03-secret-scan/scan.js ./src
```

## 排错

| 现象 | 原因与处理 |
| --- | --- |
| `git     不是 git 仓库，或 git 不可用` | `--git` 需要目标目录有 `.git`，或本机 PATH 里没有 git |
| 扫描很快但文件数是 0 | 目录没权限，或全是二进制/超 2 MB 被跳过 |
| 误报很多 | 常见于测试夹具（fixture）和文档；用 `--json` 过滤 `rule` 字段排除 |
| 历史扫描很慢 | 仓库很大，`git log -p` 输出量巨大；可以先只扫工作区 |

## 边界

- 正则 + 熵，会有误报和漏报，替代不了 gitleaks / trufflehog 的完整规则集。
- 只读文件，不修改任何内容，也不联网。
- 跳过 `node_modules`、`.git`、构建产物、二进制、2 MB 以上文件。
