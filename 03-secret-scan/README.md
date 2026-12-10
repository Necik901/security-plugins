# 敏感信息扫描器

扫代码目录或 git 提交历史，找硬编码的密钥、私钥、身份证号、手机号。

## 用法

```bash
node scan.js .                       # 扫当前目录
node scan.js . --git                 # 再扫一遍全部提交历史
node scan.js ~/projects/app --json   # 机器可读，便于接入流水线
```

发现 `critical` 或 `high` 时退出码为 1，可以直接当 pre-commit / CI 关卡。

## 规则

| 严重度 | 规则 |
| --- | --- |
| 严重 | 私钥文件内容、AWS Access Key / Secret、GitHub Token、Slack Token、Stripe Key |
| 高危 | 阿里云 / 腾讯云密钥、Google API Key、身份证号（带校验位验证） |
| 中危 | JWT、疑似硬编码密钥赋值、高熵字符串（Shannon ≥ 4.4） |
| 低危 | 手机号 |

默认跳过 `node_modules`、`.git`、构建产物、二进制与 2 MB 以上的文件。

## 输出示例

```
命中    5 处   严重 2   高危 1   中危 1   低危 1

严重  AWS Access Key
      src/app.js:1
      AKIA******PLE
```

值只显示首尾，中间打码 —— 报告本身也不能成为新的泄露源。

## 后续动作

命中只是线索，先人工确认：

1. 是真密钥 → **立刻在服务商侧轮换**，再清理代码。只删代码不算修好，历史里还在。
2. 是测试用的假值 → 加进忽略规则。
3. 已进 git 历史 → 需要改写历史（`git filter-repo`），并假定它已泄露。

## 边界

基于正则 + 熵，会有误报和漏报。它替代不了 gitleaks / trufflehog 的完整规则集，胜在零依赖、拿来即用。
