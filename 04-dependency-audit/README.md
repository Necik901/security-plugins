# 依赖漏洞看板

读 lock 文件，去 [OSV.dev](https://osv.dev) 查漏洞，按严重性列出问题包和最小升级版本。不需要 API key。

## 用法

```bash
node osv.js                       # 自动找当前目录的 lock 文件
node osv.js ./app                 # 指定项目目录
node osv.js package-lock.json --json
node osv.js . --min-severity high # 只看高危以上
```

支持 `package-lock.json`（v1/v2/v3）、`npm-shrinkwrap.json`、`yarn.lock`、`requirements*.txt`（只处理 `==` 固定版本）。

发现 `critical` / `high` 时退出码为 1。

## 输出示例

```
结果    3 条   high 2   moderate 1

axios@0.21.1
  HIGH     GHSA-cph5-m8f7-6c5x  CVE-2021-3749
           Inefficient Regular Expression Complexity
           升到 0.21.2 及以上
```

「升到 X」是从 OSV 的 affected ranges 里取大于当前版本的最小 `fixed` 值，不是让你直接跳大版本。

## 数据来源

OSV.dev 聚合了 GHSA、PyPA、RustSec、Go vulndb 等库，覆盖 npm / PyPI / Go / crates.io / Maven 等生态。

## 边界

- 只反映**已知**漏洞，零日查不到。
- 漏洞存在 ≠ 你一定可被利用，要看实际调用路径。
- 未固定版本的依赖（`>=1.0`）无法精确匹配，会被跳过并提示。
