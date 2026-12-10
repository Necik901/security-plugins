# 依赖漏洞看板 · 使用说明

读 lock 文件，去 [OSV.dev](https://osv.dev) 查漏洞，按严重性列出问题包和最小升级版本。不需要 API key。

## 需要什么

- Node 18 或更高（用到全局 `fetch`）
- 一个 lock 文件：`package-lock.json`、`npm-shrinkwrap.json`、`yarn.lock` 或 `requirements*.txt`
- 联网（查 OSV 公共接口）

## 快速开始

```bash
# 在项目目录里，自动找 lock 文件
node 04-dependency-audit/osv.js

# 或者直接指路径
node 04-dependency-audit/osv.js ./app
node 04-dependency-audit/osv.js ./app/package-lock.json
```

输出：

```
依赖漏洞看板
────────────────────────────────────────────────────────────────
清单    package-lock.json  (npm)
依赖    3 个唯一版本

结果    31 条   critical 1   high 14   moderate 15   low 1

minimist@1.2.0
  CRITICAL GHSA-xvch-5gv4-984h  CVE-2021-44906
           Prototype Pollution in minimist
           升到 1.2.6 及以上
```

```bash
node 04-dependency-audit/osv.js --help   # 全部参数
```

## 选项

| 选项 | 作用 |
| --- | --- |
| `[目录或文件]` | 默认当前目录，自动探测 lock 文件 |
| `--json` | 输出结构化结果 |
| `--min-severity <级别>` | 只显示该级别及以上：`critical` / `high` / `moderate` / `low` |
| `-h, --help` | 显示说明 |

## 输出怎么读

- 按包分组，同一包的多条漏洞排在一起。
- 每行：严重性、漏洞编号（GHSA / CVE）、摘要。
- **「升到 X 及以上」** 是从 OSV 的受影响版本区间里，取大于你当前版本的最小 `fixed` 值。它是"最小修复版本"，不是建议你直接跳大版本。

发现严重或高危时退出码为 1。

## 常见用法

```bash
# 只看高危以上，每天扫一次足够
node 04-dependency-audit/osv.js . --min-severity high

# CI 卡口：有严重/高危时退出码为 1
node 04-dependency-audit/osv.js . --min-severity high || echo "有高危依赖，阻断合入"

# 导出给安全看板
node 04-dependency-audit/osv.js . --json > deps.json
```

## 排错

| 现象 | 原因与处理 |
| --- | --- |
| `没找到 package-lock.json ...` | 目录里没有 lock 文件，或你用的是 pnpm（本项目不支持 `pnpm-lock.yaml`） |
| `不支持的文件: pnpm-lock.yaml` | 同上，先用 `npm i --package-lock-only` 生成一份 |
| `跳过 N 行非固定版本` | `requirements.txt` 里的 `>=` / `~=` 无法精确定位版本，改成 `==` |
| `执行失败: fetch failed` | 网络不通，需要代理 |
| 同一漏洞重复出现多次 | 不同依赖各自引入了同一个包的不同版本，按包分别看 |

## 边界

- 只反映**已知**漏洞，零日查不到。
- 漏洞存在 ≠ 你一定可被利用，要看实际调用路径与输入是否可控。
- 只解析 lock 文件，不分析源码，也不改 `package.json`。
- 数据来源 OSV.dev（聚合 GHSA、PyPA、RustSec 等），查询是逐批 POST，大项目会慢几秒。
