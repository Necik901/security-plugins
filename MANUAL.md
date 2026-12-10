# 使用说明书

八个零依赖的本地安全小工具，合起来一页说明。不需要读源码，照着抄命令就能用。

- 每个工具的详细版在 `各工具目录/README.md`
- 终端里随时可以问：`node 某工具.js --help`
- 想点着用：双击 `index.html`，或 `node serve.js` 后开 `http://127.0.0.1:8000`

---

## 一、准备

**需要什么**

| 项目 | 要求 |
| --- | --- |
| Node.js | 18 或以上（只有 02 图片工具不需要） |
| npm install | **不需要**，全部只用 Node 内置模块 |
| 网络 | 04 依赖漏洞、05 域名年龄、06 密码泄露三项要联网；其余完全离线 |
| 系统 | Windows / macOS / Linux 都行；08 依赖系统 ARP 命令，三个平台都已适配 |

**拿到代码**

```bash
git clone https://github.com/Necik901/security-plugins.git
cd security-plugins
```

没有 git 就到仓库页面点 `Code → Download ZIP` 解压。工作目录一定是**仓库根目录**，下面的命令都从这里开始。

**三条命令自检环境**

```bash
node 01-security-headers/headers.js example.com   # 要能出分数
node 03-secret-scan/scan.js .                     # 要能扫出文件数
node 08-lan-inventory/lan.js --no-scan            # 要能列出本机邻居
```

三条都正常，其余工具一定能跑。

---

## 二、速查表

| # | 工具 | 最短命令 | 联网 | 退出码 1 代表 |
| --- | --- | --- | --- | --- |
| 01 | 网站安全头体检器 | `node 01-security-headers/headers.js example.com` | 是 | 低于 `--min` 阈值 |
| 02 | 图片元数据清洗器 | 双击 `02-image-metadata/index.html` | 否 | —（无命令行） |
| 03 | 敏感信息扫描器 | `node 03-secret-scan/scan.js .` | 否 | 有严重/高危命中 |
| 04 | 依赖漏洞看板 | `node 04-dependency-audit/osv.js .` | 是 | 有严重/高危漏洞 |
| 05 | 钓鱼域名检测 | `node 05-phishing-check/phishing.js a.top` | 是（可关） | 有 ≥60 分的高危 |
| 06 | 密码泄露自查 | `node 06-password-pwned/pwned.js` | 是 | —（0 成功 / 2 无输入 / 3 查询失败） |
| 07 | 本地密码库 | `node 07-local-vault/vault.js init` | 否 | 主密码错或解密失败 |
| 08 | 局域网设备盘点 | `node 08-lan-inventory/lan.js --no-scan` | 否 | —（恒为 0） |

通用：所有 CLI 都支持 `--json`，可直接接流水线；`-h` / `--help` 看参数与退出码。

---

## 三、逐个说明

### 01 网站安全头体检器

**能干什么**：给一个域名，抓真实响应头，按十项加权打分（满分 100），每项给出状态、原因和可以直接粘进 Nginx 配置的修复值。

| 检查项 | 满分 |
| --- | --- |
| 内容安全策略 CSP | 20 |
| HTTPS 传输 | 15 |
| HSTS 强制 HTTPS | 12 |
| 点击劫持防护 | 10 |
| Cookie 安全属性 | 10 |
| MIME 嗅探防护 | 8 |
| CORS 开放度 | 8 |
| Referrer 策略 | 6 |
| 服务器信息泄露 | 6 |
| 浏览器特性权限 | 5 |

**命令**

```bash
node 01-security-headers/headers.js example.com
node 01-security-headers/headers.js https://github.com --min 80
node 01-security-headers/headers.js example.com --json
```

**参数**

| 参数 | 作用 |
| --- | --- |
| `--json` | 输出结构化结果，含 `score`、`grade`、每项 `checks` |
| `--min <分数>` | 低于该分数则退出码 1，用于 CI 卡口（默认不卡） |

**输出怎么读**：先看总分和评级——A ≥90、B ≥75、C ≥60、D ≥40、低于 40 为 E。然后只看 `未通过` 那几项，`修复` 一行就是该加的响应头。`待改进` 表示配了但偏宽松。

**注意**：它只看响应头，不代表站点没漏洞；`--min` 建议先跑几次看现有水平再定，直接设 80 会让老站点长期红。

---

### 02 图片元数据清洗器

**能干什么**：把手机照片里的 GPS 坐标、设备型号、拍摄时间、软件信息全部抹掉，重新编码后下载。全程在浏览器内存里处理，文件不上传、不联网。

**怎么用**

1. 双击 `02-image-metadata/index.html`（或工作台里点「打开」）
2. 拖入图片或点击选择，支持 JPG / PNG / WebP
3. 看下方标签区列出了找到的元数据，红色标签是 GPS 定位
4. JPEG 可调质量（70–100，默认 92），PNG 无需调
5. 点「清洗并下载」，得到 `原名-clean.扩展名`（jpg / png / webp 跟随原图）

**注意**：这是**重编码**，不是无损删元数据——像素会经过一次 JPEG/PNG 编码，多次反复处理会有累积损失。发社交平台前处理一次即可。HEIC 等格式浏览器解不了，先转成 JPG。

---

### 03 敏感信息扫描器

**能干什么**：扫目录和 git 提交历史，找硬编码的云密钥、私钥、token、`.env` 泄漏、身份证号、手机号。命中值一律脱敏成 `AKIA******PLE`，报告可以直接贴进 issue。

**命令**

```bash
node 03-secret-scan/scan.js .              # 只扫当前文件
node 03-secret-scan/scan.js . --git        # 追加扫完整提交历史
node 03-secret-scan/scan.js ./api --json > findings.json
node 03-secret-scan/scan.js . --quiet      # 只看退出码
```

**参数**

| 参数 | 作用 |
| --- | --- |
| `--git` | 扫全部提交历史（目录须是 git 仓库），这是**最该用**的参数 |
| `--json` | 结构化输出，含文件、行号、规则、脱敏值 |
| `--quiet` | 不打印报告，仅用退出码判断 |
| `--help` | 参数与退出码 |

**输出怎么读**：按 `严重` / `高危` / `中危` 分组，每条给 `文件:行号` 和规则名。命中私钥和云厂商长期密钥优先级最高——**先轮换，再清代码**，因为仓库一旦 push 过，撤销提交也删不掉克隆。

**注意**：会有误报（测试用的假 key、文档里的示例串）。判断顺序是：确认是否真实 → 真实则立刻轮换 → 再决定是否改写历史。`--git` 在超大仓库上很慢，属正常。

---

### 04 依赖漏洞看板

**能干什么**：读 lock 文件，向 OSV.dev 免费接口批量查询，按严重性列出漏洞、受影响范围和**最小修复版本**（能少升就少升）。

**命令**

```bash
node 04-dependency-audit/osv.js                # 自动找当前目录的清单
node 04-dependency-audit/osv.js ./app
node 04-dependency-audit/osv.js package-lock.json
node 04-dependency-audit/osv.js . --min-severity high
```

**参数**

| 参数 | 作用 |
| --- | --- |
| `--min-severity <级别>` | 只显示该级别及以上：`critical` / `high` / `moderate` / `low` |
| `--json` | 结构化输出，含 CVE/GHSA 编号与修复版本 |

**支持的清单**：`package-lock.json`、`npm-shrinkwrap.json`、`yarn.lock`、`requirements*.txt`（Python 只认 `==` 固定版本，`>=` 无法确定实际版本会跳过）。

**输出怎么读**：先处理 critical，再看修复版本那一列。`修复` 显示 `1.2.0 → 1.2.6` 就只升到 1.2.6，不必跳大版本。同一包多条漏洞时以最高的那条修复版本为准。

**注意**：这是**已披露漏洞**的查询，不是全量安全审计；查不到不代表包干净。接口偶尔限速，失败会提示重试，不是你的配置问题。

---

### 05 钓鱼域名检测

**能干什么**：给一串域名，综合四项打分 0–100：同形字还原（`rn` 冒充 `m`、`0` 冒充 `o`）、与知名品牌相似度、可疑顶级域（`.xyz` `.top` 这类高滥用域）、域名注册年龄（RDAP，越新越可疑）。

**命令**

```bash
node 05-phishing-check/phishing.js github-login.xyz
node 05-phishing-check/phishing.js https://g00gle.com/login
node 05-phishing-check/phishing.js a.top b.xyz --no-rdap
echo "a.top b.com" | node 05-phishing-check/phishing.js
```

**参数**

| 参数 | 作用 |
| --- | --- |
| `--no-rdap` | 跳过域名年龄查询，纯离线可用（批量扫时更快） |
| `--json` | 结构化输出，含逐项扣分理由 |

**输出怎么读**：≥60 高危（退出码 1）、30–59 可疑、<30 低风险。分数不是重点，**理由**才是——每条都写了为什么可疑，比如「抹掉形近字后含 google」。

**注意**：这是启发式打分，官方域名也可能因为短、因为顶级域少见而拿到低分；新注册的合法域名也会被扣分。它帮你排优先级，不替代判断。

---

### 06 密码泄露自查

**能干什么**：查密码是否出现在公开泄露库（HIBP）。本地算 SHA-1，**只把哈希的前 5 位**发出去，服务端返回一批同前缀哈希，本地比对。明文和完整哈希都不出本机。同时给出强度评估。

**命令**

```bash
node 06-password-pwned/pwned.js                    # 交互输入，不回显
echo "MyPass123" | node 06-password-pwned/pwned.js
node 06-password-pwned/pwned.js --stdin
```

**参数**

| 参数 | 作用 |
| --- | --- |
| `--stdin` | 从标准输入读第一行（管道用） |

**输出怎么读**：给出「出现次数」。0 次表示未收录（**不等于绝对安全**，只看已公开的泄露），几千次以上说明这个密码就在常用字典里，必须换。

**注意**：交互模式输入不回显也不进历史，但**用 `echo "密码"` 会留在 shell 历史里**，正式环境建议用交互模式或 `read -s`。退出码 3 是网络失败，强度评估仍会打印。

---

### 07 本地密码库

**能干什么**：单文件加密密码库。scrypt 派生主密钥，AES-256-GCM 加密每条记录（带认证，改一个字节就打不开）。适合存少量账号，跟着文件走。

**命令**

```bash
node 07-local-vault/vault.js init                      # 建库，设主密码
node 07-local-vault/vault.js add github                # 交互填账号/密码/备注
node 07-local-vault/vault.js add github --user alex --secret 'xxx' --note '工作'
node 07-local-vault/vault.js get github                # 查看一条
node 07-local-vault/vault.js list                      # 只列名称
node 07-local-vault/vault.js rm github
node 07-local-vault/vault.js passwd                    # 改主密码
```

**参数**

| 参数 / 环境变量 | 作用 |
| --- | --- |
| `--file <路径>` | 指定库文件，默认 `./vault.json` |
| `--user` `--secret` `--note` | 非交互写入时提供字段 |
| `SAFE_VAULT` | 等价于 `--file` |
| `SAFE_VAULT_PASSWORD` | 非交互提供主密码（脚本用；会进环境变量，注意别泄漏） |

**换机器怎么带走**：只拷 `vault.json` 一个文件，主密码不要跟文件放一起。

**注意**：主密码**丢了就打不开**，没有找回机制——这不只是限制，也是它唯一的保护。别把 `vault.json` 提交进 git（仓库 `.gitignore` 已排除）。自己写加密用于生产要谨慎，重要账号建议用成熟密码管理器；这个工具胜在简单、单文件、可审计。

---

### 08 局域网设备盘点

**能干什么**：读本机已有的 ARP/邻居表，列出同网段见过的设备，按 MAC 前缀识别厂商，可选探测常见端口，回答「谁在我网里」。

**命令**

```bash
node 08-lan-inventory/lan.js                   # 邻居表 + 默认端口探测
node 08-lan-inventory/lan.js --no-scan         # 只看设备，最快
node 08-lan-inventory/lan.js --ports 22,80,443 --timeout 300
node 08-lan-inventory/lan.js --json
```

**参数**

| 参数 | 作用 |
| --- | --- |
| `--no-scan` | 不探端口，只读邻居表 |
| `--ports 22,80,443` | 自定义探测端口，逗号分隔 |
| `--timeout 400` | 单端口连接超时毫秒（默认 400） |
| `--json` | 结构化输出 |

**输出怎么读**：每行一台设备，含 IP、MAC、厂商、开放端口。厂商是 `未知` 通常是随机化 MAC（手机默认隐私 MAC），正常。不认识的设备先看厂商，再看开放端口——开了 22/3389 的要留意。

**注意**：**只读本机缓存**，不扫网段、不碰公网。所以从未与本机通信过的设备看不到；想看全，先 `ping` 一遍网段再跑。组播/广播地址（`ff:ff:ff:ff:ff:ff`、`01:00:5e:*` 等）已自动过滤。它不校验参数、退出码恒为 0，参数写错只会得到一份空或原样的表——跑完先看设备数是不是 0。

---

## 四、三个组合用法

**1. 提交前卡口**（`.git/hooks/pre-commit`）

```bash
#!/bin/sh
node 03-secret-scan/scan.js . --quiet || { echo "有敏感信息，禁止提交"; exit 1; }
```

**2. 上线前三件套**

```bash
node 01-security-headers/headers.js 你的域名 --min 75   # 响应头达不达标
node 03-secret-scan/scan.js . --git                     # 历史里有没有漏 key
node 04-dependency-audit/osv.js . --min-severity high   # 依赖有没有高危
```

三条全 0 退出才算干净，任何一条 1 都别发。

**3. 出报告给别人**

```bash
node 03-secret-scan/scan.js . --git --json > secret.json
node 04-dependency-audit/osv.js . --json > deps.json
```

JSON 里的命中值已脱敏，可以直接附在 issue 或工单里。

---

## 五、排错速查

| 现象 | 原因 | 处理 |
| --- | --- | --- |
| `Cannot find module` | 不在仓库根目录 | `cd` 到仓库根，或写全路径 |
| 01 连接失败 / 超时 | 站点拦了脚本 UA，或本机代理没放行 | 换个站点试；公司网可能需要代理 |
| 01 分数与在线检测站不一致 | 项目权重不同，且重定向后检测的是最终地址 | 看 `最终地址` 那行，别只看分数 |
| 03 文件数是 0 | 目录不存在、全被跳过（`node_modules`/`.git`）、或没权限 | `ls` 确认路径；Windows 下用管理员终端 |
| 03 `--git` 报 not a git repository | 目录不是仓库根 | 传仓库根路径，或去掉 `--git` |
| 04 提示找不到清单 | 目录里没有 lock 文件 | 先 `npm install` 生成 lock，或直接传文件路径 |
| 04 网络失败 | OSV 接口限速或断网 | 等一分钟重试；量大时加 `--min-severity high` 减小请求 |
| 05 全部低风险但明显可疑 | 品牌不在内置表里 | 看「理由」行手动判断；`--no-rdap` 会少一项扣分依据 |
| 06 退出码 3 | 连不上 HIBP | 检查网络/代理，离线时只能看强度评估 |
| 07 `解密失败或主密码错误` | 密码错，或文件被改过 | 密码错没有后路；确认文件没被编辑器动过 |
| 08 一台设备都没有 | 邻居表为空（刚开机没通信过） | `ping` 一下网关，再跑一次 |
| 08 厂商显示未知 | 随机化 MAC 或不在 OUI 表 | 正常现象，靠端口和主机名判断 |
| `git push` 报 Connection reset | 本机没走代理 | `git -c http.proxy="$https_proxy" -c https.proxy="$https_proxy" push` |

---

## 六、边界（哪些事它不做）

- **01** 只看响应头配置，不做渗透测试、不扫端口、不查 TLS 细节
- **02** 只清元数据，不做人脸打码、不做内容识别；重编码有像素损失
- **03** 靠正则与规则匹配，会误报也会漏报；不解析二进制文件
- **04** 只查已披露漏洞库，不是全量审计
- **05** 是启发式评分，不替代沙箱或人工判断
- **06** 只覆盖已公开泄露，未收录不等于安全
- **07** 自写加密，适合个人少量账号；关键资产请用成熟密码管理器
- **08** 只读本机邻居缓存，不主动扫网段（这是有意为之）

这些工具的价值在于：**跑得快、看得懂、能挂进流程**。别当它们是企业级扫描器用。

---

## 七、文档索引

| 想找什么 | 去哪 |
| --- | --- |
| 单个工具详细说明 | `01-security-headers/README.md` 等八份 |
| 终端里查参数 | `node 某工具.js --help` |
| 图形入口 | `index.html`（工作台） |
| 项目总览 | `README.md` |
| 本文 | `MANUAL.md` |

仓库：https://github.com/Necik901/security-plugins
