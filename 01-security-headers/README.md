# 网站安全头体检器 · 使用说明

给一个域名，抓下真实响应头，十项加权打分，每条问题都附上可以直接粘贴的配置。

## 需要什么

- Node 18 或更高（`node -v` 确认，低于 18 没有全局 `fetch`）
- 网络能访问目标站点；内网站点要求本机可达
- 不需要 `npm install`，不需要 API key

## 快速开始

在仓库根目录执行：

```bash
node 01-security-headers/headers.js example.com
```

输出：

```
网站安全头体检
────────────────────────────────────────────────────────────────
目标   https://example.com/
状态   HTTP 200   耗时 710ms
得分   42 / 100  评级 D

未通过  5 项
 [FAIL] 20分  内容安全策略 CSP
        没有 CSP，XSS 几乎没有第二道防线
        建议 → Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'
```

随时用 `--help` 看全部参数：

```bash
node 01-security-headers/headers.js --help
```

## 选项

| 选项 | 作用 |
| --- | --- |
| `<域名或URL>` | 必填；没写协议自动补 `https://` |
| `--json` | 输出结构化结果，给脚本或流水线用 |
| `--min <分数>` | 低于该分数时退出码为 1，用于卡 CI |
| `-h, --help` | 显示说明 |

## 输出怎么读

- **得分** = 通过项权重之和 + 待改进项权重的一半，满分 100。
- **评级** A ≥ 90、B ≥ 75、C ≥ 60、D ≥ 40，其余 E。
- 三组分别是：必须修（未通过）、建议修（待改进）、已达标（通过）。
- 每条问题下的 `建议 →` 可以直接贴进 Nginx / Apache / 中间件配置。

权重分配：CSP 20、HTTPS 15、HSTS 12、点击劫持 10、Cookie 10、nosniff 8、CORS 8、Referrer 6、版本泄露 6、Permissions-Policy 5。

## 常见用法

```bash
# 上线前卡口：低于 80 分直接失败
node 01-security-headers/headers.js mysite.com --min 80

# 批量巡检几个站
for d in a.com b.com c.com; do node 01-security-headers/headers.js $d --min 75; done

# 只关心哪些项没过
node 01-security-headers/headers.js mysite.com --json | jq '.checks[] | select(.status=="fail") | .title'
```

## 排错

| 现象 | 原因与处理 |
| --- | --- |
| `无法连接 xxx: fetch failed` | 域名拼错、DNS 不通，或本机需要代理 |
| 状态是 403 / 503，但检查照常出结果 | 站点有 WAF；响应头仍会被评估，先确认状态码本身是否正常 |
| 明明配了 HSTS 却报缺失 | CDN / 反向代理把响应头吞了，检查边缘节点 |
| 得分很高但站点还是被黑 | 本工具只看响应头，不测业务逻辑与鉴权 |

## 边界

- 只请求你给的那一个地址，只跟随跳转，不爬站。
- 不验证 CSP 是否真能挡住攻击，只检查指令写得对不对。
- 分数低不等于"正在被攻击"，分数高也不等于"安全"。
