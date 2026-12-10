# 网站安全头体检器

给一个域名，抓下响应头，逐项打分并给出可直接粘贴的修复配置。

## 用法

```bash
node headers.js example.com              # 自动补 https://
node headers.js https://example.com --json
node headers.js example.com --min 80     # 低于 80 分退出码为 1，可挂 CI
```

需要 Node 18+，无第三方依赖。

## 检查项与权重

| 权重 | 检查项 | 关注点 |
| --- | --- | --- |
| 20 | 内容安全策略 CSP | 是否缺失，`unsafe-inline` / `unsafe-eval` / `*` |
| 15 | HTTPS 传输 | 跟随跳转后的最终地址 |
| 12 | HSTS | `max-age` 是否 ≥ 180 天、是否含子域 |
| 10 | 点击劫持防护 | `X-Frame-Options` 或 `frame-ancestors` |
| 10 | Cookie 属性 | `Secure` / `HttpOnly` / `SameSite` |
| 8 | MIME 嗅探防护 | `X-Content-Type-Options: nosniff` |
| 8 | CORS 开放度 | `*` 与 `allow-credentials` 的危险组合 |
| 6 | Referrer 策略 | 是否 `unsafe-url` |
| 6 | 服务器信息泄露 | `Server` 版本号、`X-Powered-By` |
| 5 | 浏览器特性权限 | `Permissions-Policy` |

满分 100，`warn` 记半分。评级：A ≥ 90，B ≥ 75，C ≥ 60，D ≥ 40，其余 E。

## 输出示例

```
得分   42 / 100  评级 D

未通过  5 项
 [FAIL] 20分  内容安全策略 CSP
        没有 CSP，XSS 几乎没有第二道防线
        建议 → Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'none'
```

## 边界

- 只看响应头与 `<meta>`，不测实际 XSS / 点击劫持能否利用。
- 分数低不等于"被黑"，分数高也不等于"安全"。
- 不做深度爬取，只请求你给的那一个地址。
