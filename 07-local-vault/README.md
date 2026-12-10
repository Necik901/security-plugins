# 本地密码库

主密码经 scrypt 派生密钥，整个库用 AES-256-GCM 加密，单文件存储，不联网。

## 用法

```bash
node vault.js init                    # 创建库，设置主密码
node vault.js add github              # 交互输入账号 / 密码 / 备注
node vault.js add github --user me --secret "xxx" --note "工作号"
node vault.js get github
node vault.js list                    # 只列名称和账号，不显示密码
node vault.js rm github
node vault.js passwd                  # 换主密码，全部条目重新加密

node vault.js --file D:/keys/work.json list   # 指定库文件
```

默认库文件是当前目录下的 `vault.json`，也可以通过环境变量 `SAFE_VAULT` 指定。

## 加密设计

- KDF：scrypt，N = 2¹⁶，r = 8，p = 1，16 字节随机盐
- 加密：AES-256-GCM，12 字节随机 IV，16 字节认证标签，AAD 绑定版本串
- 存储：`{ version, kdf, cipher: { iv, tag, ct } }`，全部 base64
- 完整性：GCM 认证失败即视为密码错误或文件被篡改，不会返回半截明文

文件权限设为 `0600`（Windows 上忽略该权限位）。

## 该做什么

- `vault.json` **不要提交到 git**，仓库里已放好 `.gitignore`。
- 主密码至少 12 位，别跟任何账号的密码重复。
- 定期把库文件备份到离线介质 —— 主密码丢了就真的打不开，没有后门。

## 边界

这是教学级实现，不是审计过的产品。真正重要的凭据建议用 Bitwarden / 1Password / KeePassXC。

未实现的安全能力：剪贴板自动清空、自动锁屏、内存加密、二次验证、审计日志。
