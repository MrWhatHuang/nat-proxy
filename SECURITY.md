# Security Policy

## Reporting a vulnerability

请不要在公开 issue 中提交漏洞细节或真实凭证。请通过 GitHub 仓库的
**Security → Report a vulnerability**（私密安全公告）向维护者报告，并附上
复现步骤和影响范围。

## Security model

natproxy 有三个独立的凭证角色，互不越权：

| 凭证 | 前缀 | 在哪 | 能做什么 |
| --- | --- | --- | --- |
| admin token | `adm_` | `NP_ADMIN_TOKEN` / `<data-dir>/admin-token` | 最高权限：管理 API / 管理后台（可建删用户、key、改服务） |
| 后台用户账号 | 密码（PBKDF2 哈希） | `<data-dir>/users.json` | 按角色：管理员管全部，普通用户只管自己的密钥 |
| receiver token | `npr_` | `<data-dir>/receiver-token` | 只读角色：列服务、开流（把服务映射到本地） |
| client key | `npk_` | 管理页面创建 | 只用指定的那组内网服务上线 |

默认值即安全基线：

- **控制口（client / receiver / data）默认 TLS**。未提供 `--tls-cert` / `--tls-key` 时，
  首次启动会在 data-dir 自动生成自签证书 `tls-selfsigned.crt` / `tls-selfsigned.key`。
  客户端 / 接收端默认使用 TLS；自签证书用 `--tls-ca <data-dir>/tls-selfsigned.crt` 信任。
  `--insecure-plaintext`（server）与 `--tls=false`（client / receiver）只用于本机调试。
- **管理页面默认只监听 `127.0.0.1:9000`**，不对外网暴露。管理 API 只接受
  `X-Admin-Token` 头或 `Authorization: Bearer`（静态 admin token 或登录会话 token），不接受 `?token=` 查询串。
- 后台登录支持用户名 + 密码或管理员密钥，返回 12 小时有效的内存会话 token；密码以随机盐
  PBKDF2-HMAC-SHA256（210000 次迭代）保存，接口不返回哈希；用户管理仅管理员可访问，停用用户、
  删除用户或重置密码会注销其会话并踢掉名下客户端。
- 所有 secret 都由 crypto/rand 生成（24 字节 = 192 bit），存放在权限为 700 的
  data-dir、600 的文件中；启动日志不打印 token。
- 每个 data 流用独立的随机 ticket 认领（一次性，只发给对应 stream 的两端）。
- 控制消息单条上限 1 MiB；认证读取有 15s 超时，连接有读超时和空闲超时。

### Trust boundary

服务的内网目标（target）由**服务端**上的服务配置决定，客户端收到 `dial` 后会连它。
因此服务端（或 admin token）被入侵，攻击者可以改一个服务的 target，让客户端在内网里
dial 任意 IP:port 做横向移动。服务端请单独保管，只暴露必要的服务；不要把 admin
token 放到接收端或客户端机器上（接收端用 `npr_` receiver token）。

### Not provided

不做：开放注册、mTLS / OIDC / SSO、审计日志、细粒度限速 / 连接数限制。需要这些请用 frp 等
更成熟的方案，或自行在反代 / 防火墙层加。

## Never commit secrets

本仓库不包含也不接受真实的部署凭证。提交前请确认以下内容没有进入仓库或
发布工件：

- `NP_ADMIN_TOKEN`（`adm_...`）——拥有管理页面的最高权限；
- `NP_RECEIVER_TOKEN`（`npr_...`）——接收端口令；
- `npk_...` 客户端 key——可顶替客户端上线并访问其绑定的内网服务；
- `server.env`、`client.env`、`data/keys.json`、`data/users.json`、`data/admin-token`、`data/receiver-token`；
- TLS 私钥、证书（含 `tls-selfsigned.key`）和 `.lego/` 账户数据；
- 真实域名、公网 IP、内网地址、客户名称等部署环境信息。

如果凭证不小心被提交或分享：立即在管理页面轮换 / 停用对应 key，在「设置」重置管理员密钥、
修改受影响用户密码或停用账号，并更换 receiver token（删除对应文件后重启即可重新生成）。仅从仓库中删除
文件不足以消除泄露，还要检查 git 历史和所有发布出去的压缩包、构建产物。

## Deployment notes

- 管理页面默认只监听 `127.0.0.1:9000`，建议通过 SSH 隧道或 HTTPS 反代访问；
- 管理页面若暴露到公网，务必使用强随机 admin token 并强制 HTTPS；
- 管理员密钥与用户密码应使用不同的强凭据；重置管理员密钥后旧密钥与其它管理员会话立即失效；
- 控制口默认是 TLS；有域名 / 公网请用正式证书（`--tls-cert` / `--tls-key`）。
  不要在生产用 `--tls-skip-verify`；
- 不要把 `--admin-listen` 设成 `0.0.0.0`，也不要把 9000 端口放给公网；
- 只代理自己拥有或获授权访问的设备与网络。
