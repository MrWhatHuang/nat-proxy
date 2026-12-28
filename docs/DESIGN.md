# natproxy 设计说明

## 1. 目标与约束

- 一台有公网 IP 的 Linux 服务器（AWS EC2）做中转，把内网服务带到本机。
- 三端都能**主动出站**连服务器：内网主机没有公网 IP、不能做端口映射也可以。
- 服务端按 **key** 授权：一个 key 可以绑定多个服务，每个服务是 `服务名 + 协议(http/tcp) + 内网 host + 内网 port`；同一 key 的客户端一条连接即可承载它全部服务。
- 服务端自带多租户管理后台（独立登录页、左侧菜单、首页概览 / 图表、用户管理、密钥管理、设置）；接收端能「看到」服务端上有哪些代理客户端，并把它们变成本地端口。

设计取舍：**只用 Go 标准库**，零第三方依赖；协议是「一行 JSON + 原生 TCP 字节流」，
足够简单，方便排查和二次开发。

## 2. 组件

| 组件 | 位置 | 职责 |
| --- | --- | --- |
| `server` | AWS（公网） | 监听 `:7000` 控制口与 `:9000` 管理口；保存 key；维护在线客户端 / 接收端；按 stream 做字节中继；管理 API + 页面 |
| `client` | 内网主机 | 用 key 连到控制口；收到 `dial` 后连接 `target`，再开一条 data 连接并双向转发 |
| `receiver` | 本地电脑 | 用 receiver token 连控制口；`list` 看服务；`open` 建流；本地 `net.Listen` 一个端口接浏览器/ssh |

## 3. 连接与端口

服务端只开两个 TCP 监听：

- **控制口** `--listen :7000`：所有连接都从这里进，第一行 JSON 的 `auth.role` 决定类型：
  - `client`：一个 key 一条长连接（控制通道）
  - `receiver`：一条控制通道（receiver token）
  - `data`：某个 stream 的数据通道（临时，用完即关）
- **管理口** `--admin-listen 127.0.0.1:9000`：HTTP 管理页面 + JSON API（默认只绑 loopback）。

所有连接都是 client / receiver → server 的**出站连接**。

### 3.1 HTTPS / WebSocket 备选传输

`--server` 写成 `https://域名/tunnel` 时，客户端 / 接收端先用 RFC 6455 WebSocket 握手连到
管理口上的 `GET /tunnel`（由 nginx 等反代到 127.0.0.1:9000），服务端 `Hijack` 这条连接后
直接交给和 7000 相同的控制协议 handler。之后每个控制 / data 连接都是一条 WebSocket 连接。
这样在安全组只开了 443、或前面有 Cloudflare 代理时也能用。

实现见 `internal/wire/ws.go`（最小帧编解码：binary、ping/pong、close），入口是
`wire.DialServer`（带 `://` 就 `DialWebSocket`，否则普通 `Dial`）与
`wire.UpgradeWebSocket`。因为 WebSocket 是字节流语义，stream 协议本身不需要改。

## 4. 线协议

每条控制消息是**一行 JSON**（UTF-8，`\n` 结尾），即 `json.Encoder` 的自然形式。
`Message` 的字段按 `type` 复用（见 `internal/wire/wire.go`）：

| type | 方向 | 关键字段 | 含义 |
| --- | --- | --- | --- |
| `auth` | C/R → S | role=client/receiver/data, token, stream, ticket, side | 第一条消息，认证 / 认领 stream |
| `auth` | D → S | role=device, token, machine_id, hostname, os, arch, app_version | 桌面客户端上报机器信息，等待角色分配 |
| `device_pending` | S → D | device_id | 设备尚未审批，客户端稍后重发同一 auth |
| `device_approved` | S → D | device_id, assigned=client/receiver | 管理员已分配角色，客户端按角色重连 |
| `device_denied` | S → D | device_id, error | 管理员拒绝该设备 |
| `auth_ok` | S → C/R | service, protocol, target, server_version, key_id | 认证成功（client 还会拿到服务信息） |
| `auth_err` | S → C/R | error | 认证失败，随后断开 |
| `ping` / `pong` | S ↔ C/R | ts | 保活（默认 20s 一次） |
| `dial` | S → C | stream, ticket, target | 让客户端去连内网目标 |
| `dial_result` | C → S | stream, ok, error | 客户端 dial 结果（失败时服务端向 receiver 发 `stream_err`） |
| `list` | R → S | req | 要服务列表 |
| `services` | S → R | req, services[] | 服务列表（name/protocol/online/target/note） |
| `open` | R → S | req, service | 请求为某服务建一条流 |
| `open_ok` | S → R | req, stream, ticket, protocol | 流已分配；receiver 拿 stream/ticket 去连 data 通道 |
| `open_err` | S → R | req, error | 建流失败（服务不存在 / 客户端离线…） |
| `stream_err` | S → R | stream, error | 已分配的流失败了（dial 失败 / 超时 / 断线） |

`auth_ok` 给 client 的 `services` 数组是**该 key 名下全部服务**的列表；`services` / `open` 里的 `service` 用服务名寻址（服务名全局唯一），`ServiceInfo` 里还带 `key_id` / `key_name` 方便展示。

### 数据通道

```
receiver → server:  {"type":"auth","role":"data","side":"receiver","stream":"s_…","ticket":"…"}\n  <原始字节>
client   → server:  {"type":"auth","role":"data","side":"client","stream":"s_…","ticket":"…"}\n  <原始字节>
```

服务端在 `streams[stream]` 上做 **clientData ↔ recvData 的字节对拷**（`io.Copy` + 半关闭）。
`ticket` 是 128-bit 随机数（只发给本 stream 的双方），用来认领数据连接，防止被猜中抢流。

## 5. 一次 `open` 的时序

```
receiver                 server                    client                 内网目标
   │ -- open(req,service) → │                          │                      │
   │                        │ 找 key → 查在线 client    │                      │
   │                        │ -- dial(stream,ticket,target) → │                │
   │ ←-- open_ok(stream,ticket) --                       │                      │
   │                        │                          │ -- TCP dial target → │
   │ == data连接(auth data, side=receiver) ====►        │                      │
   │                        │ ◄==== data连接(auth data, side=client) =========│
   │                        │ 两边齐 → io.Copy 双向对拷（直到双方 EOF/关闭）      │
   │                     ◄== 字节 ==►                     │                  │
```

- `dial` 失败：client 先发 `dial_result{ok:false}` → server `failStream()` → 给 receiver 发 `stream_err`；
- 分配后 30s 内没等到 data 连接：`reapLoop` 超时清理，也发 `stream_err`；
- 任一方掉线（client `dropClient` / 接收端 `dropReceiver`）都会 fail 掉相关的 pending stream。

## 6. 状态与并发

服务端内存：

- `clients map[keyID]*clientConn`：一个 key 至多一条当前连接（重连时先踢旧连接）。
- `receivers map[receiverID]*receiverConn`
- `streams map[streamID]*stream`：`pending`（已 `open` 未成流） / `started`（已在对拷）。
- `upBytes` / `downBytes` 全局 atomic；密钥粒度持久化到 `keys.json` 的 `bytes_up/bytes_down`。

保活与超时：

- 服务端每 20s 向客户端 / 接收端发 `ping`，要求对端 `pong`；读超时（默认 75s）没消息即认为掉线。
- client / receiver 的读循环每条消息重置 read deadline（90s）。
- 掉线后的 client / receiver 各自有指数退避重连（1s → 2s → … 上限 30s）。

半关闭：`io.Copy` 结束后调用 `CloseWrite()`（如果底层支持），让对端能读到 EOF 后也结束；
双方都结束后再 `Close()` 两条连接。

## 7. 持久化

`<data-dir>/keys.json` JSON 文件，程序每次写都 `写临时文件 + rename`（0600）。每个 key 带
`owner_id`（所属后台用户），旧数据里没有 `owner_id` 的 key 启动时会自动归到内置管理员：

```json
{
  "version": 1,
  "keys": [{
    "id": "k_…", "name": "家里的电脑", "token": "npk_…", "owner_id": "u_…",
    "enabled": true, "note": "", "created_at": "…", "updated_at": "…",
    "last_seen": "…", "bytes_up": 0, "bytes_down": 0,
    "services": [
      {"id": "sv_…", "name": "nas-web", "protocol": "http",
       "target_host": "192.168.1.10", "target_port": 80, "note": ""},
      {"id": "sv_…", "name": "home-ssh", "protocol": "tcp",
       "target_host": "192.168.1.10", "target_port": 22, "note": ""}
    ]
  }]
}
```

`<data-dir>/users.json` 保存后台用户：`id / username / password_hash / role(admin|user) / enabled / builtin / note / last_login_at`。
密码为加随机盐的 PBKDF2-HMAC-SHA256（210000 次迭代），接口永远不返回哈希。内置 `admin`（`u_admin`）
账号不可停用 / 删除；首个密码为空，可用管理员密钥登录后在「设置」里设置。

`<data-dir>/admin-token` 在 `--admin-token` 未指定时自动生成（`adm_` + 24 随机字节 base64url）；在后台
「设置」重置管理员密钥后总是写入该文件，之后的启动优先于 `--admin-token` / `NP_ADMIN_TOKEN`。
`<data-dir>/receiver-token` 同理（`npr_` 前缀）。未配置 `--tls-cert/--tls-key` 时，首次启动还会在
data-dir 生成自签证书 `tls-selfsigned.crt` / `tls-selfsigned.key`（`--insecure-plaintext` 可关闭 TLS）。

登录会话保存在服务端内存（`nps_` token，12 小时有效），重启后需要重新登录。登录可使用用户名 + 密码，
或使用管理员密钥（映射到内置 `u_admin`）。`POST /api/me/password` 修改当前用户密码（保留当前会话、注销
该用户其他会话）；`POST /api/settings/admin-token` 仅管理员可用（注销其他管理员会话、持久化新密钥）；
管理员还可创建 / 停用 / 删除用户和重置任意用户密码。当前不开放注册。

## 8. 安全模型

- **admin token**：兼容接口的静态最高权限密钥，等于 root 权限，务必保管好；也可用普通后台账号登录。
  管理页面默认只绑 127.0.0.1，用 SSH 隧道访问。
- **后台用户 / 会话**：角色 `admin`（可管理所有用户和全部 key）与 `user`（只读写自己的 key / 连接 / 概览）；
  会话 token 12 小时有效，停用 / 删除用户或重置密码会立即注销会话。用户停用后其 key 认证也会失败，
  已有客户端立即被踢下线。
- **设备审批**：桌面客户端用 key 上报 `machine_id` 等机器信息后进入 `pending`；管理员在后台把它分配为
  `client`（发送端）或 `receiver`（接收端）后才允许以对应角色上线。带 `machine_id` 的 client / receiver
  认证会校验分配角色，角色不符或未审批 / 被拒绝都会被拒。设备记录随密钥删除一并清理。
- **receiver token (`npr_…`)**：只用于 receiver 认证（list / open），不能调用管理 API。
  泄漏后删掉 `<data-dir>/receiver-token` 并重启即可换新。
- **client key (`npk_…`)**：授权它名下的一组服务（各服务各自有 服务名 / 协议 / host:port）；`FindByToken` 只认 enabled 的 key。
  - 轮换：`POST /api/keys/{id}/rotate` 生成新 token 并立刻踢掉旧客户端（旧 token 不再能认证）。
  - 停用 / 删除：踢掉在线客户端；之后再连返回 `auth_err`。
- **ticket**：每个 stream 随机 128-bit，只下发给对应的 receiver / client 两端；
  没有 ticket 的 data 连接直接被关。
- **传输机密性**：控制口默认 TLS（未配证书时自动生成自签证书；客户端用 `--tls-ca` 信任）。
  `--insecure-plaintext` / `--tls=false` 仅限本机调试。绝不在生产用 `--tls-skip-verify`。
- **信任边界**：服务目标（target）由服务端配置并下发给客户端 dial —— 服务端被入侵可在客户端
  内网横向移动，服务端要单独保管。
- **不做的事**：不是通用 HTTP 代理、不做域名路由 / 虚拟主机、不做开放注册 / SSO / OIDC、不限速。
  key 数 / 连接数多了要换更正式的方案（或加限流）。

## 9. 关键源文件

| 路径 | 内容 |
| --- | --- |
| `internal/wire/wire.go` | `Message` 结构、`Conn`(换行 JSON 读写)、`Pipe`、随机 token/id |
| `internal/wire/net.go` | `Dial`（可选 TLS） / `LoadServerTLS` |
| `internal/server/server.go` | 控制口 accept、client/receiver 读循环、`handleOpen`、data 认领、`relayStream`、超时回收 |
| `internal/server/store.go` | `Key` 与 `Store`（keys.json 持久化） |
| `internal/server/admin.go` | 管理 API（密钥 / 多租户 / 概览 / 连接）与 `/`、`/login` 页面 handler |
| `internal/server/devices.go` | 设备模型、devices.json 存储、设备上报 / 审批控制协议 |
| `internal/server/admin_devices.go` | 设备审批管理 API |
| `internal/server/users.go` | 用户模型、users.json 存储、PBKDF2 密码哈希与校验 |
| `internal/server/auth.go` | 登录 / 会话 / 当前用户 / 改密 / 管理员密钥重置 |
| `internal/server/admin_users.go` | 管理员用户管理 API |
| `internal/server/admin.html` | 管理后台 SPA（左侧菜单、首页图表、用户 / 密钥 / 设置，原生 JS 无外部依赖） |
| `internal/server/login.html` | 独立登录页（账号密码 / 管理员密钥两种登录方式） |
| `internal/client/client.go` | 客户端：auth / 重连 / `handleDial` / 数据通道 |
| `internal/receiver/receiver.go` | 接收端：控制连接、`Services`、`AddMapping`、本地 listener |
| `internal/receiver/ui.go` / `ui.html` | 本地控制台 API 与页面 |
| `e2e/e2e_test.go` | 端到端测试（HTTP + TCP、认证与校验） |

## 10. 可能的演进方向

- 多服务 / 多 key 的负载均衡（同一 name 多个在线客户端）。
- WebSocket / QUIC 传输，或 UDP 支持。
- 用 SQLite 存 key / 访问日志；管理 API 的审计。
- 接受端内置一个 HTTP 反向代理（按 Host / 路径把多个服务放同一个本地端口）。
- Web 端 SSH（xterm.js）或浏览器直接打开。
