# nat-proxy（natproxy）

[![CI](https://github.com/MrWhatHuang/nat-proxy/actions/workflows/ci.yml/badge.svg)](https://github.com/MrWhatHuang/nat-proxy/actions/workflows/ci.yml)
[![Docker](https://github.com/MrWhatHuang/nat-proxy/actions/workflows/docker.yml/badge.svg)](https://github.com/MrWhatHuang/nat-proxy/actions/workflows/docker.yml)
[![Desktop release](https://img.shields.io/github/v/release/MrWhatHuang/nat-proxy?label=desktop)](https://github.com/MrWhatHuang/nat-proxy/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

自建内网穿透工具，支持 **HTTP / TCP** 转发。仓库提供三种使用形态：

- **Go 单二进制 `natproxy`**：一个二进制包含 `server` / `client` / `receiver` 三个角色。
- **Rust 版 `natproxy-rs`**：`client` / `receiver` 的 Rust 实现，与 Go `server` 同一协议；核心逻辑在 `natproxy-core` 库中，也被桌面端复用。
- **Tauri v2 桌面客户端**：一个窗口里提供「接收端」和「发送端」，安装包见 [Releases](https://github.com/MrWhatHuang/nat-proxy/releases)。

Go 版的三个角色：

| 角色 | 运行位置 | 作用 |
| --- | --- | --- |
| `natproxy server` 服务端 | 有公网 IP 的服务器（AWS EC2 Linux） | 生成 / 管理 key；中转 HTTP、TCP 流量；启动后自带管理页面 |
| `natproxy client` 客户端 | 内网主机（没有公网 IP） | 填入 key，把本机的内网服务代理出去 |
| `natproxy receiver` 接收端 | 你自己的电脑 | 查看服务端上有哪些代理客户端，把某个服务「映射」成本地端口，供浏览器访问 HTTP、ssh 工具连接 TCP |

三个角色都是**主动向外连**服务端：服务端不需要能连到你的内网，也不用在路由器上做端口映射。
如果 7000 端口被安全组挡住，还能把 `--server` 写成 `https://你的域名/tunnel`，走 HTTPS/WebSocket 反代（见 5b）。Rust 版与桌面端同样支持这两种服务端地址。

## 架构

```
                ┌──────────── 公网 AWS 服务器 ────────────┐
                │            natproxy server              │
                │   :7000  控制口（客户端 / 接收端连入）   │
                │ 127.0.0.1:9000  管理页面（Key 管理 / 在线 / 流量）│
                └──────▲────────────────────────┬─────────┘
                出站连接 │                        │ 出站连接
        ┌───────────────┴────────┐    ┌──────────▼───────────────┐
        │  natproxy client        │    │  natproxy receiver       │
        │  内网主机 (无公网 IP)    │    │  你的电脑                │
        │  ──► 192.168.1.10:80    │    │  127.0.0.1:18080         │
        └─────────────────────────┘    └──────────┬───────────────┘
              内网服务（Web / SSH …）      浏览器 / ssh -p 18080
```

一次访问的数据流：`浏览器 → 接收端本地端口 → 服务端 → 客户端 → 内网目标`，返回沿原路回来。

---

## 直接获取

| 想要 | 从哪里开始 |
| --- | --- |
| 图形界面（接收端 + 发送端） | 到 [Releases](https://github.com/MrWhatHuang/nat-proxy/releases) 下载桌面安装包（macOS / Linux / Windows，具体可用附件以 Release 页面为准） |
| 只部署服务端 | 用 Docker 镜像（推荐，见下文）或按「部署到 AWS Linux 服务器」用 systemd |
| 命令行客户端 / 接收端 | `make build` 构建 Go 单二进制，或 `make rust-build` 构建 `natproxy-rs` |

---

## 快速开始（本地 3 个终端先跑通）

> 控制口默认走 TLS：首次启动会在 `./data/` 自动生成自签证书
> `tls-selfsigned.crt` / `tls-selfsigned.key`，客户端 / 接收端用 `--tls-ca` 信任它。
> 只在本机做明文调试时才用 server 的 `--insecure-plaintext` + client/receiver 的 `--tls=false`。
>
> 旧版升级：管理口默认收窄到 127.0.0.1；receiver 不再接受 admin token，改用 `receiver-token`。
> 想保持旧的明文/旧 token 用法，要显式加 `--insecure-plaintext` / `--tls=false`。

```bash
# 终端 1：服务端（首次启动会在 ./data/ 生成 TLS 自签证书、admin-token、receiver-token）
go run ./cmd/natproxy server --listen :7000 --data-dir ./data
# 管理页面默认只绑 127.0.0.1:9000。查看登录用的 admin token：
cat ./data/admin-token

# 浏览器打开 http://127.0.0.1:9000 ，会进入独立的登录页：
# 选「管理员密钥」填上面的 admin token；之后可在「设置」给 admin 账号设密码，
# 或在「用户管理」里创建普通用户（当前不开放注册）
# → 新建密钥（key 名随意）→ 给它「＋ 添加服务」：服务名 web、协议 http、内网 IP 127.0.0.1、端口 8080
#   （同一个 key 还能再挂一个 tcp 服务，比如 ssh；一个 key 可带多个服务）

# 终端 2：客户端（填管理页面里生成的 npk_... key）
go run ./cmd/natproxy client --server 127.0.0.1:7000 --key npk_xxxxxxxx --tls-ca ./data/tls-selfsigned.crt

# 终端 3：接收端（token 用 ./data/receiver-token —— 不是 admin token）
go run ./cmd/natproxy receiver --server 127.0.0.1:7000 --token npr_xxxxxxxx --tls-ca ./data/tls-selfsigned.crt --ui 127.0.0.1:8686

# 浏览器打开 http://127.0.0.1:8686 → 点「映射到本地」→ 得到本地地址：
#   HTTP 服务：直接点链接   http://127.0.0.1:端口
#   TCP 服务：按提示执行     ssh -p 端口 user@127.0.0.1
```

也可以不开本地 UI，走命令行：

```bash
# 只查看服务端有哪些服务（在线的 / 离线的）
go run ./cmd/natproxy receiver --server <ip>:7000 --token <receiver-token> --tls-ca <ca.crt> --list

# 启动即映射：web -> 127.0.0.1:18080，ssh -> 127.0.0.1:2222
go run ./cmd/natproxy receiver --server <ip>:7000 --token <receiver-token> --tls-ca <ca.crt> \
  --map web=127.0.0.1:18080 --map ssh=127.0.0.1:2222 --ui ""
```

---

## 用 Docker 部署（推荐）

仓库自带 [`Dockerfile`](Dockerfile)：一个多阶段构建的 `natproxy server` 镜像（distroless、非 root 运行，`linux/amd64` + `linux/arm64`）。
GitHub Actions 工作流 [`.github/workflows/docker.yml`](.github/workflows/docker.yml) 会在 push `main`
（以及 push `v*` tag）时自动构建并推送到 GitHub Container Registry：

| 触发 | 镜像 tag |
| --- | --- |
| push `main` | `latest`、`main`、`sha-<短commit>` |
| push tag `v0.1.0` | `0.1.0`、`0.1`、`v0.1.0`、`sha-…` |
| 手动 `workflow_dispatch` | `latest` 等（按当前分支） |

镜像地址：`ghcr.io/mrwhathuang/nat-proxy:latest`（GHCR 的镜像名必须小写）。

### 1. 直接 docker run

```bash
docker run -d --name natproxy --restart unless-stopped \
  -p 7000:7000 \
  -p 127.0.0.1:9000:9000 \
  -v natproxy-data:/data \
  ghcr.io/mrwhathuang/nat-proxy:latest
```

镜像的 ENTRYPOINT 是 `natproxy`，默认参数是
`server --listen :7000 --admin-listen :9000 --data-dir /data`。端口说明：

- `-p 7000:7000` — 控制口，客户端 / 接收端要连（安全组放开 7000）；
- `-p 127.0.0.1:9000:9000` — 管理页面，**只绑宿主机 loopback**。从本地开 SSH 隧道访问：
  `ssh -N -L 9000:127.0.0.1:9000 ubuntu@<服务器>` → 浏览器开 http://127.0.0.1:9000。**不要**写成 `-p 9000:9000` 对公网开放；
- `-v natproxy-data:/data` — `keys.json`、`users.json`、`admin-token`、`receiver-token`、`tls-selfsigned.crt/.key` 都在 `/data`，不挂 volume 重建容器会丢。

镜像是 distroless（没有 shell），取文件用 `docker cp`：

```bash
docker cp natproxy:/data/admin-token ./admin-token           # 仅在管理页重置后存在；默认用 NP_ADMIN_TOKEN
docker cp natproxy:/data/receiver-token ./receiver-token     # 接收端口令
docker cp natproxy:/data/tls-selfsigned.crt ./tls-selfsigned.crt   # 客户端 / 接收端 --tls-ca 信任的自签证书
```

也可以不用自签证书：把证书挂进容器，并在镜像名后重写命令：

```bash
docker run -d --name natproxy --restart unless-stopped \
  -p 7000:7000 -p 127.0.0.1:9000:9000 -v natproxy-data:/data \
  -v /etc/natproxy/tls.crt:/certs/tls.crt:ro -v /etc/natproxy/tls.key:/certs/tls.key:ro \
  ghcr.io/mrwhathuang/nat-proxy:latest \
  server --listen :7000 --admin-listen :9000 --data-dir /data \
  --tls-cert /certs/tls.crt --tls-key /certs/tls.key
```

想固定 token（而不是自动生成）就加 `-e NP_ADMIN_TOKEN=... -e NP_RECEIVER_TOKEN=...`。

### 2. docker compose

[`deploy/docker-compose.yml`](deploy/docker-compose.yml) 已写好同样的端口 / volume 约定：

```bash
cd deploy && docker compose up -d
docker compose logs -f natproxy
docker compose down                  # 数据在 natproxy-data volume 里，不会丢
```

升级：`docker compose pull && docker compose up -d`。

### 3. 自己构建 / 维护者提示

```bash
docker build -t natproxy .
docker buildx build --platform linux/amd64,linux/arm64 -t natproxy .
```

如果 GHCR 的 package 仍是 private，需要到仓库
**Packages → nat-proxy → Package settings → Change visibility → Public**（否则别人 `docker pull` 要登录）。
workflow 用内置 `GITHUB_TOKEN` 登录，已声明 `packages: write`。触发方式：push 到 `main` 自动出 `latest`，
push `v*` tag 自动出版本号，或在 Actions 页面手动运行 `Docker` workflow。

---

## 部署到 AWS Linux 服务器（二进制 + systemd）

### 1. 交叉编译（在你自己的电脑上）

```bash
# EC2 是 x86_64（t2/t3/m5…）：
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o dist/natproxy-linux-amd64 ./cmd/natproxy

# EC2 是 Graviton（arm64）：
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o dist/natproxy-linux-arm64 ./cmd/natproxy
```

或 `make cross` 一次生成两种架构。

### 2. 上传并安装

```bash
scp dist/natproxy-linux-amd64 ubuntu@<EC2公网IP>:/tmp/natproxy
ssh ubuntu@<EC2公网IP> 'sudo install -m 755 /tmp/natproxy /usr/local/bin/natproxy'
```

### 3. systemd 常驻

仓库的 `deploy/` 里备好了 unit 和环境变量示例：

```bash
sudo useradd --system --no-create-home --shell /usr/sbin/nologin natproxy
sudo mkdir -p /etc/natproxy /var/lib/natproxy
sudo chown natproxy:natproxy /var/lib/natproxy

# 管理口令（不设也会自动生成并写到 /var/lib/natproxy/admin-token）
echo 'NP_ADMIN_TOKEN=<换成你自己的随机口令>' | sudo tee /etc/natproxy/server.env
sudo chmod 600 /etc/natproxy/server.env

sudo cp deploy/natproxy-server.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now natproxy-server

# 看日志 / 看 admin token 和 receiver token
sudo journalctl -u natproxy-server -f
sudo cat /var/lib/natproxy/admin-token
sudo cat /var/lib/natproxy/receiver-token
```

`deploy/natproxy-server.service` 默认让管理页面**只监听 127.0.0.1:9000**，要用时从本地开一条 SSH 隧道：

```bash
ssh -N -L 9000:127.0.0.1:9000 ubuntu@<EC2公网IP>
# 然后本地浏览器打开 http://127.0.0.1:9000
```

### 4. AWS 安全组 / 防火墙

| 方向 | 端口 | 建议 |
| --- | --- | --- |
| 入站 | TCP **7000** | 客户端和接收端直连时必填，填 `0.0.0.0/0`；如果来源固定可只放行自己的 IP。走 5b 的 443 WebSocket 隧道时可不放行 |
| 入站 | TCP 9000 | **不要**对公网开放（管理页面只绑 127.0.0.1 + SSH 隧道 / 反代） |
| 入站 | TCP 443 | 仅走 5b 的 WebSocket 隧道时放行（nginx 终止 TLS，只反代 `/tunnel`） |
| 入站 | TCP 22 | 自己的 IP，用于 SSH |

Ubuntu 如果开了 ufw：`sudo ufw allow 7000/tcp`。Amazon Linux 默认没有启用 firewalld，以安全组为准。

### 5. TLS（默认开启）

控制口默认就走 TLS。不提供 `--tls-cert` / `--tls-key` 时，服务端首次启动会在 data-dir 自动生成
自签证书 `tls-selfsigned.crt` / `tls-selfsigned.key`。客户端 / 接收端默认也用 TLS；自签证书用
`--tls-ca` 信任（把证书文件拷到客户端机器）：

```bash
natproxy client   --server <ip>:7000 --key npk_xxx --tls-ca /path/tls-selfsigned.crt
natproxy receiver --server <ip>:7000 --token npr_xxx --tls-ca /path/tls-selfsigned.crt
```

有域名建议换成正式证书，服务端加 `--tls-cert` / `--tls-key`（同一个证书同时给控制口用）：

```bash
# 有域名：用 certbot 拿到 /etc/letsencrypt/live/…/fullchain.pem 和 privkey.pem
# 没域名 / 用 IP：自签一份
openssl req -x509 -newkey rsa:2048 -nodes -keyout /etc/natproxy/tls.key \
  -out /etc/natproxy/tls.crt -days 3650 -subj "/CN=natproxy" \
  -addext "subjectAltName=IP:<EC2公网IP>"

# 在 /etc/systemd/system/natproxy-server.service 的 ExecStart 里追加：
#   --tls-cert /etc/natproxy/tls.crt --tls-key /etc/natproxy/tls.key
sudo systemctl daemon-reload && sudo systemctl restart natproxy-server
```

只有本机调试才用 `--insecure-plaintext` 关掉控制口 TLS（同时 client / receiver 要加 `--tls=false`）；
`--tls-skip-verify` 只用于临时测试，不要上生产。

### 5b. 走 443 的 WebSocket 隧道路径（安全组没放 7000 时用）

服务端在管理口 listener（默认 `127.0.0.1:9000`）上额外挂了一个 **`GET /tunnel`**：
完成 WebSocket 升级后，它把这条连接交给正常的控制协议处理，和 7000 控制口等价。
所以只要有一个能访问 443 的域名（Cloudflare 代理也可以，WebSocket 默认支持），
就不需要开放 7000。nginx 只反代 `/tunnel` 即可，不要顺手把管理页面 / API 也暴露到公网：

```nginx
server {
    listen 443 ssl;
    server_name nat.example.com;
    ssl_certificate     /etc/nginx/ssl/example.com.pem;
    ssl_certificate_key /etc/nginx/ssl/example.com.key;
    location = /tunnel {
        proxy_pass http://127.0.0.1:9000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_read_timeout 3600s;
    }
}
```

管理页面和 `/api/*` 仍然只通过 SSH 隧道在本机访问，不要给它们加公网 `location /`。

然后客户端 / 接收端把 `--server` 换成 URL 即可：

```bash
natproxy client   --server https://nat.example.com/tunnel --key npk_xxx
natproxy receiver --server https://nat.example.com/tunnel --token npr_xxx --ui 127.0.0.1:8686
```

`--server` 里带 `://` 就走 WebSocket，否则走原来的 host:port 直连。

### 6. 内网主机上的客户端（可选 systemd）

见 `deploy/natproxy-client.service` 和 `deploy/client.env.example`。先在客户端机器上取出服务端的自签证书（默认 `data-dir` 为 `/var/lib/natproxy`），再执行：

```bash
ssh ubuntu@<EC2公网IP> 'sudo cat /var/lib/natproxy/tls-selfsigned.crt' > tls-selfsigned.crt
sudo mkdir -p /etc/natproxy
sudo cp deploy/natproxy-client.service /etc/systemd/system/
sudo install -m 644 tls-selfsigned.crt /etc/natproxy/tls-selfsigned.crt
sudo tee /etc/natproxy/client.env <<'EOF'
NP_SERVER=<EC2公网IP>:7000
NP_KEY=npk_xxxxxxxx
EOF
sudo chmod 600 /etc/natproxy/client.env
sudo systemctl daemon-reload && sudo systemctl enable --now natproxy-client
```

`deploy/natproxy-client.service` 默认的 `ExecStart` 只有 `--server` 与 `--key`。服务端默认使用自签证书时，还要编辑该 unit，在 `ExecStart` 末尾追加 `--tls-ca /etc/natproxy/tls-selfsigned.crt`，再执行 `sudo systemctl daemon-reload && sudo systemctl restart natproxy-client`。用正式证书且系统信任时可以不传 `--tls-ca`。

---

## 角色与用法细节

### 服务端 `natproxy server`

- `--listen :7000` — 控制口。客户端 / 接收端 / 数据流都走这个端口（握手第一行 JSON 区分角色）。
- `--admin-listen 127.0.0.1:9000` — 管理页面 + JSON API（默认只绑 loopback）。
- `--data-dir ./data` — `keys.json`（密钥库）、`users.json`（后台用户/角色/密码哈希）、`admin-token`、`receiver-token`、`tls-selfsigned.crt/.key`。
- `--admin-token` / 环境变量 `NP_ADMIN_TOKEN` — 管理员密钥；不给就自动生成并保存。在后台「设置」重置后会写入 `admin-token` 文件，之后重启优先使用该文件。
- `--receiver-token` / 环境变量 `NP_RECEIVER_TOKEN` — 接收端口令（只能 list / open，不能调管理 API）；不给就自动生成并保存到 `receiver-token`。
- `--tls-cert/--tls-key` — 控制口 TLS 证书；不给会自动生成 `tls-selfsigned.crt/.key` 并默认启用 TLS。
  `--insecure-plaintext` 关闭控制口 TLS（仅本机调试）。`--admin-tls-cert/--admin-tls-key` — 管理页面 TLS（可选）。
- 启动日志显示控制口、管理页面 URL 和 TLS 状态；**token 不打印到日志**，见 `admin-token` / `receiver-token` 文件。

管理页面是标准后台布局：左侧菜单「首页 / 用户管理（仅管理员可见）/ 密钥管理 / 设置」，登录是独立页面（`/login`），支持账号密码或管理员密钥登录。首页展示在线客户端、接收端、活跃流、密钥数、累计上下行流量、实时连接与流量 / 连接趋势图；密钥管理可新建 / 编辑 / 启用停用 / 删除 / 轮换密钥，给密钥增删改**多个服务**；设置页可修改当前用户密码、重置管理员密钥、调整自动刷新间隔。多租户模式下普通用户只能看到并管理自己的密钥，用户由管理员创建（当前不开放注册）。管理员在首页和连接列表中能看到全局数据，普通用户看到自己的租户数据。
一个密钥可以绑定多个服务，每个服务是：**服务名 + 协议（http/tcp）+ 内网 IP + 内网端口**。客户端只用同一个 key 上线，它下面的所有服务就都上线了。

管理 API（`/api/health`、`/api/auth/login` 不需要认证；同监听口上的 `/tunnel` 是 WebSocket 控制入口，按协议用 key / receiver token 认证；其余都要 `X-Admin-Token` 头或 `Authorization: Bearer <session>`，静态 admin token 仍兼容作为 `X-Admin-Token` / Bearer 使用，不接受 `?token=` 查询串）：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| POST | `/api/auth/login` | 登录 `{username, password}` 或 `{admin_token}`，返回会话 token（12 小时） |
| POST | `/api/auth/logout` | 注销当前会话 |
| GET | `/api/me` | 当前登录用户与登录方式 |
| POST | `/api/me/password` | 修改当前用户密码 `{current_password, new_password}` |
| POST | `/api/settings/admin-token` | 管理员重置管理员密钥 `{token}`（留空自动生成）；旧密钥立即失效 |
| GET | `/api/users` | 管理员：用户列表（含密钥计数，不返回密码哈希） |
| POST | `/api/users` | 管理员：新建用户 `{username, password, role?, note?}` |
| PATCH | `/api/users/{id}` | 管理员：修改 enabled / note |
| DELETE | `/api/users/{id}` | 管理员：删除用户及其名下全部密钥与服务 |
| POST | `/api/users/{id}/password` | 管理员：重置用户密码并注销其会话 |
| GET | `/api/devices` | 设备列表（管理员看全部；普通用户看自己密钥下的设备，含状态 / 角色 / 在线） |
| POST | `/api/devices/{id}/approve` | 审批设备并分配角色 `{role: client|receiver}`（client=发送端，receiver=接收端） |
| POST | `/api/devices/{id}/deny` | 拒绝设备 |
| DELETE | `/api/devices/{id}` | 删除设备记录 |
| GET | `/api/overview` | 概览 / 计数 / 流量 |
| GET | `/api/keys` | 密钥列表（管理员看全部；普通用户看自己的，含 online 状态、owner_name、services 数组） |
| POST | `/api/keys` | 新建 `{name, note, owner_id?, services?: [{name, protocol, target_host, target_port, note}]}`；`owner_id` 仅管理员可指定 |
| PATCH | `/api/keys/{id}` | 修改 name / note / enabled |
| DELETE | `/api/keys/{id}` | 删除并踢掉该客户端 |
| POST | `/api/keys/{id}/rotate` | 轮换 token（旧 key 立即失效） |
| POST | `/api/keys/{id}/services` | 给这个 key 添加一个服务 `{name, protocol, target_host, target_port, note}` |
| PATCH | `/api/keys/{id}/services/{sid}` | 修改某个服务 |
| DELETE | `/api/keys/{id}/services/{sid}` | 删除某个服务 |
| GET | `/api/connections` | 在线客户端 / 接收端 / 活跃流 |
| GET | `/api/health` | 健康检查（无需认证） |
| GET | `/tunnel` | WebSocket 升级入口（不是 JSON API，不需要 admin token；供 5b 反代使用） |

```bash
curl -H 'X-Admin-Token: adm_xxx' http://127.0.0.1:9000/api/overview

# 或者用账号登录拿会话 token：
curl -X POST -H 'Content-Type: application/json' -d '{"username":"admin","password":"..."}' \
  http://127.0.0.1:9000/api/auth/login
```

### 客户端 `natproxy client`

- `--server <ip>:7000` — 服务端控制口
- `--key npk_...` — 管理页面生成的 key（也可用环境变量 `NP_SERVER` / `NP_KEY`）
- `--tls` 默认开启（`--tls=false` 仅用于明文调试）；`--tls-ca <data-dir>/tls-selfsigned.crt` 信任服务端自签证书
- 断线自动重连（1s → 2s → … 上限 30s）；收到服务端的 dial 指令才去连内网目标；**内网目标由服务端上的 key 配置决定**，客户端不需要也不应该自己配。

**Windows 上运行客户端**：`make windows` 会生成 `dist/natproxy-windows-amd64.exe`（64 位 Windows；还有 `natproxy-windows-arm64.exe`）。把它复制到 Windows 上，在 PowerShell / CMD 里：

```powershell
.\natproxy-windows-amd64.exe client --server https://nat.example.com/tunnel --key npk_xxx
```

也可以把 `deploy/windows-client.bat` 里的 `SERVER` 和 `KEY` 改成你的地址与 KEY，和 exe 放同一目录后双击运行。首次运行被 SmartScreen 拦时选「更多信息 → 仍要运行」。要开机常驻可用「任务计划程序」：程序填 exe，参数填 `client --server https://nat.example.com/tunnel --key npk_xxx`，勾选「不管用户是否登录都要运行」。

注意 `deploy/windows-client.bat` 默认调用同目录下的 `natproxy.exe`，使用该批处理时请把构建出的 exe 改名为 `natproxy.exe`。不想用命令行也可以直接下载 [Releases](https://github.com/MrWhatHuang/nat-proxy/releases) 里的 Windows 桌面安装包。

### 接收端 `natproxy receiver`

- `--server <ip>:7000`（或 `https://域名/tunnel`）— 服务端控制口；`--token <receiver-token>` — 用接收端口令登录服务端（`data-dir/receiver-token`，**不是 admin token**）
- `--ui 127.0.0.1:8686` — 本地控制台（默认只绑 loopback；`--ui ""` 关闭）
- `--list` — 打印服务列表后退出
- `--map 服务名=127.0.0.1:端口` — 启动即映射（可重复；端口写 0 自动分配）
- `--tls` 默认开启（`--tls=false` 仅用于明文调试）；`--tls-ca` 信任服务端自签证书；`--tls-skip-verify` / `--tls-server-name` 仅用于临时测试

本地控制台：列出服务端上的服务（在线 / 离线 / 协议 / 目标），每个服务一个「映射到本地」按钮；映射列表里 HTTP 服务给出可点的链接，TCP 服务给出 `ssh -p 端口 user@127.0.0.1` 命令，以及活跃连接数、累计连接数、「停止」按钮。

---

## 配置项速查

### server

| flag | 默认 | 说明 |
| --- | --- | --- |
| `--listen` | `:7000` | 控制口监听地址 |
| `--admin-listen` | `127.0.0.1:9000` | 管理页面监听地址（默认 loopback） |
| `--admin-token` | 自动生成 | 管理员密钥（或 `NP_ADMIN_TOKEN`）；后台重置后写 `admin-token` 文件并优先 |
| `--receiver-token` | 自动生成 | 接收端口令（或 `NP_RECEIVER_TOKEN`） |
| `--data-dir` | `./data` | keys.json、users.json、admin-token、receiver-token、自签证书 |
| `--tls-cert`, `--tls-key` | 空 | 控制口 TLS；空则自动生成自签证书并启用 TLS |
| `--insecure-plaintext` | false | 关闭控制口 TLS（仅本机调试） |
| `--admin-tls-cert`, `--admin-tls-key` | 空 | 管理页 TLS |

### client

| flag | 说明 |
| --- | --- |
| `--server` | 服务端控制口 `host:port` 或 `https://域名/tunnel`（或 `NP_SERVER`） |
| `--key` | 客户端 key `npk_...`（或 `NP_KEY`） |
| `--tls` | 默认 true；明文调试用 `--tls=false` |
| `--tls-ca` | 信任的 CA 文件（自签证书用 `<data-dir>/tls-selfsigned.crt`） |
| `--tls-skip-verify` / `--tls-server-name` | 跳过证书校验（仅测试）/ 指定证书主机名 |

### receiver

| flag | 默认 | 说明 |
| --- | --- | --- |
| `--server` | — | 服务端控制口 `host:port` 或 `https://域名/tunnel`（或 `NP_SERVER`） |
| `--token` | — | 接收端口令（或 `NP_TOKEN`）；不是 admin token |
| `--tls` | true | 默认开启；明文调试用 `--tls=false` |
| `--tls-ca` | 空 | 信任的 CA 文件（自签证书用 `<data-dir>/tls-selfsigned.crt`） |
| `--tls-skip-verify` / `--tls-server-name` | — | 跳过证书校验（仅测试）/ 指定证书主机名 |
| `--ui` | `127.0.0.1:8686` | 本地控制台地址；`""` 关闭 |
| `--list` | false | 只列服务后退出 |
| `--map` | — | `服务名=本地地址`，可重复 |

---

## 安全提示

- **admin token 是最高权限**（能创建 / 修改任意 key 与用户）：从 `--admin-token` / `NP_ADMIN_TOKEN` 或 `<data-dir>/admin-token` 读取，不进日志；可在管理后台「设置」重置。用户密码用 PBKDF2-HMAC-SHA256（随机盐、210000 次迭代）保存，登录得到 12 小时有效的内存会话。管理页面默认只绑 127.0.0.1（SSH 隧道 / 本机访问）；不要把 `--admin-listen` 设成 `0.0.0.0`，若要放公网务必上 HTTPS。
- **receiver token（`npr_`）只用于 receiver 角色**：能 list / open 服务，不能调用管理 API。它能看到所有服务名和内网目标；泄漏后删掉 `<data-dir>/receiver-token` 并重启（或用 `--receiver-token` 换一个）。
- **key 就是客户端的凭证**：泄漏后对方可以顶替客户端上线。可在管理页面轮换（旧 key 立即失效）或停用 / 删除。
- 一个 key 只能到达它名下已配置的那些内网服务（不是通用代理）；泄漏单个 key 的爆炸半径限于这些服务。
- **控制口默认就是 TLS**：没配证书时首次启动自动生成 `<data-dir>/tls-selfsigned.crt`，客户端 / 接收端用 `--tls-ca` 信任它。有域名 / 公网建议换正式证书（`--tls-cert/--tls-key`）。不要用 `--tls-skip-verify` 打生产；只有本机调试才用 `--insecure-plaintext`（客户端同时 `--tls=false`）。
- **信任边界**：服务的内网目标（target）由服务端配置，服务端会让客户端去 dial 它 —— 服务端被入侵 / admin token 泄漏 = 可在该客户端所在内网横向移动。服务端要单独保管，只开必要服务。
- `--data-dir` 的权限应为 700、`keys.json` / `users.json` / `admin-token` / `receiver-token` / 私钥 600（程序自己会这样建）。
- 不要把 `--listen` 端口给无关的系统；只在安全组放行需要的人。
- 仅用于自己拥有 / 获授权的设备与网络。

---

## 开发与测试

```bash
go test ./...          # 含端到端：HTTP / TCP、TLS 默认开启、WebSocket 隧道、认证与权限校验等
go test -race ./...
go vet ./...

make build             # bin/natproxy（当前平台）
make cross             # dist/natproxy-linux-{amd64,arm64}
make windows           # dist/natproxy-windows-{amd64,arm64}.exe
make macos             # dist/natproxy-darwin-{arm64,amd64}
make rust-build        # rust/target/release/natproxy-rs
make rust-test         # cargo test --workspace
make rust-e2e          # Go server + Rust client / receiver 的端到端（scripts/rust-e2e.sh）
```

CI 配置见 [`.github/workflows/ci.yml`](.github/workflows/ci.yml)：push / PR 时跑 `go vet ./...`、`go test -race ./...` 与 `cargo test --workspace --locked`。

目录：

```
cmd/natproxy/          唯一入口：server / client / receiver / version 子命令
internal/wire/         换行 JSON 协议、token 生成、双向 Pipe、TLS 拨号、WebSocket 隧道
internal/server/       服务端：store(keys.json)、users(users.json)、auth(会话/登录)、hub、流中继、管理 API、管理页面(admin.html / login.html)
internal/client/       客户端
internal/receiver/     接收端（含本地控制台 ui.html）
rust/                  Rust workspace：natproxy-core 库 + natproxy-rs CLI（client / receiver）
apps/desktop/          Tauri v2 桌面客户端（接收端 + 发送端）
e2e/                   端到端测试
scripts/               脚本（rust-e2e.sh 等）
deploy/                systemd unit + 环境变量示例 + docker-compose.yml
docs/DESIGN.md         协议与设计说明
.github/workflows/     CI / Docker / Tauri 工作流
Dockerfile             natproxy server 镜像（distroless 非 root）
```

更多设计细节见 [docs/DESIGN.md](docs/DESIGN.md)。

### Rust 版 client / receiver

`rust/` 是独立的 Cargo workspace，提供 `client`（发送端）与 `receiver`（接收端）的 Rust 实现，
和 Go `server` 同一协议：`natproxy-core` 是核心库，`natproxy-rs` 是命令行入口。
参数与 Go 版 `natproxy client|receiver` 对应（`--server`、`--key` / `--token`、`--tls-ca`、
`--tls-skip-verify`、`--tls-server-name`、`--tls=false`、`--ui`、`--list`、`--map`），
同样支持 `https://域名/tunnel` WebSocket 隧道与环境变量 `NP_SERVER` / `NP_KEY` / `NP_TOKEN`。

```bash
cd rust && cargo build --release
target/release/natproxy-rs client   --server 127.0.0.1:7000 --key npk_xxx --tls-ca ./data/tls-selfsigned.crt
target/release/natproxy-rs receiver --server 127.0.0.1:7000 --token npr_xxx --tls-ca ./data/tls-selfsigned.crt
```

也可以直接 `make rust-build` / `make rust-test` / `make rust-e2e`。详见 [rust/README.md](rust/README.md)。

### Tauri 桌面客户端（apps/desktop）

`apps/desktop/` 是基于 `natproxy-core` 的 Tauri v2 桌面壳，标准后台布局（自绘标题栏 + 左侧菜单「设置」，
「接收端 / 发送端」仅在拥有已审批的对应类型密钥时显示），
可直接连接直连地址或 `https://域名/tunnel`，也支持填 CA 证书路径：

- **设备注册与角色审批**：客户端在「设置」里填服务端地址和密钥后，会把系统类型、版本、机器码等上报给服务端，
  出现在后台「设备审批」页；由管理员决定它作为**发送端**还是**接收端**上线。客户端按分配的角色自动上线，
  角色变更会让该设备立即断开重连。
- **多服务端 / 多密钥**：一个服务端可配置多个密钥，也可配置多个服务端；配置持久化到本机应用配置目录
  （`config.json`，含密钥，仅本机）。首次使用或没有配置时强制进入「设置」页。
- **关闭到托盘**：点击窗口关闭按钮只把主窗口隐藏到系统托盘（macOS 为菜单栏图标）并在后台继续运行，
  已连接的发送端 / 接收端会话不受影响；点击托盘图标恢复主窗口，右键菜单里可选择「显示主窗口」或
  「完全退出」，只有「完全退出」才真正结束进程（Linux 下左键点击托盘图标不可用，请从菜单恢复）。
- **接收端**：按发送端分卡片展示其服务（在线 / 离线、协议、内网目标），一键「映射到本地」，
  查看活跃 / 累计连接数并停止映射。
- **发送端**：按密钥分卡片展示正在代理的本地服务状态（服务数、活跃 / 累计流）。

界面是 `apps/desktop/web/index.html`（`window.__TAURI__.core.invoke` 调 Rust command），
后端在 `apps/desktop/src-tauri/src/lib.rs`，直接复用 `natproxy_core::receiver` / `client` / `device`。

```bash
cd apps/desktop
npm ci
npm run dev           # 本地开发（等价于 tauri dev；需要系统 WebView + Rust 工具链）
npm run build         # 构建本机安装包（等价于 tauri build）
```

自动构建：[`.github/workflows/tauri.yml`](.github/workflows/tauri.yml) 在 push `app-v*` tag 时，用 `tauri-action`
在 macOS arm64（`macos-15`）、Ubuntu 22.04、Windows 上分别构建 dmg、deb / rpm / AppImage、msi / NSIS setup exe，
Windows 另有一个 `--no-bundle` 的**免安装单文件 exe**（`uploadPlainBinary`，直接双击运行，依赖系统的 WebView2 Runtime）；
直接创建 / 更新非 draft 的 GitHub Release（标题 `natproxy desktop v<version>`，自动生成 release notes），
同时上传 workflow artifacts。Actions 页面手动 `workflow_dispatch` 只构建并上传 artifacts，不创建 Release。
release 资源文件名统一带平台：`natproxy-<version>-<platform>-<arch>[setup][ext]`，例如
`natproxy-0.1.0-windows-x64-setup.exe`、`natproxy-0.1.0-windows-x64.exe`（免安装）、
`natproxy-0.1.0-windows-x64.msi`、`natproxy-0.1.0-darwin-aarch64.dmg`、`natproxy-0.1.0-linux-amd64.deb`
（`[platform]` 为 `windows` / `linux` / `darwin`）。
Tauri 不支持跨平台交叉编译，所以每种目标必须跑在对应的 runner 上。

## License

本项目采用 MIT License，详见 [LICENSE](LICENSE)。
