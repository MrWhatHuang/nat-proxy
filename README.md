# nat-proxy（natproxy）

自建内网穿透工具，支持 **HTTP / TCP** 转发。一个 Go 二进制，包含三个角色：

| 角色 | 运行位置 | 作用 |
| --- | --- | --- |
| `natproxy server` 服务端 | 有公网 IP 的服务器（AWS EC2 Linux） | 生成 / 管理 key；中转 HTTP、TCP 流量；启动后自带管理页面 |
| `natproxy client` 客户端 | 内网主机（没有公网 IP） | 填入 key，把本机的内网服务代理出去 |
| `natproxy receiver` 接收端 | 你自己的电脑 | 查看服务端上有哪些代理客户端，把某个服务「映射」成本地端口，供浏览器访问 HTTP、ssh 工具连接 TCP |

三个角色都是**主动向外连**服务端：服务端不需要能连到你的内网，也不用在路由器上做端口映射。
如果 7000 端口被安全组挡住，还能把 `--server` 写成 `https://你的域名/tunnel`，走 HTTPS/WebSocket 反代（见 5b）。

## 架构

```
                ┌──────────── 公网 AWS 服务器 ────────────┐
                │            natproxy server              │
                │   :7000  控制口（客户端 / 接收端连入）   │
                │   :9000  管理页面（Key 管理 / 在线 / 流量）│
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

## 快速开始（本地 3 个终端先跑通）

```bash
# 终端 1：服务端（会打印 admin token，也写入 ./data/admin-token）
go run ./cmd/natproxy server --listen :7000 --admin-listen :9000 --data-dir ./data

# 浏览器打开 http://127.0.0.1:9000 ，输入 admin token 登录
# → 新建密钥（key 名随意）→ 给它「＋ 添加服务」：服务名 web、协议 http、内网 IP 127.0.0.1、端口 8080
#   （同一个 key 还能再挂一个 tcp 服务，比如 ssh；一个 key 可带多个服务）

# 终端 2：客户端（填管理页面里生成的 npk_... key）
go run ./cmd/natproxy client --server 127.0.0.1:7000 --key npk_xxxxxxxx

# 终端 3：接收端（token 用服务端打印的 admin token）
go run ./cmd/natproxy receiver --server 127.0.0.1:7000 --token adm_xxxxxxxx --ui 127.0.0.1:8686

# 浏览器打开 http://127.0.0.1:8686 → 点「映射到本地」→ 得到本地地址：
#   HTTP 服务：直接点链接   http://127.0.0.1:端口
#   TCP 服务：按提示执行     ssh -p 端口 user@127.0.0.1
```

也可以不开本地 UI，走命令行：

```bash
# 只查看服务端有哪些服务（在线的 / 离线的）
go run ./cmd/natproxy receiver --server <ip>:7000 --token <admin-token> --list

# 启动即映射：web -> 127.0.0.1:18080，ssh -> 127.0.0.1:2222
go run ./cmd/natproxy receiver --server <ip>:7000 --token <admin-token> \
  --map web=127.0.0.1:18080 --map ssh=127.0.0.1:2222 --ui ""
```

---

## 部署到 AWS Linux 服务器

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

# 看日志 / 看 admin token
sudo journalctl -u natproxy-server -f
sudo cat /var/lib/natproxy/admin-token
```

`deploy/natproxy-server.service` 默认让管理页面**只监听 127.0.0.1:9000**，要用时从本地开一条 SSH 隧道：

```bash
ssh -N -L 9000:127.0.0.1:9000 ubuntu@<EC2公网IP>
# 然后本地浏览器打开 http://127.0.0.1:9000
```

### 4. AWS 安全组 / 防火墙

| 方向 | 端口 | 建议 |
| --- | --- | --- |
| 入站 | TCP **7000** | 客户端和接收端要连，填 `0.0.0.0/0`；如果来源固定可只放行自己的 IP |
| 入站 | TCP 9000 | **不要**对公网开放（管理页面只绑 127.0.0.1 + SSH 隧道 / 反代） |
| 入站 | TCP 22 | 自己的 IP，用于 SSH |

Ubuntu 如果开了 ufw：`sudo ufw allow 7000/tcp`。Amazon Linux 默认没有启用 firewalld，以安全组为准。

### 5. 开启 TLS（建议，数据要过公网时）

服务端加 `--tls-cert` / `--tls-key`（同一个证书同时给控制口用）：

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

客户端 / 接收端加 `--tls`（自签证书再加 `--tls-skip-verify`，或用 `--tls-ca /path/ca.pem` 指定信任的 CA）：

```bash
natproxy client   --server <ip>:7000 --key npk_xxx --tls --tls-skip-verify
natproxy receiver --server <ip>:7000 --token adm_xxx --tls --tls-skip-verify
```

### 5b. 走 443 的 WebSocket 隧道路径（安全组没放 7000 时用）

服务端在管理口（127.0.0.1:9000，可由 nginx 反代）额外挂了一个 **`GET /tunnel`**：
完成 WebSocket 升级后，它把这条连接交给正常的控制协议处理，和 7000 控制口等价。
所以只要有一个能访问 443 的域名（Cloudflare 代理也可以，WebSocket 默认支持），
就不需要开放 7000：

```nginx
server {
    listen 443 ssl;
    server_name nat.example.com;
    ssl_certificate     /etc/nginx/ssl/example.com.pem;
    ssl_certificate_key /etc/nginx/ssl/example.com.key;
    location / {
        proxy_pass http://127.0.0.1:9000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_read_timeout 3600s;
    }
}
```

然后客户端 / 接收端把 `--server` 换成 URL 即可：

```bash
natproxy client   --server https://nat.example.com/tunnel --key npk_xxx
natproxy receiver --server https://nat.example.com/tunnel --token adm_xxx --ui 127.0.0.1:8686
```

`--server` 里带 `://` 就走 WebSocket，否则走原来的 host:port 直连。

### 6. 内网主机上的客户端（可选 systemd）

见 `deploy/natproxy-client.service` 和 `deploy/client.env.example`：

```bash
sudo cp deploy/natproxy-client.service /etc/systemd/system/
sudo tee /etc/natproxy/client.env <<'EOF'
NP_SERVER=<EC2公网IP>:7000
NP_KEY=npk_xxxxxxxx
EOF
sudo systemctl daemon-reload && sudo systemctl enable --now natproxy-client
```

---

## 角色与用法细节

### 服务端 `natproxy server`

- `--listen :7000` — 控制口。客户端 / 接收端 / 数据流都走这个端口（握手第一行 JSON 区分角色）。
- `--admin-listen :9000` — 管理页面 + JSON API。
- `--data-dir ./data` — `keys.json`（密钥库）、`admin-token`（自动生成的管理口令）。
- `--admin-token` / 环境变量 `NP_ADMIN_TOKEN` — 管理口令；不给就自动生成并保存。
- `--tls-cert/--tls-key` — 控制口 TLS；`--admin-tls-cert/--admin-tls-key` — 管理页面 TLS（可选）。
- 启动后日志会打印控制口、管理页面 URL 和 admin token。

管理页面能做：新建 / 编辑 / 启用停用 / 删除 / 轮换密钥，给密钥增删改**多个服务**；看在线客户端、接收端、活跃流，累计上下行流量。
一个密钥可以绑定多个服务，每个服务是：**服务名 + 协议（http/tcp）+ 内网 IP + 内网端口**。客户端只用同一个 key 上线，它下面的所有服务就都上线了。

管理 API（除 `/api/health` 外都要 `X-Admin-Token` 头）：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/overview` | 概览 / 计数 / 流量 |
| GET | `/api/keys` | 密钥列表（含 online 状态、每个 key 的 services 数组） |
| POST | `/api/keys` | 新建 `{name, note, services?: [{name, protocol, target_host, target_port, note}]}` |
| PATCH | `/api/keys/{id}` | 修改 name / note / enabled |
| DELETE | `/api/keys/{id}` | 删除并踢掉该客户端 |
| POST | `/api/keys/{id}/rotate` | 轮换 token（旧 key 立即失效） |
| POST | `/api/keys/{id}/services` | 给这个 key 添加一个服务 `{name, protocol, target_host, target_port, note}` |
| PATCH | `/api/keys/{id}/services/{sid}` | 修改某个服务 |
| DELETE | `/api/keys/{id}/services/{sid}` | 删除某个服务 |
| GET | `/api/connections` | 在线客户端 / 接收端 / 活跃流 |
| GET | `/api/health` | 健康检查（无需认证） |

```bash
curl -H 'X-Admin-Token: adm_xxx' http://127.0.0.1:9000/api/overview
```

### 客户端 `natproxy client`

- `--server <ip>:7000` — 服务端控制口
- `--key npk_...` — 管理页面生成的 key（也可用环境变量 `NP_SERVER` / `NP_KEY`）
- `--tls` 等 TLS 选项同上
- 断线自动重连（1s → 2s → … 上限 30s）；收到服务端的 dial 指令才去连内网目标；**内网目标由服务端上的 key 配置决定**，客户端不需要也不应该自己配。

**Windows 上运行客户端**：`make windows` 会生成 `dist/natproxy-windows-amd64.exe`（64 位 Windows；还有 `natproxy-windows-arm64.exe`）。把它复制到 Windows 上，在 PowerShell / CMD 里：

```powershell
.\natproxy-windows-amd64.exe client --server https://nat.example.com/tunnel --key npk_xxx
```

也可以把 `deploy/windows-client.bat` 里的 `SERVER` 和 `KEY` 改成你的地址与 KEY，和 exe 放同一目录后双击运行。首次运行被 SmartScreen 拦时选「更多信息 → 仍要运行」。要开机常驻可用「任务计划程序」：程序填 exe，参数填 `client --server https://nat.example.com/tunnel --key npk_xxx`，勾选「不管用户是否登录都要运行」。

### 接收端 `natproxy receiver`

- `--server <ip>:7000 --token <admin-token>` — 用管理口令登录服务端
- `--ui 127.0.0.1:8686` — 本地控制台（默认只绑 loopback；`--ui ""` 关闭）
- `--list` — 打印服务列表后退出
- `--map 服务名=127.0.0.1:端口` — 启动即映射（可重复；端口写 0 自动分配）

本地控制台：列出服务端上的服务（在线 / 离线 / 协议 / 目标），每个服务一个「映射到本地」按钮；映射列表里 HTTP 服务给出可点的链接，TCP 服务给出 `ssh -p 端口 user@127.0.0.1` 命令，以及活跃连接数、累计连接数、「停止」按钮。

---

## 配置项速查

### server

| flag | 默认 | 说明 |
| --- | --- | --- |
| `--listen` | `:7000` | 控制口监听地址 |
| `--admin-listen` | `:9000` | 管理页面监听地址 |
| `--admin-token` | 自动生成 | 管理口令（或 `NP_ADMIN_TOKEN`） |
| `--data-dir` | `./data` | keys.json、admin-token |
| `--tls-cert`, `--tls-key` | 空 | 控制口 TLS |
| `--admin-tls-cert`, `--admin-tls-key` | 空 | 管理页 TLS |

### client

| flag | 说明 |
| --- | --- |
| `--server` | 服务端控制口 `host:port`（或 `NP_SERVER`） |
| `--key` | 客户端 key `npk_...`（或 `NP_KEY`） |
| `--tls` / `--tls-skip-verify` / `--tls-ca` / `--tls-server-name` | TLS 连接选项 |

### receiver

| flag | 默认 | 说明 |
| --- | --- | --- |
| `--server` | — | 服务端控制口 |
| `--token` | — | 管理口令（或 `NP_TOKEN`） |
| `--ui` | `127.0.0.1:8686` | 本地控制台地址；`""` 关闭 |
| `--list` | false | 只列服务后退出 |
| `--map` | — | `服务名=本地地址`，可重复 |

---

## 安全提示

- **admin token 是最高权限**（能创建 / 修改任意 key）。默认让管理页面只绑 127.0.0.1 走 SSH 隧道；若要放公网（如 https 反代），务必用强随机 token 并只开 HTTPS。
- **key 就是客户端的凭证**：泄漏后对方可以顶替客户端上线。可在管理页面轮换（旧 key 立即失效）或停用 / 删除。
- 一个 key 只能到达它名下已配置的那些内网服务（不是通用代理）；泄漏单个 key 的爆炸半径限于这些服务。
- 数据在公网明文（协议本身不加密）：建议开启 `--tls-cert/--tls-key`；至少不要用 `--tls-skip-verify` 打生产。
- `--data-dir` 的权限应为 700、`keys.json` 600（程序自己会这样建）。
- 不要把 `--listen` 端口给无关的系统；只在安全组放行需要的人。
- 仅用于自己拥有 / 获授权的设备与网络。

---

## 开发与测试

```
go test ./...          # 端到端：server + client + receiver，HTTP 与 TCP 各一条
go test -race ./...
go vet ./...
```

目录：

```
cmd/natproxy/          唯一入口：server / client / receiver / version 子命令
internal/wire/         换行 JSON 协议、token 生成、双向 Pipe、TLS 拨号
internal/server/       服务端：store(keys.json)、hub、流中继、管理 API、管理页面(admin.html)
internal/client/       客户端
internal/receiver/     接收端（含本地控制台 ui.html）
deploy/                systemd unit + 环境变量示例
docs/DESIGN.md         协议与设计说明
```

更多设计细节见 [docs/DESIGN.md](docs/DESIGN.md)。

## License

本项目采用 MIT License，详见 [LICENSE](LICENSE)。
