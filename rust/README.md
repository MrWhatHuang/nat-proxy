# natproxy-rs

`natproxy` 的 **client（发送端）** 与 **receiver（接收端）** 的 Rust 实现，和仓库里的 Go
`server` 完全兼容（同一套换行 JSON 控制协议，`internal/wire`）。`server` 没有重写。

## 构建

```bash
cd rust
cargo build --release
# 产物：target/release/natproxy-rs
```

## 用法（参数与 Go 版 `natproxy client|receiver` 一一对应）

```bash
# 发送端（内网节点）
natproxy-rs client   --server 127.0.0.1:7000 --key npk_xxx --tls-ca ./data/tls-selfsigned.crt

# 接收端（本地控制台在 127.0.0.1:8686）
natproxy-rs receiver --server 127.0.0.1:7000 --token npr_xxx \
  --tls-ca ./data/tls-selfsigned.crt --ui 127.0.0.1:8686

# 只列服务
natproxy-rs receiver --server 127.0.0.1:7000 --token npr_xxx --tls-ca ./data/tls-selfsigned.crt --list

# 启动即映射
natproxy-rs receiver --server 127.0.0.1:7000 --token npr_xxx \
  --tls-ca ./data/tls-selfsigned.crt --map web=127.0.0.1:18080 --map ssh=127.0.0.1:2222 --ui ""
```

支持的传输和 Go 版一致：`host:port` 直连（默认 TLS，可 `--tls-ca` / `--tls-skip-verify` /
`--tls-server-name`，`--tls=false` 明文）以及 `https://域名/tunnel`（WebSocket，走 443 反代）。
环境变量 `NP_SERVER` / `NP_KEY` / `NP_TOKEN` 也支持。

## 代码结构

```
crates/natproxy-core/src/wire.rs       Message 结构与 WireConn（换行 JSON，1MiB 限制）
crates/natproxy-core/src/transport.rs  拨号：TCP / rustls / WebSocket 隧道
crates/natproxy-core/src/client.rs     client 角色（发送端）
crates/natproxy-core/src/receiver.rs   receiver 角色 + 本地控制台 HTTP API
crates/natproxy-core/src/ui.html       控制台页面（与 internal/receiver/ui.html 相同）
crates/natproxy-cli/src/main.rs        natproxy-rs 命令行入口
```

`natproxy-core` 是普通库：之后要套 Tauri 壳时，直接依赖它、在 Tauri command 里调
`client::run_client` / `receiver::Receiver` 即可（Tokio 运行时与 Tauri 一致）。

## 测试

```bash
cargo test --workspace
```

端到端（需要本地 Go 工具链和 `go build ./cmd/natproxy` 的产物）：起 Go server 后分别用
`natproxy-rs client` / `natproxy-rs receiver` 连接，和 Go 版的行为一致（HTTP、TCP、TLS、
WebSocket 隧道都验证过）。
