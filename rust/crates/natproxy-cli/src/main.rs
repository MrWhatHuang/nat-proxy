//! natproxy-rs — Rust implementation of natproxy's receiver and client roles.
//!
//!   natproxy-rs client   --server host:port --key npk_xxx [--tls ...]
//!   natproxy-rs receiver --server host:port --token npr_xxx [--ui 127.0.0.1:8686]
//!
//! The flags mirror `natproxy client|receiver` from the Go binary.

use std::time::Duration;

use anyhow::bail;
use clap::{Args, Parser, Subcommand};
use natproxy_core::client::{run_client, ClientConfig};
use natproxy_core::receiver::{Receiver, ReceiverConfig};
use natproxy_core::transport::DialOptions;
use natproxy_core::wire::VERSION;
use tokio_util::sync::CancellationToken;

#[derive(Parser)]
#[command(name = "natproxy-rs", version = VERSION, about = "natproxy 接收端 / 发送端 (Rust)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// 发送端（内网节点）：用 key 连服务端，把内网服务代理出去
    Client(ClientArgs),
    /// 接收端：查看服务端上的服务，把服务映射成本地端口
    Receiver(ReceiverArgs),
    /// 打印版本
    Version,
}

#[derive(Args)]
struct CommonArgs {
    /// 服务端控制口，例如 1.2.3.4:7000；也支持 https://域名/tunnel
    #[arg(long, env = "NP_SERVER")]
    server: String,
    /// 使用 TLS（默认开启；仅本机明文调试才用 --tls=false）
    #[arg(long, num_args = 0..=1, default_missing_value = "true", default_value_t = true,
          action = clap::ArgAction::Set)]
    tls: bool,
    /// 跳过 TLS 证书校验（仅临时测试用）
    #[arg(long)]
    tls_skip_verify: bool,
    /// 信任的 CA 证书文件（PEM）
    #[arg(long)]
    tls_ca: Option<String>,
    /// TLS SNI / 证书上的主机名（默认取 server 地址的主机部分）
    #[arg(long)]
    tls_server_name: Option<String>,
}

impl CommonArgs {
    fn dial_options(&self) -> DialOptions {
        DialOptions {
            timeout: Duration::from_secs(10),
            tls: self.tls,
            tls_skip_verify: self.tls_skip_verify,
            tls_server_name: self.tls_server_name.clone(),
            tls_ca_file: self.tls_ca.clone(),
        }
    }
}

#[derive(Args)]
struct ClientArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// 管理页面生成的 key（npk_ 开头）
    #[arg(long, env = "NP_KEY")]
    key: String,
}

#[derive(Args)]
struct ReceiverArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// 接收端口令（服务端 <data-dir>/receiver-token，不是 admin token）
    #[arg(long, env = "NP_TOKEN")]
    token: String,
    /// 本地控制台监听地址；留空关闭
    #[arg(long, default_value = "127.0.0.1:8686")]
    ui: String,
    /// 只列出服务端上的服务然后退出
    #[arg(long)]
    list: bool,
    /// 启动即映射: --map 服务名=127.0.0.1:端口（可重复，端口写 0 自动分配）
    #[arg(long = "map")]
    maps: Vec<String>,
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("错误: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> anyhow::Result<()> {
    match Cli::parse().cmd {
        Cmd::Version => {
            println!("natproxy-rs {VERSION}");
            Ok(())
        }
        Cmd::Client(a) => {
            let cfg = ClientConfig {
                server: a.common.server.clone(),
                key: a.key,
                dial: a.common.dial_options(),
                machine_id: String::new(),
                status: None,
            };
            let cancel = CancellationToken::new();
            spawn_signal_cancel(cancel.clone());
            run_client(cfg, cancel).await
        }
        Cmd::Receiver(a) => {
            if a.list {
                let dial = a.common.dial_options();
                let rx = Receiver::new(ReceiverConfig {
                    server: a.common.server,
                    token: a.token,
                    ui_listen: None,
                    dial,
                    initial_maps: Vec::new(),
                    machine_id: String::new(),
                });
                let cancel = CancellationToken::new();
                let h = rx.spawn_control_loop(cancel.clone());
                if !rx.wait_connected(Duration::from_secs(10)).await {
                    cancel.cancel();
                    h.abort();
                    bail!("连接服务端失败（10s 超时）");
                }
                let services = rx.services().await?;
                print_services(&services);
                cancel.cancel();
                h.abort();
                return Ok(());
            }

            let ui_listen = if a.ui.is_empty() {
                None
            } else {
                Some(a.ui.clone())
            };
            let dial = a.common.dial_options();
            let rx = Receiver::new(ReceiverConfig {
                server: a.common.server,
                token: a.token,
                ui_listen,
                dial,
                initial_maps: a.maps,
                machine_id: String::new(),
            });
            if let Some(addr) = rx.cfg().ui_listen.clone() {
                eprintln!("接收端控制台: http://{addr}");
            }
            let cancel = CancellationToken::new();
            spawn_signal_cancel(cancel.clone());
            rx.run(cancel).await
        }
    }
}

fn spawn_signal_cancel(cancel: CancellationToken) {
    tokio::spawn(async move {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let mut term = signal(SignalKind::terminate()).expect("install SIGTERM handler");
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        #[cfg(not(unix))]
        {
            let _ = tokio::signal::ctrl_c().await;
        }
        cancel.cancel();
    });
}

fn print_services(services: &[natproxy_core::wire::ServiceInfo]) {
    if services.is_empty() {
        println!("（没有可用服务）");
        return;
    }
    println!(
        "{:<24} {:<16} {:<6} {:<6} 内网目标",
        "服务名", "所属密钥", "协议", "在线"
    );
    for s in services {
        let online = if s.online { "在线" } else { "离线" };
        println!(
            "{:<24} {:<16} {:<6} {:<6} {}",
            s.name, s.key_name, s.protocol, online, s.target
        );
    }
}
