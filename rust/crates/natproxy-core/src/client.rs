//! natproxy client (the "sender" / intranet agent) — Rust port of
//! internal/client/client.go.
//!
//! Connects out to the server with a key; whenever the server says "dial this
//! target", opens a TCP connection to the intranet service and relays bytes.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::WriteHalf;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::transport::{dial_server, BoxStream, DialOptions};
use crate::wire::{self, Message, ServiceInfo, WireConn, VERSION};

#[derive(Clone, Debug)]
pub struct ClientConfig {
    /// host:port of the server control listener (or https://…/tunnel)
    pub server: String,
    /// the npk_... key created in the admin UI
    pub key: String,
    pub dial: DialOptions,
    /// machine id reported to the server so the administrator's role
    /// assignment can be enforced (empty = legacy, role decided by caller)
    pub machine_id: String,
    /// optional shared status tracker (desktop UI)
    pub status: Option<Arc<SenderStatus>>,
}

type Writer = Arc<tokio::sync::Mutex<WriteHalf<BoxStream>>>;

/// Live status of a sender (client) session, for the desktop UI.
#[derive(Debug, Default)]
pub struct SenderStatus {
    connected: AtomicBool,
    kicked: AtomicBool,
    services: Mutex<Vec<ServiceInfo>>,
    streams_total: AtomicU64,
    streams_active: AtomicU64,
    last_error: Mutex<Option<String>>,
}

/// Snapshot of a sender session for the UI.
#[derive(Debug, Clone, Default)]
pub struct SenderSnapshot {
    pub connected: bool,
    pub kicked: bool,
    pub services: Vec<ServiceInfo>,
    pub streams_total: u64,
    pub streams_active: u64,
    pub last_error: Option<String>,
}

impl SenderStatus {
    pub fn snapshot(&self) -> SenderSnapshot {
        SenderSnapshot {
            connected: self.connected.load(Ordering::SeqCst),
            kicked: self.kicked.load(Ordering::SeqCst),
            services: self.services.lock().unwrap().clone(),
            streams_total: self.streams_total.load(Ordering::SeqCst),
            streams_active: self.streams_active.load(Ordering::SeqCst),
            last_error: self.last_error.lock().unwrap().clone(),
        }
    }

    fn set_connected(&self, v: bool) {
        self.connected.store(v, Ordering::SeqCst);
    }
    fn set_kicked(&self) {
        self.kicked.store(true, Ordering::SeqCst);
    }
    fn set_services(&self, svcs: Vec<ServiceInfo>) {
        *self.services.lock().unwrap() = svcs;
    }
    fn set_error(&self, e: Option<String>) {
        *self.last_error.lock().unwrap() = e;
    }
    fn stream_started(&self) {
        self.streams_total.fetch_add(1, Ordering::SeqCst);
        self.streams_active.fetch_add(1, Ordering::SeqCst);
    }
    fn stream_finished(&self) {
        self.streams_active.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Run forever (reconnecting with exponential backoff) until `cancel` fires.
pub async fn run_client(cfg: ClientConfig, cancel: CancellationToken) -> Result<()> {
    let mut backoff = Duration::from_secs(1);
    while !cancel.is_cancelled() {
        let started = Instant::now();
        let res = tokio::select! {
            _ = cancel.cancelled() => break,
            r = connect_once(&cfg, &cancel) => r,
        };
        if cancel.is_cancelled() {
            break;
        }
        if let Some(st) = &cfg.status {
            st.set_connected(false);
        }
        // A kicked connection is permanent: stop instead of reconnecting.
        if let Err(e) = &res {
            if wire::is_kicked(&format!("{e:#}")) {
                if let Some(st) = &cfg.status {
                    st.set_kicked();
                    st.set_error(Some("已被管理员下线，已停止自动重连".into()));
                }
                break;
            }
        }
        if let Err(e) = &res {
            eprintln!("[client] 连接断开: {e:#}（{backoff:?} 后重连）");
            if let Some(st) = &cfg.status {
                st.set_error(Some(format!("{e:#}")));
            }
        }
        if started.elapsed() > Duration::from_secs(30) {
            backoff = Duration::from_secs(1);
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = cancel.cancelled() => break,
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
    Ok(())
}

async fn connect_once(cfg: &ClientConfig, cancel: &CancellationToken) -> Result<()> {
    let session = cancel.child_token();
    let res = session_loop(cfg, &session).await;
    session.cancel();
    res
}

async fn session_loop(cfg: &ClientConfig, cancel: &CancellationToken) -> Result<()> {
    let stream = dial_server(&cfg.server, &cfg.dial)
        .await
        .with_context(|| format!("连接服务端 {}", cfg.server))?;
    let mut wc = WireConn::new(stream);

    wc.write_message(&Message {
        kind: "auth".into(),
        role: Some("client".into()),
        token: Some(cfg.key.clone()),
        client_version: Some(VERSION.into()),
        machine_id: if cfg.machine_id.is_empty() {
            None
        } else {
            Some(cfg.machine_id.clone())
        },
        ..Default::default()
    })
    .await
    .context("发送 auth")?;

    let resp = read_timeout(&mut wc, Duration::from_secs(15))
        .await
        .context("等待认证响应")?;
    match resp.kind.as_str() {
        "auth_ok" => {}
        "auth_err" => bail!("认证失败: {}", resp.error.unwrap_or_default()),
        "device_pending" => bail!("设备尚未审批，等待管理员分配角色"),
        other => bail!("未知响应: {other}"),
    }

    let svcs = resp.services.unwrap_or_default();
    if let Some(st) = &cfg.status {
        st.set_connected(true);
        st.set_services(svcs.clone());
        st.set_error(None);
    }
    eprintln!(
        "[client] 已连接 {}：密钥 {}，共 {} 个服务",
        cfg.server,
        resp.key_id.as_deref().unwrap_or(""),
        svcs.len()
    );
    for sv in &svcs {
        eprintln!(
            "[client]   - {} ({}) -> {}",
            sv.name, sv.protocol, sv.target
        );
    }

    loop {
        let m = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            r = read_timeout(&mut wc, Duration::from_secs(90)) => r,
        };
        let m = m?;
        match m.kind.as_str() {
            "ping" => {
                wc.write_message(&Message {
                    kind: "pong".into(),
                    ts: m.ts,
                    ..Default::default()
                })
                .await
                .context("发送 pong")?;
            }
            "dial" => {
                if let Some(st) = &cfg.status {
                    st.stream_started();
                }
                let status = cfg.status.clone();
                let cfg2 = cfg.clone();
                let writer = wc.writer();
                let child = cancel.child_token();
                tokio::spawn(async move {
                    handle_dial(cfg2, writer, m, child).await;
                    if let Some(st) = status {
                        st.stream_finished();
                    }
                });
            }
            _ => {}
        }
    }
}

async fn read_timeout(wc: &mut WireConn, dur: Duration) -> Result<Message> {
    match timeout(dur, wc.read_message()).await {
        Err(_) => Err(anyhow!("等待服务端消息超时")),
        Ok(Err(e)) => Err(e.into()),
        Ok(Ok(m)) => Ok(m),
    }
}

async fn write_dial_result(ctl: &Writer, stream: &str, ok: bool, error: Option<String>) {
    let _ = wire::write_message(
        ctl,
        &Message {
            kind: "dial_result".into(),
            stream: Some(stream.to_string()),
            ok: Some(ok),
            error,
            ..Default::default()
        },
    )
    .await;
}

/// Server said "dial this target": open the intranet socket and a fresh data
/// connection, then relay between them.
async fn handle_dial(cfg: ClientConfig, ctl: Writer, m: Message, cancel: CancellationToken) {
    let stream = m.stream.unwrap_or_default();
    let ticket = m.ticket.unwrap_or_default();
    let target = m.target.unwrap_or_default();

    let tc = match timeout(Duration::from_secs(10), TcpStream::connect(&target)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            write_dial_result(&ctl, &stream, false, Some(e.to_string())).await;
            return;
        }
        Err(_) => {
            write_dial_result(&ctl, &stream, false, Some("dial target timeout".into())).await;
            return;
        }
    };

    let dc = match dial_server(&cfg.server, &cfg.dial).await {
        Ok(s) => s,
        Err(e) => {
            write_dial_result(&ctl, &stream, false, Some(format!("{e:#}"))).await;
            return;
        }
    };
    let data = WireConn::new(dc);
    if let Err(e) = data
        .write_message(&Message {
            kind: "auth".into(),
            role: Some("data".into()),
            side: Some("client".into()),
            stream: Some(stream.clone()),
            ticket: Some(ticket),
            ..Default::default()
        })
        .await
    {
        write_dial_result(&ctl, &stream, false, Some(e.to_string())).await;
        return;
    }

    if wire::write_message(
        &ctl,
        &Message {
            kind: "dial_result".into(),
            stream: Some(stream.clone()),
            ok: Some(true),
            ..Default::default()
        },
    )
    .await
    .is_err()
    {
        return;
    }

    tokio::select! {
        _ = cancel.cancelled() => {}
        r = wire::pipe(data, tc) => {
            if let Err(e) = r {
                eprintln!("[client] stream {stream} 转发结束: {e}");
            }
        }
    }
}
