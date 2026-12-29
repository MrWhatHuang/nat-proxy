//! natproxy receiver — Rust port of internal/receiver/receiver.go + ui.go.
//!
//! Logs in to the server with the receiver token, lists available proxy
//! services, and exposes any of them as a local TCP/HTTP endpoint through a
//! small embedded web console.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::io::WriteHalf;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, Mutex as AsyncMutex};
use tokio_util::sync::CancellationToken;

use crate::transport::{dial_server, BoxStream, DialOptions};
use crate::wire::{self, Message, ServiceInfo, WireConn, VERSION};

const UI_HTML: &str = include_str!("ui.html");

#[derive(Clone, Debug)]
pub struct ReceiverConfig {
    pub server: String,
    /// receiver token (server <data-dir>/receiver-token — not the admin token)
    pub token: String,
    /// local web console, e.g. "127.0.0.1:8686"; None or "" disables it
    pub ui_listen: Option<String>,
    pub dial: DialOptions,
    /// "service=localAddr", applied once connected (like --map)
    pub initial_maps: Vec<String>,
    /// machine id reported for role enforcement (empty = legacy token auth)
    pub machine_id: String,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            server: String::new(),
            token: String::new(),
            ui_listen: Some("127.0.0.1:8686".into()),
            dial: DialOptions::default(),
            initial_maps: Vec::new(),
            machine_id: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MappingInfo {
    pub id: String,
    pub service: String,
    pub local_addr: String,
    pub created_at: String,
    pub active_conns: i64,
    pub total_conns: u64,
}

struct Mapping {
    id: String,
    service: String,
    local_addr: String,
    created_at: Instant,
    created_at_str: String,
    listener: TcpListener,
    cancel: CancellationToken,
    active: AtomicI64,
    total: AtomicU64,
}

impl Mapping {
    fn info(&self) -> MappingInfo {
        MappingInfo {
            id: self.id.clone(),
            service: self.service.clone(),
            local_addr: self.local_addr.clone(),
            created_at: self.created_at_str.clone(),
            active_conns: self.active.load(Ordering::SeqCst),
            total_conns: self.total.load(Ordering::SeqCst),
        }
    }
}

struct ConnSlot {
    id: u64,
    writer: Arc<AsyncMutex<WriteHalf<BoxStream>>>,
}

struct ReceiverInner {
    cfg: ReceiverConfig,
    connected: AtomicBool,
    conn: Mutex<Option<ConnSlot>>,
    pending: Mutex<HashMap<String, oneshot::Sender<Message>>>,
    mappings: Mutex<HashMap<String, Arc<Mapping>>>,
    /// Last local address used for each service, so re-mapping the same
    /// service tries to reuse the same local port ("跟上次保持一致").
    preferred_local: Mutex<HashMap<String, String>>,
    next_conn_id: AtomicU64,
}

#[derive(Clone)]
pub struct Receiver {
    inner: Arc<ReceiverInner>,
}

impl Receiver {
    pub fn new(cfg: ReceiverConfig) -> Self {
        Self {
            inner: Arc::new(ReceiverInner {
                cfg,
                connected: AtomicBool::new(false),
                conn: Mutex::new(None),
                pending: Mutex::new(HashMap::new()),
                mappings: Mutex::new(HashMap::new()),
                preferred_local: Mutex::new(HashMap::new()),
                next_conn_id: AtomicU64::new(0),
            }),
        }
    }

    pub fn cfg(&self) -> &ReceiverConfig {
        &self.inner.cfg
    }

    pub fn is_connected(&self) -> bool {
        self.inner.connected.load(Ordering::SeqCst)
    }

    pub async fn wait_connected(&self, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if self.is_connected() {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    // --- control connection -------------------------------------------------

    /// Spawns the control loop and optional UI server; blocks until `cancel` fires.
    pub async fn run(&self, cancel: CancellationToken) -> Result<()> {
        let this = self.clone();
        let c = cancel.clone();
        let ctl = tokio::spawn(async move { this.control_loop(c).await });

        if !self.inner.cfg.initial_maps.is_empty() {
            let this2 = self.clone();
            let c2 = cancel.clone();
            tokio::spawn(async move { this2.apply_initial_maps(c2).await });
        }

        let has_ui = self
            .inner
            .cfg
            .ui_listen
            .as_deref()
            .map(|s| !s.is_empty())
            .unwrap_or(false);

        if has_ui {
            let addr = self.inner.cfg.ui_listen.clone().unwrap();
            let this2 = self.clone();
            let c2 = cancel.clone();
            let ui = tokio::spawn(async move { serve_ui(this2, &addr, c2).await });
            tokio::select! {
                _ = cancel.cancelled() => {}
                r = ui => {
                    let res = match r { Ok(r) => r, Err(e) => Err(anyhow!("ui task: {e}")) };
                    ctl.abort();
                    self.close_all_mappings();
                    return res;
                }
            }
        } else {
            cancel.cancelled().await;
        }

        ctl.abort();
        self.close_all_mappings();
        Ok(())
    }

    /// Spawn only the control loop (used by the CLI's --list mode).
    pub fn spawn_control_loop(&self, cancel: CancellationToken) -> tokio::task::JoinHandle<()> {
        let this = self.clone();
        tokio::spawn(async move { this.control_loop(cancel).await })
    }

    /// Apply --map specs once: wait until connected, then add each mapping.
    async fn apply_initial_maps(&self, cancel: CancellationToken) {
        let mut ticker = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = ticker.tick() => {}
            }
            if !self.is_connected() {
                continue;
            }
            for spec in &self.inner.cfg.initial_maps {
                let (svc, addr) = match spec.split_once('=') {
                    Some((s, a)) => (s, if a.is_empty() { "127.0.0.1:0" } else { a }),
                    None => (spec.as_str(), "127.0.0.1:0"),
                };
                match self.add_mapping(svc, addr).await {
                    Ok(mi) => eprintln!(
                        "[receiver] 初始映射已建立: {} -> {}",
                        mi.service, mi.local_addr
                    ),
                    Err(e) => eprintln!("[receiver] 初始映射 {spec} 失败: {e:#}"),
                }
            }
            return;
        }
    }

    async fn control_loop(&self, cancel: CancellationToken) {
        let mut backoff = Duration::from_secs(1);
        while !cancel.is_cancelled() {
            let start = Instant::now();
            let res = tokio::select! {
                _ = cancel.cancelled() => return,
                r = self.run_conn(&cancel) => r,
            };
            if cancel.is_cancelled() {
                return;
            }
            if let Err(e) = res {
                eprintln!("[receiver] 与服务端的连接断开: {e:#}（{backoff:?} 后重连）");
            }
            if start.elapsed() > Duration::from_secs(30) {
                backoff = Duration::from_secs(1);
            }
            tokio::select! {
                _ = tokio::time::sleep(backoff) => {}
                _ = cancel.cancelled() => return,
            }
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    }

    async fn run_conn(&self, cancel: &CancellationToken) -> Result<()> {
        let stream = dial_server(&self.inner.cfg.server, &self.inner.cfg.dial)
            .await
            .with_context(|| format!("连接服务端 {}", self.inner.cfg.server))?;
        let mut wc = WireConn::new(stream);

        wc.write_message(&Message {
            kind: "auth".into(),
            role: Some("receiver".into()),
            token: Some(self.inner.cfg.token.clone()),
            client_version: Some(VERSION.into()),
            machine_id: if self.inner.cfg.machine_id.is_empty() {
                None
            } else {
                Some(self.inner.cfg.machine_id.clone())
            },
            ..Default::default()
        })
        .await
        .context("发送 auth")?;

        let resp = match tokio::time::timeout(Duration::from_secs(15), wc.read_message()).await {
            Err(_) => return Err(anyhow!("等待认证响应超时")),
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok(m)) => m,
        };
        match resp.kind.as_str() {
            "auth_ok" => {}
            "auth_err" => return Err(anyhow!("认证失败: {}", resp.error.unwrap_or_default())),
            "device_pending" => return Err(anyhow!("设备尚未审批，等待管理员分配角色")),
            other => return Err(anyhow!("未知响应: {other}")),
        }

        let id = self.set_conn(wc.writer());
        eprintln!(
            "[receiver] 已连接服务端 {}，认证为接收端",
            self.inner.cfg.server
        );
        let res = self.read_loop(&mut wc, cancel).await;
        self.clear_conn(id);
        res
    }

    async fn read_loop(&self, wc: &mut WireConn, cancel: &CancellationToken) -> Result<()> {
        loop {
            let read = tokio::select! {
                _ = cancel.cancelled() => return Ok(()),
                r = tokio::time::timeout(Duration::from_secs(90), wc.read_message()) => r,
            };
            let m = match read {
                Err(_) => return Err(anyhow!("等待服务端消息超时")),
                Ok(Err(e)) => return Err(e.into()),
                Ok(Ok(m)) => m,
            };
            match m.kind.as_str() {
                "ping" => {
                    let _ = wc
                        .write_message(&Message {
                            kind: "pong".into(),
                            ts: m.ts,
                            ..Default::default()
                        })
                        .await;
                }
                "services" | "open_ok" | "open_err" => {
                    // An unsolicited "services" message (no Req) is a push from
                    // the server after a service was added/changed/disabled.
                    if m.kind == "services" && m.req.as_deref().unwrap_or("").is_empty() {
                        self.handle_services_push(m.services.unwrap_or_default());
                    } else {
                        let req = m.req.clone();
                        self.dispatch(req.as_deref(), m);
                    }
                }
                "stream_err" => {
                    eprintln!(
                        "[receiver] 流错误: {}: {}",
                        m.stream.as_deref().unwrap_or(""),
                        m.error.as_deref().unwrap_or("")
                    );
                }
                _ => {}
            }
        }
    }

    fn set_conn(&self, writer: Arc<AsyncMutex<WriteHalf<BoxStream>>>) -> u64 {
        let id = self.inner.next_conn_id.fetch_add(1, Ordering::SeqCst) + 1;
        *self.inner.conn.lock().unwrap() = Some(ConnSlot { id, writer });
        self.inner.connected.store(true, Ordering::SeqCst);
        id
    }

    fn clear_conn(&self, id: u64) {
        {
            let mut guard = self.inner.conn.lock().unwrap();
            if guard.as_ref().map(|s| s.id) == Some(id) {
                *guard = None;
                self.inner.connected.store(false, Ordering::SeqCst);
            }
        }
        // wake up everyone waiting on a reply: dropping the senders disconnects them.
        self.inner.pending.lock().unwrap().clear();
    }

    fn dispatch(&self, req: Option<&str>, m: Message) {
        if let Some(req) = req {
            let tx = self.inner.pending.lock().unwrap().remove(req);
            if let Some(tx) = tx {
                let _ = tx.send(m);
            }
        }
    }

    /// Handle a server-pushed service list: stop local mappings whose service
    /// is no longer available (disabled / deleted).
    fn handle_services_push(&self, services: Vec<ServiceInfo>) {
        let allowed: HashSet<String> = services.into_iter().map(|s| s.name).collect();
        let ids: Vec<String> = {
            let guard = self.inner.mappings.lock().unwrap();
            guard
                .iter()
                .filter(|(_, m)| !allowed.contains(&m.service))
                .map(|(id, _)| id.clone())
                .collect()
        };
        for id in ids {
            if let Some(m) = self.inner.mappings.lock().unwrap().get(&id).cloned() {
                eprintln!("[receiver] 服务已停用或删除，停止本地映射: {}", m.service);
            }
            self.remove_mapping(&id);
        }
    }

    /// Send one control message and wait for the reply with the same Req.
    async fn request(&self, mut m: Message, dur: Duration) -> Result<Message> {
        if m.req.as_deref().unwrap_or("").is_empty() {
            m.req = Some(wire::random_id("rq_"));
        }
        let req = m.req.clone().unwrap();

        let writer = {
            let guard = self.inner.conn.lock().unwrap();
            match guard.as_ref() {
                Some(slot) => slot.writer.clone(),
                None => return Err(anyhow!("未连接服务端")),
            }
        };

        let (tx, rx) = oneshot::channel();
        self.inner.pending.lock().unwrap().insert(req.clone(), tx);

        if let Err(e) = wire::write_message(&writer, &m).await {
            self.inner.pending.lock().unwrap().remove(&req);
            return Err(e.into());
        }

        let got = tokio::time::timeout(dur, rx).await;
        self.inner.pending.lock().unwrap().remove(&req);
        match got {
            Err(_) => Err(anyhow!("等待服务端响应超时")),
            Ok(Err(_)) => Err(anyhow!("与服务端的连接已断开")),
            Ok(Ok(resp)) => Ok(resp),
        }
    }

    // --- services -----------------------------------------------------------

    pub async fn services(&self) -> Result<Vec<ServiceInfo>> {
        self.services_timeout(Duration::from_secs(5)).await
    }

    pub async fn services_timeout(&self, dur: Duration) -> Result<Vec<ServiceInfo>> {
        let resp = self.request(Message::new("list"), dur).await?;
        if resp.kind != "services" {
            return Err(anyhow!(
                "意外响应: {} {}",
                resp.kind,
                resp.error.unwrap_or_default()
            ));
        }
        Ok(resp.services.unwrap_or_default())
    }

    // --- local mappings -----------------------------------------------------

    pub async fn add_mapping(&self, service: &str, local: &str) -> Result<MappingInfo> {
        let service = service.trim();
        if service.is_empty() {
            return Err(anyhow!("service 不能为空"));
        }
        let local = if local.is_empty() {
            "127.0.0.1:0"
        } else {
            local
        };
        // "127.0.0.1:0" means "any free port": first try the port this service
        // used last time so re-mapping keeps the same local address.
        let auto = local == "127.0.0.1:0";
        let mut candidates: Vec<String> = Vec::new();
        if auto {
            if let Some(prev) = self
                .inner
                .preferred_local
                .lock()
                .unwrap()
                .get(service)
                .cloned()
            {
                candidates.push(prev);
            }
        }
        candidates.push(local.to_string());
        let mut listener = None;
        let mut last_err = None;
        for (idx, cand) in candidates.iter().enumerate() {
            // The previous listener is closed asynchronously when a mapping
            // is removed; give it a brief moment to release the cached port.
            let attempts = if auto && idx == 0 { 20 } else { 1 };
            for attempt in 0..attempts {
                match TcpListener::bind(cand.as_str()).await {
                    Ok(l) => {
                        listener = Some(l);
                        break;
                    }
                    Err(e) => {
                        last_err = Some(e);
                        if attempt + 1 < attempts {
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }
                }
            }
            if listener.is_some() {
                break;
            }
        }
        let listener = listener.ok_or_else(|| {
            let e = last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "unknown error".to_string());
            anyhow!("本地端口监听失败: {local}: {e}")
        })?;
        let local_addr = listener.local_addr()?.to_string();
        self.inner
            .preferred_local
            .lock()
            .unwrap()
            .insert(service.to_string(), local_addr.clone());
        let id = wire::random_id("m_");
        let created_at_str = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        let m = Arc::new(Mapping {
            id: id.clone(),
            service: service.to_string(),
            local_addr,
            created_at: Instant::now(),
            created_at_str,
            listener,
            cancel: CancellationToken::new(),
            active: AtomicI64::new(0),
            total: AtomicU64::new(0),
        });
        self.inner.mappings.lock().unwrap().insert(id, m.clone());
        let this = self.clone();
        let mc = m.clone();
        let cancel = m.cancel.clone();
        tokio::spawn(async move {
            this.accept_loop(mc, cancel).await;
        });
        Ok(m.info())
    }

    pub fn remove_mapping(&self, id: &str) -> bool {
        let m = self.inner.mappings.lock().unwrap().remove(id);
        match m {
            Some(m) => {
                m.cancel.cancel();
                true
            }
            None => false,
        }
    }

    pub fn mapping_list(&self) -> Vec<MappingInfo> {
        let mut ms: Vec<Arc<Mapping>> = self
            .inner
            .mappings
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect();
        ms.sort_by_key(|m| m.created_at);
        ms.iter().map(|m| m.info()).collect()
    }

    fn close_all_mappings(&self) {
        let ids: Vec<String> = self
            .inner
            .mappings
            .lock()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for id in ids {
            self.remove_mapping(&id);
        }
    }

    async fn accept_loop(&self, m: Arc<Mapping>, cancel: CancellationToken) {
        loop {
            let accepted = tokio::select! {
                _ = cancel.cancelled() => break,
                r = m.listener.accept() => r,
            };
            match accepted {
                Ok((c, _)) => {
                    m.total.fetch_add(1, Ordering::SeqCst);
                    let child = cancel.child_token();
                    let this = self.clone();
                    let m2 = m.clone();
                    tokio::spawn(async move {
                        this.handle_local(m2, c, child).await;
                    });
                }
                Err(_) => break,
            }
        }
    }

    async fn handle_local(&self, m: Arc<Mapping>, c: TcpStream, cancel: CancellationToken) {
        let resp = match tokio::select! {
            _ = cancel.cancelled() => return,
            r = self.request(
                Message {
                    kind: "open".into(),
                    service: Some(m.service.clone()),
                    ..Default::default()
                },
                Duration::from_secs(15),
            ) => r,
        } {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[receiver] open {} 失败: {e:#}", m.service);
                return;
            }
        };
        if resp.kind != "open_ok" {
            eprintln!(
                "[receiver] open {} 被拒绝: {}",
                m.service,
                resp.error.as_deref().unwrap_or("")
            );
            return;
        }
        let stream = resp.stream.unwrap_or_default();
        let ticket = resp.ticket.unwrap_or_default();

        let dc = match tokio::select! {
            _ = cancel.cancelled() => return,
            r = dial_server(&self.inner.cfg.server, &self.inner.cfg.dial) => r,
        } {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[receiver] 数据连接失败: {e:#}");
                return;
            }
        };
        let wc = WireConn::new(dc);
        if let Err(e) = wc
            .write_message(&Message {
                kind: "auth".into(),
                role: Some("data".into()),
                side: Some("receiver".into()),
                stream: Some(stream.clone()),
                ticket: Some(ticket),
                ..Default::default()
            })
            .await
        {
            eprintln!("[receiver] 数据连接认证失败: {e}");
            return;
        }

        m.active.fetch_add(1, Ordering::SeqCst);
        let _guard = ActiveGuard(m.clone());
        tokio::select! {
            _ = cancel.cancelled() => {}
            r = wire::pipe(wc, c) => {
                if let Err(e) = r { eprintln!("[receiver] stream {stream} 转发结束: {e}"); }
            }
        }
    }
}

struct ActiveGuard(Arc<Mapping>);
impl Drop for ActiveGuard {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::SeqCst);
    }
}

// --- embedded local web console --------------------------------------------

#[derive(Serialize)]
struct UiState {
    connected: bool,
    server: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    services: Vec<ServiceInfo>,
    mappings: Vec<MappingInfo>,
}

#[derive(Deserialize, Default)]
struct AddMappingRequest {
    #[serde(default)]
    service: String,
    #[serde(default)]
    local: String,
}

fn ui_router(rx: Receiver) -> Router {
    Router::new()
        .route("/", get(ui_index))
        .route("/favicon.ico", get(ui_favicon))
        .route("/api/state", get(ui_state))
        .route("/api/mappings", post(ui_add_mapping))
        .route("/api/mappings/{id}", delete(ui_remove_mapping))
        .layer(middleware::from_fn_with_state(rx.clone(), ui_guard))
        .with_state(rx)
}

async fn serve_ui(rx: Receiver, addr: &str, cancel: CancellationToken) -> Result<()> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("本地控制台监听失败: {addr}"))?;
    let app = ui_router(rx);
    let shutdown = {
        let c = cancel.clone();
        async move { c.cancelled().await }
    };
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
        .context("本地控制台")?;
    Ok(())
}

async fn ui_guard(State(rx): State<Receiver>, req: Request, next: Next) -> Response {
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_string()))
        .unwrap_or_default();

    if ui_listen_is_loopback(rx.inner.cfg.ui_listen.as_deref().unwrap_or(""))
        && !host_is_loopback(&host)
    {
        return (StatusCode::FORBIDDEN, "forbidden: bad Host").into_response();
    }
    if let Some(origin) = req
        .headers()
        .get(header::ORIGIN)
        .and_then(|v| v.to_str().ok())
    {
        if !origin_matches_host(origin, &host) {
            return (StatusCode::FORBIDDEN, "forbidden: cross-origin request").into_response();
        }
    }
    if req.method() != Method::GET {
        let ct = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        if !ct.starts_with("application/json") {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported media type: use application/json",
            )
                .into_response();
        }
    }
    let mut res = next.run(req).await;
    res.headers_mut().insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    res
}

fn split_host(hostport: &str) -> String {
    let h = hostport.trim();
    if let Some(rest) = h.strip_prefix('[') {
        if let Some(i) = rest.find(']') {
            return rest[..i].to_string();
        }
    }
    if h.parse::<IpAddr>().is_ok() {
        return h.to_string();
    }
    h.rsplit_once(':').map(|(a, _)| a).unwrap_or(h).to_string()
}

fn host_is_loopback(hostport: &str) -> bool {
    let h = split_host(hostport);
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    match h.parse::<IpAddr>() {
        Ok(ip) => ip.is_loopback(),
        Err(_) => false,
    }
}

fn ui_listen_is_loopback(addr: &str) -> bool {
    host_is_loopback(addr)
}

fn origin_matches_host(origin: &str, host: &str) -> bool {
    match url::Url::parse(origin) {
        Ok(u) => {
            let mut oh = u.host_str().unwrap_or("").to_string();
            if let Some(p) = u.port() {
                oh = format!("{oh}:{p}");
            }
            oh.eq_ignore_ascii_case(host)
        }
        Err(_) => false,
    }
}

async fn ui_index() -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        UI_HTML,
    )
        .into_response()
}

async fn ui_favicon() -> StatusCode {
    StatusCode::NO_CONTENT
}

async fn ui_state(State(rx): State<Receiver>) -> Response {
    match rx.services_timeout(Duration::from_secs(4)).await {
        Ok(svcs) => Json(UiState {
            connected: rx.is_connected(),
            server: rx.inner.cfg.server.clone(),
            error: None,
            services: svcs,
            mappings: rx.mapping_list(),
        })
        .into_response(),
        Err(e) => Json(UiState {
            connected: rx.is_connected(),
            server: rx.inner.cfg.server.clone(),
            error: Some(e.to_string()),
            services: vec![],
            mappings: rx.mapping_list(),
        })
        .into_response(),
    }
}

async fn ui_add_mapping(
    State(rx): State<Receiver>,
    payload: Result<Json<AddMappingRequest>, JsonRejection>,
) -> Response {
    let Json(q) = match payload {
        Ok(j) => j,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"error": "请求体不是合法的 JSON"})),
            )
                .into_response()
        }
    };
    match rx.add_mapping(&q.service, &q.local).await {
        Ok(mi) => (
            StatusCode::CREATED,
            Json(serde_json::json!({"mapping": mi})),
        )
            .into_response(),
        Err(e) => (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"error": e.to_string()})),
        )
            .into_response(),
    }
}

async fn ui_remove_mapping(State(rx): State<Receiver>, Path(id): Path<String>) -> Response {
    if rx.remove_mapping(&id) {
        StatusCode::NO_CONTENT.into_response()
    } else {
        (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({"error": "映射不存在"})),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_receiver() -> Receiver {
        Receiver::new(ReceiverConfig::default())
    }

    #[tokio::test]
    async fn add_mapping_reuses_last_local_port() {
        let rx = local_receiver();
        let first = rx.add_mapping("svc", "127.0.0.1:0").await.unwrap();
        assert!(rx.remove_mapping(&first.id));
        let second = rx.add_mapping("svc", "127.0.0.1:0").await.unwrap();
        assert_eq!(first.local_addr, second.local_addr);
        rx.remove_mapping(&second.id);
    }

    #[tokio::test]
    async fn services_push_stops_mapping_for_removed_service() {
        let rx = local_receiver();
        let keep = rx.add_mapping("keep", "127.0.0.1:0").await.unwrap();
        let gone = rx.add_mapping("gone", "127.0.0.1:0").await.unwrap();
        rx.handle_services_push(vec![ServiceInfo {
            name: "keep".into(),
            ..Default::default()
        }]);
        let list = rx.mapping_list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, keep.id);
        assert!(!list.iter().any(|m| m.id == gone.id));
        rx.remove_mapping(&keep.id);
    }
}
