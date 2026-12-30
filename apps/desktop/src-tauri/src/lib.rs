//! natproxy desktop (Tauri v2) backend.
//!
//! 桌面端把「服务端连接」抽象成一条条连接（connection）：每条连接指向一个
//! 服务端地址，可挂多个 key。每个 key 会先向服务端上报机器信息（设备注册），
//! 由管理员在服务端后台审批并分配角色（发送端 / 接收端），然后按分配的角色
//! 自动上线：
//!   * 发送端（client）：`run_client`，把内网服务代理出去
//!   * 接收端（receiver）：`Receiver`，把服务映射到本地端口
//!
//! 配置（服务端地址 / key / CA 等）持久化到应用配置目录的 `config.json`。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use natproxy_core::client::{run_client, ClientConfig, SenderStatus};
use natproxy_core::device::{register_once, wait_for_approval, DeviceInfo, DeviceRole, Registration};
use natproxy_core::receiver::{MappingInfo, Receiver, ReceiverConfig};
use natproxy_core::transport::DialOptions;
use natproxy_core::wire::ServiceInfo;
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, State, WindowEvent};
use tokio_util::sync::CancellationToken;

// --- persisted config -------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct KeyConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub note: String,
    /// auto-start this key once approved (default true)
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ConnectionConfig {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub server: String,
    #[serde(default)]
    pub tls_ca: Option<String>,
    #[serde(default)]
    pub tls_skip_verify: bool,
    #[serde(default)]
    pub keys: Vec<KeyConfig>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub connections: Vec<ConnectionConfig>,
}

fn config_path() -> PathBuf {
    let base = std::env::var("NATPROXY_DESKTOP_CONFIG_DIR")
        .ok()
        .map(PathBuf::from)
        .or_else(|| dirs_config_dir())
        .unwrap_or_else(|| PathBuf::from("."));
    base.join("config.json")
}

fn dirs_config_dir() -> Option<PathBuf> {
    // Minimal cross-platform config dir without extra deps.
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return Some(PathBuf::from(home).join("Library/Application Support/natproxy"));
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return Some(PathBuf::from(appdata).join("natproxy"));
        }
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
            return Some(PathBuf::from(xdg).join("natproxy"));
        }
        if let Ok(home) = std::env::var("HOME") {
            return Some(PathBuf::from(home).join(".config/natproxy"));
        }
    }
    None
}

fn load_config() -> AppConfig {
    let p = config_path();
    match std::fs::read(&p) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_default(),
        Err(_) => AppConfig::default(),
    }
}

fn save_config(cfg: &AppConfig) -> Result<(), String> {
    let p = config_path();
    if let Some(dir) = p.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("创建配置目录失败: {e}"))?;
    }
    let b = serde_json::to_vec_pretty(cfg).map_err(|e| e.to_string())?;
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, &b).map_err(|e| format!("写配置失败: {e}"))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("保存配置失败: {e}"))?;
    Ok(())
}

fn mapping_cache_path() -> PathBuf {
    config_path().with_file_name("mapping-cache.json")
}

/// "connID/keyID/service" -> last local address this service was mapped to.
/// Re-mapping a service tries this address first so the local port stays
/// stable across stop/start and across app restarts.
fn load_mapping_cache() -> BTreeMap<String, String> {
    std::fs::read(mapping_cache_path())
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default()
}

fn save_mapping_cache(cache: &BTreeMap<String, String>) {
    let p = mapping_cache_path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Ok(b) = serde_json::to_vec_pretty(cache) {
        let _ = std::fs::write(&p, b);
    }
}

// --- runtime state ----------------------------------------------------------

#[derive(Default)]
pub struct AppState {
    config: Mutex<AppConfig>,
    /// runtime sessions keyed by "connID/keyID"
    sessions: Mutex<BTreeMap<String, Session>>,
    /// last successful local mapping address, keyed by "connID/keyID/service"
    mapping_cache: Mutex<BTreeMap<String, String>>,
    /// set by the tray menu's "完全退出" so the window close handler lets the
    /// window close instead of hiding it back into the tray
    quitting: AtomicBool,
}

struct Session {
    cancel: CancellationToken,
    receiver: Arc<tokio::sync::Mutex<Option<Receiver>>>,
    sender_status: Option<Arc<SenderStatus>>,
    /// last known device role once approved
    role: Arc<Mutex<Option<DeviceRole>>>,
    /// server-side key id from device approval (matches ServiceInfo.key_id)
    server_key_id: Arc<Mutex<Option<String>>>,
    /// last error / status text for the UI
    last_error: Arc<Mutex<Option<String>>>,
}

fn dial_options(tls_ca: Option<String>, tls_skip_verify: bool) -> DialOptions {
    DialOptions {
        timeout: Duration::from_secs(10),
        tls: true,
        tls_skip_verify,
        tls_server_name: None,
        tls_ca_file: tls_ca.and_then(|s| {
            let s = s.trim().to_string();
            if s.is_empty() {
                None
            } else {
                Some(s)
            }
        }),
    }
}

fn session_key(conn_id: &str, key_id: &str) -> String {
    format!("{conn_id}/{key_id}")
}

fn new_id(prefix: &str) -> String {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    format!("{prefix}{n:x}")
}

// --- config commands --------------------------------------------------------

#[tauri::command]
fn get_config(state: State<'_, AppState>) -> AppConfig {
    state.config.lock().unwrap().clone()
}

#[tauri::command]
fn save_config_cmd(state: State<'_, AppState>, config: AppConfig) -> Result<AppConfig, String> {
    let mut cfg = config;
    // assign ids to new connections / keys
    for c in cfg.connections.iter_mut() {
        if c.id.is_empty() {
            c.id = new_id("c_");
        }
        if c.name.trim().is_empty() {
            c.name = c.server.clone();
        }
        for k in c.keys.iter_mut() {
            if k.id.is_empty() {
                k.id = new_id("k_");
            }
        }
        // A single server must not contain the same key twice.
        let mut seen: Vec<String> = Vec::new();
        for k in c.keys.iter() {
            let v = k.key.trim();
            if v.is_empty() {
                continue;
            }
            if seen.iter().any(|s| s == v) {
                return Err(format!("同一个服务端下不能添加重复的密钥：{}", v));
            }
            seen.push(v.to_string());
        }
    }
    save_config(&cfg)?;
    *state.config.lock().unwrap() = cfg.clone();
    Ok(cfg)
}

// --- connection / key runtime ----------------------------------------------

#[derive(Serialize)]
struct KeyStatus {
    conn_id: String,
    key_id: String,
    server_key_id: Option<String>,
    key_masked: String,
    key_name: Option<String>, // pulled from the server once approved
    role: Option<String>,
    state: String, // idle | registering | pending | connecting | online | error | denied
    error: Option<String>,
    services: Vec<ServiceInfo>,
    mappings: Vec<MappingInfo>,
    streams_total: u64,
    streams_active: u64,
}

fn mask_key(k: &str) -> String {
    let k = k.trim();
    if k.len() <= 10 {
        return "••••".into();
    }
    format!("{}…{}", &k[..6], &k[k.len() - 4..])
}

/// Start one key: register the device, wait for approval, then run the
/// assigned role. Runs in the background until cancelled.
fn spawn_key(
    state: &AppState,
    conn: &ConnectionConfig,
    key: &KeyConfig,
) -> Result<(), String> {
    let sk = session_key(&conn.id, &key.id);
    // stop any existing session for this key
    if let Some(old) = state.sessions.lock().unwrap().remove(&sk) {
        old.cancel.cancel();
    }
    let server = conn.server.trim().to_string();
    let keyval = key.key.trim().to_string();
    if server.is_empty() {
        return Err("服务端地址为空".into());
    }
    if keyval.is_empty() {
        return Err("密钥为空".into());
    }

    let dial = dial_options(conn.tls_ca.clone(), conn.tls_skip_verify);
    let info = DeviceInfo::local();
    let cancel = CancellationToken::new();
    let role_slot: Arc<Mutex<Option<DeviceRole>>> = Arc::new(Mutex::new(None));
    let err_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let server_key_slot: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let sender_status: Arc<SenderStatus> = Arc::new(SenderStatus::default());

    let rx_slot: Arc<tokio::sync::Mutex<Option<Receiver>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    let (role_slot2, err_slot2, sender2, cancel2, rx_slot2, server_key_slot2) = (
        role_slot.clone(),
        err_slot.clone(),
        sender_status.clone(),
        cancel.clone(),
        rx_slot.clone(),
        server_key_slot.clone(),
    );
    let server2 = server.clone();
    let keyval2 = keyval.clone();
    let info2 = info.clone();
    let dial2 = dial.clone();

    tauri::async_runtime::spawn(async move {
        let (role, server_key_id) =
            match wait_for_approval(&server2, &keyval2, &info2, &dial2, &cancel2).await {
                Ok(r) => r,
                Err(e) => {
                    *err_slot2.lock().unwrap() = Some(format!("{e:#}"));
                    return;
                }
            };
        if cancel2.is_cancelled() {
            return;
        }
        if !server_key_id.is_empty() {
            *server_key_slot2.lock().unwrap() = Some(server_key_id);
        }
        *role_slot2.lock().unwrap() = Some(role);
        match role {
            DeviceRole::Client => {
                let cfg = ClientConfig {
                    server: server2.clone(),
                    key: keyval2.clone(),
                    dial: dial2.clone(),
                    machine_id: info2.machine_id.clone(),
                    status: Some(sender2.clone()),
                };
                if let Err(e) = run_client(cfg, cancel2.clone()).await {
                    *err_slot2.lock().unwrap() = Some(format!("{e:#}"));
                }
            }
            DeviceRole::Receiver => {
                let rx = Receiver::new(ReceiverConfig {
                    server: server2.clone(),
                    token: keyval2.clone(),
                    ui_listen: None,
                    dial: dial2.clone(),
                    initial_maps: Vec::new(),
                    machine_id: info2.machine_id.clone(),
                });
                *rx_slot2.lock().await = Some(rx.clone());
                if let Err(e) = rx.run(cancel2.clone()).await {
                    *err_slot2.lock().unwrap() = Some(format!("{e:#}"));
                }
            }
        }
    });

    let session = Session {
        cancel,
        receiver: rx_slot,
        sender_status: Some(sender_status),
        role: role_slot,
        server_key_id: server_key_slot,
        last_error: err_slot,
    };
    state.sessions.lock().unwrap().insert(sk, session);
    Ok(())
}

fn stop_key(state: &AppState, conn_id: &str, key_id: &str) {
    let sk = session_key(conn_id, key_id);
    if let Some(s) = state.sessions.lock().unwrap().remove(&sk) {
        s.cancel.cancel();
    }
}

#[tauri::command]
fn start_key(state: State<'_, AppState>, conn_id: String, key_id: String) -> Result<(), String> {
    let cfg = state.config.lock().unwrap().clone();
    let conn = cfg
        .connections
        .iter()
        .find(|c| c.id == conn_id)
        .ok_or_else(|| "连接不存在".to_string())?;
    let key = conn
        .keys
        .iter()
        .find(|k| k.id == key_id)
        .ok_or_else(|| "密钥不存在".to_string())?;
    // Refuse to submit a key that the server does not know (or has disabled):
    // one quick device registration tells us before we start a session.
    let server = conn.server.trim().to_string();
    let keyval = key.key.trim().to_string();
    if server.is_empty() {
        return Err("服务端地址为空".into());
    }
    if keyval.is_empty() {
        return Err("密钥为空".into());
    }
    let dial = dial_options(conn.tls_ca.clone(), conn.tls_skip_verify);
    let info = DeviceInfo::local();
    let check = tauri::async_runtime::block_on(async { register_once(&server, &keyval, &info, &dial).await });
    match check {
        Ok(Registration::Denied { reason, .. }) => {
            return Err(format!("服务端不存在或已停用该密钥：{reason}"));
        }
        Ok(_) => {}
        Err(e) => {
            return Err(format!("无法连接服务端校验密钥：{e:#}"));
        }
    }
    spawn_key(&state, conn, key)
}

#[tauri::command]
fn stop_key_cmd(state: State<'_, AppState>, conn_id: String, key_id: String) {
    stop_key(&state, &conn_id, &key_id);
}

#[tauri::command]
fn start_all(state: State<'_, AppState>) -> Result<(), String> {
    let cfg = state.config.lock().unwrap().clone();
    for conn in cfg.connections.iter() {
        for key in conn.keys.iter() {
            if key.enabled {
                let _ = spawn_key(&state, conn, key);
            }
        }
    }
    Ok(())
}

#[tauri::command]
fn stop_all(state: State<'_, AppState>) {
    let mut sessions = state.sessions.lock().unwrap();
    for (_, s) in sessions.iter() {
        s.cancel.cancel();
    }
    sessions.clear();
}

#[tauri::command]
async fn key_status(state: State<'_, AppState>) -> Result<Vec<KeyStatus>, String> {
    let cfg = state.config.lock().unwrap().clone();
    let sessions: Vec<(
        String,
        Option<DeviceRole>,
        Option<String>,
        Option<Arc<SenderStatus>>,
        Option<String>,
    )> = {
        let guard = state.sessions.lock().unwrap();
        guard
            .iter()
            .map(|(sk, s)| {
                (
                    sk.clone(),
                    *s.role.lock().unwrap(),
                    s.last_error.lock().unwrap().clone(),
                    s.sender_status.clone(),
                    s.server_key_id.lock().unwrap().clone(),
                )
            })
            .collect()
    };
    let mut out = Vec::new();
    for conn in cfg.connections.iter() {
        for key in conn.keys.iter() {
            let sk = session_key(&conn.id, &key.id);
            let sess = sessions.iter().find(|(k, ..)| *k == sk);
            let mut st = KeyStatus {
                conn_id: conn.id.clone(),
                key_id: key.id.clone(),
                server_key_id: None,
                key_masked: mask_key(&key.key),
                key_name: None,
                role: None,
                state: "idle".into(),
                error: None,
                services: Vec::new(),
                mappings: Vec::new(),
                streams_total: 0,
                streams_active: 0,
            };
            if let Some((_, role, err, sender, server_key_id)) = sess {
                st.error = err.clone();
                st.server_key_id = server_key_id.clone();
                if let Some(r) = role {
                    st.role = Some(r.as_str().to_string());
                    match r {
                        DeviceRole::Client => {
                            if let Some(s) = sender {
                                let snap = s.snapshot();
                                // The key name is assigned on the server; show
                                // it once the client is connected and reports
                                // its services.
                                if let Some(sv) = snap.services.first() {
                                    if !sv.key_name.is_empty() {
                                        st.key_name = Some(sv.key_name.clone());
                                    }
                                }
                                st.services = snap.services;
                                st.streams_total = snap.streams_total;
                                st.streams_active = snap.streams_active;
                                st.state = if snap.connected { "online".into() } else { "connecting".into() };
                            }
                        }
                        DeviceRole::Receiver => {
                            // receiver services (with key names) are fetched
                            // separately; fill the name from them if present.
                            st.state = "online".into();
                        }
                    }
                } else if st.error.is_some() {
                    st.state = "error".into();
                } else {
                    st.state = "pending".into();
                }
            }
            out.push(st);
        }
    }
    // Drop statuses for keys that were removed from the config so the UI does
    // not keep showing (and counting) deleted keys.
    let valid: std::collections::HashSet<String> = cfg
        .connections
        .iter()
        .flat_map(|c| c.keys.iter().map(move |k| session_key(&c.id, &k.id)))
        .collect();
    state
        .sessions
        .lock()
        .unwrap()
        .retain(|sk, _| valid.contains(sk));
    Ok(out)
}

// --- receiver commands ------------------------------------------------------

#[tauri::command]
async fn receiver_services(
    state: State<'_, AppState>,
    conn_id: String,
    key_id: String,
) -> Result<Vec<ServiceInfo>, String> {
    let sk = session_key(&conn_id, &key_id);
    let slot = {
        let guard = state.sessions.lock().unwrap();
        guard.get(&sk).map(|s| s.receiver.clone())
    };
    let Some(slot) = slot else {
        return Ok(Vec::new());
    };
    let rx = slot.lock().await.clone();
    let Some(rx) = rx else {
        return Ok(Vec::new());
    };
    rx.services_timeout(Duration::from_secs(2))
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn receiver_add_mapping(
    state: State<'_, AppState>,
    conn_id: String,
    key_id: String,
    service: String,
) -> Result<MappingInfo, String> {
    let sk = session_key(&conn_id, &key_id);
    let slot = {
        let guard = state.sessions.lock().unwrap();
        guard.get(&sk).map(|s| s.receiver.clone())
    };
    let Some(slot) = slot else {
        return Err("接收端未就绪".into());
    };
    let rx = slot.lock().await.clone();
    let Some(rx) = rx else {
        return Err("接收端未就绪".into());
    };
    let svc = service.trim().to_string();
    let cache_key = format!("{conn_id}/{key_id}/{svc}");
    let cached = state.mapping_cache.lock().unwrap().get(&cache_key).cloned();
    let mi = match cached {
        Some(addr) => match rx.add_mapping(&svc, &addr).await {
            Ok(m) => m,
            // The cached port may have been taken by something else; fall
            // back to an OS-assigned free port.
            Err(_) => rx
                .add_mapping(&svc, "127.0.0.1:0")
                .await
                .map_err(|e| format!("{e:#}"))?,
        },
        None => rx
            .add_mapping(&svc, "127.0.0.1:0")
            .await
            .map_err(|e| format!("{e:#}"))?,
    };
    {
        let mut cache = state.mapping_cache.lock().unwrap();
        cache.insert(cache_key, mi.local_addr.clone());
        save_mapping_cache(&cache);
    }
    Ok(mi)
}

#[tauri::command]
async fn receiver_remove_mapping(
    state: State<'_, AppState>,
    conn_id: String,
    key_id: String,
    id: String,
) -> Result<bool, String> {
    let sk = session_key(&conn_id, &key_id);
    let slot = {
        let guard = state.sessions.lock().unwrap();
        guard.get(&sk).map(|s| s.receiver.clone())
    };
    let Some(slot) = slot else {
        return Err("接收端未就绪".into());
    };
    let rx = slot.lock().await.clone();
    match rx {
        Some(rx) => Ok(rx.remove_mapping(&id)),
        None => Err("接收端未就绪".into()),
    }
}

#[tauri::command]
async fn receiver_mappings(
    state: State<'_, AppState>,
    conn_id: String,
    key_id: String,
) -> Result<Vec<MappingInfo>, String> {
    let sk = session_key(&conn_id, &key_id);
    let slot = {
        let guard = state.sessions.lock().unwrap();
        guard.get(&sk).map(|s| s.receiver.clone())
    };
    let Some(slot) = slot else {
        return Ok(Vec::new());
    };
    let rx = slot.lock().await.clone();
    Ok(rx.map(|r| r.mapping_list()).unwrap_or_default())
}

// --- external links ---------------------------------------------------------

/// Open an http(s) URL in the system browser. Tauri's webview does not follow
/// `<a target="_blank">` links by default, so the receiver UI calls this.
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    let url = url.trim();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("只允许打开 http/https 链接".into());
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败: {e}"))?;
    }
    Ok(())
}

// --- tray / window lifecycle -----------------------------------------------

/// Bring the main window back to the foreground (tray click / menu).
fn show_main_window(app: &AppHandle) {
    // On macOS the app is switched to an accessory (tray-only) app while
    // hidden, so restore the Dock icon before showing the window again.
    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

/// Hide the main window into the tray; background sessions keep running.
fn hide_main_window(window: &tauri::Window) {
    let _ = window.hide();
    #[cfg(target_os = "macos")]
    let _ = window
        .app_handle()
        .set_activation_policy(tauri::ActivationPolicy::Accessory);
}

/// Stop all sessions and exit the process for real ("完全退出").
fn quit_app(app: &AppHandle) {
    if let Some(state) = app.try_state::<AppState>() {
        state.quitting.store(true, Ordering::SeqCst);
        let mut sessions = state.sessions.lock().unwrap();
        for s in sessions.values() {
            s.cancel.cancel();
        }
        sessions.clear();
    }
    app.exit(0);
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let cfg = load_config();
    tauri::Builder::default()
        .manage(AppState {
            config: Mutex::new(cfg),
            mapping_cache: Mutex::new(load_mapping_cache()),
            ..Default::default()
        })
        .setup(|app| {
            let show_item = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
            let quit_item = MenuItem::with_id(app, "quit", "完全退出", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_item, &quit_item])?;

            let mut tray = TrayIconBuilder::with_id("main-tray")
                .menu(&menu)
                .tooltip("natproxy")
                // 左键恢复主窗口，右键弹出菜单；Linux 上左键菜单是系统行为。
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "show" => show_main_window(app),
                    "quit" => quit_app(app),
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        show_main_window(tray.app_handle());
                    }
                });
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            tray.build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                // 关闭窗口只隐藏到托盘后台运行；只有托盘菜单的「完全退出」
                // 才会真正结束进程（那时 quitting 已置位，放行关闭）。
                let quitting = window
                    .try_state::<AppState>()
                    .map(|s| s.quitting.load(Ordering::SeqCst))
                    .unwrap_or(false);
                if !quitting {
                    api.prevent_close();
                    hide_main_window(window);
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_config,
            save_config_cmd,
            start_key,
            stop_key_cmd,
            start_all,
            stop_all,
            key_status,
            receiver_services,
            receiver_add_mapping,
            receiver_remove_mapping,
            receiver_mappings,
            open_url,
        ])
        .build(tauri::generate_context!())
        .expect("error while building natproxy desktop")
        .run(|_app, _event| {
            // macOS：窗口隐藏后点击 Dock 图标也能恢复主窗口。
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen {
                has_visible_windows,
                ..
            } = _event
            {
                if !has_visible_windows {
                    show_main_window(_app);
                }
            }
        });
}
