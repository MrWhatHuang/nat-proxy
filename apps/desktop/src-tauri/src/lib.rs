//! natproxy desktop (Tauri v2) backend.
//!
//! 两个角色都复用 `natproxy-core`：
//!   * 接收端：`Receiver::new` → `run`（control loop）→ `services` / `add_mapping`
//!   * 发送端：`run_client(ClientConfig, cancel)`
//!
//! 前端是 `apps/desktop/web/index.html`，通过 Tauri 的 `invoke` 调这些 command。

use std::sync::Mutex;
use std::time::Duration;

use natproxy_core::client::{run_client, ClientConfig};
use natproxy_core::receiver::{MappingInfo, Receiver, ReceiverConfig};
use natproxy_core::transport::DialOptions;
use natproxy_core::wire::ServiceInfo;
use serde::Serialize;
use tauri::State;
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub struct AppState {
    receiver: Mutex<Option<ReceiverSession>>,
    client: Mutex<Option<ClientSession>>,
}

struct ReceiverSession {
    rx: Receiver,
    cancel: CancellationToken,
}

struct ClientSession {
    cancel: CancellationToken,
    server: String,
    key: String,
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

#[derive(Serialize)]
struct ReceiverState {
    has_session: bool,
    connected: bool,
    server: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
    services: Vec<ServiceInfo>,
    mappings: Vec<MappingInfo>,
}

fn empty_receiver_state() -> ReceiverState {
    ReceiverState {
        has_session: false,
        connected: false,
        server: String::new(),
        error: None,
        services: Vec::new(),
        mappings: Vec::new(),
    }
}

// --- receiver commands ------------------------------------------------------

#[tauri::command]
async fn receiver_connect(
    state: State<'_, AppState>,
    server: String,
    token: String,
    tls_ca: Option<String>,
    tls_skip_verify: bool,
) -> Result<(), String> {
    let server = server.trim().to_string();
    let token = token.trim().to_string();
    if server.is_empty() {
        return Err("server 不能为空".into());
    }
    if token.is_empty() {
        return Err("token 不能为空（是 receiver token，不是 admin token）".into());
    }

    if let Some(old) = state.receiver.lock().unwrap().take() {
        old.cancel.cancel();
    }

    let rx = Receiver::new(ReceiverConfig {
        server: server.clone(),
        token,
        ui_listen: None,
        dial: dial_options(tls_ca, tls_skip_verify),
        initial_maps: Vec::new(),
    });
    let cancel = CancellationToken::new();
    let task_rx = rx.clone();
    let task_cancel = cancel.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = task_rx.run(task_cancel).await {
            eprintln!("[receiver] {e:#}");
        }
    });

    if rx.wait_connected(Duration::from_secs(5)).await {
        *state.receiver.lock().unwrap() = Some(ReceiverSession { rx, cancel });
        Ok(())
    } else {
        cancel.cancel();
        Err("连接服务端失败：请检查 server、receiver token 与 CA 证书".into())
    }
}

#[tauri::command]
fn receiver_disconnect(state: State<'_, AppState>) -> bool {
    match state.receiver.lock().unwrap().take() {
        Some(s) => {
            s.cancel.cancel();
            true
        }
        None => false,
    }
}

#[tauri::command]
async fn receiver_status(state: State<'_, AppState>) -> Result<ReceiverState, String> {
    let rx = state
        .receiver
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| s.rx.clone());
    let Some(rx) = rx else {
        return Ok(empty_receiver_state());
    };

    let connected = rx.is_connected();
    let (services, error) = match rx.services_timeout(Duration::from_secs(2)).await {
        Ok(s) => (s, None),
        Err(e) => (Vec::new(), Some(format!("{e:#}"))),
    };
    Ok(ReceiverState {
        has_session: true,
        connected,
        server: rx.cfg().server.clone(),
        error,
        services,
        mappings: rx.mapping_list(),
    })
}

#[tauri::command]
async fn receiver_add_mapping(
    state: State<'_, AppState>,
    service: String,
) -> Result<MappingInfo, String> {
    let rx = state
        .receiver
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| s.rx.clone())
        .ok_or_else(|| "接收端未连接".to_string())?;
    rx.add_mapping(service.trim(), "127.0.0.1:0")
        .await
        .map_err(|e| format!("{e:#}"))
}

#[tauri::command]
fn receiver_remove_mapping(state: State<'_, AppState>, id: String) -> Result<bool, String> {
    let rx = state
        .receiver
        .lock()
        .unwrap()
        .as_ref()
        .map(|s| s.rx.clone())
        .ok_or_else(|| "接收端未连接".to_string())?;
    Ok(rx.remove_mapping(&id))
}

// --- client (sender) commands ----------------------------------------------

#[derive(Serialize)]
struct ClientState {
    running: bool,
    server: Option<String>,
    key: Option<String>,
}

#[tauri::command]
fn client_start(
    state: State<'_, AppState>,
    server: String,
    key: String,
    tls_ca: Option<String>,
    tls_skip_verify: bool,
) -> Result<(), String> {
    let server = server.trim().to_string();
    let key = key.trim().to_string();
    if server.is_empty() {
        return Err("server 不能为空".into());
    }
    if key.is_empty() {
        return Err("key 不能为空（npk_ 开头）".into());
    }

    if let Some(old) = state.client.lock().unwrap().take() {
        old.cancel.cancel();
    }

    let cfg = ClientConfig {
        server: server.clone(),
        key: key.clone(),
        dial: dial_options(tls_ca, tls_skip_verify),
    };
    let cancel = CancellationToken::new();
    let task_cancel = cancel.clone();
    tauri::async_runtime::spawn(async move {
        if let Err(e) = run_client(cfg, task_cancel).await {
            eprintln!("[client] {e:#}");
        }
    });
    *state.client.lock().unwrap() = Some(ClientSession {
        cancel,
        server,
        key,
    });
    Ok(())
}

#[tauri::command]
fn client_stop(state: State<'_, AppState>) -> bool {
    match state.client.lock().unwrap().take() {
        Some(s) => {
            s.cancel.cancel();
            true
        }
        None => false,
    }
}

#[tauri::command]
fn client_status(state: State<'_, AppState>) -> ClientState {
    let g = state.client.lock().unwrap();
    match g.as_ref() {
        Some(s) => ClientState {
            running: true,
            server: Some(s.server.clone()),
            key: Some(s.key.clone()),
        },
        None => ClientState {
            running: false,
            server: None,
            key: None,
        },
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            receiver_connect,
            receiver_disconnect,
            receiver_status,
            receiver_add_mapping,
            receiver_remove_mapping,
            client_start,
            client_stop,
            client_status,
        ])
        .run(tauri::generate_context!())
        .expect("error while running natproxy desktop");
}
