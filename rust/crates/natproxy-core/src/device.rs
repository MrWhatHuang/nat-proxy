//! Device registration: report machine info to the server and wait for an
//! administrator to assign this client a role (sender / receiver).
//!
//! Mirrors the Go server's `handleDeviceAuth`:
//!   auth(role=device) -> device_pending | device_approved | device_denied
//! While pending the same auth message is re-sent on an interval.

use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio_util::sync::CancellationToken;

use crate::transport::{dial_server, DialOptions};
use crate::wire::{Message, WireConn, VERSION};

/// Role assigned by the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceRole {
    /// sender: proxies intranet services out to the server
    Client,
    /// receiver: maps server-side services to local ports
    Receiver,
}

impl DeviceRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            DeviceRole::Client => "client",
            DeviceRole::Receiver => "receiver",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            DeviceRole::Client => "发送端",
            DeviceRole::Receiver => "接收端",
        }
    }
    pub fn parse(s: &str) -> Option<DeviceRole> {
        match s {
            "client" => Some(DeviceRole::Client),
            "receiver" => Some(DeviceRole::Receiver),
            _ => None,
        }
    }
}

/// Outcome of one registration round-trip.
#[derive(Debug, Clone)]
pub enum Registration {
    /// Server has not decided yet; retry later.
    Pending { device_id: String },
    /// Server approved this device with the given role.
    Approved {
        device_id: String,
        role: DeviceRole,
    },
    /// Server rejected this device.
    Denied { device_id: String, reason: String },
}

/// Machine facts reported to the server.
#[derive(Debug, Clone, Default)]
pub struct DeviceInfo {
    pub machine_id: String,
    pub hostname: String,
    pub os: String,
    pub arch: String,
    pub app_version: String,
}

impl DeviceInfo {
    /// Build from the current process environment.
    pub fn local() -> Self {
        DeviceInfo {
            machine_id: local_machine_id(),
            hostname: local_hostname(),
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            app_version: VERSION.to_string(),
        }
    }
}

/// A stable, best-effort machine identifier.
pub fn local_machine_id() -> String {
    // Prefer an explicit override (useful for tests / multiple instances).
    if let Ok(v) = std::env::var("NATPROXY_MACHINE_ID") {
        let v = v.trim().to_string();
        if !v.is_empty() {
            return v;
        }
    }
    let mut parts: Vec<String> = Vec::new();
    if let Ok(h) = std::env::var("HOSTNAME") {
        parts.push(h);
    }
    if let Ok(h) = std::fs::read_to_string("/etc/hostname") {
        parts.push(h.trim().to_string());
    }
    if let Ok(id) = std::fs::read_to_string("/etc/machine-id") {
        parts.push(id.trim().to_string());
    }
    if parts.is_empty() {
        parts.push("unknown".to_string());
    }
    let joined = parts.join("|");
    // short stable hash
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in joined.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("m_{hash:016x}")
}

fn local_hostname() -> String {
    std::env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::fs::read_to_string("/etc/hostname")
                .ok()
                .map(|s| s.trim().to_string())
        })
        .unwrap_or_else(|| "unknown".to_string())
}

/// One registration attempt against `server` using `key`.
pub async fn register_once(
    server: &str,
    key: &str,
    info: &DeviceInfo,
    dial: &DialOptions,
) -> Result<Registration> {
    let stream = dial_server(server, dial)
        .await
        .with_context(|| format!("连接服务端 {server}"))?;
    let mut wc = WireConn::new(stream);
    wc.write_message(&Message {
        kind: "auth".into(),
        role: Some("device".into()),
        token: Some(key.to_string()),
        machine_id: Some(info.machine_id.clone()),
        hostname: Some(info.hostname.clone()),
        os: Some(info.os.clone()),
        arch: Some(info.arch.clone()),
        app_version: Some(info.app_version.clone()),
        client_version: Some(VERSION.into()),
        ..Default::default()
    })
    .await
    .context("发送设备上报")?;

    let resp = tokio::time::timeout(Duration::from_secs(15), wc.read_message())
        .await
        .map_err(|_| anyhow!("等待服务端响应超时"))??;
    let device_id = resp.device_id.clone().unwrap_or_default();
    match resp.kind.as_str() {
        "device_approved" => {
            let role = resp
                .assigned
                .as_deref()
                .and_then(DeviceRole::parse)
                .ok_or_else(|| anyhow!("服务端返回了未知角色"))?;
            Ok(Registration::Approved { device_id, role })
        }
        "device_pending" => Ok(Registration::Pending { device_id }),
        "device_denied" => Ok(Registration::Denied {
            device_id,
            reason: resp.error.unwrap_or_default(),
        }),
        "auth_err" => {
            // The key is unknown / disabled on the server: this is not a
            // transient error, so report it as a permanent rejection instead
            // of retrying forever.
            let reason = resp.error.unwrap_or_default();
            Ok(Registration::Denied {
                device_id,
                reason: if reason.is_empty() {
                    "服务端不存在或已停用该密钥".to_string()
                } else {
                    reason
                },
            })
        }
        other => bail!("未知响应: {other}"),
    }
}

/// Keep registering until the server approves or denies, or `cancel` fires.
pub async fn wait_for_approval(
    server: &str,
    key: &str,
    info: &DeviceInfo,
    dial: &DialOptions,
    cancel: &CancellationToken,
) -> Result<DeviceRole> {
    let mut backoff = Duration::from_secs(2);
    loop {
        if cancel.is_cancelled() {
            bail!("已取消");
        }
        let res = tokio::select! {
            _ = cancel.cancelled() => bail!("已取消"),
            r = register_once(server, key, info, dial) => r,
        };
        match res {
            Ok(Registration::Approved { role, .. }) => return Ok(role),
            Ok(Registration::Denied { reason, .. }) => {
                bail!("设备被管理员拒绝: {reason}")
            }
            Ok(Registration::Pending { .. }) => {}
            Err(e) => {
                eprintln!("[device] 上报失败: {e:#}（{backoff:?} 后重试）");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(backoff) => {}
            _ = cancel.cancelled() => bail!("已取消"),
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}
