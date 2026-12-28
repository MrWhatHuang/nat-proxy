//! Newline-delimited JSON control protocol shared with the Go server.
//!
//! This mirrors `internal/wire/wire.go` field-for-field. Keep the two in sync:
//! the server is unchanged and both ends speak exactly the same wire format.

use std::io;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::transport::BoxStream;

/// Protocol / agent version reported on `auth`.
pub const VERSION: &str = "0.1.0";

/// Maximum size of one control message line (1 MiB), same as Go's MaxMessageSize.
pub const MAX_MESSAGE_SIZE: usize = 1 << 20;

pub const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// Error text the server sends (in `auth_err`) when an administrator has
/// forced this connection offline. Clients treat it as a permanent stop and
/// must not auto-reconnect.
pub const ERR_KICKED: &str = "kicked";

/// Returns true when an auth / stream error means "kicked by administrator".
pub fn is_kicked(err: &str) -> bool {
    err.contains(ERR_KICKED)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Message {
    #[serde(rename = "type")]
    pub kind: String,

    // auth: client | receiver | data | device
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_version: Option<String>,

    // device registration (auth role=device) and device approval replies
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub machine_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub os: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assigned: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,

    // auth_ok
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,

    // auth_err / open_err / stream_err
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,

    // dial (server -> client) / open_ok (server -> receiver) / data auth
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<String>,

    // dial_result (client -> server)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ok: Option<bool>,

    // open (receiver -> server) / list (receiver -> server) / services reply
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub req: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceInfo>>,

    // ping / pong
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ts: Option<i64>,
}

impl Message {
    pub fn new(kind: &str) -> Self {
        Message {
            kind: kind.to_string(),
            ..Default::default()
        }
    }
}

/// What a receiver sees for one proxy client.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceInfo {
    pub name: String,
    pub protocol: String,
    pub online: bool,
    pub target: String,
    pub note: String,
    pub key_id: String,
    pub key_name: String,
}

/// A control connection: buffered line reader + a write half shared between tasks.
pub struct WireConn {
    reader: BufReader<ReadHalf<BoxStream>>,
    writer: Arc<Mutex<WriteHalf<BoxStream>>>,
}

impl WireConn {
    pub fn new(stream: BoxStream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            reader: BufReader::new(r),
            writer: Arc::new(Mutex::new(w)),
        }
    }

    pub fn writer(&self) -> Arc<Mutex<WriteHalf<BoxStream>>> {
        self.writer.clone()
    }

    pub async fn write_message(&self, m: &Message) -> io::Result<()> {
        write_message(&self.writer, m).await
    }

    pub async fn read_message(&mut self) -> io::Result<Message> {
        loop {
            let line = self.read_line_limited().await?;
            let line = trim_ascii(&line);
            if line.is_empty() {
                continue;
            }
            let m: Message = serde_json::from_slice(line).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("wire: invalid message: {e}"),
                )
            })?;
            return Ok(m);
        }
    }

    /// Read one '\n'-terminated line without letting the buffer grow past
    /// MAX_MESSAGE_SIZE. Mirrors Go's readLineLimited.
    async fn read_line_limited(&mut self) -> io::Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        loop {
            let (chunk, found) = {
                let avail = self.reader.fill_buf().await?;
                if avail.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "connection closed",
                    ));
                }
                match avail.iter().position(|&b| b == b'\n') {
                    Some(i) => (avail[..=i].to_vec(), true),
                    None => (avail.to_vec(), false),
                }
            };
            out.extend_from_slice(&chunk);
            self.reader.consume(chunk.len());
            if out.len() > MAX_MESSAGE_SIZE {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("wire: control message exceeds {MAX_MESSAGE_SIZE} bytes"),
                ));
            }
            if found {
                return Ok(out);
            }
        }
    }

    /// Consume the control connection and hand back its buffered reader and
    /// writer for the raw data phase (any already-buffered payload bytes must
    /// stay with the reader — exactly like Go's wire.Conn.R).
    pub fn into_parts(
        self,
    ) -> (
        BufReader<ReadHalf<BoxStream>>,
        Arc<Mutex<WriteHalf<BoxStream>>>,
    ) {
        (self.reader, self.writer)
    }
}

/// Serialise a Message as one JSON line and write it atomically.
pub async fn write_message(
    writer: &Arc<Mutex<WriteHalf<BoxStream>>>,
    m: &Message,
) -> io::Result<()> {
    let mut line = serde_json::to_vec(m)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    line.push(b'\n');

    let mut w = writer.lock().await;
    match tokio::time::timeout(WRITE_TIMEOUT, w.write_all(&line)).await {
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "wire: write timeout",
        )),
        Ok(r) => r,
    }
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let mut start = 0;
    let mut end = b.len();
    while start < end && b[start].is_ascii_whitespace() {
        start += 1;
    }
    while end > start && b[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    &b[start..end]
}

/// prefix + 8 random bytes as hex (mirrors wire.RandomID).
pub fn random_id(prefix: &str) -> String {
    use rand::RngCore;
    let mut b = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut b);
    let mut s = String::with_capacity(prefix.len() + 16);
    s.push_str(prefix);
    for x in b {
        use std::fmt::Write as _;
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// Bidirectional byte relay between a data WireConn and a local TcpStream.
///
/// Copies until both directions finish (half-close via shutdown, like Go's
/// wire.Pipe + CloseWrite), then the caller drops everything.
pub async fn pipe(wire: WireConn, local: TcpStream) -> io::Result<()> {
    let (mut reader, writer) = wire.into_parts();
    let (mut lr, mut lw) = tokio::io::split(local);

    let to_local = async {
        let r = tokio::io::copy(&mut reader, &mut lw).await;
        let _ = lw.shutdown().await;
        r
    };
    let to_remote = async {
        let mut w = writer.lock().await;
        let r = tokio::io::copy(&mut lr, &mut *w).await;
        let _ = w.shutdown().await;
        r
    };

    let (a, b) = tokio::join!(to_local, to_remote);
    a?;
    b?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_json_uses_go_field_names() {
        let m = Message {
            kind: "auth".into(),
            role: Some("client".into()),
            token: Some("npk_x".into()),
            client_version: Some(VERSION.into()),
            ..Default::default()
        };
        let s = serde_json::to_string(&m).unwrap();
        assert_eq!(
            s,
            r#"{"type":"auth","role":"client","token":"npk_x","client_version":"0.1.0"}"#
        );
        let back: Message = serde_json::from_str(&s).unwrap();
        assert_eq!(back.kind, "auth");
        assert_eq!(back.token.as_deref(), Some("npk_x"));
    }

    #[test]
    fn service_info_accepts_omitted_optional_fields() {
        let j = r#"{"type":"auth_ok","services":[{"name":"web","protocol":"http","online":true}],"server_version":"0.1.0","key_id":"k_1"}"#;
        let m: Message = serde_json::from_str(j).unwrap();
        let svcs = m.services.unwrap();
        assert_eq!(svcs.len(), 1);
        assert_eq!(svcs[0].name, "web");
        assert!(svcs[0].online);
        assert_eq!(svcs[0].target, "");
    }

    #[tokio::test]
    async fn wireconn_reads_ndjson_lines() {
        use tokio::io::AsyncWriteExt;
        let (mut a, b) = tokio::io::duplex(4096);
        let mut c = WireConn::new(Box::new(b));
        a.write_all(b"\n{\"type\":\"ping\",\"ts\":123}\n")
            .await
            .unwrap();
        let m = c.read_message().await.unwrap();
        assert_eq!(m.kind, "ping");
        assert_eq!(m.ts, Some(123));
    }

    #[test]
    fn random_id_has_prefix_and_hex_suffix() {
        let id = random_id("m_");
        assert!(id.starts_with("m_"));
        assert_eq!(id.len(), 2 + 16);
        assert!(id[2..].chars().all(|c| c.is_ascii_hexdigit()));
    }
}
