//! Dial / TLS / WebSocket transport for the natproxy control protocol.
//!
//! Mirrors `internal/wire/net.go` and much of `internal/wire/ws.go`:
//!   * `host:port`  -> TCP (optionally TLS, default on like the Go client)
//!   * `https://…/tunnel` -> RFC6455 WebSocket tunnel through a reverse proxy
//!
//! TLS uses rustls. `tls_skip_verify` installs an accept-anything verifier for
//! the self-signed dev certificates (same semantics as --tls-skip-verify);
//! `tls_ca_file` adds a custom root CA (e.g. <data-dir>/tls-selfsigned.crt).

use std::fs::File;
use std::io::BufReader as StdBufReader;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{SinkExt, StreamExt};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

pub trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync> AsyncStream for T {}
pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Clone, Debug)]
pub struct DialOptions {
    pub timeout: Duration,
    pub tls: bool,
    pub tls_skip_verify: bool,
    pub tls_server_name: Option<String>,
    pub tls_ca_file: Option<String>,
}

impl Default for DialOptions {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10),
            tls: true,
            tls_skip_verify: false,
            tls_server_name: None,
            tls_ca_file: None,
        }
    }
}

/// Dial a natproxy server endpoint. `addr` is host:port, or an http(s) URL for
/// the WebSocket tunnel (e.g. https://nat.example.com/tunnel).
pub async fn dial_server(addr: &str, opts: &DialOptions) -> Result<BoxStream> {
    if addr.contains("://") {
        dial_websocket(addr, opts).await
    } else {
        dial_tcp(addr, opts).await
    }
}

pub async fn dial_tcp(addr: &str, opts: &DialOptions) -> Result<BoxStream> {
    let connect = async { TcpStream::connect(addr).await };
    let tcp = tokio::time::timeout(opts.timeout, connect)
        .await
        .map_err(|_| anyhow!("连接服务端超时"))?
        .with_context(|| format!("连接服务端 {addr}"))?;
    let _ = tcp.set_nodelay(true);
    if !opts.tls {
        return Ok(Box::new(tcp));
    }
    let host = opts
        .tls_server_name
        .clone()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| host_of_addr(addr));
    let cfg = tls_config(&host, opts)?;
    let connector = TlsConnector::from(cfg);
    let sn = server_name_for(&host);
    let tls = tokio::time::timeout(opts.timeout, connector.connect(sn, tcp))
        .await
        .map_err(|_| anyhow!("TLS 握手超时"))?
        .context("TLS 握手")?;
    Ok(Box::new(tls))
}

fn host_of_addr(addr: &str) -> String {
    let a = addr.trim();
    if let Some(rest) = a.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return rest[..end].to_string();
        }
    }
    // bare IPv6 without brackets
    if a.parse::<std::net::IpAddr>().is_ok() {
        return a.to_string();
    }
    match a.rsplit_once(':') {
        Some((h, _)) => h.to_string(),
        None => a.to_string(),
    }
}

fn server_name_for(host: &str) -> ServerName<'static> {
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return ServerName::IpAddress(ip.into());
    }
    ServerName::try_from(host.to_string())
        .unwrap_or_else(|_| ServerName::try_from("localhost").unwrap())
}

#[derive(Debug)]
struct NoVerifier;

impl ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    #[allow(deprecated)]
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[allow(deprecated)]
fn tls_config(host: &str, opts: &DialOptions) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    if let Some(path) = &opts.tls_ca_file {
        let f = File::open(path).with_context(|| format!("read tls ca: {path}"))?;
        let mut rd = StdBufReader::new(f);
        let mut any = false;
        for c in rustls_pemfile::certs(&mut rd) {
            let c = c.context("tls ca file contains invalid certificate")?;
            any = true;
            let _ = roots.add(c);
        }
        if !any {
            bail!("tls ca file contains no certificates");
        }
    } else {
        let got = rustls_native_certs::load_native_certs();
        for c in got.certs {
            let _ = roots.add(c);
        }
    }

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("rustls protocol versions")?;
    let cfg = if opts.tls_skip_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier))
            .with_no_client_auth()
    } else {
        let _ = host;
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    Ok(Arc::new(cfg))
}

/// Open the WebSocket tunnel (https://host/tunnel) and expose it as a plain
/// byte stream. Mirrors Go's DialWebSocket + wsConn.
pub async fn dial_websocket(rawurl: &str, opts: &DialOptions) -> Result<BoxStream> {
    let mut u = url::Url::parse(rawurl).context("parse url")?;
    let tls_on = match u.scheme() {
        "https" => true,
        "http" => false,
        other => bail!("websocket: unsupported scheme {other:?}"),
    };
    match u.scheme() {
        "https" => {
            let _ = u.set_scheme("wss");
        }
        "http" => {
            let _ = u.set_scheme("ws");
        }
        _ => {}
    }

    let connector = if tls_on {
        let host = opts
            .tls_server_name
            .clone()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| u.host_str().unwrap_or("").to_string());
        Some(tokio_tungstenite::Connector::Rustls(tls_config(
            &host, opts,
        )?))
    } else {
        None
    };

    let connect =
        tokio_tungstenite::connect_async_tls_with_config(u.as_str(), None, false, connector);
    let (ws, _resp) = tokio::time::timeout(opts.timeout, connect)
        .await
        .map_err(|_| anyhow!("websocket handshake timeout"))?
        .map_err(|e| anyhow!("websocket handshake: {e}"))?;

    Ok(ws_byte_stream(ws))
}

/// Adapt a WebSocketStream into an AsyncRead+AsyncWrite byte stream via a
/// duplex pipe: one task pumps WS binary frames -> duplex, the other pumps
/// duplex -> WS binary frames.
fn ws_byte_stream(
    ws: tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<TcpStream>>,
) -> BoxStream {
    let (mut sink, mut stream) = ws.split();
    let (client, server) = tokio::io::duplex(64 * 1024);
    let (mut cr, mut cw) = tokio::io::split(client);

    tokio::spawn(async move {
        while let Some(item) = stream.next().await {
            match item {
                Ok(tokio_tungstenite::tungstenite::Message::Binary(b)) => {
                    if cw.write_all(&b).await.is_err() {
                        break;
                    }
                }
                Ok(tokio_tungstenite::tungstenite::Message::Close(_)) => break,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        let _ = cw.shutdown().await;
    });

    tokio::spawn(async move {
        let mut buf = [0u8; 16 * 1024];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    if sink
                        .send(tokio_tungstenite::tungstenite::Message::Binary(
                            buf[..n].to_vec().into(),
                        ))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = sink.close().await;
    });

    Box::new(server)
}
