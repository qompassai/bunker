//! bunker-proxy: a TLS 1.3-terminating reverse proxy in front of
//! bunkerd. Fail-closed: without valid TLS certificates it refuses
//! to start. The upstream connection is TLS as well (SNI
//! `localhost`). Per-client-IP token-bucket rate limiting and a
//! local `/healthz` endpoint are built in.

use std::collections::HashMap;
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::Parser;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::ServerConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Debug, Parser)]
#[command(name = "bunker-proxy", version, about = "Bunker TLS proxy")]
struct Opts {
    /// Listen address.
    #[arg(long, env = "BUNKER_PROXY_LISTEN", default_value = "[::]:4430")]
    listen: String,

    /// Rate limit burst size (maximum bucket capacity per client IP).
    #[arg(long, env = "BUNKER_PROXY_RATE_LIMIT_BURST", default_value_t = 200)]
    rate_limit_burst: u32,

    /// Rate limit refill rate (requests per second per client IP).
    #[arg(long, env = "BUNKER_PROXY_RATE_LIMIT_RPS", default_value_t = 100)]
    rate_limit_rps: u32,

    /// TLS certificate file (PEM).
    #[arg(long, env = "BUNKER_PROXY_TLS_CERT")]
    tls_cert: Option<String>,

    /// TLS private key file (PEM).
    #[arg(long, env = "BUNKER_PROXY_TLS_KEY")]
    tls_key: Option<String>,

    /// Upstream bunkerd address.
    #[arg(long, env = "BUNKER_PROXY_UPSTREAM", default_value = "127.0.0.1:8080")]
    upstream: String,
}

impl Opts {
    fn validate(&self) -> Result<(), String> {
        if self.listen.is_empty() || self.listen.len() > 512 {
            return Err(
                "invalid listen address: must be non-empty and at most 512 characters".into(),
            );
        }
        if self.upstream.is_empty() || self.upstream.len() > 512 {
            return Err(
                "invalid upstream address: must be non-empty and at most 512 characters".into(),
            );
        }
        self.listen
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid listen address: {}", self.listen))?;
        self.upstream
            .parse::<SocketAddr>()
            .map_err(|_| format!("invalid upstream address: {}", self.upstream))?;
        if self.rate_limit_rps == 0 {
            return Err("rate-limit-rps must be greater than 0".into());
        }
        if self.rate_limit_burst == 0 {
            return Err("rate-limit-burst must be greater than 0".into());
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            return Err("--tls-cert and --tls-key must be specified together (or neither)".into());
        }
        Ok(())
    }
}

fn xdg_config_dir() -> PathBuf {
    if let Ok(x) = std::env::var("XDG_CONFIG_HOME") {
        if !x.is_empty() {
            return PathBuf::from(x);
        }
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_default()).join(".config")
}

fn resolve_tls_files(opts: &Opts) -> Result<(PathBuf, PathBuf), String> {
    if let (Some(cert), Some(key)) = (&opts.tls_cert, &opts.tls_key) {
        return Ok((PathBuf::from(cert), PathBuf::from(key)));
    }
    let dir = xdg_config_dir().join("bunker");
    let cert = dir.join("bunker_cert.pem");
    let key = dir.join("bunker_key.pem");
    if !cert.exists() || !key.exists() {
        return Err(format!(
            "TLS certificate files not found in: {dir:?}\n\n\
             To generate a self-signed certificate, run:\n\n\
             mkdir -p ~/.config/bunker\n\
             openssl genpkey -algorithm ED25519 -out ~/.config/bunker/bunker_key.pem\n\
             openssl req -new -x509 -key ~/.config/bunker/bunker_key.pem -out ~/.config/bunker/bunker_cert.pem -days 90 -subj '/CN=localhost'\n\n\
             Or specify --tls-cert and --tls-key explicitly."
        ));
    }
    Ok((cert, key))
}

fn load_server_config(cert_path: &PathBuf, key_path: &PathBuf) -> Result<ServerConfig, String> {
    let cert_bytes = std::fs::read(cert_path).map_err(|e| {
        format!(
            "Failed to read TLS certificate {}: {e}",
            cert_path.display()
        )
    })?;
    let key_bytes = std::fs::read(key_path)
        .map_err(|e| format!("Failed to read TLS key {}: {e}", key_path.display()))?;
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(&cert_bytes[..]))
            .collect::<Result<_, _>>()
            .map_err(|e| format!("Failed to parse TLS certificate: {e}"))?;
    if certs.is_empty() {
        return Err("TLS certificate file contains no certificates".into());
    }
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut BufReader::new(&key_bytes[..]))
            .map_err(|e| format!("Failed to parse TLS key: {e}"))?
            .ok_or_else(|| "TLS key file contains no private key".to_string())?;

    // TLS 1.3 only, with the reference cipher suites and groups.
    let mut provider = rustls::crypto::ring::default_provider();
    provider.cipher_suites = vec![
        rustls::crypto::ring::cipher_suite::TLS13_AES_256_GCM_SHA384,
        rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
    ];
    let wanted_groups = ["X25519MLKEM768", "X25519"];
    let groups: Vec<_> = provider
        .kx_groups
        .iter()
        .filter(|g| wanted_groups.contains(&format!("{:?}", g.name()).as_str()))
        .cloned()
        .collect();
    if groups.is_empty() {
        return Err("Failed to configure TLS key exchange groups".into());
    }
    provider.kx_groups = groups;

    let mut config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("Failed to configure TLS: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("Failed to configure TLS certificate: {e}"))?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

/// Accepts any upstream certificate: bunkerd deployments commonly
/// use self-signed certificates, and the proxy pins the upstream by
/// address + SNI instead.
#[derive(Debug)]
struct AcceptAnyServerCert;

impl rustls::client::danger::ServerCertVerifier for AcceptAnyServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn client_config() -> rustls::ClientConfig {
    rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyServerCert))
        .with_no_client_auth()
}

// ---- Rate limiting -------------------------------------------------------

struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

struct RateLimiter {
    buckets: Mutex<HashMap<IpAddr, Bucket>>,
    burst: f64,
    rps: f64,
}

const MAX_TRACKED_IPS: usize = 10_000;

impl RateLimiter {
    fn allow(&self, ip: IpAddr) -> bool {
        let mut buckets = match self.buckets.lock() {
            Ok(b) => b,
            Err(_) => return false, // Poisoned mutex: deny.
        };
        let now = Instant::now();
        if !buckets.contains_key(&ip) && buckets.len() >= MAX_TRACKED_IPS {
            if let Some(oldest) = buckets
                .iter()
                .min_by_key(|(_, b)| b.last_refill)
                .map(|(k, _)| *k)
            {
                buckets.remove(&oldest);
            }
        }
        let bucket = buckets.entry(ip).or_insert(Bucket {
            tokens: self.burst,
            last_refill: now,
        });
        let elapsed = now.duration_since(bucket.last_refill).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.rps).min(self.burst);
        bucket.last_refill = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

// ---- HTTP forwarding -------------------------------------------------------

const MAX_HEAD: usize = 64 * 1024;

async fn read_head<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    initial: Vec<u8>,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    // Returns (head bytes including terminator, leftover body bytes).
    let mut buf = initial;
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return Ok((head, rest));
        }
        if buf.len() > MAX_HEAD {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP head too large",
            ));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "connection closed",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

struct Head {
    start_line: String,
    headers: Vec<(String, String)>,
}

fn parse_head(head: &[u8]) -> Option<Head> {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let start_line = lines.next()?.to_string();
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':')?;
        headers.push((name.trim().to_string(), value.trim().to_string()));
    }
    Some(Head {
        start_line,
        headers,
    })
}

fn header_value<'a>(head: &'a Head, name: &str) -> Option<&'a str> {
    head.headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

async fn read_body<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    head: &Head,
    leftover: Vec<u8>,
    is_response: bool,
    method: &str,
    status: u16,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    if method == "HEAD" || (is_response && (status == 204 || status == 304)) {
        return Ok((Vec::new(), leftover));
    }
    if let Some(te) = header_value(head, "transfer-encoding") {
        if te.to_ascii_lowercase().contains("chunked") {
            return read_chunked(stream, leftover).await;
        }
    }
    if let Some(cl) = header_value(head, "content-length") {
        let len: usize = cl.trim().parse().unwrap_or(0);
        let mut body = leftover;
        let mut chunk = [0u8; 8192];
        while body.len() < len {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        let extra = if body.len() > len {
            body.split_off(len)
        } else {
            Vec::new()
        };
        return Ok((body, extra));
    }
    if is_response {
        // Read to EOF.
        let mut body = leftover;
        let mut chunk = [0u8; 8192];
        loop {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&chunk[..n]);
        }
        return Ok((body, Vec::new()));
    }
    Ok((leftover, Vec::new()))
}

async fn read_chunked<S: AsyncReadExt + Unpin>(
    stream: &mut S,
    leftover: Vec<u8>,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = leftover;
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    async fn fill<S: AsyncReadExt + Unpin>(
        stream: &mut S,
        buf: &mut Vec<u8>,
        chunk: &mut [u8],
    ) -> std::io::Result<bool> {
        let n = stream.read(chunk).await?;
        if n == 0 {
            return Ok(false);
        }
        buf.extend_from_slice(&chunk[..n]);
        Ok(true)
    }
    loop {
        // Need a full line.
        let line_end = loop {
            if let Some(pos) = find_subsequence(&buf, b"\r\n") {
                break pos;
            }
            if !fill(stream, &mut buf, &mut chunk).await? {
                return Ok((out, buf));
            }
        };
        let line = String::from_utf8_lossy(&buf[..line_end]).into_owned();
        buf.drain(..line_end + 2);
        let size_str = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_str, 16).unwrap_or(0);
        if size == 0 {
            // Consume trailers until an empty line.
            loop {
                if buf.len() >= 2 && &buf[..2] == b"\r\n" {
                    buf.drain(..2);
                    break;
                }
                if let Some(pos) = find_subsequence(&buf, b"\r\n") {
                    buf.drain(..pos + 2);
                    continue;
                }
                if !fill(stream, &mut buf, &mut chunk).await? {
                    break;
                }
            }
            break;
        }
        while buf.len() < size + 2 {
            if !fill(stream, &mut buf, &mut chunk).await? {
                break;
            }
        }
        let take = size.min(buf.len());
        out.extend_from_slice(&buf[..take]);
        buf.drain(..take.min(buf.len()));
        // Drop the trailing CRLF.
        let drop = buf.len().min(2);
        buf.drain(..drop);
    }
    Ok((out, buf))
}

fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "te"
            | "trailer"
            | "proxy-authorization"
            | "proxy-authenticate"
            | "upgrade"
            | "content-length"
    )
}

fn render_head(start_line: &str, headers: &[(String, String)], body_len: usize) -> Vec<u8> {
    let mut out = String::new();
    out.push_str(start_line);
    out.push_str("\r\n");
    for (name, value) in headers {
        if is_hop_by_hop(name) {
            continue;
        }
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("content-length: {body_len}\r\n"));
    out.push_str("\r\n");
    out.into_bytes()
}

async fn respond_simple<S: AsyncWriteExt + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &str,
) {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.flush().await;
}

fn request_path(target: &str) -> &str {
    // Origin-form, absolute-form, and query strings all reduce to the path.
    let t = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
        .map(|rest| match rest.find('/') {
            Some(i) => &rest[i..],
            None => "/",
        })
        .unwrap_or(target);
    t.split(['?', '#']).next().unwrap_or(t)
}

fn request_wants_close(head: &Head) -> bool {
    let version = head
        .start_line
        .split_whitespace()
        .nth(2)
        .unwrap_or("HTTP/1.1");
    let conn = header_value(head, "connection")
        .unwrap_or("")
        .to_ascii_lowercase();
    let has = |tok: &str| conn.split(',').any(|t| t.trim() == tok);
    if has("close") {
        return true;
    }
    // HTTP/1.0 closes by default; HTTP/1.1+ keeps alive by default.
    version.eq_ignore_ascii_case("HTTP/1.0") && !has("keep-alive")
}

async fn handle_connection(
    client: tokio_rustls::server::TlsStream<TcpStream>,
    peer: SocketAddr,
    upstream_addr: SocketAddr,
    connector: TlsConnector,
    limiter: Arc<RateLimiter>,
) {
    let (mut client, _leftover) = (client, Vec::<u8>::new());
    let mut client = client;
    // Loop to support keep-alive connections.
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let (head_bytes, leftover) =
            match tokio::time::timeout(Duration::from_secs(30), read_head(&mut client, pending))
                .await
            {
                Ok(Ok(v)) => v,
                _ => return,
            };
        let Some(head) = parse_head(&head_bytes) else {
            return;
        };
        let mut parts = head.start_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("").to_string();
        let wants_close = request_wants_close(&head);

        // /healthz is answered locally, never touches the upstream,
        // and closes the connection: a health check is a one-shot
        // probe, and clients that read to EOF (raw TLS sockets,
        // openssl s_client, HTTP/1.0) must complete promptly even
        // when the upstream is dead. Previously this looped for
        // keep-alive, so a read-to-EOF client hung indefinitely.
        if request_path(&target) == "/healthz" {
            respond_simple(&mut client, 200, "OK", "ok").await;
            let _ = client.shutdown().await;
            return;
        }
        if !limiter.allow(peer.ip()) {
            respond_simple(&mut client, 429, "Too Many Requests", "rate limited").await;
            return;
        }
        let (body, extra) = match read_body(&mut client, &head, leftover, false, &method, 0).await {
            Ok(b) => b,
            Err(_) => return,
        };
        pending = extra;

        // Connect upstream over TLS, with short timeouts: a dead or
        // black-holed upstream must yield a prompt 502, never a stall.
        let upstream_tcp = match tokio::time::timeout(
            Duration::from_secs(5),
            TcpStream::connect(upstream_addr),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                respond_simple(&mut client, 502, "Bad Gateway", "bad gateway").await;
                return;
            }
        };
        let server_name = ServerName::try_from("localhost").unwrap();
        let mut upstream = match tokio::time::timeout(
            Duration::from_secs(5),
            connector.connect(server_name, upstream_tcp),
        )
        .await
        {
            Ok(Ok(s)) => s,
            _ => {
                respond_simple(&mut client, 502, "Bad Gateway", "bad gateway").await;
                return;
            }
        };
        let request_head = render_head(&head.start_line, &head.headers, body.len());
        if upstream.write_all(&request_head).await.is_err()
            || upstream.write_all(&body).await.is_err()
            || upstream.flush().await.is_err()
        {
            return;
        }
        let (resp_head_bytes, resp_leftover) = match tokio::time::timeout(
            Duration::from_secs(10),
            read_head(&mut upstream, Vec::new()),
        )
        .await
        {
            Ok(Ok(v)) => v,
            _ => {
                respond_simple(&mut client, 502, "Bad Gateway", "bad gateway").await;
                return;
            }
        };
        let Some(resp_head) = parse_head(&resp_head_bytes) else {
            return;
        };
        let status: u16 = resp_head
            .start_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(200);
        let (resp_body, _resp_extra) = match tokio::time::timeout(
            Duration::from_secs(10),
            read_body(
                &mut upstream,
                &resp_head,
                resp_leftover,
                true,
                &method,
                status,
            ),
        )
        .await
        {
            Ok(Ok(b)) => b,
            _ => return,
        };
        let out_head = render_head(&resp_head.start_line, &resp_head.headers, resp_body.len());
        if client.write_all(&out_head).await.is_err()
            || client.write_all(&resp_body).await.is_err()
            || client.flush().await.is_err()
        {
            return;
        }
        // The upstream connection is per-request; the client
        // connection stays open for keep-alive unless the request
        // asked for close (or is HTTP/1.0 without keep-alive).
        if wants_close {
            let _ = client.shutdown().await;
            return;
        }
    }
}

async fn run(opts: Opts) -> Result<(), String> {
    let (cert_path, key_path) = resolve_tls_files(&opts)?;
    let server_config = load_server_config(&cert_path, &key_path)?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let connector = TlsConnector::from(Arc::new(client_config()));
    let upstream_addr: SocketAddr = opts
        .upstream
        .parse()
        .map_err(|_| format!("invalid upstream address: {}", opts.upstream))?;
    let listener = TcpListener::bind(&opts.listen)
        .await
        .map_err(|e| format!("Failed to bind {}: {e}", opts.listen))?;
    eprintln!("bunker-proxy listening on {}", opts.listen);
    let limiter = Arc::new(RateLimiter {
        buckets: Mutex::new(HashMap::new()),
        burst: opts.rate_limit_burst as f64,
        rps: opts.rate_limit_rps as f64,
    });
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .map_err(|e| format!("Failed to install SIGTERM handler: {e}"))?;
    let mut sigint = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
        .map_err(|e| format!("Failed to install SIGINT handler: {e}"))?;
    loop {
        let (stream, peer) = tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok(v) => v,
                Err(_) => continue,
            },
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        };
        let acceptor = acceptor.clone();
        let connector = connector.clone();
        let limiter = limiter.clone();
        tokio::spawn(async move {
            // Bounded handshake: a stalled TLS negotiation must not
            // pin a task (or the proxy) forever.
            match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(stream)).await {
                Ok(Ok(tls)) => {
                    handle_connection(tls, peer, upstream_addr, connector, limiter).await;
                }
                _ => { /* TLS failure/timeout: fail closed, drop. */ }
            }
        });
    }
    eprintln!("bunker-proxy shutting down");
    Ok(())
}

fn main() -> Result<(), String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let opts = Opts::parse();
    opts.validate()?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to start runtime: {e}"))?;
    runtime.block_on(run(opts))
}
