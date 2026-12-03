//! OAuth 2.1 for a native app (RFC 8252): discovery (RFC 8414), registration (RFC 7591) once
//! per computer, the browser sign-in with the person's passkey, a loopback callback, PKCE S256,
//! and token refresh.
//!
//! Tokens and authorization codes are never printed or logged. Only the refresh token is kept
//! (in the secret store, by the caller); access tokens stay in memory.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::{Rng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::config::Platform;

/// How long to wait for the browser to come back to the loopback callback.
pub const CALLBACK_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Timeout of each HTTP request to the platform.
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// How many loopback redirect URIs to register.
pub const REDIRECT_COUNT: usize = 4;
/// The range loopback ports are drawn from (the dynamic ports).
const PORTS: std::ops::RangeInclusive<u16> = 49152..=65535;

/// An OAuth error answer (`{error, error_description}`), so callers can tell `invalid_grant`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OAuthError {
    pub error: String,
    pub description: String,
}

impl std::fmt::Display for OAuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.description.is_empty() {
            write!(f, "{}", self.error)
        } else {
            write!(f, "{}: {}", self.error, self.description)
        }
    }
}

impl std::error::Error for OAuthError {}

/// The parts of the authorization server metadata the CLI uses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub registration_endpoint: String,
}

/// What the token endpoint answers. Its `Debug` hides the tokens.
#[derive(Clone)]
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: Option<u64>,
}

impl std::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tokens")
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

/// Whether `url` is plain HTTP to the loopback address.
fn loopback_http(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let name = if authority.starts_with('[') {
        authority
            .split(']')
            .next()
            .map(|h| format!("{h}]"))
            .unwrap_or_default()
    } else {
        authority.split(':').next().unwrap_or("").to_string()
    };
    matches!(name.as_str(), "127.0.0.1" | "localhost" | "[::1]")
}

/// Whether `url` may be talked to: HTTPS, or plain HTTP only to the loopback address.
pub fn url_allowed(url: &str) -> bool {
    url.starts_with("https://") || loopback_http(url)
}

/// `host` as an origin without a trailing slash. Plain HTTP is refused unless it is to the
/// loopback address (tests and local development).
pub fn normalize_host(host: &str) -> Result<String> {
    let host = host.trim().trim_end_matches('/');
    let rest = host
        .strip_prefix("https://")
        .or_else(|| host.strip_prefix("http://"))
        .with_context(|| {
            format!("`{host}` is not a URL: give an origin such as https://platform.pigeon.dev")
        })?;
    if rest.is_empty() || rest.contains(['/', '?', '#', '@']) {
        bail!(
            "`{host}` is not an origin: give the scheme and host only, such as https://platform.pigeon.dev"
        );
    }
    if !url_allowed(host) {
        bail!("`{host}` uses plain HTTP: only HTTPS is allowed (HTTP only to 127.0.0.1)");
    }
    Ok(host.to_string())
}

/// An HTTP agent for the platform at `host`: 30 s timeouts, no redirects followed, statuses
/// read by the caller. A loopback host never goes through a proxy.
pub fn agent(host: &str) -> ureq::Agent {
    let mut config = ureq::Agent::config_builder()
        .timeout_global(Some(HTTP_TIMEOUT))
        .max_redirects(0)
        .http_status_as_error(false)
        .user_agent(concat!("pigeon-cli/", env!("CARGO_PKG_VERSION")));
    if loopback_http(host) {
        config = config.proxy(None);
    }
    config.build().into()
}

/// The status, content type and body of a response, the body capped at 16 MiB.
pub fn read(mut res: ureq::http::Response<ureq::Body>) -> Result<(u16, String, String)> {
    let status = res.status().as_u16();
    let content_type = res
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    let body = res
        .body_mut()
        .with_config()
        .limit(16 * 1024 * 1024)
        .read_to_string()
        .context("reading the platform's answer")?;
    Ok((status, content_type, body))
}

/// The OAuth error in a failed answer, or a short description of it.
fn failure(what: &str, status: u16, body: &str) -> anyhow::Error {
    if let Ok(v) = serde_json::from_str::<Value>(body)
        && let Some(error) = v["error"].as_str()
    {
        return anyhow::Error::new(OAuthError {
            error: error.to_string(),
            description: v["error_description"].as_str().unwrap_or("").to_string(),
        })
        .context(format!("{what} failed (HTTP {status})"));
    }
    anyhow::anyhow!("{what} failed (HTTP {status}): {}", snippet(body))
}

/// The start of `body`, for an error message.
pub fn snippet(body: &str) -> String {
    let s: String = body.chars().filter(|c| !c.is_control()).take(200).collect();
    if s.is_empty() {
        "(empty answer)".into()
    } else {
        s
    }
}

/// Discovery (RFC 8414). The server must offer PKCE S256.
pub fn discover(agent: &ureq::Agent, host: &str) -> Result<Metadata> {
    let url = format!("{host}/.well-known/oauth-authorization-server");
    let res = agent
        .get(&url)
        .header("Accept", "application/json")
        .call()
        .with_context(|| format!("could not reach {host}"))?;
    let (status, _, body) = read(res)?;
    if status != 200 {
        return Err(failure("discovery", status, &body))
            .with_context(|| format!("{host} does not look like a Pigeon platform"));
    }
    parse_metadata(&body).with_context(|| format!("{host}'s authorization server metadata"))
}

/// The metadata in `body`, checked.
pub fn parse_metadata(body: &str) -> Result<Metadata> {
    let v: Value = serde_json::from_str(body).context("not JSON")?;
    let s256 = v["code_challenge_methods_supported"]
        .as_array()
        .is_some_and(|a| a.iter().any(|m| m == "S256"));
    if !s256 {
        bail!("the server does not offer PKCE S256");
    }
    let endpoint = |k: &str| -> Result<String> {
        let e = v[k].as_str().with_context(|| format!("no {k}"))?;
        if !url_allowed(e) {
            bail!("{k} `{e}` is not HTTPS");
        }
        Ok(e.to_string())
    };
    Ok(Metadata {
        authorization_endpoint: endpoint("authorization_endpoint")?,
        token_endpoint: endpoint("token_endpoint")?,
        registration_endpoint: endpoint("registration_endpoint")?,
    })
}

/// `name` made safe for a client name: no control characters, trimmed, 60 characters at most.
pub fn sanitize_name(name: &str) -> String {
    let s: String = name.chars().filter(|c| !c.is_control()).collect();
    let s: String = s.trim().chars().take(60).collect();
    let s = s.trim();
    if s.is_empty() {
        "computer".into()
    } else {
        s.to_string()
    }
}

/// This computer's name: the macOS ComputerName, else the host name.
pub fn computer_name() -> String {
    #[cfg(target_os = "macos")]
    if let Ok(out) = std::process::Command::new("scutil")
        .args(["--get", "ComputerName"])
        .output()
        && out.status.success()
    {
        return sanitize_name(&String::from_utf8_lossy(&out.stdout));
    }
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .or_else(|| {
            std::process::Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        })
        .unwrap_or_default();
    sanitize_name(&name)
}

/// The client name this computer registers as.
pub fn client_name() -> String {
    format!("Pigeon CLI ({})", computer_name())
}

/// The port of a loopback redirect URI.
pub fn port_of(uri: &str) -> Option<u16> {
    let rest = uri.strip_prefix("http://127.0.0.1:")?;
    rest.split('/').next()?.parse().ok()
}

/// The redirect URI for `port`.
pub fn redirect_uri(port: u16) -> String {
    format!("http://127.0.0.1:{port}/callback")
}

/// `count` distinct random ports from the dynamic range, preferring ones free right now.
pub fn random_ports(count: usize) -> Vec<u16> {
    let mut rng = rand::rng();
    let mut ports = Vec::with_capacity(count);
    let mut tries = 0;
    while ports.len() < count {
        let port = rng.random_range(PORTS);
        tries += 1;
        let free = tries > 200 || TcpListener::bind(("127.0.0.1", port)).is_ok();
        if free && !ports.contains(&port) {
            ports.push(port);
        }
    }
    ports
}

/// Registers this computer as a public client (RFC 7591) named `name`, with
/// [`REDIRECT_COUNT`] loopback redirect URIs on random ports.
pub fn register(agent: &ureq::Agent, meta: &Metadata, host: &str, name: &str) -> Result<Platform> {
    let uris: Vec<String> = random_ports(REDIRECT_COUNT)
        .into_iter()
        .map(redirect_uri)
        .collect();
    let res = agent
        .post(&meta.registration_endpoint)
        .header("Accept", "application/json")
        .send_json(json!({
            "client_name": name,
            "redirect_uris": uris,
            "grant_types": ["authorization_code", "refresh_token"],
            "response_types": ["code"],
            "token_endpoint_auth_method": "none",
        }))
        .context("registering this computer")?;
    let (status, _, body) = read(res)?;
    if !(200..300).contains(&status) {
        return Err(failure("registration", status, &body));
    }
    let v: Value = serde_json::from_str(&body).context("registration: the answer is not JSON")?;
    let client_id = match &v["client_id"] {
        Value::String(s) if !s.is_empty() => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => bail!("registration: the answer has no client_id"),
    };
    Ok(Platform {
        host: host.to_string(),
        client_id,
        redirect_uris: uris,
        client_name: Some(name.to_string()),
    })
}

/// base64url without padding.
pub fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// `n` random bytes, base64url.
fn random_b64(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    rand::rng().fill_bytes(&mut bytes);
    b64url(&bytes)
}

/// A PKCE pair: a 64-character verifier and its S256 challenge.
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn new() -> Self {
        let verifier = random_b64(48);
        let challenge = challenge_of(&verifier);
        Self {
            verifier,
            challenge,
        }
    }
}

/// The S256 challenge of `verifier`: base64url(SHA-256(verifier)).
pub fn challenge_of(verifier: &str) -> String {
    b64url(&Sha256::digest(verifier.as_bytes()))
}

/// A fresh `state`: 32 random bytes, base64url.
pub fn new_state() -> String {
    random_b64(32)
}

/// `value` percent-encoded for a URL query (everything but the unreserved characters).
pub fn encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(char::from(b))
            }
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// `s` percent-decoded (`+` is a space).
pub fn decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .ok()
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                match hex {
                    Some(b) => {
                        out.push(b);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The fields of a query string, decoded.
pub fn parse_query(query: &str) -> Vec<(String, String)> {
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

/// The first value of field `key`.
pub fn query_get<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

/// The URL that sends the person to sign in and allow this client.
pub fn authorize_url(
    endpoint: &str,
    client_id: &str,
    redirect_uri: &str,
    challenge: &str,
    state: &str,
) -> String {
    let sep = if endpoint.contains('?') { '&' } else { '?' };
    let fields = [
        ("response_type", "code"),
        ("client_id", client_id),
        ("redirect_uri", redirect_uri),
        ("code_challenge", challenge),
        ("code_challenge_method", "S256"),
        ("state", state),
    ];
    let query: Vec<String> = fields
        .iter()
        .map(|(k, v)| format!("{k}={}", encode(v)))
        .collect();
    format!("{endpoint}{sep}{}", query.join("&"))
}

/// Listens on `127.0.0.1` at the first of `uris` whose port is free.
pub fn bind_first_free(uris: &[String]) -> Option<(TcpListener, String)> {
    uris.iter().find_map(|uri| {
        let port = port_of(uri)?;
        TcpListener::bind(("127.0.0.1", port))
            .ok()
            .map(|l| (l, uri.clone()))
    })
}

/// Opens `url` in the person's browser. Whether the opener could be started.
pub fn open_browser(url: &str) -> bool {
    #[cfg(target_os = "macos")]
    let program = "open";
    #[cfg(not(target_os = "macos"))]
    let program = "xdg-open";
    std::process::Command::new(program)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .is_ok()
}

/// What one request to the loopback listener came to.
#[derive(Debug, PartialEq, Eq)]
enum Visit {
    /// The callback, with the code.
    Code(String),
    /// The callback, with an error from the server.
    Denied(String),
    /// Anything else; keep waiting.
    Ignored,
}

const DONE_PAGE: &str = "<!doctype html><html><head><meta charset=\"utf-8\">\
<title>Pigeon CLI</title></head><body style=\"font-family: system-ui, sans-serif; margin: 3em\">\
<p>Signed in. You can close this tab.</p></body></html>";

const FAILED_PAGE: &str = "<!doctype html><html><head><meta charset=\"utf-8\">\
<title>Pigeon CLI</title></head><body style=\"font-family: system-ui, sans-serif; margin: 3em\">\
<p>Sign-in failed. See the terminal for why. You can close this tab.</p></body></html>";

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body.as_bytes());
    let _ = stream.flush();
}

const TEXT: &str = "text/plain; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";

/// Reads one request's head (up to 16 KiB) and answers it.
fn visit(stream: &mut TcpStream, state: &str) -> Visit {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let head = String::from_utf8_lossy(&buf);
    let line = head.lines().next().unwrap_or("");
    let mut parts = line.split(' ');
    let (method, target) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    if method != "GET" || path != "/callback" {
        respond(stream, "404 Not Found", TEXT, "Not found.\n");
        return Visit::Ignored;
    }
    let fields = parse_query(query);
    if query_get(&fields, "state") != Some(state) {
        respond(
            stream,
            "400 Bad Request",
            TEXT,
            "This is not the sign-in the CLI is waiting for.\n",
        );
        return Visit::Ignored;
    }
    if let Some(error) = query_get(&fields, "error") {
        respond(stream, "200 OK", HTML, FAILED_PAGE);
        let description = query_get(&fields, "error_description").unwrap_or("");
        let why = if description.is_empty() {
            error.to_string()
        } else {
            format!("{error}: {description}")
        };
        return Visit::Denied(why.chars().filter(|c| !c.is_control()).take(300).collect());
    }
    match query_get(&fields, "code") {
        Some(code) if !code.is_empty() => {
            respond(stream, "200 OK", HTML, DONE_PAGE);
            Visit::Code(code.to_string())
        }
        _ => {
            respond(
                stream,
                "400 Bad Request",
                TEXT,
                "The callback has no code.\n",
            );
            Visit::Ignored
        }
    }
}

/// Waits on `listener` for the browser to come back with `state`, until `timeout`, and answers
/// the authorization code. Other paths get 404 and a wrong `state` 400, and waiting goes on; an
/// `error` from the server ends it. The listener is closed when this returns.
pub fn wait_for_callback(listener: TcpListener, state: &str, timeout: Duration) -> Result<String> {
    listener
        .set_nonblocking(true)
        .context("listening for the browser")?;
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((mut stream, _)) => {
                let _ = stream.set_nonblocking(false);
                match visit(&mut stream, state) {
                    Visit::Code(code) => return Ok(code),
                    Visit::Denied(why) => bail!("the sign-in was not allowed: {why}"),
                    Visit::Ignored => {}
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    bail!(
                        "timed out after {} s waiting for the browser to come back",
                        timeout.as_secs()
                    );
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e).context("listening for the browser"),
        }
    }
}

/// POSTs `form` to the token endpoint and reads the tokens.
fn token_request(agent: &ureq::Agent, endpoint: &str, form: &[(&str, &str)]) -> Result<Tokens> {
    let res = agent
        .post(endpoint)
        .header("Accept", "application/json")
        .send_form(form.iter().copied())
        .context("reaching the token endpoint")?;
    let (status, _, body) = read(res)?;
    if status != 200 {
        return Err(failure("the token request", status, &body));
    }
    let v: Value = serde_json::from_str(&body).context("the token answer is not JSON")?;
    let field = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(String::from);
    Ok(Tokens {
        access_token: field("access_token").context("the token answer has no access_token")?,
        refresh_token: field("refresh_token").context("the token answer has no refresh_token")?,
        expires_in: v["expires_in"].as_u64(),
    })
}

/// Exchanges an authorization code (with its PKCE verifier) for tokens.
pub fn exchange_code(
    agent: &ureq::Agent,
    meta: &Metadata,
    client_id: &str,
    redirect_uri: &str,
    code: &str,
    verifier: &str,
) -> Result<Tokens> {
    token_request(
        agent,
        &meta.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("client_id", client_id),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ],
    )
}

/// Trades a refresh token for new tokens. The platform rotates it: the old one is gone after
/// this, so the caller must save the new one at once. An unknown or expired one fails with an
/// [`OAuthError`] `invalid_grant`.
pub fn refresh(
    agent: &ureq::Agent,
    meta: &Metadata,
    client_id: &str,
    refresh_token: &str,
) -> Result<Tokens> {
    token_request(
        agent,
        &meta.token_endpoint,
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", refresh_token),
            ("client_id", client_id),
        ],
    )
}

/// Whether `e` is the server saying the grant (code or refresh token) is no good.
pub fn is_invalid_grant(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<OAuthError>()
            .is_some_and(|o| o.error == "invalid_grant")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_verifier_and_challenge() {
        let p = Pkce::new();
        assert_eq!(p.verifier.len(), 64);
        assert!(
            p.verifier
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        );
        assert_eq!(p.challenge, challenge_of(&p.verifier));
        // RFC 7636, appendix B.
        assert_eq!(
            challenge_of("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
        assert_ne!(Pkce::new().verifier, p.verifier);
    }

    #[test]
    fn state_is_32_random_bytes() {
        let s = new_state();
        assert_eq!(URL_SAFE_NO_PAD.decode(&s).unwrap().len(), 32);
        assert!(!s.contains('='));
        assert_ne!(new_state(), s);
    }

    #[test]
    fn encode_and_decode() {
        assert_eq!(
            encode("http://127.0.0.1:5/callback"),
            "http%3A%2F%2F127.0.0.1%3A5%2Fcallback"
        );
        assert_eq!(encode("a b+c~"), "a%20b%2Bc~");
        assert_eq!(decode("a%20b+c%2b%zz%4"), "a b c+%zz%4");
        assert_eq!(decode("%41"), "A");
        assert_eq!(decode(&encode("é & = ?")), "é & = ?");
        let q = parse_query("code=x%2By&state=s&empty&=v");
        assert_eq!(query_get(&q, "code"), Some("x+y"));
        assert_eq!(query_get(&q, "state"), Some("s"));
        assert_eq!(query_get(&q, "empty"), Some(""));
        assert_eq!(query_get(&q, "none"), None);
    }

    #[test]
    fn builds_the_authorize_url() {
        let url = authorize_url(
            "https://platform.pigeon.dev/oauth/authorize",
            "client 1",
            "http://127.0.0.1:50000/callback",
            "chal",
            "st/ate",
        );
        assert_eq!(
            url,
            "https://platform.pigeon.dev/oauth/authorize?response_type=code&client_id=client%201\
             &redirect_uri=http%3A%2F%2F127.0.0.1%3A50000%2Fcallback&code_challenge=chal\
             &code_challenge_method=S256&state=st%2Fate"
        );
        assert!(
            authorize_url("https://example.test/a?x=1", "c", "r", "h", "s")
                .starts_with("https://example.test/a?x=1&response_type")
        );
    }

    #[test]
    fn hosts() {
        assert_eq!(
            normalize_host("https://platform.pigeon.dev/").unwrap(),
            "https://platform.pigeon.dev"
        );
        assert_eq!(
            normalize_host("http://127.0.0.1:8080").unwrap(),
            "http://127.0.0.1:8080"
        );
        assert!(normalize_host("http://localhost").is_ok());
        assert!(normalize_host("http://[::1]:9").is_ok());
        assert!(normalize_host("http://example.test").is_err());
        assert!(normalize_host("http://127.0.0.1.example.test").is_err());
        assert!(normalize_host("example.test").is_err());
        assert!(normalize_host("https://example.test/path").is_err());
        assert!(normalize_host("https://user@example.test").is_err());
    }

    #[test]
    fn metadata_needs_s256() {
        let ok = r#"{"authorization_endpoint":"https://example.test/oauth/authorize",
            "token_endpoint":"https://example.test/oauth/token",
            "registration_endpoint":"https://example.test/oauth/register",
            "code_challenge_methods_supported":["S256"]}"#;
        assert_eq!(
            parse_metadata(ok).unwrap().token_endpoint,
            "https://example.test/oauth/token"
        );
        assert!(parse_metadata(&ok.replace("S256", "plain")).is_err());
        assert!(
            parse_metadata(
                &ok.replace("https://example.test/oauth/token", "http://example.test/t")
            )
            .is_err()
        );
    }

    #[test]
    fn names() {
        assert_eq!(sanitize_name(" Studio\n"), "Studio");
        assert_eq!(sanitize_name("a\u{7}b"), "ab");
        assert_eq!(sanitize_name(&"x".repeat(100)).len(), 60);
        assert_eq!(sanitize_name("\t"), "computer");
        assert!(client_name().starts_with("Pigeon CLI ("));
    }

    #[test]
    fn ports() {
        let ports = random_ports(4);
        assert_eq!(ports.len(), 4);
        assert!(ports.iter().all(|p| PORTS.contains(p)));
        let mut d = ports.clone();
        d.sort();
        d.dedup();
        assert_eq!(d.len(), 4);
        assert_eq!(port_of(&redirect_uri(50001)), Some(50001));
        assert_eq!(port_of("http://localhost:5/callback"), None);
    }

    #[test]
    fn binds_the_first_free_port() {
        let taken = TcpListener::bind("127.0.0.1:0").unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let free_port = free.local_addr().unwrap().port();
        drop(free);
        let uris = vec![redirect_uri(taken_port), redirect_uri(free_port)];
        let (_l, uri) = bind_first_free(&uris).unwrap();
        assert_eq!(uri, redirect_uri(free_port));
        assert!(bind_first_free(&[redirect_uri(taken_port)]).is_none());
    }

    /// Sends a raw GET for `target` and answers the whole response.
    fn get(port: u16, target: &str) -> String {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        write!(s, "GET {target} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    fn listen() -> (TcpListener, u16) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    }

    #[test]
    fn callback_ignores_strays_and_takes_the_code() {
        let (l, port) = listen();
        let t = std::thread::spawn(move || wait_for_callback(l, "good", Duration::from_secs(10)));
        assert!(get(port, "/favicon.ico").starts_with("HTTP/1.1 404"));
        assert!(get(port, "/callback/x?code=c&state=good").starts_with("HTTP/1.1 404"));
        assert!(get(port, "/callback?code=c&state=bad").starts_with("HTTP/1.1 400"));
        assert!(get(port, "/callback?error=access_denied&state=bad").starts_with("HTTP/1.1 400"));
        assert!(get(port, "/callback?state=good").starts_with("HTTP/1.1 400"));
        let page = get(port, "/callback?code=the%2Bcode&state=good");
        assert!(page.starts_with("HTTP/1.1 200"));
        assert!(page.contains("Signed in. You can close this tab."));
        assert_eq!(t.join().unwrap().unwrap(), "the+code");
        // It stopped listening.
        assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    }

    #[test]
    fn callback_error_fails() {
        let (l, port) = listen();
        let t = std::thread::spawn(move || wait_for_callback(l, "s", Duration::from_secs(10)));
        get(
            port,
            "/callback?error=access_denied&error_description=the+person+said+no&state=s",
        );
        let e = t.join().unwrap().unwrap_err().to_string();
        assert!(e.contains("access_denied: the person said no"), "{e}");
    }

    #[test]
    fn callback_times_out() {
        let (l, _) = listen();
        let e = wait_for_callback(l, "s", Duration::from_millis(100)).unwrap_err();
        assert!(e.to_string().contains("timed out"));
    }

    #[test]
    fn invalid_grant_is_recognised() {
        let e = failure(
            "refresh",
            400,
            r#"{"error":"invalid_grant","error_description":"gone"}"#,
        );
        assert!(is_invalid_grant(&e));
        assert!(format!("{e:#}").contains("gone"));
        assert!(!is_invalid_grant(&failure("refresh", 500, "oops")));
    }
}
