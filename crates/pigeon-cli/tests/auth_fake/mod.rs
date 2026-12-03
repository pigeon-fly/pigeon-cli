//! A fake Pigeon platform for the CLI's tests: OAuth discovery, registration, authorize (the
//! passkey step already done), the token endpoint with rotating refresh tokens, and `/mcp`.
//! Plus helpers that run the `pigeon` binary against it and play the browser.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// What the fake platform holds and has seen.
#[derive(Default)]
pub struct State {
    /// client id → (name, redirect URIs).
    pub clients: BTreeMap<String, (String, Vec<String>)>,
    /// code → (client id, redirect URI, challenge).
    pub codes: BTreeMap<String, (String, String, String)>,
    /// Live refresh token → client id.
    pub refresh: BTreeMap<String, String>,
    /// Live access tokens.
    pub access: BTreeSet<String>,
    /// Every code and token ever issued, to check none is printed.
    pub issued: Vec<String>,
    pub registrations: usize,
    pub code_exchanges: usize,
    pub refreshes: usize,
    /// Tools called, in order.
    pub calls: Vec<(String, Value)>,
    /// JSON-RPC ids seen on `/mcp`.
    pub ids: Vec<u64>,
    /// Answer this many `/mcp` calls with 401 first.
    pub fail_401: usize,
    /// Answer `/mcp` as an SSE stream.
    pub sse: bool,
    /// `oauth_revoke` fails as for a non-admin.
    pub revoke_fails: bool,
    counter: usize,
}

impl State {
    fn next(&mut self, prefix: &str) -> String {
        self.counter += 1;
        let t = format!("{prefix}{}-{}", self.counter, rand_suffix());
        self.issued.push(t.clone());
        t
    }
}

fn rand_suffix() -> String {
    use std::time::SystemTime;
    let n = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .subsec_nanos();
    format!("{n:x}")
}

pub struct Fake {
    pub base: String,
    pub state: Arc<Mutex<State>>,
    server: Arc<tiny_http::Server>,
    thread: Option<JoinHandle<()>>,
}

impl Fake {
    pub fn start() -> Self {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let base = format!("http://127.0.0.1:{port}");
        let state = Arc::new(Mutex::new(State::default()));
        let (s, b, srv) = (state.clone(), base.clone(), server.clone());
        let thread = std::thread::spawn(move || {
            for req in srv.incoming_requests() {
                handle(req, &b, &s);
            }
        });
        Fake {
            base,
            state,
            server,
            thread: Some(thread),
        }
    }

    pub fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// Stops answering: connections are refused from now on.
    pub fn stop(mut self) {
        self.server.unblock();
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.server.unblock();
    }
}

fn json_res(status: u16, v: &Value) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_string(v.to_string())
        .with_status_code(status)
        .with_header(tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap())
}

fn text_res(status: u16, t: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    tiny_http::Response::from_string(t).with_status_code(status)
}

pub fn decode(s: &str) -> String {
    let s = s.replace('+', " ");
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

pub fn form(q: &str) -> BTreeMap<String, String> {
    q.split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            (decode(k), decode(v))
        })
        .collect()
}

pub fn encode(v: &str) -> String {
    v.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(b).to_string()
            }
            b => format!("%{b:02X}"),
        })
        .collect()
}

fn oauth_error(code: &str, why: &str) -> tiny_http::Response<std::io::Cursor<Vec<u8>>> {
    json_res(400, &json!({ "error": code, "error_description": why }))
}

fn issue_pair(st: &mut State, client: &str) -> Value {
    let access = st.next("pgn_at_");
    let refresh = st.next("pgn_rt_");
    st.access.insert(access.clone());
    st.refresh.insert(refresh.clone(), client.to_string());
    json!({ "access_token": access, "token_type": "Bearer", "expires_in": 3600, "refresh_token": refresh })
}

fn handle(mut req: tiny_http::Request, base: &str, state: &Mutex<State>) {
    let mut body = String::new();
    let _ = req.as_reader().read_to_string(&mut body);
    let url = req.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let method = req.method().to_string();
    let header = |k: &'static str| {
        req.headers()
            .iter()
            .find(|h| h.field.equiv(k))
            .map(|h| h.value.to_string())
            .unwrap_or_default()
    };
    let auth = header("Authorization");
    let accept = header("Accept");
    let mut st = state.lock().unwrap();
    let res = match (method.as_str(), path) {
        ("GET", "/.well-known/oauth-authorization-server") => json_res(
            200,
            &json!({
                "issuer": base,
                "authorization_endpoint": format!("{base}/oauth/authorize"),
                "token_endpoint": format!("{base}/oauth/token"),
                "registration_endpoint": format!("{base}/oauth/register"),
                "response_types_supported": ["code"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "code_challenge_methods_supported": ["S256"],
                "token_endpoint_auth_methods_supported": ["none"],
            }),
        ),
        ("POST", "/oauth/register") => {
            let v: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
            let uris: Vec<String> = v["redirect_uris"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|u| u.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            let ok = !uris.is_empty()
                && uris
                    .iter()
                    .all(|u| u.starts_with("https://") || u.starts_with("http://127.0.0.1"));
            if ok {
                st.registrations += 1;
                let id = format!("client-{}", st.registrations);
                let name = v["client_name"]
                    .as_str()
                    .unwrap_or("MCP client")
                    .to_string();
                st.clients.insert(id.clone(), (name.clone(), uris.clone()));
                json_res(
                    201,
                    &json!({ "client_id": id, "client_name": name, "redirect_uris": uris }),
                )
            } else {
                oauth_error("invalid_redirect_uri", "bad redirect")
            }
        }
        ("GET", "/oauth/authorize") => {
            let q = form(query);
            let get = |k: &str| q.get(k).cloned().unwrap_or_default();
            let client = st.clients.get(&get("client_id")).cloned();
            match client {
                None => text_res(400, "this client is not registered"),
                Some((_, uris)) if !uris.contains(&get("redirect_uri")) => {
                    text_res(400, "this redirect is not one the client registered")
                }
                Some(_) if get("response_type") != "code" => text_res(400, "code only"),
                Some(_) if get("code_challenge_method") != "S256" => text_res(400, "S256 only"),
                Some(_) => {
                    let code = st.next("pgn_code_");
                    st.codes.insert(
                        code.clone(),
                        (get("client_id"), get("redirect_uri"), get("code_challenge")),
                    );
                    let to = format!(
                        "{}?code={}&state={}",
                        get("redirect_uri"),
                        encode(&code),
                        encode(&get("state"))
                    );
                    text_res(302, "").with_header(
                        tiny_http::Header::from_bytes("Location", to.as_bytes()).unwrap(),
                    )
                }
            }
        }
        ("POST", "/oauth/token") => {
            let f = form(&body);
            let get = |k: &str| f.get(k).cloned().unwrap_or_default();
            match get("grant_type").as_str() {
                "authorization_code" => match st.codes.remove(&get("code")) {
                    None => oauth_error("invalid_grant", "the code is used or has expired"),
                    Some((client, redirect, _))
                        if client != get("client_id") || redirect != get("redirect_uri") =>
                    {
                        oauth_error("invalid_grant", "the code was issued for another client")
                    }
                    Some((client, _, challenge)) => {
                        let verifier = get("code_verifier");
                        let ok = (43..=128).contains(&verifier.len())
                            && URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
                                == challenge;
                        if ok {
                            st.code_exchanges += 1;
                            json_res(200, &issue_pair(&mut st, &client))
                        } else {
                            oauth_error("invalid_grant", "the code verifier does not match")
                        }
                    }
                },
                "refresh_token" => {
                    let rt = get("refresh_token");
                    match st.refresh.get(&rt).cloned() {
                        Some(client) if client == get("client_id") => {
                            st.refresh.remove(&rt);
                            st.refreshes += 1;
                            json_res(200, &issue_pair(&mut st, &client))
                        }
                        _ => oauth_error(
                            "invalid_grant",
                            "the refresh token is unknown or has expired",
                        ),
                    }
                }
                other => oauth_error("unsupported_grant_type", other),
            }
        }
        ("POST", "/mcp") => {
            let token = auth.strip_prefix("Bearer ").unwrap_or("").to_string();
            assert!(accept.contains("application/json") && accept.contains("text/event-stream"));
            if st.fail_401 > 0 || !st.access.contains(&token) {
                st.fail_401 = st.fail_401.saturating_sub(1);
                text_res(401, "")
            } else {
                let m: Value = serde_json::from_str(&body).unwrap();
                st.ids.push(m["id"].as_u64().unwrap());
                let name = m["params"]["name"].as_str().unwrap_or("").to_string();
                let args = m["params"]["arguments"].clone();
                st.calls.push((name.clone(), args.clone()));
                let ok = |v: Value| {
                    let mut r = json!({
                        "content": [{ "type": "text", "text": serde_json::to_string_pretty(&v).unwrap() }],
                        "isError": false,
                    });
                    if v.is_object() {
                        r["structuredContent"] = v;
                    }
                    r
                };
                let result = match name.as_str() {
                    "users_whoami" => Some(ok(json!({
                        "user": { "name": "Pigeon CLI (box)", "kind": "service" },
                        "acting_for": { "name": "Person B", "kind": "standard" },
                    }))),
                    "instances_list" => Some(ok(json!([
                        { "id": "home-a", "title": "Home" },
                        { "id": "tenant-a", "title": "Tenant" },
                    ]))),
                    "oauth_revoke" if st.revoke_fails => Some(json!({
                        "content": [{ "type": "text", "text": "only an admin can disconnect an app" }],
                        "isError": true,
                    })),
                    "oauth_revoke" => {
                        let id = args["client_id"].as_str().unwrap_or("").to_string();
                        st.clients.remove(&id);
                        st.refresh.retain(|_, c| *c != id);
                        Some(ok(json!({ "removed": id })))
                    }
                    _ => None,
                };
                let answer = match result {
                    Some(r) => json!({ "jsonrpc": "2.0", "id": m["id"], "result": r }),
                    None => json!({ "jsonrpc": "2.0", "id": m["id"],
                        "error": { "code": -32602, "message": format!("unknown tool `{name}`") } }),
                };
                if st.sse {
                    tiny_http::Response::from_string(format!("event: message\ndata: {answer}\n\n"))
                        .with_header(
                            tiny_http::Header::from_bytes("Content-Type", "text/event-stream")
                                .unwrap(),
                        )
                } else {
                    json_res(200, &answer)
                }
            }
        }
        _ => text_res(404, "not found"),
    };
    drop(st);
    let _ = req.respond(res);
}

/// An HTTP agent for loopback calls from the test (no proxy, no redirects).
pub fn http() -> ureq::Agent {
    ureq::Agent::config_builder()
        .proxy(None)
        .max_redirects(0)
        .http_status_as_error(false)
        .timeout_global(Some(Duration::from_secs(10)))
        .build()
        .into()
}

/// GETs `url`: (status, body, Location).
pub fn get(url: &str) -> (u16, String, Option<String>) {
    let mut res = http().get(url).call().unwrap();
    let location = res
        .headers()
        .get("location")
        .map(|v| v.to_str().unwrap().to_string());
    let status = res.status().as_u16();
    let body = res.body_mut().read_to_string().unwrap_or_default();
    (status, body, location)
}

/// The person allowing the sign-in in the browser: answers where the platform sends the
/// browser back to (the loopback callback with code and state).
pub fn allow(authorize_url: &str) -> String {
    let (status, body, location) = get(authorize_url);
    assert_eq!(status, 302, "authorize answered {status}: {body}");
    location.unwrap()
}

/// A query field of `url`.
pub fn param(url: &str, key: &str) -> String {
    form(url.split_once('?').unwrap().1)
        .get(key)
        .cloned()
        .unwrap_or_default()
}

/// A temporary home for the CLI's config and secrets.
pub struct Home {
    pub dir: tempfile::TempDir,
}

impl Home {
    pub fn new() -> Self {
        Home {
            dir: tempfile::tempdir().unwrap(),
        }
    }

    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    pub fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_pigeon"));
        c.args(args)
            .env("PIGEON_CONFIG_DIR", self.path())
            .env("PIGEON_SECRETS", "file")
            .stdin(Stdio::null());
        for v in [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            c.env_remove(v);
        }
        c
    }

    /// Runs `pigeon args…` to the end.
    pub fn run(&self, args: &[&str]) -> Run {
        let out = self.command(args).output().unwrap();
        Run {
            status: out.status,
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }

    /// Runs `pigeon space authorize --no-browser --host <fake> extra…`, and when it prints the
    /// sign-in URL, hands it to `browser`.
    pub fn authorize(&self, fake: &Fake, extra: &[&str], browser: impl FnOnce(&str)) -> Run {
        let mut args = vec!["space", "authorize", "--no-browser", "--host", &fake.base];
        args.extend_from_slice(extra);
        let mut child = self
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = child.stdout.take().unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let err_thread = std::thread::spawn(move || {
            let mut s = String::new();
            let _ = stderr.read_to_string(&mut s);
            s
        });
        let (tx, rx) = mpsc::channel();
        let out_thread = std::thread::spawn(move || {
            let mut all = String::new();
            for line in BufReader::new(stdout).lines() {
                let line = line.unwrap();
                all.push_str(&line);
                all.push('\n');
                if line.contains("/oauth/authorize?") {
                    let _ = tx.send(line.trim().to_string());
                }
            }
            all
        });
        let mut browser = Some(browser);
        if let Ok(url) = rx.recv_timeout(Duration::from_secs(20)) {
            (browser.take().unwrap())(&url);
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        let status = loop {
            if let Some(s) = child.try_wait().unwrap() {
                break s;
            }
            if Instant::now() > deadline {
                let _ = child.kill();
                panic!("pigeon space authorize did not finish");
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        Run {
            status,
            stdout: out_thread.join().unwrap(),
            stderr: err_thread.join().unwrap(),
        }
    }

    /// Signs in, allowing it, and checks it worked.
    pub fn sign_in(&self, fake: &Fake, extra: &[&str]) -> Run {
        let run = self.authorize(fake, extra, |url| {
            let back = allow(url);
            let (status, body, _) = get(&back);
            assert_eq!(status, 200, "{body}");
        });
        assert!(run.status.success(), "{run:?}");
        run
    }

    pub fn config(&self) -> toml::Value {
        let text = std::fs::read_to_string(self.path().join("config.toml")).unwrap();
        toml::from_str(&text).unwrap()
    }

    pub fn secrets(&self) -> BTreeMap<String, String> {
        match std::fs::read(self.secrets_path()) {
            Ok(b) => serde_json::from_slice(&b).unwrap(),
            Err(_) => BTreeMap::new(),
        }
    }

    pub fn secrets_path(&self) -> PathBuf {
        self.path().join("secrets.json")
    }

    /// The saved refresh token for `fake`.
    pub fn refresh_token(&self, fake: &Fake) -> Option<String> {
        self.secrets()
            .get(&format!("oauth-refresh:{}", fake.base))
            .cloned()
    }
}

#[derive(Debug)]
pub struct Run {
    pub status: ExitStatus,
    pub stdout: String,
    pub stderr: String,
}

impl Run {
    /// Checks that no code or token the fake issued was printed.
    pub fn assert_no_secrets(&self, fake: &Fake) {
        for t in &fake.state().issued {
            assert!(
                !self.stdout.contains(t.as_str()),
                "printed a secret: {}",
                self.stdout
            );
            assert!(
                !self.stderr.contains(t.as_str()),
                "printed a secret: {}",
                self.stderr
            );
        }
    }
}
