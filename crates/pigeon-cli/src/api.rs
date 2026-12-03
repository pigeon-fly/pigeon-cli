//! The platform's API with the OAuth bearer: MCP `tools/call` on `/mcp` (stateless JSON-RPC).
//! A 401 refreshes the access token once and retries.

use anyhow::{Context, Result, bail};
use serde_json::{Value, json};

use crate::auth::{self, Metadata};
use crate::config::{Config, Platform};
use crate::secrets::{self, SecretStore};

/// The MCP protocol version the CLI speaks.
pub const PROTOCOL_VERSION: &str = "2025-06-18";

/// A signed-in client of one platform host.
pub struct Api {
    /// The platform origin.
    pub host: String,
    /// The OAuth client id this computer registered as.
    pub client_id: String,
    agent: ureq::Agent,
    meta: Metadata,
    access: String,
    store: Box<dyn SecretStore>,
    next_id: u64,
}

impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("host", &self.host)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// What to tell the person when there is no usable sign-in for `host`.
fn sign_in_hint(host: &str) -> String {
    if host == crate::config::DEFAULT_HOST {
        "run `pigeon space authorize`".to_string()
    } else {
        format!("run `pigeon space authorize --host {host}`")
    }
}

impl Api {
    /// A client for `host`, using the refresh token saved by `pigeon space authorize`.
    /// Fails with a message telling the person to run `pigeon space authorize` when there is
    /// none or it has expired. The refresh rotates the token; the new one is saved at once.
    pub fn signed_in(host: &str) -> Result<Self> {
        let host = auth::normalize_host(host)?;
        let config = Config::load()?;
        let platform = config
            .platform(&host)
            .with_context(|| {
                format!(
                    "this computer is not signed in to {host}: {}",
                    sign_in_hint(&host)
                )
            })?
            .clone();
        let store = secrets::default_store()?;
        Self::refreshed(platform, store)
    }

    /// A client for `platform`, signed in with the refresh token in `store`.
    pub fn refreshed(platform: Platform, store: Box<dyn SecretStore>) -> Result<Self> {
        let host = platform.host.clone();
        if store.get(&secrets::item::refresh_token(&host))?.is_none() {
            bail!(
                "this computer is not signed in to {host}: {}",
                sign_in_hint(&host)
            );
        }
        let agent = auth::agent(&host);
        let meta = auth::discover(&agent, &host)?;
        let mut api = Self::new(platform, agent, meta, String::new(), store);
        api.refresh()?;
        Ok(api)
    }

    /// A client with an access token already in hand (right after sign-in).
    pub fn new(
        platform: Platform,
        agent: ureq::Agent,
        meta: Metadata,
        access: String,
        store: Box<dyn SecretStore>,
    ) -> Self {
        Self {
            host: platform.host,
            client_id: platform.client_id,
            agent,
            meta,
            access,
            store,
            next_id: 1,
        }
    }

    /// Trades the saved refresh token for a new access token, and saves the rotated refresh
    /// token before anything else.
    fn refresh(&mut self) -> Result<()> {
        let name = secrets::item::refresh_token(&self.host);
        let token = self.store.get(&name)?.with_context(|| {
            format!(
                "this computer is not signed in to {}: {}",
                self.host,
                sign_in_hint(&self.host)
            )
        })?;
        let tokens = match auth::refresh(&self.agent, &self.meta, &self.client_id, &token) {
            Ok(t) => t,
            Err(e) if auth::is_invalid_grant(&e) => {
                bail!(
                    "the sign-in to {} has expired or was revoked: sign in again ({})",
                    self.host,
                    sign_in_hint(&self.host)
                )
            }
            Err(e) => return Err(e).context("refreshing the sign-in"),
        };
        self.store
            .set(&name, &tokens.refresh_token)
            .context("saving the refreshed sign-in (the old one is no longer valid)")?;
        self.access = tokens.access_token;
        Ok(())
    }

    /// Calls the MCP tool `name` with `args`; returns its `structuredContent`, or its text
    /// parsed as JSON, or its text as a JSON string. A tool error (`isError`) is an `Err` with
    /// the tool's text.
    pub fn call_tool(&mut self, name: &str, args: Value) -> Result<Value> {
        let mut refreshed = false;
        loop {
            let id = self.next_id;
            self.next_id += 1;
            let body = json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args },
            });
            let res = self
                .agent
                .post(format!("{}/mcp", self.host))
                .header("Authorization", format!("Bearer {}", self.access))
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", PROTOCOL_VERSION)
                .send_json(&body)
                .with_context(|| format!("calling `{name}` on {}", self.host))?;
            let (status, content_type, text) = auth::read(res)?;
            if status == 401 {
                if refreshed {
                    bail!(
                        "{} refused this computer's sign-in: sign in again ({})",
                        self.host,
                        sign_in_hint(&self.host)
                    );
                }
                refreshed = true;
                self.refresh()?;
                continue;
            }
            if !(200..300).contains(&status) {
                bail!(
                    "calling `{name}` failed (HTTP {status}): {}",
                    auth::snippet(&text)
                );
            }
            let message = parse_answer(&content_type, &text, id)
                .with_context(|| format!("reading the answer to `{name}`"))?;
            return tool_result(name, &message);
        }
    }
}

/// The JSON-RPC message in an answer: plain JSON, or the matching one in an SSE stream.
pub fn parse_answer(content_type: &str, body: &str, id: u64) -> Result<Value> {
    if content_type.starts_with("text/event-stream") {
        let messages = sse_data(body);
        let parsed: Vec<Value> = messages
            .iter()
            .filter_map(|d| serde_json::from_str(d).ok())
            .collect();
        return parsed
            .iter()
            .find(|m| m["id"] == json!(id))
            .or_else(|| {
                parsed
                    .iter()
                    .find(|m| m.get("result").is_some() || m.get("error").is_some())
            })
            .cloned()
            .context("the event stream holds no answer");
    }
    serde_json::from_str(body).with_context(|| format!("not JSON: {}", auth::snippet(body)))
}

/// The `data` of each event in an SSE stream (multi-line data joined with newlines).
pub fn sse_data(body: &str) -> Vec<String> {
    let mut events = Vec::new();
    let mut data: Vec<&str> = Vec::new();
    for line in body.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !data.is_empty() {
                events.push(data.join("\n"));
                data.clear();
            }
        } else if let Some(rest) = line.strip_prefix("data:") {
            data.push(rest.strip_prefix(' ').unwrap_or(rest));
        }
    }
    if !data.is_empty() {
        events.push(data.join("\n"));
    }
    events
}

/// The value of a `tools/call` answer, or the error in it.
pub fn tool_result(name: &str, message: &Value) -> Result<Value> {
    if let Some(error) = message.get("error").filter(|e| !e.is_null()) {
        let text = error["message"].as_str().unwrap_or("unknown error");
        bail!("`{name}`: {text}");
    }
    let result = message
        .get("result")
        .context("the answer has neither a result nor an error")?;
    let text = result["content"]
        .as_array()
        .and_then(|c| c.iter().find_map(|p| p["text"].as_str()))
        .unwrap_or("");
    if result["isError"].as_bool() == Some(true) {
        bail!("`{name}` failed: {text}");
    }
    if let Some(v) = result.get("structuredContent").filter(|v| !v.is_null()) {
        return Ok(v.clone());
    }
    Ok(serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string())))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::rc::Rc;
    use std::sync::{Arc, Mutex};

    use super::*;

    #[test]
    fn sse_events() {
        let body = "event: message\r\ndata: {\"a\":1}\r\n\r\n: comment\ndata:{\"b\":\ndata: 2}\n\ndata: last";
        assert_eq!(sse_data(body), vec!["{\"a\":1}", "{\"b\":\n2}", "last"]);
    }

    #[test]
    fn answers_json_or_sse() {
        let m = json!({"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"[1]"}],"isError":false}});
        assert_eq!(
            parse_answer("application/json", &m.to_string(), 3).unwrap(),
            m
        );
        let sse = format!(
            "event: message\ndata: {}\n\nevent: message\ndata: {}\n\n",
            json!({"jsonrpc":"2.0","method":"notifications/progress"}),
            m
        );
        assert_eq!(parse_answer("text/event-stream", &sse, 3).unwrap(), m);
        assert!(parse_answer("text/event-stream", "data: nope\n\n", 3).is_err());
    }

    #[test]
    fn tool_results() {
        let ok = |result: Value| json!({"jsonrpc":"2.0","id":1,"result":result});
        let structured = ok(
            json!({"content":[{"type":"text","text":"{}"}],"isError":false,"structuredContent":{"x":1}}),
        );
        assert_eq!(tool_result("t", &structured).unwrap(), json!({"x":1}));
        let list = ok(json!({"content":[{"type":"text","text":"[\"home-a\"]"}],"isError":false}));
        assert_eq!(tool_result("t", &list).unwrap(), json!(["home-a"]));
        let plain = ok(json!({"content":[{"type":"text","text":"hello"}],"isError":false}));
        assert_eq!(tool_result("t", &plain).unwrap(), json!("hello"));
        let failed =
            ok(json!({"content":[{"type":"text","text":"only an admin can"}],"isError":true}));
        assert!(
            tool_result("t", &failed)
                .unwrap_err()
                .to_string()
                .contains("only an admin can")
        );
        let rpc =
            json!({"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"unknown tool `t`"}});
        assert!(
            tool_result("t", &rpc)
                .unwrap_err()
                .to_string()
                .contains("unknown tool")
        );
    }

    /// Secrets in memory, shared with the test.
    #[derive(Clone, Default)]
    struct Memory(Rc<RefCell<BTreeMap<String, String>>>);

    impl SecretStore for Memory {
        fn get(&self, name: &str) -> Result<Option<String>> {
            Ok(self.0.borrow().get(name).cloned())
        }
        fn set(&self, name: &str, value: &str) -> Result<()> {
            self.0.borrow_mut().insert(name.into(), value.into());
            Ok(())
        }
        fn delete(&self, name: &str) -> Result<()> {
            self.0.borrow_mut().remove(name);
            Ok(())
        }
    }

    #[derive(Default)]
    struct Seen {
        bearers: Vec<String>,
        ids: Vec<u64>,
        refreshes: Vec<String>,
    }

    /// A platform whose first `/mcp` call answers 401; refresh issues `rt-N`/`at-N`.
    fn platform(sse: bool) -> (String, Arc<Mutex<Seen>>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let base = format!(
            "http://127.0.0.1:{}",
            server.server_addr().to_ip().unwrap().port()
        );
        let seen = Arc::new(Mutex::new(Seen::default()));
        let s = seen.clone();
        let b = base.clone();
        std::thread::spawn(move || {
            let mut n = 0;
            for mut req in server.incoming_requests() {
                let mut body = String::new();
                req.as_reader().read_to_string(&mut body).unwrap();
                let url = req.url().to_string();
                let header = |k: &'static str| {
                    req.headers()
                        .iter()
                        .find(|h| h.field.equiv(k))
                        .map(|h| h.value.to_string())
                        .unwrap_or_default()
                };
                let json_type =
                    tiny_http::Header::from_bytes("Content-Type", "application/json").unwrap();
                let res = match url.as_str() {
                    "/.well-known/oauth-authorization-server" => tiny_http::Response::from_string(
                        json!({
                            "authorization_endpoint": format!("{b}/oauth/authorize"),
                            "token_endpoint": format!("{b}/oauth/token"),
                            "registration_endpoint": format!("{b}/oauth/register"),
                            "code_challenge_methods_supported": ["S256"],
                        })
                        .to_string(),
                    )
                    .with_header(json_type),
                    "/oauth/token" => {
                        let f = auth::parse_query(&body);
                        let rt = auth::query_get(&f, "refresh_token")
                            .unwrap_or("")
                            .to_string();
                        s.lock().unwrap().refreshes.push(rt.clone());
                        if rt == "revoked" {
                            tiny_http::Response::from_string(
                                json!({"error":"invalid_grant","error_description":"the refresh token is unknown or has expired"}).to_string(),
                            )
                            .with_status_code(400)
                            .with_header(json_type)
                        } else {
                            n += 1;
                            tiny_http::Response::from_string(
                                json!({"access_token": format!("at-{n}"), "token_type":"Bearer","expires_in":3600,"refresh_token": format!("rt-{n}")}).to_string(),
                            )
                            .with_header(json_type)
                        }
                    }
                    "/mcp" => {
                        let m: Value = serde_json::from_str(&body).unwrap();
                        let mut seen = s.lock().unwrap();
                        seen.bearers.push(header("Authorization"));
                        seen.ids.push(m["id"].as_u64().unwrap());
                        assert_eq!(header("MCP-Protocol-Version"), PROTOCOL_VERSION);
                        assert!(header("Accept").contains("text/event-stream"));
                        if seen.bearers.len() == 1 {
                            tiny_http::Response::from_string("").with_status_code(401)
                        } else {
                            let answer = json!({"jsonrpc":"2.0","id":m["id"],"result":{
                                "content":[{"type":"text","text":"{\"acting_for\":{\"name\":\"Person B\"}}"}],
                                "isError":false,
                                "structuredContent":{"acting_for":{"name":"Person B"}}}});
                            if sse {
                                tiny_http::Response::from_string(format!(
                                    "event: message\ndata: {answer}\n\n"
                                ))
                                .with_header(
                                    tiny_http::Header::from_bytes(
                                        "Content-Type",
                                        "text/event-stream",
                                    )
                                    .unwrap(),
                                )
                            } else {
                                tiny_http::Response::from_string(answer.to_string())
                                    .with_header(json_type)
                            }
                        }
                    }
                    _ => tiny_http::Response::from_string("").with_status_code(404),
                };
                let _ = req.respond(res);
            }
        });
        (base, seen)
    }

    fn client(base: &str, store: Memory) -> Result<Api> {
        let platform = Platform {
            host: base.to_string(),
            client_id: "c1".into(),
            redirect_uris: vec![],
            client_name: None,
        };
        Api::refreshed(platform, Box::new(store))
    }

    #[test]
    fn refreshes_saves_rotation_and_retries_on_401() {
        for sse in [false, true] {
            let (base, seen) = platform(sse);
            let store = Memory::default();
            let name = secrets::item::refresh_token(&base);
            store.set(&name, "rt-0").unwrap();
            let mut api = client(&base, store.clone()).unwrap();
            assert_eq!(store.get(&name).unwrap().as_deref(), Some("rt-1"));
            let who = api.call_tool("users_whoami", json!({})).unwrap();
            assert_eq!(who["acting_for"]["name"], "Person B");
            // 401 on the first call: one refresh more, the rotated token saved, the call retried.
            assert_eq!(store.get(&name).unwrap().as_deref(), Some("rt-2"));
            let seen = seen.lock().unwrap();
            assert_eq!(seen.refreshes, vec!["rt-0", "rt-1"]);
            assert_eq!(seen.bearers, vec!["Bearer at-1", "Bearer at-2"]);
            assert_eq!(seen.ids, vec![1, 2]);
        }
    }

    #[test]
    fn expired_refresh_asks_to_sign_in_again() {
        let (base, _) = platform(false);
        let store = Memory::default();
        store
            .set(&secrets::item::refresh_token(&base), "revoked")
            .unwrap();
        let e = client(&base, store).unwrap_err().to_string();
        assert!(e.contains("sign in again"), "{e}");
        assert!(e.contains("pigeon space authorize --host"), "{e}");
    }

    #[test]
    fn no_saved_token_asks_to_authorize() {
        let (base, _) = platform(false);
        let e = client(&base, Memory::default()).unwrap_err().to_string();
        assert!(e.contains("pigeon space authorize"), "{e}");
    }
}
