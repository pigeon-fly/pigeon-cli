//! Fakes for tests: an in-memory Bridge, a Data Worker on 127.0.0.1 that checks every request
//! as the real one does, a secret store in memory, and a wizard environment made of them.
//! All data is made up.

use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::JoinHandle,
};

use anyhow::Result;
use hmac::{Hmac, Mac};
use pigeon_mail_sync::{CHUNK_BYTES, Examined, Mailbox, Mailstore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{
    email::{
        run::{Progress, Quiet},
        wire::{Endpoint, HttpUploader, Uploader},
    },
    wizard::WizardEnv,
};
use crate::{
    config::{Config, Space},
    secrets::SecretStore,
};

pub const ACCOUNT: &str = "user@example.test";
pub const KEY: &str = "test-key-0123456789abcdef0123456789abcdef";

/// One mailbox of the fake Bridge.
#[derive(Debug, Clone)]
pub struct FakeBox {
    pub name: String,
    pub special_use: Vec<String>,
    pub uid_validity: u32,
    pub uid_next: u32,
    pub messages: BTreeMap<u32, Vec<u8>>,
}

impl FakeBox {
    pub fn new(
        name: &str,
        uid_validity: u32,
        messages: impl IntoIterator<Item = (u32, Vec<u8>)>,
    ) -> Self {
        let messages: BTreeMap<u32, Vec<u8>> = messages.into_iter().collect();
        let uid_next = messages.keys().last().map_or(1, |u| u + 1);
        Self {
            name: name.into(),
            special_use: Vec::new(),
            uid_validity,
            uid_next,
            messages,
        }
    }
}

/// A made-up message of `len` bytes.
pub fn message(seed: u32, len: usize) -> Vec<u8> {
    let head = format!(
        "From: Person B <{ACCOUNT}>\r\nTo: {ACCOUNT}\r\nSubject: test {seed}\r\nMessage-ID: <{seed}@example.test>\r\n\r\n"
    );
    let mut m = head.into_bytes();
    let mut x = seed.wrapping_mul(2_654_435_761).wrapping_add(1);
    while m.len() < len {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        m.push(b'a' + (x % 26) as u8);
    }
    m.truncate(len);
    m
}

/// The fake Bridge, shared by every session it opens.
#[derive(Clone, Default)]
pub struct FakeMail {
    pub boxes: Arc<Mutex<Vec<FakeBox>>>,
    pub connects: Arc<AtomicUsize>,
    /// The next `size` calls fail as retryable, this many times.
    pub size_failures: Arc<AtomicUsize>,
}

impl FakeMail {
    pub fn new(boxes: Vec<FakeBox>) -> Self {
        Self {
            boxes: Arc::new(Mutex::new(boxes)),
            ..Self::default()
        }
    }

    pub fn connect(&self) -> pigeon_mail_sync::Result<FakeSession> {
        self.connects.fetch_add(1, Ordering::SeqCst);
        Ok(FakeSession {
            mail: self.clone(),
            examined: None,
        })
    }

    pub fn with_box(&self, name: &str, f: impl FnOnce(&mut FakeBox)) {
        let mut boxes = self.boxes.lock().unwrap();
        f(boxes.iter_mut().find(|b| b.name == name).unwrap());
    }
}

pub struct FakeSession {
    mail: FakeMail,
    examined: Option<String>,
}

impl FakeSession {
    fn current<T>(&self, f: impl FnOnce(&FakeBox) -> T) -> pigeon_mail_sync::Result<T> {
        let name = self
            .examined
            .as_ref()
            .ok_or_else(|| pigeon_mail_sync::Error::Protocol("nothing examined".into()))?;
        let boxes = self.mail.boxes.lock().unwrap();
        Ok(f(boxes.iter().find(|b| &b.name == name).unwrap()))
    }
}

impl Mailstore for FakeSession {
    fn list(&mut self) -> pigeon_mail_sync::Result<Vec<Mailbox>> {
        Ok(self
            .mail
            .boxes
            .lock()
            .unwrap()
            .iter()
            .map(|b| Mailbox {
                name: b.name.clone(),
                special_use: b.special_use.clone(),
            })
            .collect())
    }

    fn examine(&mut self, mailbox: &str) -> pigeon_mail_sync::Result<Examined> {
        let boxes = self.mail.boxes.lock().unwrap();
        let b = boxes
            .iter()
            .find(|b| b.name == mailbox)
            .ok_or_else(|| pigeon_mail_sync::Error::Protocol("no such mailbox".into()))?;
        self.examined = Some(mailbox.to_string());
        Ok(Examined {
            exists: b.messages.len() as u32,
            uid_validity: b.uid_validity,
            uid_next: b.uid_next,
        })
    }

    fn uid_search(&mut self, first: u32, last: u32) -> pigeon_mail_sync::Result<Vec<u32>> {
        self.current(|b| b.messages.range(first..=last).map(|(u, _)| *u).collect())
    }

    fn size(&mut self, uid: u32) -> pigeon_mail_sync::Result<u64> {
        if self.mail.size_failures.load(Ordering::SeqCst) > 0 {
            self.mail.size_failures.fetch_sub(1, Ordering::SeqCst);
            return Err(pigeon_mail_sync::Error::Retryable(
                "IMAP connection interrupted".into(),
            ));
        }
        self.current(|b| b.messages.get(&uid).map(|m| m.len() as u64))?
            .ok_or_else(|| {
                pigeon_mail_sync::Error::Retryable("IMAP message disappeared after listing".into())
            })
    }

    fn fetch_range(
        &mut self,
        uid: u32,
        offset: u64,
        len: u64,
    ) -> pigeon_mail_sync::Result<Vec<u8>> {
        assert!(len <= CHUNK_BYTES, "a range larger than a chunk was asked");
        self.current(|b| b.messages[&uid][offset as usize..(offset + len) as usize].to_vec())
    }

    fn logout(&mut self) {}
}

/// A scripted answer the fake Data Worker gives instead of handling a request.
#[derive(Debug, Clone)]
pub enum Fault {
    Status(u16),
    Json(Value),
    Redirect,
}

/// A message the fake Data Worker committed.
#[derive(Debug, Clone)]
pub struct Commit {
    pub source: Value,
    pub sha256: String,
    pub duplicate: bool,
    pub bytes: Vec<u8>,
}

#[derive(Default)]
struct Upload {
    received: Vec<u8>,
    duplicate: Option<bool>,
}

/// What the fake Data Worker saw.
#[derive(Default)]
pub struct WorkerState {
    uploads: HashMap<String, Upload>,
    stored: HashSet<String>,
    pub commits: Vec<Commit>,
    pub terminals: Vec<Value>,
    /// Staged requests' offsets, in order.
    pub staged_offsets: Vec<u64>,
    pub requests: usize,
    /// Requests refused for a bad digest or signature.
    pub rejected: usize,
    pub faults: VecDeque<Fault>,
}

/// A Data Worker on 127.0.0.1 that verifies the body digest and the HMAC signature and keeps
/// staged uploads as the real one does.
pub struct FakeWorker {
    pub port: u16,
    pub state: Arc<Mutex<WorkerState>>,
    server: Arc<tiny_http::Server>,
    thread: Option<JoinHandle<()>>,
}

impl Drop for FakeWorker {
    fn drop(&mut self) {
        self.server.unblock();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn header(req: &tiny_http::Request, name: &'static str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.equiv(name))
        .map(|h| h.value.as_str().to_string())
}

fn verified(req: &tiny_http::Request, body: &[u8], key: &[u8]) -> bool {
    let (Some(signature), Some(digest)) = (
        header(req, "X-Pigeon-Signature"),
        header(req, "X-Pigeon-Body-SHA256"),
    ) else {
        return false;
    };
    if header(req, "Content-Type").as_deref() != Some("application/octet-stream") {
        return false;
    }
    if hex::encode(Sha256::digest(body)) != digest {
        return false;
    }
    let mut t = None;
    let mut v1 = None;
    for part in signature.split(',') {
        match part.split_once('=') {
            Some(("t", v)) => t = v.parse::<i64>().ok(),
            Some(("v1", v)) => v1 = hex::decode(v).ok(),
            _ => {}
        }
    }
    let (Some(t), Some(v1)) = (t, v1) else {
        return false;
    };
    if (super::email::wire::epoch_ms() - t).abs() > 60_000 {
        return false;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(format!("POST\n{}\n{t}\n{digest}", req.url()).as_bytes());
    mac.verify_slice(&v1).is_ok()
}

fn answer(code: u16, value: Value) -> (u16, String) {
    (code, value.to_string())
}

fn staged(state: &mut WorkerState, body: &[u8]) -> (u16, String) {
    let bad = || answer(400, json!({"error": "invalid staged historical message"}));
    let Some(len) = body
        .get(..4)
        .map(|b| u32::from_be_bytes(b.try_into().unwrap()) as usize)
    else {
        return bad();
    };
    if len > 8192 || body.len() < 4 + len {
        return bad();
    }
    let Ok(text) = std::str::from_utf8(&body[4..4 + len]) else {
        return bad();
    };
    // The metadata is compact ASCII JSON with its fields in the Python's order.
    if !text.is_ascii() || !text.starts_with(r#"{"source":{"kind":"imap","server":"#) {
        return bad();
    }
    let Ok(meta) = serde_json::from_str::<Value>(text) else {
        return bad();
    };
    let raw = &body[4 + len..];
    let Ok(source @ pigeon_email::Source::Imap { .. }) =
        serde_json::from_value::<pigeon_email::Source>(meta["source"].clone())
    else {
        return bad();
    };
    let (Some(size), Some(offset), Some(sha)) = (
        meta["size"].as_u64(),
        meta["offset"].as_u64(),
        meta["sha256"].as_str(),
    ) else {
        return bad();
    };
    let expected = format!(
        r#"{{"source":{},"size":{size},"sha256":"{sha}","offset":{offset}}}"#,
        serde_json::to_string(&source).unwrap()
    );
    if text != expected {
        return bad();
    }
    let chunk = CHUNK_BYTES;
    if sha.len() != 64
        || size == 0
        || offset > size
        || (offset < size
            && (offset % chunk != 0 || raw.len() as u64 != (size - offset).min(chunk)))
        || (offset == size && !raw.is_empty())
    {
        return bad();
    }
    state.staged_offsets.push(offset);
    let id = format!("{}|{size}|{sha}", meta["source"]);
    let upload = state.uploads.entry(id).or_default();
    if let Some(duplicate) = upload.duplicate {
        return if offset == size {
            answer(200, json!({"id": sha, "duplicate": duplicate}))
        } else {
            answer(200, json!({"offset": size}))
        };
    }
    let have = upload.received.len() as u64;
    if offset > have {
        return answer(409, json!({"error": "staged message range is ahead"}));
    }
    if offset < size {
        if offset == have {
            upload.received.extend_from_slice(raw);
        }
        let now = upload.received.len() as u64;
        return answer(if now == size { 202 } else { 200 }, json!({"offset": now}));
    }
    if hex::encode(Sha256::digest(&upload.received)) != sha {
        return answer(400, json!({"error": "staged message digest mismatch"}));
    }
    let bytes = upload.received.clone();
    let duplicate = !state.stored.insert(sha.to_string());
    if let Some(upload) = state
        .uploads
        .get_mut(&format!("{}|{size}|{sha}", meta["source"]))
    {
        upload.duplicate = Some(duplicate);
    }
    state.commits.push(Commit {
        source: meta["source"].clone(),
        sha256: sha.into(),
        duplicate,
        bytes,
    });
    answer(200, json!({"id": sha, "duplicate": duplicate}))
}

fn terminal(state: &mut WorkerState, body: &[u8]) -> (u16, String) {
    let Ok(t) = serde_json::from_slice::<Value>(body) else {
        return answer(400, json!({"error": "invalid terminal audit"}));
    };
    let run_id = t["run_id"].as_str().unwrap_or_default().to_string();
    if run_id.len() != 32
        || !run_id.bytes().all(|b| b.is_ascii_hexdigit())
        || !t["cleanup"].is_null()
    {
        return answer(400, json!({"error": "invalid terminal audit"}));
    }
    state.terminals.push(t);
    answer(200, json!({"run_id": run_id, "audit": "stored"}))
}

impl FakeWorker {
    pub fn start() -> Self {
        let server = Arc::new(tiny_http::Server::http("127.0.0.1:0").unwrap());
        let port = server.server_addr().to_ip().unwrap().port();
        let state = Arc::new(Mutex::new(WorkerState::default()));
        let (s, st) = (server.clone(), state.clone());
        let thread = std::thread::spawn(move || {
            for mut req in s.incoming_requests() {
                let mut body = Vec::new();
                let _ = std::io::Read::read_to_end(req.as_reader(), &mut body);
                let (code, text, location) = {
                    let mut state = st.lock().unwrap();
                    state.requests += 1;
                    if *req.method() != tiny_http::Method::Post
                        || !verified(&req, &body, KEY.as_bytes())
                    {
                        state.rejected += 1;
                        (404, String::new(), None)
                    } else if let Some(fault) = state.faults.pop_front() {
                        match fault {
                            Fault::Status(c) => (c, "{}".into(), None),
                            Fault::Json(v) => (200, v.to_string(), None),
                            Fault::Redirect => (
                                302,
                                String::new(),
                                Some(format!("http://127.0.0.1:{port}{}", req.url())),
                            ),
                        }
                    } else {
                        let (c, t) = match req.url() {
                            "/data/mail-import/staged" => staged(&mut state, &body),
                            "/data/mail-import/terminal" => terminal(&mut state, &body),
                            _ => (404, String::new()),
                        };
                        (c, t, None)
                    }
                };
                let mut response = tiny_http::Response::from_string(text)
                    .with_status_code(code)
                    .with_header(
                        "Content-Type: application/json"
                            .parse::<tiny_http::Header>()
                            .unwrap(),
                    );
                if let Some(l) = location {
                    response.add_header(
                        format!("Location: {l}")
                            .parse::<tiny_http::Header>()
                            .unwrap(),
                    );
                }
                let _ = req.respond(response);
            }
        });
        Self {
            port,
            state,
            server,
            thread: Some(thread),
        }
    }

    pub fn uploader(&self) -> HttpUploader {
        HttpUploader::new(&Endpoint::loopback_for_tests(self.port), KEY)
    }

    pub fn fault(&self, fault: Fault) {
        self.state.lock().unwrap().faults.push_back(fault);
    }
}

/// Secrets in memory.
#[derive(Default)]
pub struct MemStore(pub RefCell<BTreeMap<String, String>>);

impl SecretStore for MemStore {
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

pub const FINGERPRINT: &str = "7F:2A:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:C4:01";
pub const CERT_PATH: &str = "/certs/cert.pem";

/// The wizard's world, faked.
pub struct FakeEnv {
    pub config: Config,
    pub saved_configs: usize,
    pub secrets: MemStore,
    pub vars: HashMap<String, String>,
    /// `None`: not signed in.
    pub email_status: Option<Value>,
    pub bridge_open: bool,
    pub files: HashMap<PathBuf, Vec<u8>>,
    pub mail: FakeMail,
    pub password: String,
    pub worker_port: u16,
    pub dir: PathBuf,
    pub cancel: Arc<AtomicBool>,
}

impl FakeEnv {
    pub fn new(mail: FakeMail, worker: &FakeWorker, dir: &Path) -> Self {
        let mut files = HashMap::new();
        files.insert(
            PathBuf::from(CERT_PATH),
            b"-----BEGIN CERTIFICATE-----\nfake\n-----END CERTIFICATE-----\n".to_vec(),
        );
        Self {
            config: Config {
                default_space: Some("home-a".into()),
                platforms: Vec::new(),
                spaces: vec![
                    Space {
                        name: "tenant-a".into(),
                        host: "https://platform.example.test".into(),
                        data_origin: None,
                    },
                    Space {
                        name: "home-a".into(),
                        host: "https://platform.example.test".into(),
                        data_origin: None,
                    },
                ],
            },
            saved_configs: 0,
            secrets: MemStore::default(),
            vars: HashMap::new(),
            email_status: Some(json!({"instance": "home-a", "enabled": true})),
            bridge_open: true,
            files,
            mail,
            password: "bridge-generated-password".into(),
            worker_port: worker.port,
            dir: dir.to_path_buf(),
            cancel: Arc::new(AtomicBool::new(false)),
        }
    }
}

impl WizardEnv for FakeEnv {
    fn config(&mut self) -> Result<Config> {
        Ok(self.config.clone())
    }
    fn save_config(&mut self, config: &Config) -> Result<()> {
        self.config = config.clone();
        self.saved_configs += 1;
        Ok(())
    }
    fn secrets(&mut self) -> &dyn SecretStore {
        &self.secrets
    }
    fn secrets_name(&self) -> &'static str {
        "Keychain"
    }
    fn var(&self, name: &str) -> Option<String> {
        self.vars.get(name).cloned()
    }
    fn email_status(&mut self, _space: &Space) -> Result<Option<Value>> {
        Ok(self.email_status.clone())
    }
    fn bridge_listening(&mut self, port: u16) -> bool {
        self.bridge_open && port == 1143
    }
    fn read_file(&mut self, path: &Path) -> Result<Vec<u8>> {
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("no such file"))
    }
    fn fingerprint(&mut self, pem: &[u8]) -> Result<String> {
        anyhow::ensure!(pem.starts_with(b"-----BEGIN CERTIFICATE-----"), "not PEM");
        Ok(FINGERPRINT.into())
    }
    fn connect_bridge(
        &mut self,
        _port: u16,
        _pem: &[u8],
        account: &str,
        password: &str,
    ) -> pigeon_mail_sync::Result<Box<dyn Mailstore>> {
        if account != ACCOUNT || password != self.password {
            return Err(pigeon_mail_sync::Error::Auth);
        }
        Ok(Box::new(self.mail.connect()?))
    }
    fn uploader(&mut self, _endpoint: &Endpoint, key: &str) -> Box<dyn Uploader> {
        Box::new(HttpUploader::new(
            &Endpoint::loopback_for_tests(self.worker_port),
            key,
        ))
    }
    fn imports_dir(&mut self) -> Result<PathBuf> {
        Ok(self.dir.clone())
    }
    fn cancel_flag(&mut self) -> Arc<AtomicBool> {
        self.cancel.clone()
    }
    fn progress(&mut self, _folders: &[(String, u32)]) -> Box<dyn Progress> {
        Box::new(Quiet)
    }
}
