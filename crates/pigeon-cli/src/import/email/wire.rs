//! The Data Worker's staged mail-import protocol, as `src/data-worker/tools/mail-import.py`
//! speaks it: 1 MiB ranges of a message framed with its metadata, each request signed with the
//! space's mail-import key (HMAC-SHA256), and a terminal receipt at the end.

use std::time::Duration;

use hmac::{Hmac, Mac};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::run::Failure;

/// The route prefix; the cursor table's `endpoint` is the origin with it.
pub const PATH: &str = "/data/mail-import";
pub const STAGED_PATH: &str = "/data/mail-import/staged";
pub const TERMINAL_PATH: &str = "/data/mail-import/terminal";
/// The largest metadata JSON the Data Worker takes.
pub const METADATA_LIMIT: usize = 8192;
/// Bytes of an answer read before it is parsed.
const ANSWER_LIMIT: u64 = 4096;
const TIMEOUT: Duration = Duration::from_secs(90);

/// A space's Data Worker origin, checked as the Python's `target` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// `https://host[:port]`.
    origin: String,
}

impl Endpoint {
    /// An HTTPS origin: no path (but `/`), query, fragment or user info.
    pub fn parse(url: &str) -> Result<Self, String> {
        let bad = || {
            "the Data Worker address must be an HTTPS origin, such as https://data.example.test"
                .to_string()
        };
        let url = url.trim();
        let (scheme, rest) = url.split_once("://").ok_or_else(bad)?;
        if !scheme.eq_ignore_ascii_case("https") {
            return Err(bad());
        }
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (netloc, tail) = rest.split_at(end);
        if !(tail.is_empty() || tail == "/") {
            return Err(bad());
        }
        if netloc.is_empty()
            || netloc.contains('@')
            || netloc.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(bad());
        }
        let (host, port) = match netloc.strip_prefix('[') {
            Some(rest) => {
                let (host, after) = rest.split_once(']').ok_or_else(bad)?;
                match after {
                    "" => (host, None),
                    after => (host, Some(after.strip_prefix(':').ok_or_else(bad)?)),
                }
            }
            None => match netloc.split_once(':') {
                Some((host, port)) => (host, Some(port)),
                None => (netloc, None),
            },
        };
        if host.is_empty() {
            return Err(bad());
        }
        if let Some(port) = port
            && (port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().is_err())
        {
            return Err(bad());
        }
        Ok(Self {
            origin: format!("https://{netloc}"),
        })
    }

    /// A plain-HTTP origin on the loopback interface: tests only.
    #[cfg(test)]
    pub fn loopback_for_tests(port: u16) -> Self {
        Self {
            origin: format!("http://127.0.0.1:{port}"),
        }
    }

    /// The origin, as the person gave it (lower-case scheme, no trailing `/`).
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// The origin with [`PATH`]: the checkpoints' and the receipt's `endpoint`.
    pub fn endpoint(&self) -> String {
        format!("{}{PATH}", self.origin)
    }
}

/// Where a message was read: `pigeon_email::Source::Imap`, as the Python's dict.
pub fn source(
    server: &str,
    account: &str,
    mailbox: &str,
    uid_validity: u32,
    uid: u32,
) -> pigeon_email::Source {
    pigeon_email::Source::Imap {
        server: server.to_string(),
        account: account.to_string(),
        mailbox: mailbox.to_string(),
        uid_validity,
        uid,
    }
}

/// Compact JSON with every non-ASCII character escaped (`json.dumps(..., ensure_ascii=True,
/// separators=(",", ":"))`).
pub fn ascii_json(value: &impl Serialize) -> serde_json::Result<String> {
    let text = serde_json::to_string(value)?;
    if text.is_ascii() {
        return Ok(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    Ok(out)
}

/// One staged request's body: the metadata's length (4 bytes, big-endian), the metadata, then
/// `raw`.
pub fn frame(
    source: &pigeon_email::Source,
    size: u64,
    sha256: &str,
    offset: u64,
    raw: &[u8],
) -> Result<Vec<u8>, Failure> {
    #[derive(Serialize)]
    struct Metadata<'a> {
        source: &'a pigeon_email::Source,
        size: u64,
        sha256: &'a str,
        offset: u64,
    }
    let metadata = ascii_json(&Metadata {
        source,
        size,
        sha256,
        offset,
    })
    .map_err(|_| Failure::Fatal("could not encode the message metadata".into()))?;
    if metadata.len() > METADATA_LIMIT {
        return Err(Failure::Fatal(
            "IMAP message metadata exceeds the import limit".into(),
        ));
    }
    let mut body = Vec::with_capacity(4 + metadata.len() + raw.len());
    body.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
    body.extend_from_slice(metadata.as_bytes());
    body.extend_from_slice(raw);
    Ok(body)
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// `X-Pigeon-Signature`: `t=<ms>,v1=<hex HMAC-SHA256(key, "POST\n<path>\n<t>\n<digest>")>`.
pub fn signature(key: &[u8], path: &str, timestamp_ms: i64, digest: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(format!("POST\n{path}\n{timestamp_ms}\n{digest}").as_bytes());
    format!(
        "t={timestamp_ms},v1={}",
        hex::encode(mac.finalize().into_bytes())
    )
}

/// A mail-import key, checked as the Python's `signing_key` does: at least 32 bytes once
/// trimmed. The key is used as given.
pub fn check_key(key: &str) -> Result<(), String> {
    if key.trim().len() < 32 {
        return Err("the mail-import key must contain at least 32 bytes".into());
    }
    Ok(())
}

/// Milliseconds since the epoch.
pub fn epoch_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Sends a signed request to the Data Worker and answers its JSON object.
pub trait Uploader {
    fn post(&mut self, path: &str, body: &[u8]) -> Result<serde_json::Map<String, Value>, Failure>;
}

impl<U: Uploader + ?Sized> Uploader for Box<U> {
    fn post(&mut self, path: &str, body: &[u8]) -> Result<serde_json::Map<String, Value>, Failure> {
        (**self).post(path, body)
    }
}

/// [`Uploader`] over HTTPS, never following a redirect.
pub struct HttpUploader {
    agent: ureq::Agent,
    origin: String,
    key: Vec<u8>,
}

impl HttpUploader {
    pub fn new(endpoint: &Endpoint, key: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .max_redirects(0)
            .http_status_as_error(false)
            .timeout_global(Some(TIMEOUT));
        #[cfg(test)]
        let config = if endpoint.origin.starts_with("http://127.0.0.1:") {
            config.proxy(None)
        } else {
            config
        };
        Self {
            agent: config.build().new_agent(),
            origin: endpoint.origin.clone(),
            key: key.as_bytes().to_vec(),
        }
    }
}

impl Uploader for HttpUploader {
    fn post(&mut self, path: &str, body: &[u8]) -> Result<serde_json::Map<String, Value>, Failure> {
        let digest = sha256_hex(body);
        let signature = signature(&self.key, path, epoch_ms(), &digest);
        let response = self
            .agent
            .post(&format!("{}{path}", self.origin))
            .header("Content-Type", "application/octet-stream")
            .header("X-Pigeon-Body-SHA256", &digest)
            .header("X-Pigeon-Signature", &signature)
            .send(body);
        let mut response = match response {
            Ok(r) => r,
            Err(_) => {
                return Err(Failure::Retryable(
                    "Data Worker connection interrupted".into(),
                ));
            }
        };
        let code = response.status().as_u16();
        if !(200..300).contains(&code) {
            return Err(rejected(code));
        }
        let invalid = || Failure::Retryable("Data Worker returned an invalid receipt".into());
        let bytes = response
            .body_mut()
            .with_config()
            .limit(ANSWER_LIMIT)
            .read_to_vec()
            .map_err(|_| invalid())?;
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(Value::Object(map)) => Ok(map),
            _ => Err(invalid()),
        }
    }
}

/// A status that is not 2xx: 408, 425, 429 and 5xx may pass on a later try; any other
/// (a redirect included) is final.
pub fn rejected(code: u16) -> Failure {
    if matches!(code, 408 | 425 | 429) || code >= 500 {
        Failure::Retryable("Data Worker temporarily rejected the request".into())
    } else {
        Failure::Fatal(format!("Data Worker rejected the request (HTTP {code})"))
    }
}

/// Sends a spooled message in ranges until the Data Worker commits it; answers whether it was
/// a duplicate. `read` gives `len` bytes of the message from `offset`.
pub fn staged_upload(
    uploader: &mut dyn Uploader,
    source: &pigeon_email::Source,
    size: u64,
    digest: &str,
    mut read: impl FnMut(u64, u64) -> Result<Vec<u8>, Failure>,
    cancelled: &dyn Fn() -> bool,
) -> Result<bool, Failure> {
    let chunk = pigeon_mail_sync::CHUNK_BYTES;
    let mut offset = 0u64;
    loop {
        if offset > 0 && cancelled() {
            return Err(Failure::Cancelled);
        }
        let raw = read(offset, chunk.min(size - offset))?;
        let body = frame(source, size, digest, offset, &raw)?;
        let result = uploader.post(STAGED_PATH, &body)?;
        if result.get("id").and_then(Value::as_str) == Some(digest)
            && let Some(duplicate) = result.get("duplicate").and_then(Value::as_bool)
        {
            if offset != size {
                return Err(Failure::Retryable(
                    "Data Worker completed before receiving the message".into(),
                ));
            }
            return Ok(duplicate);
        }
        let next = result
            .get("offset")
            .filter(|v| v.is_u64())
            .and_then(Value::as_u64);
        match next {
            Some(next)
                if offset + raw.len() as u64 <= next
                    && next <= size
                    && (next == size || next % chunk == 0) =>
            {
                offset = next
            }
            _ => {
                return Err(Failure::Retryable(
                    "Data Worker returned an invalid upload checkpoint".into(),
                ));
            }
        }
    }
}

/// Sends the terminal receipt; answers the audit state, `stored` or `pending`.
pub fn export_audit(
    uploader: &mut dyn Uploader,
    terminal: &super::run::Terminal,
) -> Result<String, Failure> {
    let body = serde_json::to_vec(terminal)
        .map_err(|_| Failure::Fatal("could not encode the receipt".into()))?;
    let result = uploader.post(TERMINAL_PATH, &body)?;
    let audit = result.get("audit").and_then(Value::as_str);
    if result.get("run_id").and_then(Value::as_str) != Some(terminal.run_id.as_str())
        || !matches!(audit, Some("stored" | "pending"))
    {
        return Err(Failure::Retryable(
            "Data Worker returned an invalid audit receipt".into(),
        ));
    }
    Ok(audit.unwrap_or_default().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_serializes_like_the_python_dict() {
        let s = source(
            "proton-bridge",
            "user@example.test",
            "INBOX",
            1_700_000_001,
            42,
        );
        assert_eq!(
            ascii_json(&s).unwrap(),
            r#"{"kind":"imap","server":"proton-bridge","account":"user@example.test","mailbox":"INBOX","uid_validity":1700000001,"uid":42}"#
        );
    }

    #[test]
    fn frame_is_length_metadata_and_range() {
        let s = source("proton-bridge", "user@example.test", "Archive", 7, 9);
        let body = frame(&s, 3, &"a".repeat(64), 0, b"abc").unwrap();
        let len = u32::from_be_bytes(body[..4].try_into().unwrap()) as usize;
        let meta = std::str::from_utf8(&body[4..4 + len]).unwrap();
        assert_eq!(
            meta,
            format!(
                r#"{{"source":{{"kind":"imap","server":"proton-bridge","account":"user@example.test","mailbox":"Archive","uid_validity":7,"uid":9}},"size":3,"sha256":"{}","offset":0}}"#,
                "a".repeat(64)
            )
        );
        assert_eq!(&body[4 + len..], b"abc");
    }

    #[test]
    fn oversized_metadata_is_refused() {
        let s = source("proton-bridge", &"a".repeat(9000), "INBOX", 1, 1);
        assert!(matches!(
            frame(&s, 1, "00", 0, b"x"),
            Err(Failure::Fatal(_))
        ));
    }

    #[test]
    fn non_ascii_is_escaped_as_python_does() {
        assert_eq!(ascii_json(&"é😀").unwrap(), r#""\u00e9\ud83d\ude00""#);
    }

    #[test]
    fn signature_matches_a_known_vector() {
        // HMAC-SHA256 over "POST\n/data/mail-import/staged\n1000\n<digest of empty>".
        let digest = sha256_hex(b"");
        let key = "k".repeat(32);
        let sig = signature(key.as_bytes(), STAGED_PATH, 1000, &digest);
        let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).unwrap();
        mac.update(format!("POST\n{STAGED_PATH}\n1000\n{digest}").as_bytes());
        assert_eq!(
            sig,
            format!("t=1000,v1={}", hex::encode(mac.finalize().into_bytes()))
        );
        assert!(sig.starts_with("t=1000,v1=") && sig.len() == "t=1000,v1=".len() + 64);
    }

    #[test]
    fn endpoint_must_be_an_https_origin() {
        let e = Endpoint::parse("https://data.example.test/").unwrap();
        assert_eq!(e.origin(), "https://data.example.test");
        assert_eq!(e.endpoint(), "https://data.example.test/data/mail-import");
        assert_eq!(
            Endpoint::parse("HTTPS://data.example.test:8443")
                .unwrap()
                .origin(),
            "https://data.example.test:8443"
        );
        assert!(Endpoint::parse("https://[::1]:8443").is_ok());
        assert!(Endpoint::parse("https://[::1]").is_ok());
        assert!(Endpoint::parse("https://[::1]x").is_err());
        for bad in [
            "http://data.example.test",
            "https://data.example.test/data",
            "https://data.example.test?x=1",
            "https://data.example.test#f",
            "https://user@data.example.test",
            "https://user:pw@data.example.test",
            "https://",
            "https://:443",
            "https://data.example.test:x",
            "data.example.test",
            "ftp://data.example.test",
        ] {
            assert!(Endpoint::parse(bad).is_err(), "{bad} should be refused");
        }
    }

    #[test]
    fn key_needs_32_bytes_after_trimming() {
        assert!(check_key(&format!("  {}  ", "k".repeat(31))).is_err());
        assert!(check_key(&"k".repeat(32)).is_ok());
    }

    #[test]
    fn statuses_are_classified() {
        for code in [408, 425, 429, 500, 503, 599] {
            assert!(matches!(rejected(code), Failure::Retryable(_)), "{code}");
        }
        for code in [301, 302, 400, 401, 403, 404, 413] {
            match rejected(code) {
                Failure::Fatal(m) => assert!(m.ends_with(&format!("(HTTP {code})"))),
                _ => panic!("{code} should be fatal"),
            }
        }
    }
}
