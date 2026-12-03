//! Sans-I/O IMAP4rev1: command rendering and response parsing.
//!
//! Nothing here touches a socket. [`Command::render`] turns a command into the bytes to send;
//! [`ResponseReader`] takes whatever bytes arrive and hands back whole responses (a line plus
//! any `{n}` literals it announces); [`parse`] turns one of those into a [`Response`].
//!
//! The reader is bounded against a hostile server: a line longer than [`MAX_LINE`] is refused,
//! and a literal larger than the reader's limit (by default [`CHUNK_BYTES`]) is refused from
//! its `{n}` announcement, before any buffer for it is allocated. Parsing never panics; it
//! answers an [`Error`] instead.
//!
//! There is deliberately no command here that selects a mailbox read-write, stores flags,
//! copies, moves, expunges or deletes.

use crate::{CHUNK_BYTES, Error, Result};

/// The longest response line (without its CRLF) accepted, and the most text of one response
/// across the lines its literals split it into.
pub const MAX_LINE: usize = 64 * 1024;
/// The most bytes a whole `LIST` answer may take, matching the platform's limit.
pub const MAX_LIST_BYTES: usize = 4 * 1024 * 1024;
/// The most untagged responses a whole `LIST` answer may hold, matching the platform's limit.
pub const MAX_LIST_LINES: usize = 16_384;

/// RFC 6154 SPECIAL-USE attributes, in their canonical spelling.
pub const SPECIAL_USE: [&str; 7] = [
    "\\All",
    "\\Archive",
    "\\Drafts",
    "\\Flagged",
    "\\Junk",
    "\\Sent",
    "\\Trash",
];

/// A command this client sends. Each is read-only or concerns the session itself.
#[derive(Clone, Copy)]
pub enum Command<'a> {
    /// `STARTTLS`.
    StartTls,
    /// `LOGIN "user" "password"`.
    Login {
        /// The login name.
        user: &'a str,
        /// The password.
        password: &'a str,
    },
    /// `LIST "" "*"`.
    List,
    /// `EXAMINE "mailbox"`: opens a mailbox read-only.
    Examine(&'a str),
    /// `UID SEARCH UID first:last`.
    UidSearch {
        /// The first UID of the range.
        first: u32,
        /// The last UID of the range.
        last: u32,
    },
    /// `UID FETCH uid (UID RFC822.SIZE)`.
    UidFetchSize(u32),
    /// `UID FETCH uid (UID BODY.PEEK[]<offset.len>)`.
    UidFetchBody {
        /// The message's UID.
        uid: u32,
        /// The first byte wanted.
        offset: u64,
        /// How many bytes are wanted.
        len: u64,
    },
    /// `LOGOUT`.
    Logout,
}

impl std::fmt::Debug for Command<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Command::StartTls => f.write_str("StartTls"),
            // Never the password.
            Command::Login { user, .. } => write!(f, "Login {{ user: {user:?}, .. }}"),
            Command::List => f.write_str("List"),
            Command::Examine(mailbox) => write!(f, "Examine({mailbox:?})"),
            Command::UidSearch { first, last } => write!(f, "UidSearch({first}:{last})"),
            Command::UidFetchSize(uid) => write!(f, "UidFetchSize({uid})"),
            Command::UidFetchBody { uid, offset, len } => {
                write!(f, "UidFetchBody({uid}, <{offset}.{len}>)")
            }
            Command::Logout => f.write_str("Logout"),
        }
    }
}

impl Command<'_> {
    /// The bytes to send for this command under `tag`, CRLF included.
    pub fn render(&self, tag: &str) -> Result<Vec<u8>> {
        let body = match *self {
            Command::StartTls => "STARTTLS".to_owned(),
            Command::Login { user, password } => {
                let password = quote(password).map_err(|_| {
                    Error::Protocol("IMAP password must use plain printable ASCII".into())
                })?;
                format!("LOGIN {} {password}", quote(user)?)
            }
            Command::List => "LIST \"\" \"*\"".to_owned(),
            Command::Examine(mailbox) => format!("EXAMINE {}", quote(mailbox)?),
            Command::UidSearch { first, last } => format!("UID SEARCH UID {first}:{last}"),
            Command::UidFetchSize(uid) => format!("UID FETCH {uid} (UID RFC822.SIZE)"),
            Command::UidFetchBody { uid, offset, len } => {
                format!("UID FETCH {uid} (UID BODY.PEEK[]<{offset}.{len}>)")
            }
            Command::Logout => "LOGOUT".to_owned(),
        };
        Ok(format!("{tag} {body}\r\n").into_bytes())
    }
}

/// An IMAP quoted string: non-empty printable ASCII, with `\` and `"` escaped.
pub fn quote(value: &str) -> Result<String> {
    if value.is_empty() || !value.bytes().all(|b| (32..=126).contains(&b)) {
        return Err(Error::Protocol(
            "IMAP identifiers must use plain ASCII or modified UTF-7".into(),
        ));
    }
    Ok(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

/// A piece of one response: the text of a line, or a literal it announced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Line text, without CRLF and without a trailing `{n}` literal announcement.
    Text(Vec<u8>),
    /// The `n` bytes of a literal.
    Literal(Vec<u8>),
}

/// One whole response as it came off the wire, not yet parsed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RawResponse {
    /// Text and literals, in order; it always ends with text.
    pub parts: Vec<Part>,
}

impl RawResponse {
    /// About the bytes it took on the wire (text, literals and line ends).
    pub fn wire_len(&self) -> usize {
        self.parts
            .iter()
            .map(|part| match part {
                Part::Text(text) => text.len() + 2,
                Part::Literal(data) => data.len(),
            })
            .sum()
    }
}

/// Splits incoming bytes into whole responses.
///
/// Feed it bytes with [`feed`](Self::feed) and take responses with [`next`](Self::next) after
/// each feed: `next` refuses an over-long line as soon as it holds more than [`MAX_LINE`]
/// bytes without a line end, so the buffer stays bounded.
#[derive(Debug)]
pub struct ResponseReader {
    buf: Vec<u8>,
    parts: Vec<Part>,
    literal: Option<usize>,
    text: usize,
    literals: u64,
    max_literal: u64,
}

impl Default for ResponseReader {
    fn default() -> Self {
        Self::new(CHUNK_BYTES)
    }
}

impl ResponseReader {
    /// A reader that refuses literals (in total, per response) larger than `max_literal`.
    pub fn new(max_literal: u64) -> Self {
        ResponseReader {
            buf: Vec::new(),
            parts: Vec::new(),
            literal: None,
            text: 0,
            literals: 0,
            max_literal,
        }
    }

    /// Adds bytes received from the server.
    pub fn feed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// True when nothing is buffered: no partial response and no unread bytes.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty() && self.parts.is_empty() && self.literal.is_none()
    }

    /// The next whole response, or `None` until more bytes arrive.
    ///
    /// `Error::Retryable` for a literal over the limit (refused before it is allocated) and
    /// `Error::Protocol` for an over-long line. After an error the reader is out of step with
    /// the server and the connection should be dropped.
    #[allow(clippy::should_implement_trait)]
    pub fn next(&mut self) -> Result<Option<RawResponse>> {
        loop {
            if let Some(n) = self.literal {
                if self.buf.len() < n {
                    return Ok(None);
                }
                let data: Vec<u8> = self.buf.drain(..n).collect();
                self.parts.push(Part::Literal(data));
                self.literal = None;
                continue;
            }
            let Some(end) = self.buf.windows(2).position(|w| w == b"\r\n") else {
                if self.text + self.buf.len() > MAX_LINE {
                    return Err(line_too_long());
                }
                return Ok(None);
            };
            if self.text + end > MAX_LINE {
                return Err(line_too_long());
            }
            self.text += end;
            let mut line: Vec<u8> = self.buf.drain(..end + 2).collect();
            line.truncate(end);
            if let Some((head, n)) = literal_announcement(&line)? {
                if n > self.max_literal.saturating_sub(self.literals) {
                    return Err(literal_too_large());
                }
                self.literals += n;
                self.literal = Some(usize::try_from(n).map_err(|_| literal_too_large())?);
                line.truncate(head);
                self.parts.push(Part::Text(line));
                continue;
            }
            self.parts.push(Part::Text(line));
            self.text = 0;
            self.literals = 0;
            return Ok(Some(RawResponse {
                parts: std::mem::take(&mut self.parts),
            }));
        }
    }
}

fn line_too_long() -> Error {
    Error::Protocol("IMAP response line too long".into())
}

fn literal_too_large() -> Error {
    Error::Retryable("IMAP returned a literal larger than its requested range".into())
}

/// `Some((index of '{', n))` when `line` ends with a `{n}` literal announcement.
fn literal_announcement(line: &[u8]) -> Result<Option<(usize, u64)>> {
    if line.last() != Some(&b'}') {
        return Ok(None);
    }
    let Some(open) = line.iter().rposition(|&b| b == b'{') else {
        return Ok(None);
    };
    let digits = &line[open + 1..line.len() - 1];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return Ok(None);
    }
    match number::<u64>(digits) {
        Some(n) => Ok(Some((open, n))),
        None => Err(literal_too_large()),
    }
}

/// A status: `OK`, `NO`, `BAD`, or the untagged-only `BYE` and `PREAUTH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// `OK`.
    Ok,
    /// `NO`.
    No,
    /// `BAD`.
    Bad,
    /// `BYE`: the server is closing the connection.
    Bye,
    /// `PREAUTH`: a greeting that skips authentication.
    Preauth,
}

/// A bracketed response code, such as `[UIDVALIDITY 3857529045]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    /// The code's name, upper-cased (`UIDVALIDITY`).
    pub name: String,
    /// The text after the name, if any (`3857529045`).
    pub value: Option<String>,
}

impl Code {
    /// The value as a number in `1..=0xFFFFFFFF`, as `UIDVALIDITY` and `UIDNEXT` must be.
    pub fn number(&self) -> Option<u32> {
        let value = self.value.as_deref()?;
        number::<u32>(value.as_bytes()).filter(|&n| n > 0)
    }
}

/// A status with its optional code and human-readable text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusResponse {
    /// The status.
    pub status: Status,
    /// The bracketed response code, if any.
    pub code: Option<Code>,
    /// The rest of the text (the server's: never put it in an error).
    pub text: String,
}

/// One untagged `LIST` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListEntry {
    /// Name attributes as sent (`\HasNoChildren`, `\Noselect`, `\Sent`, …).
    pub flags: Vec<String>,
    /// The hierarchy delimiter, `None` for `NIL`.
    pub delimiter: Option<Vec<u8>>,
    /// The mailbox name, unescaped, as the server's bytes.
    pub name: Vec<u8>,
}

impl ListEntry {
    /// False when the entry can not be examined (`\Noselect` or `\NonExistent`).
    pub fn is_selectable(&self) -> bool {
        !self.flags.iter().any(|flag| {
            flag.eq_ignore_ascii_case("\\Noselect") || flag.eq_ignore_ascii_case("\\NonExistent")
        })
    }

    /// RFC 6154 SPECIAL-USE attributes among the flags, in canonical spelling.
    pub fn special_use(&self) -> Vec<String> {
        let mut found: Vec<String> = Vec::new();
        for flag in &self.flags {
            if let Some(canonical) = SPECIAL_USE.iter().find(|s| s.eq_ignore_ascii_case(flag))
                && !found.iter().any(|f| f == canonical)
            {
                found.push((*canonical).to_owned());
            }
        }
        found
    }
}

/// The part of an untagged `FETCH` this client asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    /// The message sequence number.
    pub seq: u32,
    /// `UID`, if present.
    pub uid: Option<u32>,
    /// `RFC822.SIZE`, if present.
    pub size: Option<u64>,
    /// `BODY[]` or `BODY[]<origin>`, if present.
    pub body: Option<Body>,
}

/// A `BODY[]` item of a `FETCH`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Body {
    /// The `<origin>` of a partial fetch, `None` when absent.
    pub origin: Option<u64>,
    /// The bytes, `None` for `NIL`.
    pub data: Option<Vec<u8>>,
}

/// An untagged response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Untagged {
    /// `* OK|NO|BAD|BYE|PREAUTH …`.
    Status(StatusResponse),
    /// `* n EXISTS`.
    Exists(u32),
    /// `* LIST …`.
    List(ListEntry),
    /// `* SEARCH …`.
    Search(Vec<u32>),
    /// `* n FETCH (…)`.
    Fetch(Fetch),
    /// Anything else, named by its upper-cased keyword; ignored by this client.
    Other(String),
}

/// A parsed response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Response {
    /// `+ …`: a command continuation request.
    Continuation,
    /// A tagged completion.
    Tagged {
        /// The tag.
        tag: String,
        /// `OK`, `NO` or `BAD`, with code and text.
        status: StatusResponse,
    },
    /// An untagged response.
    Untagged(Untagged),
}

fn malformed() -> Error {
    Error::Protocol("could not parse IMAP response".into())
}

fn malformed_list() -> Error {
    Error::Protocol("could not parse IMAP mailbox listing".into())
}

fn malformed_fetch() -> Error {
    Error::Protocol("could not parse IMAP fetch response".into())
}

/// A non-empty run of ASCII digits (at most 20) as a number that fits `T`.
fn number<T: std::str::FromStr>(bytes: &[u8]) -> Option<T> {
    if bytes.is_empty() || bytes.len() > 20 || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

#[derive(Debug, PartialEq, Eq)]
enum Token {
    Atom(Vec<u8>),
    Quoted(Vec<u8>),
    Literal(Vec<u8>),
    Open,
    Close,
}

struct Lexer {
    parts: Vec<Part>,
    idx: usize,
    pos: usize,
}

impl Lexer {
    fn next(&mut self) -> Result<Option<Token>> {
        loop {
            let Some(part) = self.parts.get_mut(self.idx) else {
                return Ok(None);
            };
            let text = match part {
                Part::Literal(data) => {
                    let data = std::mem::take(data);
                    self.idx += 1;
                    self.pos = 0;
                    return Ok(Some(Token::Literal(data)));
                }
                Part::Text(text) => text,
            };
            while text.get(self.pos) == Some(&b' ') {
                self.pos += 1;
            }
            let Some(&first) = text.get(self.pos) else {
                self.idx += 1;
                self.pos = 0;
                continue;
            };
            match first {
                b'(' => {
                    self.pos += 1;
                    return Ok(Some(Token::Open));
                }
                b')' => {
                    self.pos += 1;
                    return Ok(Some(Token::Close));
                }
                b'"' => {
                    let mut out = Vec::new();
                    let mut at = self.pos + 1;
                    loop {
                        match text.get(at) {
                            None => return Err(malformed()),
                            Some(b'"') => break,
                            Some(b'\\') => {
                                out.push(*text.get(at + 1).ok_or_else(malformed)?);
                                at += 2;
                            }
                            Some(&b) => {
                                out.push(b);
                                at += 1;
                            }
                        }
                    }
                    self.pos = at + 1;
                    return Ok(Some(Token::Quoted(out)));
                }
                _ => {
                    let start = self.pos;
                    let mut depth = 0usize;
                    while let Some(&b) = text.get(self.pos) {
                        if depth == 0 && matches!(b, b' ' | b'(' | b')' | b'"') {
                            break;
                        }
                        if b == b'[' {
                            depth += 1;
                        } else if b == b']' && depth > 0 {
                            depth -= 1;
                        }
                        self.pos += 1;
                    }
                    if depth != 0 {
                        return Err(malformed());
                    }
                    return Ok(Some(Token::Atom(text[start..self.pos].to_vec())));
                }
            }
        }
    }

    /// The rest of the current line's text (for `resp-text`), leading spaces dropped.
    fn rest(&mut self) -> Vec<u8> {
        let Some(Part::Text(text)) = self.parts.get(self.idx) else {
            return Vec::new();
        };
        let mut at = self.pos.min(text.len());
        while text.get(at) == Some(&b' ') {
            at += 1;
        }
        let rest = text[at..].to_vec();
        self.pos = text.len();
        rest
    }
}

/// Parses one whole response.
pub fn parse(raw: RawResponse) -> Result<Response> {
    let mut lexer = Lexer {
        parts: raw.parts,
        idx: 0,
        pos: 0,
    };
    match lexer.next()? {
        Some(Token::Atom(first)) if first == b"+" => Ok(Response::Continuation),
        Some(Token::Atom(first)) if first == b"*" => parse_untagged(&mut lexer),
        Some(Token::Atom(tag)) => {
            let tag = String::from_utf8(tag).map_err(|_| malformed())?;
            let Some(Token::Atom(keyword)) = lexer.next()? else {
                return Err(malformed());
            };
            let status = match status_keyword(&keyword) {
                Some(status @ (Status::Ok | Status::No | Status::Bad)) => status,
                _ => return Err(malformed()),
            };
            Ok(Response::Tagged {
                tag,
                status: status_response(status, &lexer.rest()),
            })
        }
        _ => Err(malformed()),
    }
}

fn status_keyword(keyword: &[u8]) -> Option<Status> {
    let upper = keyword.to_ascii_uppercase();
    Some(match upper.as_slice() {
        b"OK" => Status::Ok,
        b"NO" => Status::No,
        b"BAD" => Status::Bad,
        b"BYE" => Status::Bye,
        b"PREAUTH" => Status::Preauth,
        _ => return None,
    })
}

fn status_response(status: Status, text: &[u8]) -> StatusResponse {
    let mut code = None;
    let mut rest = text;
    if text.first() == Some(&b'[')
        && let Some(close) = text.iter().position(|&b| b == b']')
    {
        let inner = String::from_utf8_lossy(&text[1..close]);
        let (name, value) = match inner.split_once(' ') {
            Some((name, value)) => (name, Some(value.to_owned())),
            None => (&*inner, None),
        };
        code = Some(Code {
            name: name.to_ascii_uppercase(),
            value,
        });
        rest = &text[close + 1..];
    }
    StatusResponse {
        status,
        code,
        text: String::from_utf8_lossy(rest).trim_start().to_owned(),
    }
}

fn parse_untagged(lexer: &mut Lexer) -> Result<Response> {
    let Some(Token::Atom(keyword)) = lexer.next()? else {
        return Err(malformed());
    };
    let untagged = if keyword.iter().all(u8::is_ascii_digit) {
        let n: u32 = number(&keyword).ok_or_else(malformed)?;
        let Some(Token::Atom(kind)) = lexer.next()? else {
            return Err(malformed());
        };
        let kind = kind.to_ascii_uppercase();
        match kind.as_slice() {
            b"EXISTS" => Untagged::Exists(n),
            b"FETCH" => Untagged::Fetch(parse_fetch(lexer, n)?),
            _ => Untagged::Other(String::from_utf8_lossy(&kind).into_owned()),
        }
    } else if let Some(status) = status_keyword(&keyword) {
        Untagged::Status(status_response(status, &lexer.rest()))
    } else {
        let upper = keyword.to_ascii_uppercase();
        match upper.as_slice() {
            b"LIST" => Untagged::List(parse_list(lexer).map_err(|_| malformed_list())?),
            b"SEARCH" => Untagged::Search(parse_search(lexer)?),
            _ => Untagged::Other(String::from_utf8_lossy(&upper).into_owned()),
        }
    };
    Ok(Response::Untagged(untagged))
}

fn parse_list(lexer: &mut Lexer) -> Result<ListEntry> {
    if lexer.next()? != Some(Token::Open) {
        return Err(malformed_list());
    }
    let mut flags = Vec::new();
    loop {
        match lexer.next()? {
            Some(Token::Close) => break,
            Some(Token::Atom(flag)) => {
                flags.push(String::from_utf8(flag).map_err(|_| malformed_list())?)
            }
            _ => return Err(malformed_list()),
        }
    }
    let delimiter = match lexer.next()? {
        Some(Token::Atom(nil)) if nil.eq_ignore_ascii_case(b"NIL") => None,
        Some(Token::Quoted(delimiter)) => Some(delimiter),
        _ => return Err(malformed_list()),
    };
    let name = match lexer.next()? {
        Some(Token::Atom(name) | Token::Quoted(name) | Token::Literal(name)) => name,
        _ => return Err(malformed_list()),
    };
    if lexer.next()?.is_some() {
        return Err(malformed_list());
    }
    Ok(ListEntry {
        flags,
        delimiter,
        name,
    })
}

fn parse_search(lexer: &mut Lexer) -> Result<Vec<u32>> {
    let mut uids = Vec::new();
    while let Some(token) = lexer.next()? {
        match token {
            Token::Atom(uid) => match number::<u32>(&uid) {
                Some(uid) if uid > 0 => uids.push(uid),
                _ => return Err(search_out_of_range()),
            },
            _ => return Err(search_out_of_range()),
        }
    }
    Ok(uids)
}

/// The error for a `SEARCH` answer holding anything but UIDs in the requested range.
pub(crate) fn search_out_of_range() -> Error {
    Error::Retryable("IMAP search returned a UID outside its requested range".into())
}

fn parse_fetch(lexer: &mut Lexer, seq: u32) -> Result<Fetch> {
    if lexer.next()? != Some(Token::Open) {
        return Err(malformed_fetch());
    }
    let mut fetch = Fetch {
        seq,
        uid: None,
        size: None,
        body: None,
    };
    loop {
        let key = match lexer.next()? {
            Some(Token::Close) => break,
            Some(Token::Atom(key)) => key.to_ascii_uppercase(),
            _ => return Err(malformed_fetch()),
        };
        if key == b"UID" {
            fetch.uid = Some(atom_number(lexer)?);
        } else if key == b"RFC822.SIZE" {
            fetch.size = Some(atom_number(lexer)?);
        } else if let Some(origin) = whole_body_key(&key)? {
            let data = match lexer.next()? {
                Some(Token::Literal(data) | Token::Quoted(data)) => Some(data),
                Some(Token::Atom(nil)) if nil.eq_ignore_ascii_case(b"NIL") => None,
                _ => return Err(malformed_fetch()),
            };
            fetch.body = Some(Body { origin, data });
        } else {
            skip_value(lexer)?;
        }
    }
    if lexer.next()?.is_some() {
        return Err(malformed_fetch());
    }
    Ok(fetch)
}

fn atom_number<T: std::str::FromStr>(lexer: &mut Lexer) -> Result<T> {
    match lexer.next()? {
        Some(Token::Atom(digits)) => number(&digits).ok_or_else(malformed_fetch),
        _ => Err(malformed_fetch()),
    }
}

/// For an upper-cased `BODY[]` or `BODY[]<n>` key, `Some(origin)`; `None` for other keys.
fn whole_body_key(key: &[u8]) -> Result<Option<Option<u64>>> {
    let Some(rest) = key.strip_prefix(b"BODY[]") else {
        return Ok(None);
    };
    if rest.is_empty() {
        return Ok(Some(None));
    }
    let digits = rest
        .strip_prefix(b"<")
        .and_then(|r| r.strip_suffix(b">"))
        .ok_or_else(malformed_fetch)?;
    let origin = number(digits).ok_or_else(malformed_fetch)?;
    Ok(Some(Some(origin)))
}

/// Skips one value: an atom, string, literal or parenthesised list (iteratively, so a deeply
/// nested list cannot exhaust the stack).
fn skip_value(lexer: &mut Lexer) -> Result<()> {
    let mut depth = 0usize;
    loop {
        match lexer.next()? {
            None => return Err(malformed_fetch()),
            Some(Token::Open) => depth += 1,
            Some(Token::Close) => {
                if depth == 0 {
                    return Err(malformed_fetch());
                }
                depth -= 1;
            }
            Some(_) => {}
        }
        if depth == 0 {
            return Ok(());
        }
    }
}
