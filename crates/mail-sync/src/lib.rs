//! A small, read-only IMAP4rev1 client for importing mail.
//!
//! - [`proto`] is sans-I/O: it renders commands and parses server responses from bytes, so it
//!   is tested by replaying made-up transcripts.
//! - [`session`] is the blocking transport: TCP, STARTTLS with a pinned certificate (Proton Mail
//!   Bridge) or implicit TLS, and the [`Mailstore`] operations an import needs.
//!
//! Read-only by construction: mailboxes are opened with `EXAMINE` and bodies fetched with
//! `BODY.PEEK`, so no flag is ever set; there is no command that stores, copies, moves, expunges
//! or deletes.

pub mod proto;
pub mod session;

/// Bytes fetched per range request; the Data Worker's staged upload takes ranges of this size.
pub const CHUNK_BYTES: u64 = 1024 * 1024;

/// A selectable mailbox from `LIST`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mailbox {
    /// The name as the server sent it (modified UTF-7), used in `EXAMINE`.
    pub name: String,
    /// RFC 6154 SPECIAL-USE attributes, such as `\Sent`, `\Trash`, `\All`, `\Junk`.
    pub special_use: Vec<String>,
}

/// What `EXAMINE` reports about a mailbox.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Examined {
    /// The number of messages (`EXISTS`).
    pub exists: u32,
    /// `UIDVALIDITY`.
    pub uid_validity: u32,
    /// `UIDNEXT`.
    pub uid_next: u32,
}

/// Errors, with text safe to show and to put in an audit receipt (never message content).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The connection or the server failed in a way a new connection may get past.
    #[error("{0}")]
    Retryable(String),
    /// Authentication failed.
    #[error("IMAP authentication failed")]
    Auth,
    /// The server answered something this client will not accept.
    #[error("{0}")]
    Protocol(String),
    /// TLS setup or the pinned certificate failed.
    #[error("{0}")]
    Tls(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// The read-only operations an import needs. [`session::Session`] implements it over the
/// network; tests implement it in memory.
pub trait Mailstore {
    /// Selectable mailboxes (`\Noselect` and `\NonExistent` left out).
    fn list(&mut self) -> Result<Vec<Mailbox>>;
    /// Opens `mailbox` read-only (`EXAMINE`).
    fn examine(&mut self, mailbox: &str) -> Result<Examined>;
    /// UIDs in `first..=last` of the examined mailbox, ascending, without duplicates.
    fn uid_search(&mut self, first: u32, last: u32) -> Result<Vec<u32>>;
    /// `RFC822.SIZE` of a message in the examined mailbox; `Retryable` if it disappeared.
    fn size(&mut self, uid: u32) -> Result<u64>;
    /// Exactly `len` bytes of a message from `offset` (`BODY.PEEK[]<offset.len>`), `len` at
    /// most [`CHUNK_BYTES`].
    fn fetch_range(&mut self, uid: u32, offset: u64, len: u64) -> Result<Vec<u8>>;
    /// Ends the session politely; errors are ignored.
    fn logout(&mut self);
}
