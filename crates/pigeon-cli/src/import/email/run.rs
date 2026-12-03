//! The run: a faithful port of `mail-import.py`'s `run` and `sync_mailbox`. Oldest UID first,
//! each message spooled to a private temporary file while it is hashed, sent in 1 MiB ranges,
//! and checkpointed only once the Data Worker has committed it.

use std::{
    io::{Read, Seek, SeekFrom, Write},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use pigeon_mail_sync::{CHUNK_BYTES, Mailstore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{
    state::{Scope, State},
    wire::{self, Uploader},
};

/// UIDs searched per window.
pub const UID_WINDOW: u64 = 1024;
/// The immutable publisher's limit: 10,000 parts of 16 MiB.
pub const STORAGE_LIMIT: u64 = 10_000 * 16 * CHUNK_BYTES;

/// Why a run (or one attempt of it) stopped. The text is safe for an audit receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    /// A new connection may get past it.
    Retryable(String),
    /// It will not pass on another try.
    Fatal(String),
    /// The person pressed Ctrl-C.
    Cancelled,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Failure::Retryable(m) | Failure::Fatal(m) => f.write_str(m),
            Failure::Cancelled => f.write_str("operator interrupted import"),
        }
    }
}

impl From<pigeon_mail_sync::Error> for Failure {
    fn from(e: pigeon_mail_sync::Error) -> Self {
        match e {
            pigeon_mail_sync::Error::Retryable(m) => Failure::Retryable(m),
            pigeon_mail_sync::Error::Auth => Failure::Fatal("IMAP authentication failed".into()),
            pigeon_mail_sync::Error::Protocol(m) | pigeon_mail_sync::Error::Tls(m) => {
                Failure::Fatal(m)
            }
        }
    }
}

fn local(_: std::io::Error) -> Failure {
    Failure::Fatal("could not access connection or local state".into())
}

/// What to import and how fast.
#[derive(Debug, Clone)]
pub struct Job {
    /// The origin with `/data/mail-import` (the checkpoints' scope).
    pub endpoint: String,
    /// `proton-bridge`.
    pub provider: String,
    /// The `server` in each message's source (`proton-bridge`).
    pub server: String,
    /// The IMAP login.
    pub account: String,
    /// Mailboxes, in order.
    pub mailboxes: Vec<String>,
    /// The pause after each message.
    pub interval: Duration,
    /// At most this many messages in the run.
    pub batch: Option<u64>,
    /// Connections tried before giving up.
    pub attempts: u32,
    /// The first retry's wait; it doubles each retry, up to five minutes.
    pub backoff: Duration,
}

impl Job {
    fn under_batch(&self, counts: &Counts) -> bool {
        self.batch.is_none_or(|b| counts.messages < b)
    }

    fn wait(&self, attempt: u32) -> Duration {
        let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
        self.backoff
            .saturating_mul(factor)
            .min(Duration::from_secs(300))
    }
}

/// The run's tallies.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Counts {
    pub messages: u64,
    pub duplicates: u64,
    pub bytes: u64,
    pub bytes_stored: u64,
    /// A message was started and not yet committed.
    pub message_pending: bool,
}

/// Progress reports; the terminal shows bars, tests ignore them.
pub trait Progress {
    fn mailbox(&mut self, _name: &str) {}
    fn message(&mut self, _mailbox: &str, _size: u64, _duplicate: bool) {}
    fn retrying(&mut self, _wait: Duration, _reason: &str) {}
    fn finish(&mut self) {}
}

/// No progress output.
#[cfg(test)]
pub struct Quiet;
#[cfg(test)]
impl Progress for Quiet {}

/// Sleeps `d`, waking early when cancelled.
fn pause(d: Duration, cancel: &AtomicBool) {
    let until = Instant::now() + d;
    while !cancel.load(Ordering::SeqCst) {
        let now = Instant::now();
        if now >= until {
            break;
        }
        std::thread::sleep((until - now).min(Duration::from_millis(100)));
    }
}

/// Runs the job: up to `job.attempts` connections, each going through every mailbox from its
/// checkpoint. `connect` opens a logged-in session.
pub fn run<M: Mailstore>(
    mut connect: impl FnMut() -> pigeon_mail_sync::Result<M>,
    uploader: &mut dyn Uploader,
    state: &State,
    job: &Job,
    counts: &mut Counts,
    cancel: &AtomicBool,
    progress: &mut dyn Progress,
) -> Result<(), Failure> {
    for attempt in 0..job.attempts {
        if cancel.load(Ordering::SeqCst) {
            return Err(Failure::Cancelled);
        }
        let result = connect().map_err(Failure::from).and_then(|mut client| {
            let mut result = Ok(());
            for mailbox in &job.mailboxes {
                if !job.under_batch(counts) {
                    break;
                }
                result = sync_mailbox(
                    &mut client,
                    mailbox,
                    job,
                    state,
                    uploader,
                    counts,
                    cancel,
                    progress,
                );
                if result.is_err() {
                    break;
                }
            }
            client.logout();
            result
        });
        match result {
            Err(Failure::Retryable(reason)) => {
                if attempt + 1 == job.attempts {
                    return Err(Failure::Fatal(
                        "import interrupted after retry limit".into(),
                    ));
                }
                let wait = job.wait(attempt);
                progress.retrying(wait, &reason);
                pause(wait, cancel);
            }
            other => return other,
        }
    }
    Err(Failure::Fatal(
        "import interrupted after retry limit".into(),
    ))
}

#[allow(clippy::too_many_arguments)]
fn sync_mailbox<M: Mailstore>(
    client: &mut M,
    mailbox: &str,
    job: &Job,
    state: &State,
    uploader: &mut dyn Uploader,
    counts: &mut Counts,
    cancel: &AtomicBool,
    progress: &mut dyn Progress,
) -> Result<(), Failure> {
    progress.mailbox(mailbox);
    let examined = client.examine(mailbox)?;
    if examined.uid_validity == 0 {
        return Err(Failure::Retryable("IMAP did not report UIDVALIDITY".into()));
    }
    if examined.uid_next == 0 {
        return Err(Failure::Retryable("IMAP did not report UIDNEXT".into()));
    }
    let validity = examined.uid_validity;
    let ceiling = u64::from(examined.uid_next) - 1;
    let scope = Scope {
        endpoint: &job.endpoint,
        provider: &job.provider,
        account: &job.account,
        mailbox,
    };
    let mut cursor = match state.cursor(&scope)? {
        Some((v, uid)) if v == i64::from(validity) => uid.max(0) as u64,
        _ => 0,
    };
    while cursor < ceiling && job.under_batch(counts) {
        let upper = ceiling.min(cursor + UID_WINDOW);
        // UIDs are 32-bit, and `upper` never passes UIDNEXT - 1.
        let found = client.uid_search((cursor + 1) as u32, upper as u32)?;
        if found
            .iter()
            .any(|&u| !(cursor < u64::from(u) && u64::from(u) <= upper))
        {
            return Err(Failure::Retryable(
                "IMAP search returned a UID outside its requested range".into(),
            ));
        }
        let mut uids = found;
        uids.sort_unstable();
        uids.dedup();
        for uid in uids {
            if !job.under_batch(counts) {
                return Ok(());
            }
            if cancel.load(Ordering::SeqCst) {
                return Err(Failure::Cancelled);
            }
            let source = wire::source(&job.server, &job.account, mailbox, validity, uid);
            counts.message_pending = true;
            let mut spool = tempfile::tempfile().map_err(local)?;
            let (size, digest) = spool_message(client, uid, &mut spool)?;
            let cancelled = || cancel.load(Ordering::SeqCst);
            let duplicate = wire::staged_upload(
                uploader,
                &source,
                size,
                &digest,
                |offset, len| {
                    let mut raw = vec![0; len as usize];
                    spool.seek(SeekFrom::Start(offset)).map_err(local)?;
                    spool.read_exact(&mut raw).map_err(local)?;
                    Ok(raw)
                },
                &cancelled,
            )?;
            drop(spool);
            state.checkpoint(&scope, validity, u64::from(uid))?;
            counts.message_pending = false;
            counts.messages += 1;
            counts.duplicates += u64::from(duplicate);
            counts.bytes += size;
            if !duplicate {
                counts.bytes_stored += size;
            }
            progress.message(mailbox, size, duplicate);
            pause(job.interval, cancel);
        }
        state.checkpoint(&scope, validity, upper)?;
        cursor = upper;
    }
    Ok(())
}

/// Copies a message to `spool` in ranges, hashing it; answers its size and SHA-256.
fn spool_message<M: Mailstore>(
    client: &mut M,
    uid: u32,
    spool: &mut std::fs::File,
) -> Result<(u64, String), Failure> {
    let size = client.size(uid)?;
    if size == 0 {
        return Err(Failure::Retryable(
            "IMAP did not report a positive message size".into(),
        ));
    }
    if size > STORAGE_LIMIT {
        return Err(Failure::Fatal(
            "message exceeds the immutable storage limit".into(),
        ));
    }
    let mut digest = Sha256::new();
    let mut offset = 0;
    while offset < size {
        let len = CHUNK_BYTES.min(size - offset);
        let raw = client.fetch_range(uid, offset, len)?;
        if raw.len() as u64 != len {
            return Err(Failure::Retryable(
                "IMAP returned an incomplete message".into(),
            ));
        }
        spool.write_all(&raw).map_err(local)?;
        digest.update(&raw);
        offset += len;
    }
    spool.flush().map_err(local)?;
    Ok((size, hex::encode(digest.finalize())))
}

/// The counts in a terminal receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCounts {
    pub examined: u64,
    pub stored: u64,
    pub duplicates: u64,
    pub failed: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
}

/// The redacted terminal receipt the Data Worker keeps in the space's Jobs audit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Terminal {
    pub run_id: String,
    pub started_ms: i64,
    pub finished_ms: i64,
    pub outcome: String,
    pub cleanup: Option<serde_json::Value>,
    pub estimated_usd_micros: Option<u64>,
    pub counts: TerminalCounts,
}

impl Terminal {
    /// The receipt for a run that ended with `result`, as the Python builds it.
    pub fn new(
        run_id: &str,
        started_ms: i64,
        finished_ms: i64,
        result: &Result<(), Failure>,
        counts: &Counts,
    ) -> Self {
        let outcome = outcome(result);
        let failed = u64::from(outcome == "failed" && counts.message_pending);
        Self {
            run_id: run_id.to_string(),
            started_ms,
            finished_ms,
            outcome: outcome.to_string(),
            cleanup: None,
            estimated_usd_micros: None,
            counts: TerminalCounts {
                examined: counts.messages + failed,
                stored: counts.messages - counts.duplicates,
                duplicates: counts.duplicates,
                failed,
                bytes_read: counts.bytes,
                bytes_written: counts.bytes_stored,
            },
        }
    }
}

/// `succeeded`, `failed` or `cancelled`.
pub fn outcome(result: &Result<(), Failure>) -> &'static str {
    match result {
        Ok(()) => "succeeded",
        Err(Failure::Cancelled) => "cancelled",
        Err(_) => "failed",
    }
}

/// A line of the local audit journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub kind: String,
    pub provider: String,
    pub endpoint: Option<String>,
    pub terminal: Terminal,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

impl Receipt {
    pub fn new(
        provider: &str,
        endpoint: Option<String>,
        terminal: Terminal,
        result: &Result<(), Failure>,
    ) -> Self {
        Self {
            kind: "email_ingest".into(),
            provider: provider.into(),
            endpoint,
            terminal,
            reason: result.as_ref().err().map(|e| e.to_string()),
        }
    }
}

/// Appends `receipt` to the journal at `path` and syncs it to disk.
pub fn journal(path: &std::path::Path, receipt: &Receipt) -> anyhow::Result<()> {
    if let Some(dir) = path.parent() {
        crate::config::create_private_dir(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    let mut line = serde_json::to_vec(receipt)?;
    line.push(b'\n');
    file.write_all(&line)?;
    file.flush()?;
    file.sync_all()?;
    Ok(())
}

/// The receipts in the journal at `path`, oldest first (unreadable lines skipped).
pub fn read_journal(path: &std::path::Path) -> anyhow::Result<Vec<Receipt>> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    Ok(text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect())
}

/// A new run id: 32 lower-case hex digits.
pub fn new_run_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}
