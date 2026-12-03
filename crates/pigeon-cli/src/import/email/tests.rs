//! The run engine against an in-memory Bridge and a fake Data Worker on 127.0.0.1 that
//! checks every body digest and signature. All mail is made up.

use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use pigeon_mail_sync::CHUNK_BYTES;
use serde_json::{Value, json};

use super::{
    PROVIDER,
    run::{self, Counts, Failure, Job, Quiet, Terminal},
    state::{Scope, State},
};
use crate::import::testing::{ACCOUNT, FakeBox, FakeMail, FakeWorker, Fault, message};

const ENDPOINT: &str = "https://data.example.test/data/mail-import";

fn job(mailboxes: &[&str]) -> Job {
    Job {
        endpoint: ENDPOINT.into(),
        provider: PROVIDER.into(),
        server: PROVIDER.into(),
        account: ACCOUNT.into(),
        mailboxes: mailboxes.iter().map(|s| s.to_string()).collect(),
        interval: Duration::ZERO,
        batch: None,
        attempts: 4,
        backoff: Duration::ZERO,
    }
}

struct Fixture {
    mail: FakeMail,
    worker: FakeWorker,
    dir: tempfile::TempDir,
}

impl Fixture {
    fn new(boxes: Vec<FakeBox>) -> Self {
        Self {
            mail: FakeMail::new(boxes),
            worker: FakeWorker::start(),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn run(&self, job: &Job) -> (Result<(), Failure>, Counts) {
        self.run_with(job, &AtomicBool::new(false))
    }

    fn run_with(&self, job: &Job, cancel: &AtomicBool) -> (Result<(), Failure>, Counts) {
        let state = State::open(&self.dir.path().join("state.sqlite3")).unwrap();
        let mut counts = Counts::default();
        let mut uploader = self.worker.uploader();
        let mail = self.mail.clone();
        let result = run::run(
            || mail.connect(),
            &mut uploader,
            &state,
            job,
            &mut counts,
            cancel,
            &mut Quiet,
        );
        (result, counts)
    }

    fn cursor(&self, mailbox: &str) -> Option<(i64, i64)> {
        let state = State::open(&self.dir.path().join("state.sqlite3")).unwrap();
        state
            .cursor(&Scope {
                endpoint: ENDPOINT,
                provider: PROVIDER,
                account: ACCOUNT,
                mailbox,
            })
            .unwrap()
    }

    fn commits(&self) -> Vec<(Value, bool)> {
        self.worker
            .state
            .lock()
            .unwrap()
            .commits
            .iter()
            .map(|c| (c.source.clone(), c.duplicate))
            .collect()
    }
}

fn source(mailbox: &str, validity: u32, uid: u32) -> Value {
    json!({"kind": "imap", "server": "proton-bridge", "account": ACCOUNT, "mailbox": mailbox, "uid_validity": validity, "uid": uid})
}

#[test]
fn multi_chunk_message_arrives_whole_in_ranges() {
    let big = message(1, (2 * CHUNK_BYTES + 12_345) as usize);
    let f = Fixture::new(vec![FakeBox::new(
        "INBOX",
        77,
        [(3, big.clone()), (5, message(2, 900))],
    )]);
    let (result, counts) = f.run(&job(&["INBOX"]));
    assert_eq!(result, Ok(()));
    let state = f.worker.state.lock().unwrap();
    assert_eq!(state.rejected, 0);
    assert_eq!(state.commits.len(), 2);
    assert_eq!(state.commits[0].bytes, big);
    assert_eq!(state.commits[0].source, source("INBOX", 77, 3));
    assert_eq!(state.commits[0].sha256, super::wire::sha256_hex(&big));
    // Three ranges, then the commit at offset == size; then the small message's range and commit.
    let size = big.len() as u64;
    assert_eq!(
        state.staged_offsets,
        vec![0, CHUNK_BYTES, 2 * CHUNK_BYTES, size, 0, 900]
    );
    drop(state);
    assert_eq!(counts.messages, 2);
    assert_eq!(counts.duplicates, 0);
    assert_eq!(counts.bytes, size + 900);
    assert_eq!(counts.bytes_stored, size + 900);
    assert!(!counts.message_pending);
    assert_eq!(f.cursor("INBOX"), Some((77, 5)));
}

#[test]
fn a_message_seen_twice_is_a_duplicate() {
    let same = message(9, 4000);
    let f = Fixture::new(vec![
        FakeBox::new("INBOX", 1, [(1, same.clone())]),
        FakeBox::new(
            "Labels/Travel",
            2,
            [(4, same.clone()), (6, message(10, 300))],
        ),
    ]);
    let (result, counts) = f.run(&job(&["INBOX", "Labels/Travel"]));
    assert_eq!(result, Ok(()));
    assert_eq!(
        f.commits(),
        vec![
            (source("INBOX", 1, 1), false),
            (source("Labels/Travel", 2, 4), true),
            (source("Labels/Travel", 2, 6), false)
        ]
    );
    assert_eq!(counts.messages, 3);
    assert_eq!(counts.duplicates, 1);
    assert_eq!(counts.bytes, 8300);
    assert_eq!(counts.bytes_stored, 4300);
}

#[test]
fn a_run_resumes_from_its_checkpoint() {
    let f = Fixture::new(vec![FakeBox::new(
        "INBOX",
        5,
        (1..=5).map(|u| (u * 2, message(u, 500 + u as usize))),
    )]);
    let mut j = job(&["INBOX"]);
    j.batch = Some(2);
    let (result, counts) = f.run(&j);
    assert_eq!(result, Ok(()));
    assert_eq!(counts.messages, 2);
    // The batch stopped inside the window: only committed messages are checkpointed.
    assert_eq!(f.cursor("INBOX"), Some((5, 4)));

    j.batch = None;
    let (result, counts) = f.run(&j);
    assert_eq!(result, Ok(()));
    assert_eq!(counts.messages, 3);
    let uids: Vec<u64> = f
        .commits()
        .iter()
        .map(|(s, _)| s["uid"].as_u64().unwrap())
        .collect();
    assert_eq!(uids, vec![2, 4, 6, 8, 10]);
    assert_eq!(f.cursor("INBOX"), Some((5, 10)));

    // Nothing new: nothing sent.
    let (_, counts) = f.run(&j);
    assert_eq!(counts.messages, 0);
}

#[test]
fn a_new_uidvalidity_starts_the_mailbox_again() {
    let f = Fixture::new(vec![FakeBox::new(
        "INBOX",
        5,
        [(1, message(1, 100)), (2, message(2, 100))],
    )]);
    let j = job(&["INBOX"]);
    assert_eq!(f.run(&j).0, Ok(()));
    assert_eq!(f.cursor("INBOX"), Some((5, 2)));
    f.mail.with_box("INBOX", |b| b.uid_validity = 6);
    let (result, counts) = f.run(&j);
    assert_eq!(result, Ok(()));
    assert_eq!(counts.messages, 2);
    assert_eq!(
        counts.duplicates, 2,
        "the same bytes under the new UIDVALIDITY are already stored"
    );
    assert_eq!(f.cursor("INBOX"), Some((6, 2)));
    assert_eq!(f.commits()[2].0, source("INBOX", 6, 1));
}

#[test]
fn uid_windows_checkpoint_their_upper_bound() {
    // UIDNEXT far past the last message: the windows after it are empty but still recorded.
    let f = Fixture::new(vec![FakeBox::new(
        "INBOX",
        3,
        [(10, message(1, 50)), (1500, message(2, 50))],
    )]);
    f.mail.with_box("INBOX", |b| b.uid_next = 3000);
    let (result, counts) = f.run(&job(&["INBOX"]));
    assert_eq!(result, Ok(()));
    assert_eq!(counts.messages, 2);
    assert_eq!(f.cursor("INBOX"), Some((3, 2999)));
}

#[test]
fn a_retryable_503_reconnects_and_then_succeeds() {
    let f = Fixture::new(vec![FakeBox::new(
        "INBOX",
        1,
        [(1, message(1, 100)), (2, message(2, 100))],
    )]);
    f.worker.fault(Fault::Status(503));
    let (result, counts) = f.run(&job(&["INBOX"]));
    assert_eq!(result, Ok(()));
    assert_eq!(
        f.mail.connects.load(Ordering::SeqCst),
        2,
        "one reconnect after the 503"
    );
    assert_eq!(counts.messages, 2);
    assert_eq!(f.commits().len(), 2);
}

#[test]
fn a_retryable_imap_error_reconnects() {
    let f = Fixture::new(vec![FakeBox::new("INBOX", 1, [(1, message(1, 100))])]);
    f.mail.size_failures.store(2, Ordering::SeqCst);
    let (result, counts) = f.run(&job(&["INBOX"]));
    assert_eq!(result, Ok(()));
    assert_eq!(f.mail.connects.load(Ordering::SeqCst), 3);
    assert_eq!(counts.messages, 1);
}

#[test]
fn a_403_is_fatal_and_nothing_is_checkpointed() {
    let f = Fixture::new(vec![FakeBox::new("INBOX", 1, [(1, message(1, 100))])]);
    f.worker.fault(Fault::Status(403));
    let (result, counts) = f.run(&job(&["INBOX"]));
    assert_eq!(
        result,
        Err(Failure::Fatal(
            "Data Worker rejected the request (HTTP 403)".into()
        ))
    );
    assert_eq!(f.mail.connects.load(Ordering::SeqCst), 1);
    assert!(counts.message_pending);
    assert_eq!(f.cursor("INBOX"), None);
    let t = Terminal::new("0".repeat(32).as_str(), 1, 2, &result, &counts);
    assert_eq!(t.outcome, "failed");
    assert_eq!(
        (t.counts.examined, t.counts.failed, t.counts.stored),
        (1, 1, 0)
    );
}

#[test]
fn a_redirect_is_not_followed() {
    let f = Fixture::new(vec![FakeBox::new("INBOX", 1, [(1, message(1, 100))])]);
    f.worker.fault(Fault::Redirect);
    let (result, _) = f.run(&job(&["INBOX"]));
    assert_eq!(
        result,
        Err(Failure::Fatal(
            "Data Worker rejected the request (HTTP 302)".into()
        ))
    );
    assert_eq!(f.worker.state.lock().unwrap().requests, 1);
}

#[test]
fn an_invalid_checkpoint_offset_is_retried_then_gives_up() {
    let f = Fixture::new(vec![FakeBox::new(
        "INBOX",
        1,
        [(1, message(1, 2 * CHUNK_BYTES as usize))],
    )]);
    let mut j = job(&["INBOX"]);
    j.attempts = 2;
    // Not a chunk boundary, then backwards: both refused.
    f.worker.fault(Fault::Json(json!({"offset": 5})));
    f.worker.fault(Fault::Json(json!({"offset": 0})));
    let (result, counts) = f.run(&j);
    assert_eq!(
        result,
        Err(Failure::Fatal(
            "import interrupted after retry limit".into()
        ))
    );
    assert_eq!(f.mail.connects.load(Ordering::SeqCst), 2);
    assert_eq!(counts.messages, 0);
    assert_eq!(f.cursor("INBOX"), None);
}

#[test]
fn checkpoint_answers_are_validated_like_the_python() {
    use super::wire::{Uploader, staged_upload};
    struct Canned(Vec<Value>);
    impl Uploader for Canned {
        fn post(&mut self, _: &str, _: &[u8]) -> Result<serde_json::Map<String, Value>, Failure> {
            Ok(self.0.remove(0).as_object().unwrap().clone())
        }
    }
    let src = super::wire::source(PROVIDER, ACCOUNT, "INBOX", 1, 1);
    let size = CHUNK_BYTES + 10;
    let digest = "ab".repeat(32);
    let send = |answers: Vec<Value>| {
        staged_upload(
            &mut Canned(answers),
            &src,
            size,
            &digest,
            |_, len| Ok(vec![0; len as usize]),
            &|| false,
        )
    };
    let invalid = Err(Failure::Retryable(
        "Data Worker returned an invalid upload checkpoint".into(),
    ));
    assert_eq!(send(vec![json!({"offset": 5})]), invalid);
    assert_eq!(send(vec![json!({"offset": 5.0})]), invalid);
    assert_eq!(send(vec![json!({"offset": true})]), invalid);
    assert_eq!(send(vec![json!({"offset": size + 1})]), invalid);
    assert_eq!(send(vec![json!({})]), invalid);
    // A commit before the whole message was sent.
    assert_eq!(
        send(vec![json!({"id": digest, "duplicate": false})]),
        Err(Failure::Retryable(
            "Data Worker completed before receiving the message".into()
        ))
    );
    // An `id` that is not the digest is not a commit.
    assert_eq!(send(vec![json!({"id": "x", "duplicate": false})]), invalid);
    // The happy path: a chunk boundary, the end, then the commit.
    assert_eq!(
        send(vec![
            json!({"offset": CHUNK_BYTES}),
            json!({"offset": size}),
            json!({"id": digest, "duplicate": true})
        ]),
        Ok(true)
    );
}

#[test]
fn ctrl_c_stops_between_messages() {
    let f = Fixture::new(vec![FakeBox::new("INBOX", 1, [(1, message(1, 100))])]);
    let cancel = AtomicBool::new(true);
    let (result, counts) = f.run_with(&job(&["INBOX"]), &cancel);
    assert_eq!(result, Err(Failure::Cancelled));
    let t = Terminal::new(&"1".repeat(32), 1, 2, &result, &counts);
    assert_eq!(t.outcome, "cancelled");
    assert_eq!(t.counts.failed, 0);
    assert!(f.commits().is_empty());
}

#[test]
fn terminal_receipt_has_the_pythons_shape_and_is_journaled_before_it_is_sent() {
    let f = Fixture::new(vec![FakeBox::new(
        "INBOX",
        1,
        [(1, message(1, 100)), (2, message(1, 100))],
    )]);
    let mail = f.mail.clone();
    let mut uploader = f.worker.uploader();
    let run_id = run::new_run_id();
    let finished = super::execute(
        || mail.connect(),
        &mut uploader,
        f.dir.path(),
        &job(&["INBOX"]),
        &run_id,
        &AtomicBool::new(false),
        &mut Quiet,
    )
    .unwrap();
    assert!(finished.ok());
    assert_eq!(finished.audit, "stored");

    let sent = f.worker.state.lock().unwrap().terminals[0].clone();
    let text = serde_json::to_string(&finished.receipt.terminal).unwrap();
    let started = finished.receipt.terminal.started_ms;
    let ended = finished.receipt.terminal.finished_ms;
    assert_eq!(
        text,
        format!(
            r#"{{"run_id":"{run_id}","started_ms":{started},"finished_ms":{ended},"outcome":"succeeded","cleanup":null,"estimated_usd_micros":null,"counts":{{"examined":2,"stored":1,"duplicates":1,"failed":0,"bytes_read":200,"bytes_written":100}}}}"#
        )
    );
    assert_eq!(sent, serde_json::from_str::<Value>(&text).unwrap());
    assert_eq!(run_id.len(), 32);
    assert!(
        run_id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );

    let journal = std::fs::read_to_string(f.dir.path().join("audit.jsonl")).unwrap();
    let line: Value = serde_json::from_str(journal.lines().next().unwrap()).unwrap();
    assert_eq!(
        line,
        json!({"kind": "email_ingest", "provider": "proton-bridge", "endpoint": ENDPOINT, "terminal": sent})
    );
}

#[test]
fn a_failed_run_journals_its_reason_and_the_audit_is_local_only_when_refused() {
    let f = Fixture::new(vec![FakeBox::new("INBOX", 1, [(1, message(1, 100))])]);
    f.worker.fault(Fault::Status(403));
    f.worker.fault(Fault::Status(403));
    let mail = f.mail.clone();
    let mut uploader = f.worker.uploader();
    let finished = super::execute(
        || mail.connect(),
        &mut uploader,
        f.dir.path(),
        &job(&["INBOX"]),
        &run::new_run_id(),
        &AtomicBool::new(false),
        &mut Quiet,
    )
    .unwrap();
    assert!(!finished.ok());
    assert_eq!(finished.audit, "local_only");
    assert_eq!(
        finished.receipt.reason.as_deref(),
        Some("Data Worker rejected the request (HTTP 403)")
    );
    let receipts = run::read_journal(&f.dir.path().join("audit.jsonl")).unwrap();
    assert_eq!(receipts, vec![finished.receipt]);
}

#[test]
fn a_wrong_key_is_refused_by_the_worker() {
    let f = Fixture::new(vec![FakeBox::new("INBOX", 1, [(1, message(1, 100))])]);
    let mut uploader = super::wire::HttpUploader::new(
        &super::wire::Endpoint::loopback_for_tests(f.worker.port),
        "another-key-0123456789abcdef0123456789",
    );
    let state = State::open(&f.dir.path().join("state.sqlite3")).unwrap();
    let mail = f.mail.clone();
    let result = run::run(
        || mail.connect(),
        &mut uploader,
        &state,
        &job(&["INBOX"]),
        &mut Counts::default(),
        &AtomicBool::new(false),
        &mut Quiet,
    );
    assert_eq!(
        result,
        Err(Failure::Fatal(
            "Data Worker rejected the request (HTTP 404)".into()
        ))
    );
    assert_eq!(f.worker.state.lock().unwrap().rejected, 1);
}
