//! The wizard driven by a script, against a fake Bridge and a fake Data Worker. Made-up data.

use std::sync::atomic::Ordering;

use super::*;
use crate::{
    import::{
        ImportArgs, SourceArgs,
        testing::{
            ACCOUNT, CERT_PATH, FINGERPRINT, FakeBox, FakeEnv, FakeMail, FakeWorker, KEY, message,
        },
    },
    ui::{Answer, Scripted},
};

const PASSWORD: &str = "bridge-generated-password";

struct World {
    worker: FakeWorker,
    env: FakeEnv,
    _dir: tempfile::TempDir,
}

fn world() -> World {
    let mut all = FakeBox::new(
        "All Mail",
        9,
        [
            (1, message(1, 300)),
            (2, message(2, 400)),
            (3, message(3, 500)),
        ],
    );
    all.special_use = vec!["\\All".into()];
    let mut sent = FakeBox::new("Sent", 8, [(1, message(3, 500))]);
    sent.special_use = vec!["\\Sent".into()];
    let mail = FakeMail::new(vec![
        FakeBox::new("INBOX", 7, [(1, message(1, 300)), (2, message(2, 400))]),
        sent,
        all,
    ]);
    let worker = FakeWorker::start();
    let dir = tempfile::tempdir().unwrap();
    let env = FakeEnv::new(mail, &worker, dir.path());
    World {
        worker,
        env,
        _dir: dir,
    }
}

fn run(
    w: &mut World,
    answers: Answers,
    yes: bool,
    resume: bool,
    ui: &mut Scripted,
) -> Result<Option<Finished>> {
    Wizard::new(answers, yes, resume, ui, &mut w.env).run_all()
}

fn interactive_script() -> Vec<Answer> {
    vec![
        Answer::Choose("Email".into()),
        Answer::Default, // Proton Mail
        Answer::Default, // Bridge
        Answer::Default, // the default space, home-a
        Answer::Text("https://data.example.test".into()),
        Answer::Password(KEY.into()),
        Answer::Confirm(true), // remember the key
        Answer::Text(CERT_PATH.into()),
        Answer::Default, // trust the certificate
        Answer::Text(ACCOUNT.into()),
        Answer::Password(PASSWORD.into()),
        Answer::Confirm(false), // do not remember the Bridge login
        Answer::Default,        // every folder but All Mail
        Answer::Confirm(true),  // start
    ]
}

#[test]
fn an_interactive_run_asks_everything_once_and_imports() {
    let mut w = world();
    let mut ui = Scripted::new(interactive_script());
    let finished = run(&mut w, Answers::default(), false, false, &mut ui)
        .unwrap()
        .unwrap();
    assert_eq!(ui.remaining(), 0, "every scripted answer was used");
    assert!(finished.ok(), "{finished:?}");
    assert_eq!(finished.receipt.terminal.counts.examined, 3);
    assert_eq!(finished.receipt.terminal.counts.duplicates, 0);

    // The questions, in the design's order.
    assert_eq!(
        ui.asked,
        vec![
            "What do you want to import?",
            "Which provider?",
            "How should pigeon read Proton Mail?",
            "Into which space?",
            "home-a's Data Worker address",
            "home-a's mail-import key",
            "Remember the mail-import key in the Keychain?",
            "Bridge certificate",
            &format!("SHA-256 {FINGERPRINT} — trust this certificate?"),
            "Bridge username",
            "Bridge password",
            "Remember the Bridge login in the Keychain?",
            "Folders to import",
            "Start?",
        ]
    );
    let said = ui.said.join("\n");
    assert!(said.contains("✔ Data Ingest Email is on"));
    assert!(said.contains("✔ Bridge is listening on 127.0.0.1:1143 (STARTTLS)"));
    assert!(said.contains("Signing       uploads are signed with home-a's mail-import key;"));
    assert!(said.contains("passkey-approved upload grants come in a later version"));
    assert!(said.contains("Folders       INBOX, Sent · 3 messages"));
    assert!(said.contains("✔ Done in"));
    assert!(
        !said.contains(KEY) && !said.contains(PASSWORD),
        "no secret is ever shown"
    );

    // All Mail was left out; every message went to the worker once.
    let commits = w.worker.state.lock().unwrap().commits.clone();
    let boxes: Vec<&str> = commits
        .iter()
        .map(|c| c.source["mailbox"].as_str().unwrap())
        .collect();
    assert_eq!(boxes, vec!["INBOX", "INBOX", "Sent"]);

    // The data origin is saved for the space; the key in the store; the Bridge login not.
    assert_eq!(
        w.env.config.space("home-a").unwrap().data_origin.as_deref(),
        Some("https://data.example.test")
    );
    assert_eq!(
        w.env
            .secrets
            .get(&item::mail_import_key("home-a"))
            .unwrap()
            .as_deref(),
        Some(KEY)
    );
    assert_eq!(
        w.env.secrets.get(&item::bridge_password(ACCOUNT)).unwrap(),
        None
    );

    // The answers are saved without secrets.
    let last = std::fs::read_to_string(w.env.dir.join("last.json")).unwrap();
    assert!(!last.contains(KEY) && !last.contains(PASSWORD));
    let saved = SavedRun::load(&w.env.dir, None).unwrap();
    assert_eq!(saved.run_id, finished.receipt.terminal.run_id);
    assert_eq!(saved.outcome.as_deref(), Some("succeeded"));
    assert_eq!(saved.audit.as_deref(), Some("stored"));
    assert_eq!(saved.answers.folders, vec!["INBOX", "Sent"]);
    assert_eq!(saved.answers.cert_fingerprint.as_deref(), Some(FINGERPRINT));
    assert_eq!(
        SavedRun::load(&w.env.dir, Some(&saved.run_id)).unwrap(),
        saved
    );

    // `--resume` asks nothing, and sends only what is new.
    w.env.mail.with_box("INBOX", |b| {
        b.messages.insert(3, message(30, 700));
        b.uid_next = 4;
    });
    w.env
        .vars
        .insert("PIGEON_BRIDGE_PASSWORD".into(), PASSWORD.into());
    let mut ui = Scripted::new([]);
    let again = run(&mut w, saved.answers, false, true, &mut ui)
        .unwrap()
        .unwrap();
    assert!(again.ok());
    assert!(ui.asked.is_empty(), "asked {:?}", ui.asked);
    assert_eq!(again.receipt.terminal.counts.examined, 1);
    assert_eq!(w.worker.state.lock().unwrap().commits.len(), 4);

    // `status` reads the journal.
    let lines = crate::import::status_lines(&w.env.dir, None)
        .unwrap()
        .join("\n");
    assert!(lines.contains(&again.receipt.terminal.run_id));
    assert!(lines.contains("Messages     1 read · 1 stored · 0 duplicates · 0 failed"));
    assert!(lines.contains("Receipt      stored"));
    let first = &finished.receipt.terminal.run_id[..8];
    let lines = crate::import::status_lines(&w.env.dir, Some(first))
        .unwrap()
        .join("\n");
    assert!(lines.contains("Messages     3 read · 3 stored"));
    assert!(crate::import::status_lines(&w.env.dir, Some("ffffffff")).is_err());
}

fn flags() -> ImportArgs {
    ImportArgs {
        kind: Some("email".into()),
        provider: Some("protonmail".into()),
        via: Some("bridge".into()),
        space: Some("home-a".into()),
        yes: true,
        source: Box::new(SourceArgs {
            data_origin: Some("https://data.example.test".into()),
            bridge_cert: Some(CERT_PATH.into()),
            account: Some(ACCOUNT.into()),
            all_folders: true,
            interval: 0.1,
            ..SourceArgs::default()
        }),
        ..ImportArgs::default()
    }
}

#[test]
fn flags_and_yes_answer_every_step() {
    let mut w = world();
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    w.env
        .vars
        .insert("PIGEON_BRIDGE_PASSWORD".into(), PASSWORD.into());
    let mut ui = Scripted::new([]);
    let f = flags();
    let finished = run(&mut w, f.answers(), f.yes, false, &mut ui)
        .unwrap()
        .unwrap();
    assert!(finished.ok());
    assert!(ui.asked.is_empty(), "asked {:?}", ui.asked);
    assert_eq!(finished.receipt.terminal.counts.examined, 3);
    // Secrets from the environment are not saved.
    assert!(w.env.secrets.0.borrow().is_empty());
    assert_eq!(w.env.saved_configs, 0);
}

#[test]
fn named_folders_and_a_batch_cap() {
    let mut w = world();
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    w.env
        .vars
        .insert("PIGEON_BRIDGE_PASSWORD".into(), PASSWORD.into());
    let mut f = flags();
    f.source.all_folders = false;
    f.source.folder = vec!["Sent".into(), "INBOX".into()];
    f.source.batch = Some(2);
    let finished = run(&mut w, f.answers(), true, false, &mut Scripted::new([]))
        .unwrap()
        .unwrap();
    assert!(finished.ok());
    let commits = w.worker.state.lock().unwrap().commits.clone();
    let boxes: Vec<&str> = commits
        .iter()
        .map(|c| c.source["mailbox"].as_str().unwrap())
        .collect();
    assert_eq!(boxes, vec!["Sent", "INBOX"]);

    f.source.folder = vec!["Nope".into()];
    let err = run(&mut w, f.answers(), true, false, &mut Scripted::new([]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("Bridge has no folder `Nope`"), "{err}");
}

#[test]
fn soon_choices_are_refused_clearly() {
    let mut w = world();
    let a = Answers {
        kind: Some("photos".into()),
        ..Answers::default()
    };
    let err = run(&mut w, a, false, false, &mut Scripted::new([]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("Photos is not available yet"), "{err}");

    let mut ui = Scripted::new([Answer::Select(0), Answer::Choose("Gmail".into())]);
    let err = run(&mut w, Answers::default(), false, false, &mut ui)
        .unwrap_err()
        .to_string();
    assert!(err.contains("Gmail is not available yet"), "{err}");

    let a = Answers {
        method: Some("export".into()),
        ..Answers::default()
    };
    let err = run(
        &mut w,
        a,
        false,
        false,
        &mut Scripted::new([Answer::Default, Answer::Default]),
    )
    .unwrap_err();
    assert!(
        err.to_string()
            .contains("A folder of .eml files exported from Proton is not available yet")
    );

    let a = Answers {
        provider: Some("hotmail".into()),
        ..Answers::default()
    };
    let err = run(
        &mut w,
        a,
        false,
        false,
        &mut Scripted::new([Answer::Default]),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("unknown choice `hotmail`"), "{err}");
}

#[test]
fn a_space_with_email_off_stops_with_where_to_turn_it_on() {
    let mut w = world();
    w.env.email_status = Some(serde_json::json!({"instance": "home-a", "enabled": false}));
    let err = run(
        &mut w,
        flags().answers(),
        true,
        false,
        &mut Scripted::new([]),
    )
    .unwrap_err()
    .to_string();
    assert_eq!(
        err,
        "Data Ingest Email is off in home-a. Enable it in Settings › Data (needs your passkey), then run again."
    );
}

#[test]
fn not_signed_in_warns_and_goes_on() {
    let mut w = world();
    w.env.email_status = None;
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    w.env
        .vars
        .insert("PIGEON_BRIDGE_PASSWORD".into(), PASSWORD.into());
    let mut ui = Scripted::new([]);
    let finished = run(&mut w, flags().answers(), true, false, &mut ui)
        .unwrap()
        .unwrap();
    assert!(finished.ok());
    assert!(
        ui.said
            .iter()
            .any(|l| l.contains("not signed in; skipping the space's checks"))
    );
}

#[test]
fn bridge_not_running_says_how_to_start_it() {
    let mut w = world();
    w.env.bridge_open = false;
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    let err = run(
        &mut w,
        flags().answers(),
        true,
        false,
        &mut Scripted::new([]),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("not listening on 127.0.0.1:1143"), "{err}");
    assert!(err.contains("Open the Bridge app"), "{err}");
}

#[test]
fn bad_destination_and_short_key_stop() {
    let mut w = world();
    let mut f = flags();
    f.source.data_origin = Some("http://data.example.test".into());
    let err = run(&mut w, f.answers(), true, false, &mut Scripted::new([]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("must be an HTTPS origin"), "{err}");

    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), "too-short".into());
    let err = run(
        &mut w,
        flags().answers(),
        true,
        false,
        &mut Scripted::new([]),
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("at least 32 bytes"), "{err}");
}

#[test]
fn a_saved_bridge_password_that_fails_is_forgotten() {
    let mut w = world();
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    w.env
        .secrets
        .set(&item::bridge_password(ACCOUNT), "old-password")
        .unwrap();
    let err = run(
        &mut w,
        flags().answers(),
        true,
        false,
        &mut Scripted::new([]),
    )
    .unwrap_err()
    .to_string();
    assert!(
        err.contains("Bridge refused the username or password"),
        "{err}"
    );
    assert!(err.contains("saved Bridge password was removed"), "{err}");
    assert_eq!(
        w.env.secrets.get(&item::bridge_password(ACCOUNT)).unwrap(),
        None
    );
}

#[test]
fn an_untrusted_or_changed_certificate_stops() {
    let mut w = world();
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    let mut f = flags();
    f.yes = false;
    let mut ui = Scripted::new([Answer::Confirm(false)]);
    let err = run(&mut w, f.answers(), false, false, &mut ui)
        .unwrap_err()
        .to_string();
    assert!(err.contains("certificate not trusted"), "{err}");

    let mut a = flags().answers();
    a.cert_fingerprint = Some("00:11".into());
    let err = run(&mut w, a, false, true, &mut Scripted::new([]))
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("certificate changed since the last run"),
        "{err}"
    );
}

#[test]
fn declining_the_plan_imports_nothing() {
    let mut w = world();
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    w.env
        .vars
        .insert("PIGEON_BRIDGE_PASSWORD".into(), PASSWORD.into());
    let mut f = flags();
    f.yes = false;
    let mut ui = Scripted::new([Answer::Default, Answer::Confirm(false)]);
    assert!(
        run(&mut w, f.answers(), false, false, &mut ui)
            .unwrap()
            .is_none()
    );
    assert_eq!(w.worker.state.lock().unwrap().requests, 0);
    assert!(!w.env.dir.join("last.json").exists());
}

#[test]
fn ctrl_c_during_the_run_is_a_cancelled_receipt() {
    let mut w = world();
    w.env
        .vars
        .insert("PIGEON_MAIL_IMPORT_KEY".into(), KEY.into());
    w.env
        .vars
        .insert("PIGEON_BRIDGE_PASSWORD".into(), PASSWORD.into());
    w.env.cancel.store(true, Ordering::SeqCst);
    let finished = run(
        &mut w,
        flags().answers(),
        true,
        false,
        &mut Scripted::new([]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(finished.receipt.terminal.outcome, "cancelled");
    assert!(!finished.ok());
    assert_eq!(
        finished.audit, "stored",
        "the receipt still reaches the space"
    );
}

#[test]
fn resume_needs_a_saved_run() {
    let dir = tempfile::tempdir().unwrap();
    let err = SavedRun::load(dir.path(), None).unwrap_err().to_string();
    assert!(err.contains("no import to resume"), "{err}");
    assert!(SavedRun::load(dir.path(), Some("../etc")).is_err());
}
