//! `pigeon data import` as a person runs it: the parts that need no Bridge, no platform and no
//! Data Worker. Made-up data only.

use std::process::{Command, Output};

fn pigeon(dir: &std::path::Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pigeon"))
        .args(args)
        .env("PIGEON_CONFIG_DIR", dir)
        .env("PIGEON_SECRETS", "file")
        .env_remove("PIGEON_MAIL_IMPORT_KEY")
        .env_remove("PIGEON_BRIDGE_PASSWORD")
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[test]
fn kinds_that_are_not_ready_are_refused_clearly() {
    let dir = tempfile::tempdir().unwrap();
    let out = pigeon(dir.path(), &["data", "import", "photos"]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("Photos is not available yet"),
        "{}",
        text(&out.stderr)
    );

    let out = pigeon(
        dir.path(),
        &["data", "import", "email", "--provider", "gmail"],
    );
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("Gmail is not available yet"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn a_question_without_a_terminal_names_the_flag_to_pass() {
    let dir = tempfile::tempdir().unwrap();
    let out = pigeon(dir.path(), &["data", "import"]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("not a terminal: pass it as a flag"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn flags_are_checked() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["data", "import", "--interval", "0"][..],
        &["data", "import", "--interval", "11"],
        &["data", "import", "--batch", "0"],
        &["data", "import", "--bridge-port", "0"],
        &["data", "import", "--all-folders", "--folder", "INBOX"],
    ] {
        let out = pigeon(dir.path(), args);
        assert_eq!(
            out.status.code(),
            Some(2),
            "{args:?}: {}",
            text(&out.stderr)
        );
    }
}

#[test]
fn resume_and_status_need_an_earlier_run() {
    let dir = tempfile::tempdir().unwrap();
    let out = pigeon(dir.path(), &["data", "import", "--resume"]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("no import to resume"),
        "{}",
        text(&out.stderr)
    );

    let out = pigeon(dir.path(), &["data", "import", "status"]);
    assert!(!out.status.success());
    assert!(
        text(&out.stderr).contains("no import runs yet"),
        "{}",
        text(&out.stderr)
    );
}

#[test]
fn status_prints_a_receipt_from_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let imports = dir.path().join("imports");
    std::fs::create_dir_all(imports.join("runs")).unwrap();
    let run = "0123456789abcdef0123456789abcdef";
    let receipt = serde_json::json!({
        "kind": "email_ingest",
        "provider": "proton-bridge",
        "endpoint": "https://data.example.test/data/mail-import",
        "terminal": {
            "run_id": run, "started_ms": 1_796_310_120_000_i64, "finished_ms": 1_796_310_305_000_i64,
            "outcome": "failed", "cleanup": null, "estimated_usd_micros": null,
            "counts": {"examined": 1204, "stored": 1000, "duplicates": 203, "failed": 1,
                       "bytes_read": 1_048_576, "bytes_written": 524_288}
        },
        "reason": "import interrupted after retry limit"
    });
    std::fs::write(imports.join("audit.jsonl"), format!("{receipt}\n")).unwrap();
    let saved = serde_json::json!({
        "run_id": run,
        "answers": {"kind": "email", "provider": "protonmail", "method": "bridge", "space": "home-a",
                    "data_origin": "https://data.example.test", "bridge_port": 1143,
                    "account": "user@example.test", "folders": ["INBOX", "Sent"], "interval": 0.25},
        "outcome": "failed",
        "audit": "stored"
    });
    std::fs::write(
        imports.join("runs").join(format!("{run}.json")),
        saved.to_string(),
    )
    .unwrap();

    for args in [
        &["data", "import", "status"][..],
        &["data", "import", "status", "01234567"],
    ] {
        let out = pigeon(dir.path(), args);
        let stdout = text(&out.stdout);
        assert!(out.status.success(), "{}", text(&out.stderr));
        for want in [
            &format!("Run          {run}")[..],
            "Outcome      failed",
            "Started      2026-12-03 15:02 UTC · took 3 min 05 s",
            "Space        home-a",
            "Source       Proton Mail via Bridge · user@example.test",
            "Folders      INBOX, Sent",
            "Messages     1,204 read · 1,000 stored · 203 duplicates · 1 failed",
            "Bytes        1.0 MiB read · 512.0 KiB stored",
            "Reason       import interrupted after retry limit",
            "Receipt      stored",
        ] {
            assert!(stdout.contains(want), "missing `{want}` in:\n{stdout}");
        }
    }
    let out = pigeon(dir.path(), &["data", "import", "status", "fedcba98"]);
    assert!(!out.status.success());
}
