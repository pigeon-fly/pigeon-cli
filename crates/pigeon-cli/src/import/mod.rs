//! `pigeon data import`: the wizard and its runs.

pub mod email;
pub mod wizard;

#[cfg(test)]
mod testing;

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, bail};
use clap::Args;
use pigeon_mail_sync::Mailstore;
use serde_json::{Value, json};

use crate::{
    config::{Config, Space},
    secrets::SecretStore,
};
use email::{
    run::Progress,
    summary,
    wire::{Endpoint, HttpUploader, Uploader},
};
use wizard::{Answers, SavedRun, Wizard, WizardEnv};

#[derive(Args, Default)]
pub struct ImportArgs {
    /// What to import (`email`).
    pub kind: Option<String>,
    /// The provider (`protonmail`).
    #[arg(long)]
    pub provider: Option<String>,
    /// How to read it (`bridge`).
    #[arg(long)]
    pub via: Option<String>,
    /// The space to import into.
    #[arg(long)]
    pub space: Option<String>,
    /// Continue the last (or named) run with its answers, from its checkpoints.
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub resume: Option<String>,
    /// Answer yes to confirmations (never skips a passkey).
    #[arg(long)]
    pub yes: bool,
    #[command(flatten)]
    pub source: Box<SourceArgs>,
}

/// Where to read and where to send (boxed: they make the command's arguments large).
#[derive(Args)]
pub struct SourceArgs {
    /// Proton Mail Bridge's IMAP port on 127.0.0.1.
    #[arg(long, default_value_t = wizard::BRIDGE_PORT, value_parser = clap::value_parser!(u16).range(1..))]
    pub bridge_port: u16,
    /// Bridge's exported TLS certificate (PEM), trusted for this connection only.
    #[arg(long, value_name = "PATH")]
    pub bridge_cert: Option<PathBuf>,
    /// The Bridge username (the account's address as Bridge shows it).
    #[arg(long)]
    pub account: Option<String>,
    /// Import every folder except All Mail (whose messages are all in other folders).
    #[arg(long, conflicts_with = "folder")]
    pub all_folders: bool,
    /// A folder to import (repeat for more).
    #[arg(long, value_name = "NAME")]
    pub folder: Vec<String>,
    /// The space's Data Worker origin (`https://…`); saved for the space once asked.
    #[arg(long, value_name = "URL")]
    pub data_origin: Option<String>,
    /// Seconds to pause after each message (0.1 to 10).
    #[arg(long, default_value_t = wizard::INTERVAL, value_parser = parse_interval)]
    pub interval: f64,
    /// Import at most this many messages in this run.
    #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
    pub batch: Option<u64>,
}

fn parse_interval(s: &str) -> std::result::Result<f64, String> {
    match s.parse::<f64>() {
        Ok(v) if (0.1..=10.0).contains(&v) => Ok(v),
        _ => Err("the interval must be a number of seconds from 0.1 to 10".into()),
    }
}

impl Default for SourceArgs {
    fn default() -> Self {
        Self {
            bridge_port: wizard::BRIDGE_PORT,
            bridge_cert: None,
            account: None,
            all_folders: false,
            folder: Vec::new(),
            data_origin: None,
            interval: wizard::INTERVAL,
            batch: None,
        }
    }
}

impl ImportArgs {
    /// The flags as wizard answers.
    pub fn answers(&self) -> Answers {
        let s = &self.source;
        Answers {
            kind: self.kind.clone(),
            provider: self.provider.clone(),
            method: self.via.clone(),
            space: self.space.clone(),
            data_origin: s.data_origin.clone(),
            bridge_port: s.bridge_port,
            bridge_cert: s.bridge_cert.clone(),
            cert_fingerprint: None,
            account: s.account.clone(),
            all_folders: s.all_folders,
            folders: s.folder.clone(),
            interval: s.interval,
            batch: s.batch,
        }
    }
}

/// `pigeon data import [--resume [RUN]]`.
pub fn run(args: ImportArgs) -> Result<()> {
    let mut env = RealEnv::new()?;
    let (answers, resume) = match &args.resume {
        Some(run) => {
            let dir = env.imports_dir()?;
            let saved = SavedRun::load(&dir, (!run.is_empty()).then_some(run.as_str()))?;
            eprintln!(
                "  Resuming the import into {} with its saved answers…",
                saved.answers.space.as_deref().unwrap_or("?")
            );
            (saved.answers, true)
        }
        None => (args.answers(), false),
    };
    let mut ui = crate::ui::Terminal;
    let finished = Wizard::new(answers, args.yes, resume, &mut ui, &mut env).run_all()?;
    match finished {
        None => Ok(()),
        Some(f) if f.ok() => Ok(()),
        Some(f) => match f.receipt.terminal.outcome.as_str() {
            "succeeded" => bail!(
                "the import finished, but the space did not store its receipt (audit {})",
                f.audit
            ),
            "cancelled" => bail!("import stopped; `pigeon data import --resume` continues it"),
            _ => bail!(
                "import failed: {}",
                f.receipt.reason.as_deref().unwrap_or("unknown error")
            ),
        },
    }
}

/// `pigeon data import status [RUN]`: a run's receipt from this Mac's journal.
pub fn status(run: Option<&str>) -> Result<()> {
    let dir = Config::dir()?.join("imports");
    for line in status_lines(&dir, run)? {
        println!("{line}");
    }
    Ok(())
}

/// The lines `status` prints.
pub fn status_lines(dir: &Path, run: Option<&str>) -> Result<Vec<String>> {
    let receipts = email::run::read_journal(&dir.join("audit.jsonl"))?;
    let receipt = match run {
        None => receipts
            .last()
            .context("no import runs yet: start one with `pigeon data import`")?,
        Some(id) => {
            let id = id.to_ascii_lowercase();
            let mut matching = receipts
                .iter()
                .filter(|r| r.terminal.run_id.starts_with(&id));
            let found = matching
                .next()
                .with_context(|| format!("no run `{id}` in this Mac's import journal"))?;
            if matching.any(|r| r.terminal.run_id != found.terminal.run_id) {
                bail!("`{id}` matches more than one run; give more of its id");
            }
            found
        }
    };
    let saved = SavedRun::load(dir, Some(&receipt.terminal.run_id)).ok();
    let t = &receipt.terminal;
    let c = &t.counts;
    let mut lines = vec![
        format!("Run          {}", t.run_id),
        format!("Outcome      {}", t.outcome),
        format!(
            "Started      {} · took {}",
            summary::date(t.started_ms),
            summary::duration(t.finished_ms - t.started_ms)
        ),
    ];
    if let Some(saved) = &saved {
        let a = &saved.answers;
        lines.push(format!(
            "Space        {}",
            a.space.as_deref().unwrap_or("?")
        ));
        lines.push(format!(
            "Source       Proton Mail via Bridge · {}",
            a.account.as_deref().unwrap_or("?")
        ));
        lines.push(format!("Folders      {}", a.folders.join(", ")));
    }
    lines.push(format!(
        "Destination  {}",
        receipt.endpoint.as_deref().unwrap_or("(none)")
    ));
    lines.push(format!(
        "Messages     {} read · {} stored · {} duplicates · {} failed",
        summary::count(c.examined),
        summary::count(c.stored),
        summary::count(c.duplicates),
        summary::count(c.failed)
    ));
    lines.push(format!(
        "Bytes        {} read · {} stored",
        summary::bytes(c.bytes_read),
        summary::bytes(c.bytes_written)
    ));
    if let Some(reason) = &receipt.reason {
        lines.push(format!("Reason       {reason}"));
    }
    if let Some(audit) = saved.as_ref().and_then(|s| s.audit.as_deref()) {
        lines.push(format!("Receipt      {audit}"));
    }
    Ok(lines)
}

/// The wizard's world: the config file, the secret store, the platform API, Bridge, the
/// Data Worker and the terminal.
struct RealEnv {
    store: Box<dyn SecretStore>,
}

impl RealEnv {
    fn new() -> Result<Self> {
        Ok(Self {
            store: crate::secrets::default_store()?,
        })
    }
}

static CANCEL: OnceLock<Arc<AtomicBool>> = OnceLock::new();

impl WizardEnv for RealEnv {
    fn config(&mut self) -> Result<Config> {
        Config::load()
    }

    fn save_config(&mut self, config: &Config) -> Result<()> {
        config.save()
    }

    fn secrets(&mut self) -> &dyn SecretStore {
        &*self.store
    }

    fn secrets_name(&self) -> &'static str {
        if cfg!(target_os = "macos") && std::env::var("PIGEON_SECRETS").as_deref() != Ok("file") {
            "Keychain"
        } else {
            "secrets file"
        }
    }

    fn var(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }

    fn email_status(&mut self, space: &Space) -> Result<Option<Value>> {
        let Ok(mut api) = crate::api::Api::signed_in(&space.host) else {
            return Ok(None);
        };
        api.call_tool("data_email_status", json!({ "instance": space.name }))
            .map(Some)
    }

    fn bridge_listening(&mut self, port: u16) -> bool {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(800)).is_ok()
    }

    fn read_file(&mut self, path: &Path) -> Result<Vec<u8>> {
        Ok(std::fs::read(path)?)
    }

    fn fingerprint(&mut self, pem: &[u8]) -> Result<String> {
        Ok(pigeon_mail_sync::session::fingerprint(pem)?)
    }

    fn connect_bridge(
        &mut self,
        port: u16,
        pem: &[u8],
        account: &str,
        password: &str,
    ) -> pigeon_mail_sync::Result<Box<dyn Mailstore>> {
        let mut session = pigeon_mail_sync::session::Session::connect_bridge(port, pem)?;
        session.login(account, password)?;
        Ok(Box::new(session))
    }

    fn uploader(&mut self, endpoint: &Endpoint, key: &str) -> Box<dyn Uploader> {
        Box::new(HttpUploader::new(endpoint, key))
    }

    fn imports_dir(&mut self) -> Result<PathBuf> {
        Ok(Config::dir()?.join("imports"))
    }

    fn cancel_flag(&mut self) -> Arc<AtomicBool> {
        CANCEL
            .get_or_init(|| {
                let flag = Arc::new(AtomicBool::new(false));
                let seen = flag.clone();
                // Without the handler, Ctrl-C keeps its default: the process ends, and the
                // uncommitted message is sent again on the next run.
                let _ = ctrlc::set_handler(move || {
                    if seen.swap(true, Ordering::SeqCst) {
                        std::process::exit(130);
                    }
                    eprintln!(
                        "\n  Stopping after the current message… (Ctrl-C again to quit at once)"
                    );
                });
                flag
            })
            .clone()
    }

    fn progress(&mut self, folders: &[(String, u32)]) -> Box<dyn Progress> {
        Box::new(email::progress::Bars::new(folders))
    }
}
