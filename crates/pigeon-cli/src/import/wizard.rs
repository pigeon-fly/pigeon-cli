//! The import wizard as a step machine: Kind → Provider → Method → Space → Checks → Source
//! setup → Folders → Plan → Run → Receipt. Each step reads the answers so far, takes its answer
//! from a flag (or a resumed run) when there is one and asks otherwise, and either moves on or
//! stops with a reason. Everything outside the process goes through [`WizardEnv`], so the
//! whole machine runs in tests with a script, a fake Bridge and a fake Data Worker.

use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

use anyhow::{Context, Result};
use pigeon_mail_sync::{Examined, Mailbox, Mailstore};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::email::{
    self, Finished, PROVIDER,
    run::{Job, Progress},
    summary,
    wire::{self, Endpoint, Uploader},
};
use crate::{
    config::{Config, DEFAULT_HOST, Space},
    secrets::{SecretStore, item},
    ui::{self, Prompter},
};

/// The default Bridge IMAP port.
pub const BRIDGE_PORT: u16 = 1143;
/// The default pause between messages, in seconds.
pub const INTERVAL: f64 = 0.25;
/// Connections tried before a run gives up.
const ATTEMPTS: u32 = 4;
/// The first retry's wait.
const BACKOFF: Duration = Duration::from_secs(5);

/// Every answer the wizard can be given; no secrets. A run's answers are saved so `--resume`
/// repeats it without asking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Answers {
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub provider: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub space: Option<String>,
    #[serde(default)]
    pub data_origin: Option<String>,
    pub bridge_port: u16,
    #[serde(default)]
    pub bridge_cert: Option<PathBuf>,
    /// The certificate's fingerprint the person trusted (a resumed run checks it again).
    #[serde(default)]
    pub cert_fingerprint: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub all_folders: bool,
    #[serde(default)]
    pub folders: Vec<String>,
    /// Seconds between messages.
    pub interval: f64,
    #[serde(default)]
    pub batch: Option<u64>,
}

impl Default for Answers {
    fn default() -> Self {
        Self {
            kind: None,
            provider: None,
            method: None,
            space: None,
            data_origin: None,
            bridge_port: BRIDGE_PORT,
            bridge_cert: None,
            cert_fingerprint: None,
            account: None,
            all_folders: false,
            folders: Vec::new(),
            interval: INTERVAL,
            batch: None,
        }
    }
}

/// The wizard's steps, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Kind,
    Provider,
    Method,
    Space,
    Checks,
    SourceSetup,
    Folders,
    Plan,
    Run,
    Receipt,
}

/// What a step decided.
#[derive(Debug)]
pub enum Flow {
    /// Go on to this step.
    Next(Step),
    /// Stop: the reason, for the person.
    Stop(String),
    /// The person said no at the plan; nothing was imported.
    Declined,
    /// The run ended.
    Done,
}

/// Everything the wizard reaches outside the process.
pub trait WizardEnv {
    fn config(&mut self) -> Result<Config>;
    fn save_config(&mut self, config: &Config) -> Result<()>;
    fn secrets(&mut self) -> &dyn SecretStore;
    /// Where secrets are kept, for questions ("the Keychain").
    fn secrets_name(&self) -> &'static str;
    /// An environment variable (`PIGEON_MAIL_IMPORT_KEY`, `PIGEON_BRIDGE_PASSWORD`).
    fn var(&self, name: &str) -> Option<String>;
    /// `data_email_status` for `space`; `None` when this Mac is not signed in to its platform.
    fn email_status(&mut self, space: &Space) -> Result<Option<Value>>;
    /// Whether something accepts TCP connections on `127.0.0.1:port`.
    fn bridge_listening(&mut self, port: u16) -> bool;
    fn read_file(&mut self, path: &Path) -> Result<Vec<u8>>;
    fn fingerprint(&mut self, pem: &[u8]) -> Result<String>;
    /// A logged-in, read-only Bridge session.
    fn connect_bridge(
        &mut self,
        port: u16,
        pem: &[u8],
        account: &str,
        password: &str,
    ) -> pigeon_mail_sync::Result<Box<dyn Mailstore>>;
    fn uploader(&mut self, endpoint: &Endpoint, key: &str) -> Box<dyn Uploader>;
    /// `<config dir>/imports`.
    fn imports_dir(&mut self) -> Result<PathBuf>;
    /// Set when the person presses Ctrl-C during the run.
    fn cancel_flag(&mut self) -> Arc<AtomicBool>;
    fn progress(&mut self, folders: &[(String, u32)]) -> Box<dyn Progress>;
}

/// A boxed session as a [`Mailstore`].
pub struct Boxed(pub Box<dyn Mailstore>);

impl Mailstore for Boxed {
    fn list(&mut self) -> pigeon_mail_sync::Result<Vec<Mailbox>> {
        self.0.list()
    }
    fn examine(&mut self, mailbox: &str) -> pigeon_mail_sync::Result<Examined> {
        self.0.examine(mailbox)
    }
    fn uid_search(&mut self, first: u32, last: u32) -> pigeon_mail_sync::Result<Vec<u32>> {
        self.0.uid_search(first, last)
    }
    fn size(&mut self, uid: u32) -> pigeon_mail_sync::Result<u64> {
        self.0.size(uid)
    }
    fn fetch_range(
        &mut self,
        uid: u32,
        offset: u64,
        len: u64,
    ) -> pigeon_mail_sync::Result<Vec<u8>> {
        self.0.fetch_range(uid, offset, len)
    }
    fn logout(&mut self) {
        self.0.logout()
    }
}

/// A run's saved answers (`last.json`, `runs/<run id>.json`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedRun {
    pub run_id: String,
    pub answers: Answers,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<String>,
}

impl SavedRun {
    /// The last run, or the named one, from `dir` (`<config dir>/imports`).
    pub fn load(dir: &Path, run: Option<&str>) -> Result<Self> {
        let path = match run {
            None => dir.join("last.json"),
            Some(id) if !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit()) => {
                dir.join("runs").join(format!("{id}.json"))
            }
            Some(id) => anyhow::bail!("`{id}` is not a run id (32 hex digits)"),
        };
        let text = std::fs::read(&path).map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => match run {
                None => {
                    anyhow::anyhow!("there is no import to resume yet: run `pigeon data import`")
                }
                Some(id) => anyhow::anyhow!("no saved import run `{id}`"),
            },
            _ => anyhow::Error::from(e).context(format!("reading {}", path.display())),
        })?;
        serde_json::from_slice(&text).with_context(|| format!("reading {}", path.display()))
    }

    /// Writes this run as the last one and under its id.
    pub fn save(&self, dir: &Path) -> Result<()> {
        let runs = dir.join("runs");
        crate::config::create_private_dir(&runs)?;
        let bytes = serde_json::to_vec_pretty(self)?;
        crate::config::write_private(&runs.join(format!("{}.json", self.run_id)), &bytes)?;
        crate::config::write_private(&dir.join("last.json"), &bytes)
    }
}

/// The wizard's state.
pub struct Wizard<'a> {
    pub answers: Answers,
    /// `--yes`, or a resumed run: confirmations answered yes.
    yes: bool,
    /// `--yes` itself: also answers whether to remember a secret the person typed (a resumed
    /// run without `--yes` still asks that).
    remember: bool,
    /// A resumed run: nothing is asked that the saved answers hold.
    resume: bool,
    ui: &'a mut dyn Prompter,
    env: &'a mut dyn WizardEnv,
    space: Option<Space>,
    endpoint: Option<Endpoint>,
    key: Option<String>,
    cert_pem: Vec<u8>,
    password: Option<String>,
    probe: Option<Box<dyn Mailstore>>,
    folder_counts: Vec<(String, u32)>,
    run_id: Option<String>,
    finished: Option<Finished>,
}

const KINDS: [(&str, &str, bool); 3] = [
    ("email", "Email", true),
    ("files", "Files from a bucket", false),
    ("photos", "Photos", false),
];
const PROVIDERS: [(&str, &str, bool); 4] = [
    ("protonmail", "Proton Mail", true),
    ("icloud", "iCloud Mail", false),
    ("gmail", "Gmail", false),
    ("fastmail", "Fastmail", false),
];
const METHODS: [(&str, &str, bool); 2] = [
    (
        "bridge",
        "Proton Mail Bridge (recommended: resumable, picks up new mail)",
        true,
    ),
    (
        "export",
        "A folder of .eml files exported from Proton",
        false,
    ),
];

fn labels(choices: &[(&str, &str, bool)]) -> Vec<String> {
    let width = choices
        .iter()
        .map(|c| c.1.chars().count())
        .max()
        .unwrap_or(0);
    choices
        .iter()
        .map(|(_, label, ready)| {
            if *ready {
                label.to_string()
            } else {
                format!("{label:<width$}   (soon)")
            }
        })
        .collect()
}

impl<'a> Wizard<'a> {
    pub fn new(
        answers: Answers,
        yes: bool,
        resume: bool,
        ui: &'a mut dyn Prompter,
        env: &'a mut dyn WizardEnv,
    ) -> Self {
        Self {
            answers,
            yes: yes || resume,
            remember: yes,
            resume,
            ui,
            env,
            space: None,
            endpoint: None,
            key: None,
            cert_pem: Vec::new(),
            password: None,
            probe: None,
            folder_counts: Vec::new(),
            run_id: None,
            finished: None,
        }
    }

    /// Runs every step; answers the finished run, or `None` when the person declined the plan.
    /// A stop is an error with its reason.
    pub fn run_all(mut self) -> Result<Option<Finished>> {
        let mut step = Step::Kind;
        loop {
            match self.step(step)? {
                Flow::Next(next) => step = next,
                Flow::Stop(reason) => {
                    if let Some(mut probe) = self.probe.take() {
                        probe.logout();
                    }
                    anyhow::bail!(reason)
                }
                Flow::Declined => {
                    self.ui.say("  Nothing imported.");
                    return Ok(None);
                }
                Flow::Done => return Ok(self.finished.take()),
            }
        }
    }

    /// Runs one step.
    pub fn step(&mut self, step: Step) -> Result<Flow> {
        match step {
            Step::Kind => self.choose(
                Step::Kind,
                "What do you want to import?",
                &KINDS,
                Step::Provider,
            ),
            Step::Provider => {
                self.choose(Step::Provider, "Which provider?", &PROVIDERS, Step::Method)
            }
            Step::Method => self.choose(
                Step::Method,
                "How should pigeon read Proton Mail?",
                &METHODS,
                Step::Space,
            ),
            Step::Space => self.space(),
            Step::Checks => self.checks(),
            Step::SourceSetup => self.source_setup(),
            Step::Folders => self.folders(),
            Step::Plan => self.plan(),
            Step::Run => self.run(),
            Step::Receipt => self.receipt(),
        }
    }

    fn slot(&mut self, step: Step) -> &mut Option<String> {
        match step {
            Step::Kind => &mut self.answers.kind,
            Step::Provider => &mut self.answers.provider,
            _ => &mut self.answers.method,
        }
    }

    fn choose(
        &mut self,
        step: Step,
        question: &str,
        choices: &[(&str, &str, bool)],
        next: Step,
    ) -> Result<Flow> {
        let given = self.slot(step).clone();
        let index = match given {
            Some(value) => {
                let value = value.to_ascii_lowercase();
                match choices
                    .iter()
                    .position(|c| c.0 == value || (value == "proton" && c.0 == "protonmail"))
                {
                    Some(i) => i,
                    None => {
                        let valid: Vec<&str> = choices.iter().map(|c| c.0).collect();
                        return Ok(Flow::Stop(format!(
                            "unknown choice `{value}`: one of {}",
                            valid.join(", ")
                        )));
                    }
                }
            }
            None => self.ui.select(question, &labels(choices), 0)?,
        };
        let (key, label, ready) = choices[index];
        if !ready {
            return Ok(Flow::Stop(format!(
                "{label} is not available yet in this version of pigeon; for now it imports Email from \
                 Proton Mail through Proton Mail Bridge."
            )));
        }
        *self.slot(step) = Some(key.to_string());
        Ok(Flow::Next(next))
    }

    fn space(&mut self) -> Result<Flow> {
        let config = self.env.config()?;
        let name = match self.answers.space.clone() {
            Some(name) => name,
            None if config.spaces.is_empty() => self.ui.text(
                "Into which space?",
                config.default_space.as_deref(),
                Some("its name, such as home-a"),
            )?,
            None => {
                let names: Vec<String> = config.spaces.iter().map(|s| s.name.clone()).collect();
                let default = config
                    .default_space
                    .as_ref()
                    .and_then(|d| names.iter().position(|n| n == d))
                    .unwrap_or(0);
                let i = self.ui.select("Into which space?", &names, default)?;
                names[i].clone()
            }
        };
        let name = name.trim().to_string();
        if name.is_empty() {
            return Ok(Flow::Stop("no space chosen: pass --space".into()));
        }
        let space = match config.space(&name) {
            Some(s) => s.clone(),
            None => Space {
                name: name.clone(),
                host: DEFAULT_HOST.to_string(),
                data_origin: None,
            },
        };
        self.answers.space = Some(name);
        self.space = Some(space);
        Ok(Flow::Next(Step::Checks))
    }

    fn checks(&mut self) -> Result<Flow> {
        let space = self.space.clone().context("no space")?;
        self.ui.say("");
        self.ui.say(&format!("  Checking {}…", space.name));
        match self.env.email_status(&space) {
            Ok(None) => self.ui.say(&format!(
                "  ! not signed in; skipping the space's checks (`pigeon space authorize` signs this Mac in to {})",
                space.host
            )),
            Ok(Some(status)) => match status.get("enabled").and_then(Value::as_bool) {
                Some(false) => {
                    return Ok(Flow::Stop(format!(
                        "Data Ingest Email is off in {0}. Enable it in Settings › Data (needs your passkey), then run again.",
                        space.name
                    )));
                }
                Some(true) => self.ui.say("  ✔ Data Ingest Email is on"),
                None => self.ui.say("  ! the space did not say whether Data Ingest Email is on; continuing"),
            },
            Err(e) => return Ok(Flow::Stop(format!("could not check {}: {e:#}", space.name))),
        }

        // Where to send: the space's Data Worker origin.
        let origin = match (&self.answers.data_origin, &space.data_origin) {
            (Some(o), _) => o.clone(),
            (None, Some(saved)) => saved.clone(),
            (None, None) => {
                let o = self.ui.text(
                    &format!("{}'s Data Worker address", space.name),
                    None,
                    Some("an https:// origin, such as https://data.example.test"),
                )?;
                if let Err(e) = Endpoint::parse(&o) {
                    return Ok(Flow::Stop(e));
                }
                let mut config = self.env.config()?;
                let mut saved = config
                    .space(&space.name)
                    .cloned()
                    .unwrap_or_else(|| space.clone());
                saved.data_origin = Some(o.trim().to_string());
                config.upsert_space(saved);
                self.env.save_config(&config)?;
                o
            }
        };
        let endpoint = match Endpoint::parse(&origin) {
            Ok(e) => e,
            Err(e) => return Ok(Flow::Stop(e)),
        };
        self.answers.data_origin = Some(endpoint.origin().to_string());
        self.endpoint = Some(endpoint);

        // The space's mail-import key (until passkey-approved upload grants exist).
        let name = item::mail_import_key(&space.name);
        let (key, prompted) = match self.env.var("PIGEON_MAIL_IMPORT_KEY") {
            Some(k) => (k, false),
            None => match self.env.secrets().get(&name)? {
                Some(k) => (k, false),
                None => (
                    self.ui.password(
                        &format!("{}'s mail-import key", space.name),
                        Some("the space's MAIL_IMPORT_KEY; at least 32 characters"),
                    )?,
                    true,
                ),
            },
        };
        if let Err(e) = wire::check_key(&key) {
            return Ok(Flow::Stop(e));
        }
        if prompted {
            let question = format!(
                "Remember the mail-import key in the {}?",
                self.env.secrets_name()
            );
            if ui::confirm(self.ui, self.remember, &question, true)? {
                self.env.secrets().set(&name, &key)?;
            }
        }
        self.key = Some(key);
        Ok(Flow::Next(Step::SourceSetup))
    }

    fn source_setup(&mut self) -> Result<Flow> {
        let port = self.answers.bridge_port;
        self.ui.say("");
        self.ui.say("  Looking for Proton Mail Bridge…");
        if !self.env.bridge_listening(port) {
            return Ok(Flow::Stop(format!(
                "Proton Mail Bridge is not listening on 127.0.0.1:{port}. Open the Bridge app, sign in to \
                 your Proton account and leave it running during the import. If Bridge uses another IMAP \
                 port (Bridge › Settings › Advanced › Default ports), pass --bridge-port. (Importing a \
                 folder of exported .eml files instead is coming soon.)"
            )));
        }
        self.ui.say(&format!(
            "  ✔ Bridge is listening on 127.0.0.1:{port} (STARTTLS)"
        ));

        let path = match self.answers.bridge_cert.clone() {
            Some(p) => p,
            None => PathBuf::from(self.ui.text(
                "Bridge certificate",
                None,
                Some("Bridge › Settings › Advanced › Export TLS certificates; give the cert.pem file"),
            )?),
        };
        let path = expand_home(&path);
        let pem = match self.env.read_file(&path) {
            Ok(p) => p,
            Err(e) => {
                return Ok(Flow::Stop(format!(
                    "could not read the certificate {}: {e:#}",
                    path.display()
                )));
            }
        };
        let fp = match self.env.fingerprint(&pem) {
            Ok(fp) => fp,
            Err(e) => {
                return Ok(Flow::Stop(format!(
                    "{} is not a usable certificate: {e:#}",
                    path.display()
                )));
            }
        };
        match (&self.answers.cert_fingerprint, self.resume) {
            (Some(saved), true) if *saved == fp => self.ui.say(&format!(
                "  ✔ Bridge certificate SHA-256 {fp} (trusted before)"
            )),
            (Some(_), true) => {
                return Ok(Flow::Stop(format!(
                    "Bridge's certificate changed since the last run (now SHA-256 {fp}). Run `pigeon data import` \
                     again to check and trust it."
                )));
            }
            _ => {
                if !ui::confirm(
                    self.ui,
                    self.yes,
                    &format!("SHA-256 {fp} — trust this certificate?"),
                    true,
                )? {
                    return Ok(Flow::Stop(
                        "certificate not trusted: export Bridge's certificate again and compare its fingerprint".into(),
                    ));
                }
            }
        }
        self.answers.bridge_cert = Some(path);
        self.answers.cert_fingerprint = Some(fp);
        self.cert_pem = pem;

        let account = match self.answers.account.clone() {
            Some(a) => a,
            None => self.ui.text(
                "Bridge username",
                None,
                Some("as Bridge shows it for the account"),
            )?,
        };
        let account = account.trim().to_string();
        if account.is_empty() {
            return Ok(Flow::Stop(
                "no Bridge username given: pass --account".into(),
            ));
        }
        self.answers.account = Some(account.clone());

        let name = item::bridge_password(&account);
        let (password, source) = match self.env.var("PIGEON_BRIDGE_PASSWORD") {
            Some(p) => (p, Secret::Environment),
            None => match self.env.secrets().get(&name)? {
                Some(p) => (p, Secret::Saved),
                None => (
                    self.ui.password(
                        "Bridge password",
                        Some("Bridge's generated password for this account, not your Proton password"),
                    )?,
                    Secret::Prompted,
                ),
            },
        };
        match self
            .env
            .connect_bridge(port, &self.cert_pem, &account, &password)
        {
            Ok(session) => self.probe = Some(session),
            Err(pigeon_mail_sync::Error::Auth) => {
                let mut reason = "Bridge refused the username or password. Use the password Bridge shows for \
                                  this account (Bridge › the account › Mailbox details), not your Proton password."
                    .to_string();
                if source == Secret::Saved {
                    self.env.secrets().delete(&name)?;
                    reason
                        .push_str(" The saved Bridge password was removed; run again to enter it.");
                }
                return Ok(Flow::Stop(reason));
            }
            Err(e) => {
                return Ok(Flow::Stop(format!(
                    "could not open a session with Bridge: {e}"
                )));
            }
        }
        self.ui
            .say(&format!("  ✔ Signed in to Bridge as {account}"));
        if source == Secret::Prompted {
            let question = format!(
                "Remember the Bridge login in the {}?",
                self.env.secrets_name()
            );
            if ui::confirm(self.ui, self.remember, &question, true)? {
                self.env.secrets().set(&name, &password)?;
            }
        }
        self.password = Some(password);
        Ok(Flow::Next(Step::Folders))
    }

    fn folders(&mut self) -> Result<Flow> {
        self.ui.say("");
        self.ui.say("  Reading folders (read-only, EXAMINE)…");
        let probe = self.probe.as_mut().context("no Bridge session")?;
        let listed = match probe.list() {
            Ok(l) => l,
            Err(e) => return Ok(Flow::Stop(format!("could not list Bridge's folders: {e}"))),
        };
        let mut found = Vec::with_capacity(listed.len());
        for mailbox in &listed {
            match probe.examine(&mailbox.name) {
                Ok(e) => found.push((mailbox.clone(), e.exists)),
                Err(e) => {
                    return Ok(Flow::Stop(format!(
                        "could not read folder {}: {e}",
                        mailbox.name
                    )));
                }
            }
        }
        if let Some(mut probe) = self.probe.take() {
            probe.logout();
        }
        let is_all = |m: &Mailbox| {
            m.special_use
                .iter()
                .any(|s| s.eq_ignore_ascii_case("\\All"))
        };
        let defaults: Vec<usize> = (0..found.len()).filter(|&i| !is_all(&found[i].0)).collect();

        let chosen: Vec<usize> = if !self.answers.folders.is_empty() {
            let mut chosen = Vec::new();
            for wanted in &self.answers.folders {
                match found.iter().position(|(m, _)| &m.name == wanted) {
                    Some(i) => chosen.push(i),
                    None => {
                        let names: Vec<&str> = found.iter().map(|(m, _)| m.name.as_str()).collect();
                        return Ok(Flow::Stop(format!(
                            "Bridge has no folder `{wanted}`; its folders are: {}",
                            names.join(", ")
                        )));
                    }
                }
            }
            chosen
        } else if self.answers.all_folders {
            defaults.clone()
        } else {
            let width = found
                .iter()
                .map(|(m, _)| m.name.chars().count())
                .max()
                .unwrap_or(0);
            let options: Vec<String> = found
                .iter()
                .map(|(m, n)| {
                    if is_all(m) {
                        format!(
                            "{:<width$}   (skipped by default: every message is in another folder)",
                            m.name
                        )
                    } else {
                        format!(
                            "{:<width$}   {:>9} messages",
                            m.name,
                            summary::count(u64::from(*n))
                        )
                    }
                })
                .collect();
            self.ui
                .multi_select("Folders to import", &options, &defaults)?
        };
        if chosen.is_empty() {
            return Ok(Flow::Stop("no folders chosen; nothing to import".into()));
        }
        self.answers.folders = chosen.iter().map(|&i| found[i].0.name.clone()).collect();
        self.folder_counts = chosen
            .iter()
            .map(|&i| (found[i].0.name.clone(), found[i].1))
            .collect();
        let total_listed = found.len();
        self.ui.say(&format!(
            "  {} of {total_listed} folders chosen",
            chosen.len()
        ));
        Ok(Flow::Next(Step::Plan))
    }

    fn plan(&mut self) -> Result<Flow> {
        let space = self.answers.space.clone().unwrap_or_default();
        let messages: u64 = self.folder_counts.iter().map(|(_, n)| u64::from(*n)).sum();
        let rule = "─".repeat(57);
        let mut pace = format!("{} s between messages", self.answers.interval);
        if let Some(b) = self.answers.batch {
            pace.push_str(&format!(
                ", at most {} messages this run",
                summary::count(b)
            ));
        }
        let lines = [
            String::new(),
            format!("  ── Plan {}", "─".repeat(49)),
            format!("  Space         {space}"),
            format!(
                "  Source        Proton Mail via Bridge · {}",
                self.answers.account.as_deref().unwrap_or_default()
            ),
            format!(
                "  Folders       {} · {} messages",
                self.answers.folders.join(", "),
                summary::count(messages)
            ),
            format!(
                "  Destination   {}",
                self.answers.data_origin.as_deref().unwrap_or_default()
            ),
            "  Mode          live (read-only on Proton; nothing moved, flagged or deleted)"
                .to_string(),
            format!("  Signing       uploads are signed with {space}'s mail-import key;"),
            "                passkey-approved upload grants come in a later version".to_string(),
            format!("  Pace          {pace}"),
            format!("  {rule}"),
        ];
        for line in &lines {
            self.ui.say(line);
        }
        if ui::confirm(self.ui, self.yes, "Start?", true)? {
            Ok(Flow::Next(Step::Run))
        } else {
            Ok(Flow::Declined)
        }
    }

    fn run(&mut self) -> Result<Flow> {
        let dir = self.env.imports_dir()?;
        let run_id = email::run::new_run_id();
        SavedRun {
            run_id: run_id.clone(),
            answers: self.answers.clone(),
            outcome: None,
            audit: None,
        }
        .save(&dir)?;
        let endpoint = self.endpoint.clone().context("no destination")?;
        let key = self.key.clone().context("no key")?;
        let password = self.password.clone().context("no Bridge password")?;
        let account = self.answers.account.clone().unwrap_or_default();
        let job = Job {
            endpoint: endpoint.endpoint(),
            provider: PROVIDER.into(),
            server: PROVIDER.into(),
            account: account.clone(),
            mailboxes: self.answers.folders.clone(),
            interval: Duration::from_secs_f64(self.answers.interval.max(0.0)),
            batch: self.answers.batch,
            attempts: ATTEMPTS,
            backoff: BACKOFF,
        };
        let mut uploader = self.env.uploader(&endpoint, &key);
        let cancel = self.env.cancel_flag();
        let mut progress = self.env.progress(&self.folder_counts);
        let port = self.answers.bridge_port;
        let pem = self.cert_pem.clone();
        let env = &mut *self.env;
        self.ui.say("");
        let finished = email::execute(
            || {
                env.connect_bridge(port, &pem, &account, &password)
                    .map(Boxed)
            },
            &mut *uploader,
            &dir,
            &job,
            &run_id,
            &cancel,
            &mut *progress,
        )?;
        self.run_id = Some(run_id);
        self.finished = Some(finished);
        Ok(Flow::Next(Step::Receipt))
    }

    fn receipt(&mut self) -> Result<Flow> {
        let finished = self.finished.as_ref().context("no run")?;
        for line in summary::finished(&finished.receipt, &finished.audit) {
            self.ui.say(&line);
        }
        let dir = self.env.imports_dir()?;
        SavedRun {
            run_id: self.run_id.clone().unwrap_or_default(),
            answers: self.answers.clone(),
            outcome: Some(finished.receipt.terminal.outcome.clone()),
            audit: Some(finished.audit.clone()),
        }
        .save(&dir)?;
        Ok(Flow::Done)
    }
}

#[derive(PartialEq, Eq)]
enum Secret {
    Environment,
    Saved,
    Prompted,
}

/// `~/x` → `$HOME/x`.
fn expand_home(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => path.to_path_buf(),
    }
}

#[cfg(test)]
#[path = "wizard_tests.rs"]
mod tests;
