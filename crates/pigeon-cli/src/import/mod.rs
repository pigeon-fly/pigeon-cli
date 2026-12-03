//! `pigeon data import`: the wizard and its runs. (Agent C builds this.)

pub mod email;

use anyhow::Result;
use clap::Args;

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
    /// Continue the last (or named) run.
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub resume: Option<String>,
    /// Answer yes to confirmations (never skips a passkey).
    #[arg(long)]
    pub yes: bool,
}

pub fn run(args: ImportArgs) -> Result<()> {
    let _ = args;
    todo!("agent C")
}

pub fn status(run: Option<&str>) -> Result<()> {
    let _ = run;
    todo!("agent C")
}
