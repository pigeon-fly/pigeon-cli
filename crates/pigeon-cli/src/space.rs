//! `pigeon space …`. (Agent B builds this.)

use anyhow::Result;
use clap::Args;

use crate::SpaceCommand;

#[derive(Args)]
pub struct AuthorizeArgs {
    /// The platform origin.
    #[arg(long, default_value = crate::config::DEFAULT_HOST)]
    pub host: String,
    /// The space to make the default after signing in.
    #[arg(long)]
    pub space: Option<String>,
    /// Print the sign-in URL instead of opening the browser.
    #[arg(long)]
    pub no_browser: bool,
}

#[derive(Args)]
pub struct SignoutArgs {
    /// Also tell the platform to forget this Mac's client.
    #[arg(long)]
    pub revoke: bool,
}

pub fn run(command: SpaceCommand) -> Result<()> {
    let _ = command;
    todo!("agent B")
}
