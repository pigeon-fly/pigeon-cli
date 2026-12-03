//! `pigeon`: a command-line client for Pigeon spaces.

mod api;
mod auth;
mod config;
mod import;
mod secrets;
mod space;
mod ui;

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "pigeon",
    version,
    about = "A command-line client for Pigeon spaces"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sign in to spaces and choose the default one.
    #[command(subcommand)]
    Space(SpaceCommand),
    /// Bring data into a space.
    #[command(subcommand)]
    Data(DataCommand),
}

#[derive(Subcommand)]
pub enum SpaceCommand {
    /// Sign this Mac in to a platform with your passkey (OAuth in your browser).
    Authorize(space::AuthorizeArgs),
    /// The spaces you can use; the default is marked.
    List,
    /// Who this CLI acts for, and its token's state.
    Status,
    /// Make a space the default.
    Use {
        /// The space's name, such as `home-a`.
        name: String,
    },
    /// Forget this Mac's sign-in.
    Signout(space::SignoutArgs),
}

#[derive(Subcommand)]
pub enum DataCommand {
    /// Import data with an interactive wizard (or flags).
    Import(ImportCommand),
}

#[derive(Args)]
pub struct ImportCommand {
    #[command(subcommand)]
    pub status: Option<ImportSub>,
    #[command(flatten)]
    pub args: import::ImportArgs,
}

#[derive(Subcommand)]
pub enum ImportSub {
    /// Progress and totals of a run (the last one by default).
    Status {
        /// The run id.
        run: Option<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Space(c) => space::run(c),
        Command::Data(DataCommand::Import(c)) => match c.status {
            Some(ImportSub::Status { run }) => import::status(run.as_deref()),
            None => import::run(c.args),
        },
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::FAILURE
        }
    }
}
