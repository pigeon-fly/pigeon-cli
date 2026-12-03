//! Email import: Proton Mail through Bridge, sent to the space's Data Worker with the staged
//! mail-import protocol.

pub mod progress;
pub mod run;
pub mod state;
pub mod summary;
pub mod wire;

#[cfg(test)]
mod tests;

use std::{path::Path, sync::atomic::AtomicBool};

use anyhow::Result;
use pigeon_mail_sync::Mailstore;

use run::{Counts, Job, Progress, Receipt, Terminal};
use wire::Uploader;

/// The provider name in checkpoints and receipts.
pub const PROVIDER: &str = "proton-bridge";

/// A finished run: its receipt as journaled, and what the space said of it.
#[derive(Debug)]
pub struct Finished {
    pub receipt: Receipt,
    /// `stored`, `pending`, or `local_only` when the space did not take it.
    pub audit: String,
}

impl Finished {
    /// Whether the run counts as a success: it succeeded and the space stored its receipt.
    pub fn ok(&self) -> bool {
        self.receipt.terminal.outcome == "succeeded" && self.audit == "stored"
    }
}

/// The Run and Receipt steps: imports `job` with checkpoints in `dir/state.sqlite3`, appends
/// the receipt to `dir/audit.jsonl` (synced) and only then sends it to the space.
pub fn execute<M: Mailstore>(
    connect: impl FnMut() -> pigeon_mail_sync::Result<M>,
    uploader: &mut dyn Uploader,
    dir: &Path,
    job: &Job,
    run_id: &str,
    cancel: &AtomicBool,
    progress: &mut dyn Progress,
) -> Result<Finished> {
    let started_ms = wire::epoch_ms();
    let mut counts = Counts::default();
    let result = state::State::open(&dir.join("state.sqlite3")).and_then(|state| {
        run::run(
            connect,
            uploader,
            &state,
            job,
            &mut counts,
            cancel,
            progress,
        )
    });
    progress.finish();
    let terminal = Terminal::new(run_id, started_ms, wire::epoch_ms(), &result, &counts);
    let receipt = Receipt::new(&job.provider, Some(job.endpoint.clone()), terminal, &result);
    run::journal(&dir.join("audit.jsonl"), &receipt)?;
    let audit = match wire::export_audit(uploader, &receipt.terminal) {
        Ok(audit) => audit,
        Err(_) => "local_only".to_string(),
    };
    Ok(Finished { receipt, audit })
}
