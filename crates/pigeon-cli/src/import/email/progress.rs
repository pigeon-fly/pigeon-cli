//! Progress in the terminal: one bar per folder and a totals line.

use std::{collections::HashMap, time::Duration};

use indicatif::{MultiProgress, ProgressBar, ProgressStyle};

use super::run::Progress;

/// Bars for the folders of a run. Folder names are shown, never message content.
pub struct Bars {
    multi: MultiProgress,
    folders: HashMap<String, (ProgressBar, u64, u64)>,
    totals: ProgressBar,
    bytes: u64,
}

impl Bars {
    /// `folders` with their message counts from EXAMINE (an upper bound: a resumed run skips
    /// what earlier runs committed).
    pub fn new(folders: &[(String, u32)]) -> Self {
        let multi = MultiProgress::new();
        let width = folders
            .iter()
            .map(|(n, _)| n.chars().count())
            .max()
            .unwrap_or(5)
            .clamp(5, 24);
        let style = ProgressStyle::with_template(&format!(
            "  {{prefix:<{width}}} {{bar:24.cyan/blue}} {{pos:>7}}/{{len:<7}} {{msg}}"
        ))
        .unwrap_or_else(|_| ProgressStyle::default_bar())
        .progress_chars("█░ ");
        let mut map = HashMap::new();
        for (name, count) in folders {
            let bar = multi.add(ProgressBar::new(u64::from(*count)));
            bar.set_style(style.clone());
            bar.set_prefix(name.clone());
            bar.set_message("waiting");
            map.insert(name.clone(), (bar, 0, 0));
        }
        let totals = multi.add(ProgressBar::new_spinner());
        totals.set_style(
            ProgressStyle::with_template("  {spinner} {msg}")
                .unwrap_or_else(|_| ProgressStyle::default_spinner()),
        );
        totals.enable_steady_tick(Duration::from_millis(120));
        totals.set_message("starting   (Ctrl-C stops after the current message; resume with `pigeon data import --resume`)");
        Self {
            multi,
            folders: map,
            totals,
            bytes: 0,
        }
    }
}

fn human_bytes(n: u64) -> String {
    super::summary::bytes(n)
}

impl Progress for Bars {
    fn mailbox(&mut self, name: &str) {
        if let Some((bar, _, _)) = self.folders.get(name) {
            bar.set_message("reading");
        }
    }

    fn message(&mut self, mailbox: &str, size: u64, duplicate: bool) {
        self.bytes += size;
        if let Some((bar, stored, dup)) = self.folders.get_mut(mailbox) {
            if duplicate {
                *dup += 1;
            } else {
                *stored += 1;
            }
            if bar.position() >= bar.length().unwrap_or(0) {
                bar.inc_length(1);
            }
            bar.inc(1);
            bar.set_message(format!("stored {stored} · dup {dup}"));
        }
        let secs = self.totals.elapsed().as_secs_f64().max(0.001);
        self.totals.set_message(format!(
            "↑ {} · {}/s      (Ctrl-C stops after the current message; resume with `pigeon data import --resume`)",
            human_bytes(self.bytes),
            human_bytes((self.bytes as f64 / secs) as u64)
        ));
    }

    fn retrying(&mut self, wait: Duration, reason: &str) {
        let _ = self.multi.println(format!(
            "  ! {reason}; reconnecting in {} s",
            wait.as_secs()
        ));
    }

    fn finish(&mut self) {
        for (bar, _, _) in self.folders.values() {
            bar.abandon();
        }
        self.totals.finish_and_clear();
    }
}
