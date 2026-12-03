//! Prompts behind a trait, so the wizard can be driven by a script in tests and by `inquire`
//! in a terminal.

use anyhow::{Result, bail};

/// The questions the wizard asks, and the lines it shows between them.
pub trait Prompter {
    /// One of `options`; `default` is where the cursor starts. Answers the index.
    fn select(&mut self, message: &str, options: &[String], default: usize) -> Result<usize>;
    /// Any of `options`; `defaults` start checked. Answers the indices, ascending.
    fn multi_select(
        &mut self,
        message: &str,
        options: &[String],
        defaults: &[usize],
    ) -> Result<Vec<usize>>;
    /// A line of text; an empty answer takes `default` when there is one.
    fn text(&mut self, message: &str, default: Option<&str>, help: Option<&str>) -> Result<String>;
    /// A secret, never echoed.
    fn password(&mut self, message: &str, help: Option<&str>) -> Result<String>;
    /// Yes or no.
    fn confirm(&mut self, message: &str, default: bool) -> Result<bool>;
    /// Shows a line of output (never a secret).
    fn say(&mut self, line: &str);
}

/// Asks `message` unless `yes` (the `--yes` flag) already answered it.
pub fn confirm(p: &mut dyn Prompter, yes: bool, message: &str, default: bool) -> Result<bool> {
    if yes {
        p.say(&format!("? {message} › Yes (--yes)"));
        return Ok(true);
    }
    p.confirm(message, default)
}

/// Prompts in the terminal with `inquire`.
pub struct Terminal;

fn interactive(message: &str) -> Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() {
        bail!(
            "`{message}` needs an answer, but this is not a terminal: pass it as a flag (see --help)"
        );
    }
    Ok(())
}

fn answered<T>(result: std::result::Result<T, inquire::InquireError>) -> Result<T> {
    use inquire::InquireError;
    match result {
        Ok(v) => Ok(v),
        Err(InquireError::OperationCanceled | InquireError::OperationInterrupted) => {
            bail!("cancelled")
        }
        Err(e) => Err(e.into()),
    }
}

impl Prompter for Terminal {
    fn select(&mut self, message: &str, options: &[String], default: usize) -> Result<usize> {
        interactive(message)?;
        let chosen = answered(
            inquire::Select::new(message, options.to_vec())
                .with_starting_cursor(default.min(options.len().saturating_sub(1)))
                .raw_prompt(),
        )?;
        Ok(chosen.index)
    }

    fn multi_select(
        &mut self,
        message: &str,
        options: &[String],
        defaults: &[usize],
    ) -> Result<Vec<usize>> {
        interactive(message)?;
        let chosen = answered(
            inquire::MultiSelect::new(message, options.to_vec())
                .with_default(defaults)
                .with_help_message("space to toggle, enter to accept")
                .raw_prompt(),
        )?;
        let mut indices: Vec<usize> = chosen.into_iter().map(|o| o.index).collect();
        indices.sort_unstable();
        Ok(indices)
    }

    fn text(&mut self, message: &str, default: Option<&str>, help: Option<&str>) -> Result<String> {
        interactive(message)?;
        let mut prompt = inquire::Text::new(message);
        if let Some(d) = default {
            prompt = prompt.with_default(d);
        }
        if let Some(h) = help {
            prompt = prompt.with_help_message(h);
        }
        answered(prompt.prompt())
    }

    fn password(&mut self, message: &str, help: Option<&str>) -> Result<String> {
        interactive(message)?;
        let mut prompt = inquire::Password::new(message)
            .without_confirmation()
            .with_display_mode(inquire::PasswordDisplayMode::Masked);
        if let Some(h) = help {
            prompt = prompt.with_help_message(h);
        }
        answered(prompt.prompt())
    }

    fn confirm(&mut self, message: &str, default: bool) -> Result<bool> {
        interactive(message)?;
        answered(
            inquire::Confirm::new(message)
                .with_default(default)
                .prompt(),
        )
    }

    fn say(&mut self, line: &str) {
        eprintln!("{line}");
    }
}

/// One scripted answer.
#[cfg(test)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A `select`, by index.
    Select(usize),
    /// A `select`, by the start of the option's label.
    Choose(String),
    /// A `multi_select`, by indices.
    Multi(Vec<usize>),
    /// A `text`; empty takes the default.
    Text(String),
    /// A `password`.
    Password(String),
    /// A `confirm`.
    Confirm(bool),
    /// Whatever the prompt's default is (`select`, `multi_select`, `text`, `confirm`).
    Default,
}

/// Answers from a queue, for tests. A question with no answer queued, or of another kind than
/// the answer at the front, is an error naming both.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct Scripted {
    answers: std::collections::VecDeque<Answer>,
    /// Every question asked, in order.
    pub asked: Vec<String>,
    /// Every line shown, in order.
    pub said: Vec<String>,
}

#[cfg(test)]
impl Scripted {
    pub fn new(answers: impl IntoIterator<Item = Answer>) -> Self {
        Self {
            answers: answers.into_iter().collect(),
            ..Self::default()
        }
    }

    /// Answers not used yet.
    pub fn remaining(&self) -> usize {
        self.answers.len()
    }

    fn next(&mut self, kind: &str, message: &str) -> Result<Answer> {
        self.asked.push(message.to_string());
        match self.answers.pop_front() {
            Some(a) => Ok(a),
            None => bail!("scripted prompter: no answer for {kind} `{message}`"),
        }
    }
}

#[cfg(test)]
impl Prompter for Scripted {
    fn select(&mut self, message: &str, options: &[String], default: usize) -> Result<usize> {
        match self.next("select", message)? {
            Answer::Select(i) if i < options.len() => Ok(i),
            Answer::Choose(label) => options
                .iter()
                .position(|o| o.starts_with(&label))
                .ok_or_else(|| {
                    anyhow::anyhow!("scripted prompter: no option `{label}` in `{message}`")
                }),
            Answer::Default => Ok(default),
            other => bail!("scripted prompter: {other:?} does not answer select `{message}`"),
        }
    }

    fn multi_select(
        &mut self,
        message: &str,
        options: &[String],
        defaults: &[usize],
    ) -> Result<Vec<usize>> {
        match self.next("multi_select", message)? {
            Answer::Multi(mut v) if v.iter().all(|&i| i < options.len()) => {
                v.sort_unstable();
                v.dedup();
                Ok(v)
            }
            Answer::Default => Ok(defaults.to_vec()),
            other => bail!("scripted prompter: {other:?} does not answer multi_select `{message}`"),
        }
    }

    fn text(
        &mut self,
        message: &str,
        default: Option<&str>,
        _help: Option<&str>,
    ) -> Result<String> {
        match (self.next("text", message)?, default) {
            (Answer::Text(t), Some(d)) if t.is_empty() => Ok(d.to_string()),
            (Answer::Text(t), _) => Ok(t),
            (Answer::Default, Some(d)) => Ok(d.to_string()),
            (other, _) => bail!("scripted prompter: {other:?} does not answer text `{message}`"),
        }
    }

    fn password(&mut self, message: &str, _help: Option<&str>) -> Result<String> {
        match self.next("password", message)? {
            Answer::Password(p) => Ok(p),
            other => bail!("scripted prompter: {other:?} does not answer password `{message}`"),
        }
    }

    fn confirm(&mut self, message: &str, default: bool) -> Result<bool> {
        match self.next("confirm", message)? {
            Answer::Confirm(b) => Ok(b),
            Answer::Default => Ok(default),
            other => bail!("scripted prompter: {other:?} does not answer confirm `{message}`"),
        }
    }

    fn say(&mut self, line: &str) {
        self.said.push(line.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn scripted_answers_in_order_and_checks_kinds() {
        let mut p = Scripted::new([
            Answer::Choose("Proton".into()),
            Answer::Multi(vec![2, 0, 2]),
            Answer::Text(String::new()),
            Answer::Password("pw".into()),
            Answer::Default,
            Answer::Confirm(false),
        ]);
        let o = opts(&["Email", "Proton Mail", "Gmail (soon)"]);
        assert_eq!(p.select("Which?", &o, 0).unwrap(), 1);
        assert_eq!(p.multi_select("Folders", &o, &[0]).unwrap(), vec![0, 2]);
        assert_eq!(p.text("Name", Some("home-a"), None).unwrap(), "home-a");
        assert_eq!(p.password("Secret", None).unwrap(), "pw");
        assert!(p.confirm("Sure?", true).unwrap());
        assert!(!p.confirm("Again?", true).unwrap());
        assert_eq!(p.remaining(), 0);
        assert!(p.confirm("More?", true).is_err());
        assert_eq!(p.asked.len(), 7);
    }

    #[test]
    fn scripted_rejects_the_wrong_kind() {
        let mut p = Scripted::new([Answer::Confirm(true)]);
        assert!(p.password("Secret", None).is_err());
    }

    #[test]
    fn yes_answers_confirm_without_asking() {
        let mut p = Scripted::new([]);
        assert!(confirm(&mut p, true, "Start?", false).unwrap());
        assert!(p.asked.is_empty());
        assert_eq!(p.said, vec!["? Start? › Yes (--yes)"]);
    }
}
