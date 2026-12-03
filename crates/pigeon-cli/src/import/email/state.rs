//! Checkpoints: the last committed UID of each mailbox, in SQLite, as the Python keeps them.
//! One importer holds the database's exclusive lock for the whole run.

use std::{path::Path, time::Duration};

use rusqlite::{Connection, OptionalExtension, params};

use super::run::Failure;

/// What a checkpoint belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope<'a> {
    pub endpoint: &'a str,
    pub provider: &'a str,
    pub account: &'a str,
    pub mailbox: &'a str,
}

/// The open checkpoint database.
pub struct State {
    conn: Connection,
}

fn local(_: rusqlite::Error) -> Failure {
    Failure::Fatal("could not access connection or local state".into())
}

impl State {
    /// Opens (or creates) the database at `path` and takes its exclusive lock.
    pub fn open(path: &Path) -> Result<Self, Failure> {
        if let Some(dir) = path.parent() {
            crate::config::create_private_dir(dir)
                .map_err(|_| Failure::Fatal("could not access connection or local state".into()))?;
        }
        let conn = Connection::open(path).map_err(local)?;
        conn.busy_timeout(Duration::ZERO).map_err(local)?;
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")
            .map_err(local)?;
        conn.execute_batch(
            "BEGIN EXCLUSIVE;
             CREATE TABLE IF NOT EXISTS cursors (
                endpoint TEXT, provider TEXT, account TEXT, mailbox TEXT, uid_validity INTEGER,
                uid INTEGER, PRIMARY KEY (endpoint, provider, account, mailbox));
             COMMIT;",
        )
        .map_err(|e| match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
                Failure::Fatal("another import is running (its checkpoints are locked)".into())
            }
            _ => local(e),
        })?;
        Ok(Self { conn })
    }

    /// The saved `(uid_validity, uid)` of a mailbox.
    pub fn cursor(&self, scope: &Scope) -> Result<Option<(i64, i64)>, Failure> {
        self.conn
            .query_row(
                "SELECT uid_validity, uid FROM cursors
                 WHERE endpoint=?1 AND provider=?2 AND account=?3 AND mailbox=?4",
                params![scope.endpoint, scope.provider, scope.account, scope.mailbox],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(local)
    }

    /// Records that every UID up to `uid` is done, durably.
    pub fn checkpoint(&self, scope: &Scope, uid_validity: u32, uid: u64) -> Result<(), Failure> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO cursors VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    scope.endpoint,
                    scope.provider,
                    scope.account,
                    scope.mailbox,
                    uid_validity,
                    uid as i64
                ],
            )
            .map(|_| ())
            .map_err(local)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checkpoints_persist_and_the_lock_is_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("imports/state.sqlite3");
        let scope = Scope {
            endpoint: "https://data.example.test/data/mail-import",
            provider: "proton-bridge",
            account: "user@example.test",
            mailbox: "INBOX",
        };
        {
            let state = State::open(&path).unwrap();
            assert_eq!(state.cursor(&scope).unwrap(), None);
            state.checkpoint(&scope, 7, 12).unwrap();
            state.checkpoint(&scope, 7, 20).unwrap();
            match State::open(&path) {
                Err(Failure::Fatal(m)) => assert!(m.contains("another import"), "{m}"),
                _ => panic!("a second importer must not get the lock"),
            }
        }
        let state = State::open(&path).unwrap();
        assert_eq!(state.cursor(&scope).unwrap(), Some((7, 20)));
    }
}
