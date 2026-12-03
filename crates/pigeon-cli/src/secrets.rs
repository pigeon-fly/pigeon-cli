//! Secrets: OAuth refresh tokens, the Bridge password, the mail-import key. On macOS they live
//! in the login Keychain under service `dev.pigeon.cli`; elsewhere in a 0600 JSON file in the
//! config directory, so Linux CI can exercise the same code. They are never logged.

use anyhow::Result;

/// The Keychain service every item is stored under.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub const SERVICE: &str = "dev.pigeon.cli";

/// Item names, so every caller spells them the same way.
pub mod item {
    /// The refresh token for a platform host.
    pub fn refresh_token(host: &str) -> String {
        format!("oauth-refresh:{host}")
    }
    /// The Proton Mail Bridge password for an account.
    pub fn bridge_password(account: &str) -> String {
        format!("bridge-password:{account}")
    }
    /// A space's mail-import signing key (interim, until upload grants exist).
    pub fn mail_import_key(space: &str) -> String {
        format!("mail-import-key:{space}")
    }
}

/// A place to keep secrets by name.
pub trait SecretStore {
    fn get(&self, name: &str) -> Result<Option<String>>;
    fn set(&self, name: &str, value: &str) -> Result<()>;
    fn delete(&self, name: &str) -> Result<()>;
}

/// The store for this platform: the Keychain on macOS, a private file elsewhere.
/// `PIGEON_SECRETS=file` forces the file store (tests, headless use).
pub fn default_store() -> Result<Box<dyn SecretStore>> {
    #[cfg(target_os = "macos")]
    if std::env::var("PIGEON_SECRETS").as_deref() != Ok("file") {
        return Ok(Box::new(keychain::Keychain));
    }
    Ok(Box::new(file::FileStore::new(
        crate::config::Config::dir()?.join("secrets.json"),
    )))
}

#[cfg(target_os = "macos")]
mod keychain {
    use anyhow::{Context, Result};

    pub struct Keychain;

    impl super::SecretStore for Keychain {
        fn get(&self, name: &str) -> Result<Option<String>> {
            let entry = keyring::Entry::new(super::SERVICE, name)?;
            match entry.get_password() {
                Ok(v) => Ok(Some(v)),
                Err(keyring::Error::NoEntry) => Ok(None),
                Err(e) => Err(e).context("reading the Keychain"),
            }
        }
        fn set(&self, name: &str, value: &str) -> Result<()> {
            keyring::Entry::new(super::SERVICE, name)?
                .set_password(value)
                .context("writing the Keychain")
        }
        fn delete(&self, name: &str) -> Result<()> {
            match keyring::Entry::new(super::SERVICE, name)?.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(e) => Err(e).context("deleting from the Keychain"),
            }
        }
    }
}

pub mod file {
    use std::{collections::BTreeMap, path::PathBuf};

    use anyhow::{Context, Result};

    /// Secrets in one private JSON file.
    pub struct FileStore {
        path: PathBuf,
    }

    impl FileStore {
        pub fn new(path: PathBuf) -> Self {
            Self { path }
        }

        fn read(&self) -> Result<BTreeMap<String, String>> {
            match std::fs::read(&self.path) {
                Ok(bytes) => serde_json::from_slice(&bytes).context("reading the secrets file"),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
                Err(e) => Err(e).context("reading the secrets file"),
            }
        }

        fn write(&self, map: &BTreeMap<String, String>) -> Result<()> {
            if let Some(dir) = self.path.parent() {
                crate::config::create_private_dir(dir)?;
            }
            crate::config::write_private(&self.path, &serde_json::to_vec_pretty(map)?)
        }
    }

    impl super::SecretStore for FileStore {
        fn get(&self, name: &str) -> Result<Option<String>> {
            Ok(self.read()?.get(name).cloned())
        }
        fn set(&self, name: &str, value: &str) -> Result<()> {
            let mut map = self.read()?;
            map.insert(name.to_string(), value.to_string());
            self.write(&map)
        }
        fn delete(&self, name: &str) -> Result<()> {
            let mut map = self.read()?;
            if map.remove(name).is_some() {
                self.write(&map)?;
            }
            Ok(())
        }
    }
}
