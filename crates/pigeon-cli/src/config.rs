//! The CLI's non-secret settings: the spaces it knows and the default one. Secrets (tokens,
//! passwords, keys) never go here; they go through [`crate::secrets`].

use std::path::PathBuf;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// The default platform host.
pub const DEFAULT_HOST: &str = "https://platform.pigeon.dev";

/// Everything in `config.toml`.
#[derive(Debug, Default, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Config {
    /// The space commands use when `--space` is not given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_space: Option<String>,
    /// Signed-in platforms, by host origin (`https://platform.pigeon.dev`).
    #[serde(default)]
    pub platforms: Vec<Platform>,
    /// Spaces the person has used, by name.
    #[serde(default)]
    pub spaces: Vec<Space>,
}

/// One platform this Mac is registered with as an OAuth client.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Platform {
    /// The origin, such as `https://platform.pigeon.dev`.
    pub host: String,
    /// The client id the platform gave this Mac at registration (RFC 7591).
    pub client_id: String,
    /// The loopback redirect URIs registered, tried in order until one's port is free.
    pub redirect_uris: Vec<String>,
    /// The name this computer registered under, such as `Pigeon CLI (Studio)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
}

/// A space (an instance) and what the CLI remembers about it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Space {
    /// The space's name, such as `home-a`.
    pub name: String,
    /// The platform host it belongs to.
    pub host: String,
    /// The space's Data Worker origin, once the person has given it (for mail import).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_origin: Option<String>,
}

impl Config {
    /// The directory for config, checkpoints and the local audit journal:
    /// `~/Library/Application Support/dev.pigeon.cli` on macOS, `$XDG_CONFIG_HOME/pigeon` on
    /// Linux. `PIGEON_CONFIG_DIR` overrides it (tests).
    pub fn dir() -> Result<PathBuf> {
        if let Some(dir) = std::env::var_os("PIGEON_CONFIG_DIR") {
            return Ok(PathBuf::from(dir));
        }
        let dirs = directories::ProjectDirs::from("dev", "pigeon", "cli")
            .context("could not find a home directory")?;
        Ok(dirs.config_dir().to_path_buf())
    }

    /// Loads `config.toml`, or an empty config when there is none.
    pub fn load() -> Result<Self> {
        let path = Self::dir()?.join("config.toml");
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                toml::from_str(&text).with_context(|| format!("reading {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    /// Writes `config.toml` (mode 0600, directory 0700 on Unix).
    pub fn save(&self) -> Result<()> {
        let dir = Self::dir()?;
        create_private_dir(&dir)?;
        let path = dir.join("config.toml");
        write_private(&path, toml::to_string_pretty(self)?.as_bytes())
    }

    pub fn platform(&self, host: &str) -> Option<&Platform> {
        self.platforms.iter().find(|p| p.host == host)
    }

    pub fn space(&self, name: &str) -> Option<&Space> {
        self.spaces.iter().find(|s| s.name == name)
    }

    /// Adds or replaces a platform by host.
    pub fn upsert_platform(&mut self, platform: Platform) {
        self.platforms.retain(|p| p.host != platform.host);
        self.platforms.push(platform);
    }

    /// Adds or replaces a space by name.
    pub fn upsert_space(&mut self, space: Space) {
        self.spaces.retain(|s| s.name != space.name);
        self.spaces.push(space);
    }

    /// The space named, else the default; an error says how to choose one.
    pub fn resolve_space(&self, name: Option<&str>) -> Result<&Space> {
        let name = name
            .or(self.default_space.as_deref())
            .context("no space chosen: run `pigeon space authorize`, or pass --space")?;
        self.space(name).with_context(|| {
            format!("unknown space `{name}`: run `pigeon space authorize --space {name}`")
        })
    }
}

/// Creates `dir` and its parents, private to the user on Unix.
pub fn create_private_dir(dir: &std::path::Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Writes `bytes` to `path` atomically, readable only by the user on Unix.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let dir = path.parent().context("path has no parent")?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tmp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    tmp.write_all(bytes)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path).map_err(|e| e.error)?;
    Ok(())
}
