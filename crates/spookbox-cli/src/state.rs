//! Local session baseline metadata store for `spookbox up` / `diff` / `apply`.
//!
//! Stores strictly non-sensitive metadata (`session_id`, `host_root`, and the
//! SHA-256 `WorkspaceManifest` baseline). Zero tokens, cookies, or secrets are
//! ever written to disk.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use spookbox_core::WorkspaceManifest;

use crate::error::CliError;

/// Non-sensitive local workspace baseline record persisted per session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSessionState {
    /// Session identifier assigned by the gateway.
    pub session_id: String,
    /// Host workspace directory synced by `spookbox up <dir>`.
    pub host_root: PathBuf,
    /// SHA-256 manifest of all files uploaded at baseline time.
    pub baseline_manifest: WorkspaceManifest,
}

/// Confined filesystem store holding per-session workspace baseline records.
#[derive(Debug, Clone)]
pub struct StateStore {
    root: PathBuf,
}

impl StateStore {
    /// Resolves the default user state directory (`$SPOOKBOX_STATE_DIR`,
    /// `$XDG_STATE_HOME/spookbox`, or `$HOME/.local/state/spookbox`).
    pub fn default_location() -> Result<Self, CliError> {
        if let Ok(explicit) = std::env::var("SPOOKBOX_STATE_DIR")
            && !explicit.trim().is_empty()
        {
            return Ok(Self::new(PathBuf::from(explicit)));
        }
        if let Ok(xdg) = std::env::var("XDG_STATE_HOME")
            && !xdg.trim().is_empty()
        {
            return Ok(Self::new(PathBuf::from(xdg).join("spookbox")));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Ok(Self::new(
                PathBuf::from(home)
                    .join(".local")
                    .join("state")
                    .join("spookbox"),
            ));
        }
        Err(CliError::Usage(
            "could not determine local state directory; set SPOOKBOX_STATE_DIR or HOME".to_owned(),
        ))
    }

    /// Creates a state store rooted at `root`.
    #[must_use]
    pub fn new(root: PathBuf) -> Self {
        Self { root }
    }

    fn sessions_dir(&self) -> PathBuf {
        self.root.join("sessions")
    }

    fn session_file_path(&self, session_id: &str) -> Result<PathBuf, CliError> {
        validate_session_id(session_id)?;
        Ok(self.sessions_dir().join(format!("{session_id}.json")))
    }

    /// Atomically persists non-sensitive workspace baseline metadata for `state.session_id`.
    pub fn save(&self, state: &LocalSessionState) -> Result<(), CliError> {
        let target = self.session_file_path(&state.session_id)?;
        let dir = self.sessions_dir();
        fs::create_dir_all(&dir)?;
        set_dir_permissions_0700(&self.root);
        set_dir_permissions_0700(&dir);

        let serialized = serde_json::to_vec_pretty(state)?;
        let tmp_name = format!(".{}.{}.tmp", state.session_id, uuid_suffix_hex());
        let tmp_path = dir.join(tmp_name);
        {
            let mut file = open_private_file(&tmp_path)?;
            file.write_all(&serialized)?;
            file.sync_all()?;
        }
        fs::rename(&tmp_path, &target)?;
        Ok(())
    }

    /// Loads the saved workspace baseline metadata for `session_id`, if present.
    pub fn load(&self, session_id: &str) -> Result<Option<LocalSessionState>, CliError> {
        let target = self.session_file_path(session_id)?;
        match fs::read(&target) {
            Ok(bytes) => {
                let parsed: LocalSessionState = serde_json::from_slice(&bytes)?;
                Ok(Some(parsed))
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(CliError::Io(err)),
        }
    }

    /// Removes any saved workspace baseline metadata for `session_id`.
    pub fn remove(&self, session_id: &str) -> Result<(), CliError> {
        let target = self.session_file_path(session_id)?;
        match fs::remove_file(&target) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(CliError::Io(err)),
        }
    }
}

/// Validates that `session_id` contains only safe identifier characters (no path traversal).
pub fn validate_session_id(session_id: &str) -> Result<(), CliError> {
    if session_id.is_empty()
        || session_id.len() > 128
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(CliError::Usage(format!(
            "invalid session_id '{session_id}': expected 1..=128 ASCII alphanumeric, '-', or '_' characters"
        )));
    }
    Ok(())
}

fn uuid_suffix_hex() -> String {
    let mut bytes = [0u8; 8];
    rand::fill(&mut bytes);
    hex::encode(bytes)
}

#[cfg(unix)]
fn set_dir_permissions_0700(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn set_dir_permissions_0700(_path: &Path) {}

#[cfg(unix)]
fn open_private_file(path: &Path) -> Result<fs::File, std::io::Error> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private_file(path: &Path) -> Result<fs::File, std::io::Error> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    #[test]
    fn state_store_round_trips_and_rejects_traversal_session_ids() {
        let dir = match tempfile::tempdir() {
            Ok(d) => d,
            Err(err) => panic!("tempdir failed: {err}"),
        };
        let store = StateStore::new(dir.path().to_path_buf());
        let state = LocalSessionState {
            session_id: "sbx-1234abcd".to_owned(),
            host_root: PathBuf::from("/tmp/work"),
            baseline_manifest: WorkspaceManifest::from_entries(BTreeMap::new()),
        };

        assert!(store.save(&state).is_ok());
        let loaded = match store.load("sbx-1234abcd") {
            Ok(Some(v)) => v,
            other => panic!("expected saved state, got {other:?}"),
        };
        assert_eq!(loaded.session_id, state.session_id);
        assert_eq!(loaded.host_root, state.host_root);
        assert_eq!(
            loaded.baseline_manifest.baseline_digest,
            state.baseline_manifest.baseline_digest
        );

        assert!(store.remove("sbx-1234abcd").is_ok());
        assert!(matches!(store.load("sbx-1234abcd"), Ok(None)));

        assert!(store.load("../escape").is_err());
        assert!(store.load("a/b").is_err());
        assert!(store.load("").is_err());
    }
}
