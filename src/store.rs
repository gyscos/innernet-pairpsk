//! The server link's candidate PSKs on disk: a 0600 JSON file per interface.

use anyhow::{Context, Error, anyhow};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use wireguard_control::{InterfaceName, Key};

pub struct LinkStore {
    path: PathBuf,
}

#[derive(Serialize, Deserialize)]
struct StoredKeys {
    /// Base64, most likely first.
    keys: Vec<String>,
}

impl LinkStore {
    pub fn new(state_dir: &Path, interface: &InterfaceName) -> Self {
        Self {
            path: state_dir.join(format!("{}.link.json", interface.as_str_lossy())),
        }
    }

    /// The stored candidates; none if there is no file yet.
    pub fn load(&self) -> Result<Vec<Key>, Error> {
        let contents = match fs::read(&self.path) {
            Ok(contents) => contents,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e).with_context(|| self.path.display().to_string()),
        };
        let stored: StoredKeys = serde_json::from_slice(&contents)
            .with_context(|| format!("{}: invalid contents", self.path.display()))?;
        stored
            .keys
            .iter()
            .map(|key| {
                Key::from_base64(key).map_err(|_| anyhow!("{}: invalid key", self.path.display()))
            })
            .collect()
    }

    /// Replaces the file atomically and durably: once this returns, a crash or power loss
    /// leaves `keys` on disk.
    pub fn save(&self, keys: &[Key]) -> Result<(), Error> {
        let dir = self.path.parent().context("state file has no directory")?;
        DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
        let stored = StoredKeys {
            keys: keys.iter().map(Key::to_base64).collect(),
        };
        let temporary = self.path.with_extension("json.tmp");
        // A leftover temporary file may have other permissions: start from a new one.
        match fs::remove_file(&temporary) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e.into()),
            _ => {}
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .with_context(|| temporary.display().to_string())?;
        file.write_all(&serde_json::to_vec(&stored)?)?;
        file.sync_all()?;
        fs::rename(&temporary, &self.path)?;
        File::open(dir)?.sync_all()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let store = LinkStore::new(&dir.path().join("state"), &"wgtest".parse().unwrap());
        assert_eq!(store.load().unwrap(), Vec::<Key>::new());
        let keys = vec![Key([1; 32]), Key([2; 32])];
        store.save(&keys).unwrap();
        assert_eq!(store.load().unwrap(), keys);
        let mode = fs::metadata(&store.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn test_leftover_temporary_file_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let store = LinkStore::new(dir.path(), &"wgtest".parse().unwrap());
        let temporary = store.path.with_extension("json.tmp");
        fs::write(&temporary, "{}").unwrap();
        fs::set_permissions(&temporary, fs::Permissions::from_mode(0o644)).unwrap();
        store.save(&[Key([1; 32])]).unwrap();
        let mode = fs::metadata(&store.path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}
