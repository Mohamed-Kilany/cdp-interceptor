//! Saved device profiles, persisted as JSON in the working directory.
//!
//! The file can hold a webOS Developer Mode passphrase, so the directory
//! and file are created with owner-only permissions on Unix (0700/0600,
//! best effort) and writes are atomic (temp file + rename) so a crash
//! mid-save cannot truncate the only copy.

use crate::{DeviceError, Result};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

/// Directory holding `devices.json` (and future per-user state).
///
/// `CDP_INTERCEPTOR_HOME` overrides everything (tests, portable installs);
/// otherwise `$HOME/.cdp-interceptor`, with `%USERPROFILE%` on Windows.
pub fn working_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CDP_INTERCEPTOR_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(home) = std::env::var_os(var) {
            if !home.is_empty() {
                return PathBuf::from(home).join(".cdp-interceptor");
            }
        }
    }
    PathBuf::from(".cdp-interceptor")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// "webos", "tizen", or "chromium".
    pub platform: String,
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub passphrase: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tizen_duid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tizen_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_unix: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Store {
    #[serde(default)]
    pub devices: Vec<DeviceProfile>,
}

impl Store {
    /// Load from [`working_dir`]. A missing file is an empty store.
    pub fn load() -> Result<Store> {
        Self::load_from(&working_dir())
    }

    /// Load from an explicit directory (tests, portable installs).
    pub fn load_from(dir: &std::path::Path) -> Result<Store> {
        let path = dir.join("devices.json");
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Store::default()),
            Err(e) => {
                return Err(DeviceError::msg(format!(
                    "Could not read saved devices from '{}': {e}",
                    path.display()
                )))
            }
        };
        if text.trim().is_empty() {
            return Ok(Store::default());
        }
        serde_json::from_str(&text).map_err(|e| {
            DeviceError::msg(format!(
                "Saved devices file '{}' is not valid JSON: {e}. \
                 Fix it or delete it to start again.",
                path.display()
            ))
        })
    }

    /// Save to [`working_dir`], creating it if needed.
    pub fn save(&self) -> Result<()> {
        self.save_to(&working_dir())
    }

    /// Save to an explicit directory, atomically and (on Unix) with
    /// owner-only permissions.
    pub fn save_to(&self, dir: &std::path::Path) -> Result<()> {
        std::fs::create_dir_all(dir).map_err(|e| {
            DeviceError::msg(format!(
                "Could not create working directory '{}': {e}",
                dir.display()
            ))
        })?;
        restrict_permissions(dir, 0o700);
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| DeviceError::msg(format!("Could not serialise saved devices: {e}")))?;
        let path = dir.join("devices.json");
        let tmp = dir.join(format!(".devices.json.tmp-{}", std::process::id()));
        write_restricted(&tmp, json.as_bytes()).map_err(|e| {
            DeviceError::msg(format!(
                "Could not write saved devices to '{}': {e}",
                tmp.display()
            ))
        })?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            DeviceError::msg(format!(
                "Could not save devices to '{}': {e}",
                path.display()
            ))
        })?;
        restrict_permissions(&path, 0o600);
        Ok(())
    }

    /// Insert or replace a profile. An empty `id` is generated; the stored
    /// profile (with its id) is returned.
    pub fn upsert(&mut self, mut profile: DeviceProfile) -> DeviceProfile {
        if profile.id.trim().is_empty() {
            profile.id = self.generate_id();
        }
        match self.devices.iter_mut().find(|d| d.id == profile.id) {
            Some(existing) => *existing = profile.clone(),
            None => self.devices.push(profile.clone()),
        }
        profile
    }

    pub fn delete(&mut self, id: &str) -> bool {
        let before = self.devices.len();
        self.devices.retain(|d| d.id != id);
        self.devices.len() != before
    }

    pub fn get(&self, id: &str) -> Option<&DeviceProfile> {
        self.devices.iter().find(|d| d.id == id)
    }

    fn generate_id(&self) -> String {
        // Time + pid is unique enough for a per-user device list; the loop
        // guards against a same-nanosecond collision with an existing id.
        let mut seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
            ^ ((std::process::id() as u128) << 64);
        loop {
            let id = format!("dev-{seed:032x}");
            if self.get(&id).is_none() {
                return id;
            }
            seed = seed.wrapping_add(1);
        }
    }
}

/// Path of the cached webOS Developer Mode private key for `host`
/// (ares-style: fetched once from the Key Server, then reused so the
/// Key Server never needs to be enabled again).
pub fn webos_key_cache_path(dir: &std::path::Path, host: &str) -> PathBuf {
    let safe: String = host
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    dir.join("webos-keys").join(format!("{safe}.key"))
}

/// Load a cached webOS private key (OpenSSH format), if present.
pub fn load_cached_webos_key(host: &str) -> Option<String> {
    std::fs::read_to_string(webos_key_cache_path(&working_dir(), host))
        .ok()
        .filter(|text| text.contains("PRIVATE KEY"))
}

/// True when a cached key exists for `host` (passphrase not needed).
pub fn has_cached_webos_key(host: &str) -> bool {
    load_cached_webos_key(host).is_some()
}

/// Store a decrypted webOS private key with restricted permissions.
/// Never logged, never returned by any API.
pub fn save_cached_webos_key(host: &str, key_openssh: &str) -> Result<()> {
    let dir = working_dir();
    let path = webos_key_cache_path(&dir, host);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            DeviceError::msg(format!("Could not create '{}': {e}", parent.display()))
        })?;
        restrict_permissions(parent, 0o700);
    }
    restrict_permissions(&dir, 0o700);
    write_restricted(&path, key_openssh.as_bytes()).map_err(|e| {
        DeviceError::msg(format!(
            "Could not cache the TV key in '{}': {e}",
            path.display()
        ))
    })?;
    restrict_permissions(&path, 0o600);
    Ok(())
}

/// Append one line to the diagnostic log in the working directory
/// (`diagnostics.log`). Callers must never pass secrets.
pub fn append_diagnostic_log(line: &str) {
    use std::io::Write;
    let dir = working_dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join("diagnostics.log");
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
    {
        let _ = writeln!(file, "{line}");
    }
}

fn write_restricted(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn restrict_permissions(path: &std::path::Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(metadata) = std::fs::metadata(path) {
            let mut permissions = metadata.permissions();
            permissions.set_mode(mode);
            let _ = std::fs::set_permissions(path, permissions);
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, mode);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "cdp-interceptor-store-test-{tag}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn profile(name: &str) -> DeviceProfile {
        DeviceProfile {
            id: String::new(),
            name: name.to_string(),
            platform: "webos".to_string(),
            host: "192.168.1.50".to_string(),
            passphrase: Some("ABC123".to_string()),
            app_id: Some("com.example.myapp".to_string()),
            tizen_duid: None,
            tizen_profile: None,
            last_used_unix: Some(1_700_000_000),
        }
    }

    #[test]
    fn round_trip_through_disk() {
        let dir = temp_dir("roundtrip");
        // Missing file loads as an empty store.
        assert_eq!(Store::load_from(&dir).unwrap().devices.len(), 0);

        let mut store = Store::default();
        let saved = store.upsert(profile("Living room LG"));
        assert!(!saved.id.is_empty(), "upsert generates an id");
        let second = store.upsert(profile("Bedroom LG"));
        assert_ne!(saved.id, second.id);
        store.save_to(&dir).unwrap();

        let loaded = Store::load_from(&dir).unwrap();
        assert_eq!(loaded, store);
        assert_eq!(loaded.get(&saved.id).unwrap().name, "Living room LG");
        assert_eq!(
            loaded.get(&saved.id).unwrap().passphrase.as_deref(),
            Some("ABC123")
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("devices.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn upsert_replaces_and_delete_removes() {
        let mut store = Store::default();
        let saved = store.upsert(profile("TV"));
        let mut updated = saved.clone();
        updated.host = "192.168.1.99".to_string();
        updated.last_used_unix = Some(1_700_000_100);
        store.upsert(updated);
        assert_eq!(store.devices.len(), 1);
        assert_eq!(store.get(&saved.id).unwrap().host, "192.168.1.99");

        assert!(store.delete(&saved.id));
        assert!(!store.delete(&saved.id));
        assert!(store.get(&saved.id).is_none());
    }

    #[test]
    fn corrupt_file_is_a_clear_error() {
        let dir = temp_dir("corrupt");
        std::fs::write(dir.join("devices.json"), "{not json").unwrap();
        let err = Store::load_from(&dir).unwrap_err();
        assert!(err.to_string().contains("not valid JSON"), "{err}");
        std::fs::remove_dir_all(&dir).ok();
    }
}
