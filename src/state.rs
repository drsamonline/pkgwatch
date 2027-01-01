use crate::core::{sanitize_custom_catalog, CatalogApp};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppState {
    pub schema_version: u32,
    pub last_filter: String,
    pub last_arch: String,
    pub last_export_format: String,
    pub silent_mode: bool,
    pub last_scan_count: usize,
    pub last_update_count: usize,
    pub last_inventory_sha256: String,
    pub last_inventory_crc32: u32,
    pub excluded_ids: Vec<String>,
    pub custom_catalog: Vec<CatalogApp>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            schema_version: 1,
            last_filter: String::new(),
            last_arch: "all".to_string(),
            last_export_format: "json".to_string(),
            silent_mode: true,
            last_scan_count: 0,
            last_update_count: 0,
            last_inventory_sha256: String::new(),
            last_inventory_crc32: 0,
            excluded_ids: Vec::new(),
            custom_catalog: Vec::new(),
        }
    }
}

impl AppState {
    pub fn sanitize(&mut self) {
        self.schema_version = 1;
        if self.last_filter.len() > 256 {
            self.last_filter.truncate(256);
        }
        match self.last_arch.to_ascii_lowercase().as_str() {
            "all" | "x64" | "x86" => {
                self.last_arch = self.last_arch.to_ascii_lowercase();
            }
            _ => self.last_arch = "all".to_string(),
        }
        match self.last_export_format.to_ascii_lowercase().as_str() {
            "json" | "csv" | "md" => {
                self.last_export_format = self.last_export_format.to_ascii_lowercase();
            }
            _ => self.last_export_format = "json".to_string(),
        }
        let mut deduped = Vec::new();
        for raw in &self.excluded_ids {
            let trimmed = raw.trim();
            if !trimmed.is_empty()
                && !deduped
                    .iter()
                    .any(|existing: &String| existing.eq_ignore_ascii_case(trimmed))
            {
                deduped.push(trimmed.to_string());
            }
        }
        self.excluded_ids = deduped;
        self.custom_catalog = sanitize_custom_catalog(&self.custom_catalog);
    }

    /// Adds or updates custom catalog entries by ID; returns (added, updated).
    pub fn upsert_catalog(&mut self, apps: Vec<CatalogApp>) -> (usize, usize) {
        let clean = sanitize_custom_catalog(&apps);
        let mut added = 0usize;
        let mut updated = 0usize;
        for app in clean {
            if let Some(existing) = self
                .custom_catalog
                .iter_mut()
                .find(|c| c.id.eq_ignore_ascii_case(&app.id))
            {
                *existing = app;
                updated += 1;
            } else if self.custom_catalog.len() < 500 {
                self.custom_catalog.push(app);
                added += 1;
            }
        }
        self.custom_catalog = sanitize_custom_catalog(&self.custom_catalog);
        (added, updated)
    }

    /// Removes a custom catalog entry by ID (case-insensitive).
    pub fn remove_catalog(&mut self, id: &str) -> bool {
        let needle = id.trim();
        if needle.is_empty() {
            return false;
        }
        let before = self.custom_catalog.len();
        self.custom_catalog
            .retain(|c| !c.id.eq_ignore_ascii_case(needle));
        self.custom_catalog.len() < before
    }

    pub fn add_excluded(&mut self, id: &str) -> bool {
        let trimmed = id.trim();
        if trimmed.is_empty()
            || self
                .excluded_ids
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(trimmed))
        {
            return false;
        }
        self.excluded_ids.push(trimmed.to_string());
        true
    }

    pub fn remove_excluded(&mut self, id: &str) -> bool {
        let trimmed = id.trim();
        let before = self.excluded_ids.len();
        self.excluded_ids
            .retain(|existing| !existing.eq_ignore_ascii_case(trimmed));
        self.excluded_ids.len() < before
    }
}

pub fn is_test_mode() -> bool {
    std::env::var("PKGWATCH_TEST_MODE").ok().as_deref() == Some("1")
        || std::env::var("GUI_TEST_MODE").ok().as_deref() == Some("1")
}

pub fn state_file_path() -> Result<PathBuf, String> {
    let appdata = std::env::var("APPDATA")
        .map_err(|_| "APPDATA environment variable is not set.".to_string())?;
    Ok(PathBuf::from(appdata).join("pkgwatch").join("state.json"))
}

pub fn load_state_from_path(path: &Path, allow_rename_bad: bool) -> AppState {
    let Ok(raw) = fs::read_to_string(path) else {
        return AppState::default();
    };

    match serde_json::from_str::<AppState>(&raw) {
        Ok(mut state) => {
            state.sanitize();
            state
        }
        Err(_) => {
            if allow_rename_bad {
                let mut bad_path = path.to_path_buf();
                bad_path.set_extension("json.bad");
                let _ = fs::rename(path, bad_path);
            }
            AppState::default()
        }
    }
}

pub fn save_state_to_path(path: &Path, state: &AppState) -> Result<(), String> {
    let mut sanitized = state.clone();
    sanitized.sanitize();

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create state directory: {e}"))?;
    }

    let tmp_path = path.with_extension("json.tmp");
    let json = serde_json::to_string_pretty(&sanitized)
        .map_err(|e| format!("Failed to serialize state: {e}"))?;

    fs::write(&tmp_path, json).map_err(|e| format!("Failed to write temp state file: {e}"))?;
    fs::rename(&tmp_path, path).map_err(|e| format!("Failed to commit state file: {e}"))?;
    Ok(())
}

pub fn load_state() -> AppState {
    match state_file_path() {
        Ok(path) => load_state_from_path(&path, !is_test_mode()),
        Err(_) => AppState::default(),
    }
}

pub fn save_state(state: &AppState, selftest: bool) -> Result<(), String> {
    if selftest || is_test_mode() {
        return Ok(());
    }
    let path = state_file_path()?;
    save_state_to_path(&path, state)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_defaults_invalid_fields() {
        let mut s = AppState {
            schema_version: 99,
            last_filter: "a".repeat(300),
            last_arch: "arm64".into(),
            last_export_format: "xml".into(),
            ..AppState::default()
        };
        s.sanitize();
        assert_eq!(s.schema_version, 1);
        assert_eq!(s.last_filter.len(), 256);
        assert_eq!(s.last_arch, "all");
        assert_eq!(s.last_export_format, "json");
    }

    #[test]
    fn test_atomic_save_and_corrupt_fallback() {
        let dir = std::env::temp_dir().join(format!("pkgwatch_test_{}", std::process::id()));
        let path = dir.join("state.json");
        let _ = fs::remove_dir_all(&dir);

        let st = AppState {
            last_filter: "git".into(),
            last_scan_count: 42,
            ..AppState::default()
        };
        save_state_to_path(&path, &st).unwrap();

        let loaded = load_state_from_path(&path, true);
        assert_eq!(loaded.last_filter, "git");
        assert_eq!(loaded.last_scan_count, 42);

        fs::write(&path, "{corrupt json").unwrap();
        let fallback = load_state_from_path(&path, true);
        assert_eq!(fallback, AppState::default());
        assert!(dir.join("state.json.bad").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_excluded_ids_management() {
        let mut st = AppState::default();
        assert!(st.add_excluded("Git.Git"));
        assert!(!st.add_excluded("git.git"));
        assert!(!st.add_excluded("   "));
        assert!(st.add_excluded("Mozilla.Firefox"));
        assert_eq!(st.excluded_ids, vec!["Git.Git", "Mozilla.Firefox"]);

        assert!(st.remove_excluded("GIT.GIT"));
        assert!(!st.remove_excluded("GIT.GIT"));
        assert_eq!(st.excluded_ids, vec!["Mozilla.Firefox"]);

        st.excluded_ids = vec![
            " 7zip.7zip ".into(),
            "7ZIP.7ZIP".into(),
            "".into(),
            "VideoLAN.VLC".into(),
        ];
        st.sanitize();
        assert_eq!(st.excluded_ids, vec!["7zip.7zip", "VideoLAN.VLC"]);
    }
}
