//! Persistent "already processed" store: fingerprint -> output path.
//!
//! Plain-text JSON (no secrets) named `processed.json` in the same configuration
//! directory the Paranoia core uses. Read/write failures are non-fatal — a corrupt or
//! unreadable store behaves like an empty one so extraction never blocks on bookkeeping.
//!
//! The GUI's "forget processed" action calls `forget` / `remove_all`, which deletes the
//! file and clears memory, returning the number of records that were dropped.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const PROCESSED_FILE_NAME: &str = "processed.json";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Concrete file/directory entry written by a completed extraction, stored
/// relative to `ProcessedRecord::path` so unrelated pre-existing files never
/// cause a false skip.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessedOutputEntry {
    pub rel_path: String,
    /// `"file"` or `"dir"`.
    pub kind: String,
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProcessedRecord {
    /// Where the archive landed (destination root).
    pub path: PathBuf,
    /// Configured output root (or source archive parent directory) for this run.
    #[serde(default, rename = "outputRoot")]
    pub output_root: Option<PathBuf>,
    /// Concrete top-level outputs written on disk.
    #[serde(default)]
    pub outputs: Vec<PathBuf>,
    /// Concrete files/directories written on disk (relative to `path`).
    #[serde(default)]
    pub entries: Vec<ProcessedOutputEntry>,
    /// Completion time (Unix epoch milliseconds).
    #[serde(rename = "finishedAtMs")]
    pub finished_at_ms: u64,
    /// `success` (only complete successful extractions are recorded).
    pub status: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProcessedFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    records: BTreeMap<String, ProcessedRecord>,
}

#[derive(Debug, Serialize)]
struct ProcessedFileRef<'a> {
    version: u32,
    records: &'a BTreeMap<String, ProcessedRecord>,
}

impl Default for ProcessedFile {
    fn default() -> Self {
        Self {
            version: 1,
            records: BTreeMap::new(),
        }
    }
}

pub struct ProcessedStore {
    path: PathBuf,
    records: BTreeMap<String, ProcessedRecord>,
    dirty: bool,
}

impl ProcessedStore {
    /// `<config dir>/processed.json`, with a temp-dir fallback when the platform
    /// configuration directory is unavailable.
    pub fn default_path() -> PathBuf {
        match anyzip_core::config::config_dir() {
            Ok(dir) => dir.join(PROCESSED_FILE_NAME),
            Err(_) => std::env::temp_dir().join(format!("anyzip-{PROCESSED_FILE_NAME}")),
        }
    }

    /// Empty in-memory store without touching disk (used when `skip_processed` is off).
    pub fn empty(path: PathBuf) -> Self {
        Self {
            path,
            records: BTreeMap::new(),
            dirty: false,
        }
    }

    /// Load the store at `path` (the file is created by `save` / `save_if_dirty`).
    pub fn load(path: PathBuf) -> Self {
        let records = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<ProcessedFile>(&bytes) {
                Ok(file) => file.records,
                Err(_) => BTreeMap::new(),
            },
            Err(_) => BTreeMap::new(),
        };
        Self {
            path,
            records,
            dirty: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn count(&self) -> usize {
        self.records.len()
    }

    pub fn is_dirty(&self) -> bool {
        self.dirty
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.records.contains_key(fingerprint)
    }

    pub fn get(&self, fingerprint: &str) -> Option<&ProcessedRecord> {
        self.records.get(fingerprint)
    }

    /// Return the matching record only when it represents a complete success for
    /// the same output root and its recorded outputs still exist on disk.
    pub fn should_skip(&self, fingerprint: &str, expected_output_root: &Path) -> Option<&ProcessedRecord> {
        let rec = self.records.get(fingerprint)?;
        if rec.status != "success" {
            return None;
        }
        let expected_key = crate::util::normalize_path_key(expected_output_root);
        let root_matches = match &rec.output_root {
            Some(recorded_root) => crate::util::normalize_path_key(recorded_root) == expected_key,
            None => {
                // Legacy v1 record without outputRoot: accept if recorded path
                // itself is the output root or a direct child of it.
                let rec_key = crate::util::normalize_path_key(&rec.path);
                rec_key == expected_key
                    || rec.path.parent().is_some_and(|parent| {
                        crate::util::normalize_path_key(parent) == expected_key
                    })
            }
        };
        if !root_matches {
            return None;
        }
        let outputs_ok = if !rec.entries.is_empty() {
            rec.entries
                .iter()
                .all(|entry| recorded_entry_present(&rec.path, entry))
        } else if !rec.outputs.is_empty() {
            // Legacy v2 record without concrete child entries: only trust regular
            // files, never directories (cannot prove all expected children exist).
            rec.outputs.iter().all(regular_file_present)
        } else {
            // Legacy v1 record without outputs or entries: only trust a regular file.
            regular_file_present(&rec.path)
        };
        outputs_ok.then_some(rec)
    }

    /// Record a finished extraction (legacy helper). The caller is responsible for saving.
    pub fn insert(&mut self, fingerprint: &str, path: &Path, status: &str) {
        self.records.insert(
            fingerprint.to_string(),
            ProcessedRecord {
                path: path.to_path_buf(),
                output_root: None,
                outputs: Vec::new(),
                entries: Vec::new(),
                finished_at_ms: now_ms(),
                status: status.to_string(),
            },
        );
        self.dirty = true;
    }

    /// Record a verified complete extraction with its output root and concrete landed paths.
    pub fn insert_complete(
        &mut self,
        fingerprint: &str,
        dest_root: &Path,
        output_root: &Path,
        outputs: Vec<PathBuf>,
    ) {
        self.insert_complete_with_entries(fingerprint, dest_root, output_root, outputs, Vec::new());
    }

    /// Record a verified complete extraction with relative concrete file/dir entries.
    pub fn insert_complete_with_entries(
        &mut self,
        fingerprint: &str,
        dest_root: &Path,
        output_root: &Path,
        outputs: Vec<PathBuf>,
        entries: Vec<ProcessedOutputEntry>,
    ) {
        self.records.insert(
            fingerprint.to_string(),
            ProcessedRecord {
                path: dest_root.to_path_buf(),
                output_root: Some(output_root.to_path_buf()),
                outputs,
                entries,
                finished_at_ms: now_ms(),
                status: "success".to_string(),
            },
        );
        self.dirty = true;
    }

    /// Atomically persist the store. Errors are returned so callers can log them, but
    /// callers must not fail the extraction batch because of bookkeeping.
    pub fn save(&self) -> Result<(), String> {
        let payload = ProcessedFileRef {
            version: 1,
            records: &self.records,
        };
        let json =
            serde_json::to_vec_pretty(&payload).map_err(|e| format!("序列化处理记录失败：{e}"))?;
        crate::util::write_file_atomic(&self.path, &json)
            .map_err(|e| format!("写入处理记录失败：{e}"))
    }

    /// Persist the store only when mutated since load/last save.
    /// Returns `Ok(true)` if written, `Ok(false)` if unchanged.
    pub fn save_if_dirty(&mut self) -> Result<bool, String> {
        if !self.dirty {
            return Ok(false);
        }
        self.save()?;
        self.dirty = false;
        Ok(true)
    }

    /// Delete the backing file and clear memory; returns the number of dropped records.
    /// Used by the GUI "forget processed" action.
    pub fn forget(&mut self) -> usize {
        let dropped = self.records.len();
        if let Err(error) = std::fs::remove_file(&self.path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "warn: cannot delete processed store {}: {error}",
                    self.path.display()
                );
            }
        }
        self.records.clear();
        self.dirty = false;
        dropped
    }

    /// Alias of `forget` for callers that phrase it as "remove all".
    pub fn remove_all(&mut self) -> usize {
        self.forget()
    }
}

fn regular_file_present(path: &PathBuf) -> bool {
    std::fs::symlink_metadata(path)
        .map(|meta| !meta.file_type().is_symlink() && meta.is_file())
        .unwrap_or(false)
}

fn recorded_entry_present(dest_root: &Path, entry: &ProcessedOutputEntry) -> bool {
    let rel = Path::new(&entry.rel_path);
    if entry.rel_path.is_empty()
        || rel.is_absolute()
        || rel.components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
                    | std::path::Component::RootDir
            )
        })
    {
        return false;
    }
    let full = dest_root.join(rel);
    let Ok(meta) = std::fs::symlink_metadata(&full) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    match entry.kind.as_str() {
        "file" => meta.is_file(),
        "dir" => meta.is_dir(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!(
            "paranoia-unpack-processed-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn round_trip_and_forget() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("processed.json");
        let mut store = ProcessedStore::load(path.clone());
        assert_eq!(store.count(), 0);
        assert!(!store.contains("abc"));
        store.insert("abc", &dir.join("out"), "success");
        store.insert("def", &dir.join("out2"), "success");
        assert_eq!(store.count(), 2);
        assert!(store.contains("abc"));
        let rec = store.get("abc").unwrap();
        assert_eq!(rec.status, "success");
        assert_eq!(rec.path, dir.join("out"));
        assert!(rec.finished_at_ms > 0);
        store.save().unwrap();

        let reloaded = ProcessedStore::load(path.clone());
        assert_eq!(reloaded.count(), 2);
        assert!(reloaded.contains("def"));
        // Plain JSON on disk (no encryption) with camelCase timestamp.
        let raw = fs::read_to_string(&path).unwrap();
        assert!(raw.contains("finishedAtMs"));
        assert!(raw.contains("\"abc\""));

        let mut reloaded = reloaded;
        assert_eq!(reloaded.forget(), 2);
        assert_eq!(reloaded.count(), 0);
        assert!(!path.exists());
        // Forget is idempotent.
        assert_eq!(reloaded.remove_all(), 0);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn corrupt_or_missing_file_reads_as_empty() {
        let dir = temp_dir("corrupt");
        let path = dir.join("processed.json");
        assert_eq!(ProcessedStore::load(path.clone()).count(), 0);
        fs::write(&path, b"{not json").unwrap();
        let store = ProcessedStore::load(path.clone());
        assert_eq!(store.count(), 0);
        assert_eq!(store.path(), path.as_path());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn save_is_atomic_and_creates_parent_dirs() {
        let dir = temp_dir("atomic");
        let path = dir.join("nested").join("processed.json");
        let mut store = ProcessedStore::load(path.clone());
        store.insert("fp", &dir, "success");
        store.save().unwrap();
        assert!(path.exists());
        // No leftover temp file next to the store.
        let leftovers: Vec<_> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn should_skip_validates_output_root_and_existing_outputs_and_dirty_flag() {
        let dir = temp_dir("validate");
        let out_a = dir.join("out-a");
        let out_b = dir.join("out-b");
        fs::create_dir_all(out_a.join("pkg")).unwrap();
        fs::create_dir_all(&out_b).unwrap();
        let file_out = out_a.join("hello.txt");
        let dir_file = out_a.join("pkg").join("inside.txt");
        fs::write(&file_out, b"hi").unwrap();
        fs::write(&dir_file, b"inside").unwrap();

        let store_path = dir.join("processed.json");
        let mut store = ProcessedStore::empty(store_path.clone());
        assert!(!store.is_dirty());
        assert_eq!(store.save_if_dirty().unwrap(), false);
        assert!(!store_path.exists());

        store.insert_complete_with_entries(
            "fp1",
            &out_a,
            &out_a,
            vec![file_out.clone(), out_a.join("pkg")],
            vec![
                ProcessedOutputEntry {
                    rel_path: "hello.txt".into(),
                    kind: "file".into(),
                    size: Some(2),
                },
                ProcessedOutputEntry {
                    rel_path: "pkg".into(),
                    kind: "dir".into(),
                    size: None,
                },
                ProcessedOutputEntry {
                    rel_path: "pkg/inside.txt".into(),
                    kind: "file".into(),
                    size: Some(6),
                },
            ],
        );
        assert!(store.is_dirty());
        assert!(store.should_skip("fp1", &out_a).is_some());
        assert!(
            store.should_skip("fp1", &out_b).is_none(),
            "changing output root must allow re-extraction"
        );
        assert_eq!(store.save_if_dirty().unwrap(), true);
        assert!(!store.is_dirty());
        assert_eq!(store.save_if_dirty().unwrap(), false);

        // Removing a file inside recorded directory output invalidates skip.
        fs::remove_file(&dir_file).unwrap();
        assert!(
            store.should_skip("fp1", &out_a).is_none(),
            "missing child in output dir must allow re-extraction"
        );
        // Replacing a recorded file with a directory also invalidates skip.
        fs::create_dir_all(&dir_file).unwrap();
        assert!(
            store.should_skip("fp1", &out_a).is_none(),
            "file replaced with directory must allow re-extraction"
        );
        fs::remove_dir_all(&dir_file).unwrap();
        fs::write(&dir_file, b"inside").unwrap();
        assert!(store.should_skip("fp1", &out_a).is_some());

        // Deleting a recorded output file invalidates skip.
        fs::remove_file(&file_out).unwrap();
        assert!(
            store.should_skip("fp1", &out_a).is_none(),
            "deleted output file must allow re-extraction"
        );

        // Legacy v1 single-file record still validates safely.
        let mut legacy = ProcessedStore::empty(dir.join("legacy.json"));
        let legacy_file = out_b.join("legacy.txt");
        fs::write(&legacy_file, b"ok").unwrap();
        legacy.insert("fp_legacy", &legacy_file, "success");
        assert!(legacy.should_skip("fp_legacy", &out_b).is_some());
        assert!(legacy.should_skip("fp_legacy", &out_a).is_none());
        fs::remove_file(&legacy_file).unwrap();
        assert!(legacy.should_skip("fp_legacy", &out_b).is_none());

        // Legacy v1 directory-only record (even with unrelated files inside) MUST re-extract.
        fs::write(out_b.join("unrelated.txt"), b"other").unwrap();
        legacy.insert("fp_legacy_dir", &out_b, "success");
        assert!(
            legacy.should_skip("fp_legacy_dir", &out_b).is_none(),
            "directory-only v1 record cannot prove expected outputs exist"
        );

        // Legacy v2 record containing a dir without concrete entries MUST re-extract.
        let mut legacy_v2 = ProcessedStore::empty(dir.join("legacy_v2.json"));
        legacy_v2.insert_complete("fp_v2_dir", &out_a, &out_a, vec![out_a.join("pkg")]);
        assert!(
            legacy_v2.should_skip("fp_v2_dir", &out_a).is_none(),
            "directory output without child entries must allow re-extraction"
        );

        fs::remove_dir_all(&dir).unwrap();
    }
}
