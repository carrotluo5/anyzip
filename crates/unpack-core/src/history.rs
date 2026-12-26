//! Local extraction history store (`history.json`), completely independent of
//! `processed.json` skip fingerprints. Never stores passwords or secrets.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::types::{TaskOutcome, TaskStatus};

pub const HISTORY_FILE_NAME: &str = "history.json";
pub const MAX_HISTORY_RECORDS: usize = 1000;

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn status_str(status: Option<TaskStatus>) -> String {
    match status {
        Some(TaskStatus::Success) => "success",
        Some(TaskStatus::PartialSuccess) => "partial_success",
        Some(TaskStatus::Skipped) => "skipped",
        Some(TaskStatus::NeedsPassword) => "needs_password",
        Some(TaskStatus::Failed) => "failed",
        Some(TaskStatus::Cancelled) => "cancelled",
        None => "failed",
    }
    .to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HistoryRecord {
    pub id: String,
    pub timestamp_ms: u64,
    pub source_path: String,
    pub source_name: String,
    pub related_count: usize,
    pub dest_path: Option<String>,
    #[serde(default)]
    pub outputs: Vec<String>,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<String>,
    pub files: usize,
    #[serde(default)]
    pub skipped_files: usize,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub reason: Option<String>,
    pub source_window: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct HistoryFile {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    records: VecDeque<HistoryRecord>,
}

#[derive(Debug, Serialize)]
struct HistoryFileRef<'a> {
    version: u32,
    records: &'a VecDeque<HistoryRecord>,
}

impl Default for HistoryFile {
    fn default() -> Self {
        Self {
            version: 1,
            records: VecDeque::new(),
        }
    }
}

pub struct HistoryStore {
    path: PathBuf,
    records: VecDeque<HistoryRecord>,
    dirty: bool,
}

/// Produce a stable error classification and user-safe reason string for local
/// history storage. Strips raw 7-Zip diagnostics, executable paths, CLI flags,
/// and any embedded secret hints while keeping legal plain-text explanations.
pub fn classify_and_sanitize_reason(
    status: Option<TaskStatus>,
    raw_reason: Option<&str>,
) -> (Option<String>, Option<String>) {
    let raw = raw_reason.map(str::trim).filter(|s| !s.is_empty());
    let Some(status) = status else {
        return (
            Some("extract_failed".into()),
            Some("解压失败，请检查压缩包完整性或目标权限".into()),
        );
    };
    let contains_raw_diag = |s: &str| {
        let lower = s.to_ascii_lowercase();
        lower.contains("error:")
            || lower.contains("crc failed")
            || lower.contains("data error")
            || lower.contains("headers error")
            || lower.contains("can not open")
            || lower.contains("cannot open")
            || lower.contains("sub items errors")
            || lower.contains("7-zip exited with code")
            || lower.contains("7z.exe")
            || lower.contains("7zz")
            || lower.contains("unexpected end of archive")
            || lower.contains(" -p")
            || lower.starts_with("-p")
            || lower.contains(" --")
    };

    match status {
        TaskStatus::Success => {
            let safe = raw.filter(|s| !contains_raw_diag(s)).map(str::to_string);
            (None, safe)
        }
        TaskStatus::Skipped => {
            let kind = if raw.is_some_and(|s| s.contains("历史记录跳过")) {
                "skipped_processed"
            } else {
                "skipped_existing"
            };
            let safe = raw
                .filter(|s| !contains_raw_diag(s))
                .map(str::to_string)
                .or_else(|| Some("已跳过".into()));
            (Some(kind.into()), safe)
        }
        TaskStatus::Cancelled => (
            Some("cancelled".into()),
            raw.filter(|s| !contains_raw_diag(s))
                .map(str::to_string)
                .or_else(|| Some("任务已取消".into())),
        ),
        TaskStatus::NeedsPassword => (
            Some("needs_password".into()),
            Some(
                raw.filter(|s| !contains_raw_diag(s) && s.len() <= 160)
                    .map(str::to_string)
                    .unwrap_or_else(|| "需要正确的解压密码".into()),
            ),
        ),
        TaskStatus::PartialSuccess => {
            let kind = if let Some(s) = raw {
                let lower = s.to_ascii_lowercase();
                if s.contains("缺卷") || s.contains("缺少首卷") || lower.contains("missing_volume") {
                    "missing_volume"
                } else if s.contains("密码") || lower.contains("password") {
                    "nested_needs_password"
                } else if s.contains("层数") || lower.contains("max_depth") {
                    "nested_max_depth"
                } else if lower.contains("crc") {
                    "crc_failed"
                } else {
                    "partial_success"
                }
            } else {
                "partial_success"
            };
            let safe = match raw {
                Some(s) if !contains_raw_diag(s) => s.to_string(),
                Some(s) => {
                    let lower = s.to_ascii_lowercase();
                    if lower.contains("crc") {
                        "部分文件校验失败，已保留成功写入的内容".to_string()
                    } else if lower.contains("data error") {
                        "部分文件数据损坏，已保留成功写入的内容".to_string()
                    } else {
                        "部分文件未能解压，已保留成功写入的内容".to_string()
                    }
                }
                None => "部分文件已写入，其余项目未能完成".to_string(),
            };
            (Some(kind.into()), Some(safe))
        }
        TaskStatus::Failed => {
            let Some(s) = raw else {
                return (
                    Some("extract_failed".into()),
                    Some("解压失败，请检查压缩包完整性或目标权限".into()),
                );
            };
            let lower = s.to_ascii_lowercase();
            if lower.contains("crc failed") || lower.contains("crc") || s.contains("校验失败") {
                (
                    Some("crc_failed".into()),
                    Some("压缩包数据校验失败，文件可能已损坏或不完整".into()),
                )
            } else if lower.contains("data error") || s.contains("数据错误") {
                (
                    Some("data_error".into()),
                    Some("压缩包数据损坏，无法完成解压".into()),
                )
            } else if lower.contains("unexpected end of archive") || s.contains("意外结束") {
                (
                    Some("archive_truncated".into()),
                    Some("压缩包不完整或下载中断，无法解压".into()),
                )
            } else if lower.contains("headers error")
                || lower.contains("can not open")
                || lower.contains("cannot open")
                || lower.contains("not an archive")
                || s.contains("不是有效的压缩包")
            {
                (
                    Some("archive_corrupted".into()),
                    Some("压缩包损坏或格式不受支持，无法打开".into()),
                )
            } else if s.contains("缺卷") || s.contains("缺少首卷") || s.contains("缺少分卷") {
                let msg = if contains_raw_diag(s) {
                    "分卷不完整，请补齐全部卷后重试".to_string()
                } else {
                    s.to_string()
                };
                (Some("missing_volume".into()), Some(msg))
            } else if lower.contains("os error 5")
                || lower.contains("permission denied")
                || s.contains("拒绝访问")
                || s.contains("被占用")
            {
                (
                    Some("permission_denied".into()),
                    Some("目标文件被占用或没有写入权限".into()),
                )
            } else if lower.contains("os error 112")
                || lower.contains("no space")
                || s.contains("空间不足")
            {
                (
                    Some("disk_full".into()),
                    Some("目标磁盘可用空间不足".into()),
                )
            } else if lower.contains("wrong password") || (s.contains("密码") && s.contains("错")) {
                (
                    Some("wrong_password".into()),
                    Some("密码不正确，无法解压".into()),
                )
            } else if contains_raw_diag(s) {
                (
                    Some("extract_failed".into()),
                    Some("解压失败，压缩包可能损坏或格式不受支持".into()),
                )
            } else {
                (Some("extract_failed".into()), Some(s.to_string()))
            }
        }
    }
}

impl HistoryStore {
    pub fn default_path() -> PathBuf {
        match anyzip_core::config::config_dir() {
            Ok(dir) => dir.join(HISTORY_FILE_NAME),
            Err(_) => std::env::temp_dir().join(format!("anyzip-{HISTORY_FILE_NAME}")),
        }
    }

    pub fn load(path: PathBuf) -> Self {
        let mut records = match std::fs::read(&path) {
            Ok(bytes) => match serde_json::from_slice::<HistoryFile>(&bytes) {
                Ok(file) => file.records,
                Err(_) => VecDeque::new(),
            },
            Err(_) => VecDeque::new(),
        };
        while records.len() > MAX_HISTORY_RECORDS {
            records.pop_back();
        }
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

    pub fn list(&self) -> Vec<HistoryRecord> {
        self.records.iter().cloned().collect()
    }

    pub fn append(&mut self, record: HistoryRecord) {
        self.records.push_front(record);
        while self.records.len() > MAX_HISTORY_RECORDS {
            self.records.pop_back();
        }
        self.dirty = true;
    }

    pub fn append_from_outcome(&mut self, outcome: &TaskOutcome, source_window: &str) {
        let source_name = outcome
            .path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| outcome.path.to_string_lossy().to_string());
        let (error_kind, reason) =
            classify_and_sanitize_reason(outcome.status, outcome.reason.as_deref());
        let record = HistoryRecord {
            id: Uuid::new_v4().simple().to_string(),
            timestamp_ms: now_ms(),
            source_path: outcome.path.to_string_lossy().to_string(),
            source_name,
            related_count: outcome.related_paths.len(),
            dest_path: outcome
                .dest
                .as_ref()
                .map(|p| p.to_string_lossy().to_string()),
            outputs: outcome
                .outputs
                .iter()
                .map(|p| p.to_string_lossy().to_string())
                .collect(),
            status: status_str(outcome.status),
            error_kind,
            files: outcome.files,
            skipped_files: outcome.skipped_files,
            bytes: outcome.bytes,
            elapsed_ms: outcome.elapsed_ms,
            reason,
            source_window: source_window.to_string(),
        };
        self.append(record);
    }

    pub fn remove(&mut self, id: &str) -> bool {
        if let Some(pos) = self.records.iter().position(|r| r.id == id) {
            self.records.remove(pos);
            self.dirty = true;
            true
        } else {
            false
        }
    }

    /// Remove a record and atomically persist immediately. On save failure,
    /// restores the record in memory so UI state stays consistent with disk.
    pub fn remove_and_save(&mut self, id: &str) -> Result<bool, String> {
        let Some(pos) = self.records.iter().position(|r| r.id == id) else {
            return Ok(false);
        };
        let prev_dirty = self.dirty;
        let removed = self.records.remove(pos).expect("position validated");
        self.dirty = true;
        if let Err(err) = self.save() {
            self.records.insert(pos, removed);
            self.dirty = prev_dirty;
            return Err(err);
        }
        Ok(true)
    }

    pub fn clear(&mut self) -> usize {
        let removed = self.records.len();
        self.records.clear();
        if let Err(err) = std::fs::remove_file(&self.path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                eprintln!(
                    "warn: cannot delete history store {}: {err}",
                    self.path.display()
                );
            }
        }
        self.dirty = false;
        removed
    }

    /// Delete the backing file first and clear memory only on success (or when
    /// the file does not exist). Surfaces I/O errors instead of silently
    /// reporting a cleared state that reappears after restart.
    pub fn try_clear(&mut self) -> Result<usize, String> {
        if let Err(err) = std::fs::remove_file(&self.path) {
            if err.kind() != std::io::ErrorKind::NotFound {
                return Err(format!("清空历史记录失败：{err}"));
            }
        }
        let removed = self.records.len();
        self.records.clear();
        self.dirty = false;
        Ok(removed)
    }

    pub fn save(&mut self) -> Result<(), String> {
        let payload = HistoryFileRef {
            version: 1,
            records: &self.records,
        };
        let json =
            serde_json::to_vec_pretty(&payload).map_err(|e| format!("序列化历史记录失败：{e}"))?;
        crate::util::write_file_atomic(&self.path, &json)
            .map_err(|e| format!("写入历史记录失败：{e}"))?;
        self.dirty = false;
        Ok(())
    }

    pub fn save_if_dirty(&mut self) -> Result<bool, String> {
        if !self.dirty {
            return Ok(false);
        }
        self.save()?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-history-{tag}-{}-{}",
            std::process::id(),
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn history_roundtrip_remove_clear_and_no_secrets() {
        let dir = temp_dir("basic");
        let hist_path = dir.join("history.json");
        let proc_path = dir.join("processed.json");
        std::fs::write(&proc_path, b"{\"version\":1,\"records\":{}}").unwrap();

        let mut store = HistoryStore::load(hist_path.clone());
        assert_eq!(store.count(), 0);
        let mut o1 = TaskOutcome::default();
        o1.path = PathBuf::from("D:/demo/a.zip");
        o1.dest = Some(PathBuf::from("D:/out/a"));
        o1.outputs = vec![PathBuf::from("D:/out/a/file.txt")];
        o1.status = Some(TaskStatus::Success);
        o1.files = 3;
        o1.bytes = 1024;
        o1.elapsed_ms = 42;
        o1.password_source = Some("config".into());
        store.append_from_outcome(&o1, "main");

        let mut o2 = TaskOutcome::default();
        o2.path = PathBuf::from("D:/demo/b.7z");
        o2.status = Some(TaskStatus::NeedsPassword);
        o2.reason = Some("没有匹配的密码".into());
        store.append_from_outcome(&o2, "quick");

        assert!(store.save_if_dirty().unwrap());
        assert!(!store.save_if_dirty().unwrap());

        let raw = std::fs::read_to_string(&hist_path).unwrap();
        assert!(!raw.contains("passwordSource"));
        assert!(!raw.contains("passwordsTried"));

        let mut reloaded = HistoryStore::load(hist_path.clone());
        let list = reloaded.list();
        assert_eq!(list.len(), 2);
        // Most recent first.
        assert_eq!(list[0].source_name, "b.7z");
        assert_eq!(list[0].source_window, "quick");
        assert_eq!(list[1].source_name, "a.zip");

        let first_id = list[0].id.clone();
        assert!(reloaded.remove(&first_id));
        assert!(!reloaded.remove("missing"));
        assert_eq!(reloaded.count(), 1);
        reloaded.save().unwrap();

        assert_eq!(reloaded.clear(), 1);
        assert_eq!(reloaded.count(), 0);
        assert!(!hist_path.exists());
        // processed.json remains completely untouched.
        assert!(proc_path.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_caps_records_at_max() {
        let dir = temp_dir("cap");
        let mut store = HistoryStore::load(dir.join("history.json"));
        for i in 0..(MAX_HISTORY_RECORDS + 25) {
            let mut o = TaskOutcome::default();
            o.path = PathBuf::from(format!("D:/demo/item_{i}.zip"));
            o.status = Some(TaskStatus::Success);
            store.append_from_outcome(&o, "main");
        }
        assert_eq!(store.count(), MAX_HISTORY_RECORDS);
        assert_eq!(store.list()[0].source_name, "item_1024.zip");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn f14_history_sanitizes_raw_7zip_diagnostics_and_preserves_paths() {
        let dir = temp_dir("sanitize");
        let mut store = HistoryStore::load(dir.join("history.json"));
        let mut o = TaskOutcome::default();
        o.path = PathBuf::from(r"D:\samples\broken.zip");
        o.dest = Some(PathBuf::from(r"D:\out\broken"));
        o.status = Some(TaskStatus::Failed);
        o.reason = Some(
            r"7-Zip exited with code 2 (C:\Tools\7z.exe x -pSUPER_SECRET): ERROR: CRC Failed : payload.bin".into(),
        );
        store.append_from_outcome(&o, "main");
        store.save().unwrap();

        let raw = std::fs::read_to_string(dir.join("history.json")).unwrap();
        assert!(!raw.contains("ERROR: CRC Failed"));
        assert!(!raw.contains("7-Zip exited with code"));
        assert!(!raw.contains("7z.exe"));
        assert!(!raw.contains("SUPER_SECRET"));
        assert!(!raw.contains("-p"));
        let rec = &store.list()[0];
        assert_eq!(rec.error_kind.as_deref(), Some("crc_failed"));
        assert_eq!(rec.source_path, r"D:\samples\broken.zip");
        assert_eq!(rec.dest_path.as_deref(), Some(r"D:\out\broken"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn remove_and_save_rolls_back_and_try_clear_surfaces_io_errors() {
        let dir = temp_dir("atomic-errors");
        // Point history path at a directory so both atomic rename and remove_file fail.
        let bad_path = dir.join("history-dir");
        std::fs::create_dir_all(bad_path.join("keep")).unwrap();

        let mut store = HistoryStore::load(bad_path.clone());
        let mut o = TaskOutcome::default();
        o.path = PathBuf::from("D:/demo/item.zip");
        o.status = Some(TaskStatus::Success);
        store.append_from_outcome(&o, "main");
        store.dirty = false;
        let id = store.list()[0].id.clone();

        // Failed remove_and_save must keep memory intact and preserve prior dirty flag.
        assert!(store.remove_and_save(&id).is_err());
        assert_eq!(store.count(), 1);
        assert_eq!(store.list()[0].id, id);
        assert!(!store.dirty);

        // Missing ID is a clean Ok(false).
        assert_eq!(store.remove_and_save("missing").unwrap(), false);

        // Failed try_clear must return Err and leave records intact.
        assert!(store.try_clear().is_err());
        assert_eq!(store.count(), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
