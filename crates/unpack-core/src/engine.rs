//! End-to-end pipeline for a single archive:
//! detect -> (SSEFE decrypt) -> password -> re-list -> plan -> extract into staging
//! -> security scrub -> nested cascade -> land -> record.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use regex::Regex;
use uuid::Uuid;

use crate::cancel::{wait_pause_or_cancel, CancelToken, PauseGate};
use crate::detect;
use crate::error::{Result, UpError};
use crate::layout::{
    self, BatchConflictState, ConflictAction, ConflictHandler, ConflictKind, LandConflictCtx,
    MoveStats,
};
use crate::processed::{ProcessedOutputEntry, ProcessedStore};
use crate::sevenzip::{ExtractStats, ListResult, PwCheck, SevenZip};
use crate::split::{self, SplitFamily};
use crate::ssefe::{self, SsefeError};
use crate::types::*;
use crate::util::{
    delete_verified_file, fingerprint, free_space, human_bytes, inspect_file_identity,
    normalize_path_key, path_exists_no_follow, remove_path, DeleteVerifiedOutcome,
};

/// Extensions that are ZIP containers but should not be expanded by accident.
pub const DOC_EXTS: &[&str] = &[
    "docx", "docm", "xlsx", "xlsm", "pptx", "pptm", "odt", "ods", "odp", "jar", "apk", "epub",
    "ipa", "vsix", "nupkg", "whl", "xpi",
];

/// A password that was accepted for the current archive / cascade layer.
#[derive(Clone, Debug)]
struct PasswordHit {
    /// `config` (RunConfig.passwords), `hint` (archive comment) or `empty`.
    source: String,
    password: String,
    /// 1-based position in the candidate pool (drives `TaskPasswordAttempt.tried`
    /// and the "使用候选密码 #N 成功" warning).
    tried: usize,
    /// Derived SSEFE keys cached during `find_ssefe_password` so decryption
    /// does not run Argon2id a second time.
    ssefe_keys: Option<anyzip_core::Keys>,
}

/// Build the ordered, de-duplicated password candidate pool for one archive
/// layer: `RunConfig.passwords` (source `config`) -> archive comment `hint`s ->
/// the empty password (source `empty`, only when `try_empty_password`).
///
/// Every cascade layer rebuilds the pool from scratch, so an inner archive whose
/// password differs from the outer one can still be unlocked.
fn password_candidates(cfg: &RunConfig, det: &Detection) -> Vec<PasswordHit> {
    let mut cands: Vec<PasswordHit> = Vec::new();
    for password in &cfg.passwords {
        cands.push(PasswordHit {
            source: "config".to_string(),
            password: password.clone(),
            tried: 0,
            ssefe_keys: None,
        });
    }
    for hint in &det.hints {
        cands.push(PasswordHit {
            source: "hint".to_string(),
            password: hint.clone(),
            tried: 0,
            ssefe_keys: None,
        });
    }
    if cfg.try_empty_password {
        cands.push(PasswordHit {
            source: "empty".to_string(),
            password: String::new(),
            tried: 0,
            ssefe_keys: None,
        });
    }
    let mut seen: HashSet<String> = HashSet::new();
    // Empty strings are never valid explicit passwords; the empty candidate is
    // only injected above when explicitly requested.
    cands.retain(|c| !c.password.is_empty() || c.source == "empty");
    cands.retain(|c| seen.insert(c.password.clone()));
    for (index, cand) in cands.iter_mut().enumerate() {
        cand.tried = index + 1;
    }
    cands
}

/// Candidates strictly after `tried_through`, i.e. the ones not attempted yet.
fn candidates_after(pool: &[PasswordHit], tried_through: usize) -> Vec<PasswordHit> {
    pool.iter()
        .filter(|candidate| candidate.tried > tried_through)
        .cloned()
        .collect()
}

/// A 7-Zip password rejection is retryable with the next candidate; every other
/// extraction error is final.
fn is_retryable_rejection(error: &UpError) -> bool {
    matches!(error, UpError::PasswordRequired)
}

/// Only a wrong SSEFE password is retryable; integrity/format errors are final.
fn is_retryable_ssefe(error: &SsefeError) -> bool {
    matches!(error, SsefeError::WrongPassword)
}

/// Warning appended to a successful outcome when the first candidate did not work.
fn non_first_candidate_warning(hit: &PasswordHit) -> Option<String> {
    (hit.tried > 1).then(|| format!("使用候选密码 #{} 成功", hit.tried))
}

/// Outcome of verifying a preserved [`NestedPending`] state before resuming.
#[derive(Clone, Debug)]
pub struct NestedVerifyResult {
    pub valid: bool,
    pub failure_kind: Option<NestedVerifyFailureKind>,
    pub reason: Option<String>,
    pub missing_paths: Vec<PathBuf>,
    pub effective_entry: Option<PathBuf>,
    pub split: Option<SplitGroupInfo>,
}

/// Validate that every task-owned retained intermediate file still exists with
/// identical OS object identity, size, and SHA-256 digest (rejecting symlinks,
/// reparse points, and same-byte replacement copies).
/// For split families, newly added volumes belonging to the same family are
/// allowed to fill missing volume slots, and are never marked as task-owned.
pub fn verify_nested_pending(pending: &NestedPending) -> NestedVerifyResult {
    if pending.retained_files.is_empty() {
        return NestedVerifyResult {
            valid: false,
            failure_kind: Some(NestedVerifyFailureKind::InvalidRecord),
            reason: Some("缺少可信的中间文件校验记录，请从原始压缩包重新开始".into()),
            missing_paths: vec![pending.resume_entry.clone()],
            effective_entry: None,
            split: None,
        };
    }

    let mut missing_paths: Vec<PathBuf> = Vec::new();
    for rec in &pending.retained_files {
        match inspect_file_identity(&rec.path) {
            Ok(cur) => {
                if rec.volume_id.is_none()
                    || rec.file_id.is_none()
                    || cur.volume_id.is_none()
                    || cur.file_id.is_none()
                {
                    return NestedVerifyResult {
                        valid: false,
                        failure_kind: Some(NestedVerifyFailureKind::UnverifiableIdentity),
                        reason: Some(format!(
                            "无法核实中间内层文件对象身份，已保护现有文件：{}，请从原始压缩包重新开始",
                            rec.path.display()
                        )),
                        missing_paths,
                        effective_entry: None,
                        split: None,
                    };
                }
                if cur.volume_id != rec.volume_id
                    || cur.file_id != rec.file_id
                    || cur.size != rec.size
                    || !cur.sha256.eq_ignore_ascii_case(&rec.sha256)
                {
                    return NestedVerifyResult {
                        valid: false,
                        failure_kind: Some(NestedVerifyFailureKind::InputChanged),
                        reason: Some(format!(
                            "中间内层文件已被修改或替换，已保护现有文件：{}，请从原始压缩包重新开始",
                            rec.path.display()
                        )),
                        missing_paths,
                        effective_entry: None,
                        split: None,
                    };
                }
            }
            Err(UpError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                missing_paths.push(rec.path.clone());
            }
            Err(err) => {
                return NestedVerifyResult {
                    valid: false,
                    failure_kind: Some(NestedVerifyFailureKind::InputChanged),
                    reason: Some(format!(
                        "中间内层文件无法读取或不再是普通文件，已保护现有数据：{}（{err}），请从原始压缩包重新开始",
                        rec.path.display()
                    )),
                    missing_paths,
                    effective_entry: None,
                    split: None,
                };
            }
        }
    }
    if !missing_paths.is_empty() {
        return NestedVerifyResult {
            valid: false,
            failure_kind: Some(NestedVerifyFailureKind::InputMissing),
            reason: Some(format!(
                "中间内层文件已不存在或失效：{}，请从原始压缩包重新开始",
                missing_paths[0].display()
            )),
            missing_paths,
            effective_entry: None,
            split: None,
        };
    }

    if pending.is_split {
        let probe = if pending.resume_entry.is_file() {
            pending.resume_entry.clone()
        } else {
            pending.retained_files[0].path.clone()
        };
        let Some(family) = split::discover(&probe) else {
            return NestedVerifyResult {
                valid: false,
                failure_kind: Some(NestedVerifyFailureKind::InputMissing),
                reason: Some("无法识别保留的内层分卷组，请从原始压缩包重新开始".into()),
                missing_paths: vec![probe],
                effective_entry: None,
                split: None,
            };
        };
        let family_keys: HashSet<PathBuf> = family
            .volumes
            .iter()
            .map(|v| normalize_path_key(&v.path))
            .collect();
        if !pending
            .retained_files
            .iter()
            .all(|r| family_keys.contains(&normalize_path_key(&r.path)))
        {
            return NestedVerifyResult {
                valid: false,
                failure_kind: Some(NestedVerifyFailureKind::InputChanged),
                reason: Some("内层分卷目录已发生变化，请从原始压缩包重新开始".into()),
                missing_paths: Vec::new(),
                effective_entry: None,
                split: Some(family.to_group_info()),
            };
        }
        let info = family.to_group_info();
        if let Some(hint) = &info.missing_hint {
            return NestedVerifyResult {
                valid: false,
                failure_kind: Some(NestedVerifyFailureKind::MissingVolume),
                reason: Some(format!(
                    "内层分卷尚未齐备（{hint}），请将缺失分卷放到 {} 后再继续",
                    pending.dest_dir.display()
                )),
                missing_paths: Vec::new(),
                effective_entry: None,
                split: Some(info),
            };
        }
        let Some(first) = family.first() else {
            return NestedVerifyResult {
                valid: false,
                failure_kind: Some(NestedVerifyFailureKind::MissingVolume),
                reason: Some(format!(
                    "缺少内层分卷首卷：{}，请放到 {} 后再继续",
                    family.expected_first_name(),
                    pending.dest_dir.display()
                )),
                missing_paths: vec![pending.dest_dir.join(family.expected_first_name())],
                effective_entry: None,
                split: Some(info),
            };
        };
        return NestedVerifyResult {
            valid: true,
            failure_kind: None,
            reason: None,
            missing_paths: Vec::new(),
            effective_entry: Some(first.path.clone()),
            split: Some(info),
        };
    }

    let entry_key = normalize_path_key(&pending.resume_entry);
    if !pending
        .retained_files
        .iter()
        .any(|r| normalize_path_key(&r.path) == entry_key)
    {
        return NestedVerifyResult {
            valid: false,
            failure_kind: Some(NestedVerifyFailureKind::InvalidRecord),
            reason: Some("内层续接入口不在任务保留清单内，已拒绝继续以保护文件".into()),
            missing_paths: Vec::new(),
            effective_entry: None,
            split: None,
        };
    }
    NestedVerifyResult {
        valid: true,
        failure_kind: None,
        reason: None,
        missing_paths: Vec::new(),
        effective_entry: Some(pending.resume_entry.clone()),
        split: None,
    }
}

pub struct Engine {
    pub sz: SevenZip,
    pub cfg: RunConfig,
    /// Fingerprints of already processed archives (`processed.json`). Loaded at
    /// construction, mutated in `process_file`, flushed by `run_batch`.
    processed: Mutex<ProcessedStore>,
    /// Shared per-batch conflict resolution state (supports `ConflictPolicy::Ask`).
    conflicts: Arc<BatchConflictState>,
    conflict_handler: Option<ConflictHandler>,
    /// Trusted retained intermediate snapshots emitted by this Engine instance.
    pending_resumes: Mutex<HashMap<String, NestedPending>>,
    /// Active single-flight resume IDs currently executing on this Engine.
    in_flight_resumes: Mutex<HashSet<String>>,
}

struct InFlightResumeGuard<'a> {
    set: &'a Mutex<HashSet<String>>,
    id: String,
}

impl Drop for InFlightResumeGuard<'_> {
    fn drop(&mut self) {
        if !self.id.is_empty() {
            let mut guard = self.set.lock().unwrap_or_else(|p| p.into_inner());
            guard.remove(&self.id);
        }
    }
}

/// Removes a path when dropped, unless `keep()` was called — temp files never leak.
struct TempGuard(Option<PathBuf>);

impl TempGuard {
    fn set(&mut self, p: PathBuf) {
        self.0 = Some(p);
    }
    fn keep(&mut self) {
        self.0 = None;
    }
}

impl Drop for TempGuard {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = remove_path(p);
        }
    }
}

impl Engine {
    pub fn new(sz: SevenZip, cfg: RunConfig) -> Self {
        let path = cfg
            .processed_path
            .clone()
            .unwrap_or_else(ProcessedStore::default_path);
        let processed = if cfg.skip_processed {
            ProcessedStore::load(path)
        } else {
            ProcessedStore::empty(path)
        };
        Self {
            sz,
            processed: Mutex::new(processed),
            cfg,
            conflicts: Arc::new(BatchConflictState::new(None)),
            conflict_handler: None,
            pending_resumes: Mutex::new(HashMap::new()),
            in_flight_resumes: Mutex::new(HashSet::new()),
        }
    }

    fn record_pending_resume(&self, pending: &NestedPending) {
        if pending.resume_id.is_empty() {
            return;
        }
        let mut map = self
            .pending_resumes
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        map.insert(pending.resume_id.clone(), pending.clone());
    }

    pub fn lookup_pending_resume(&self, resume_id: &str) -> Option<NestedPending> {
        self.pending_resumes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(resume_id)
            .cloned()
    }

    pub fn remove_pending_resume(&self, resume_id: &str) -> bool {
        if resume_id.is_empty() {
            return false;
        }
        self.pending_resumes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(resume_id)
            .is_some()
    }

    pub fn pending_resume_count(&self) -> usize {
        self.pending_resumes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .len()
    }

    pub fn clear_pending_resumes(&self) {
        self.pending_resumes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clear();
    }

    fn find_pending_resume_by_entry(&self, resume_entry: &Path, dest_dir: &Path) -> Option<NestedPending> {
        let entry_key = normalize_path_key(resume_entry);
        let dest_key = normalize_path_key(dest_dir);
        self.pending_resumes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .find(|p| {
                normalize_path_key(&p.resume_entry) == entry_key
                    && normalize_path_key(&p.dest_dir) == dest_key
            })
            .cloned()
    }

    /// Attach an interactive conflict resolver for `ConflictPolicy::Ask`.
    pub fn with_conflict_handler(mut self, handler: Option<ConflictHandler>) -> Self {
        self.conflict_handler = handler.clone();
        self.conflicts = Arc::new(BatchConflictState::new(handler));
        self
    }

    /// Resume extraction using a trusted [`NestedPending`] snapshot created by
    /// the Rust core (verifies integrity before and again before cleanup,
    /// preserves user-added volumes, and strictly enforces original max depth).
    pub async fn resume_nested(
        &self,
        id: u64,
        pending: &NestedPending,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> TaskOutcome {
        let started = Instant::now();
        let origin_path = if !pending.origin_path.as_os_str().is_empty() {
            pending.origin_path.clone()
        } else {
            pending.resume_entry.clone()
        };
        if cancel.is_cancelled() {
            return TaskOutcome {
                task_id: id,
                status: Some(TaskStatus::Cancelled),
                path: origin_path,
                dest: Some(pending.dest_dir.clone()),
                reason: Some("已取消".into()),
                nested_pending: Some(pending.clone()),
                integrity_issues: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                ..Default::default()
            };
        }

        let _in_flight_guard = if !pending.resume_id.is_empty() {
            let mut set = self
                .in_flight_resumes
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if !set.insert(pending.resume_id.clone()) {
                return TaskOutcome {
                    task_id: id,
                    status: Some(TaskStatus::Failed),
                    path: origin_path,
                    dest: Some(pending.dest_dir.clone()),
                    reason: Some("该内层续接任务正在执行，请勿重复触发".into()),
                    nested_pending: Some(pending.clone()),
                    integrity_issues: true,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    ..Default::default()
                };
            }
            Some(InFlightResumeGuard {
                set: &self.in_flight_resumes,
                id: pending.resume_id.clone(),
            })
        } else {
            None
        };

        let verify = verify_nested_pending(pending);
        if !verify.valid {
            if verify.failure_kind == Some(NestedVerifyFailureKind::MissingVolume) {
                let mut kept = pending.clone();
                if let Some(reason) = &verify.reason {
                    kept.reason = reason.clone();
                }
                if let Some(info) = &verify.split {
                    kept.missing_hint = info.missing_hint.clone();
                }
                self.record_pending_resume(&kept);
                let warn_line = verify
                    .reason
                    .clone()
                    .unwrap_or_else(|| "内层分卷尚未齐备，请补齐后继续".into());
                return TaskOutcome {
                    task_id: id,
                    status: Some(TaskStatus::PartialSuccess),
                    path: origin_path,
                    dest: Some(pending.dest_dir.clone()),
                    reason: verify.reason,
                    warnings: vec![warn_line],
                    nested_pending: Some(kept),
                    integrity_issues: true,
                    elapsed_ms: started.elapsed().as_millis() as u64,
                    ..Default::default()
                };
            }
            self.remove_pending_resume(&pending.resume_id);
            return TaskOutcome {
                task_id: id,
                status: Some(TaskStatus::Failed),
                path: origin_path,
                dest: Some(pending.dest_dir.clone()),
                reason: verify.reason,
                integrity_issues: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                ..Default::default()
            };
        }
        let Some(effective_entry) = verify.effective_entry else {
            return TaskOutcome {
                task_id: id,
                status: Some(TaskStatus::Failed),
                path: origin_path,
                dest: Some(pending.dest_dir.clone()),
                reason: Some("无法确定内层续接入口，请从原始压缩包重新开始".into()),
                integrity_issues: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                ..Default::default()
            };
        };

        let orig_max_depth = if pending.max_depth > 0 {
            pending.max_depth
        } else {
            self.cfg.effective_max_depth()
        };
        let remaining = orig_max_depth.saturating_sub(pending.consumed_depth);
        if remaining == 0 {
            let reason = format!(
                "已达原始最大嵌套层数（{orig_max_depth}），已停止继续解包并保留：{}",
                effective_entry.display()
            );
            return TaskOutcome {
                task_id: id,
                status: Some(TaskStatus::PartialSuccess),
                path: origin_path,
                dest: Some(pending.dest_dir.clone()),
                reason: Some(reason.clone()),
                warnings: vec![reason],
                integrity_issues: true,
                nested_pending: Some(pending.clone()),
                elapsed_ms: started.elapsed().as_millis() as u64,
                ..Default::default()
            };
        }

        let mut child_cfg = self.cfg.clone();
        child_cfg.output_root = Some(pending.dest_dir.clone());
        child_cfg.skip_processed = false;
        child_cfg.nested = true;
        child_cfg.layout = pending.layout;
        child_cfg.conflict = pending.conflict;
        child_cfg.max_depth = orig_max_depth;

        let child_sz = SevenZip::with_password_mode(self.sz.exe.clone(), self.sz.password_mode);
        let child_engine = Engine {
            sz: child_sz,
            cfg: child_cfg,
            processed: Mutex::new(ProcessedStore::empty(ProcessedStore::default_path())),
            conflicts: Arc::clone(&self.conflicts),
            conflict_handler: self.conflict_handler.clone(),
            pending_resumes: Mutex::new(HashMap::new()),
            in_flight_resumes: Mutex::new(HashSet::new()),
        };

        // Pass `remaining - 1` as the explicit nested budget so `0` stops
        // immediately after unpacking this resumed layer (never boosted to 1).
        // Box the large inner future so Windows debug builds (1 MiB main thread stack)
        // never overflow when resuming through `process_file_internal`.
        let mut outcome = Box::pin(child_engine.process_file_internal(
            id,
            &effective_entry,
            None,
            cancel,
            gate,
            emit,
            Some(remaining - 1),
            pending.consumed_depth + 1,
            Some(orig_max_depth),
            Some(&origin_path),
        ))
        .await;

        // Clean up ONLY task-owned retained intermediates using handle-verified
        // OS object identity + size + SHA-256 checks. Never falls back to
        // recursive directory removal; any mismatch/lock/error leaves the file
        // intact and emits a visible warning without dropping written outputs.
        if outcome.status == Some(TaskStatus::Success)
            && !outcome.integrity_issues
            && outcome.files > 0
        {
            let output_keys: HashSet<PathBuf> = outcome
                .outputs
                .iter()
                .map(|p| normalize_path_key(p))
                .collect();
            for rec in &pending.retained_files {
                let key = normalize_path_key(&rec.path);
                if output_keys.contains(&key) {
                    continue;
                }
                match delete_verified_file(
                    &rec.path,
                    rec.size,
                    &rec.sha256,
                    rec.volume_id,
                    rec.file_id,
                ) {
                    DeleteVerifiedOutcome::Deleted | DeleteVerifiedOutcome::Missing => {}
                    DeleteVerifiedOutcome::UnverifiableIdentity => {
                        outcome.warnings.push(format!(
                            "无法核实中间文件对象身份，已保留未删除：{}",
                            rec.path.display()
                        ));
                    }
                    DeleteVerifiedOutcome::NotRegularFile => {
                        outcome.warnings.push(format!(
                            "中间路径已变为目录或链接，已拒绝删除并保留：{}",
                            rec.path.display()
                        ));
                    }
                    DeleteVerifiedOutcome::IdentityChanged => {
                        outcome.warnings.push(format!(
                            "中间文件对象已被替换，已保留未删除：{}",
                            rec.path.display()
                        ));
                    }
                    DeleteVerifiedOutcome::ContentChanged => {
                        outcome.warnings.push(format!(
                            "中间文件内容在续接后发生变化，已保留未删除：{}",
                            rec.path.display()
                        ));
                    }
                    DeleteVerifiedOutcome::Failed(err) => {
                        outcome.warnings.push(format!(
                            "中间文件清理失败（可能被占用），已保留未删除：{}（{err}）",
                            rec.path.display()
                        ));
                    }
                }
            }
        }
        outcome.path = origin_path;
        if let Some(child_pending) = outcome.nested_pending.as_ref() {
            self.record_pending_resume(child_pending);
            if !pending.resume_id.is_empty() && child_pending.resume_id != pending.resume_id {
                self.remove_pending_resume(&pending.resume_id);
            }
        } else if outcome.status == Some(TaskStatus::Success) {
            self.remove_pending_resume(&pending.resume_id);
        } else if matches!(
            outcome.status,
            Some(TaskStatus::Cancelled) | Some(TaskStatus::NeedsPassword)
        ) {
            self.record_pending_resume(pending);
            outcome.nested_pending = Some(pending.clone());
        }
        outcome
    }

    /// Legacy signature kept for callers passing `(resume_entry, inner_paths, dest_dir, depth_offset)`:
    /// strictly looks up the trusted snapshot recorded on this `Engine` instance
    /// and never trusts arbitrary caller-supplied `inner_paths` or `depth_offset`.
    #[allow(clippy::too_many_arguments)]
    pub async fn resume_nested_task(
        &self,
        id: u64,
        resume_entry: &Path,
        _inner_paths: &[PathBuf],
        dest_dir: &Path,
        _depth_offset: usize,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> TaskOutcome {
        let started = Instant::now();
        let Some(trusted) = self.find_pending_resume_by_entry(resume_entry, dest_dir) else {
            return TaskOutcome {
                task_id: id,
                status: Some(TaskStatus::Failed),
                path: resume_entry.to_path_buf(),
                dest: Some(dest_dir.to_path_buf()),
                reason: Some(format!(
                    "未找到可信的中间文件记录或状态已过期：{}，请从原始压缩包重新开始",
                    resume_entry.display()
                )),
                integrity_issues: true,
                elapsed_ms: started.elapsed().as_millis() as u64,
                ..Default::default()
            };
        };
        self.resume_nested(id, &trusted, cancel, gate, emit).await
    }

    fn processed_lock(&self) -> std::sync::MutexGuard<'_, ProcessedStore> {
        self.processed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Persist the processed-fingerprint store when mutated. Called once when a
    /// batch ends; write failures are non-fatal (the next batch simply re-extracts).
    pub async fn save_processed(&self) {
        let _ = self.processed_lock().save_if_dirty();
    }

    /// Number of fingerprints currently remembered.
    pub fn processed_count(&self) -> usize {
        self.processed_lock().count()
    }

    /// Forget every processed fingerprint (GUI "forget processed"). Returns how
    /// many records were dropped; the on-disk file is removed as well.
    pub fn forget_processed(&self) -> usize {
        self.processed_lock().remove_all()
    }

    pub async fn process_file(
        &self,
        id: u64,
        path: &Path,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> TaskOutcome {
        self.process_file_with_split(id, path, None, cancel, gate, emit)
            .await
    }

    /// Process a single archive reusing a pre-computed split-family lookup when
    /// supplied by a batch `SplitIndex`. Passing `None` falls back to scanning
    /// the archive's parent directory directly.
    pub async fn process_file_with_split(
        &self,
        id: u64,
        path: &Path,
        known_split: Option<Option<Arc<SplitFamily>>>,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> TaskOutcome {
        Box::pin(self.process_file_internal(
            id,
            path,
            known_split,
            cancel,
            gate,
            emit,
            None,
            0,
            None,
            None,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn process_file_internal(
        &self,
        id: u64,
        path: &Path,
        known_split: Option<Option<Arc<SplitFamily>>>,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
        nested_budget: Option<usize>,
        base_consumed_depth: usize,
        original_max_depth: Option<usize>,
        origin_override: Option<&Path>,
    ) -> TaskOutcome {
        let started = Instant::now();
        let cfg = &self.cfg;
        let mut staging_guard = TempGuard(None);
        // Plaintext ZIP produced by SSEFE decryption (removed on every exit path).
        let mut plain_guard = TempGuard(None);
        // Decrypted split volumes (SSEFE families) live here until landing.
        let mut volume_guard = TempGuard(None);
        let mut warnings: Vec<String> = Vec::new();
        let mut out = TaskOutcome {
            task_id: id,
            path: path.to_path_buf(),
            ..Default::default()
        };
        macro_rules! bail {
            ($status:expr, $reason:expr) => {{
                if matches!($status, TaskStatus::Failed) && cfg.keep_broken {
                    staging_guard.keep();
                }
                out.warnings = warnings.clone();
                out.status = Some($status);
                out.reason = Some($reason.to_string());
                out.elapsed_ms = started.elapsed().as_millis() as u64;
                return out;
            }};
        }

        if !wait_pause_or_cancel(gate, cancel).await {
            bail!(TaskStatus::Cancelled, "已取消");
        }

        // --- split / multi-volume family -------------------------------------
        // Only the first volume is a valid 7-Zip entry point; 7-Zip locates the
        // sibling volumes by name in the same folder. run_batch already collapses
        // families, but a single dropped later volume must still give an
        // actionable reason — and work when the first volume exists on disk.
        let split_family: Option<Arc<SplitFamily>> = match known_split {
            Some(precomputed) => precomputed,
            None => split::discover(path).map(Arc::new),
        };
        // Report the whole volume family on the outcome so the GUI can settle
        // the status rows of the sibling volumes too (only the first volume
        // becomes a task). Must be set before any bail below, including the
        // `missing_first` skip, so skipped/failed/success all carry it.
        if let Some(family) = &split_family {
            out.related_paths = family.volumes.iter().map(|v| v.path.clone()).collect();
            if family.missing_first() {
                bail!(
                    TaskStatus::Skipped,
                    format!(
                        "分卷压缩包：请添加第一卷/主卷（.001 / .part1.rar / .rar / .zip）；期望首卷：{}",
                        family.expected_first_name()
                    )
                );
            }
        }
        let source_path: PathBuf = split_family
            .as_ref()
            .and_then(|family| family.first().map(|volume| volume.path.clone()))
            .unwrap_or_else(|| path.to_path_buf());

        // --- skip files that were already processed successfully -------------
        // The sample hash is only needed for the opt-in processed store. When it
        // is computed here it is handed to `detect` so the file is never hashed
        // twice; with the store off detection stays the only reader.
        let expected_parent = cfg
            .output_root
            .clone()
            .or_else(|| path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        let mut fp = String::new();
        if cfg.skip_processed {
            fp = fingerprint(&source_path).unwrap_or_default();
            if !fp.is_empty()
                && self
                    .processed_lock()
                    .should_skip(&fp, &expected_parent)
                    .is_some()
            {
                bail!(
                    TaskStatus::Skipped,
                    "已处理过（历史记录跳过）：如需重新解压请点「重新解压」或在设置中关闭「跳过已处理」"
                );
            }
        }

        // --- detect -----------------------------------------------------------
        emit(TaskEvent::TaskStage {
            id,
            stage: "detect".into(),
            detail: None,
        });
        let mut det = match detect::detect_with_context(
            &self.sz,
            &source_path,
            cancel,
            if fp.is_empty() { None } else { Some(fp.as_str()) },
            detect::KnownSplit::Checked(split_family.as_deref()),
        )
        .await
        {
            Ok(d) => d,
            Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
            Err(e) => bail!(TaskStatus::Failed, e.to_string()),
        };
        if cfg.skip_processed && fp.is_empty() {
            fp = det.fingerprint.clone();
        }
        emit(TaskEvent::TaskDetected {
            id,
            detection: det.clone(),
        });
        out.detection = Some(det.clone());
        let _carved_guard = TempGuard(det.carved_path.clone());

        if !wait_pause_or_cancel(gate, cancel).await {
            bail!(TaskStatus::Cancelled, "已取消");
        }

        // --- split completeness (plain families; SSEFE is handled below) -----
        if let Some(family) = &split_family {
            if det.kind != FileKind::SsefeEncrypted {
                // A 7z start header knows the logical stream size, hence the
                // expected volume count, even when 7-Zip cannot list the archive.
                if family.kind == split::SplitKind::SevenZip {
                    if let Some(expected) = split::expected_7z_volumes(&source_path) {
                        let found = family.volume_count() as u32;
                        if expected > found {
                            bail!(
                                TaskStatus::Failed,
                                format!("分卷压缩包缺少后续卷（找到 {found}/{expected} 卷）")
                            );
                        }
                    }
                }
                if let Some(missing) = family.missing_continuation_hint() {
                    bail!(
                        TaskStatus::Failed,
                        format!(
                            "分卷压缩包缺少后续卷：{missing}（已找到 {} 卷）",
                            family.volume_count()
                        )
                    );
                }
                // zip/rar expose no count before listing: a failed listing plus a
                // split header is the best signal available.
                if !det.listing_ok_no_pw && det.password_state != PasswordState::NeedsPassword {
                    match self.sz.list_split(&source_path, cancel).await {
                        Ok(Some(partial)) => {
                            let found = family.volume_count().max(partial.volumes as usize);
                            bail!(
                                TaskStatus::Failed,
                                format!(
                                    "分卷压缩包缺少后续卷（找到 {found} 卷，无法读取完整分卷信息）"
                                )
                            );
                        }
                        Ok(None) => {}
                        Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                        Err(_) => {}
                    }
                }
                // Detection metadata for families whose header listing failed
                // (detect.rs covers the happy path).
                if det.container != family.kind.container() {
                    det.container = family.kind.container().to_string();
                    det.format = Some(family.kind.ext().to_string());
                    det.kind = FileKind::Archive;
                    det.notes.push(family.describe());
                    out.detection = Some(det.clone());
                    emit(TaskEvent::TaskDetected {
                        id,
                        detection: det.clone(),
                    });
                }
            }
        }

        let is_ssefe = det.kind == FileKind::SsefeEncrypted;
        let mut read_path: PathBuf = det
            .carved_path
            .clone()
            .unwrap_or_else(|| source_path.clone());
        let mut chosen: Option<PasswordHit> = None;
        let mut produced: Option<(PathBuf, Vec<PathBuf>)> = None;

        // Can the opt-in Windows "execute the self-extractor" downgrade apply?
        // Only for PE files whose payload 7-Zip could not read as data.
        let sfx_exec_allowed = !is_ssefe
            && cfg.allow_execute_sfx
            && !cfg.dry_run
            && cfg!(target_os = "windows")
            && det.container == "pe"
            && det.kind == FileKind::NotArchive;

        if !is_ssefe {
            if !sfx_exec_allowed {
                match det.kind {
                    FileKind::NotArchive => bail!(TaskStatus::Skipped, "不是压缩包"),
                    FileKind::Unknown => bail!(TaskStatus::Skipped, "无法识别的格式"),
                    _ => {}
                }
            }
            if !cfg.force_documents {
                if let Some(ext) = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                {
                    if DOC_EXTS.contains(&ext.as_str()) {
                        bail!(
                            TaskStatus::Skipped,
                            format!("文档容器 .{ext}（启用 force_documents 可展开）")
                        );
                    }
                }
                if det.office_like {
                    bail!(TaskStatus::Skipped, "看起来是 Office/JAR 文档容器");
                }
            }

            // --- password (inner 7-Zip archive) ------------------------------
            if det.password_state == PasswordState::NeedsPassword {
                emit(TaskEvent::TaskStage {
                    id,
                    stage: "password".into(),
                    detail: None,
                });
                let (found, tried) = match self
                    .find_7z_password(id, &read_path, &det, cancel, gate, &mut *emit)
                    .await
                {
                    Ok(v) => v,
                    Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                    Err(e) => bail!(TaskStatus::Failed, e.to_string()),
                };
                out.passwords_tried = tried;
                chosen = found;
                if chosen.is_none() {
                    emit(TaskEvent::TaskPasswordMissing { id, tried });
                    bail!(
                        TaskStatus::NeedsPassword,
                        format!("没有匹配的密码（已尝试 {tried} 个候选）")
                    );
                }
            }

            // Re-list with the working password when the header was encrypted,
            // so the layout decision and the size estimate use the real list.
            if let Some(hit) = &chosen {
                if !det.listing_ok_no_pw {
                    if let Ok(l) = self
                        .sz
                        .list(&read_path, Some(hit.password.as_str()), cancel)
                        .await
                    {
                        det.top_level = l.top_level(cfg.strip_junk);
                        det.total_uncompressed = l.total_uncompressed();
                        det.total_entries = l.file_count();
                        det.encrypted_entries = l.encrypted_count();
                        det.quick_entry = l.smallest_encrypted().map(|e| e.raw_path.clone());
                        det.listing_ok_no_pw = true;
                        out.detection = Some(det.clone());
                        emit(TaskEvent::TaskDetected {
                            id,
                            detection: det.clone(),
                        });
                    }
                }
            }

            // --- opt-in Windows downgrade: run the self-extractor ------------
            if sfx_exec_allowed {
                produced = match self
                    .try_execute_sfx(
                        id,
                        path,
                        &mut det,
                        cancel,
                        gate,
                        &mut staging_guard,
                        &mut *emit,
                    )
                    .await
                {
                    Ok(p) => p,
                    Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                    Err(e) => bail!(TaskStatus::Failed, e.to_string()),
                };
                if produced.is_none() {
                    bail!(TaskStatus::Failed, "自解压执行未能产出可用文件");
                }
                out.detection = Some(det.clone());
                emit(TaskEvent::TaskDetected {
                    id,
                    detection: det.clone(),
                });
            }
        } else {
            // --- SSEFE (Paranoia File Encryption v4) -------------------------
            let encrypted_family = split_family.clone().filter(|family| family.encrypted);
            emit(TaskEvent::TaskStage {
                id,
                stage: "password".into(),
                detail: Some(if encrypted_family.is_some() {
                    "Paranoia File Encryption v4 (SSEFE) 分卷".into()
                } else {
                    "Paranoia File Encryption v4 (SSEFE)".into()
                }),
            });
            let (found, tried) = match self
                .find_ssefe_password(id, &source_path, &det, cancel, gate, &mut *emit)
                .await
            {
                Ok(v) => v,
                Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                Err(e) => bail!(TaskStatus::Failed, e.to_string()),
            };
            out.passwords_tried = tried;
            let hit = match found {
                Some(hit) => hit,
                None => {
                    emit(TaskEvent::TaskPasswordMissing { id, tried });
                    let reason = if tried == 0 {
                        "需要 Paranoia v4 明文口令（未配置任何候选密码）".to_string()
                    } else {
                        format!("需要 Paranoia v4 明文口令：已尝试 {tried} 个密码均失败")
                    };
                    bail!(TaskStatus::NeedsPassword, reason);
                }
            };
            out.password_source = Some(hit.source.clone());
            chosen = Some(hit.clone());

            if !cfg.dry_run {
                // Plaintext material goes under a TMP_PREFIX staging folder that
                // is removed on every exit path (one ZIP or one file per volume).
                let plain_parent = cfg
                    .output_root
                    .clone()
                    .or_else(|| path.parent().map(Path::to_path_buf))
                    .filter(|parent| parent.is_dir())
                    .unwrap_or_else(std::env::temp_dir);
                if let Err(e) = fs::create_dir_all(&plain_parent) {
                    bail!(
                        TaskStatus::Failed,
                        format!("无法创建 {}：{e}", plain_parent.display())
                    );
                }
                let mut tried = out.passwords_tried;
                if let Some(family) = &encrypted_family {
                    if let Some(missing) = family.missing_continuation_hint() {
                        bail!(
                            TaskStatus::Failed,
                            format!(
                                "分卷压缩包缺少后续卷：{missing}（已找到 {} 卷）",
                                family.volume_count()
                            )
                        );
                    }
                    // Decrypt encrypted volumes (and link/copy plain continuations
                    // for mixed-encryption sets) into one folder; 7-Zip then reads
                    // the plain first volume and locates its siblings by name.
                    let volumes_dir = plain_parent.join(format!(
                        "{}{}",
                        crate::TMP_PREFIX,
                        Uuid::new_v4().simple()
                    ));
                    if let Err(e) = fs::create_dir_all(&volumes_dir) {
                        bail!(
                            TaskStatus::Failed,
                            format!("无法创建 {}：{e}", volumes_dir.display())
                        );
                    }
                    volume_guard.set(volumes_dir.clone());
                    let stage_detail = if family.is_mixed_encryption() {
                        format!(
                            "SSEFE v4 解密分卷（加密 {} 卷 / 普通 {} 卷，共 {} 卷）",
                            family.encrypted_volume_count(),
                            family.plain_volume_count(),
                            family.volume_count()
                        )
                    } else {
                        format!("SSEFE v4 解密分卷（共 {} 卷）", family.volume_count())
                    };
                    emit(TaskEvent::TaskStage {
                        id,
                        stage: "decrypt".into(),
                        detail: Some(stage_detail),
                    });
                    match self
                        .decrypt_split_family(
                            id,
                            family,
                            &det,
                            &volumes_dir,
                            chosen.clone(),
                            &mut tried,
                            cancel,
                            gate,
                            &mut *emit,
                        )
                        .await
                    {
                        Ok((hit, plain_first)) => {
                            out.passwords_tried = hit.tried;
                            chosen = Some(hit);
                            read_path = plain_first;
                        }
                        Err(SsefeError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                        Err(SsefeError::WrongPassword) => {
                            out.passwords_tried = tried;
                            emit(TaskEvent::TaskPasswordMissing { id, tried });
                            bail!(
                                TaskStatus::NeedsPassword,
                                format!("Paranoia v4 密码被拒绝：已尝试 {tried} 个候选密码均失败")
                            );
                        }
                        Err(e) => bail!(TaskStatus::Failed, format!("解密失败：{}", e.message())),
                    }
                    if family.kind == split::SplitKind::SevenZip {
                        if let Some(expected) = split::expected_7z_volumes(&read_path) {
                            let found = family.volume_count() as u32;
                            if expected > found {
                                bail!(
                                    TaskStatus::Failed,
                                    format!("分卷压缩包缺少后续卷（找到 {found}/{expected} 卷）")
                                );
                            }
                        }
                    }
                } else {
                    emit(TaskEvent::TaskStage {
                        id,
                        stage: "decrypt".into(),
                        detail: Some("SSEFE v4 解密".into()),
                    });
                    match self
                        .decrypt_ssefe_with_retry(
                            id,
                            &source_path,
                            hit,
                            Some(&plain_parent),
                            &det,
                            &mut tried,
                            cancel,
                            gate,
                            &mut *emit,
                        )
                        .await
                    {
                        Ok((hit, plain)) => {
                            out.passwords_tried = hit.tried;
                            chosen = Some(hit);
                            plain_guard.set(plain.clone());
                            read_path = plain;
                        }
                        Err(SsefeError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                        Err(SsefeError::WrongPassword) => {
                            out.passwords_tried = tried;
                            emit(TaskEvent::TaskPasswordMissing { id, tried });
                            bail!(
                                TaskStatus::NeedsPassword,
                                format!("Paranoia v4 密码被拒绝：已尝试 {tried} 个候选密码均失败")
                            );
                        }
                        Err(e) => bail!(TaskStatus::Failed, format!("解密失败：{}", e.message())),
                    }
                }

                // List the plaintext archive and unlock its (usually different)
                // content password — real samples use an SSEFE password and a
                // separate archive password.
                emit(TaskEvent::TaskStage {
                    id,
                    stage: "detect".into(),
                    detail: Some(if encrypted_family.is_some() {
                        "解析解密后的内层分卷归档".into()
                    } else {
                        "解析解密后的内层 ZIP".into()
                    }),
                });
                match self
                    .unlock_inner_archive(
                        id,
                        &read_path,
                        &mut det,
                        &mut chosen,
                        &mut out.passwords_tried,
                        cancel,
                        gate,
                        &mut *emit,
                    )
                    .await
                {
                    Ok(Some(list)) => {
                        det.kind = FileKind::Archive;
                        det.container = match &encrypted_family {
                            Some(family) => family.kind.container().to_string(),
                            None => "zip".to_string(),
                        };
                        if det.format.is_none() {
                            det.format = Some(match &encrypted_family {
                                Some(family) => family.kind.ext().to_string(),
                                None => "zip".to_string(),
                            });
                        }
                        if let Some(family) = &encrypted_family {
                            if family.is_mixed_encryption() {
                                det.notes.push(format!(
                                    "已用 Paranoia v4 明文口令解密加密分卷并合并未加密续卷（共 {} 卷）",
                                    family.volume_count()
                                ));
                            } else {
                                det.notes.push(format!(
                                    "已用 Paranoia v4 明文口令解密分卷（{} 卷）",
                                    family.volume_count()
                                ));
                            }
                            if list.volumes > 0 {
                                det.notes.push(format!("7-Zip 报告 {} 卷", list.volumes));
                            }
                        } else {
                            det.notes
                                .push("已用 Paranoia v4 明文口令解密为内层 ZIP".into());
                        }
                        out.detection = Some(det.clone());
                        emit(TaskEvent::TaskDetected {
                            id,
                            detection: det.clone(),
                        });
                    }
                    Ok(None) => {
                        let tried = out.passwords_tried;
                        bail!(
                            TaskStatus::NeedsPassword,
                            format!("解密成功，但内层压缩包需要密码（已尝试 {tried} 个候选）")
                        );
                    }
                    Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                    Err(e) => {
                        if let Some(family) = &encrypted_family {
                            bail!(
                                TaskStatus::Failed,
                                format!(
                                    "分卷压缩包缺少后续卷或已损坏（找到 {} 卷）：{e}",
                                    family.volume_count()
                                )
                            );
                        }
                        bail!(
                            TaskStatus::Failed,
                            format!("解密成功，但无法读取内层 ZIP：{e}")
                        );
                    }
                }
            }
        }

        // --- plan -------------------------------------------------------------
        let top_count = match &produced {
            Some((_, items)) => items.len().max(1),
            None => det.top_level.len().max(1),
        };
        let mut plan = layout::plan_dest(cfg.layout, path, cfg.output_root.as_deref(), top_count);
        out.dest = Some(plan.dest_root.clone());
        if cfg.dry_run {
            bail!(
                TaskStatus::Skipped,
                format!("dry-run -> {}", plan.dest_root.display())
            );
        }

        // --- extract into staging (unless the self-extractor already did) -----
        let mut integrity_issues = false;
        let staging: PathBuf = match produced.take() {
            Some((dir, _)) => dir,
            None => {
                emit(TaskEvent::TaskStage {
                    id,
                    stage: "extract".into(),
                    detail: None,
                });
                if let Err(e) = fs::create_dir_all(&plan.parent) {
                    bail!(
                        TaskStatus::Failed,
                        format!("无法创建 {}：{e}", plan.parent.display())
                    );
                }
                if let Some(free) = free_space(&plan.parent) {
                    let need = (det.total_uncompressed as f64 * cfg.min_free_ratio) as u64;
                    if det.total_uncompressed > 0 && free < need {
                        bail!(
                            TaskStatus::Failed,
                            format!(
                                "磁盘空间不足：需要 {}，可用 {}",
                                human_bytes(need),
                                human_bytes(free)
                            )
                        );
                    }
                }
                let dir =
                    plan.parent
                        .join(format!("{}{}", crate::TMP_PREFIX, Uuid::new_v4().simple()));
                staging_guard.set(dir.clone());

                let pool = password_candidates(cfg, &det);
                let mut tried = out.passwords_tried;
                let expected_total = (det.total_uncompressed > 0).then_some(det.total_uncompressed);
                match self
                    .extract_with_password_retry(
                        id,
                        &read_path,
                        &dir,
                        expected_total,
                        chosen.clone(),
                        &pool,
                        &mut tried,
                        cancel,
                        gate,
                        &mut *emit,
                    )
                    .await
                {
                    Ok((hit, extract_stats)) => {
                        chosen = hit;
                        out.passwords_tried = tried;
                        if extract_stats.warnings > 0 {
                            integrity_issues = true;
                            push_extract_warnings(&extract_stats, None, &mut warnings);
                        }
                    }
                    Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                    Err(UpError::PasswordRequired) => {
                        out.passwords_tried = tried;
                        let reason = if tried == 0 {
                            "需要密码（未配置任何候选密码）".to_string()
                        } else {
                            format!("解压时密码被拒绝（已尝试 {tried} 个候选密码）")
                        };
                        bail!(TaskStatus::NeedsPassword, reason);
                    }
                    Err(other) => bail!(TaskStatus::Failed, other.to_string()),
                }
                if !wait_pause_or_cancel(gate, cancel).await {
                    bail!(TaskStatus::Cancelled, "已取消");
                }
                dir
            }
        };

        // --- security scrub + junk strip + empty check ------------------------
        if scrub_staging(&staging, &mut warnings) > 0 {
            integrity_issues = true;
        }
        let mut items: Vec<PathBuf> = fs::read_dir(&staging)
            .map(|rd| rd.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        if cfg.strip_junk {
            // Best-effort cleanup: junk removal failing is not a task failure.
            let _ = layout::strip_junk_tree(&staging);
            items.retain(|p| {
                let name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                !layout::is_junk_name(&name)
            });
        }
        items.sort();
        if items.is_empty() {
            bail!(TaskStatus::Failed, "解压未产出文件");
        }
        let outer_top: Vec<String> = items
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .collect();
        if !outer_top.is_empty() && outer_top != det.top_level {
            det.top_level = outer_top;
            out.detection = Some(det.clone());
        }

        // --- nested cascade: keep unpacking while the result is one archive file
        struct NestedStopInfo {
            consumed_delta: usize,
            cause: String,
            reason: String,
            missing_hint: Option<String>,
            is_split: bool,
            expected_first_name: Option<String>,
        }
        let mut nested_depth = 0usize;
        let mut nested_stop: Option<NestedStopInfo> = None;
        if cfg.nested {
            let max_depth = nested_budget.unwrap_or_else(|| cfg.effective_max_depth());
            let total_max_depth = original_max_depth.unwrap_or_else(|| cfg.effective_max_depth());
            let mut seen_fps: HashSet<String> = HashSet::new();
            if !det.fingerprint.is_empty() {
                seen_fps.insert(det.fingerprint.clone());
            }
            let mut nested_guards: Vec<TempGuard> = Vec::new();
            loop {
                if !wait_pause_or_cancel(gate, cancel).await {
                    bail!(TaskStatus::Cancelled, "已取消");
                }
                let mut entries: Vec<PathBuf> = fs::read_dir(&staging)
                    .map(|rd| rd.flatten().map(|e| e.path()).collect())
                    .unwrap_or_default();
                entries.sort();
                // Distinguish genuine incomplete split families (e.g. .002 + .003)
                // from ordinary multi-file directories.
                let family = split::family_from_entries_any(&entries);
                if let Some(fam) = &family {
                    if fam.missing_first() {
                        let expected_first = fam.expected_first_name();
                        let hint = format!("缺少首卷/主卷：{expected_first}");
                        let msg = format!(
                            "内层分卷「{}」缺少首卷 {expected_first}，请补齐后放到输出目录再继续解压",
                            fam.base
                        );
                        warnings.push(msg.clone());
                        nested_stop = Some(NestedStopInfo {
                            consumed_delta: nested_depth,
                            cause: "missing_volume".into(),
                            reason: msg,
                            missing_hint: Some(hint),
                            is_split: true,
                            expected_first_name: Some(expected_first),
                        });
                        integrity_issues = true;
                        break;
                    }
                    if let Some(gap) = fam.missing_continuation_hint() {
                        let hint = format!("缺少后续卷：{gap}");
                        let msg = format!(
                            "内层分卷「{}」缺少中间卷 {gap}，请补齐后放到输出目录再继续解压",
                            fam.base
                        );
                        warnings.push(msg.clone());
                        nested_stop = Some(NestedStopInfo {
                            consumed_delta: nested_depth,
                            cause: "missing_volume".into(),
                            reason: msg,
                            missing_hint: Some(hint),
                            is_split: true,
                            expected_first_name: None,
                        });
                        integrity_issues = true;
                        break;
                    }
                }
                let inner_paths: Vec<PathBuf> = match &family {
                    Some(family) => family.volumes.iter().map(|v| v.path.clone()).collect(),
                    None => {
                        if entries.len() != 1 || !entries[0].is_file() {
                            break;
                        }
                        vec![entries[0].clone()]
                    }
                };
                let probe_path = inner_paths[0].clone();
                if !probe_path.is_file() {
                    break;
                }
                let inner_name = match &family {
                    Some(family) => family.describe(),
                    None => probe_path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default(),
                };
                let det_inner = match detect::detect(&self.sz, &probe_path, cancel).await {
                    Ok(d) => d,
                    Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                    Err(_) => break,
                };
                // Office/JAR containers are ZIP files under the hood. Treating
                // them as archives would scatter an .docx/.jar across the
                // output, so keep the document intact unless the user opted in.
                if !cfg.force_documents {
                    let doc_ext = probe_path
                        .extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| ext.to_ascii_lowercase())
                        .is_some_and(|ext| DOC_EXTS.contains(&ext.as_str()));
                    if doc_ext || det_inner.office_like {
                        det.notes.push(format!(
                            "保留文档容器 {inner_name}（启用 force_documents 可展开）"
                        ));
                        break;
                    }
                }
                let descend = matches!(
                    det_inner.kind,
                    FileKind::Archive
                        | FileKind::MaskedArchive
                        | FileKind::SfxExecutable
                        | FileKind::SsefeEncrypted
                );
                if !descend {
                    break;
                }
                if nested_depth >= max_depth {
                    let msg = format!(
                        "已达最大嵌套层数（{total_max_depth}），保留未解包的内层归档：{inner_name}"
                    );
                    det.notes.push(format!(
                        "已达最大嵌套层数（{total_max_depth}），保留 {inner_name}"
                    ));
                    warnings.push(msg.clone());
                    nested_stop = Some(NestedStopInfo {
                        consumed_delta: nested_depth,
                        cause: "max_depth".into(),
                        reason: msg,
                        missing_hint: None,
                        is_split: family.is_some(),
                        expected_first_name: None,
                    });
                    integrity_issues = true;
                    break;
                }
                // Loop protection: a layer that repeats a fingerprint we have
                // already seen cannot make progress.
                if !det_inner.fingerprint.is_empty()
                    && !seen_fps.insert(det_inner.fingerprint.clone())
                {
                    warnings.push(format!("检测到循环嵌套，停止级联：{inner_name}"));
                    integrity_issues = true;
                    break;
                }
                let layer_is_split = family.is_some();
                nested_depth += 1;
                let total_layer = base_consumed_depth + nested_depth;
                nested_guards.push(TempGuard(det_inner.carved_path.clone()));
                emit(TaskEvent::TaskStage {
                    id,
                    stage: "nested".into(),
                    detail: Some(format!("解压内层（第 {total_layer} 层）：{inner_name}")),
                });

                let mut inner_guard = TempGuard(None);
                let mut volumes_guard = TempGuard(None);
                let mut read_inner: PathBuf = det_inner
                    .carved_path
                    .clone()
                    .unwrap_or_else(|| probe_path.clone());
                // Candidate accepted for this layer (if any). Every layer rebuilds
                // the full pool, so an inner archive may use a different password.
                let mut inner_hit: Option<PasswordHit> = None;
                let encrypted_family = family.as_ref().filter(|f| f.encrypted);

                if det_inner.kind == FileKind::SsefeEncrypted {
                    let (found, tried) = match self
                        .find_ssefe_password(id, &probe_path, &det_inner, cancel, gate, &mut *emit)
                        .await
                    {
                        Ok(v) => v,
                        Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                        Err(e) => {
                            let msg = format!(
                                "内层 Paranoia 归档「{inner_name}」密码检测失败：{e}，保留外层内容"
                            );
                            warnings.push(msg.clone());
                            nested_stop = Some(NestedStopInfo {
                                consumed_delta: nested_depth - 1,
                                cause: "extract_failed".into(),
                                reason: msg,
                                missing_hint: None,
                                is_split: layer_is_split,
                                expected_first_name: None,
                            });
                            integrity_issues = true;
                            break;
                        }
                    };
                    let Some(hit) = found else {
                        emit(TaskEvent::TaskPasswordMissing { id, tried });
                        let msg = format!(
                            "内层 Paranoia 归档「{inner_name}」需要密码（已试 {tried} 个候选），保留外层内容"
                        );
                        warnings.push(msg.clone());
                        nested_stop = Some(NestedStopInfo {
                            consumed_delta: nested_depth - 1,
                            cause: "needs_password".into(),
                            reason: msg,
                            missing_hint: None,
                            is_split: layer_is_split,
                            expected_first_name: None,
                        });
                        integrity_issues = true;
                        break;
                    };
                    if let Some(family) = &encrypted_family {
                        if let Some(missing) = family.missing_continuation_hint() {
                            let hint = format!("缺少后续卷：{missing}");
                            let msg = format!(
                                "内层分卷「{inner_name}」缺少后续卷：{missing}（已找到 {} 卷），保留外层内容",
                                family.volume_count()
                            );
                            warnings.push(msg.clone());
                            nested_stop = Some(NestedStopInfo {
                                consumed_delta: nested_depth - 1,
                                cause: "missing_volume".into(),
                                reason: msg,
                                missing_hint: Some(hint),
                                is_split: true,
                                expected_first_name: None,
                            });
                            integrity_issues = true;
                            break;
                        }
                        // Decrypt every inner encrypted volume (and stage plain
                        // continuations) into a temp folder; 7-Zip then reads
                        // the plain first volume from there.
                        let volumes_dir = staging.join(format!(
                            "{}volumes-{}",
                            crate::TMP_PREFIX,
                            Uuid::new_v4().simple()
                        ));
                        if let Err(e) = fs::create_dir_all(&volumes_dir) {
                            let msg = format!(
                                "无法创建内层暂存目录 {}：{e}，保留外层内容",
                                volumes_dir.display()
                            );
                            warnings.push(msg.clone());
                            nested_stop = Some(NestedStopInfo {
                                consumed_delta: nested_depth - 1,
                                cause: "extract_failed".into(),
                                reason: msg,
                                missing_hint: None,
                                is_split: layer_is_split,
                                expected_first_name: None,
                            });
                            integrity_issues = true;
                            break;
                        }
                        volumes_guard.set(volumes_dir.clone());
                        let mut decrypt_tried = hit.tried;
                        match self
                            .decrypt_split_family(
                                id,
                                family,
                                &det_inner,
                                &volumes_dir,
                                Some(hit),
                                &mut decrypt_tried,
                                cancel,
                                gate,
                                &mut *emit,
                            )
                            .await
                        {
                            Ok((hit, plain_first)) => {
                                read_inner = plain_first;
                                inner_hit = Some(hit);
                            }
                            Err(SsefeError::Cancelled) => {
                                bail!(TaskStatus::Cancelled, "已取消")
                            }
                            Err(SsefeError::WrongPassword) => {
                                emit(TaskEvent::TaskPasswordMissing {
                                    id,
                                    tried: decrypt_tried,
                                });
                                let msg = format!(
                                    "内层 Paranoia 分卷「{inner_name}」密码被拒绝（已尝试 {decrypt_tried} 个候选），保留外层内容"
                                );
                                warnings.push(msg.clone());
                                nested_stop = Some(NestedStopInfo {
                                    consumed_delta: nested_depth - 1,
                                    cause: "needs_password".into(),
                                    reason: msg,
                                    missing_hint: None,
                                    is_split: layer_is_split,
                                    expected_first_name: None,
                                });
                                integrity_issues = true;
                                break;
                            }
                            Err(e) => {
                                let msg = format!(
                                    "内层 Paranoia 分卷「{inner_name}」解密失败：{}，保留外层内容",
                                    e.message()
                                );
                                warnings.push(msg.clone());
                                nested_stop = Some(NestedStopInfo {
                                    consumed_delta: nested_depth - 1,
                                    cause: "extract_failed".into(),
                                    reason: msg,
                                    missing_hint: None,
                                    is_split: layer_is_split,
                                    expected_first_name: None,
                                });
                                integrity_issues = true;
                                break;
                            }
                        }
                        if family.kind == split::SplitKind::SevenZip {
                            if let Some(expected) = split::expected_7z_volumes(&read_inner) {
                                let found = family.volume_count() as u32;
                                if expected > found {
                                    let hint = family.missing_continuation_hint().or_else(|| {
                                        Some(format!("缺少后续卷（找到 {found}/{expected} 卷）"))
                                    });
                                    let msg = format!(
                                        "内层分卷「{inner_name}」缺少后续卷（找到 {found}/{expected} 卷），保留外层内容"
                                    );
                                    warnings.push(msg.clone());
                                    nested_stop = Some(NestedStopInfo {
                                        consumed_delta: nested_depth - 1,
                                        cause: "missing_volume".into(),
                                        reason: msg,
                                        missing_hint: hint,
                                        is_split: true,
                                        expected_first_name: None,
                                    });
                                    integrity_issues = true;
                                    break;
                                }
                            }
                        }
                    } else {
                        let mut decrypt_tried = hit.tried;
                        match self
                            .decrypt_ssefe_with_retry(
                                id,
                                &probe_path,
                                hit,
                                Some(&staging),
                                &det_inner,
                                &mut decrypt_tried,
                                cancel,
                                gate,
                                &mut *emit,
                            )
                            .await
                        {
                            Ok((hit, p)) => {
                                inner_guard.set(p.clone());
                                read_inner = p;
                                inner_hit = Some(hit);
                            }
                            Err(SsefeError::Cancelled) => {
                                bail!(TaskStatus::Cancelled, "已取消")
                            }
                            Err(SsefeError::WrongPassword) => {
                                emit(TaskEvent::TaskPasswordMissing {
                                    id,
                                    tried: decrypt_tried,
                                });
                                let msg = format!(
                                    "内层 Paranoia 归档「{inner_name}」密码被拒绝（已尝试 {decrypt_tried} 个候选），保留外层内容"
                                );
                                warnings.push(msg.clone());
                                nested_stop = Some(NestedStopInfo {
                                    consumed_delta: nested_depth - 1,
                                    cause: "needs_password".into(),
                                    reason: msg,
                                    missing_hint: None,
                                    is_split: false,
                                    expected_first_name: None,
                                });
                                integrity_issues = true;
                                break;
                            }
                            Err(e) => {
                                let msg = format!(
                                    "内层 Paranoia 归档「{inner_name}」解密失败：{}，保留外层内容",
                                    e.message()
                                );
                                warnings.push(msg.clone());
                                nested_stop = Some(NestedStopInfo {
                                    consumed_delta: nested_depth - 1,
                                    cause: "extract_failed".into(),
                                    reason: msg,
                                    missing_hint: None,
                                    is_split: false,
                                    expected_first_name: None,
                                });
                                integrity_issues = true;
                                break;
                            }
                        }
                    }
                } else if det_inner.password_state == PasswordState::NeedsPassword {
                    let (found, tried) = match self
                        .find_7z_password(id, &read_inner, &det_inner, cancel, gate, &mut *emit)
                        .await
                    {
                        Ok(v) => v,
                        Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
                        Err(e) => {
                            let msg = format!(
                                "内层归档「{inner_name}」密码检测失败：{e}，保留外层内容"
                            );
                            warnings.push(msg.clone());
                            nested_stop = Some(NestedStopInfo {
                                consumed_delta: nested_depth - 1,
                                cause: "extract_failed".into(),
                                reason: msg,
                                missing_hint: None,
                                is_split: layer_is_split,
                                expected_first_name: None,
                            });
                            integrity_issues = true;
                            break;
                        }
                    };
                    let Some(hit) = found else {
                        emit(TaskEvent::TaskPasswordMissing { id, tried });
                        let msg = format!(
                            "内层归档「{inner_name}」需要密码（已试 {tried} 个候选），保留外层内容"
                        );
                        warnings.push(msg.clone());
                        nested_stop = Some(NestedStopInfo {
                            consumed_delta: nested_depth - 1,
                            cause: "needs_password".into(),
                            reason: msg,
                            missing_hint: None,
                            is_split: layer_is_split,
                            expected_first_name: None,
                        });
                        integrity_issues = true;
                        break;
                    };
                    inner_hit = Some(hit);
                }

                // Plain split families must be complete before 7-Zip can read them.
                if let Some(family) = &family {
                    if !family.encrypted && family.kind == split::SplitKind::SevenZip {
                        if let Some(expected) = split::expected_7z_volumes(&read_inner) {
                            let found = family.volume_count() as u32;
                            if expected > found {
                                let hint = family.missing_continuation_hint().or_else(|| {
                                    Some(format!("缺少后续卷（找到 {found}/{expected} 卷）"))
                                });
                                let msg = format!(
                                    "内层分卷「{inner_name}」缺少后续卷（找到 {found}/{expected} 卷），保留外层内容"
                                );
                                warnings.push(msg.clone());
                                nested_stop = Some(NestedStopInfo {
                                    consumed_delta: nested_depth - 1,
                                    cause: "missing_volume".into(),
                                    reason: msg,
                                    missing_hint: hint,
                                    is_split: true,
                                    expected_first_name: None,
                                });
                                integrity_issues = true;
                                break;
                            }
                        }
                    }
                }

                let sub = staging.join(format!("{}{}", crate::TMP_PREFIX, Uuid::new_v4().simple()));
                if let Err(e) = fs::create_dir_all(&sub) {
                    let msg = format!(
                        "无法创建内层暂存目录 {}：{e}，保留外层内容",
                        sub.display()
                    );
                    warnings.push(msg.clone());
                    nested_stop = Some(NestedStopInfo {
                        consumed_delta: nested_depth - 1,
                        cause: "extract_failed".into(),
                        reason: msg,
                        missing_hint: None,
                        is_split: layer_is_split,
                        expected_first_name: None,
                    });
                    integrity_issues = true;
                    break;
                }
                let pool = password_candidates(cfg, &det_inner);
                let mut inner_tried = inner_hit.as_ref().map(|h| h.tried).unwrap_or(0);
                let inner_expected_total =
                    (det_inner.total_uncompressed > 0).then_some(det_inner.total_uncompressed);
                let extract_res = self
                    .extract_with_password_retry(
                        id,
                        &read_inner,
                        &sub,
                        inner_expected_total,
                        inner_hit.clone(),
                        &pool,
                        &mut inner_tried,
                        cancel,
                        gate,
                        &mut *emit,
                    )
                    .await;
                match extract_res {
                    Ok((hit, extract_stats)) => {
                        if let Some(hit) = hit {
                            if let Some(warning) = non_first_candidate_warning(&hit) {
                                warnings.push(warning);
                            }
                        }
                        if extract_stats.warnings > 0 {
                            integrity_issues = true;
                            push_extract_warnings(
                                &extract_stats,
                                Some(&inner_name),
                                &mut warnings,
                            );
                        }
                    }
                    Err(e) => {
                        let _ = remove_path(&sub);
                        match e {
                            UpError::Cancelled => bail!(TaskStatus::Cancelled, "已取消"),
                            UpError::PasswordRequired => {
                                let msg = format!(
                                    "内层归档「{inner_name}」密码被拒绝（已尝试 {inner_tried} 个候选），保留外层内容"
                                );
                                warnings.push(msg.clone());
                                nested_stop = Some(NestedStopInfo {
                                    consumed_delta: nested_depth - 1,
                                    cause: "needs_password".into(),
                                    reason: msg,
                                    missing_hint: None,
                                    is_split: layer_is_split,
                                    expected_first_name: None,
                                });
                                integrity_issues = true;
                                break;
                            }
                            other => {
                                // Corrupt / CRC failure: keep what the outer layer
                                // already produced instead of failing the task.
                                let msg = format!(
                                    "内层归档「{inner_name}」解压失败：{other}，保留外层内容"
                                );
                                warnings.push(msg.clone());
                                nested_stop = Some(NestedStopInfo {
                                    consumed_delta: nested_depth - 1,
                                    cause: "extract_failed".into(),
                                    reason: msg,
                                    missing_hint: None,
                                    is_split: layer_is_split,
                                    expected_first_name: None,
                                });
                                integrity_issues = true;
                                break;
                            }
                        }
                    }
                }

                if scrub_staging(&sub, &mut warnings) > 0 {
                    integrity_issues = true;
                }
                if cfg.strip_junk {
                    let _ = layout::strip_junk_tree(&sub);
                }
                let mut sub_entries: Vec<PathBuf> = fs::read_dir(&sub)
                    .map(|rd| rd.flatten().map(|e| e.path()).collect())
                    .unwrap_or_default();
                sub_entries.sort();
                // Verify inner extraction actually yielded content before touching outer files.
                if sub_entries.is_empty() {
                    let _ = remove_path(&sub);
                    warnings.push(format!(
                        "内层归档「{inner_name}」解压未产出文件，保留外层内容"
                    ));
                    integrity_issues = true;
                    break;
                }

                // Back up outer inner archive files so a move error rolls back cleanly.
                let backup_dir =
                    staging.join(format!("{}prev-{}", crate::TMP_PREFIX, Uuid::new_v4().simple()));
                if let Err(err) = fs::create_dir_all(&backup_dir) {
                    let _ = remove_path(&sub);
                    warnings.push(format!(
                        "无法备份内层归档「{inner_name}」：{err}，保留外层内容"
                    ));
                    integrity_issues = true;
                    break;
                }
                let mut backed_up: Vec<(PathBuf, PathBuf)> = Vec::new();
                let mut backup_failed = false;
                for inner_path in &inner_paths {
                    let name = inner_path
                        .file_name()
                        .map(|n| n.to_os_string())
                        .unwrap_or_default();
                    let backup_path = backup_dir.join(name);
                    if let Err(err) = crate::util::move_path(inner_path, &backup_path) {
                        warnings.push(format!(
                            "备份内层归档「{inner_name}」失败：{err}，保留外层内容"
                        ));
                        backup_failed = true;
                        break;
                    }
                    backed_up.push((inner_path.clone(), backup_path));
                }
                if backup_failed {
                    for (orig, bak) in backed_up.into_iter().rev() {
                        let _ = crate::util::move_path(&bak, &orig);
                    }
                    let _ = remove_path(&backup_dir);
                    let _ = remove_path(&sub);
                    integrity_issues = true;
                    break;
                }

                let mut moved_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
                let mut move_failed = false;
                for src_entry in &sub_entries {
                    let Some(name) = src_entry.file_name() else {
                        continue;
                    };
                    let dst = staging.join(name);
                    if let Err(err) = crate::util::move_path(src_entry, &dst) {
                        warnings.push(format!(
                            "级联移动内层条目失败：{err}，已恢复外层内容"
                        ));
                        move_failed = true;
                        break;
                    }
                    moved_pairs.push((src_entry.clone(), dst));
                }
                if move_failed || moved_pairs.is_empty() {
                    for (orig_sub, landed_dst) in moved_pairs.into_iter().rev() {
                        let _ = crate::util::move_path(&landed_dst, &orig_sub);
                    }
                    for (orig, bak) in backed_up.into_iter().rev() {
                        let _ = crate::util::move_path(&bak, &orig);
                    }
                    let _ = remove_path(&backup_dir);
                    let _ = remove_path(&sub);
                    integrity_issues = true;
                    break;
                }
                let _ = remove_path(&backup_dir);
                let _ = remove_path(&sub);
                det.notes
                    .push(format!("级联解包（第 {nested_depth} 层）：{inner_name}"));
            }

            if nested_depth > 0 {
                if scrub_staging(&staging, &mut warnings) > 0 {
                    integrity_issues = true;
                }
                // The outer pass already honours cfg.strip_junk; inner layers
                // must not reintroduce the junk that --no-strip-junk keeps.
                if cfg.strip_junk {
                    let _ = layout::strip_junk_tree(&staging);
                }
                items = fs::read_dir(&staging)
                    .map(|rd| {
                        rd.flatten()
                            .map(|e| e.path())
                            .filter(|p| {
                                !p.file_name()
                                    .map(|n| n.to_string_lossy().starts_with(crate::TMP_PREFIX))
                                    .unwrap_or(false)
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                items.sort();
                if items.is_empty() {
                    bail!(TaskStatus::Failed, "解压未产出文件");
                }
                let (fcount, fbytes) = crate::util::count_tree(&staging);
                det.total_entries = fcount as usize;
                det.total_uncompressed = fbytes;
                det.top_level = items
                    .iter()
                    .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
                    .collect();
                out.detection = Some(det.clone());
                emit(TaskEvent::TaskDetected {
                    id,
                    detection: det.clone(),
                });
                plan = layout::plan_dest(cfg.layout, path, cfg.output_root.as_deref(), items.len());
                out.dest = Some(plan.dest_root.clone());
            }
        }

        // --- land into place (serialized per destination directory) -----------
        emit(TaskEvent::TaskStage {
            id,
            stage: "land".into(),
            detail: None,
        });
        struct LandResult {
            stats: MoveStats,
            actual_dest_root: PathBuf,
            landed_outputs: Vec<PathBuf>,
            retained_records: Vec<RetainedFileRecord>,
            identity_warnings: Vec<String>,
            identity_incomplete: bool,
            error: Option<UpError>,
        }
        // Moving/cleaning trees is blocking filesystem work; keep it off the
        // async worker so detection and progress stays responsive.
        let land = {
            let items = items;
            let parent_dir = plan.parent.clone();
            let dest_root = plan.dest_root.clone();
            let foldered = plan.foldered;
            let conflict = cfg.conflict;
            let cancel = cancel.clone();
            let archive_path = source_path.clone();
            let batch_conflicts = Arc::clone(&self.conflicts);
            let capture_retained = nested_stop.is_some();
            tokio::task::spawn_blocking(move || -> crate::error::Result<LandResult> {
                let conflict_ctx = LandConflictCtx {
                    task_id: id,
                    archive_path: &archive_path,
                    batch: &batch_conflicts,
                    cancel: &cancel,
                };
                layout::with_land_locks(&[parent_dir.as_path(), dest_root.as_path()], || {
                    let mut stats = MoveStats::default();
                    let mut landed_outputs: Vec<PathBuf> = Vec::new();
                    let mut actual_dest_root = dest_root.clone();
                    let mut created_folder = false;
                    let mut land_err: Option<UpError> = None;

                    if foldered {
                        match fs::symlink_metadata(&dest_root).ok() {
                            Some(meta) if !meta.is_dir() => {
                                let chosen = if conflict == ConflictPolicy::Ask {
                                    let incoming_bytes: u64 =
                                        items.iter().map(|i| crate::util::count_tree(i).1).sum();
                                    batch_conflicts.resolve(
                                        id,
                                        &archive_path,
                                        &dest_root,
                                        ConflictKind::DirVsFile,
                                        incoming_bytes,
                                        None,
                                        meta.len(),
                                        layout::file_mtime_ms(&meta),
                                        &cancel,
                                    )
                                } else {
                                    match conflict {
                                        ConflictPolicy::Rename => ConflictAction::Rename,
                                        ConflictPolicy::Skip => ConflictAction::Skip,
                                        _ => ConflictAction::Overwrite,
                                    }
                                };
                                match chosen {
                                    ConflictAction::Cancel => return Err(UpError::Cancelled),
                                    ConflictAction::Rename => {
                                        let (dir, renamed) = layout::claim_unique_dir(&dest_root)?;
                                        actual_dest_root = dir;
                                        created_folder = true;
                                        if renamed {
                                            stats.renamed += 1;
                                        }
                                    }
                                    ConflictAction::Skip if conflict == ConflictPolicy::Skip => {
                                        let mut skipped_n = 0u64;
                                        for item in &items {
                                            skipped_n += crate::util::count_tree(item).0.max(1);
                                            let _ = remove_path(item);
                                        }
                                        stats.skipped += skipped_n.max(1);
                                        return Ok(LandResult {
                                            stats,
                                            actual_dest_root,
                                            landed_outputs,
                                            retained_records: Vec::new(),
                                            identity_warnings: Vec::new(),
                                            identity_incomplete: false,
                                            error: None,
                                        });
                                    }
                                    _ => {
                                        let mut skipped_n = 0u64;
                                        for item in &items {
                                            skipped_n += crate::util::count_tree(item).0.max(1);
                                            let _ = remove_path(item);
                                        }
                                        stats.skipped += skipped_n.max(1);
                                        stats.type_conflicts += 1;
                                        stats.warnings.push(format!(
                                            "目标已存在同名文件或链接，已保护原有数据并跳过目录：{}",
                                            dest_root.display()
                                        ));
                                        return Ok(LandResult {
                                            stats,
                                            actual_dest_root,
                                            landed_outputs,
                                            retained_records: Vec::new(),
                                            identity_warnings: Vec::new(),
                                            identity_incomplete: false,
                                            error: None,
                                        });
                                    }
                                }
                            }
                            Some(_) => {
                                if conflict == ConflictPolicy::Rename {
                                    let (dir, renamed) = layout::claim_unique_dir(&dest_root)?;
                                    actual_dest_root = dir;
                                    created_folder = true;
                                    if renamed {
                                        stats.renamed += 1;
                                    }
                                }
                            }
                            None => {
                                fs::create_dir_all(&dest_root).map_err(|e| UpError::Io {
                                    path: dest_root.clone(),
                                    source: e,
                                })?;
                                created_folder = true;
                            }
                        }
                    }

                    for item in &items {
                        if cancel.is_cancelled() {
                            land_err = Some(UpError::Cancelled);
                            break;
                        }
                        let item_is_dir = fs::symlink_metadata(item)
                            .map(|m| m.is_dir())
                            .unwrap_or(false);
                        let name = item
                            .file_name()
                            .map(|n| n.to_os_string())
                            .unwrap_or_default();
                        let target = actual_dest_root.join(&name);
                        let files_before = stats.files;
                        let skipped_before = stats.skipped;
                        let tc_before = stats.type_conflicts;
                        let written_before = stats.written.len();
                        match layout::move_with_policy_accum_with_capture(
                            item,
                            &target,
                            conflict,
                            true,
                            Some(&conflict_ctx),
                            capture_retained,
                            &mut stats,
                        ) {
                            Ok(landed) => {
                                let wrote_files = stats.files > files_before;
                                let skipped_delta = stats.skipped - skipped_before;
                                let tc_delta = stats.type_conflicts - tc_before;
                                let wrote_item = wrote_files
                                    || (item_is_dir
                                        && skipped_delta == 0
                                        && tc_delta == 0
                                        && path_exists_no_follow(&landed));
                                if wrote_item && !landed_outputs.contains(&landed) {
                                    landed_outputs.push(landed);
                                }
                            }
                            Err(err) => {
                                for w in &stats.written[written_before..] {
                                    if !w.is_dir && !landed_outputs.contains(&w.path) {
                                        landed_outputs.push(w.path.clone());
                                    }
                                }
                                land_err = Some(err);
                                break;
                            }
                        }
                    }

                    if foldered && created_folder && stats.files == 0 && landed_outputs.is_empty() {
                        if let Ok(mut rd) = fs::read_dir(&actual_dest_root) {
                            if rd.next().is_none() {
                                let _ = fs::remove_dir(&actual_dest_root);
                            }
                        }
                    }
                    let mut retained_records: Vec<RetainedFileRecord> = Vec::new();
                    let mut identity_warnings: Vec<String> = Vec::new();
                    let mut identity_incomplete = false;
                    if capture_retained && land_err.is_none() && stats.files > 0 {
                        let mut seen_retained: HashSet<PathBuf> = HashSet::new();
                        for w in &stats.written {
                            if w.is_dir {
                                continue;
                            }
                            let key = normalize_path_key(&w.path);
                            if !seen_retained.insert(key) {
                                continue;
                            }
                            match &w.identity {
                                Some(id) if id.volume_id.is_some() && id.file_id.is_some() => {
                                    retained_records.push(RetainedFileRecord {
                                        path: w.path.clone(),
                                        size: id.size,
                                        sha256: id.sha256.clone(),
                                        mtime_ms: id.mtime_ms,
                                        volume_id: id.volume_id,
                                        file_id: id.file_id,
                                    });
                                }
                                Some(_) => {
                                    identity_incomplete = true;
                                    identity_warnings.push(format!(
                                        "无法在提交时取得中间文件对象身份，已保留文件并禁止自动续解：{}",
                                        w.path.display()
                                    ));
                                }
                                None => {
                                    identity_incomplete = true;
                                    let detail = w
                                        .identity_error
                                        .as_deref()
                                        .map(|e| format!("（{e}）"))
                                        .unwrap_or_default();
                                    identity_warnings.push(format!(
                                        "记录中间文件对象身份失败，已保留文件并禁止自动续解：{}{detail}",
                                        w.path.display()
                                    ));
                                }
                            }
                        }
                    }

                    Ok(LandResult {
                        stats,
                        actual_dest_root,
                        landed_outputs,
                        retained_records,
                        identity_warnings,
                        identity_incomplete,
                        error: land_err,
                    })
                })
            })
            .await
            .unwrap_or_else(|join| {
                Err(UpError::Other(format!("落地线程异常终止：{join}")))
            })
        };
        let LandResult {
            stats,
            actual_dest_root,
            landed_outputs,
            retained_records,
            identity_warnings,
            identity_incomplete,
            error: land_error,
        } = match land {
            Ok(landed) => landed,
            Err(UpError::Cancelled) => bail!(TaskStatus::Cancelled, "已取消"),
            Err(e) => bail!(TaskStatus::Failed, e.to_string()),
        };

        warnings.extend(stats.warnings);
        warnings.extend(identity_warnings);
        if stats.type_conflicts > 0 || stats.skipped > 0 || land_error.is_some() {
            integrity_issues = true;
        }
        if let Some(hit) = &chosen {
            out.password_source = Some(hit.source.clone());
            if let Some(warning) = non_first_candidate_warning(hit) {
                warnings.push(warning);
            }
        }

        out.dest = if path_exists_no_follow(&actual_dest_root)
            && (!landed_outputs.is_empty() || stats.files > 0)
        {
            Some(actual_dest_root.clone())
        } else {
            None
        };
        out.outputs = landed_outputs.clone();
        out.files = stats.files as usize;
        out.bytes = stats.bytes;
        out.skipped_files = stats.skipped as usize;
        out.renamed_items = stats.renamed as usize;
        out.integrity_issues = integrity_issues;

        // Preserve committed write counts, bytes, and paths on failure or cancel.
        if let Some(err) = land_error {
            match err {
                UpError::Cancelled => {
                    out.status = Some(TaskStatus::Cancelled);
                    out.reason = Some(if stats.files > 0 {
                        format!("已取消（取消前已写入 {} 项）", stats.files)
                    } else {
                        "已取消".to_string()
                    });
                }
                other => {
                    out.status = Some(TaskStatus::Failed);
                    out.reason = Some(if stats.files > 0 {
                        format!("{other}（失败前已写入 {} 项）", stats.files)
                    } else {
                        other.to_string()
                    });
                }
            }
            out.warnings = warnings;
            out.elapsed_ms = started.elapsed().as_millis() as u64;
            return out;
        }

        if let Some(stop) = nested_stop {
            if stats.files > 0 && !landed_outputs.is_empty() {
                if identity_incomplete || retained_records.is_empty() {
                    integrity_issues = true;
                    warnings.push(
                        "部分中间文件无法可靠核实归属身份，已保留现有文件并拒绝建立可执行的续解记录，请从原始压缩包重新开始"
                            .to_string(),
                    );
                } else {
                    let retained_files = retained_records;
                    let resume_entry = if let Some(first_name) = &stop.expected_first_name {
                        actual_dest_root.join(first_name)
                    } else {
                        split::family_from_entries_any(&landed_outputs)
                            .and_then(|fam| {
                                if fam.missing_first() {
                                    Some(actual_dest_root.join(fam.expected_first_name()))
                                } else {
                                    fam.representative_path().map(Path::to_path_buf)
                                }
                            })
                            .unwrap_or_else(|| landed_outputs[0].clone())
                    };
                    let consumed_depth = base_consumed_depth + stop.consumed_delta;
                    let max_depth =
                        original_max_depth.unwrap_or_else(|| cfg.effective_max_depth());
                    let origin_path = origin_override
                        .map(Path::to_path_buf)
                        .unwrap_or_else(|| source_path.clone());
                    let pending = NestedPending {
                        resume_id: Uuid::new_v4().simple().to_string(),
                        origin_path,
                        depth: consumed_depth + 1,
                        consumed_depth,
                        max_depth,
                        layout: cfg.layout,
                        conflict: cfg.conflict,
                        output_root: cfg.output_root.clone(),
                        inner_paths: landed_outputs,
                        retained_files,
                        is_split: stop.is_split,
                        expected_first_name: stop.expected_first_name,
                        resume_entry,
                        dest_dir: actual_dest_root.clone(),
                        reason: stop.reason,
                        cause: stop.cause,
                        missing_hint: stop.missing_hint,
                    };
                    self.record_pending_resume(&pending);
                    out.nested_pending = Some(pending);
                }
            }
        }

        if stats.files == 0 && stats.skipped > 0 {
            out.status = Some(TaskStatus::Skipped);
            out.reason = Some(if stats.type_conflicts > 0 {
                format!("类型冲突已保护原数据，跳过 {} 个条目", stats.skipped)
            } else {
                format!("保留 {} 个已存在条目", stats.skipped)
            });
        } else if stats.files == 0 && out.outputs.is_empty() {
            out.status = Some(TaskStatus::Failed);
            out.reason = Some("解压未产出文件".to_string());
        } else if integrity_issues || stats.skipped > 0 {
            out.status = Some(TaskStatus::PartialSuccess);
            out.reason = Some(if stats.skipped > 0 && stats.type_conflicts > 0 {
                format!(
                    "写入 {} 项，因类型冲突跳过 {} 项（已保护原数据）",
                    stats.files, stats.skipped
                )
            } else if stats.skipped > 0 {
                format!("写入 {} 项，保留 {} 个已存在条目", stats.files, stats.skipped)
            } else if let Some(first) = warnings.iter().find(|w| !w.starts_with("使用候选密码")) {
                first.clone()
            } else {
                "解压存在警告或未完成项".to_string()
            });
        } else {
            out.status = Some(TaskStatus::Success);
            if stats.renamed > 0 {
                out.reason = Some(format!("已自动重命名 {} 个条目", stats.renamed));
            }
        }

        // --- record the fingerprint ONLY on verified complete success ---------
        if cfg.skip_processed
            && !fp.is_empty()
            && out.status == Some(TaskStatus::Success)
            && !out.integrity_issues
            && out.files > 0
            && out.skipped_files == 0
            && !out.outputs.is_empty()
        {
            let dest_norm = normalize_path_key(&actual_dest_root);
            let mut entries_rel: Vec<ProcessedOutputEntry> = Vec::new();
            let mut seen_rel: HashSet<String> = HashSet::new();
            for w in &stats.written {
                let Ok(rel) = w.path.strip_prefix(&actual_dest_root) else {
                    if normalize_path_key(&w.path) == dest_norm {
                        continue;
                    }
                    continue;
                };
                if rel.as_os_str().is_empty() {
                    continue;
                }
                let rel_str = rel
                    .components()
                    .map(|c| c.as_os_str().to_string_lossy().to_string())
                    .collect::<Vec<_>>()
                    .join("/");
                if !rel_str.is_empty() && seen_rel.insert(rel_str.clone()) {
                    entries_rel.push(ProcessedOutputEntry {
                        rel_path: rel_str,
                        kind: if w.is_dir { "dir" } else { "file" }.to_string(),
                        size: w.size,
                    });
                }
            }
            self.processed_lock().insert_complete_with_entries(
                &fp,
                &actual_dest_root,
                &plan.parent,
                out.outputs.clone(),
                entries_rel,
            );
        }

        out.warnings = warnings;
        out.elapsed_ms = started.elapsed().as_millis() as u64;
        out
    }

    /// Opt-in Windows downgrade: run a self-extracting executable whose payload
    /// 7-Zip could not read as data. Returns the staging folder and the
    /// top-level items it produced.
    async fn try_execute_sfx(
        &self,
        id: u64,
        path: &Path,
        det: &mut Detection,
        cancel: &CancelToken,
        gate: &PauseGate,
        staging_guard: &mut TempGuard,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> Result<Option<(PathBuf, Vec<PathBuf>)>> {
        let cfg = &self.cfg;
        if !wait_pause_or_cancel(gate, cancel).await {
            return Err(UpError::Cancelled);
        }
        emit(TaskEvent::TaskStage {
            id,
            stage: "execute_sfx".into(),
            detail: Some("Windows 执行式降级（可选，默认关闭，未实机验证）".into()),
        });

        let parent = cfg
            .output_root
            .clone()
            .or_else(|| path.parent().map(Path::to_path_buf))
            .unwrap_or_else(|| PathBuf::from("."));
        if let Err(e) = fs::create_dir_all(&parent) {
            return Err(UpError::Other(format!(
                "无法创建 {}：{e}",
                parent.display()
            )));
        }
        let staging = parent.join(format!("{}{}", crate::TMP_PREFIX, Uuid::new_v4().simple()));
        if let Err(e) = fs::create_dir_all(&staging) {
            return Err(UpError::Other(format!(
                "无法创建 {}：{e}",
                staging.display()
            )));
        }
        staging_guard.set(staging.clone());

        // Candidate passwords: explicit ones, then archive comment hints.
        let mut pws: Vec<String> = Vec::new();
        pws.extend(cfg.passwords.iter().cloned());
        pws.extend(det.hints.iter().cloned());
        let mut seen: HashSet<String> = HashSet::new();
        pws.retain(|p| !p.is_empty() && seen.insert(p.clone()));

        if let Err(e) = crate::sfx::run_sfx(path, &pws, &staging, cancel).await {
            return match e {
                UpError::Cancelled => Err(UpError::Cancelled),
                other => {
                    det.notes.push(format!("执行式降级失败：{other}"));
                    Err(UpError::Other(format!("自解压执行失败：{other}")))
                }
            };
        }

        let items: Vec<PathBuf> = fs::read_dir(&staging)
            .map(|rd| rd.flatten().map(|e| e.path()).collect())
            .unwrap_or_default();
        if items.is_empty() {
            det.notes.push("执行式降级未产出文件".into());
            return Err(UpError::Other("自解压执行未产出文件".into()));
        }

        let (files, bytes) = crate::util::count_tree(&staging);
        det.kind = FileKind::SfxExecutable;
        det.password_state = PasswordState::Unknown;
        det.total_entries = files as usize;
        det.total_uncompressed = bytes;
        det.top_level = items
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .collect();
        det.notes.push(format!(
            "执行式降级产出 {} 个顶层条目（可选路径，尚未在 Windows 实机验证）",
            items.len()
        ));
        Ok(Some((staging, items)))
    }

    /// Try every password candidate (`config` from RunConfig.passwords, archive
    /// comment `hint`s, optionally the `empty` password) against an SSEFE v4
    /// container. verify_password only checks the fast checkcode; the full
    /// decryption (and MAC verification) happens once a candidate is accepted.
    async fn find_ssefe_password(
        &self,
        id: u64,
        path: &Path,
        det: &Detection,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> Result<(Option<PasswordHit>, usize)> {
        let cands = password_candidates(&self.cfg, det);
        let mut tried = 0usize;
        for mut cand in cands {
            if !wait_pause_or_cancel(gate, cancel).await {
                return Err(UpError::Cancelled);
            }
            tried = cand.tried;
            let input = path.to_path_buf();
            let password = cand.password.clone();
            let check =
                tokio::task::spawn_blocking(move || ssefe::verify_password_keys(&input, &password))
                    .await;
            let matched_keys = match check {
                Ok(Ok(keys)) => keys,
                Ok(Err(SsefeError::Cancelled)) => return Err(UpError::Cancelled),
                Ok(Err(e)) => {
                    emit(TaskEvent::Log {
                        line: format!("密码校验失败：{}", e.message()),
                    });
                    None
                }
                Err(e) => {
                    emit(TaskEvent::Log {
                        line: format!("密码校验任务失败：{e}"),
                    });
                    None
                }
            };
            let ok = matched_keys.is_some();
            emit(TaskEvent::TaskPasswordAttempt {
                id,
                source: cand.source.clone(),
                ok,
                tried,
            });
            if let Some(keys) = matched_keys {
                cand.ssefe_keys = Some(keys);
                return Ok((Some(cand), tried));
            }
        }
        Ok((None, tried))
    }

    /// Try every password candidate against a 7-Zip archive by testing a single
    /// entry (t -ir!<entry>), which is much cheaper than extracting.
    async fn find_7z_password(
        &self,
        id: u64,
        read_path: &Path,
        det: &Detection,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> Result<(Option<PasswordHit>, usize)> {
        let cands = password_candidates(&self.cfg, det);
        let mut tried = 0usize;
        for cand in cands {
            if !wait_pause_or_cancel(gate, cancel).await {
                return Err(UpError::Cancelled);
            }
            tried = cand.tried;
            match self
                .verify_7z_password(read_path, det, &cand.password, cancel)
                .await
            {
                Ok(true) => {
                    emit(TaskEvent::TaskPasswordAttempt {
                        id,
                        source: cand.source.clone(),
                        ok: true,
                        tried,
                    });
                    return Ok((Some(cand), tried));
                }
                Ok(false) => {
                    emit(TaskEvent::TaskPasswordAttempt {
                        id,
                        source: cand.source.clone(),
                        ok: false,
                        tried,
                    });
                }
                Err(UpError::Cancelled) => return Err(UpError::Cancelled),
                Err(_) => {
                    emit(TaskEvent::TaskPasswordAttempt {
                        id,
                        source: cand.source.clone(),
                        ok: false,
                        tried,
                    });
                }
            }
        }
        Ok((None, tried))
    }

    /// Extract `archive` into `dest` once, forwarding 7-Zip progress as
    /// `TaskProgress` events (de-duplicated by percent) with byte telemetry.
    #[allow(clippy::too_many_arguments)]
    async fn extract_once(
        &self,
        id: u64,
        archive: &Path,
        password: Option<&str>,
        dest: &Path,
        expected_total_bytes: Option<u64>,
        cancel: &CancelToken,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> Result<ExtractStats> {
        let mut last_pct: i64 = -1;
        let mut last_measure = Instant::now() - std::time::Duration::from_secs(1);
        let mut progress = |line: &str| {
            if let Some(pct) = percent_of(line) {
                if pct as i64 != last_pct {
                    last_pct = pct as i64;
                    let processed_bytes = match expected_total_bytes {
                        Some(total) => Some(((u128::from(total) * u128::from(pct)) / 100) as u64),
                        None if last_measure.elapsed() >= std::time::Duration::from_millis(350) => {
                            last_measure = Instant::now();
                            Some(crate::util::count_tree(dest).1)
                        }
                        None => None,
                    };
                    emit(TaskEvent::TaskProgress {
                        id,
                        percent: Some(pct),
                        line: line.trim().to_string(),
                        processed_bytes,
                        total_bytes: expected_total_bytes,
                    });
                }
            }
        };
        self.sz
            .extract_with_options(
                archive,
                password,
                dest,
                self.cfg.strip_junk,
                cancel,
                &mut progress,
            )
            .await
    }

    /// Extract `archive` into `dest`, retrying the remaining password candidates
    /// when 7-Zip rejects the current one (contract §7.3). `first` is the
    /// candidate already accepted by `find_7z_password` (`None` when the listing
    /// needed no password); `tried` is advanced as candidates are attempted.
    /// Returns the accepted candidate (if any) and 7-Zip extraction stats.
    #[allow(clippy::too_many_arguments)]
    async fn extract_with_password_retry(
        &self,
        id: u64,
        archive: &Path,
        dest: &Path,
        expected_total_bytes: Option<u64>,
        first: Option<PasswordHit>,
        pool: &[PasswordHit],
        tried: &mut usize,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> Result<(Option<PasswordHit>, ExtractStats)> {
        if !wait_pause_or_cancel(gate, cancel).await {
            return Err(UpError::Cancelled);
        }
        let first_password = first.as_ref().map(|hit| hit.password.as_str());
        match self
            .extract_once(
                id,
                archive,
                first_password,
                dest,
                expected_total_bytes,
                cancel,
                emit,
            )
            .await
        {
            Ok(stats) => return Ok((first, stats)),
            Err(UpError::Cancelled) => return Err(UpError::Cancelled),
            Err(error) if is_retryable_rejection(&error) => {}
            Err(error) => return Err(error),
        }
        for cand in candidates_after(pool, *tried) {
            if !wait_pause_or_cancel(gate, cancel).await {
                return Err(UpError::Cancelled);
            }
            // A rejected attempt can leave partial files behind; start clean.
            let _ = remove_path(dest);
            if let Err(error) = fs::create_dir_all(dest) {
                return Err(UpError::Io {
                    path: dest.to_path_buf(),
                    source: error,
                });
            }
            match self
                .extract_once(
                    id,
                    archive,
                    Some(&cand.password),
                    dest,
                    expected_total_bytes,
                    cancel,
                    emit,
                )
                .await
            {
                Ok(stats) => {
                    emit(TaskEvent::TaskPasswordAttempt {
                        id,
                        source: cand.source.clone(),
                        ok: true,
                        tried: cand.tried,
                    });
                    *tried = cand.tried;
                    return Ok((Some(cand), stats));
                }
                Err(UpError::Cancelled) => return Err(UpError::Cancelled),
                Err(error) => {
                    *tried = cand.tried;
                    emit(TaskEvent::TaskPasswordAttempt {
                        id,
                        source: cand.source.clone(),
                        ok: false,
                        tried: cand.tried,
                    });
                    if !is_retryable_rejection(&error) {
                        return Err(error);
                    }
                }
            }
        }
        emit(TaskEvent::TaskPasswordMissing { id, tried: *tried });
        Err(UpError::PasswordRequired)
    }

    /// Decrypt an SSEFE v4 container with the candidate accepted by
    /// `find_ssefe_password`; if the full decryption still rejects it as a wrong
    /// password, keep trying the remaining candidates (contract §7.3). `tried` is
    /// advanced as candidates are attempted.
    async fn decrypt_ssefe_with_retry(
        &self,
        id: u64,
        input: &Path,
        first: PasswordHit,
        staging_parent: Option<&Path>,
        det: &Detection,
        tried: &mut usize,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> std::result::Result<(PasswordHit, PathBuf), SsefeError> {
        if !wait_pause_or_cancel(gate, cancel).await {
            return Err(SsefeError::Cancelled);
        }
        match ssefe::decrypt_to_temp_with_keys(
            id,
            input,
            &first.password,
            first.ssefe_keys.clone(),
            staging_parent,
            cancel,
            emit,
        )
        .await
        {
            Ok(path) => return Ok((first, path)),
            Err(SsefeError::Cancelled) => return Err(SsefeError::Cancelled),
            Err(error) if is_retryable_ssefe(&error) => {}
            Err(error) => return Err(error),
        }
        let pool = password_candidates(&self.cfg, det);
        for cand in candidates_after(&pool, first.tried) {
            if !wait_pause_or_cancel(gate, cancel).await {
                return Err(SsefeError::Cancelled);
            }
            match ssefe::decrypt_to_temp(id, input, &cand.password, staging_parent, cancel, emit)
                .await
            {
                Ok(path) => {
                    *tried = cand.tried;
                    emit(TaskEvent::TaskPasswordAttempt {
                        id,
                        source: cand.source.clone(),
                        ok: true,
                        tried: cand.tried,
                    });
                    return Ok((cand, path));
                }
                Err(SsefeError::Cancelled) => return Err(SsefeError::Cancelled),
                Err(error) => {
                    *tried = cand.tried;
                    emit(TaskEvent::TaskPasswordAttempt {
                        id,
                        source: cand.source.clone(),
                        ok: false,
                        tried: cand.tried,
                    });
                    if !is_retryable_ssefe(&error) {
                        return Err(error);
                    }
                }
            }
        }
        Err(SsefeError::WrongPassword)
    }

    async fn verify_7z_password(
        &self,
        read_path: &Path,
        det: &Detection,
        pw: &str,
        cancel: &CancelToken,
    ) -> Result<bool> {
        let pattern = det.quick_entry.as_deref().filter(|q| pattern_safe(q));
        match self
            .sz
            .test_entry(read_path, Some(pw), pattern, cancel)
            .await?
        {
            PwCheck::Ok => Ok(true),
            _ => Ok(false),
        }
    }

    /// Decrypt every volume of an SSEFE-encrypted split family into
    /// `volumes_dir` (plain names keep the volume suffix but lose `.enc`).
    /// The first candidate accepted by `find_ssefe_password` is used for every
    /// volume; a volume that still rejects it falls back to the remaining pool.
    /// Decrypt encrypted volumes of a split family (and hard-link or copy
    /// unencrypted continuation volumes for mixed-encryption sets) into
    /// `volumes_dir`. Returns the accepted password and the plaintext first
    /// volume path.
    #[allow(clippy::too_many_arguments)]
    async fn decrypt_split_family(
        &self,
        id: u64,
        family: &SplitFamily,
        det: &Detection,
        volumes_dir: &Path,
        first_hit: Option<PasswordHit>,
        tried: &mut usize,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> std::result::Result<(PasswordHit, PathBuf), SsefeError> {
        let first_volume = family.first().ok_or(SsefeError::Truncated)?;
        let mut hit = match first_hit {
            Some(hit) => hit,
            None => {
                let (found, tried_now) = self
                    .find_ssefe_password(id, &first_volume.path, det, cancel, gate, emit)
                    .await
                    .map_err(|_| SsefeError::Cancelled)?;
                *tried = (*tried).max(tried_now);
                found.ok_or(SsefeError::WrongPassword)?
            }
        };
        let encrypted_total_bytes = family
            .volumes
            .iter()
            .filter(|volume| volume.encrypted)
            .map(|volume| volume.size)
            .sum::<u64>()
            .max(1);
        let mut done_bytes: u64 = 0;
        let mut last_percent: i16 = -1;
        for (index, volume) in family.volumes.iter().enumerate() {
            if !wait_pause_or_cancel(gate, cancel).await {
                return Err(SsefeError::Cancelled);
            }
            let plain_path = volumes_dir.join(plain_volume_file_name(&volume.path));
            let volume_label = volume
                .path
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default();
            if !volume.encrypted {
                let current_percent = (last_percent >= 0).then_some(last_percent as u8);
                emit(TaskEvent::TaskProgress {
                    id,
                    percent: current_percent,
                    line: format!(
                        "关联未加密分卷 {}/{}（{volume_label}）",
                        index + 1,
                        family.volume_count()
                    ),
                    processed_bytes: Some(done_bytes),
                    total_bytes: Some(encrypted_total_bytes),
                });
                let staged_via_link =
                    stage_plain_split_volume(&volume.path, &plain_path, cancel).await?;
                if !staged_via_link {
                    emit(TaskEvent::TaskProgress {
                        id,
                        percent: current_percent,
                        line: format!(
                            "复制未加密分卷 {}/{}（{volume_label}）",
                            index + 1,
                            family.volume_count()
                        ),
                        processed_bytes: Some(done_bytes),
                        total_bytes: Some(encrypted_total_bytes),
                    });
                }
                continue;
            }
            // Core's decrypt_to_archive wraps the plaintext file in a ZIP; unwrap
            // it so 7-Zip sees the raw volume next to its siblings.
            let wrapper_path = volumes_dir.join(format!(
                "{}{}.zip",
                crate::TMP_PREFIX,
                Uuid::new_v4().simple()
            ));
            loop {
                let result = {
                    let mut on_percent = |percent: u8| {
                        let overall = (((done_bytes + volume.size * u64::from(percent) / 100)
                            * 100)
                            / encrypted_total_bytes)
                            .min(100) as u8;
                        if i16::from(overall) > last_percent {
                            last_percent = i16::from(overall);
                            let processed_b = done_bytes + volume.size * u64::from(percent) / 100;
                            emit(TaskEvent::TaskProgress {
                                id,
                                percent: Some(overall),
                                line: format!(
                                    "SSEFE v4 解密分卷 {}/{}（{volume_label}）",
                                    index + 1,
                                    family.volume_count()
                                ),
                                processed_bytes: Some(processed_b),
                                total_bytes: Some(encrypted_total_bytes),
                            });
                        }
                    };
                    let reused_keys = if index == 0 {
                        hit.ssefe_keys.clone()
                    } else {
                        None
                    };
                    ssefe::decrypt_to_path_with_keys(
                        &volume.path,
                        &hit.password,
                        reused_keys,
                        &wrapper_path,
                        cancel,
                        &mut on_percent,
                    )
                    .await
                };
                match result {
                    Ok(()) => {
                        match self
                            .unwrap_volume_zip(&wrapper_path, &plain_path, cancel)
                            .await
                        {
                            Ok(()) => {}
                            Err(error) => return Err(error),
                        }
                        done_bytes += volume.size;
                        break;
                    }
                    Err(SsefeError::Cancelled) => return Err(SsefeError::Cancelled),
                    Err(SsefeError::WrongPassword) => {
                        // Volumes normally share one password, but retry the pool
                        // rather than abort if one rejects it.
                        let (found, tried_now) = self
                            .find_ssefe_password(id, &volume.path, det, cancel, gate, emit)
                            .await
                            .map_err(|_| SsefeError::Cancelled)?;
                        *tried = (*tried).max(tried_now);
                        match found {
                            Some(next) => hit = next,
                            None => return Err(SsefeError::WrongPassword),
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        emit(TaskEvent::TaskProgress {
            id,
            percent: Some(100),
            line: "SSEFE v4 分卷解密完成".to_string(),
            processed_bytes: Some(encrypted_total_bytes),
            total_bytes: Some(encrypted_total_bytes),
        });
        let plain_first = volumes_dir.join(plain_volume_file_name(&first_volume.path));
        Ok((hit, plain_first))
    }

    /// Unwrap the single-entry ZIP produced by `decrypt_to_archive` into the raw
    /// volume file in-process (no 7-Zip subprocess needed). Split families need
    /// the raw `.001`-style file names on disk so 7-Zip can locate all volumes.
    async fn unwrap_volume_zip(
        &self,
        wrapper: &Path,
        plain_path: &Path,
        cancel: &CancelToken,
    ) -> std::result::Result<(), SsefeError> {
        let _guard = TempGuard(Some(wrapper.to_path_buf()));
        if cancel.is_cancelled() {
            return Err(SsefeError::Cancelled);
        }
        let wrapper_owned = wrapper.to_path_buf();
        let plain_owned = plain_path.to_path_buf();
        let res = tokio::task::spawn_blocking(move || {
            anyzip_core::extract_single_entry_to_path(&wrapper_owned, &plain_owned)
        })
        .await;
        match res {
            Ok(Ok(_written)) => Ok(()),
            Ok(Err(error)) => Err(SsefeError::Other(format!(
                "无法解析解密后的分卷 {}：{error}",
                wrapper.display()
            ))),
            Err(join_err) => Err(SsefeError::Other(format!(
                "解包分卷线程异常终止：{join_err}"
            ))),
        }
    }

    /// List the plaintext archive produced by SSEFE decryption and unlock its
    /// content password when the entries are encrypted. The Paranoia password and
    /// the archive password are usually different, so every layer rebuilds the
    /// candidate pool. `Ok(None)` means a password is required and no candidate
    /// matched.
    #[allow(clippy::too_many_arguments)]
    async fn unlock_inner_archive(
        &self,
        id: u64,
        read_path: &Path,
        det: &mut Detection,
        chosen: &mut Option<PasswordHit>,
        passwords_tried: &mut usize,
        cancel: &CancelToken,
        gate: &PauseGate,
        emit: &mut (dyn FnMut(TaskEvent) + Send),
    ) -> Result<Option<ListResult>> {
        let list = match self.sz.list(read_path, None, cancel).await {
            Ok(list) => list,
            Err(UpError::Cancelled) => return Err(UpError::Cancelled),
            Err(UpError::PasswordRequired) => {
                let (found, tried) = self
                    .find_7z_password(id, read_path, det, cancel, gate, emit)
                    .await?;
                *passwords_tried = (*passwords_tried).max(tried);
                match found {
                    Some(hit) => {
                        *chosen = Some(hit.clone());
                        match self.sz.list(read_path, Some(&hit.password), cancel).await {
                            Ok(list) => list,
                            Err(UpError::Cancelled) => return Err(UpError::Cancelled),
                            Err(error) => return Err(error),
                        }
                    }
                    None => {
                        emit(TaskEvent::TaskPasswordMissing { id, tried });
                        return Ok(None);
                    }
                }
            }
            Err(error) => return Err(error),
        };
        det.format = Some(if list.archive_type.is_empty() {
            det.format.clone().unwrap_or_else(|| "zip".to_string())
        } else {
            list.archive_type.clone()
        });
        det.total_entries = list.file_count();
        det.encrypted_entries = list.encrypted_count();
        det.top_level = list.top_level(self.cfg.strip_junk);
        det.total_uncompressed = list.total_uncompressed();
        det.quick_entry = list
            .smallest_encrypted()
            .map(|entry| entry.raw_path.clone());
        det.password_state = if det.encrypted_entries > 0 {
            PasswordState::NeedsPassword
        } else {
            PasswordState::NoPassword
        };
        det.listing_ok_no_pw = det.encrypted_entries == 0;
        if det.encrypted_entries > 0 {
            emit(TaskEvent::TaskStage {
                id,
                stage: "password".into(),
                detail: Some("内层压缩包需要密码".into()),
            });
            let (found, tried) = self
                .find_7z_password(id, read_path, det, cancel, gate, emit)
                .await?;
            *passwords_tried = (*passwords_tried).max(tried);
            match found {
                Some(hit) => *chosen = Some(hit),
                None => {
                    emit(TaskEvent::TaskPasswordMissing { id, tried });
                    return Ok(None);
                }
            }
        }
        Ok(Some(list))
    }
}

/// Stage an unencrypted continuation volume into `volumes_dir` next to
/// decrypted `.enc` volumes. Prefers an instant zero-copy hard link (safe
/// because 7-Zip opens it read-only and deleting `volumes_dir` only unlinks the
/// hard link, leaving the original untouched). Falls back to a cancellable
/// chunked copy across volumes or filesystems without hard-link support.
/// Returns `Ok(true)` when linked, `Ok(false)` when copied.
async fn stage_plain_split_volume(
    src: &Path,
    dst: &Path,
    cancel: &CancelToken,
) -> std::result::Result<bool, SsefeError> {
    if cancel.is_cancelled() {
        return Err(SsefeError::Cancelled);
    }
    let src_owned = src.to_path_buf();
    let dst_owned = dst.to_path_buf();
    let cancel_owned = cancel.clone();
    tokio::task::spawn_blocking(move || {
        if fs::hard_link(&src_owned, &dst_owned).is_ok() {
            return Ok(true);
        }
        copy_file_cancellable(&src_owned, &dst_owned, &cancel_owned).map(|()| false)
    })
    .await
    .map_err(|join_err| SsefeError::Other(format!("暂存未加密分卷线程异常终止：{join_err}")))?
}

fn copy_file_cancellable(
    src: &Path,
    dst: &Path,
    cancel: &CancelToken,
) -> std::result::Result<(), SsefeError> {
    use std::io::{Read, Write};
    let mut reader = fs::File::open(src).map_err(|e| {
        SsefeError::Other(format!("无法读取未加密分卷 {}：{e}", src.display()))
    })?;
    let mut writer = fs::File::create(dst).map_err(|e| {
        SsefeError::Other(format!("无法创建分卷暂存文件 {}：{e}", dst.display()))
    })?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        if cancel.is_cancelled() {
            drop(writer);
            let _ = fs::remove_file(dst);
            return Err(SsefeError::Cancelled);
        }
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) => {
                drop(writer);
                let _ = fs::remove_file(dst);
                return Err(SsefeError::Other(format!(
                    "读取未加密分卷 {} 失败：{e}",
                    src.display()
                )));
            }
        };
        if let Err(e) = writer.write_all(&buf[..n]) {
            drop(writer);
            let _ = fs::remove_file(dst);
            return Err(SsefeError::Other(format!(
                "复制未加密分卷到 {} 失败：{e}",
                dst.display()
            )));
        }
    }
    if let Err(e) = writer.flush() {
        drop(writer);
        let _ = fs::remove_file(dst);
        return Err(SsefeError::Other(format!(
            "写入分卷暂存文件 {} 失败：{e}",
            dst.display()
        )));
    }
    Ok(())
}

/// File name of a decrypted volume: strip the SSEFE `.enc` suffix case-insensitively.
fn plain_volume_file_name(path: &Path) -> String {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().to_string())
        .unwrap_or_default();
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".enc") {
        name[..name.len() - 4].to_string()
    } else {
        name
    }
}

fn push_extract_warnings(stats: &ExtractStats, layer: Option<&str>, out: &mut Vec<String>) {
    let prefix = layer
        .map(|name| format!("内层「{name}」："))
        .unwrap_or_default();
    if stats.warning_details.is_empty() {
        out.push(format!("{prefix}7-Zip 解压产生 {} 条警告", stats.warnings));
        return;
    }
    for detail in &stats.warning_details {
        out.push(format!("{prefix}{detail}"));
    }
    if stats.warnings > stats.warning_details.len() {
        out.push(format!(
            "{prefix}7-Zip 共产生 {} 条警告（仅显示前 {} 条）",
            stats.warnings,
            stats.warning_details.len()
        ));
    }
}

/// Reject dangerous entries a malicious archive may have created: symlinks and
/// names that would escape the extraction root (absolute paths, `..`, Windows
/// drive letters / UNC / alternate data streams). Offending entries are removed
/// and reported as warnings — the rest of the task keeps going.
/// Returns the number of flagged/removed entries.
fn scrub_staging(root: &Path, warnings: &mut Vec<String>) -> usize {
    let mut flagged = 0usize;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            let p = entry.path();
            let name = entry.file_name().to_string_lossy().to_string();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                warnings.push(format!("无法检查条目：{}", p.display()));
                flagged += 1;
                continue;
            };
            if meta.file_type().is_symlink() {
                let _ = remove_path(&p);
                warnings.push(format!("已删除符号链接：{}", relative_label(&p, root)));
                flagged += 1;
                continue;
            }
            if dangerous_component(&name) {
                let _ = remove_path(&p);
                warnings.push(format!("已删除越界路径条目：{}", relative_label(&p, root)));
                flagged += 1;
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            }
        }
    }
    flagged
}

fn relative_label(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| path.to_string_lossy().to_string())
}

/// A single path component that must never appear in extractor output.
fn dangerous_component(name: &str) -> bool {
    if name.is_empty() || name == "." || name == ".." {
        return true;
    }
    // Windows drive letters / alternate data streams, UNC prefixes and legacy
    // backslash separators.
    if name.contains(':') || name.contains('\\') {
        return true;
    }
    // Absolute unix paths never appear as a component, but be defensive.
    name.starts_with('/')
}

fn pattern_safe(p: &str) -> bool {
    !p.contains(['*', '?', '[', ']'])
}

fn percent_of(line: &str) -> Option<u8> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^\s*(\d{1,3})%").expect("percent regex"));
    let cleaned = line.trim_matches(|c: char| c == '\u{8}' || c == ' ');
    re.captures(cleaned)
        .and_then(|c| c.get(1))
        .and_then(|m| m.as_str().parse::<u8>().ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_parsing() {
        assert_eq!(percent_of("  42% 12 - name.txt"), Some(42));
        assert_eq!(percent_of("\u{8}  7% - x"), Some(7));
        assert_eq!(percent_of("Everything is Ok"), None);
    }

    #[test]
    fn pattern_guard() {
        assert!(pattern_safe("a/b/c.txt"));
        assert!(!pattern_safe("a/b?.txt"));
        assert!(!pattern_safe("a/b[1].txt"));
    }

    #[test]
    fn dangerous_components_are_rejected() {
        assert!(dangerous_component(".."));
        assert!(dangerous_component("C:"));
        assert!(dangerous_component("a:b"));
        assert!(dangerous_component("\\\\server\\share"));
        assert!(dangerous_component("/etc/passwd"));
        assert!(!dangerous_component("normal.txt"));
        assert!(!dangerous_component("目录"));
    }

    #[test]
    fn scrub_removes_symlinks_and_keeps_regular_files() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-scrub-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("ok.txt"), b"ok").unwrap();
        std::fs::write(dir.join("sub").join("deep.txt"), b"ok").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", dir.join("evil_link")).unwrap();
        let mut warnings = Vec::new();
        scrub_staging(&dir, &mut warnings);
        assert!(dir.join("ok.txt").exists());
        assert!(dir.join("sub").join("deep.txt").exists());
        #[cfg(unix)]
        {
            assert!(!dir.join("evil_link").exists(), "symlink must be removed");
            assert!(!warnings.is_empty());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn det_with_hints(hints: &[&str]) -> Detection {
        Detection {
            hints: hints.iter().map(|h| h.to_string()).collect(),
            ..Detection::default()
        }
    }

    fn hit(tried: usize) -> PasswordHit {
        PasswordHit {
            source: "config".to_string(),
            password: "x".to_string(),
            tried,
            ssefe_keys: None,
        }
    }

    #[test]
    fn password_pool_order_and_dedup() {
        let mut cfg = RunConfig::default();
        cfg.passwords = vec!["first".into(), "second".into(), "first".into(), "".into()];
        cfg.try_empty_password = true;
        let det = det_with_hints(&["second", "hint-only", "hint-only"]);
        let pool = password_candidates(&cfg, &det);
        let got: Vec<(String, String, usize)> = pool
            .iter()
            .map(|c| (c.source.clone(), c.password.clone(), c.tried))
            .collect();
        assert_eq!(
            got,
            vec![
                ("config".into(), "first".into(), 1),
                ("config".into(), "second".into(), 2),
                ("hint".into(), "hint-only".into(), 3),
                ("empty".into(), String::new(), 4),
            ]
        );
        // Without try_empty_password the empty candidate disappears.
        cfg.try_empty_password = false;
        let pool = password_candidates(&cfg, &det);
        assert_eq!(pool.len(), 3);
        assert!(pool.iter().all(|c| !c.password.is_empty()));
    }

    #[test]
    fn retry_decisions() {
        assert!(is_retryable_rejection(&UpError::PasswordRequired));
        assert!(!is_retryable_rejection(&UpError::Cancelled));
        assert!(!is_retryable_rejection(&UpError::Other("x".into())));
        assert!(is_retryable_ssefe(&SsefeError::WrongPassword));
        assert!(!is_retryable_ssefe(&SsefeError::Integrity));
        assert!(!is_retryable_ssefe(&SsefeError::Cancelled));
    }

    #[test]
    fn retry_candidates_skip_already_tried() {
        let mut cfg = RunConfig::default();
        cfg.passwords = vec!["a".into(), "b".into(), "c".into()];
        let pool = password_candidates(&cfg, &Detection::default());
        assert_eq!(candidates_after(&pool, 0).len(), 3);
        let rest: Vec<String> = candidates_after(&pool, 1)
            .iter()
            .map(|c| c.password.clone())
            .collect();
        assert_eq!(rest, vec!["b", "c"]);
        assert!(candidates_after(&pool, 3).is_empty());
    }

    #[test]
    fn non_first_candidate_success_warning() {
        assert_eq!(non_first_candidate_warning(&hit(1)), None);
        assert_eq!(
            non_first_candidate_warning(&hit(2)).as_deref(),
            Some("使用候选密码 #2 成功")
        );
        assert_eq!(
            non_first_candidate_warning(&hit(4)).as_deref(),
            Some("使用候选密码 #4 成功")
        );
    }

    #[tokio::test]
    async fn non_first_volume_is_skipped_with_hint() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-split-skip-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let only = dir.join("sample.7z.002");
        std::fs::write(&only, b"not a real volume").unwrap();
        let engine = Engine::new(
            SevenZip::new(PathBuf::from("/nonexistent-7zz")),
            RunConfig::default(),
        );
        let outcome = engine
            .process_file(
                1,
                &only,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(outcome.status, Some(TaskStatus::Skipped));
        assert_eq!(outcome.related_paths, vec![only.clone()]);
        let reason = outcome.reason.unwrap_or_default();
        assert!(reason.contains("请添加第一卷"), "reason: {reason}");
        assert!(reason.contains("sample.7z.001"), "reason: {reason}");

        // The same hint must name the encrypted first volume.
        let only_enc = dir.join("sample.7z.002.enc");
        std::fs::write(&only_enc, b"not a real volume").unwrap();
        let outcome = engine
            .process_file(
                2,
                &only_enc,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(outcome.status, Some(TaskStatus::Skipped));
        assert_eq!(outcome.related_paths, vec![only_enc.clone()]);
        let reason = outcome.reason.unwrap_or_default();
        assert!(reason.contains("请添加第一卷"), "reason: {reason}");
        assert!(reason.contains("sample.7z.001.enc"), "reason: {reason}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// End-to-end: a synthetic `7zz a -v1m` split 7z archive is handed to the
    /// engine as its first volume and must extract through the normal pipeline.
    #[tokio::test]
    async fn split_archive_extracts_through_first_volume() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping split extraction test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-split-e2e-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = vec![0x5Au8; 3 * 1024 * 1024];
        std::fs::write(dir.join("big.bin"), &payload).unwrap();
        let status = std::process::Command::new(&seven_zip.exe)
            .args(["a", "-t7z", "-mx=0", "-v1m", "big.7z", "big.bin"])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(status.success(), "7zz failed to build split fixture");
        let first = dir.join("big.7z.001");
        assert!(first.exists());
        assert!(dir.join("big.7z.002").exists());

        let out_root = dir.join("out");
        std::fs::create_dir_all(&out_root).unwrap();
        let mut cfg = RunConfig::default();
        cfg.output_root = Some(out_root.clone());
        cfg.jobs = 1;
        cfg.nested = false;
        cfg.skip_processed = false;
        cfg.passwords = vec!["123".into()];
        cfg.processed_path = Some(dir.join("processed.json"));
        let engine = Engine::new(seven_zip, cfg);
        let outcome = engine
            .process_file(
                1,
                &first,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(
            outcome.status,
            Some(TaskStatus::Success),
            "reason: {:?} warnings: {:?}",
            outcome.reason,
            outcome.warnings
        );
        // The whole split family is reported so the GUI can mark every row.
        assert!(
            outcome.related_paths.len() >= 2,
            "related_paths: {:?}",
            outcome.related_paths
        );
        assert_eq!(outcome.related_paths[0], first);
        assert!(
            outcome.related_paths.iter().all(|p| p.exists()),
            "related_paths: {:?}",
            outcome.related_paths
        );
        let extracted = out_root.join("big.bin");
        assert!(
            extracted.exists(),
            "payload missing; dest = {:?}",
            outcome.dest
        );
        assert_eq!(
            std::fs::metadata(&extracted).unwrap().len(),
            payload.len() as u64
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Missing later volumes must produce a clear Chinese reason (not a generic
    /// "corrupt archive" failure).
    #[tokio::test]
    async fn missing_split_volume_reports_clear_reason() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping missing-volume test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-split-missing-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("big.bin"), vec![0x33u8; 3 * 1024 * 1024]).unwrap();
        let status = std::process::Command::new(&seven_zip.exe)
            .args(["a", "-t7z", "-mx=0", "-v1m", "big.7z", "big.bin"])
            .current_dir(&dir)
            .status()
            .unwrap();
        assert!(status.success());
        let mut volumes: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().starts_with("big.7z."))
                    .unwrap_or(false)
            })
            .collect();
        volumes.sort();
        assert!(volumes.len() >= 2);
        // Keep only the first volume: the rest are missing.
        for extra in &volumes[1..] {
            std::fs::remove_file(extra).unwrap();
        }
        let first = volumes[0].clone();
        let out_root = dir.join("out");
        std::fs::create_dir_all(&out_root).unwrap();
        let mut cfg = RunConfig::default();
        cfg.output_root = Some(out_root.clone());
        cfg.jobs = 1;
        cfg.nested = false;
        cfg.skip_processed = false;
        cfg.processed_path = Some(dir.join("processed.json"));
        let engine = Engine::new(seven_zip, cfg);
        let outcome = engine
            .process_file(
                1,
                &first,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(outcome.status, Some(TaskStatus::Failed));
        assert_eq!(outcome.related_paths, vec![first.clone()]);
        let reason = outcome.reason.unwrap_or_default();
        assert!(reason.contains("缺少后续卷"), "reason: {reason}");
        assert!(
            reason.contains(&format!("/{} 卷", volumes.len())),
            "reason: {reason}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A split family nested inside a normal archive must be cascaded as one
    /// logical unit (all volumes moved to a common directory before extraction).
    #[tokio::test]
    async fn nested_split_family_is_cascaded() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping nested split test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-nested-split-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = vec![0x44u8; 3 * 1024 * 1024];
        std::fs::write(dir.join("inner.bin"), &payload).unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-t7z", "-mx=0", "-v1m", "inner.7z", "inner.bin"])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        let mut volumes: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().starts_with("inner.7z."))
                    .unwrap_or(false)
            })
            .collect();
        volumes.sort();
        assert!(volumes.len() >= 2);
        let mut zip_args: Vec<String> = vec![
            "a".into(),
            "-tzip".into(),
            "-mx=0".into(),
            "outer.zip".into(),
        ];
        for volume in &volumes {
            zip_args.push(volume.file_name().unwrap().to_string_lossy().to_string());
        }
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(&zip_args)
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        let out_root = dir.join("out");
        std::fs::create_dir_all(&out_root).unwrap();
        let mut cfg = RunConfig::default();
        cfg.output_root = Some(out_root.clone());
        cfg.jobs = 1;
        cfg.nested = true;
        cfg.skip_processed = false;
        cfg.processed_path = Some(dir.join("processed.json"));
        let engine = Engine::new(seven_zip, cfg);
        let outcome = engine
            .process_file(
                1,
                &dir.join("outer.zip"),
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(
            outcome.status,
            Some(TaskStatus::Success),
            "reason: {:?}",
            outcome.reason
        );
        let extracted = out_root.join("inner.bin");
        assert!(extracted.exists(), "missing {:?}", extracted);
        assert_eq!(
            std::fs::metadata(&extracted).unwrap().len(),
            payload.len() as u64
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Real-sample shape: SSEFE-wrapped split volumes (outer password) that hold
    /// a password-protected 7z family (inner password). Every volume must be
    /// decrypted and unwrapped to its raw volume name before 7-Zip runs.
    #[tokio::test]
    async fn ssefe_split_volumes_are_decrypted_and_extracted() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping SSEFE split test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-ssefe-split-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = vec![0x6bu8; 3 * 1024 * 1024];
        std::fs::write(dir.join("inner.bin"), &payload).unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args([
                "a",
                "-t7z",
                "-mx=0",
                "-v1m",
                "-pinner-secret",
                "-mhe=on",
                "inner.7z",
                "inner.bin",
            ])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        let mut volumes: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().starts_with("inner.7z."))
                    .unwrap_or(false)
            })
            .collect();
        volumes.sort();
        assert!(volumes.len() >= 2, "expected a split family");
        for volume in &volumes {
            let name = volume.file_name().unwrap().to_string_lossy().to_string();
            let encrypted = dir.join(format!("{name}.enc"));
            anyzip_core::testkit::write_enc_file(volume, &encrypted, "outer-secret", 0x00)
                .expect("build SSEFE volume");
        }
        for volume in &volumes {
            std::fs::remove_file(volume).unwrap();
        }
        let first = dir.join(format!(
            "{}.enc",
            volumes[0].file_name().unwrap().to_string_lossy()
        ));
        let out_root = dir.join("out");
        std::fs::create_dir_all(&out_root).unwrap();
        let mut cfg = RunConfig::default();
        cfg.output_root = Some(out_root.clone());
        cfg.jobs = 1;
        cfg.nested = false;
        cfg.skip_processed = false;
        cfg.passwords = vec!["outer-secret".to_string(), "inner-secret".to_string()];
        cfg.processed_path = Some(dir.join("processed.json"));
        let engine = Engine::new(seven_zip, cfg);
        let outcome = engine
            .process_file(
                1,
                &first,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(
            outcome.status,
            Some(TaskStatus::Success),
            "reason: {:?} warnings: {:?}",
            outcome.reason,
            outcome.warnings
        );
        assert_eq!(
            outcome.related_paths.len(),
            volumes.len(),
            "related_paths: {:?}",
            outcome.related_paths
        );
        assert_eq!(outcome.related_paths[0], first);
        assert!(
            outcome.related_paths.iter().all(|p| p
                .extension()
                .map(|ext| ext == "enc")
                .unwrap_or(false)
                && p.exists()),
            "related_paths: {:?}",
            outcome.related_paths
        );
        let extracted = out_root.join("inner.bin");
        assert!(extracted.exists(), "missing {:?}", extracted);
        assert_eq!(
            std::fs::metadata(&extracted).unwrap().len(),
            payload.len() as u64
        );
        assert_eq!(outcome.files, 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mixed_encryption_split_volumes_extract_via_batch_and_continuation_and_preserve_originals() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping mixed SSEFE split test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-mixed-ssefe-split-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload: Vec<u8> = (0..(2_500_000usize))
            .map(|i| ((i.wrapping_mul(31)) ^ (i >> 3)) as u8)
            .collect();
        std::fs::write(dir.join("inner.bin"), &payload).unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args([
                "a",
                "-t7z",
                "-mx=0",
                "-v1m",
                "-pinner-secret",
                "-mhe=on",
                "mix.7z",
                "inner.bin",
            ])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        std::fs::remove_file(dir.join("inner.bin")).unwrap();

        let mut volumes: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().starts_with("mix.7z."))
                    .unwrap_or(false)
            })
            .collect();
        volumes.sort();
        assert_eq!(volumes.len(), 3, "expected 3 split volumes: {:?}", volumes);

        let enc_first = dir.join("mix.7z.001.enc");
        anyzip_core::testkit::write_enc_file(&volumes[0], &enc_first, "outer-secret", 0x00)
            .expect("build encrypted first volume");
        std::fs::remove_file(&volumes[0]).unwrap();
        let v2 = volumes[1].clone();
        let v3 = volumes[2].clone();
        let v2_bytes = std::fs::read(&v2).unwrap();
        let v3_bytes = std::fs::read(&v3).unwrap();

        // (a) Batch containing all 3 volumes must collapse to 1 logical task and succeed.
        let seven_zip_exe = seven_zip.exe.clone();
        let out_root = dir.join("out-batch");
        std::fs::create_dir_all(&out_root).unwrap();
        let mut cfg = RunConfig::default();
        cfg.output_root = Some(out_root.clone());
        cfg.jobs = 1;
        cfg.nested = false;
        cfg.skip_processed = false;
        cfg.passwords = vec!["outer-secret".to_string(), "inner-secret".to_string()];
        cfg.processed_path = Some(dir.join("processed.json"));
        let engine = Arc::new(Engine::new(seven_zip, cfg));
        let recorded = Arc::new(std::sync::Mutex::new(Vec::<TaskOutcome>::new()));
        let recorded_sink = Arc::clone(&recorded);
        let summary = crate::queue::run_batch(
            Arc::clone(&engine),
            vec![v2.clone(), enc_first.clone(), v3.clone()],
            CancelToken::new(),
            Arc::new(PauseGate::new()),
            Arc::new(move |ev| {
                if let TaskEvent::TaskFinished { outcome, .. } = ev {
                    recorded_sink.lock().unwrap().push(outcome);
                }
            }),
        )
        .await;
        assert_eq!(summary.total, 1, "summary: {:?}", summary);
        assert_eq!(summary.success, 1, "summary: {:?}", summary);
        let outcomes = recorded.lock().unwrap();
        assert_eq!(outcomes.len(), 1, "outcomes: {:?}", *outcomes);
        let outcome = &outcomes[0];
        assert_eq!(
            outcome.status,
            Some(TaskStatus::Success),
            "reason: {:?} warnings: {:?}",
            outcome.reason,
            outcome.warnings
        );
        assert_eq!(outcome.related_paths, vec![enc_first.clone(), v2.clone(), v3.clone()]);
        assert_eq!(outcome.files, 1);
        assert_eq!(std::fs::read(out_root.join("inner.bin")).unwrap(), payload);
        assert_eq!(std::fs::read(&v2).unwrap(), v2_bytes, "plain .002 altered");
        assert_eq!(std::fs::read(&v3).unwrap(), v3_bytes, "plain .003 altered");
        assert!(
            std::fs::read_dir(&out_root)
                .unwrap()
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().starts_with(crate::TMP_PREFIX)),
            "staging dir leaked"
        );

        // (b) Dropping only the plain continuation `.002` must discover `.001.enc` and succeed.
        let out_root_2 = dir.join("out-cont");
        std::fs::create_dir_all(&out_root_2).unwrap();
        let mut cfg2 = engine.cfg.clone();
        cfg2.output_root = Some(out_root_2.clone());
        let engine2 = Engine::new(SevenZip::locate(Some(seven_zip_exe)).unwrap(), cfg2);
        let cont_outcome = engine2
            .process_file(2, &v2, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(
            cont_outcome.status,
            Some(TaskStatus::Success),
            "reason: {:?} warnings: {:?}",
            cont_outcome.reason,
            cont_outcome.warnings
        );
        assert_eq!(cont_outcome.related_paths.len(), 3);
        assert_eq!(std::fs::read(out_root_2.join("inner.bin")).unwrap(), payload);

        // (c) Missing tail volume `.003` reports `找到 2/3 卷`.
        let v3_bak = dir.join("v3.bak");
        std::fs::rename(&v3, &v3_bak).unwrap();
        let missing_tail = engine2
            .process_file(
                3,
                &enc_first,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(missing_tail.status, Some(TaskStatus::Failed));
        assert!(
            missing_tail
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("2/3")),
            "unexpected reason: {:?}",
            missing_tail.reason
        );
        std::fs::rename(&v3_bak, &v3).unwrap();

        // (d) Missing middle volume `.002` fails before decryption naming `mix.7z.002`.
        let v2_bak = dir.join("v2.bak");
        std::fs::rename(&v2, &v2_bak).unwrap();
        let missing_mid = engine2
            .process_file(
                4,
                &enc_first,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(missing_mid.status, Some(TaskStatus::Failed));
        assert!(
            missing_mid
                .reason
                .as_deref()
                .is_some_and(|r| r.contains("mix.7z.002")),
            "unexpected reason: {:?}",
            missing_mid.reason
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn mixed_encryption_split_nested_inside_outer_zip_cascades_to_leaf() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping nested mixed SSEFE split test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-nested-mixed-ssefe-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let work = dir.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let payload = vec![0x42u8; 2_500_000];
        std::fs::write(work.join("leaf.bin"), &payload).unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args([
                "a",
                "-t7z",
                "-mx=0",
                "-v1m",
                "-pinner-secret",
                "-mhe=on",
                "inner_mix.7z",
                "leaf.bin",
            ])
            .current_dir(&work)
            .status()
            .unwrap()
            .success());
        std::fs::remove_file(work.join("leaf.bin")).unwrap();

        let v1 = work.join("inner_mix.7z.001");
        let v1_enc = work.join("inner_mix.7z.001.enc");
        anyzip_core::testkit::write_enc_file(&v1, &v1_enc, "outer-secret", 0x00)
            .expect("build encrypted inner first volume");
        std::fs::remove_file(&v1).unwrap();

        let outer_zip = dir.join("outer.zip");
        assert!(std::process::Command::new(&seven_zip.exe)
            .args([
                "a",
                "-tzip",
                "-mx=0",
                outer_zip.to_str().unwrap(),
                "inner_mix.7z.001.enc",
                "inner_mix.7z.002",
                "inner_mix.7z.003",
            ])
            .current_dir(&work)
            .status()
            .unwrap()
            .success());

        let out_root = dir.join("out");
        std::fs::create_dir_all(&out_root).unwrap();
        let mut cfg = RunConfig::default();
        cfg.output_root = Some(out_root.clone());
        cfg.jobs = 1;
        cfg.nested = true;
        cfg.max_depth = 3;
        cfg.skip_processed = false;
        cfg.passwords = vec!["outer-secret".to_string(), "inner-secret".to_string()];
        cfg.processed_path = Some(dir.join("processed.json"));
        let engine = Engine::new(seven_zip, cfg);
        let outcome = engine
            .process_file(
                1,
                &outer_zip,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(
            outcome.status,
            Some(TaskStatus::Success),
            "reason: {:?} warnings: {:?}",
            outcome.reason,
            outcome.warnings
        );
        let leaf = out_root.join("leaf.bin");
        assert!(leaf.exists(), "missing {:?}; dest={:?}", leaf, outcome.dest);
        assert_eq!(std::fs::read(&leaf).unwrap(), payload);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn plain_volume_name_and_copy_cancellable_behave_safely() {
        assert_eq!(
            plain_volume_file_name(Path::new("/a/3374.7z.001.enc")),
            "3374.7z.001"
        );
        assert_eq!(
            plain_volume_file_name(Path::new("/a/3374.7z.001.ENC")),
            "3374.7z.001"
        );
        assert_eq!(
            plain_volume_file_name(Path::new("/a/3374.7z.002")),
            "3374.7z.002"
        );

        let dir = std::env::temp_dir().join(format!(
            "anyzip-copy-cancel-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.bin");
        let dst = dir.join("dst.bin");
        std::fs::write(&src, b"hello-mixed-split").unwrap();

        copy_file_cancellable(&src, &dst, &CancelToken::new()).unwrap();
        assert_eq!(std::fs::read(&dst).unwrap(), b"hello-mixed-split");

        let dst_cancelled = dir.join("dst-cancel.bin");
        let token = CancelToken::new();
        token.cancel();
        let err = copy_file_cancellable(&src, &dst_cancelled, &token).unwrap_err();
        assert!(matches!(err, SsefeError::Cancelled));
        assert!(!dst_cancelled.exists());

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `skip_processed` is opt-in: a default run must not record a fingerprint,
    /// otherwise a manual run could silently hide the archive from the next batch.
    #[tokio::test]
    async fn processed_store_only_records_when_skip_is_on() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping processed gating test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-processed-gate-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("hello.txt"), b"hello").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "hello.zip", "hello.txt"])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());
        let archive = dir.join("hello.zip");
        let exe = seven_zip.exe.clone();

        for (skip, expected) in [(false, 0usize), (true, 1usize)] {
            let tag = if skip { "skip" } else { "noskip" };
            let out_root = dir.join(format!("out-{tag}"));
            std::fs::create_dir_all(&out_root).unwrap();
            let mut cfg = RunConfig::default();
            cfg.output_root = Some(out_root);
            cfg.jobs = 1;
            cfg.nested = false;
            cfg.skip_processed = skip;
            cfg.processed_path = Some(dir.join(format!("{tag}.json")));
            let engine = Engine::new(SevenZip::new(exe.clone()), cfg);
            let outcome = engine
                .process_file(
                    1,
                    &archive,
                    &CancelToken::new(),
                    &PauseGate::new(),
                    &mut |_| {},
                )
                .await;
            assert_eq!(
                outcome.status,
                Some(TaskStatus::Success),
                "reason: {:?}",
                outcome.reason
            );
            assert_eq!(
                engine.processed_count(),
                expected,
                "skip_processed={skip} must record {expected} fingerprint(s)"
            );
            // Nothing is persisted until a batch explicitly saves.
            assert!(!dir.join(format!("{tag}.json")).exists());
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A .docx inside an archive is a ZIP container too. Cascading into it would
    /// scatter the document across the output, so the default keeps it intact.
    #[tokio::test]
    async fn nested_document_container_is_preserved_unless_forced() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping document-container test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-doc-container-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        std::fs::create_dir_all(src.join("word")).unwrap();
        std::fs::write(src.join("word").join("document.xml"), b"<doc/>").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "doc.docx", "word/document.xml"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "outer.zip", "doc.docx"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());
        let archive = src.join("outer.zip");
        let exe = seven_zip.exe.clone();

        for (force, tag) in [(false, "keep"), (true, "force")] {
            let out_root = dir.join(format!("out-{tag}"));
            std::fs::create_dir_all(&out_root).unwrap();
            let cfg = RunConfig {
                output_root: Some(out_root.clone()),
                jobs: 1,
                nested: true,
                skip_processed: false,
                force_documents: force,
                processed_path: Some(dir.join(format!("{tag}.json"))),
                ..Default::default()
            };
            let engine = Engine::new(SevenZip::new(exe.clone()), cfg);
            let outcome = engine
                .process_file(
                    1,
                    &archive,
                    &CancelToken::new(),
                    &PauseGate::new(),
                    &mut |_| {},
                )
                .await;
            assert_eq!(
                outcome.status,
                Some(TaskStatus::Success),
                "force={force} reason: {:?}",
                outcome.reason
            );
            // A single top-level item lands directly in the output root (smart layout).
            let dest = out_root.clone();
            if force {
                assert!(
                    dest.join("word").join("document.xml").exists(),
                    "forced expansion must expose the document content: {:?}",
                    outcome.warnings
                );
                assert!(!dest.join("doc.docx").exists());
            } else {
                assert!(
                    dest.join("doc.docx").is_file(),
                    "default must keep the document container intact"
                );
                assert!(!dest.join("word").exists());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn legacy_z01_split_archive_extracts_end_to_end() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping legacy .z01 split test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-z01-e2e-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let payload = vec![0x5Au8; 64 * 1024];
        std::fs::write(dir.join("data.bin"), &payload).unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "single.zip", "data.bin"])
            .current_dir(&dir)
            .status()
            .unwrap()
            .success());

        // Split single.zip into a real 2-volume WinZip split family:
        // demo.z01 (PK\x07\x08 + local header/data) + demo.zip (CD + EOCD).
        let raw = std::fs::read(dir.join("single.zip")).unwrap();
        let cd_pos = raw
            .windows(4)
            .rposition(|w| w == b"PK\x01\x02")
            .expect("CD header");
        let eocd_pos = raw
            .windows(4)
            .rposition(|w| w == b"PK\x05\x06")
            .expect("EOCD header");

        let mut part0 = Vec::with_capacity(4 + cd_pos);
        part0.extend_from_slice(b"PK\x07\x08");
        part0.extend_from_slice(&raw[..cd_pos]);

        let mut cd = raw[cd_pos..eocd_pos].to_vec();
        cd[34..36].copy_from_slice(&0u16.to_le_bytes()); // disk number start = 0
        cd[42..46].copy_from_slice(&4u32.to_le_bytes()); // relative offset = 4

        let mut eocd = raw[eocd_pos..].to_vec();
        eocd[4..6].copy_from_slice(&1u16.to_le_bytes()); // this disk = 1
        eocd[6..8].copy_from_slice(&1u16.to_le_bytes()); // cd start disk = 1
        eocd[8..10].copy_from_slice(&1u16.to_le_bytes()); // entries on disk = 1
        eocd[10..12].copy_from_slice(&1u16.to_le_bytes()); // total entries = 1
        eocd[12..16].copy_from_slice(&(cd.len() as u32).to_le_bytes());
        eocd[16..20].copy_from_slice(&0u32.to_le_bytes()); // cd offset = 0 inside demo.zip

        let mut part1 = Vec::with_capacity(cd.len() + eocd.len());
        part1.extend_from_slice(&cd);
        part1.extend_from_slice(&eocd);

        let demo_z01 = dir.join("demo.z01");
        let demo_zip = dir.join("demo.zip");
        std::fs::write(&demo_z01, &part0).unwrap();
        std::fs::write(&demo_zip, &part1).unwrap();
        std::fs::remove_file(dir.join("single.zip")).unwrap();
        std::fs::remove_file(dir.join("data.bin")).unwrap();

        // 1. Batch run given [demo.z01, demo.zip] collapses to 1 task and extracts cleanly.
        let out_batch = dir.join("out-batch");
        std::fs::create_dir_all(&out_batch).unwrap();
        let cfg = RunConfig {
            output_root: Some(out_batch.clone()),
            jobs: 1,
            nested: false,
            skip_processed: false,
            processed_path: Some(dir.join("processed.json")),
            ..Default::default()
        };
        let engine = std::sync::Arc::new(Engine::new(SevenZip::new(seven_zip.exe.clone()), cfg));
        let summary = crate::queue::run_batch(
            engine,
            vec![demo_z01.clone(), demo_zip.clone()],
            CancelToken::new(),
            std::sync::Arc::new(PauseGate::new()),
            std::sync::Arc::new(|_| {}),
        )
        .await;
        assert_eq!(summary.total, 1, "expected 1 grouped task: {summary:?}");
        assert_eq!(summary.success, 1, "expected batch success: {summary:?}");
        assert_eq!(std::fs::read(out_batch.join("data.bin")).unwrap(), payload);

        // 2. Starting directly from demo.z01 while demo.zip sits alongside also succeeds.
        let out_cont = dir.join("out-cont");
        std::fs::create_dir_all(&out_cont).unwrap();
        let cfg2 = RunConfig {
            output_root: Some(out_cont.clone()),
            jobs: 1,
            nested: false,
            skip_processed: false,
            processed_path: Some(dir.join("processed2.json")),
            ..Default::default()
        };
        let engine2 = Engine::new(seven_zip, cfg2);
        let outcome = engine2
            .process_file(
                1,
                &demo_z01,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(
            outcome.status,
            Some(TaskStatus::Success),
            "reason: {:?} warnings: {:?}",
            outcome.reason,
            outcome.warnings
        );
        assert_eq!(outcome.related_paths.len(), 2);
        assert_eq!(std::fs::read(out_cont.join("data.bin")).unwrap(), payload);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn conflict_skip_distinguishes_all_skipped_and_partial_success() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping conflict skip test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-conflict-skip-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        let out = dir.join("out");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(out.join("pair")).unwrap();
        std::fs::write(src.join("a.txt"), b"NEW_A").unwrap();
        std::fs::write(src.join("b.txt"), b"NEW_B").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "pair.zip", "a.txt", "b.txt"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());
        let archive = src.join("pair.zip");

        // Pre-populate only a.txt -> PartialSuccess (1 written, 1 skipped).
        std::fs::write(out.join("pair").join("a.txt"), b"OLD_A").unwrap();
        let cfg = RunConfig {
            output_root: Some(out.clone()),
            conflict: ConflictPolicy::Skip,
            layout: LayoutPolicy::Smart,
            jobs: 1,
            nested: false,
            skip_processed: true,
            processed_path: Some(dir.join("processed.json")),
            ..Default::default()
        };
        let engine = Engine::new(SevenZip::new(seven_zip.exe.clone()), cfg.clone());
        let partial = engine
            .process_file(
                1,
                &archive,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(partial.status, Some(TaskStatus::PartialSuccess));
        assert_eq!(partial.files, 1);
        assert_eq!(partial.skipped_files, 1);
        assert!(partial.integrity_issues);
        assert_eq!(engine.processed_count(), 0, "partial success must not record processed");
        assert_eq!(std::fs::read(out.join("pair").join("a.txt")).unwrap(), b"OLD_A");
        assert_eq!(std::fs::read(out.join("pair").join("b.txt")).unwrap(), b"NEW_B");

        // Both files now exist -> Skipped (0 written, 2 skipped).
        let skipped = engine
            .process_file(
                2,
                &archive,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(skipped.status, Some(TaskStatus::Skipped));
        assert_eq!(skipped.files, 0);
        assert_eq!(skipped.skipped_files, 2);
        assert_eq!(engine.processed_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn overwrite_type_conflict_e2e_preserves_dir_and_skips_processed() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping overwrite type conflict e2e");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-type-e2e-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        let out = dir.join("out");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(out.join("mix").join("clash")).unwrap();
        std::fs::write(out.join("mix").join("clash").join("precious.txt"), b"KEEP_ME").unwrap();
        std::fs::write(src.join("clash"), b"FILE_PAYLOAD").unwrap();
        std::fs::write(src.join("ok.txt"), b"OK").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "mix.zip", "clash", "ok.txt"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());

        let cfg = RunConfig {
            output_root: Some(out.clone()),
            conflict: ConflictPolicy::Overwrite,
            layout: LayoutPolicy::Smart,
            jobs: 1,
            nested: false,
            skip_processed: true,
            processed_path: Some(dir.join("processed.json")),
            ..Default::default()
        };
        let engine = Engine::new(seven_zip, cfg);
        let outcome = engine
            .process_file(
                1,
                &src.join("mix.zip"),
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(outcome.status, Some(TaskStatus::PartialSuccess));
        assert_eq!(outcome.files, 1);
        assert_eq!(outcome.skipped_files, 1);
        assert!(outcome.integrity_issues);
        assert_eq!(engine.processed_count(), 0);
        assert_eq!(
            std::fs::read(out.join("mix").join("clash").join("precious.txt")).unwrap(),
            b"KEEP_ME"
        );
        assert_eq!(std::fs::read(out.join("mix").join("ok.txt")).unwrap(), b"OK");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nested_cascade_updates_detection_and_outputs_and_renames() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping nested outputs test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-nested-out-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        let out = dir.join("out");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(src.join("final.txt"), b"FINAL").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "inner.zip", "final.txt"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "outer.zip", "inner.zip"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());

        let cfg = RunConfig {
            output_root: Some(out.clone()),
            conflict: ConflictPolicy::Rename,
            layout: LayoutPolicy::Smart,
            jobs: 1,
            nested: true,
            skip_processed: false,
            processed_path: Some(dir.join("processed.json")),
            ..Default::default()
        };
        let engine = Engine::new(seven_zip, cfg);
        let first = engine
            .process_file(
                1,
                &src.join("outer.zip"),
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(first.status, Some(TaskStatus::Success));
        assert_eq!(
            first.detection.as_ref().unwrap().top_level,
            vec!["final.txt".to_string()],
            "nested cascade must not leave inner.zip in detection.top_level"
        );
        assert_eq!(first.outputs, vec![out.join("final.txt")]);

        let second = engine
            .process_file(
                2,
                &src.join("outer.zip"),
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(second.status, Some(TaskStatus::Success));
        assert_eq!(second.renamed_items, 1);
        assert_eq!(second.outputs, vec![out.join("final (1).txt")]);
        assert!(out.join("final (1).txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nested_missing_password_marks_partial_success_and_skips_processed() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping nested missing pw test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-nested-pw-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        let out = dir.join("out");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(src.join("secret.txt"), b"TOP_SECRET").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args([
                "a",
                "-t7z",
                "-mx=0",
                "-pinner-pw",
                "-mhe=on",
                "locked.7z",
                "secret.txt",
            ])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "outer.zip", "locked.7z"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());

        let cfg = RunConfig {
            output_root: Some(out.clone()),
            jobs: 1,
            nested: true,
            skip_processed: true,
            processed_path: Some(dir.join("processed.json")),
            ..Default::default()
        };
        let engine = Engine::new(seven_zip, cfg);
        let outcome = engine
            .process_file(
                1,
                &src.join("outer.zip"),
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(outcome.status, Some(TaskStatus::PartialSuccess));
        assert!(outcome.integrity_issues);
        assert_eq!(outcome.outputs, vec![out.join("locked.7z")]);
        assert!(out.join("locked.7z").exists());
        assert!(!out.join("secret.txt").exists());
        assert_eq!(engine.processed_count(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn processed_store_reextracts_on_deleted_output_or_changed_dir() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping processed validation e2e");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-processed-re-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        let out_a = dir.join("out-a");
        let out_b = dir.join("out-b");
        let processed = dir.join("processed.json");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::create_dir_all(&out_a).unwrap();
        std::fs::create_dir_all(&out_b).unwrap();
        std::fs::write(src.join("doc.txt"), b"DOC").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", "doc.zip", "doc.txt"])
            .current_dir(&src)
            .status()
            .unwrap()
            .success());
        let archive = src.join("doc.zip");

        let make_cfg = |out: &PathBuf| RunConfig {
            output_root: Some(out.clone()),
            jobs: 1,
            nested: false,
            skip_processed: true,
            processed_path: Some(processed.clone()),
            ..Default::default()
        };

        // 1. Initial complete run records processed.json.
        let engine1 = std::sync::Arc::new(Engine::new(
            SevenZip::new(seven_zip.exe.clone()),
            make_cfg(&out_a),
        ));
        let s1 = crate::queue::run_batch(
            engine1,
            vec![archive.clone()],
            CancelToken::new(),
            std::sync::Arc::new(PauseGate::new()),
            std::sync::Arc::new(|_| {}),
        )
        .await;
        assert_eq!(s1.success, 1);
        assert!(processed.exists());
        let mtime_before = std::fs::metadata(&processed).unwrap().modified().unwrap();

        // 2. Repeating in same output dir skips and does not rewrite processed.json.
        std::thread::sleep(std::time::Duration::from_millis(50));
        let engine2 = std::sync::Arc::new(Engine::new(
            SevenZip::new(seven_zip.exe.clone()),
            make_cfg(&out_a),
        ));
        let s2 = crate::queue::run_batch(
            engine2,
            vec![archive.clone()],
            CancelToken::new(),
            std::sync::Arc::new(PauseGate::new()),
            std::sync::Arc::new(|_| {}),
        )
        .await;
        assert_eq!(s2.skipped, 1);
        let mtime_after = std::fs::metadata(&processed).unwrap().modified().unwrap();
        assert_eq!(mtime_before, mtime_after, "clean skip must not rewrite processed.json");

        // 3. Deleting landed output allows re-extraction.
        std::fs::remove_file(out_a.join("doc.txt")).unwrap();
        let engine3 = std::sync::Arc::new(Engine::new(
            SevenZip::new(seven_zip.exe.clone()),
            make_cfg(&out_a),
        ));
        let s3 = crate::queue::run_batch(
            engine3,
            vec![archive.clone()],
            CancelToken::new(),
            std::sync::Arc::new(PauseGate::new()),
            std::sync::Arc::new(|_| {}),
        )
        .await;
        assert_eq!(s3.success, 1);
        assert!(out_a.join("doc.txt").exists());

        // 4. Changing output_root allows re-extraction.
        let engine4 = std::sync::Arc::new(Engine::new(seven_zip, make_cfg(&out_b)));
        let s4 = crate::queue::run_batch(
            engine4,
            vec![archive],
            CancelToken::new(),
            std::sync::Arc::new(PauseGate::new()),
            std::sync::Arc::new(|_| {}),
        )
        .await;
        assert_eq!(s4.success, 1);
        assert!(out_b.join("doc.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn parallel_batch_same_target_has_no_conflict_loss() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping parallel same-target test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-par-land-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let mut archives = Vec::new();
        for i in 0..4 {
            let sub = dir.join(format!("s-{i}"));
            std::fs::create_dir_all(&sub).unwrap();
            let payload = format!("archive-{i}-data");
            std::fs::write(sub.join("same.txt"), payload.as_bytes()).unwrap();
            let z = dir.join(format!("a-{i}.zip"));
            assert!(std::process::Command::new(&seven_zip.exe)
                .args(["a", "-tzip", "-mx=0", z.to_str().unwrap(), "same.txt"])
                .current_dir(&sub)
                .status()
                .unwrap()
                .success());
            archives.push(z);
        }

        let cfg = RunConfig {
            output_root: Some(out.clone()),
            conflict: ConflictPolicy::Rename,
            layout: LayoutPolicy::Smart,
            jobs: 4,
            nested: false,
            skip_processed: false,
            processed_path: Some(dir.join("processed.json")),
            ..Default::default()
        };
        let engine = std::sync::Arc::new(Engine::new(seven_zip, cfg));
        let captured = std::sync::Arc::new(Mutex::new(Vec::<TaskOutcome>::new()));
        let cap_clone = captured.clone();
        let summary = crate::queue::run_batch(
            engine,
            archives,
            CancelToken::new(),
            std::sync::Arc::new(PauseGate::new()),
            std::sync::Arc::new(move |ev| {
                if let TaskEvent::TaskFinished { outcome, .. } = ev {
                    cap_clone.lock().unwrap().push(outcome);
                }
            }),
        )
        .await;
        assert_eq!(summary.success, 4, "{summary:?}");
        let mut contents: Vec<String> = captured
            .lock()
            .unwrap()
            .iter()
            .map(|o| {
                assert_eq!(o.outputs.len(), 1, "expected 1 landed output: {:?}", o.outputs);
                std::fs::read_to_string(&o.outputs[0]).unwrap()
            })
            .collect();
        contents.sort();
        assert_eq!(
            contents,
            vec!["archive-0-data", "archive-1-data", "archive-2-data", "archive-3-data"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn nested_inner_password_preserves_intermediate_and_resumes_cleanly() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping nested resume test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-nested-resume-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let work = dir.join("work");
        let out = dir.join("out");
        std::fs::create_dir_all(&work).unwrap();
        std::fs::create_dir_all(&out).unwrap();

        // Build password-protected inner 7z with header encryption.
        std::fs::write(work.join("secret.txt"), b"INNER_PAYLOAD").unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args([
                "a",
                "-t7z",
                "-pinnerpw",
                "-mhe=on",
                "inner.7z",
                "secret.txt",
            ])
            .current_dir(&work)
            .status()
            .unwrap()
            .success());
        let outer = dir.join("outer.zip");
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", outer.to_str().unwrap(), "inner.7z"])
            .current_dir(&work)
            .status()
            .unwrap()
            .success());

        let cfg = RunConfig {
            output_root: Some(out.clone()),
            nested: true,
            max_depth: 5,
            skip_processed: false,
            processed_path: Some(dir.join("processed.json")),
            ..Default::default()
        };
        let engine = Engine::new(SevenZip::new(seven_zip.exe.clone()), cfg.clone());
        let first = engine
            .process_file(
                1,
                &outer,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(first.status, Some(TaskStatus::PartialSuccess), "{first:?}");
        let pending = first
            .nested_pending
            .as_ref()
            .expect("expected nested_pending metadata");
        assert_eq!(pending.cause, "needs_password", "{pending:?}");
        assert!(pending.resume_entry.is_file(), "intermediate inner archive must be preserved");

        // Remove outer archive to prove resume never re-extracts outer layer.
        std::fs::remove_file(&outer).unwrap();

        let mut resume_cfg = cfg;
        resume_cfg.passwords = vec!["innerpw".into()];
        let resume_engine = Engine::new(seven_zip, resume_cfg);
        let resumed = resume_engine
            .resume_nested(
                2,
                pending,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(resumed.status, Some(TaskStatus::Success), "{resumed:?}");
        assert_eq!(resumed.nested_pending, None);
        let extracted = pending.dest_dir.join("secret.txt");
        assert!(extracted.is_file(), "expected secret.txt at {extracted:?}, outputs={:?}", resumed.outputs);
        assert_eq!(std::fs::read(&extracted).unwrap(), b"INNER_PAYLOAD");
        assert!(
            !pending.resume_entry.exists(),
            "intermediate inner archive must be removed after clean resume"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn resume_nested_missing_intermediate_returns_clear_failure() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-nested-miss-{}",
            uuid::Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("gone.7z");
        let engine = Engine::new(
            SevenZip::new(PathBuf::from("/nonexistent-7zz")),
            RunConfig::default(),
        );
        let outcome = engine
            .resume_nested_task(
                1,
                &missing,
                std::slice::from_ref(&missing),
                &dir,
                1,
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(outcome.status, Some(TaskStatus::Failed));
        let reason = outcome.reason.unwrap_or_default();
        assert!(
            reason.contains("不存在") || reason.contains("失效") || reason.contains("未找到可信"),
            "reason: {reason}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f01_inner_split_missing_first_middle_last_and_fill_resume() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping F01 test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-f01-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let vol_dir = dir.join("vol");
        std::fs::create_dir_all(&vol_dir).unwrap();
        let payload: Vec<u8> = b"QA-".iter().copied().cycle().take(135_000).collect();
        std::fs::write(vol_dir.join("payload.bin"), &payload).unwrap();
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-t7z", "-mx=0", "-v64k", "group.7z", "payload.bin"])
            .current_dir(&vol_dir)
            .status()
            .unwrap()
            .success());
        let parts = [
            vol_dir.join("group.7z.001"),
            vol_dir.join("group.7z.002"),
            vol_dir.join("group.7z.003"),
        ];
        assert!(parts.iter().all(|p| p.is_file()), "expected 3 split volumes");

        let make_outer = |name: &str, idxs: &[usize]| -> PathBuf {
            let stage = dir.join(format!("s-{name}"));
            std::fs::create_dir_all(&stage).unwrap();
            let mut args = vec!["a".to_string(), "-tzip".to_string(), "-mx=0".to_string()];
            let outer = dir.join(format!("{name}.zip"));
            args.push(outer.to_string_lossy().to_string());
            for &i in idxs {
                let fname = parts[i].file_name().unwrap();
                std::fs::copy(&parts[i], stage.join(fname)).unwrap();
                args.push(fname.to_string_lossy().to_string());
            }
            assert!(std::process::Command::new(&seven_zip.exe)
                .args(&args)
                .current_dir(&stage)
                .status()
                .unwrap()
                .success());
            outer
        };

        for (name, idxs, expected_hint) in [
            ("missing_first", vec![1usize, 2], "group.7z.001"),
            ("missing_middle", vec![0, 2], "group.7z.002"),
            ("missing_last", vec![0, 1], "3 卷"),
        ] {
            let outer = make_outer(name, &idxs);
            let out_dir = dir.join(format!("out-{name}"));
            let proc_path = dir.join(format!("proc-{name}.json"));
            let cfg = RunConfig {
                output_root: Some(out_dir.clone()),
                nested: true,
                max_depth: 1,
                skip_processed: true,
                processed_path: Some(proc_path.clone()),
                ..Default::default()
            };
            let engine = Engine::new(SevenZip::new(seven_zip.exe.clone()), cfg);
            let res = engine
                .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            assert_eq!(res.status, Some(TaskStatus::PartialSuccess), "{name}: {res:?}");
            assert!(res.integrity_issues, "{name} must set integrity_issues");
            assert!(!proc_path.exists(), "{name} must not write processed.json");
            let pending = res.nested_pending.as_ref().expect("expected nested_pending");
            assert_eq!(pending.cause, "missing_volume", "{name}: {pending:?}");
            assert!(
                pending.missing_hint.as_deref().unwrap_or("").contains(expected_hint)
                    || pending.reason.contains(expected_hint),
                "{name}: hint={:?} reason={}",
                pending.missing_hint,
                pending.reason
            );
            // Supply the missing volume and verify resume completes byte-for-byte
            // and preserves the user-added volume while deleting task-owned parts.
            let missing_idx = [0usize, 1, 2].into_iter().find(|i| !idxs.contains(i)).unwrap();
            let added = pending.dest_dir.join(parts[missing_idx].file_name().unwrap());
            std::fs::copy(&parts[missing_idx], &added).unwrap();
            let resumed = engine
                .resume_nested(2, pending, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            assert_eq!(resumed.status, Some(TaskStatus::Success), "{name} resume: {resumed:?}");
            assert_eq!(std::fs::read(pending.dest_dir.join("payload.bin")).unwrap(), payload);
            assert!(added.exists(), "{name}: user-added volume must be preserved");
            for old in &pending.retained_files {
                assert!(!old.path.exists(), "{name}: task-owned part {:?} should be cleaned", old.path);
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f02_protects_swapped_inputs_and_enforces_original_max_depth() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping F02 test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-f02-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let work = dir.join("work");
        std::fs::create_dir_all(&work).unwrap();
        let make_zip = |name: &str, entries: &[(&str, &[u8])]| -> PathBuf {
            let st = dir.join(format!("st-{name}"));
            for (rel, data) in entries {
                let p = st.join(rel);
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(&p, data).unwrap();
            }
            let z = work.join(name);
            assert!(std::process::Command::new(&seven_zip.exe)
                .args(["a", "-tzip", "-mx=0", z.to_str().unwrap(), "."])
                .current_dir(&st)
                .status()
                .unwrap()
                .success());
            z
        };
        // 3-layer archive: outer -> part.zip -> nested.zip -> bottom.zip -> leaf.txt
        let bottom = make_zip("bottom.zip", &[("leaf.txt", b"layer 3")]);
        let nested = make_zip("nested.zip", &[("bottom.zip", &std::fs::read(&bottom).unwrap())]);
        let part = make_zip("part.zip", &[("nested.zip", &std::fs::read(&nested).unwrap())]);
        let outer = make_zip("outer.zip", &[("part.zip", &std::fs::read(&part).unwrap())]);
        let replacement = make_zip(
            "replacement.zip",
            &[("x1.txt", b"111"), ("x2.txt", b"222"), ("x3.txt", b"333")],
        );
        let replacement_bytes = std::fs::read(&replacement).unwrap();

        let cfg = RunConfig {
            output_root: Some(dir.join("out-depth")),
            nested: true,
            max_depth: 1,
            layout: LayoutPolicy::Smart,
            ..Default::default()
        };
        let engine = Engine::new(SevenZip::new(seven_zip.exe.clone()), cfg);
        let first = engine
            .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(first.status, Some(TaskStatus::PartialSuccess), "{first:?}");
        let pend = first.nested_pending.as_ref().expect("expected nested_pending");
        assert_eq!(pend.cause, "max_depth");
        assert_eq!(pend.consumed_depth, 1);
        assert_eq!(pend.max_depth, 1);

        // Unchanged input with max_depth=1 must NOT descend into leaf.txt.
        let blocked = engine
            .resume_nested(2, pend, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(blocked.status, Some(TaskStatus::PartialSuccess), "{blocked:?}");
        assert!(blocked.integrity_issues);
        assert_eq!(blocked.files, 0);
        assert!(!pend.dest_dir.join("leaf.txt").exists(), "max_depth=1 must not unpack leaf.txt");
        assert!(pend.resume_entry.is_file());

        // Swap the retained file with another ZIP -> must refuse and preserve swap verbatim.
        std::fs::write(&pend.resume_entry, &replacement_bytes).unwrap();
        let swapped = engine
            .resume_nested(3, pend, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(swapped.status, Some(TaskStatus::Failed), "{swapped:?}");
        assert_eq!(swapped.files, 0);
        assert!(swapped.outputs.is_empty());
        assert_eq!(std::fs::read(&pend.resume_entry).unwrap(), replacement_bytes);
        assert!(!pend.dest_dir.join("x1.txt").exists());

        // Same-size different-content swap must also be caught by SHA-256.
        let mut same_size = std::fs::read(&nested).unwrap();
        let last_idx = same_size.len() - 1;
        same_size[last_idx] ^= 0xFF;
        assert_eq!(same_size.len() as u64, pend.retained_files[0].size);
        std::fs::write(&pend.resume_entry, &same_size).unwrap();
        let same_sz_res = engine
            .resume_nested(4, pend, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(same_sz_res.status, Some(TaskStatus::Failed), "{same_sz_res:?}");
        assert_eq!(std::fs::read(&pend.resume_entry).unwrap(), same_size);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f03_and_f04_partial_failure_stats_and_strict_processed_entries() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping F03/F04 test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-f03-f04-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let st = dir.join("st");
        std::fs::create_dir_all(st.join("pkg")).unwrap();
        std::fs::write(st.join("pkg").join("one"), b"1").unwrap();
        std::fs::write(st.join("pkg").join("two"), b"2").unwrap();
        let z = dir.join("pkg.zip");
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", z.to_str().unwrap(), "pkg"])
            .current_dir(&st)
            .status()
            .unwrap()
            .success());

        // F04: deleting one child inside pkg/ must invalidate skip and allow re-extraction.
        let out = dir.join("out");
        let proc_path = dir.join("processed.json");
        let cfg = RunConfig {
            output_root: Some(out.clone()),
            skip_processed: true,
            processed_path: Some(proc_path.clone()),
            ..Default::default()
        };
        let engine = Engine::new(SevenZip::new(seven_zip.exe.clone()), cfg);
        let s1 = crate::queue::run_batch(
            std::sync::Arc::new(engine),
            vec![z.clone()],
            CancelToken::new(),
            std::sync::Arc::new(PauseGate::new()),
            std::sync::Arc::new(|_| {}),
        )
        .await;
        assert_eq!(s1.success, 1);
        std::fs::remove_file(out.join("pkg").join("one")).unwrap();
        let engine2 = Engine::new(
            SevenZip::new(seven_zip.exe.clone()),
            RunConfig {
                output_root: Some(out.clone()),
                skip_processed: true,
                processed_path: Some(proc_path),
                ..Default::default()
            },
        );
        let s2 = engine2
            .process_file(2, &z, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(s2.status, Some(TaskStatus::Success), "missing child must re-extract: {s2:?}");
        // Default conflict policy is Rename, so re-extraction writes a sibling `pkg (1)` folder.
        assert!(
            out.join("pkg (1)").join("one").is_file() || out.join("pkg").join("one").is_file(),
            "expected re-extracted child in {:?}",
            s2.outputs
        );

        // F03: cancelling on the second file during Ask preserves stats for the first file.
        let st2 = dir.join("st2");
        let out2 = dir.join("out2");
        std::fs::create_dir_all(&st2).unwrap();
        std::fs::create_dir_all(&out2).unwrap();
        std::fs::write(st2.join("a.txt"), b"AAAA").unwrap();
        std::fs::write(st2.join("z.txt"), b"ZZZZ").unwrap();
        std::fs::write(out2.join("z.txt"), b"OLD").unwrap();
        let z2 = dir.join("two.zip");
        assert!(std::process::Command::new(&seven_zip.exe)
            .args(["a", "-tzip", "-mx=0", z2.to_str().unwrap(), "a.txt", "z.txt"])
            .current_dir(&st2)
            .status()
            .unwrap()
            .success());
        let cancel_engine = Engine::new(
            seven_zip,
            RunConfig {
                output_root: Some(out2.clone()),
                layout: LayoutPolicy::Direct,
                conflict: ConflictPolicy::Ask,
                nested: false,
                ..Default::default()
            },
        )
        .with_conflict_handler(Some(std::sync::Arc::new(|_| crate::layout::ConflictDecision {
            action: ConflictAction::Cancel,
            apply_to_batch: false,
        })));
        let res = cancel_engine
            .process_file(3, &z2, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(res.status, Some(TaskStatus::Cancelled));
        assert_eq!(res.files, 1, "must report committed a.txt on cancel: {res:?}");
        assert_eq!(res.bytes, 4);
        assert_eq!(res.outputs.len(), 1);
        assert!(res.integrity_issues);
        assert_eq!(std::fs::read(out2.join("a.txt")).unwrap(), b"AAAA");
        assert_eq!(std::fs::read(out2.join("z.txt")).unwrap(), b"OLD");
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn make_three_vol_nested_zip(sz_exe: &Path, dir: &Path) -> (PathBuf, PathBuf, Vec<u8>) {
        let src_dir = dir.join("src");
        let vol_dir = dir.join("vol");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&vol_dir).unwrap();
        let payload: Vec<u8> = (0..135_000usize).map(|i| ((i * 37 + 13) % 251) as u8).collect();
        std::fs::write(src_dir.join("payload.bin"), &payload).unwrap();
        assert!(std::process::Command::new(sz_exe)
            .args([
                "a",
                "-t7z",
                "-mx=0",
                "-v50000b",
                vol_dir.join("group.7z").to_str().unwrap(),
                "payload.bin",
            ])
            .current_dir(&src_dir)
            .status()
            .unwrap()
            .success());
        assert!(vol_dir.join("group.7z.001").is_file());
        assert!(vol_dir.join("group.7z.002").is_file());
        assert!(vol_dir.join("group.7z.003").is_file());
        let outer = dir.join("missing_last.zip");
        assert!(std::process::Command::new(sz_exe)
            .args([
                "a",
                "-tzip",
                "-mx=0",
                outer.to_str().unwrap(),
                "group.7z.001",
                "group.7z.002",
            ])
            .current_dir(&vol_dir)
            .status()
            .unwrap()
            .success());
        (outer, vol_dir, payload)
    }

    #[tokio::test]
    async fn r01_handle_identity_protects_same_byte_swaps_locks_and_user_volumes() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            return;
        };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("anyzip-r01-{}-{stamp}", std::process::id()));
        let (outer, vol_dir, payload) = make_three_vol_nested_zip(&seven_zip.exe, &root);

        let make_cfg = |out: &Path, conflict: ConflictPolicy| RunConfig {
            output_root: Some(out.to_path_buf()),
            max_depth: 2,
            layout: LayoutPolicy::Smart,
            conflict,
            nested: true,
            ..Default::default()
        };

        // 1. Untouched control: original .001/.002 deleted, user-added .003 retained, payload matches.
        {
            let out = root.join("untouched");
            let engine = Engine::new(
                SevenZip::new(seven_zip.exe.clone()),
                make_cfg(&out, ConflictPolicy::Rename),
            );
            let initial = engine
                .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            let pending = initial.nested_pending.expect("nested_pending expected");
            assert_eq!(pending.retained_files.len(), 2);
            assert!(pending
                .retained_files
                .iter()
                .all(|r| r.volume_id.is_some() && r.file_id.is_some()));
            let fill = pending.dest_dir.join("group.7z.003");
            std::fs::copy(vol_dir.join("group.7z.003"), &fill).unwrap();
            let resumed = engine
                .resume_nested(2, &pending, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            assert_eq!(resumed.status, Some(TaskStatus::Success), "{resumed:?}");
            assert!(!pending.dest_dir.join("group.7z.001").exists());
            assert!(!pending.dest_dir.join("group.7z.002").exists());
            assert!(fill.is_file(), "user-added .003 must be preserved");
            assert!(resumed
                .outputs
                .iter()
                .any(|p| std::fs::read(p).ok().as_deref() == Some(payload.as_slice())));
            assert!(engine.lookup_pending_resume(&pending.resume_id).is_none());
        }

        // 2. Same-byte copy swap BEFORE resume: must reject with 0 writes and preserve both files.
        {
            let out = root.join("swap_before");
            let engine = Engine::new(
                SevenZip::new(seven_zip.exe.clone()),
                make_cfg(&out, ConflictPolicy::Rename),
            );
            let initial = engine
                .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            let pending = initial.nested_pending.unwrap();
            let orig = pending.dest_dir.join("group.7z.001");
            let moved = pending.dest_dir.join("moved-orig.bak");
            let fill = pending.dest_dir.join("group.7z.003");
            std::fs::copy(vol_dir.join("group.7z.003"), &fill).unwrap();
            std::fs::rename(&orig, &moved).unwrap();
            std::fs::write(&orig, std::fs::read(&moved).unwrap()).unwrap();
            let v = verify_nested_pending(&pending);
            assert!(!v.valid);
            assert_eq!(v.failure_kind, Some(NestedVerifyFailureKind::InputChanged));
            let r = engine
                .resume_nested(2, &pending, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            assert_eq!(r.status, Some(TaskStatus::Failed));
            assert_eq!(r.files, 0);
            assert!(orig.is_file() && moved.is_file() && fill.is_file());
        }

        // 3. Same-byte copy swap DURING conflict callback: output succeeds, replacement kept, warning emitted.
        {
            let out = root.join("swap_at_land");
            let e1 = Engine::new(
                SevenZip::new(seven_zip.exe.clone()),
                make_cfg(&out, ConflictPolicy::Ask),
            );
            let initial = e1
                .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            let pending = initial.nested_pending.unwrap();
            let orig = pending.dest_dir.join("group.7z.001");
            let moved = pending.dest_dir.join("moved-orig.bak");
            let fill = pending.dest_dir.join("group.7z.003");
            std::fs::copy(vol_dir.join("group.7z.003"), &fill).unwrap();
            std::fs::write(pending.dest_dir.join("payload.bin"), b"existing").unwrap();
            let orig_cb = orig.clone();
            let moved_cb = moved.clone();
            let e2 = Engine::new(
                SevenZip::new(seven_zip.exe.clone()),
                make_cfg(&out, ConflictPolicy::Ask),
            )
            .with_conflict_handler(Some(std::sync::Arc::new(move |_| {
                std::fs::rename(&orig_cb, &moved_cb).unwrap();
                std::fs::write(&orig_cb, std::fs::read(&moved_cb).unwrap()).unwrap();
                crate::layout::ConflictDecision {
                    action: ConflictAction::Rename,
                    apply_to_batch: false,
                }
            })));
            let r = e2
                .resume_nested(2, &pending, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            assert_eq!(r.status, Some(TaskStatus::Success), "{r:?}");
            assert!(r.files >= 1);
            assert!(orig.is_file(), "swapped copy must NOT be deleted");
            assert!(moved.is_file(), "moved original must remain");
            assert!(fill.is_file(), "user-added .003 must remain");
            assert!(
                r.warnings.iter().any(|w| w.contains("已被替换") || w.contains("保留未删除")),
                "expected ownership warning, got {:?}",
                r.warnings
            );
        }

        // 4. Windows exclusive lock during cleanup: output succeeds, locked file preserved, warning emitted.
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let out = root.join("locked_cleanup");
            let e1 = Engine::new(
                SevenZip::new(seven_zip.exe.clone()),
                make_cfg(&out, ConflictPolicy::Ask),
            );
            let initial = e1
                .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            let pending = initial.nested_pending.unwrap();
            let orig = pending.dest_dir.join("group.7z.001");
            let fill = pending.dest_dir.join("group.7z.003");
            std::fs::copy(vol_dir.join("group.7z.003"), &fill).unwrap();
            std::fs::write(pending.dest_dir.join("payload.bin"), b"existing").unwrap();
            let holder: std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>> =
                std::sync::Arc::new(std::sync::Mutex::new(None));
            let holder_cb = std::sync::Arc::clone(&holder);
            let orig_cb = orig.clone();
            let e2 = Engine::new(
                SevenZip::new(seven_zip.exe.clone()),
                make_cfg(&out, ConflictPolicy::Ask),
            )
            .with_conflict_handler(Some(std::sync::Arc::new(move |_| {
                let locked = std::fs::OpenOptions::new()
                    .read(true)
                    .share_mode(0)
                    .open(&orig_cb)
                    .unwrap();
                *holder_cb.lock().unwrap() = Some(locked);
                crate::layout::ConflictDecision {
                    action: ConflictAction::Rename,
                    apply_to_batch: false,
                }
            })));
            let r = e2
                .resume_nested(2, &pending, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            drop(holder);
            assert_eq!(r.status, Some(TaskStatus::Success), "{r:?}");
            assert!(orig.is_file(), "locked file must remain");
            assert!(fill.is_file());
            assert!(
                r.warnings.iter().any(|w| w.contains("清理失败") || w.contains("保留未删除")),
                "expected lock cleanup warning, got {:?}",
                r.warnings
            );
        }

        // 5. Legacy record missing OS object IDs must be rejected by verify and refused by delete.
        {
            let target = root.join("legacy-file.bin");
            std::fs::write(&target, b"hello").unwrap();
            let id = inspect_file_identity(&target).unwrap();
            let out_del = delete_verified_file(&target, id.size, &id.sha256, None, None);
            assert_eq!(out_del, DeleteVerifiedOutcome::UnverifiableIdentity);
            assert!(target.is_file());
            let bad_pending = NestedPending {
                resume_id: "legacy-id".into(),
                origin_path: outer.clone(),
                depth: 2,
                consumed_depth: 1,
                max_depth: 2,
                layout: LayoutPolicy::Smart,
                conflict: ConflictPolicy::Rename,
                output_root: Some(root.clone()),
                inner_paths: vec![target.clone()],
                retained_files: vec![RetainedFileRecord {
                    path: target.clone(),
                    size: id.size,
                    sha256: id.sha256,
                    mtime_ms: id.mtime_ms,
                    volume_id: None,
                    file_id: None,
                }],
                is_split: false,
                expected_first_name: None,
                resume_entry: target.clone(),
                dest_dir: root.clone(),
                reason: "legacy".into(),
                cause: "needs_password".into(),
                missing_hint: None,
            };
            let v = verify_nested_pending(&bad_pending);
            assert!(!v.valid);
            assert_eq!(
                v.failure_kind,
                Some(NestedVerifyFailureKind::UnverifiableIdentity)
            );
        }

        // 6. Replaced by directory must never fall into recursive delete.
        {
            let dtarget = root.join("dir-at-file");
            std::fs::create_dir_all(dtarget.join("nested")).unwrap();
            std::fs::write(dtarget.join("nested/keep.txt"), b"keep").unwrap();
            let out_del = delete_verified_file(&dtarget, 1, "00", Some(1), Some(2));
            assert_ne!(out_del, DeleteVerifiedOutcome::Deleted);
            assert!(dtarget.join("nested/keep.txt").is_file());
        }

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn r02_pending_resume_retains_over_256_entries_and_guards_single_flight() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            return;
        };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("anyzip-r02-{}-{stamp}", std::process::id()));
        let (outer, vol_dir, payload) = make_three_vol_nested_zip(&seven_zip.exe, &root);

        let engine = Engine::new(
            SevenZip::new(seven_zip.exe.clone()),
            RunConfig {
                output_root: Some(root.join("out")),
                max_depth: 2,
                layout: LayoutPolicy::Smart,
                conflict: ConflictPolicy::Rename,
                nested: true,
                ..Default::default()
            },
        );
        let base_pending = engine
            .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await
            .nested_pending
            .unwrap();
        engine.remove_pending_resume(&base_pending.resume_id);

        let mut ids = Vec::new();
        for i in 0..257usize {
            let mut p = base_pending.clone();
            p.resume_id = format!("live-{i}");
            engine.record_pending_resume(&p);
            ids.push(p.resume_id);
        }
        assert_eq!(engine.pending_resume_count(), 257);
        for id in &ids {
            assert!(engine.lookup_pending_resume(id).is_some(), "missing {id}");
        }

        // Single-flight rejects duplicate execution of an active resume_id.
        engine
            .in_flight_resumes
            .lock()
            .unwrap()
            .insert(ids[0].clone());
        let dup = engine
            .resume_nested(
                99,
                &engine.lookup_pending_resume(&ids[0]).unwrap(),
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(dup.status, Some(TaskStatus::Failed));
        assert_eq!(dup.files, 0);
        assert!(engine.lookup_pending_resume(&ids[0]).is_some());
        engine.in_flight_resumes.lock().unwrap().remove(&ids[0]);

        // Cancel keeps the record alive.
        let cancelled_tok = CancelToken::new();
        cancelled_tok.cancel();
        let c = engine
            .resume_nested(
                100,
                &engine.lookup_pending_resume(&ids[0]).unwrap(),
                &cancelled_tok,
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(c.status, Some(TaskStatus::Cancelled));
        assert!(engine.lookup_pending_resume(&ids[0]).is_some());

        // Real completion removes ONLY the finished ID, leaving the other 256 intact.
        let fill = base_pending.dest_dir.join("group.7z.003");
        std::fs::copy(vol_dir.join("group.7z.003"), &fill).unwrap();
        let done = engine
            .resume_nested(
                101,
                &engine.lookup_pending_resume(&ids[0]).unwrap(),
                &CancelToken::new(),
                &PauseGate::new(),
                &mut |_| {},
            )
            .await;
        assert_eq!(done.status, Some(TaskStatus::Success), "{done:?}");
        assert!(done
            .outputs
            .iter()
            .any(|p| std::fs::read(p).ok().as_deref() == Some(payload.as_slice())));
        assert!(engine.lookup_pending_resume(&ids[0]).is_none());
        assert_eq!(engine.pending_resume_count(), 256);

        engine.clear_pending_resumes();
        assert_eq!(engine.pending_resume_count(), 0);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn r04_premature_resume_keeps_pending_until_volume_filled() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            return;
        };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("anyzip-r04-{}-{stamp}", std::process::id()));
        let (_, vol_dir, payload) = make_three_vol_nested_zip(&seven_zip.exe, &root);
        let outer = root.join("missing_first.zip");
        assert!(std::process::Command::new(&seven_zip.exe)
            .args([
                "a",
                "-tzip",
                "-mx=0",
                outer.to_str().unwrap(),
                "group.7z.002",
                "group.7z.003",
            ])
            .current_dir(&vol_dir)
            .status()
            .unwrap()
            .success());

        let engine = Engine::new(
            SevenZip::new(seven_zip.exe.clone()),
            RunConfig {
                output_root: Some(root.join("out")),
                max_depth: 2,
                layout: LayoutPolicy::Smart,
                conflict: ConflictPolicy::Skip,
                nested: true,
                ..Default::default()
            },
        );
        let initial = engine
            .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        let orig_pending = initial.nested_pending.expect("expected pending");
        let orig_id = orig_pending.resume_id.clone();

        // Three premature resumes before filling .001 must NOT drop the record or write files.
        let mut cur = orig_pending.clone();
        for _ in 0..3 {
            let premature = engine
                .resume_nested(2, &cur, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            assert_eq!(premature.status, Some(TaskStatus::PartialSuccess));
            assert_eq!(premature.files, 0);
            let kept = premature
                .nested_pending
                .expect("must keep nested_pending on missing volume");
            assert_eq!(kept.resume_id, orig_id);
            assert!(engine.lookup_pending_resume(&orig_id).is_some());
            cur = kept;
        }

        // Fill .001 -> single resume extracts exact payload from volume 1 and keeps .001.
        let fill = cur.dest_dir.join("group.7z.001");
        std::fs::copy(vol_dir.join("group.7z.001"), &fill).unwrap();
        let done = engine
            .resume_nested(3, &cur, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(done.status, Some(TaskStatus::Success), "{done:?}");
        assert_eq!(done.path, outer);
        assert!(done
            .outputs
            .iter()
            .any(|p| std::fs::read(p).ok().as_deref() == Some(payload.as_slice())));
        assert!(fill.is_file(), "user-added .001 must be retained");
        assert!(!cur.dest_dir.join("group.7z.002").exists());
        assert!(!cur.dest_dir.join("group.7z.003").exists());
        assert!(engine.lookup_pending_resume(&orig_id).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn r01_early_swap_during_second_volume_conflict_protects_user_copy() {
        let Ok(seven_zip) = SevenZip::locate(None) else {
            return;
        };
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("anyzip-r01-early-{}-{stamp}", std::process::id()));
        let (outer, vol_dir, payload) = make_three_vol_nested_zip(&seven_zip.exe, &root);
        let vol2_bytes = std::fs::read(vol_dir.join("group.7z.002")).unwrap();
        let vol3_bytes = std::fs::read(vol_dir.join("group.7z.003")).unwrap();

        for (mode, action) in [
            ("control", ConflictAction::Overwrite),
            ("skip-old", ConflictAction::Skip),
            ("same-copy", ConflictAction::Overwrite),
            ("same-copy", ConflictAction::Skip),
            ("moved", ConflictAction::Overwrite),
            ("moved", ConflictAction::Skip),
            ("different", ConflictAction::Overwrite),
            ("different", ConflictAction::Skip),
        ] {
            let tag = format!("{mode}-{}", if action == ConflictAction::Skip { "skip" } else { "ovw" });
            let out = root.join(&tag);
            let folder = out.join("missing_last");
            std::fs::create_dir_all(&folder).unwrap();
            let v1 = folder.join("group.7z.001");
            let v2 = folder.join("group.7z.002");
            let v3 = folder.join("group.7z.003");
            let bak = out.join("kept-original.sample");
            std::fs::write(&v2, &vol2_bytes).unwrap();
            let v2_orig_id = inspect_file_identity(&v2).unwrap();

            let v1_cb = v1.clone();
            let bak_cb = bak.clone();
            let mode_s = mode.to_string();
            let engine = Engine::new(
                SevenZip::new(seven_zip.exe.clone()),
                RunConfig {
                    output_root: Some(out.clone()),
                    max_depth: 2,
                    layout: LayoutPolicy::Smart,
                    conflict: ConflictPolicy::Ask,
                    nested: true,
                    ..Default::default()
                },
            )
            .with_conflict_handler(Some(Arc::new(move |prompt| {
                assert!(prompt.target_path.ends_with("group.7z.002"));
                assert!(v1_cb.is_file(), "vol 1 must already be committed");
                if mode_s != "control" && mode_s != "skip-old" {
                    std::fs::rename(&v1_cb, &bak_cb).unwrap();
                    if mode_s == "same-copy" {
                        std::fs::copy(&bak_cb, &v1_cb).unwrap();
                    } else if mode_s == "different" {
                        std::fs::write(&v1_cb, b"independent user content").unwrap();
                    }
                }
                crate::layout::ConflictDecision {
                    action,
                    apply_to_batch: false,
                }
            })));

            let init = engine
                .process_file(1, &outer, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            let pending = init.nested_pending.expect("pending expected");
            assert!(
                init.files >= 1 && init.bytes > 0,
                "{tag}: outer stats must remain preserved"
            );
            if mode == "moved" && bak.is_file() && !v1.exists() {
                std::fs::copy(&bak, &v1).unwrap();
            }
            std::fs::write(&v3, &vol3_bytes).unwrap();

            // Skipped old .002 must never enter retained_files.
            let retained_v2 = pending.retained_files.iter().find(|r| r.path == v2);
            if action == ConflictAction::Skip {
                assert!(retained_v2.is_none(), "{tag}: skipped old .002 must not be owned");
            } else {
                let rec = retained_v2.expect("overwritten .002 must have committed record");
                assert_ne!(
                    rec.file_id, v2_orig_id.file_id,
                    "{tag}: owned .002 must bind replacement handle, not pre-existing file"
                );
            }

            let check = verify_nested_pending(&pending);
            let res = engine
                .resume_nested(2, &pending, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
                .await;
            assert_eq!(std::fs::read(&v3).unwrap(), vol3_bytes, "{tag}: added .003 intact");
            match mode {
                "control" => {
                    assert!(check.valid, "{tag}");
                    assert_eq!(res.status, Some(TaskStatus::Success), "{tag}: {res:?}");
                    assert!(!v1.exists() && !v2.exists(), "{tag}: owned volumes cleaned");
                    assert!(res
                        .outputs
                        .iter()
                        .any(|p| std::fs::read(p).ok().as_deref() == Some(payload.as_slice())));
                }
                "skip-old" => {
                    assert!(check.valid, "{tag}");
                    assert_eq!(res.status, Some(TaskStatus::Success), "{tag}: {res:?}");
                    assert!(!v1.exists(), "{tag}: owned .001 cleaned");
                    assert!(v2.is_file(), "{tag}: skipped old .002 must remain");
                    assert!(res
                        .outputs
                        .iter()
                        .any(|p| std::fs::read(p).ok().as_deref() == Some(payload.as_slice())));
                }
                _ => {
                    assert!(!check.valid, "{tag}: swap must fail precheck");
                    assert_eq!(
                        check.failure_kind,
                        Some(NestedVerifyFailureKind::InputChanged),
                        "{tag}"
                    );
                    assert_eq!(res.status, Some(TaskStatus::Failed), "{tag}");
                    assert_eq!(res.files, 0, "{tag}: swap must perform zero writes");
                    assert!(v1.is_file(), "{tag}: swapped/restored .001 must NOT be deleted");
                    assert!(bak.is_file(), "{tag}: moved original .001 must remain");
                    assert!(v2.is_file(), "{tag}: .002 must remain untouched on reject");
                }
            }
        }

        // Identity-missing retained record must never be accepted or deleted.
        let unv_dir = root.join("unverifiable_entry");
        std::fs::create_dir_all(&unv_dir).unwrap();
        let unv_file = unv_dir.join("group.7z.001");
        std::fs::write(&unv_file, b"keep-me").unwrap();
        let unv_pending = NestedPending {
            resume_id: "unv-1".into(),
            origin_path: outer.clone(),
            depth: 2,
            consumed_depth: 1,
            max_depth: 2,
            layout: LayoutPolicy::Smart,
            conflict: ConflictPolicy::Skip,
            output_root: Some(unv_dir.clone()),
            inner_paths: vec![unv_file.clone()],
            retained_files: vec![RetainedFileRecord {
                path: unv_file.clone(),
                size: 7,
                sha256: "00".into(),
                mtime_ms: None,
                volume_id: None,
                file_id: None,
            }],
            is_split: false,
            expected_first_name: None,
            resume_entry: unv_file.clone(),
            dest_dir: unv_dir.clone(),
            reason: "unverifiable".into(),
            cause: "missing_volume".into(),
            missing_hint: None,
        };
        let eng_unv = Engine::new(
            SevenZip::new(seven_zip.exe.clone()),
            RunConfig {
                output_root: Some(unv_dir.clone()),
                ..Default::default()
            },
        );
        let unv_res = eng_unv
            .resume_nested(9, &unv_pending, &CancelToken::new(), &PauseGate::new(), &mut |_| {})
            .await;
        assert_eq!(unv_res.status, Some(TaskStatus::Failed));
        assert_eq!(unv_res.files, 0);
        assert!(unv_file.is_file());
        let _ = std::fs::remove_dir_all(&root);
    }
}
