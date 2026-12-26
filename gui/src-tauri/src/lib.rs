//! Tauri v2 shell for Anyzip (SSEFE v4 decryptor + archive extractor).
//!
//! The heavy lifting lives in `anyzip-core` (SSEFE v4 decryption) and
//! `anyzip-unpack-core` (detect / batch extract / layout / processed store).
//! This file only owns:
//!
//! * the single-flight batch state (running / paused / cancel token / summary),
//! * the persisted plain-text settings and the plain-text password store bridge,
//! * the two event streams the React frontend consumes:
//!   - `anyzip://event` — every `TaskEvent` (queued / stage / detected /
//!     progress / password_attempt / password_missing / finished / log),
//!     serialized exactly as the engine emits it (tag = `type`, snake_case);
//!   - `anyzip://done` — the final `Summary` of the batch.
//!
//! The password store is kept in plain text by `anyzip_core::config`
//! (0600 on unix). Passwords are never logged.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use tauri_plugin_dialog::DialogExt;

use anyzip_core::config::{
    add_password as core_add_password, clear_passwords as core_clear_passwords, config_dir,
    config_file_path, load_passwords as core_load_passwords,
    remove_password_at as core_remove_password_at,
};
use anyzip_unpack_core as unpack;
use anyzip_unpack_core::{
    build_preview_session, expand_inputs,
    history::{HistoryRecord, HistoryStore},
    layout::{ConflictAction, ConflictDecision, ConflictHandler},
    preview::{PreviewChildrenPage, PreviewSession},
    queue::{run_batch_with_index, scan_inputs_streaming, scan_inputs_streaming_with_cache},
    split::{self, SplitIndex},
    verify_nested_pending, CancelToken, Detection, Engine, LayoutPolicy, NestedPending,
    NestedVerifyFailureKind, PauseGate, ProcessedStore, Settings, SevenZip, Sink, SplitGroupInfo,
    Summary, TaskEvent, TaskOutcome, TaskStatus, LEGACY_TMP_PREFIX, TMP_PREFIX,
};

pub const EVENT_TASK: &str = "anyzip://event";
pub const EVENT_DONE: &str = "anyzip://done";
pub const EVENT_OPEN_PATHS: &str = "anyzip://open-paths";
pub const EVENT_SCAN: &str = "anyzip://scan";
pub const EVENT_PREVIEW_PROGRESS: &str = "anyzip://preview-progress";
pub const EVENT_PREVIEW_READY: &str = "anyzip://preview-ready";
pub const EVENT_PREVIEW_ERROR: &str = "anyzip://preview-error";
pub const EVENT_CONFLICT_PROMPT: &str = "anyzip://conflict-prompt";
pub const EVENT_QUICK_CONFLICT_PROMPT: &str = "anyzip://quick-conflict-prompt";
pub const EVENT_CONFLICT_CLEARED: &str = "anyzip://conflict-cleared";
pub const EVENT_HISTORY_UPDATED: &str = "anyzip://history-updated";

mod integration;
mod logger;
mod quick;
mod updater;

/// Sub-directory of the configuration directory that holds the persistent log.
const LOG_DIR_NAME: &str = "logs";
/// Persistent GUI log file name; rotated to anyzip.log.1 once it grows
/// past LOG_MAX_BYTES.
const LOG_FILE_NAME: &str = "anyzip.log";
/// Log rotation threshold (2 MiB); exactly one previous file is kept.
const LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Resolved bundled 7-Zip binary + its reported version (resolved once at
/// startup; `None` when no binary could be found at all).
#[derive(Clone, Debug)]
pub(crate) struct SevenZipInfo {
    pub(crate) exe: PathBuf,
    pub(crate) version: String,
}

struct PendingOpenInner {
    ready: bool,
    items: Vec<OpenPathsPayload>,
}

/// Atomic ready-flag + open-request queue shared by main and quick windows so
/// `deliver_*` and `take_pending*` can never drop a payload in a TOCTOU gap.
pub(crate) struct PendingOpenQueue {
    inner: Mutex<PendingOpenInner>,
}

impl PendingOpenQueue {
    pub(crate) fn new(initial: Vec<OpenPathsPayload>) -> Self {
        Self {
            inner: Mutex::new(PendingOpenInner {
                ready: false,
                items: initial,
            }),
        }
    }

    pub(crate) fn set_all(&self, items: Vec<OpenPathsPayload>) {
        lock(&self.inner).items = items;
    }

    pub(crate) fn reset_and_clear(&self) {
        let mut inner = lock(&self.inner);
        inner.ready = false;
        inner.items.clear();
    }

    pub(crate) fn snapshot_paths(&self) -> Vec<String> {
        let inner = lock(&self.inner);
        let mut paths = Vec::new();
        for req in &inner.items {
            for p in &req.paths {
                if !paths.contains(p) {
                    paths.push(p.clone());
                }
            }
        }
        paths
    }

    pub(crate) fn mark_ready_and_take(&self) -> Vec<OpenPathsPayload> {
        let mut inner = lock(&self.inner);
        inner.ready = true;
        std::mem::take(&mut inner.items)
    }

    pub(crate) fn queue_unless_ready(&self, payload: OpenPathsPayload) -> Option<OpenPathsPayload> {
        let mut inner = lock(&self.inner);
        if inner.ready {
            Some(payload)
        } else {
            inner.items.push(payload);
            None
        }
    }

    pub(crate) fn requeue(&self, payload: OpenPathsPayload) {
        lock(&self.inner).items.push(payload);
    }
}

pub struct AppState {
    /// Wall-clock anchor used only for diagnostics.
    started_at: Instant,
    sevenzip: Mutex<Option<SevenZipInfo>>,
    /// Single-flight guard for the batch worker.
    running: AtomicBool,
    /// Mirrors the engine `PauseGate` so `batch_state` can report it.
    paused: AtomicBool,
    cancel: Mutex<CancelToken>,
    gate: Arc<PauseGate>,
    summary: Mutex<Option<Summary>>,
    pub(crate) settings: Mutex<Settings>,
    /// Serializes disk saves + in-memory commits without holding `settings` across I/O.
    pub(crate) settings_io_lock: Mutex<()>,
    /// Queued path open requests + ready flag for the main window.
    pending_open: PendingOpenQueue,
    /// Independent quick-extract popup state.
    pub(crate) quick: quick::QuickState,
    scan_seq: AtomicU64,
    active_scans: Mutex<HashMap<u64, CancelToken>>,
    scan_index_cache: Mutex<Arc<SplitIndex>>,
    preview_seq: AtomicU64,
    active_previews: Mutex<HashMap<u64, CancelToken>>,
    preview_sessions: Mutex<VecDeque<(u64, Arc<PreviewSession>)>>,
    batch_seq: AtomicU64,
    main_batch_id: AtomicU64,
    quick_batch_id: AtomicU64,
    conflict_seq: AtomicU64,
    pending_conflicts: Mutex<HashMap<u64, PendingConflictEntry>>,
    pending_resumes: Mutex<HashMap<String, PendingResumeEntry>>,
    in_flight_resumes: Arc<Mutex<HashSet<String>>>,
    pub(crate) history: Mutex<HistoryStore>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ConflictWindow {
    Main,
    Quick,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ConflictClearedPayload {
    pub(crate) window: ConflictWindow,
    pub(crate) batch_id: u64,
    pub(crate) conflict_id: Option<u64>,
}

struct PendingConflictEntry {
    window: ConflictWindow,
    batch_id: u64,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
    tx: SyncSender<ConflictDecision>,
}

impl AppState {
    fn new(
        sevenzip: Option<SevenZipInfo>,
        settings: Settings,
        pending_open_requests: Vec<OpenPathsPayload>,
        quick_pending: Vec<OpenPathsPayload>,
    ) -> Self {
        let quick = quick::QuickState::new(&settings);
        quick.pending_open.set_all(quick_pending);
        let history = HistoryStore::load(HistoryStore::default_path());
        Self {
            started_at: Instant::now(),
            sevenzip: Mutex::new(sevenzip),
            running: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            cancel: Mutex::new(CancelToken::new()),
            gate: Arc::new(PauseGate::new()),
            summary: Mutex::new(None),
            settings: Mutex::new(settings),
            settings_io_lock: Mutex::new(()),
            pending_open: PendingOpenQueue::new(pending_open_requests),
            quick,
            scan_seq: AtomicU64::new(1),
            active_scans: Mutex::new(HashMap::new()),
            scan_index_cache: Mutex::new(Arc::new(SplitIndex::new())),
            preview_seq: AtomicU64::new(1),
            active_previews: Mutex::new(HashMap::new()),
            preview_sessions: Mutex::new(VecDeque::new()),
            batch_seq: AtomicU64::new(1),
            main_batch_id: AtomicU64::new(0),
            quick_batch_id: AtomicU64::new(0),
            conflict_seq: AtomicU64::new(1),
            pending_conflicts: Mutex::new(HashMap::new()),
            pending_resumes: Mutex::new(HashMap::new()),
            in_flight_resumes: Arc::new(Mutex::new(HashSet::new())),
            history: Mutex::new(history),
        }
    }
}

pub(crate) fn allocate_batch_id(state: &AppState, window: ConflictWindow) -> u64 {
    let id = state.batch_seq.fetch_add(1, Ordering::SeqCst);
    match window {
        ConflictWindow::Main => state.main_batch_id.store(id, Ordering::SeqCst),
        ConflictWindow::Quick => state.quick_batch_id.store(id, Ordering::SeqCst),
    }
    id
}

fn drain_matching_conflicts(
    state: &AppState,
    mut pred: impl FnMut(&PendingConflictEntry) -> bool,
) -> Vec<(u64, PendingConflictEntry)> {
    let mut map = lock(&state.pending_conflicts);
    let keys: Vec<u64> = map
        .iter()
        .filter_map(|(k, v)| pred(v).then_some(*k))
        .collect();
    let mut drained = Vec::with_capacity(keys.len());
    for k in keys {
        if let Some(entry) = map.remove(&k) {
            drained.push((k, entry));
        }
    }
    drained
}

fn emit_cleared(app: &AppHandle, payloads: Vec<ConflictClearedPayload>) {
    for p in payloads {
        let _ = app.emit(EVENT_CONFLICT_CLEARED, &p);
    }
}

pub(crate) fn cancel_pending_conflicts_for_batch(
    app: &AppHandle,
    state: &AppState,
    window: ConflictWindow,
    batch_id: u64,
) {
    let cleared = cancel_pending_conflicts_for_batch_in_state(state, window, batch_id);
    if cleared {
        emit_cleared(
            app,
            vec![ConflictClearedPayload {
                window,
                batch_id,
                conflict_id: None,
            }],
        );
    }
}

pub(crate) fn cancel_pending_conflicts_for_batch_in_state(
    state: &AppState,
    window: ConflictWindow,
    batch_id: u64,
) -> bool {
    let drained = drain_matching_conflicts(state, |e| e.window == window && e.batch_id == batch_id);
    let had_any = !drained.is_empty();
    for (_, entry) in drained {
        let _ = entry.tx.try_send(ConflictDecision {
            action: ConflictAction::Cancel,
            apply_to_batch: false,
        });
    }
    had_any
}

pub(crate) fn cancel_pending_conflicts_for_window(
    app: &AppHandle,
    state: &AppState,
    window: ConflictWindow,
) {
    let payloads = cancel_pending_conflicts_for_window_in_state(state, window);
    emit_cleared(app, payloads);
}

pub(crate) fn cancel_pending_conflicts_for_window_in_state(
    state: &AppState,
    window: ConflictWindow,
) -> Vec<ConflictClearedPayload> {
    let drained = drain_matching_conflicts(state, |e| e.window == window);
    let mut batches = Vec::new();
    for (_, entry) in drained {
        entry.cancel.cancel();
        entry.gate.resume();
        let _ = entry.tx.try_send(ConflictDecision {
            action: ConflictAction::Cancel,
            apply_to_batch: false,
        });
        if !batches.contains(&entry.batch_id) {
            batches.push(entry.batch_id);
        }
    }
    batches
        .into_iter()
        .map(|batch_id| ConflictClearedPayload {
            window,
            batch_id,
            conflict_id: None,
        })
        .collect()
}

pub(crate) fn cancel_all_pending_conflicts(state: &AppState) {
    let drained = drain_matching_conflicts(state, |_| true);
    for (_, entry) in drained {
        entry.cancel.cancel();
        entry.gate.resume();
        let _ = entry.tx.try_send(ConflictDecision {
            action: ConflictAction::Cancel,
            apply_to_batch: false,
        });
    }
}

pub(crate) fn resolve_conflict_in_state(
    state: &AppState,
    conflict_id: u64,
    action: ConflictAction,
    apply_to_batch: bool,
) -> Vec<ConflictClearedPayload> {
    let Some(entry) = lock(&state.pending_conflicts).remove(&conflict_id) else {
        // Stale or duplicate response: strictly no-op so it can never affect new tasks.
        return Vec::new();
    };
    if action == ConflictAction::Cancel {
        entry.cancel.cancel();
        entry.gate.resume();
        match entry.window {
            ConflictWindow::Main => {
                if state.main_batch_id.load(Ordering::SeqCst) == entry.batch_id {
                    state.paused.store(false, Ordering::SeqCst);
                }
            }
            ConflictWindow::Quick => {
                if state.quick_batch_id.load(Ordering::SeqCst) == entry.batch_id {
                    state.quick.paused.store(false, Ordering::SeqCst);
                }
            }
        }
        let _ = entry.tx.try_send(ConflictDecision {
            action: ConflictAction::Cancel,
            apply_to_batch: false,
        });
        let _ = cancel_pending_conflicts_for_batch_in_state(state, entry.window, entry.batch_id);
        return vec![ConflictClearedPayload {
            window: entry.window,
            batch_id: entry.batch_id,
            conflict_id: Some(conflict_id),
        }];
    }
    let _ = entry.tx.try_send(ConflictDecision {
        action,
        apply_to_batch,
    });
    Vec::new()
}

pub(crate) fn make_conflict_handler(
    app: AppHandle,
    event_name: &'static str,
    window: ConflictWindow,
    batch_id: u64,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
) -> ConflictHandler {
    let prompt_gate = Arc::new(Mutex::new(()));
    Arc::new(move |mut prompt| {
        let _serial = lock(&prompt_gate);
        if cancel.is_cancelled() {
            return ConflictDecision {
                action: ConflictAction::Cancel,
                apply_to_batch: false,
            };
        }
        let Some(state) = app.try_state::<AppState>() else {
            return ConflictDecision {
                action: ConflictAction::Skip,
                apply_to_batch: false,
            };
        };
        let conflict_id = state.conflict_seq.fetch_add(1, Ordering::SeqCst);
        prompt.id = conflict_id;
        let (tx, rx) = mpsc::sync_channel::<ConflictDecision>(1);
        {
            let mut map = lock(&state.pending_conflicts);
            if cancel.is_cancelled() {
                return ConflictDecision {
                    action: ConflictAction::Cancel,
                    apply_to_batch: false,
                };
            }
            map.insert(
                conflict_id,
                PendingConflictEntry {
                    window,
                    batch_id,
                    cancel: cancel.clone(),
                    gate: Arc::clone(&gate),
                    tx,
                },
            );
        }
        if let Err(err) = app.emit(event_name, &prompt) {
            lock(&state.pending_conflicts).remove(&conflict_id);
            append_log_urgent(&format!("推送冲突询问失败，已保护原文件并跳过：{err}"));
            return ConflictDecision {
                action: ConflictAction::Skip,
                apply_to_batch: false,
            };
        }
        let decision = loop {
            if cancel.is_cancelled() {
                break ConflictDecision {
                    action: ConflictAction::Cancel,
                    apply_to_batch: false,
                };
            }
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(dec) => break dec,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => {
                    break ConflictDecision {
                        action: ConflictAction::Cancel,
                        apply_to_batch: false,
                    };
                }
            }
        };
        if let Some(st) = app.try_state::<AppState>() {
            lock(&st.pending_conflicts).remove(&conflict_id);
        }
        decision
    })
}

pub(crate) struct ResumeFlightGuard {
    set: Arc<Mutex<HashSet<String>>>,
    id: String,
}

impl Drop for ResumeFlightGuard {
    fn drop(&mut self) {
        if !self.id.is_empty() {
            lock(&self.set).remove(&self.id);
        }
    }
}

#[cfg(test)]
pub(crate) fn try_acquire_resume_flight(
    state: &AppState,
    resume_id: &str,
) -> Option<ResumeFlightGuard> {
    if resume_id.is_empty() {
        return None;
    }
    let mut set = lock(&state.in_flight_resumes);
    if !set.insert(resume_id.to_string()) {
        return None;
    }
    Some(ResumeFlightGuard {
        set: Arc::clone(&state.in_flight_resumes),
        id: resume_id.to_string(),
    })
}

/// Atomically verify that `resume_id` still exists in `pending_resumes` and
/// claim its single-flight execution guard under lock order
/// `in_flight_resumes` -> `pending_resumes`.
pub(crate) fn acquire_pending_resume_for_flight(
    state: &AppState,
    resume_id: &str,
) -> Result<(NestedPending, ResumeFlightGuard), String> {
    if resume_id.is_empty() {
        return Err("未找到可信的中间文件记录或状态已过期，请从原始压缩包重新开始".into());
    }
    let mut in_flight = lock(&state.in_flight_resumes);
    let trusted = lock(&state.pending_resumes)
        .get(resume_id)
        .map(|e| e.pending.clone())
        .ok_or_else(|| {
            "未找到可信的中间文件记录或状态已过期，请从原始压缩包重新开始".to_string()
        })?;
    if !in_flight.insert(resume_id.to_string()) {
        return Err("该内层续接任务正在执行，请勿重复触发".into());
    }
    Ok((
        trusted,
        ResumeFlightGuard {
            set: Arc::clone(&state.in_flight_resumes),
            id: resume_id.to_string(),
        },
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ResumeOwner {
    Main,
    Quick { instance_id: u64 },
}

#[derive(Clone, Debug)]
pub(crate) struct PendingResumeEntry {
    pub(crate) pending: NestedPending,
    pub(crate) owner: ResumeOwner,
    #[allow(dead_code)]
    pub(crate) logical_key: String,
}

pub(crate) fn is_resume_owner_live(state: &AppState, owner: ResumeOwner) -> bool {
    match owner {
        ResumeOwner::Main => true,
        ResumeOwner::Quick { instance_id } => state.quick.is_window_live(instance_id),
    }
}

fn resume_logical_key(pending: &NestedPending) -> String {
    if !pending.origin_path.as_os_str().is_empty() {
        display_path(&pending.origin_path)
    } else {
        display_path(&pending.resume_entry)
    }
}

pub(crate) fn store_pending_resume_for_owner_in_state(
    state: &AppState,
    pending: &NestedPending,
    owner: ResumeOwner,
) -> bool {
    if pending.resume_id.is_empty() {
        return false;
    }
    if !is_resume_owner_live(state, owner) {
        return false;
    }
    let logical_key = resume_logical_key(pending);
    let _in_flight = lock(&state.in_flight_resumes);
    let mut map = lock(&state.pending_resumes);
    map.insert(
        pending.resume_id.clone(),
        PendingResumeEntry {
            pending: pending.clone(),
            owner,
            logical_key,
        },
    );
    true
}

#[cfg(test)]
pub(crate) fn store_pending_resume_in_state(state: &AppState, pending: &NestedPending) {
    let _ = store_pending_resume_for_owner_in_state(state, pending, ResumeOwner::Main);
}

pub(crate) fn store_pending_resume_for_owner(
    app: &AppHandle,
    pending: &NestedPending,
    owner: ResumeOwner,
) -> bool {
    if pending.resume_id.is_empty() {
        return false;
    }
    if let Some(state) = app.try_state::<AppState>() {
        return store_pending_resume_for_owner_in_state(&state, pending, owner);
    }
    false
}

pub(crate) fn release_pending_resumes_in_state(state: &AppState, resume_ids: &[String]) -> usize {
    let mut removed = 0usize;
    let in_flight = lock(&state.in_flight_resumes);
    let mut map = lock(&state.pending_resumes);
    for id in resume_ids {
        if !id.is_empty() && !in_flight.contains(id) && map.remove(id).is_some() {
            removed += 1;
        }
    }
    removed
}

/// Release every non-in-flight pending resume exclusively owned by `owner`.
/// Never clears entries belonging to other windows/instances and never deletes
/// any files from disk. Returns `(released, remaining)`.
pub(crate) fn release_pending_resumes_for_owner_in_state(
    state: &AppState,
    owner: ResumeOwner,
) -> (usize, usize) {
    let in_flight = lock(&state.in_flight_resumes);
    let mut map = lock(&state.pending_resumes);
    let before = map.len();
    map.retain(|id, entry| entry.owner != owner || in_flight.contains(id));
    let after = map.len();
    (before.saturating_sub(after), after)
}

pub(crate) fn finalize_pending_resume_lifetime_in_state(
    state: &AppState,
    trusted: &NestedPending,
    outcome: &TaskOutcome,
    owner: ResumeOwner,
) {
    let owner_live = is_resume_owner_live(state, owner);
    if let Some(next_pending) = &outcome.nested_pending {
        if owner_live {
            let _ = store_pending_resume_for_owner_in_state(state, next_pending, owner);
            if !trusted.resume_id.is_empty() && next_pending.resume_id != trusted.resume_id {
                let _in_flight = lock(&state.in_flight_resumes);
                lock(&state.pending_resumes).remove(&trusted.resume_id);
            }
        } else if !trusted.resume_id.is_empty() {
            let _in_flight = lock(&state.in_flight_resumes);
            lock(&state.pending_resumes).remove(&trusted.resume_id);
        }
        return;
    }
    if outcome.status == Some(TaskStatus::Success)
        || (outcome.status == Some(TaskStatus::Failed) && !verify_nested_pending(trusted).valid)
        || !owner_live
    {
        if !trusted.resume_id.is_empty() {
            let _in_flight = lock(&state.in_flight_resumes);
            lock(&state.pending_resumes).remove(&trusted.resume_id);
        }
    }
}

pub(crate) fn finalize_pending_resume_lifetime(
    app: &AppHandle,
    trusted: &NestedPending,
    outcome: &TaskOutcome,
    owner: ResumeOwner,
) {
    if let Some(state) = app.try_state::<AppState>() {
        finalize_pending_resume_lifetime_in_state(&state, trusted, outcome, owner);
    }
}

pub(crate) fn has_actionable_warning(warnings: &[String]) -> bool {
    warnings.iter().any(|w| !w.starts_with("使用候选密码"))
}

pub(crate) fn get_pending_resume(state: &AppState, resume_id: &str) -> Option<NestedPending> {
    if resume_id.is_empty() {
        return None;
    }
    lock(&state.pending_resumes)
        .get(resume_id)
        .map(|e| e.pending.clone())
}

#[cfg(test)]
pub(crate) fn pending_resume_count(state: &AppState) -> usize {
    let _in_flight = lock(&state.in_flight_resumes);
    lock(&state.pending_resumes).len()
}

#[tauri::command]
fn release_pending_resumes(state: State<'_, AppState>, resume_ids: Vec<String>) -> usize {
    release_pending_resumes_in_state(&state, &resume_ids)
}

pub(crate) fn record_history_outcomes(app: &AppHandle, outcomes: &[TaskOutcome], window: &str) {
    if outcomes.is_empty() {
        return;
    }
    if let Some(state) = app.try_state::<AppState>() {
        let mut hist = lock(&state.history);
        for o in outcomes {
            hist.append_from_outcome(o, window);
        }
        if let Err(err) = hist.save_if_dirty() {
            append_log_line(&format!("保存历史记录失败：{err}"));
        }
        drop(hist);
        let _ = app.emit(EVENT_HISTORY_UPDATED, &());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OpenMode {
    DoubleClick,
    ContextExtract,
    Queue,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenPathsPayload {
    pub paths: Vec<String>,
    pub auto_start: bool,
    pub layout: Option<String>,
    pub source: String,
    pub mode: OpenMode,
}

pub fn should_route_to_quick(mode: OpenMode, settings: &Settings, main_visible: bool) -> bool {
    match mode {
        OpenMode::Queue => false,
        OpenMode::DoubleClick => settings.double_click_auto_extract,
        OpenMode::ContextExtract => !main_visible,
    }
}

pub fn parse_open_args(
    args: &[String],
    cwd: Option<&std::path::Path>,
    default_source: &str,
) -> Option<OpenPathsPayload> {
    let mut auto_start = false;
    let mut layout: Option<String> = None;
    let mut source = default_source.to_string();
    let mut mode = OpenMode::DoubleClick;
    let mut paths: Vec<String> = Vec::new();
    let mut only_paths = false;

    for raw in args {
        if !only_paths {
            if raw == "--" {
                only_paths = true;
                continue;
            }
            match raw.as_str() {
                "--open" => {
                    mode = OpenMode::DoubleClick;
                    continue;
                }
                "--queue" => {
                    mode = OpenMode::Queue;
                    source = "右键菜单".to_string();
                    continue;
                }
                "--extract" => {
                    mode = OpenMode::ContextExtract;
                    auto_start = true;
                    layout = Some("smart".to_string());
                    source = "右键菜单".to_string();
                    continue;
                }
                "--extract-folder" => {
                    mode = OpenMode::ContextExtract;
                    auto_start = true;
                    layout = Some("folder".to_string());
                    source = "右键菜单".to_string();
                    continue;
                }
                "--extract-direct" => {
                    mode = OpenMode::ContextExtract;
                    auto_start = true;
                    layout = Some("direct".to_string());
                    source = "右键菜单".to_string();
                    continue;
                }
                "--auto-start" => {
                    auto_start = true;
                    continue;
                }
                _ if raw.starts_with('-') => continue,
                _ => {}
            }
        }
        let candidate = PathBuf::from(raw);
        let resolved = if candidate.is_relative() {
            match cwd {
                Some(base) if !base.as_os_str().is_empty() => base.join(&candidate),
                _ => candidate,
            }
        } else {
            candidate
        };
        if resolved.exists() {
            let text = display_path(&resolved);
            if !paths.contains(&text) {
                paths.push(text);
            }
        }
    }

    if paths.is_empty() {
        None
    } else {
        Some(OpenPathsPayload {
            paths,
            auto_start,
            layout,
            source,
            mode,
        })
    }
}

pub(crate) fn focus_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn prepare_quick_payload(mut payload: OpenPathsPayload) -> OpenPathsPayload {
    if payload.mode == OpenMode::DoubleClick {
        payload.auto_start = true;
        if payload.layout.is_none() {
            payload.layout = Some("smart".to_string());
        }
        payload.source = "双击打开".to_string();
    }
    payload
}

/// Buffers file-open requests delivered before `.setup()` manages `AppState`.
///
/// On macOS cold-start "Open With" / Finder double-click, AppKit can emit
/// `RunEvent::Opened` (`aevt/odoc`) before `.setup()` calls `app.manage(...)`.
struct EarlyOpenGate {
    pending: Mutex<Option<Vec<OpenPathsPayload>>>,
}

impl EarlyOpenGate {
    fn new() -> Self {
        Self {
            pending: Mutex::new(Some(Vec::new())),
        }
    }

    fn push_or_take(&self, payload: OpenPathsPayload) -> Option<OpenPathsPayload> {
        let mut guard = lock(&self.pending);
        match guard.as_mut() {
            Some(queue) => {
                queue.push(payload);
                None
            }
            None => Some(payload),
        }
    }

    fn mark_ready_and_drain(&self) -> Vec<OpenPathsPayload> {
        let mut guard = lock(&self.pending);
        guard.take().unwrap_or_default()
    }
}

fn enqueue_or_route_open(app: &AppHandle, gate: &EarlyOpenGate, payload: OpenPathsPayload) {
    if payload.paths.is_empty() {
        return;
    }
    if let Some(ready) = gate.push_or_take(payload) {
        route_incoming_open(app, ready);
    }
}

fn route_incoming_open(app: &AppHandle, payload: OpenPathsPayload) {
    let Some(state) = app.try_state::<AppState>() else {
        append_log_line(&format!(
            "外部打开（{}）延后忽略：AppState 尚未初始化",
            payload.source
        ));
        return;
    };
    let main_visible = app
        .get_webview_window("main")
        .and_then(|win| win.is_visible().ok())
        .unwrap_or(false);
    let settings = lock(&state.settings).clone();
    if should_route_to_quick(payload.mode, &settings, main_visible) {
        let quick_payload = prepare_quick_payload(payload.clone());
        match quick::deliver_quick_open(app, quick_payload) {
            Ok(()) => return,
            Err(error) => {
                append_log_line(&format!("打开快速解压窗口失败，回退主窗口：{error}"));
            }
        }
    }
    focus_main_window(app);
    deliver_open_paths(app, payload);
}

fn deliver_open_paths(app: &AppHandle, payload: OpenPathsPayload) {
    if payload.paths.is_empty() {
        return;
    }
    let Some(state) = app.try_state::<AppState>() else {
        append_log_line(&format!(
            "外部打开（{}）延后忽略：AppState 尚未初始化",
            payload.source
        ));
        return;
    };
    append_log_line(&format!(
        "外部打开（{}）：收到 {} 个路径（auto_start={}，layout={}）",
        payload.source,
        payload.paths.len(),
        payload.auto_start,
        payload.layout.as_deref().unwrap_or("-")
    ));
    if let Some(ready_payload) = state.pending_open.queue_unless_ready(payload) {
        if let Err(error) = app.emit(EVENT_OPEN_PATHS, &ready_payload) {
            append_log_line(&format!("推送外部打开路径失败，转入待处理队列：{error}"));
            state.pending_open.requeue(ready_payload);
        }
    }
}

/// Lock without propagating poisoning: a panic in a previous batch must not
/// turn every subsequent command into a hard error.
pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Resets `running` unless disarmed once the worker actually owns the flag.
pub(crate) struct RunningGuard<'a> {
    flag: &'a AtomicBool,
    armed: bool,
}

impl<'a> RunningGuard<'a> {
    pub(crate) fn new(flag: &'a AtomicBool) -> Self {
        Self { flag, armed: true }
    }

    pub(crate) fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.flag.store(false, Ordering::SeqCst);
        }
    }
}

fn locate_sevenzip() -> Result<SevenZipInfo, String> {
    // Priority matches the CLI: explicit --sevenzip (the GUI has none) >
    // ANYZIP_7Z / UPZIP_7Z / UNPARANOIA_7Z environment override > embedded 7-Zip >
    // automatic search. SevenZip::locate(None) already honours the env vars,
    // so when one points at a real file we must not pass the embedded path:
    // an explicit path is checked before the env vars and would win.
    let env_override = ["ANYZIP_7Z", "UPZIP_7Z", "UNPARANOIA_7Z"]
        .iter()
        .any(|variable| {
            std::env::var_os(variable)
                .filter(|value| !value.is_empty())
                .map(|value| PathBuf::from(value).is_file())
                .unwrap_or(false)
        });
    let embedded = if env_override {
        None
    } else {
        // Windows single-exe builds carry 7z.exe + 7z.dll inside our own
        // binary; ensure_7z() materializes them into %LOCALAPPDATA% and returns
        // the path. On macOS it returns None and SevenZip::locate falls back to
        // the bundled Resources/binaries/mac/7zz or an installed 7-Zip.
        match anyzip_embedded_7z::ensure_7z() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("[anyzip-gui] 内嵌 7-Zip 初始化失败，回退外部 7-Zip：{error}");
                None
            }
        }
    };
    let sz = SevenZip::locate(embedded).map_err(|error| {
        format!(
            "找不到 7-Zip（{error}）。请安装 7-Zip，或设置环境变量 ANYZIP_7Z 指向 7zz/7z.exe，\
             或把二进制放到应用的 binaries/ 目录。"
        )
    })?;
    let version = sz.version();
    let canonical = std::fs::canonicalize(&sz.exe).unwrap_or(sz.exe);
    #[cfg(target_os = "windows")]
    let exe = PathBuf::from(quick::strip_verbatim_prefix(&canonical.to_string_lossy()));
    #[cfg(not(target_os = "windows"))]
    let exe = canonical;
    Ok(SevenZipInfo { version, exe })
}

pub(crate) fn display_path(path: &std::path::Path) -> String {
    path.to_string_lossy().into_owned()
}

pub(crate) fn ensure_sevenzip(state: &AppState) -> Result<SevenZipInfo, String> {
    let current = lock(&state.sevenzip).clone();
    match current {
        Some(info) => Ok(info),
        None => match locate_sevenzip() {
            Ok(info) => {
                *lock(&state.sevenzip) = Some(info.clone());
                Ok(info)
            }
            Err(error) => {
                append_log_line(&format!("无法定位 7-Zip：{error}"));
                Err(error)
            }
        },
    }
}

pub(crate) fn build_password_pool(
    one_time: Option<&str>,
    remember: bool,
) -> Result<Vec<String>, String> {
    let one_time_password = one_time.filter(|password| !password.is_empty());
    if remember {
        if let Some(password) = one_time_password {
            core_add_password(password).map_err(|error| format!("保存密码失败：{error}"))?;
        }
    }
    let mut passwords: Vec<String> = one_time_password.map(str::to_string).into_iter().collect();
    match core_load_passwords() {
        Ok(stored) => {
            for password in stored {
                if !passwords.contains(&password) {
                    passwords.push(password);
                }
            }
        }
        Err(error) => {
            eprintln!("[anyzip-gui] 读取密码库失败：{error}");
            append_log_line(&format!("读取密码库失败：{error}"));
        }
    }
    Ok(passwords)
}

// ---------------------------------------------------------------- logging

/// Directory that holds the persistent GUI log (<config dir>/logs).
fn log_dir() -> PathBuf {
    match config_dir() {
        Ok(dir) => dir.join(LOG_DIR_NAME),
        // A broken config dir must not disable logging entirely: fall back to
        // the same temporary location the processed store uses.
        Err(_) => std::env::temp_dir().join("anyzip-logs"),
    }
}

/// Full path of the current log file.
fn log_file_path() -> PathBuf {
    log_dir().join(LOG_FILE_NAME)
}

/// UTC timestamp with milliseconds, e.g. 2026-10-24T11:05:09.123Z.
///
/// Uses the civil-from-days algorithm instead of pulling in a local-time crate;
/// the log is diagnostics output, so unambiguous UTC is enough.
fn log_timestamp() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs() as i64;
    let millis = now.subsec_millis();
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Howard Hinnant's civil_from_days (days since 1970-01-01 -> Y-M-D).
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

/// Rotate/flush handled by background [`logger::AsyncFileLogger`].
pub(crate) fn append_log_line(line: &str) {
    logger::log(line);
}

pub(crate) fn append_log_urgent(line: &str) {
    logger::log_urgent(line);
}

/// Route task events by semantic priority so progress can be coalesced under
/// pressure while terminal completions, warnings, and errors are preserved.
pub(crate) fn log_task_event(event: &TaskEvent) {
    let line = describe_task_event(event);
    match event {
        TaskEvent::TaskProgress { .. } | TaskEvent::TaskStage { .. } => {
            logger::log_progress(&line);
        }
        TaskEvent::TaskQueued { .. }
        | TaskEvent::TaskDetected { .. }
        | TaskEvent::TaskPasswordAttempt { .. }
        | TaskEvent::Log { .. } => {
            logger::log_terminal(&line);
        }
        TaskEvent::TaskPasswordMissing { .. } => {
            logger::log_urgent(&line);
        }
        TaskEvent::TaskFinished { outcome, .. } => {
            let has_non_pw_warning = outcome
                .warnings
                .iter()
                .any(|w| !w.starts_with("使用候选密码"));
            match outcome.status {
                Some(TaskStatus::Success | TaskStatus::Skipped)
                    if !outcome.integrity_issues && !has_non_pw_warning =>
                {
                    logger::log_terminal(&line);
                }
                _ => {
                    logger::log_urgent(&line);
                }
            }
        }
    }
}

/// Shorten long engine text lines for the log file.
fn shorten(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max_chars).collect();
    out.push('…');
    out
}

/// Human-readable name for a task status (log only).
fn task_status_name(status: &TaskStatus) -> &'static str {
    match status {
        TaskStatus::Success => "success",
        TaskStatus::PartialSuccess => "partial_success",
        TaskStatus::Skipped => "skipped",
        TaskStatus::NeedsPassword => "needs_password",
        TaskStatus::Failed => "failed",
        TaskStatus::Cancelled => "cancelled",
    }
}

/// One log line per task event: the variant name plus its diagnostic fields.
pub(crate) fn describe_task_event(event: &TaskEvent) -> String {
    match event {
        TaskEvent::TaskQueued { id, path, size, .. } => {
            format!("queued id={id} path={} size={size}", display_path(path))
        }
        TaskEvent::TaskStage { id, stage, detail } => match detail {
            Some(detail) => format!(
                "stage id={id} stage={stage} detail={}",
                shorten(detail, 300)
            ),
            None => format!("stage id={id} stage={stage}"),
        },
        TaskEvent::TaskDetected { id, detection } => format!(
            "detected id={id} container={} format={} entries={} encrypted={} notes={}",
            detection.container,
            detection.format.as_deref().unwrap_or("-"),
            detection.total_entries,
            detection.encrypted_entries,
            detection.notes.len()
        ),
        TaskEvent::TaskProgress {
            id, percent, line, ..
        } => {
            let percent = percent
                .map(|value| value.to_string())
                .unwrap_or_else(|| "-".to_string());
            format!(
                "progress id={id} percent={percent} line={}",
                shorten(line, 400)
            )
        }
        TaskEvent::TaskPasswordAttempt {
            id,
            source,
            ok,
            tried,
        } => format!("password_attempt id={id} source={source} ok={ok} tried={tried}"),
        TaskEvent::TaskPasswordMissing { id, tried } => {
            format!("password_missing id={id} tried={tried}")
        }
        TaskEvent::TaskFinished { id, outcome } => {
            let status = outcome
                .status
                .as_ref()
                .map(task_status_name)
                .unwrap_or("none");
            format!(
                "finished id={id} status={status} path={} dest={} files={} skipped_files={} renamed={} outputs={} integrity_issues={} bytes={} elapsed_ms={} reason={} warnings={}",
                display_path(&outcome.path),
                outcome.dest.as_deref().map(display_path).unwrap_or_default(),
                outcome.files,
                outcome.skipped_files,
                outcome.renamed_items,
                outcome.outputs.len(),
                outcome.integrity_issues,
                outcome.bytes,
                outcome.elapsed_ms,
                outcome
                    .reason
                    .as_deref()
                    .map(|reason| shorten(reason, 300))
                    .unwrap_or_default(),
                outcome.warnings.len()
            )
        }
        TaskEvent::Log { line } => format!("log {}", shorten(line, 500)),
    }
}

/// Where the resolved 7-Zip binary probably came from (log only).
fn seven_zip_source(info: &SevenZipInfo) -> String {
    for variable in ["ANYZIP_7Z", "UPZIP_7Z", "UNPARANOIA_7Z"] {
        if let Some(value) = std::env::var_os(variable).filter(|value| !value.is_empty()) {
            let candidate = PathBuf::from(&value);
            let canonical = std::fs::canonicalize(&candidate).ok();
            if candidate == info.exe || canonical.as_deref() == Some(info.exe.as_path()) {
                return format!("环境变量 {variable}");
            }
        }
    }
    let normalized = info.exe.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    if normalized.contains(".app/contents/resources/binaries/")
        || normalized.contains("contents/resources/binaries/mac/7zz")
    {
        "随包内置（.app）".to_string()
    } else if normalized.contains("embedded-7z") {
        "内嵌（%LOCALAPPDATA%）".to_string()
    } else {
        "自动搜索/外部".to_string()
    }
}

// ---------------------------------------------------------------- DTOs

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AppInfo {
    version: String,
    config_dir: String,
    config_path: String,
    settings_path: String,
    seven_zip: Option<String>,
    seven_zip_version: Option<String>,
    staging_prefix: String,
    log_path: String,
    log_dir: String,
    custom_titlebar: bool,
}

/// Diagnostic snapshot used by the settings page and the bug-report flow.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Diagnostics {
    version: String,
    os: String,
    arch: String,
    config_dir: String,
    settings_path: String,
    seven_zip: String,
    seven_zip_version: String,
    log_path: String,
    log_dir: String,
    processed_path: String,
    processed_count: usize,
    /// Only the number of remembered passwords, never their values.
    password_count: usize,
    staging_prefix: String,
    settings_json: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BatchState {
    running: bool,
    paused: bool,
    summary: Option<Summary>,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StartRequest {
    pub files: Vec<String>,
    pub password: Option<String>,
    pub remember_password: bool,
    pub settings: Settings,
}

// ---------------------------------------------------------------- commands

#[tauri::command]
fn app_info(state: State<'_, AppState>) -> AppInfo {
    let (seven_zip, seven_zip_version) = {
        let current = lock(&state.sevenzip);
        match current.as_ref() {
            Some(info) => (Some(display_path(&info.exe)), Some(info.version.clone())),
            None => (None, None),
        }
    };
    AppInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        config_dir: config_dir()
            .map(|path| display_path(&path))
            .unwrap_or_default(),
        config_path: config_file_path()
            .map(|path| display_path(&path))
            .unwrap_or_default(),
        settings_path: Settings::path()
            .map(|path| display_path(&path))
            .unwrap_or_default(),
        seven_zip,
        seven_zip_version,
        staging_prefix: TMP_PREFIX.to_string(),
        log_path: display_path(&log_file_path()),
        log_dir: display_path(&log_dir()),
        custom_titlebar: cfg!(target_os = "windows"),
    }
}

#[tauri::command]
fn startup_paths(state: State<'_, AppState>) -> Vec<String> {
    state.pending_open.snapshot_paths()
}

#[tauri::command]
fn take_pending_open_paths(state: State<'_, AppState>) -> Vec<OpenPathsPayload> {
    state.pending_open.mark_ready_and_take()
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScannedEntryDto {
    path: String,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    split: Option<SplitGroupInfo>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScanBatchPayload {
    scan_id: u64,
    source: String,
    auto_start: bool,
    layout: Option<String>,
    entries: Vec<ScannedEntryDto>,
    total_found: usize,
    dirs_scanned: usize,
    done: bool,
    cancelled: bool,
}

/// Expand dropped paths (files + folders) into the queue list on a blocking
/// worker thread so IPC never stalls the UI.
#[tauri::command]
async fn expand_paths(state: State<'_, AppState>, paths: Vec<String>) -> Result<Vec<String>, String> {
    let (exclude, recursive) = {
        let settings = lock(&state.settings);
        (settings.output_root.clone(), settings.recursive)
    };
    let inputs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    let expanded = tokio::task::spawn_blocking(move || {
        expand_inputs(&inputs, recursive, exclude.as_deref())
    })
    .await
    .map_err(|e| format!("扫描线程异常：{e}"))?;
    Ok(expanded.into_iter().map(|path| display_path(&path)).collect())
}

/// Background streaming folder scan with progress batches and cancel support.
#[tauri::command]
fn start_scan_paths(
    app: AppHandle,
    state: State<'_, AppState>,
    paths: Vec<String>,
    source: String,
    auto_start: bool,
    layout: Option<String>,
) -> Result<u64, String> {
    if paths.is_empty() {
        return Err("扫描路径为空".into());
    }
    let (exclude, recursive) = {
        let settings = lock(&state.settings);
        (settings.output_root.clone(), settings.recursive)
    };
    let scan_id = state.scan_seq.fetch_add(1, Ordering::SeqCst);
    let cancel = CancelToken::new();
    lock(&state.active_scans).insert(scan_id, cancel.clone());
    let inputs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    let handle = app.clone();
    let recover = app.clone();

    let spawn_res = std::thread::Builder::new()
        .name(format!("anyzip-scan-{scan_id}"))
        .spawn(move || {
            let mut last_dirs_scanned = 0usize;
            let source_for_done = source.clone();
            let layout_for_done = layout.clone();
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (all, index, cancelled) = scan_inputs_streaming(
                    &inputs,
                    recursive,
                    exclude.as_deref(),
                    256,
                    &cancel,
                    |chunk, total_found, dirs_scanned| {
                        last_dirs_scanned = dirs_scanned;
                        let entries = chunk
                            .iter()
                            .map(|e| ScannedEntryDto {
                                path: display_path(&e.path),
                                size: e.size,
                                split: e.split.clone(),
                            })
                            .collect();
                        let _ = handle.emit(
                            EVENT_SCAN,
                            &ScanBatchPayload {
                                scan_id,
                                source: source.clone(),
                                auto_start,
                                layout: layout.clone(),
                                entries,
                                total_found,
                                dirs_scanned,
                                done: false,
                                cancelled: false,
                            },
                        );
                    },
                );
                if !cancelled && !index.is_empty() {
                    if let Some(st) = handle.try_state::<AppState>() {
                        let mut slot = lock(&st.scan_index_cache);
                        if slot.is_empty()
                            || slot.scanned_dir_count() + index.scanned_dir_count() > 512
                        {
                            *slot = Arc::new(index);
                        } else {
                            Arc::make_mut(&mut *slot).merge_from(&index);
                        }
                    }
                }
                let _ = handle.emit(
                    EVENT_SCAN,
                    &ScanBatchPayload {
                        scan_id,
                        source,
                        auto_start,
                        layout,
                        entries: Vec::new(),
                        total_found: all.len(),
                        dirs_scanned: last_dirs_scanned,
                        done: true,
                        cancelled,
                    },
                );
            }));
            if outcome.is_err() {
                append_log_urgent(&format!("扫描线程 panic：scan_id={scan_id}"));
                let _ = recover.emit(
                    EVENT_SCAN,
                    &ScanBatchPayload {
                        scan_id,
                        source: source_for_done,
                        auto_start,
                        layout: layout_for_done,
                        entries: Vec::new(),
                        total_found: 0,
                        dirs_scanned: 0,
                        done: true,
                        cancelled: true,
                    },
                );
            }
            if let Some(st) = recover.try_state::<AppState>() {
                lock(&st.active_scans).remove(&scan_id);
            }
        });
    if let Err(e) = spawn_res {
        lock(&state.active_scans).remove(&scan_id);
        return Err(format!("无法启动扫描线程：{e}"));
    }

    Ok(scan_id)
}

#[tauri::command]
fn cancel_scan(state: State<'_, AppState>, scan_id: Option<u64>) -> Result<(), String> {
    let scans = lock(&state.active_scans);
    if let Some(id) = scan_id {
        if let Some(tok) = scans.get(&id) {
            tok.cancel();
        }
    } else {
        for tok in scans.values() {
            tok.cancel();
        }
        drop(scans);
        *lock(&state.scan_index_cache) = Arc::new(SplitIndex::new());
    }
    Ok(())
}

#[tauri::command]
async fn inspect_file(state: State<'_, AppState>, path: String) -> Result<Detection, String> {
    let sz = SevenZip::new(ensure_sevenzip(&state)?.exe);
    let cancel = CancelToken::new();
    unpack::detect(&sz, std::path::Path::new(&path), &cancel)
        .await
        .map_err(|error| error.to_string())
}

#[tauri::command]
fn start_batch(
    app: AppHandle,
    state: State<'_, AppState>,
    req: StartRequest,
) -> Result<(), String> {
    if req.files.is_empty() {
        append_log_line("start_batch 失败：文件列表为空");
        return Err("文件列表为空，请先添加要处理的文件".into());
    }
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        append_log_line("start_batch 失败：已有任务正在运行");
        return Err("已有任务正在运行".into());
    }
    let guard = RunningGuard::new(&state.running);
    append_log_line(&format!(
        "start_batch：收到 {} 个路径（进程启动后 {} ms）",
        req.files.len(),
        state.started_at.elapsed().as_millis()
    ));

    // Persist the settings the frontend sent with this run. Best effort: a
    // read-only config dir must not make the batch impossible to start.
    // Serialize writes via `settings_io_lock` without holding `settings` across disk I/O.
    let mut sanitized_settings = req.settings.clone();
    sanitized_settings.sanitize();
    {
        let _io = lock(&state.settings_io_lock);
        if let Err(error) = sanitized_settings.save() {
            eprintln!("[anyzip-gui] 启动前保存设置失败：{error}");
            append_log_line(&format!("启动前保存设置失败：{error}"));
        }
        state.quick.sync_from_settings(&sanitized_settings);
        *lock(&state.settings) = sanitized_settings.clone();
    }

    let sevenzip = ensure_sevenzip(&state)?;
    append_log_line(&format!(
        "7-Zip：{}（版本 {}，来源 {}）",
        display_path(&sevenzip.exe),
        sevenzip.version,
        seven_zip_source(&sevenzip)
    ));

    // Password pool: this run's one-off password first, then the stored list
    // (de-duplicated, so the one-off entry never appears twice).
    let passwords = build_password_pool(req.password.as_deref(), req.remember_password)?;
    append_log_line(&format!(
        "密码池：{} 个候选（不记录密码内容）",
        passwords.len()
    ));

    let output_root = sanitized_settings.output_root.clone();
    let recursive = sanitized_settings.recursive;
    let inputs: Vec<PathBuf> = req.files.iter().map(PathBuf::from).collect();
    let cached_index = {
        let cache = lock(&state.scan_index_cache);
        (!cache.is_empty()).then(|| Arc::clone(&*cache))
    };
    let req_settings_json = serde_json::to_string(&sanitized_settings)
        .unwrap_or_else(|error| format!("序列化失败：{error}"));
    let initial_input_count = inputs.len();

    let cfg = sanitized_settings.to_run_config(passwords, None);
    let cancel = CancelToken::new();
    let gate = state.gate.clone();
    let batch_id = allocate_batch_id(&state, ConflictWindow::Main);
    let conflict_handler = make_conflict_handler(
        app.clone(),
        EVENT_CONFLICT_PROMPT,
        ConflictWindow::Main,
        batch_id,
        cancel.clone(),
        gate.clone(),
    );
    let engine = Arc::new(
        Engine::new(SevenZip::new(sevenzip.exe.clone()), cfg)
            .with_conflict_handler(Some(conflict_handler)),
    );
    *lock(&state.cancel) = cancel.clone();
    state.gate.resume();
    state.paused.store(false, Ordering::SeqCst);
    *lock(&state.summary) = None;

    eprintln!(
        "[anyzip-gui] 开始准备批量任务：{initial_input_count} 项输入（进程启动后 {} ms）",
        state.started_at.elapsed().as_millis()
    );

    let handle = app.clone();
    let recover = app.clone();
    std::thread::Builder::new()
        .name("anyzip-batch".into())
        .spawn(move || {
            // Outer safety net: even if the worker panics outside the run_batch
            // catch (e.g. while scanning or persisting state) the UI still
            // receives done and the single-flight flag is released.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (scanned, split_index, scan_cancelled) = scan_inputs_streaming_with_cache(
                    &inputs,
                    recursive,
                    output_root.as_deref(),
                    usize::MAX,
                    cached_index.as_deref(),
                    &cancel,
                    |_, _, _| {},
                );
                let files: Vec<PathBuf> = scanned.into_iter().map(|e| e.path).collect();
                let total = files.len();

                if scan_cancelled || cancel.is_cancelled() {
                    let st = handle.state::<AppState>();
                    st.running.store(false, Ordering::SeqCst);
                    st.paused.store(false, Ordering::SeqCst);
                    *lock(&st.scan_index_cache) = Arc::new(SplitIndex::new());
                    cancel_pending_conflicts_for_batch(&handle, &st, ConflictWindow::Main, batch_id);
                    let mut cancelled_summary = Summary::default();
                    cancelled_summary.total = total.max(1);
                    cancelled_summary.cancelled = total.max(1);
                    *lock(&st.summary) = Some(cancelled_summary.clone());
                    append_log_urgent("批量任务在扫描/建立索引阶段已取消");
                    logger::flush();
                    let _ = handle.emit(EVENT_DONE, &cancelled_summary);
                    return;
                }

                if files.is_empty() {
                    let st = handle.state::<AppState>();
                    st.running.store(false, Ordering::SeqCst);
                    st.paused.store(false, Ordering::SeqCst);
                    *lock(&st.scan_index_cache) = Arc::new(SplitIndex::new());
                    cancel_pending_conflicts_for_batch(&handle, &st, ConflictWindow::Main, batch_id);
                    let empty_summary = Summary::default();
                    *lock(&st.summary) = Some(empty_summary.clone());
                    append_log_urgent("start_batch 失败：没有找到可处理的文件");
                    let _ = handle.emit(
                        EVENT_TASK,
                        &TaskEvent::Log {
                            line: "没有找到可处理的文件".to_string(),
                        },
                    );
                    logger::flush();
                    let _ = handle.emit(EVENT_DONE, &empty_summary);
                    return;
                }

                append_log_line(&format!(
                    "开始批量：{total} 个文件（复用缓存={}，新增目录读取={}）",
                    cached_index.is_some(),
                    split_index.dir_read_count()
                ));
                append_log_line(&format!("运行设置：{req_settings_json}"));
                for path in files.iter().take(10) {
                    append_log_line(&format!("  输入：{}", display_path(path)));
                }
                if files.len() > 10 {
                    append_log_line(&format!("  ……其余 {} 个文件省略", files.len() - 10));
                }

                run_batch_thread(
                    handle,
                    engine,
                    files,
                    Arc::new(split_index),
                    cancel,
                    gate,
                    batch_id,
                    total,
                );
            }));
            if result.is_err() {
                append_log_urgent("批量任务线程 panic：已发送失败 summary 并释放运行标志");
                let state = recover.state::<AppState>();
                state.running.store(false, Ordering::SeqCst);
                state.paused.store(false, Ordering::SeqCst);
                *lock(&state.scan_index_cache) = Arc::new(SplitIndex::new());
                cancel_pending_conflicts_for_batch(
                    &recover,
                    &state,
                    ConflictWindow::Main,
                    batch_id,
                );
                let mut fallback = Summary::default();
                fallback.total = initial_input_count;
                fallback.failed = initial_input_count;
                *lock(&state.summary) = Some(fallback.clone());
                logger::flush();
                let _ = recover.emit(EVENT_DONE, &fallback);
            }
        })
        .map_err(|error| {
            append_log_line(&format!("无法启动后台线程：{error}"));
            format!("无法启动后台线程：{error}")
        })?;

    guard.disarm();
    Ok(())
}

/// Batch worker body: run the engine, persist the processed store, reset the
/// shared state and always emit `anyzip://done`.
#[allow(clippy::too_many_arguments)]
fn run_batch_thread(
    handle: AppHandle,
    engine: Arc<Engine>,
    files: Vec<PathBuf>,
    split_index: Arc<SplitIndex>,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
    batch_id: u64,
    total: usize,
) {
    let captured_outcomes: Arc<Mutex<Vec<TaskOutcome>>> = Arc::new(Mutex::new(Vec::new()));
    let sink: Sink = {
        let handle = handle.clone();
        let captured_outcomes = Arc::clone(&captured_outcomes);
        Arc::new(move |event: TaskEvent| {
            log_task_event(&event);
            if let TaskEvent::TaskFinished { outcome, .. } = &event {
                if let Some(pending) = &outcome.nested_pending {
                    let _ = store_pending_resume_for_owner(&handle, pending, ResumeOwner::Main);
                }
                lock(&captured_outcomes).push(outcome.clone());
            }
            let _ = handle.emit(EVENT_TASK, &event);
        })
    };

    let run = {
        let engine = engine.clone();
        async move { run_batch_with_index(engine, files, split_index, cancel, gate, sink).await }
    };
    // The engine only reports a cancelled task; a panic must still end the batch.
    let summary = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tauri::async_runtime::block_on(run)
    })) {
        Ok(summary) => summary,
        Err(_) => {
            append_log_urgent("批量任务异常中止（内部错误），部分文件可能未处理");
            let _ = handle.emit(
                EVENT_TASK,
                &TaskEvent::Log {
                    line: "批量任务异常中止（内部错误），部分文件可能未处理".to_string(),
                },
            );
            let mut fallback = Summary::default();
            fallback.total = total;
            fallback.failed = total;
            fallback
        }
    };

    let state = handle.state::<AppState>();
    state.running.store(false, Ordering::SeqCst);
    state.paused.store(false, Ordering::SeqCst);
    *lock(&state.scan_index_cache) = Arc::new(SplitIndex::new());
    cancel_pending_conflicts_for_batch(&handle, &state, ConflictWindow::Main, batch_id);
    *lock(&state.summary) = Some(summary.clone());
    let finished_list = std::mem::take(&mut *lock(&captured_outcomes));
    record_history_outcomes(&handle, &finished_list, "main");
    append_log_urgent(&format!(
        "批次结束：total={} success={} partial_success={} skipped={} needs_password={} failed={} cancelled={} bytes={} elapsed_ms={}",
        summary.total,
        summary.success,
        summary.partial_success,
        summary.skipped,
        summary.needs_password,
        summary.failed,
        summary.cancelled,
        summary.bytes,
        summary.elapsed_ms
    ));
    logger::flush();
    let _ = handle.emit(EVENT_DONE, &summary);
}

#[tauri::command]
fn batch_state(state: State<'_, AppState>) -> BatchState {
    let running = state.running.load(Ordering::SeqCst);
    BatchState {
        running,
        paused: running && state.paused.load(Ordering::SeqCst),
        summary: lock(&state.summary).clone(),
    }
}

#[tauri::command]
fn pause_batch(state: State<'_, AppState>) -> Result<(), String> {
    if !state.running.load(Ordering::SeqCst) {
        return Err("当前没有运行中的任务".into());
    }
    state.gate.pause();
    state.paused.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
fn resume_batch(state: State<'_, AppState>) -> Result<(), String> {
    state.paused.store(false, Ordering::SeqCst);
    state.gate.resume();
    Ok(())
}

#[tauri::command]
fn cancel_batch(app: AppHandle, state: State<'_, AppState>) -> Result<(), String> {
    lock(&state.cancel).cancel();
    state.paused.store(false, Ordering::SeqCst);
    // Wake workers parked on the pause gate or waiting on this window's conflict dialog.
    state.gate.resume();
    cancel_pending_conflicts_for_window(&app, &state, ConflictWindow::Main);
    Ok(())
}

// ---------------------------------------------------------------- Phase 3 commands

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewProgressPayload {
    preview_id: u64,
    scanned: usize,
    total_bytes: u64,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct PreviewErrorPayload {
    preview_id: u64,
    message: String,
    cancelled: bool,
}

#[tauri::command]
fn start_preview(
    app: AppHandle,
    state: State<'_, AppState>,
    path: String,
    password: Option<String>,
    layout: Option<LayoutPolicy>,
    output_root: Option<String>,
) -> Result<u64, String> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err("预览路径为空".into());
    }
    let sevenzip = ensure_sevenzip(&state)?;
    let settings = lock(&state.settings).clone();
    let eff_layout = layout.unwrap_or(settings.layout);
    let eff_root = output_root
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or(settings.output_root);
    let min_free_ratio = settings.min_free_ratio;
    let strip_junk = settings.strip_junk;

    let mut passwords: Vec<String> = Vec::new();
    if let Some(pw) = password.filter(|p| !p.is_empty()) {
        passwords.push(pw);
    }
    if let Ok(stored) = core_load_passwords() {
        for pw in stored {
            if !pw.is_empty() && !passwords.contains(&pw) {
                passwords.push(pw);
            }
        }
    }

    let preview_id = state.preview_seq.fetch_add(1, Ordering::SeqCst);
    let cancel = CancelToken::new();
    lock(&state.active_previews).insert(preview_id, cancel.clone());
    let target_path = PathBuf::from(trimmed);
    let sz_exe = sevenzip.exe.clone();
    let handle = app.clone();
    let recover = app.clone();

    let spawn_res = std::thread::Builder::new()
        .name(format!("anyzip-preview-{preview_id}"))
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let sz = SevenZip::new(sz_exe);
                let prog_handle = handle.clone();
                let res = tauri::async_runtime::block_on(build_preview_session(
                    preview_id,
                    &sz,
                    &target_path,
                    &passwords,
                    eff_layout,
                    eff_root.as_deref(),
                    min_free_ratio,
                    strip_junk,
                    &cancel,
                    |scanned, total_bytes| {
                        let _ = prog_handle.emit(
                            EVENT_PREVIEW_PROGRESS,
                            &PreviewProgressPayload {
                                preview_id,
                                scanned,
                                total_bytes,
                            },
                        );
                    },
                ));
                match res {
                    Ok(session) => {
                        let summary = session.summary.clone();
                        // Remove from `active_previews` and commit into `preview_sessions`
                        // atomically under lock order `active_previews` -> `preview_sessions`
                        // so a concurrent `close_preview` can never leave a ghost session.
                        let committed = if let Some(st) = handle.try_state::<AppState>() {
                            let mut active = lock(&st.active_previews);
                            let still_active =
                                active.remove(&preview_id).is_some() && !cancel.is_cancelled();
                            if still_active {
                                let mut sessions = lock(&st.preview_sessions);
                                sessions.push_back((preview_id, Arc::new(session)));
                                while sessions.len() > 4 {
                                    sessions.pop_front();
                                }
                                true
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if committed {
                            let _ = handle.emit(EVENT_PREVIEW_READY, &summary);
                        } else {
                            let _ = handle.emit(
                                EVENT_PREVIEW_ERROR,
                                &PreviewErrorPayload {
                                    preview_id,
                                    message: "已取消预览".into(),
                                    cancelled: true,
                                },
                            );
                        }
                    }
                    Err(unpack::UpError::Cancelled) => {
                        if let Some(st) = handle.try_state::<AppState>() {
                            lock(&st.active_previews).remove(&preview_id);
                        }
                        let _ = handle.emit(
                            EVENT_PREVIEW_ERROR,
                            &PreviewErrorPayload {
                                preview_id,
                                message: "已取消预览".into(),
                                cancelled: true,
                            },
                        );
                    }
                    Err(err) => {
                        if let Some(st) = handle.try_state::<AppState>() {
                            lock(&st.active_previews).remove(&preview_id);
                        }
                        let _ = handle.emit(
                            EVENT_PREVIEW_ERROR,
                            &PreviewErrorPayload {
                                preview_id,
                                message: err.to_string(),
                                cancelled: false,
                            },
                        );
                    }
                }
            }));
            if result.is_err() {
                append_log_urgent(&format!("预览线程 panic：preview_id={preview_id}"));
                if let Some(st) = recover.try_state::<AppState>() {
                    lock(&st.active_previews).remove(&preview_id);
                }
                let _ = recover.emit(
                    EVENT_PREVIEW_ERROR,
                    &PreviewErrorPayload {
                        preview_id,
                        message: "预览线程发生内部异常".into(),
                        cancelled: false,
                    },
                );
            }
        });
    if let Err(e) = spawn_res {
        lock(&state.active_previews).remove(&preview_id);
        return Err(format!("无法启动预览线程：{e}"));
    }

    Ok(preview_id)
}

#[tauri::command]
fn preview_list_children(
    state: State<'_, AppState>,
    preview_id: u64,
    parent_path: String,
    offset: usize,
    limit: usize,
) -> Result<PreviewChildrenPage, String> {
    let session = lock(&state.preview_sessions)
        .iter()
        .find(|(id, _)| *id == preview_id)
        .map(|(_, s)| Arc::clone(s))
        .ok_or_else(|| "预览会话已过期，请重新预览".to_string())?;
    Ok(session.list_children(&parent_path, offset, limit))
}

#[tauri::command]
fn cancel_preview(state: State<'_, AppState>, preview_id: Option<u64>) -> Result<(), String> {
    let previews = lock(&state.active_previews);
    if let Some(id) = preview_id {
        if let Some(tok) = previews.get(&id) {
            tok.cancel();
        }
    } else {
        for tok in previews.values() {
            tok.cancel();
        }
    }
    Ok(())
}

#[tauri::command]
fn close_preview(state: State<'_, AppState>, preview_id: u64) {
    if let Some(tok) = lock(&state.active_previews).remove(&preview_id) {
        tok.cancel();
    }
    lock(&state.preview_sessions).retain(|(id, _)| *id != preview_id);
}

#[tauri::command]
fn resolve_conflict(
    app: AppHandle,
    state: State<'_, AppState>,
    conflict_id: u64,
    action: String,
    apply_to_batch: bool,
) -> Result<(), String> {
    let parsed = match action.trim().to_ascii_lowercase().as_str() {
        "overwrite" => ConflictAction::Overwrite,
        "skip" => ConflictAction::Skip,
        "rename" => ConflictAction::Rename,
        "cancel" => ConflictAction::Cancel,
        other => return Err(format!("无效的冲突处理动作：{other}")),
    };
    let cleared = resolve_conflict_in_state(&state, conflict_id, parsed, apply_to_batch);
    emit_cleared(&app, cleared);
    Ok(())
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct NestedResumeCheckDto {
    valid: bool,
    failure_kind: Option<NestedVerifyFailureKind>,
    reason: Option<String>,
    missing_paths: Vec<String>,
    split: Option<SplitGroupInfo>,
}

#[tauri::command]
fn check_nested_resume(
    state: State<'_, AppState>,
    resume_id: String,
) -> NestedResumeCheckDto {
    let Some(trusted) = get_pending_resume(&state, &resume_id) else {
        return NestedResumeCheckDto {
            valid: false,
            failure_kind: Some(NestedVerifyFailureKind::Expired),
            reason: Some("未找到可信的中间文件记录或状态已过期，请从原始压缩包重新开始".into()),
            missing_paths: Vec::new(),
            split: None,
        };
    };
    let check = verify_nested_pending(&trusted);
    NestedResumeCheckDto {
        valid: check.valid,
        failure_kind: check.failure_kind,
        reason: check.reason,
        missing_paths: check
            .missing_paths
            .into_iter()
            .map(|p| display_path(&p))
            .collect(),
        split: check.split,
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResumeNestedRequest {
    pub resume_id: String,
    pub password: Option<String>,
    pub remember_password: bool,
    pub settings: Settings,
}

#[tauri::command]
fn resume_nested(
    app: AppHandle,
    state: State<'_, AppState>,
    req: ResumeNestedRequest,
) -> Result<(), String> {
    let (trusted, flight_guard) = acquire_pending_resume_for_flight(&state, &req.resume_id)?;
    if state
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        drop(flight_guard);
        return Err("已有任务正在运行".into());
    }
    let guard = RunningGuard::new(&state.running);
    let sevenzip = ensure_sevenzip(&state)?;
    let passwords = build_password_pool(req.password.as_deref(), req.remember_password)?;
    let cfg = req.settings.to_run_config(passwords, None);
    let cancel = CancelToken::new();
    let gate = state.gate.clone();
    let batch_id = allocate_batch_id(&state, ConflictWindow::Main);
    let conflict_handler = make_conflict_handler(
        app.clone(),
        EVENT_CONFLICT_PROMPT,
        ConflictWindow::Main,
        batch_id,
        cancel.clone(),
        gate.clone(),
    );
    let engine = Arc::new(
        Engine::new(SevenZip::new(sevenzip.exe.clone()), cfg)
            .with_conflict_handler(Some(conflict_handler)),
    );
    *lock(&state.cancel) = cancel.clone();
    state.gate.resume();
    state.paused.store(false, Ordering::SeqCst);
    *lock(&state.summary) = None;

    let handle = app.clone();
    let recover = app.clone();

    std::thread::Builder::new()
        .name("anyzip-resume".into())
        .spawn(move || {
            let _flight_guard = flight_guard;
            let started = Instant::now();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let sink_handle = handle.clone();
                let mut emit = |ev: TaskEvent| {
                    log_task_event(&ev);
                    let _ = sink_handle.emit(EVENT_TASK, &ev);
                };
                let entry = trusted.resume_entry.clone();
                let split_info = split::discover(&entry).map(|f| f.to_group_info());
                let size = split_info
                    .as_ref()
                    .map(|s| s.total_bytes)
                    .unwrap_or_else(|| std::fs::metadata(&entry).map(|m| m.len()).unwrap_or(0));
                emit(TaskEvent::TaskQueued {
                    id: 1,
                    path: entry,
                    size,
                    split: split_info,
                });
                let outcome = tauri::async_runtime::block_on(engine.resume_nested(
                    1,
                    &trusted,
                    &cancel,
                    &gate,
                    &mut emit,
                ));
                finalize_pending_resume_lifetime(&handle, &trusted, &outcome, ResumeOwner::Main);
                emit(TaskEvent::TaskFinished {
                    id: 1,
                    outcome: outcome.clone(),
                });
                let mut summary = Summary::default();
                summary.record(&outcome);
                summary.elapsed_ms = started.elapsed().as_millis() as u64;
                let st = handle.state::<AppState>();
                st.running.store(false, Ordering::SeqCst);
                st.paused.store(false, Ordering::SeqCst);
                cancel_pending_conflicts_for_batch(&handle, &st, ConflictWindow::Main, batch_id);
                *lock(&st.summary) = Some(summary.clone());
                record_history_outcomes(&handle, &[outcome], "main");
                logger::flush();
                let _ = handle.emit(EVENT_DONE, &summary);
            }));
            if result.is_err() {
                append_log_urgent("续接解压线程 panic：已释放运行标志");
                let st = recover.state::<AppState>();
                st.running.store(false, Ordering::SeqCst);
                st.paused.store(false, Ordering::SeqCst);
                cancel_pending_conflicts_for_batch(&recover, &st, ConflictWindow::Main, batch_id);
                let mut fallback = Summary::default();
                fallback.total = 1;
                fallback.failed = 1;
                *lock(&st.summary) = Some(fallback.clone());
                logger::flush();
                let _ = recover.emit(EVENT_DONE, &fallback);
            }
        })
        .map_err(|e| format!("无法启动续接解压线程：{e}"))?;

    guard.disarm();
    Ok(())
}

#[tauri::command]
fn list_history(state: State<'_, AppState>) -> Vec<HistoryRecord> {
    lock(&state.history).list()
}

#[tauri::command]
fn remove_history_item(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<bool, String> {
    let removed = lock(&state.history).remove_and_save(&id)?;
    if removed {
        let _ = app.emit(EVENT_HISTORY_UPDATED, &());
    }
    Ok(removed)
}

#[tauri::command]
fn clear_history(app: AppHandle, state: State<'_, AppState>) -> Result<usize, String> {
    let removed = lock(&state.history).try_clear()?;
    let _ = app.emit(EVENT_HISTORY_UPDATED, &());
    Ok(removed)
}

#[tauri::command]
fn settings_get(state: State<'_, AppState>) -> Settings {
    lock(&state.settings).clone()
}

pub(crate) fn save_settings_with<F>(
    app: &AppHandle,
    state: &AppState,
    update_theme: bool,
    mutate: F,
) -> Result<Settings, String>
where
    F: FnOnce(&mut Settings),
{
    let _io = lock(&state.settings_io_lock);
    let mut candidate = lock(&state.settings).clone();
    mutate(&mut candidate);
    candidate.sanitize();
    candidate
        .save()
        .map_err(|error| format!("保存设置失败：{error}"))?;
    if update_theme {
        apply_window_theme(app, &candidate.theme);
    }
    state.quick.sync_from_settings(&candidate);
    *lock(&state.settings) = candidate.clone();
    Ok(candidate)
}

pub(crate) fn apply_window_theme_to(win: &tauri::WebviewWindow, theme: &unpack::settings::ThemeMode) {
    let target = match theme {
        unpack::settings::ThemeMode::Light => Some(tauri::Theme::Light),
        unpack::settings::ThemeMode::Dark => Some(tauri::Theme::Dark),
        unpack::settings::ThemeMode::System => None,
    };
    let _ = win.set_theme(target);
}

fn apply_window_theme(app: &AppHandle, theme: &unpack::settings::ThemeMode) {
    for label in ["main", quick::QUICK_WINDOW_LABEL] {
        if let Some(win) = app.get_webview_window(label) {
            apply_window_theme_to(&win, theme);
        }
    }
}

#[tauri::command]
fn settings_set(app: AppHandle, state: State<'_, AppState>, settings: Settings) -> Result<(), String> {
    let saved = save_settings_with(&app, &state, true, move |slot| *slot = settings)?;
    let _ = app.emit(quick::EVENT_SETTINGS_CHANGED, &saved);
    Ok(())
}

/// Plain-text password list. Only ever returned to the local webview.
#[tauri::command]
fn list_passwords() -> Vec<String> {
    match core_load_passwords() {
        Ok(passwords) => passwords,
        Err(error) => {
            eprintln!("[anyzip-gui] 读取密码库失败：{error}");
            Vec::new()
        }
    }
}

#[tauri::command]
fn add_password(password: String) -> Result<bool, String> {
    core_add_password(&password).map_err(|error| error.to_string())
}

#[tauri::command]
fn remove_password(index: usize) -> Result<bool, String> {
    core_remove_password_at(index).map_err(|error| error.to_string())
}

#[tauri::command]
fn clear_passwords() -> Result<(), String> {
    core_clear_passwords().map_err(|error| error.to_string())
}

/// 7-Zip 许可证全文（LGPL 2.1 + unRAR 限制），设置页“查看许可证”入口使用。
#[tauri::command]
fn seven_zip_license() -> String {
    anyzip_embedded_7z::LICENSE_TEXT.to_string()
}

#[tauri::command]
fn get_config_path() -> Result<String, String> {
    config_file_path()
        .map(|path| display_path(&path))
        .map_err(|error| error.to_string())
}
/// Append a frontend log line (already timestamped by the backend) to the
/// persistent log file.
#[tauri::command]
fn append_log(line: String) -> Result<(), String> {
    logger::log(&line);
    Ok(())
}

/// Diagnostic snapshot for the settings page: paths, 7-Zip resolution, store
/// counts and the current settings JSON (never passwords).
#[tauri::command]
fn diagnostics(state: State<'_, AppState>) -> Diagnostics {
    let (seven_zip, seven_zip_version) = {
        let current = lock(&state.sevenzip).clone();
        match current {
            Some(info) => (display_path(&info.exe), info.version),
            None => match locate_sevenzip() {
                Ok(info) => {
                    let exe = display_path(&info.exe);
                    let version = info.version.clone();
                    *lock(&state.sevenzip) = Some(info);
                    (exe, version)
                }
                Err(error) => {
                    append_log_line(&format!("诊断：无法定位 7-Zip：{error}"));
                    (String::new(), format!("未找到：{error}"))
                }
            },
        }
    };
    let processed = ProcessedStore::load(ProcessedStore::default_path());
    let processed_path = display_path(processed.path());
    let processed_count = processed.count();
    let password_count = core_load_passwords()
        .map(|passwords| passwords.len())
        .unwrap_or(0);
    let settings_snapshot = lock(&state.settings).clone();
    let settings_json = match serde_json::to_string_pretty(&settings_snapshot) {
        Ok(json) => json,
        Err(error) => format!("序列化设置失败：{error}"),
    };
    let snapshot = Diagnostics {
        version: env!("CARGO_PKG_VERSION").to_string(),
        os: std::env::consts::OS.to_string(),
        arch: std::env::consts::ARCH.to_string(),
        config_dir: config_dir()
            .map(|path| display_path(&path))
            .unwrap_or_default(),
        settings_path: Settings::path()
            .map(|path| display_path(&path))
            .unwrap_or_default(),
        seven_zip,
        seven_zip_version,
        log_path: display_path(&log_file_path()),
        log_dir: display_path(&log_dir()),
        processed_path,
        processed_count,
        password_count,
        staging_prefix: TMP_PREFIX.to_string(),
        settings_json,
    };
    append_log_line(&format!(
        "诊断信息：version={} os={} arch={} config_dir={} settings={} seven_zip={} seven_zip_version={} log={} processed={}（{} 条）passwords={} 条 staging_prefix={}",
        snapshot.version,
        snapshot.os,
        snapshot.arch,
        snapshot.config_dir,
        snapshot.settings_path,
        if snapshot.seven_zip.is_empty() {
            "-"
        } else {
            snapshot.seven_zip.as_str()
        },
        snapshot.seven_zip_version,
        snapshot.log_path,
        snapshot.processed_path,
        snapshot.processed_count,
        snapshot.password_count,
        snapshot.staging_prefix
    ));
    logger::flush();
    snapshot
}

#[tauri::command]
async fn pick_input_files(app: AppHandle) -> Vec<String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    let dialog = app.dialog().file().set_title("选择要处理的文件");
    // On macOS, rfd merges all add_filter extensions into NSOpenPanel.setAllowedFileTypes
    // and does not understand `"*"`, which grays out split volumes and masked containers.
    #[cfg(not(target_os = "macos"))]
    let dialog = dialog
        .add_filter(
            "支持的格式（加密 / 压缩 / 分卷 / 伪装）",
            &[
                "enc", "zip", "7z", "rar", "tar", "gz", "tgz", "xz", "txz", "bz2", "tbz2", "zst",
                "tzst", "iso", "cab", "001", "z01", "r00", "exe", "mp4", "mkv", "jpg", "jpeg",
                "png",
            ],
        )
        .add_filter("所有文件（含伪装容器与分卷）", &["*"]);
    dialog.pick_files(move |paths| {
        let _ = tx.send(paths);
    });
    match rx.await {
        Ok(Some(paths)) => paths
            .into_iter()
            .filter_map(|path| path.into_path().ok())
            .map(|path| display_path(&path))
            .collect(),
        _ => Vec::new(),
    }
}

#[tauri::command]
async fn pick_output_dir(app: AppHandle) -> Option<String> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    app.dialog()
        .file()
        .set_title("选择输出目录")
        .pick_folder(move |folder| {
            let _ = tx.send(folder);
        });
    match rx.await {
        Ok(Some(folder)) => folder.into_path().ok().map(|path| display_path(&path)),
        _ => None,
    }
}

#[tauri::command]
fn reveal_path(path: String) -> Result<(), String> {
    reveal_path_impl(&path)
}

pub(crate) fn normalize_windows_shell_path(raw: &str) -> String {
    quick::strip_verbatim_prefix(raw).replace('/', "\\")
}

#[cfg(target_os = "windows")]
fn win_reveal_sta(target: &Path, is_dir: bool) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *const c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ILCreateFromPathW(psz_path: *const u16) -> *mut c_void;
        fn ILFindLastID(pidl: *const c_void) -> *const c_void;
        fn ILFree(pidl: *mut c_void);
        fn SHOpenFolderAndSelectItems(
            pidl_folder: *const c_void,
            cidl: u32,
            apidl: *const *const c_void,
            dw_flags: u32,
        ) -> i32;
        fn ShellExecuteW(
            hwnd: *mut c_void,
            lp_operation: *const u16,
            lp_file: *const u16,
            lp_parameters: *const u16,
            lp_directory: *const u16,
            n_show_cmd: i32,
        ) -> isize;
    }

    struct CoInitGuard(bool);
    impl Drop for CoInitGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct PidlGuard(*mut c_void);
    impl Drop for PidlGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { ILFree(self.0) };
            }
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    let raw = target.to_string_lossy();
    let normalized = normalize_windows_shell_path(&raw);
    let abs_display = if Path::new(&normalized).is_absolute() {
        normalized
    } else {
        target
            .canonicalize()
            .map(|p| normalize_windows_shell_path(&p.to_string_lossy()))
            .unwrap_or(normalized)
    };
    let wide_path = to_wide_nul(&abs_display);
    // Keep a verbatim fallback for very long paths (> 260 chars).
    let verbatim_wide = if abs_display.len() >= 248 && !abs_display.starts_with(r"\\?\") {
        let v = if let Some(rest) = abs_display.strip_prefix(r"\\") {
            format!(r"\\?\UNC\{rest}")
        } else {
            format!(r"\\?\{abs_display}")
        };
        Some(to_wide_nul(&v))
    } else {
        None
    };

    std::thread::Builder::new()
        .name("anyzip-shell-reveal".into())
        .spawn(move || -> Result<(), String> {
            // COINIT_APARTMENTTHREADED = 0x2
            let hr_co = unsafe { CoInitializeEx(std::ptr::null(), 0x2) };
            // S_OK (0) or S_FALSE (1) require matching CoUninitialize.
            let _co_guard = CoInitGuard(hr_co == 0 || hr_co == 1);

            if is_dir {
                let verb = to_wide_nul("open");
                // SW_SHOWNORMAL = 1
                let rc = unsafe {
                    ShellExecuteW(
                        std::ptr::null_mut(),
                        verb.as_ptr(),
                        wide_path.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null(),
                        1,
                    )
                };
                if rc <= 32 {
                    if let Some(ref vw) = verbatim_wide {
                        let rc2 = unsafe {
                            ShellExecuteW(
                                std::ptr::null_mut(),
                                verb.as_ptr(),
                                vw.as_ptr(),
                                std::ptr::null(),
                                std::ptr::null(),
                                1,
                            )
                        };
                        if rc2 > 32 {
                            return Ok(());
                        }
                        return Err(format!("无法打开文件夹（ShellExecuteW 返回 {rc2}）：{abs_display}"));
                    }
                    return Err(format!("无法打开文件夹（ShellExecuteW 返回 {rc}）：{abs_display}"));
                }
                return Ok(());
            }

            let mut item_ptr = unsafe { ILCreateFromPathW(wide_path.as_ptr()) };
            if item_ptr.is_null() {
                if let Some(ref vw) = verbatim_wide {
                    item_ptr = unsafe { ILCreateFromPathW(vw.as_ptr()) };
                }
            }
            if item_ptr.is_null() {
                return Err(format!("无法解析目标文件路径（可能已移动或无权限）：{abs_display}"));
            }
            let item_pidl = PidlGuard(item_ptr);

            let parent_str = Path::new(&abs_display)
                .parent()
                .map(|p| p.to_string_lossy().into_owned());
            if let Some(parent_str) = parent_str {
                let pw = to_wide_nul(&parent_str);
                let mut parent_ptr = unsafe { ILCreateFromPathW(pw.as_ptr()) };
                if parent_ptr.is_null() && parent_str.len() >= 248 && !parent_str.starts_with(r"\\?\") {
                    let vp = if let Some(rest) = parent_str.strip_prefix(r"\\") {
                        format!(r"\\?\UNC\{rest}")
                    } else {
                        format!(r"\\?\{parent_str}")
                    };
                    let vpw = to_wide_nul(&vp);
                    parent_ptr = unsafe { ILCreateFromPathW(vpw.as_ptr()) };
                }
                if !parent_ptr.is_null() {
                    let parent_pidl = PidlGuard(parent_ptr);
                    // ILFindLastID borrows inside item_pidl; do not ILFree it.
                    let child = unsafe { ILFindLastID(item_pidl.0) };
                    let arr = [child];
                    let hr = unsafe {
                        SHOpenFolderAndSelectItems(parent_pidl.0, 1, arr.as_ptr(), 0)
                    };
                    if hr >= 0 {
                        return Ok(());
                    }
                }
            }

            let hr = unsafe { SHOpenFolderAndSelectItems(item_pidl.0, 0, std::ptr::null(), 0) };
            if hr < 0 {
                return Err(format!(
                    "无法在资源管理器中选中文件（HRESULT 0x{:08X}）：{abs_display}",
                    hr as u32
                ));
            }
            Ok(())
        })
        .map_err(|e| format!("无法启动定位线程：{e}"))?
        .join()
        .map_err(|_| "资源管理器定位线程异常中止".to_string())?
}

pub(crate) fn reveal_in_file_manager(target: &Path) -> Result<(), String> {
    if target.as_os_str().is_empty() || target.to_string_lossy().trim().is_empty() {
        return Err("路径为空".into());
    }
    if !target.exists() {
        return Err(format!("路径不存在：{}", target.display()));
    }

    #[cfg(target_os = "macos")]
    {
        let mut command = std::process::Command::new("open");
        if !target.is_dir() {
            command.arg("-R");
        }
        let status = command
            .arg(target)
            .status()
            .map_err(|error| format!("无法打开 Finder：{error}"))?;
        if !status.success() {
            return Err(format!("打开 Finder 失败（退出码 {status}）"));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        win_reveal_sta(target, target.is_dir())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = if target.is_dir() {
            target.to_path_buf()
        } else {
            target
                .parent()
                .map(std::path::Path::to_path_buf)
                .unwrap_or_else(|| target.to_path_buf())
        };
        let status = std::process::Command::new("xdg-open")
            .arg(&dir)
            .status()
            .map_err(|error| format!("无法打开文件管理器：{error}"))?;
        if !status.success() {
            return Err(format!("打开文件管理器失败（退出码 {status}）"));
        }
        Ok(())
    }
}

pub(crate) fn reveal_path_impl(path: &str) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("路径为空".into());
    }
    reveal_in_file_manager(Path::new(path))
}

/// Remove leftover staging folders (`.anyzip-tmp-*` / `.upzip-tmp-*`) under the given roots.
#[tauri::command]
fn cleanup_staging(state: State<'_, AppState>, roots: Vec<String>) -> Result<usize, String> {
    if state.running.load(Ordering::SeqCst) || state.quick.running.load(Ordering::SeqCst) {
        return Err("已有任务正在运行，无法清理临时目录".into());
    }
    // Empty list = "clean whatever the app may have left behind": the system
    // temp dir. The frontend normally passes the configured output root.
    let roots = if roots.is_empty() {
        vec![std::env::temp_dir().to_string_lossy().into_owned()]
    } else {
        roots
    };
    let mut removed = 0usize;
    let mut scanned = 0usize;
    for raw in roots {
        let dir = PathBuf::from(&raw);
        if !dir.is_dir() {
            continue;
        }
        scanned += 1;
        let entries =
            std::fs::read_dir(&dir).map_err(|error| format!("无法读取目录 {raw}：{error}"))?;
        for entry in entries {
            let entry = entry.map_err(|error| format!("无法读取目录 {raw}：{error}"))?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with(TMP_PREFIX) && !name.starts_with(LEGACY_TMP_PREFIX) {
                continue;
            }
            let path = entry.path();
            let res = if path.is_dir() {
                std::fs::remove_dir_all(&path)
            } else {
                std::fs::remove_file(&path)
            };
            match res {
                Ok(()) => removed += 1,
                Err(error) => append_log_line(&format!(
                    "清理临时目录项失败：{}（{error}）",
                    display_path(&path)
                )),
            }
        }
    }
    if scanned == 0 {
        return Err("指定的目录不存在".into());
    }
    Ok(removed)
}

fn count_processed_records(value: &serde_json::Value) -> usize {
    fn container_len(value: &serde_json::Value) -> usize {
        match value {
            serde_json::Value::Array(items) => items.len(),
            serde_json::Value::Object(map) => map.len(),
            _ => 0,
        }
    }
    match value {
        serde_json::Value::Object(map) => {
            // Tolerate both {"<fingerprint>": {...}} and a wrapper such as
            // {"version": 1, "entries": {...}}.
            for key in ["entries", "records", "processed", "items", "files"] {
                if let Some(inner) = map.get(key) {
                    if inner.is_object() || inner.is_array() {
                        return container_len(inner);
                    }
                }
            }
            map.len()
        }
        other => container_len(other),
    }
}

/// Delete `processed.json` (skip-processed record) and report how many records
/// it held. Returns 0 when the file does not exist.
#[tauri::command]
fn forget_processed(state: State<'_, AppState>) -> Result<usize, String> {
    if state.running.load(Ordering::SeqCst) || state.quick.running.load(Ordering::SeqCst) {
        return Err("已有任务正在运行，无法清除处理记录".into());
    }
    let dir = config_dir().map_err(|error| error.to_string())?;
    let path = dir.join("processed.json");
    if !path.exists() {
        return Ok(0);
    }
    let text =
        std::fs::read_to_string(&path).map_err(|error| format!("读取处理记录失败：{error}"))?;
    let count = serde_json::from_str::<serde_json::Value>(&text)
        .map(|value| count_processed_records(&value))
        .unwrap_or(0);
    std::fs::remove_file(&path).map_err(|error| format!("删除处理记录失败：{error}"))?;
    eprintln!("[anyzip-gui] 已清除处理记录 {count} 条");
    Ok(count)
}

// ---------------------------------------------------------------- bootstrap

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(res) = integration::handle_cli_maintenance_args(&raw_args) {
        match res {
            Ok(()) => std::process::exit(0),
            Err(error) => {
                eprintln!("[anyzip-gui] 系统集成维护失败：{error}");
                std::process::exit(1);
            }
        }
    }

    let early_opens = Arc::new(EarlyOpenGate::new());
    let mut builder = tauri::Builder::default();

    #[cfg(desktop)]
    {
        let early_for_single = Arc::clone(&early_opens);
        builder = builder.plugin(tauri_plugin_single_instance::init(move |app, argv, cwd| {
            let args = argv.get(1..).unwrap_or(&[]);
            let cwd_path = (!cwd.trim().is_empty()).then(|| std::path::Path::new(&cwd));
            match parse_open_args(args, cwd_path, "单实例唤醒") {
                Some(payload) => enqueue_or_route_open(app, &early_for_single, payload),
                None => {
                    if app.try_state::<AppState>().is_some() {
                        focus_main_window(app);
                    }
                }
            }
        }));
    }

    let early_for_setup = Arc::clone(&early_opens);
    let builder = builder
        .plugin(tauri_plugin_dialog::init())
        .setup(move |app| {
            let sevenzip = match locate_sevenzip() {
                Ok(info) => Some(info),
                Err(error) => {
                    eprintln!("[anyzip-gui] {error}");
                    None
                }
            };
            let settings = Settings::load();
            // Best-effort write-back: persists the v0.3.2 settings migration
            // (settingsVersion) on first launch. A read-only config dir must not
            // prevent the window from opening, so failures only go to stderr.
            match settings.save() {
                Ok(()) => {}
                Err(error) => eprintln!("[anyzip-gui] 启动时保存设置失败：{error}"),
            }
            if let Err(error) = std::fs::create_dir_all(log_dir()) {
                eprintln!("[anyzip-gui] 无法创建日志目录：{error}");
            }
            // Cold-start "Open With" / Double-click / Explorer context-menu arguments.
            let startup_args: Vec<String> = std::env::args().skip(1).collect();
            let cwd_owned = std::env::current_dir().ok();
            let initial_open = parse_open_args(&startup_args, cwd_owned.as_deref(), "启动参数");

            append_log_line(&format!(
                "应用启动：版本 {}，os {}，arch {}，pid {}",
                env!("CARGO_PKG_VERSION"),
                std::env::consts::OS,
                std::env::consts::ARCH,
                std::process::id()
            ));
            append_log_line(&format!(
                "配置：config_dir={}，settings={}，日志={}",
                config_dir()
                    .map(|path| display_path(&path))
                    .unwrap_or_default(),
                Settings::path()
                    .map(|path| display_path(&path))
                    .unwrap_or_default(),
                display_path(&log_file_path())
            ));
            match &sevenzip {
                Some(info) => append_log_line(&format!(
                    "7-Zip：{}（版本 {}，来源 {}）",
                    display_path(&info.exe),
                    info.version,
                    seven_zip_source(info)
                )),
                None => append_log_line("7-Zip：启动时未找到（首次批量任务时会重试）"),
            }

            #[cfg(target_os = "windows")]
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_decorations(false);
            }
            let theme = settings.theme;
            app.manage(AppState::new(
                sevenzip,
                settings.clone(),
                Vec::new(),
                Vec::new(),
            ));
            apply_window_theme(app.handle(), &theme);

            if let Some(main_win) = app.get_webview_window("main") {
                let app_for_close = app.handle().clone();
                main_win.on_window_event(move |event| {
                    if let tauri::WindowEvent::CloseRequested { .. } = event {
                        if let Some(state) = app_for_close.try_state::<AppState>() {
                            if state.running.load(Ordering::SeqCst) {
                                lock(&state.cancel).cancel();
                                state.paused.store(false, Ordering::SeqCst);
                                state.gate.resume();
                            }
                            for tok in lock(&state.active_scans).values() {
                                tok.cancel();
                            }
                            for tok in lock(&state.active_previews).values() {
                                tok.cancel();
                            }
                            cancel_pending_conflicts_for_window(
                                &app_for_close,
                                &state,
                                ConflictWindow::Main,
                            );
                        }
                        logger::flush();
                    }
                });
            }

            // Only mark the gate ready *after* AppState is managed so concurrent
            // RunEvent::Opened / single-instance events can never observe an unmanaged state.
            let early_payloads = early_for_setup.mark_ready_and_drain();
            let mut startup_payloads = Vec::new();
            if let Some(payload) = initial_open {
                startup_payloads.push(payload);
            }
            startup_payloads.extend(early_payloads);

            let initial_count: usize = startup_payloads.iter().map(|p| p.paths.len()).sum();
            let any_quick = startup_payloads
                .iter()
                .any(|p| should_route_to_quick(p.mode, &settings, false));
            append_log_line(&format!(
                "启动文件参数：{initial_count} 个（quick={any_quick}）"
            ));

            if startup_payloads.is_empty() {
                focus_main_window(app.handle());
            } else {
                for payload in startup_payloads {
                    route_incoming_open(app.handle(), payload);
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            app_info,
            startup_paths,
            take_pending_open_paths,
            expand_paths,
            start_scan_paths,
            cancel_scan,
            start_preview,
            preview_list_children,
            cancel_preview,
            close_preview,
            resolve_conflict,
            check_nested_resume,
            resume_nested,
            release_pending_resumes,
            list_history,
            remove_history_item,
            clear_history,
            inspect_file,
            start_batch,
            batch_state,
            pause_batch,
            resume_batch,
            cancel_batch,
            settings_get,
            settings_set,
            list_passwords,
            add_password,
            remove_password,
            clear_passwords,
            seven_zip_license,
            get_config_path,
            pick_input_files,
            pick_output_dir,
            reveal_path,
            cleanup_staging,
            forget_processed,
            append_log,
            diagnostics,
            updater::update_config,
            updater::check_for_update,
            updater::download_update,
            updater::apply_update,
            updater::open_release_page,
            integration::integration_status,
            integration::set_context_menu,
            integration::set_file_associations,
            integration::refresh_integrations,
            integration::open_default_apps_settings,
            quick::quick_take_pending,
            quick::quick_start,
            quick::quick_filter_followup,
            quick::quick_resume_nested,
            quick::quick_pause,
            quick::quick_resume,
            quick::quick_cancel,
            quick::quick_update_options,
            quick::open_folder_target,
            quick::show_main_window,
        ]);

    let app = match builder.build(tauri::generate_context!()) {
        Ok(app) => app,
        Err(error) => {
            eprintln!("[anyzip-gui] 应用构建失败：{error}");
            std::process::exit(1);
        }
    };

    let early_for_run = Arc::clone(&early_opens);
    app.run(move |app_handle, event| {
        if matches!(
            event,
            tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit
        ) {
            if let Some(state) = app_handle.try_state::<AppState>() {
                cancel_all_pending_conflicts(&state);
            }
            logger::shutdown();
        }
        #[cfg(target_os = "macos")]
        match event {
            tauri::RunEvent::Opened { urls } => {
                let mut paths = Vec::new();
                for url in urls {
                    if let Ok(path) = url.to_file_path() {
                        if path.exists() {
                            let text = display_path(&path);
                            if !paths.contains(&text) {
                                paths.push(text);
                            }
                        }
                    }
                }
                enqueue_or_route_open(
                    app_handle,
                    &early_for_run,
                    OpenPathsPayload {
                        paths,
                        auto_start: false,
                        layout: None,
                        source: "打开方式".to_string(),
                        mode: OpenMode::DoubleClick,
                    },
                );
            }
            tauri::RunEvent::Reopen {
                has_visible_windows,
                ..
            } => {
                if !has_visible_windows && app_handle.try_state::<AppState>().is_some() {
                    focus_main_window(app_handle);
                }
            }
            _ => {}
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (app_handle, event, &early_for_run);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_from_days_matches_known_epoch_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_017), (2000, 3, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn shorten_only_appends_ellipsis_when_cut() {
        assert_eq!(shorten("abc", 5), "abc");
        assert_eq!(shorten("abcdef", 3), "abc…");
    }

    #[test]
    fn parse_open_args_handles_context_menu_flags_and_relative_paths() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "anyzip-open-args-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file_a = dir.join("a.zip");
        let file_dash = dir.join("-odd.zip");
        std::fs::write(&file_a, b"x").unwrap();
        std::fs::write(&file_dash, b"y").unwrap();

        let args = vec![
            "-psn_0_12345".into(),
            "--extract-folder".into(),
            "a.zip".into(),
            "missing.zip".into(),
            "--".into(),
            "-odd.zip".into(),
        ];
        let parsed = parse_open_args(&args, Some(&dir), "单实例唤醒").unwrap();
        assert!(parsed.auto_start);
        assert_eq!(parsed.layout.as_deref(), Some("folder"));
        assert_eq!(parsed.source, "右键菜单");
        assert_eq!(
            parsed.paths,
            vec![display_path(&file_a), display_path(&file_dash)]
        );

        let direct = parse_open_args(
            &["--extract-direct".into(), "a.zip".into()],
            Some(&dir),
            "启动参数",
        )
        .unwrap();
        assert!(direct.auto_start);
        assert_eq!(direct.layout.as_deref(), Some("direct"));

        let plain = parse_open_args(&["a.zip".into()], Some(&dir), "单实例唤醒").unwrap();
        assert!(!plain.auto_start);
        assert_eq!(plain.layout, None);
        assert_eq!(plain.source, "单实例唤醒");
        assert_eq!(plain.mode, OpenMode::DoubleClick);

        let open_flag =
            parse_open_args(&["--open".into(), "a.zip".into()], Some(&dir), "启动参数").unwrap();
        assert_eq!(open_flag.mode, OpenMode::DoubleClick);
        assert!(!open_flag.auto_start);

        let queue_flag =
            parse_open_args(&["--queue".into(), "a.zip".into()], Some(&dir), "单实例唤醒").unwrap();
        assert_eq!(queue_flag.mode, OpenMode::Queue);
        assert_eq!(queue_flag.source, "右键菜单");

        let mut settings = Settings::default();
        assert!(should_route_to_quick(OpenMode::DoubleClick, &settings, false));
        assert!(should_route_to_quick(OpenMode::DoubleClick, &settings, true));
        assert!(should_route_to_quick(OpenMode::ContextExtract, &settings, false));
        assert!(!should_route_to_quick(OpenMode::ContextExtract, &settings, true));
        assert!(!should_route_to_quick(OpenMode::Queue, &settings, false));

        settings.double_click_auto_extract = false;
        assert!(!should_route_to_quick(OpenMode::DoubleClick, &settings, false));

        assert!(parse_open_args(&["-psn_0_1".into(), "nope.zip".into()], Some(&dir), "x").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn early_open_gate_buffers_before_ready_and_passes_through_after() {
        let gate = EarlyOpenGate::new();
        let make = |name: &str| OpenPathsPayload {
            paths: vec![format!("/tmp/{name}")],
            auto_start: false,
            layout: None,
            source: "打开方式".to_string(),
            mode: OpenMode::DoubleClick,
        };

        assert!(gate.push_or_take(make("a.zip")).is_none());
        assert!(gate.push_or_take(make("b.zip")).is_none());

        let drained = gate.mark_ready_and_drain();
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0].paths, vec!["/tmp/a.zip"]);
        assert_eq!(drained[1].paths, vec!["/tmp/b.zip"]);

        assert!(gate.mark_ready_and_drain().is_empty());

        let immediate = gate.push_or_take(make("c.zip")).expect("should pass through after ready");
        assert_eq!(immediate.paths, vec!["/tmp/c.zip"]);
    }

    #[test]
    fn seven_zip_source_recognizes_macos_bundled_and_embedded_paths() {
        let mac_bundle = SevenZipInfo {
            exe: PathBuf::from("/Applications/Anyzip.app/Contents/Resources/binaries/mac/7zz"),
            version: "25.01".into(),
        };
        assert_eq!(seven_zip_source(&mac_bundle), "随包内置（.app）");

        let win_embedded = SevenZipInfo {
            exe: PathBuf::from(r"C:\Users\u\AppData\Local\Anyzip\embedded-7z\25.01\7z.exe"),
            version: "25.01".into(),
        };
        assert_eq!(seven_zip_source(&win_embedded), "内嵌（%LOCALAPPDATA%）");

        let external = SevenZipInfo {
            exe: PathBuf::from("/opt/homebrew/bin/7zz"),
            version: "25.01".into(),
        };
        assert_eq!(seven_zip_source(&external), "自动搜索/外部");
    }

    #[test]
    fn f05_and_f06_conflict_routing_isolates_windows_cancels_batch_and_ignores_stale() {
        let state = AppState::new(None, Settings::default(), Vec::new(), Vec::new());
        let main_b1 = allocate_batch_id(&state, ConflictWindow::Main);
        let quick_b1 = allocate_batch_id(&state, ConflictWindow::Quick);

        let main_cancel = CancelToken::new();
        let main_gate = Arc::new(PauseGate::new());
        main_gate.pause();
        state.paused.store(true, Ordering::SeqCst);

        let quick_cancel = CancelToken::new();
        let quick_gate = Arc::new(PauseGate::new());

        let (m_tx1, m_rx1) = mpsc::sync_channel(1);
        let (m_tx2, m_rx2) = mpsc::sync_channel(1);
        let (q_tx1, q_rx1) = mpsc::sync_channel(1);

        {
            let mut map = lock(&state.pending_conflicts);
            map.insert(
                10,
                PendingConflictEntry {
                    window: ConflictWindow::Main,
                    batch_id: main_b1,
                    cancel: main_cancel.clone(),
                    gate: Arc::clone(&main_gate),
                    tx: m_tx1,
                },
            );
            map.insert(
                11,
                PendingConflictEntry {
                    window: ConflictWindow::Main,
                    batch_id: main_b1,
                    cancel: main_cancel.clone(),
                    gate: Arc::clone(&main_gate),
                    tx: m_tx2,
                },
            );
            map.insert(
                20,
                PendingConflictEntry {
                    window: ConflictWindow::Quick,
                    batch_id: quick_b1,
                    cancel: quick_cancel.clone(),
                    gate: Arc::clone(&quick_gate),
                    tx: q_tx1,
                },
            );
        }

        // Normal completion of a NEW unrelated main batch must not cancel Quick's dialog.
        assert!(!cancel_pending_conflicts_for_batch_in_state(
            &state,
            ConflictWindow::Main,
            main_b1 + 99
        ));
        assert!(!quick_cancel.is_cancelled());

        // Cancelling conflict #10 in Main must cancel the whole Main batch (#11 too),
        // clear Main's pause state, and leave Quick (#20) untouched.
        let cleared = resolve_conflict_in_state(&state, 10, ConflictAction::Cancel, false);
        assert_eq!(cleared.len(), 1);
        assert_eq!(cleared[0].window, ConflictWindow::Main);
        assert_eq!(cleared[0].batch_id, main_b1);
        assert!(main_cancel.is_cancelled());
        assert!(!state.paused.load(Ordering::SeqCst));
        assert_eq!(m_rx1.try_recv().unwrap().action, ConflictAction::Cancel);
        assert_eq!(m_rx2.try_recv().unwrap().action, ConflictAction::Cancel);
        assert!(!quick_cancel.is_cancelled());
        assert!(lock(&state.pending_conflicts).contains_key(&20));

        // Duplicate / stale answer to #10 is strictly a no-op even after Main starts batch #2.
        let main_b2 = allocate_batch_id(&state, ConflictWindow::Main);
        let main_cancel_2 = CancelToken::new();
        let (m2_tx, m2_rx) = mpsc::sync_channel(1);
        lock(&state.pending_conflicts).insert(
            30,
            PendingConflictEntry {
                window: ConflictWindow::Main,
                batch_id: main_b2,
                cancel: main_cancel_2.clone(),
                gate: Arc::new(PauseGate::new()),
                tx: m2_tx,
            },
        );
        assert!(resolve_conflict_in_state(&state, 10, ConflictAction::Overwrite, true).is_empty());
        assert!(!main_cancel_2.is_cancelled());
        assert!(m2_rx.try_recv().is_err());

        // Closing Main window cancels #30 while leaving Quick #20 waiting and answerable.
        let win_cleared = cancel_pending_conflicts_for_window_in_state(&state, ConflictWindow::Main);
        assert_eq!(win_cleared.len(), 1);
        assert!(main_cancel_2.is_cancelled());
        assert!(!quick_cancel.is_cancelled());

        // Quick #20 can still be answered cleanly.
        resolve_conflict_in_state(&state, 20, ConflictAction::Rename, false);
        assert_eq!(q_rx1.try_recv().unwrap().action, ConflictAction::Rename);
        assert!(lock(&state.pending_conflicts).is_empty());
    }

    #[test]
    fn f07_reveal_rejects_missing_and_normalizes_windows_shell_path() {
        let missing = std::env::temp_dir().join("anyzip-definitely-missing-file-f07.txt");
        let err = reveal_in_file_manager(&missing).unwrap_err();
        assert!(err.contains("不存在"), "unexpected error: {err}");
        assert_eq!(
            normalize_windows_shell_path(r"\\?\C:/测试 目录/冲突 (1),a.txt"),
            r"C:\测试 目录\冲突 (1),a.txt"
        );
    }

    #[test]
    fn r02_tauri_pending_resumes_preserve_over_256_single_flight_and_targeted_release() {
        let state = AppState::new(None, Settings::default(), Vec::new(), Vec::new());
        for i in 0..260usize {
            let pending = NestedPending {
                resume_id: format!("tauri-live-{i}"),
                origin_path: PathBuf::from(format!(r"C:\tmp\pkg-{i}.zip")),
                depth: 2,
                consumed_depth: 1,
                max_depth: 2,
                layout: LayoutPolicy::Smart,
                conflict: unpack::ConflictPolicy::Rename,
                output_root: None,
                inner_paths: Vec::new(),
                retained_files: Vec::new(),
                is_split: true,
                expected_first_name: Some("group.7z.001".into()),
                resume_entry: PathBuf::from(format!(r"C:\tmp\pkg-{i}\group.7z.001")),
                dest_dir: PathBuf::from(format!(r"C:\tmp\pkg-{i}")),
                reason: "missing".into(),
                cause: "missing_volume".into(),
                missing_hint: Some("缺少首卷".into()),
            };
            store_pending_resume_in_state(&state, &pending);
        }
        assert_eq!(lock(&state.pending_resumes).len(), 260);
        for i in [0usize, 1, 128, 255, 256, 259] {
            assert!(get_pending_resume(&state, &format!("tauri-live-{i}")).is_some());
        }

        // Single-flight prevents concurrent resume and shields active entry from release.
        let g = try_acquire_resume_flight(&state, "tauri-live-0").expect("first acquire");
        assert!(try_acquire_resume_flight(&state, "tauri-live-0").is_none());
        assert_eq!(
            release_pending_resumes_in_state(
                &state,
                &["tauri-live-0".into(), "tauri-live-1".into()]
            ),
            1
        );
        assert!(get_pending_resume(&state, "tauri-live-0").is_some());
        assert!(get_pending_resume(&state, "tauri-live-1").is_none());
        drop(g);
        assert_eq!(
            release_pending_resumes_in_state(&state, &["tauri-live-0".into()]),
            1
        );
        assert_eq!(lock(&state.pending_resumes).len(), 258);
    }

    #[test]
    fn r02_quick_window_destroy_releases_only_owned_records_and_blocks_late_inserts() {
        let state = AppState::new(None, Settings::default(), Vec::new(), Vec::new());
        let mk = |id: &str| NestedPending {
            resume_id: id.into(),
            origin_path: PathBuf::from(format!(r"C:\tmp\{id}.zip")),
            depth: 2,
            consumed_depth: 1,
            max_depth: 2,
            layout: LayoutPolicy::Smart,
            conflict: unpack::ConflictPolicy::Rename,
            output_root: None,
            inner_paths: Vec::new(),
            retained_files: Vec::new(),
            is_split: true,
            expected_first_name: Some("group.7z.001".into()),
            resume_entry: PathBuf::from(format!(r"C:\tmp\{id}\group.7z.001")),
            dest_dir: PathBuf::from(format!(r"C:\tmp\{id}")),
            reason: "missing".into(),
            cause: "missing_volume".into(),
            missing_hint: Some("missing".into()),
        };

        // Main window holds 2 live records.
        assert!(store_pending_resume_for_owner_in_state(&state, &mk("main-1"), ResumeOwner::Main));
        assert!(store_pending_resume_for_owner_in_state(&state, &mk("main-2"), ResumeOwner::Main));
        assert_eq!(pending_resume_count(&state), 2);

        // 3 consecutive Quick window open -> pending -> destroy cycles must return to 2.
        for cycle in 1..=3 {
            let wid = state.quick.allocate_window_instance();
            let owner = ResumeOwner::Quick { instance_id: wid };
            assert!(store_pending_resume_for_owner_in_state(
                &state,
                &mk(&format!("quick-{cycle}")),
                owner
            ));
            assert_eq!(pending_resume_count(&state), 3);
            state.quick.mark_window_destroyed(wid);
            let (released, remaining) = release_pending_resumes_for_owner_in_state(&state, owner);
            assert_eq!(released, 1);
            assert_eq!(remaining, 2);
            // Late callback arriving after destroy must be rejected.
            assert!(!store_pending_resume_for_owner_in_state(
                &state,
                &mk(&format!("quick-{cycle}-late")),
                owner
            ));
            assert_eq!(pending_resume_count(&state), 2);
        }

        // In-flight quick resume survives destroy and is finalized afterward without affecting Main.
        let w4 = state.quick.allocate_window_instance();
        let o4 = ResumeOwner::Quick { instance_id: w4 };
        let q4 = mk("quick-4-inflight");
        assert!(store_pending_resume_for_owner_in_state(&state, &q4, o4));
        let fg = try_acquire_resume_flight(&state, &q4.resume_id).expect("flight");
        state.quick.mark_window_destroyed(w4);
        let (rel_while_flight, rem_while_flight) =
            release_pending_resumes_for_owner_in_state(&state, o4);
        assert_eq!(rel_while_flight, 0);
        assert_eq!(rem_while_flight, 3);
        let next_layer = mk("quick-4-next");
        let out_with_next = TaskOutcome {
            status: Some(TaskStatus::PartialSuccess),
            nested_pending: Some(next_layer.clone()),
            ..Default::default()
        };
        finalize_pending_resume_lifetime_in_state(&state, &q4, &out_with_next, o4);
        drop(fg);
        assert!(get_pending_resume(&state, &q4.resume_id).is_none());
        assert!(get_pending_resume(&state, &next_layer.resume_id).is_none());
        assert_eq!(pending_resume_count(&state), 2);

        // Rapid reopen isolation: destroying old window never releases new window's record.
        let w5 = state.quick.allocate_window_instance();
        let w6 = state.quick.allocate_window_instance();
        assert!(store_pending_resume_for_owner_in_state(
            &state,
            &mk("quick-5"),
            ResumeOwner::Quick { instance_id: w5 }
        ));
        assert!(store_pending_resume_for_owner_in_state(
            &state,
            &mk("quick-6"),
            ResumeOwner::Quick { instance_id: w6 }
        ));
        state.quick.mark_window_destroyed(w5);
        let (rel5, rem5) = release_pending_resumes_for_owner_in_state(
            &state,
            ResumeOwner::Quick { instance_id: w5 },
        );
        assert_eq!(rel5, 1);
        assert_eq!(rem5, 3);
        assert!(get_pending_resume(&state, "quick-6").is_some());
        assert!(get_pending_resume(&state, "main-1").is_some());
        assert!(get_pending_resume(&state, "main-2").is_some());
    }

    #[test]
    fn pending_open_queue_is_atomic_across_ready_transition() {
        let q = PendingOpenQueue::new(Vec::new());
        let mk = |p: &str| OpenPathsPayload {
            paths: vec![p.to_string()],
            auto_start: false,
            layout: None,
            source: "test".to_string(),
            mode: OpenMode::DoubleClick,
        };
        assert!(q.queue_unless_ready(mk("a.zip")).is_none());
        assert_eq!(q.snapshot_paths(), vec!["a.zip"]);
        let drained = q.mark_ready_and_take();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].paths, vec!["a.zip"]);

        // Once ready, payloads are returned for immediate emit rather than stranded.
        let immediate = q.queue_unless_ready(mk("b.zip")).expect("emit immediately");
        assert_eq!(immediate.paths, vec!["b.zip"]);

        // Requeue on emit failure preserves the payload, and reset clears cleanly.
        q.requeue(immediate);
        assert_eq!(q.snapshot_paths(), vec!["b.zip"]);
        q.reset_and_clear();
        assert!(q.snapshot_paths().is_empty());
        assert!(q.queue_unless_ready(mk("c.zip")).is_none());
    }

    #[test]
    fn acquire_pending_resume_for_flight_is_atomic_and_rejects_released_or_duplicate() {
        let state = AppState::new(None, Settings::default(), Vec::new(), Vec::new());
        let pending = NestedPending {
            resume_id: "atomic-1".into(),
            origin_path: PathBuf::from(r"C:\tmp\a.zip"),
            depth: 2,
            consumed_depth: 1,
            max_depth: 2,
            layout: LayoutPolicy::Smart,
            conflict: unpack::ConflictPolicy::Rename,
            output_root: None,
            inner_paths: Vec::new(),
            retained_files: Vec::new(),
            is_split: false,
            expected_first_name: None,
            resume_entry: PathBuf::from(r"C:\tmp\a\inner.zip"),
            dest_dir: PathBuf::from(r"C:\tmp\a"),
            reason: "needs_password".into(),
            cause: "needs_password".into(),
            missing_hint: None,
        };

        assert!(acquire_pending_resume_for_flight(&state, "").is_err());
        assert!(acquire_pending_resume_for_flight(&state, "atomic-1").is_err());

        store_pending_resume_in_state(&state, &pending);
        let (trusted, guard) =
            acquire_pending_resume_for_flight(&state, "atomic-1").expect("acquire");
        assert_eq!(trusted.resume_id, "atomic-1");
        assert!(acquire_pending_resume_for_flight(&state, "atomic-1").is_err());
        // Cannot be released while in flight.
        assert_eq!(
            release_pending_resumes_in_state(&state, &["atomic-1".into()]),
            0
        );
        drop(guard);
        assert_eq!(
            release_pending_resumes_in_state(&state, &["atomic-1".into()]),
            1
        );
        assert!(acquire_pending_resume_for_flight(&state, "atomic-1").is_err());
    }
}
