//! Independent Bandizip-style compact progress popup (`quick-extract` window)
//! plus post-extraction "open folder" and "move source archive(s) to Trash"
//! actions.
//!
//! Runs on its own Tauri WebviewWindow (`index.html?window=quick`) and background
//! thread (`anyzip-quick`) so double-clicking an archive or invoking a right-click
//! action when the main window is hidden does not flash or block the main queue.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use anyzip_unpack_core as unpack;
use anyzip_unpack_core::{
    queue::{run_batch_with_index, scan_inputs_streaming},
    split::{self, SplitIndex},
    CancelToken, Engine, LayoutPolicy, NestedPending, PauseGate, SevenZip, Sink, Summary,
    TaskEvent, TaskOutcome, TaskStatus,
};

pub const QUICK_WINDOW_LABEL: &str = "quick-extract";
pub const EVENT_QUICK_PLAN: &str = "anyzip://quick-plan";
pub const EVENT_QUICK_TASK: &str = "anyzip://quick-event";
pub const EVENT_QUICK_DONE: &str = "anyzip://quick-done";
pub const EVENT_QUICK_OPEN: &str = "anyzip://quick-open";
pub const EVENT_SETTINGS_CHANGED: &str = "anyzip://settings-changed";

pub struct QuickState {
    pub running: AtomicBool,
    pub paused: AtomicBool,
    pub cancel: Mutex<CancelToken>,
    pub gate: Arc<PauseGate>,
    pub pending_open: crate::PendingOpenQueue,
    pub window_seq: AtomicU64,
    pub active_window_id: AtomicU64,
    pub live_windows: Mutex<HashSet<u64>>,
    pub open_folder: AtomicBool,
    pub delete_archive: AtomicBool,
    pub close_on_done: AtomicBool,
}

impl QuickState {
    pub fn new(settings: &unpack::Settings) -> Self {
        Self {
            running: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            cancel: Mutex::new(CancelToken::new()),
            gate: Arc::new(PauseGate::new()),
            pending_open: crate::PendingOpenQueue::new(Vec::new()),
            window_seq: AtomicU64::new(1),
            active_window_id: AtomicU64::new(0),
            live_windows: Mutex::new(HashSet::new()),
            open_folder: AtomicBool::new(settings.quick_open_folder),
            delete_archive: AtomicBool::new(settings.quick_delete_archive),
            close_on_done: AtomicBool::new(settings.quick_close_on_done),
        }
    }

    pub fn allocate_window_instance(&self) -> u64 {
        let id = self.window_seq.fetch_add(1, Ordering::SeqCst);
        crate::lock(&self.live_windows).insert(id);
        self.active_window_id.store(id, Ordering::SeqCst);
        id
    }

    pub fn mark_window_destroyed(&self, id: u64) {
        crate::lock(&self.live_windows).remove(&id);
        let _ = self
            .active_window_id
            .compare_exchange(id, 0, Ordering::SeqCst, Ordering::SeqCst);
    }

    pub fn is_window_live(&self, id: u64) -> bool {
        id != 0 && crate::lock(&self.live_windows).contains(&id)
    }

    pub fn current_window_id(&self) -> u64 {
        self.active_window_id.load(Ordering::SeqCst)
    }

    pub fn sync_from_settings(&self, settings: &unpack::Settings) {
        self.open_folder
            .store(settings.quick_open_folder, Ordering::SeqCst);
        self.delete_archive
            .store(settings.quick_delete_archive, Ordering::SeqCst);
        self.close_on_done
            .store(settings.quick_close_on_done, Ordering::SeqCst);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickSessionOptions {
    pub open_folder: bool,
    pub delete_archive: bool,
    pub close_on_done: bool,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickStartRequest {
    pub files: Vec<String>,
    pub password: Option<String>,
    pub remember_password: bool,
    pub layout: Option<LayoutPolicy>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickOutcomeBrief {
    pub task_id: u64,
    pub key: String,
    pub path: String,
    pub status: Option<TaskStatus>,
    pub dest: Option<String>,
    pub reveal_target: Option<String>,
    pub reason: Option<String>,
    pub format: Option<String>,
    pub split: Option<unpack::SplitGroupInfo>,
    pub files: usize,
    pub bytes: u64,
    pub skipped_files: usize,
    pub renamed_items: usize,
    pub outputs: Vec<String>,
    pub warnings: Vec<String>,
    pub integrity_issues: bool,
    pub nested_pending: Option<NestedPending>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CoveredFamilyInput {
    pub family_id: String,
    #[serde(default)]
    pub volume_count: usize,
    #[serde(default)]
    pub had_missing: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickFilterFollowupRequest {
    pub paths: Vec<String>,
    pub covered_families: Vec<CoveredFamilyInput>,
    pub covered_paths: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickFilterFollowupResult {
    pub remaining_paths: Vec<String>,
    pub skipped_count: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickPlanPayload {
    pub attempt_id: u64,
    pub scanning: bool,
    pub tasks: Vec<crate::ScannedEntryDto>,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct QuickTaskPayload {
    attempt_id: u64,
    #[serde(flatten)]
    event: TaskEvent,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickDonePayload {
    pub attempt_id: u64,
    pub summary: Summary,
    pub open_targets: Vec<String>,
    pub deleted_count: usize,
    pub delete_errors: Vec<String>,
    pub outcomes: Vec<QuickOutcomeBrief>,
}

pub fn ensure_quick_window(app: &AppHandle) -> Result<(), String> {
    if let Some(window) = app.get_webview_window(QUICK_WINDOW_LABEL) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        return Ok(());
    }

    let settings_snapshot = crate::lock(&app.state::<crate::AppState>().settings).clone();
    let settings_theme = settings_snapshot.theme;
    let window = tauri::WebviewWindowBuilder::new(
        app,
        QUICK_WINDOW_LABEL,
        tauri::WebviewUrl::App("index.html?window=quick".into()),
    )
    .title("Anyzip 解压")
    .inner_size(476.0, 348.0)
    .min_inner_size(440.0, 316.0)
    .center()
    .resizable(true)
    .maximizable(false)
    .minimizable(true)
    .decorations(!cfg!(target_os = "windows"))
    .visible(true)
    .build()
    .map_err(|e| format!("创建快速解压窗口失败：{e}"))?;

    let state = app.state::<crate::AppState>();
    state.quick.sync_from_settings(&settings_snapshot);
    let instance_id = state.quick.allocate_window_instance();
    crate::apply_window_theme_to(&window, &settings_theme);

    let app_for_event = app.clone();
    window.on_window_event(move |event| match event {
        tauri::WindowEvent::CloseRequested { .. } => {
            let state = app_for_event.state::<crate::AppState>();
            if state.quick.running.load(Ordering::SeqCst) {
                crate::lock(&state.quick.cancel).cancel();
                state.quick.paused.store(false, Ordering::SeqCst);
                state.quick.gate.resume();
            }
            crate::cancel_pending_conflicts_for_window(
                &app_for_event,
                &state,
                crate::ConflictWindow::Quick,
            );
        }
        tauri::WindowEvent::Destroyed => {
            let state = app_for_event.state::<crate::AppState>();
            state.quick.mark_window_destroyed(instance_id);
            let persisted = crate::lock(&state.settings).clone();
            state.quick.sync_from_settings(&persisted);
            crate::lock(&state.quick.cancel).cancel();
            state.quick.paused.store(false, Ordering::SeqCst);
            state.quick.gate.resume();
            state.quick.pending_open.reset_and_clear();
            crate::cancel_pending_conflicts_for_window(
                &app_for_event,
                &state,
                crate::ConflictWindow::Quick,
            );
            let (released, remaining) = crate::release_pending_resumes_for_owner_in_state(
                &state,
                crate::ResumeOwner::Quick { instance_id },
            );
            crate::append_log_line(&format!(
                "快速解压窗口销毁：instance={instance_id} 释放待续记录={released} 当前剩余={remaining}"
            ));
            crate::logger::flush();

            let main_visible = app_for_event
                .get_webview_window("main")
                .and_then(|win| win.is_visible().ok())
                .unwrap_or(false);
            if !main_visible {
                app_for_event.exit(0);
            }
        }
        _ => {}
    });

    Ok(())
}

pub fn deliver_quick_open(app: &AppHandle, payload: crate::OpenPathsPayload) -> Result<(), String> {
    if payload.paths.is_empty() {
        return Ok(());
    }
    ensure_quick_window(app)?;
    let state = app.state::<crate::AppState>();
    if let Some(ready_payload) = state.quick.pending_open.queue_unless_ready(payload) {
        if let Err(error) = app.emit(EVENT_QUICK_OPEN, &ready_payload) {
            crate::append_log_line(&format!("推送快速解压路径失败，转入队列：{error}"));
            state.quick.pending_open.requeue(ready_payload);
        }
    }
    Ok(())
}

// ========================================================================= post-actions

/// Collect source archive files safe to move to Recycle Bin / Trash ONLY after
/// verified complete extraction (`Success`, no integrity issues, no skipped files,
/// and landed outputs confirmed present on disk).
pub fn collect_sources_to_delete(outcomes: &[TaskOutcome]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for outcome in outcomes {
        if outcome.status != Some(TaskStatus::Success)
            || outcome.integrity_issues
            || outcome.nested_pending.is_some()
            || outcome.files == 0
            || outcome.skipped_files > 0
        {
            continue;
        }
        let outputs_verified = if !outcome.outputs.is_empty() {
            outcome.outputs.iter().all(|p| p.exists())
        } else {
            outcome.dest.as_ref().is_some_and(|d| d.exists())
        };
        if !outputs_verified {
            continue;
        }
        let candidates: Vec<&PathBuf> = if outcome.related_paths.is_empty() {
            vec![&outcome.path]
        } else {
            outcome.related_paths.iter().collect()
        };
        for p in candidates {
            if p.is_file() && seen.insert(p.clone()) {
                out.push(p.clone());
            }
        }
    }
    out
}

/// Resolve the most intuitive folders (or single extracted files) to reveal or open
/// after extraction succeeds (including partial successes with real outputs).
pub fn resolve_open_targets(outcomes: &[TaskOutcome]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for outcome in outcomes {
        let ok = match outcome.status {
            Some(TaskStatus::Success) => true,
            Some(TaskStatus::PartialSuccess) => outcome.files > 0 || !outcome.outputs.is_empty(),
            _ => false,
        };
        if !ok {
            continue;
        }
        let existing_outputs: Vec<PathBuf> = outcome
            .outputs
            .iter()
            .filter(|p| p.exists())
            .cloned()
            .collect();
        let target_opt: Option<PathBuf> = if existing_outputs.len() == 1 {
            Some(existing_outputs[0].clone())
        } else if existing_outputs.len() > 1 {
            outcome
                .dest
                .as_ref()
                .filter(|d| d.exists())
                .cloned()
                .or_else(|| existing_outputs[0].parent().map(Path::to_path_buf))
        } else {
            let Some(dest) = outcome.dest.as_ref() else {
                continue;
            };
            let mut target = dest.clone();
            if let Some(det) = outcome.detection.as_ref() {
                if det.top_level.len() == 1 {
                    let single = dest.join(&det.top_level[0]);
                    if single.exists() {
                        target = single;
                    }
                }
            }
            if target.exists() {
                Some(target)
            } else if dest.exists() {
                Some(dest.clone())
            } else {
                None
            }
        };
        let Some(target) = target_opt else {
            continue;
        };
        if seen.insert(target.clone()) {
            out.push(target);
            if out.len() >= 3 {
                break;
            }
        }
    }
    out
}

pub fn open_folder_or_select(path: &Path) -> Result<(), String> {
    crate::reveal_in_file_manager(path)
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn strip_verbatim_prefix(raw: &str) -> String {
    if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    if let Some(rest) = raw.strip_prefix(r"\\?\") {
        return rest.to_string();
    }
    raw.to_string()
}

/// Encode file paths into a Windows double-NUL-terminated UTF-16 buffer suitable
/// for `SHFILEOPSTRUCTW.pFrom`.
#[cfg(any(target_os = "windows", test))]
pub fn encode_double_null_utf16(paths: &[PathBuf]) -> Vec<u16> {
    let mut buf = Vec::new();
    for path in paths {
        let cleaned = strip_verbatim_prefix(&path.to_string_lossy());
        if cleaned.is_empty() {
            continue;
        }
        #[cfg(windows)]
        {
            use std::os::windows::ffi::OsStrExt;
            buf.extend(std::ffi::OsStr::new(&cleaned).encode_wide());
        }
        #[cfg(not(windows))]
        {
            buf.extend(cleaned.encode_utf16());
        }
        buf.push(0);
    }
    buf.push(0);
    buf
}

#[cfg(any(target_os = "macos", test))]
fn absolutize_paths(paths: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut cwd: Option<PathBuf> = None;
    let mut out = Vec::with_capacity(paths.len());
    for path in paths {
        if path.as_os_str().is_empty() {
            continue;
        }
        if path.is_absolute() {
            out.push(path.clone());
        } else {
            let base = match &cwd {
                Some(dir) => dir.clone(),
                None => {
                    let dir = std::env::current_dir()
                        .map_err(|e| format!("无法获取当前工作目录：{e}"))?;
                    cwd = Some(dir.clone());
                    dir
                }
            };
            out.push(base.join(path));
        }
    }
    Ok(out)
}

pub fn move_paths_to_trash(paths: &[PathBuf]) -> Result<usize, String> {
    if paths.is_empty() {
        return Ok(0);
    }

    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Shell::{
            SHFileOperationW, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT,
            FO_DELETE, SHFILEOPSTRUCTW,
        };
        let wide = encode_double_null_utf16(paths);
        if wide.len() <= 1 {
            return Ok(0);
        }
        let mut op = SHFILEOPSTRUCTW {
            hwnd: std::ptr::null_mut(),
            wFunc: FO_DELETE,
            pFrom: wide.as_ptr(),
            pTo: std::ptr::null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_SILENT | FOF_NOERRORUI) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: std::ptr::null_mut(),
            lpszProgressTitle: std::ptr::null(),
        };
        // SAFETY: `wide` stays pinned on the stack for the synchronous SHFileOperationW call
        // and ends with double NUL terminator (`0, 0`).
        let rc = unsafe { SHFileOperationW(&mut op) };
        if rc != 0 || op.fAnyOperationsAborted != 0 {
            return Err(format!("移至回收站失败（错误码 {rc}）"));
        }
        Ok(paths.len())
    }

    #[cfg(target_os = "macos")]
    {
        let abs_paths = absolutize_paths(paths)?;
        if abs_paths.is_empty() {
            return Ok(0);
        }
        let trash_bin = Path::new("/usr/bin/trash");
        if trash_bin.is_file() {
            let output = std::process::Command::new(trash_bin)
                .args(&abs_paths)
                .output()
                .map_err(|e| format!("调用废纸篓失败：{e}"))?;
            if output.status.success() {
                return Ok(abs_paths.len());
            }
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let detail = if stderr.is_empty() {
                String::from_utf8_lossy(&output.stdout).trim().to_string()
            } else {
                stderr
            };
            return Err(if detail.is_empty() {
                format!("移至废纸篓失败（退出码 {}）", output.status)
            } else {
                format!("移至废纸篓失败：{detail}")
            });
        }

        let output = std::process::Command::new("osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "tell application \"Finder\"",
                "-e",
                "repeat with p in argv",
                "-e",
                "delete POSIX file (p as text)",
                "-e",
                "end repeat",
                "-e",
                "end tell",
                "-e",
                "end run",
            ])
            .args(&abs_paths)
            .output()
            .map_err(|e| format!("调用废纸篓失败：{e}"))?;
        if output.status.success() {
            Ok(abs_paths.len())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            Err(if stderr.is_empty() {
                "将源压缩包移至废纸篓失败".into()
            } else {
                format!("将源压缩包移至废纸篓失败：{stderr}")
            })
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = paths;
        Err("当前平台暂不支持自动移至回收站".into())
    }
}

// ========================================================================= commands

#[tauri::command]
pub fn quick_take_pending(state: State<'_, crate::AppState>) -> Vec<crate::OpenPathsPayload> {
    state.quick.pending_open.mark_ready_and_take()
}

#[tauri::command]
pub fn quick_update_options(
    state: State<'_, crate::AppState>,
    open_folder: bool,
    delete_archive: bool,
    close_on_done: bool,
) -> Result<QuickSessionOptions, String> {
    // Session-scoped only: never silently overwrite persistent global defaults
    // in settings.json from the compact quick-extract popup.
    state.quick.open_folder.store(open_folder, Ordering::SeqCst);
    state
        .quick
        .delete_archive
        .store(delete_archive, Ordering::SeqCst);
    state
        .quick
        .close_on_done
        .store(close_on_done, Ordering::SeqCst);
    Ok(QuickSessionOptions {
        open_folder,
        delete_archive,
        close_on_done,
    })
}

#[tauri::command]
pub fn quick_start(
    app: AppHandle,
    state: State<'_, crate::AppState>,
    req: QuickStartRequest,
) -> Result<u64, String> {
    if req.files.is_empty() {
        return Err("文件列表为空".into());
    }
    if state
        .quick
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err("快速解压任务正在运行".into());
    }
    let guard = crate::RunningGuard::new(&state.quick.running);

    let mut effective_settings = crate::lock(&state.settings).clone();
    if let Some(layout) = req.layout {
        effective_settings.layout = layout;
    }

    let sevenzip = crate::ensure_sevenzip(&state)?;
    let one_time = req.password.as_deref().filter(|p| !p.is_empty());
    let passwords = crate::build_password_pool(one_time, req.remember_password)?;
    let inputs: Vec<PathBuf> = req.files.iter().map(PathBuf::from).collect();
    let recursive = effective_settings.recursive;
    let output_root = effective_settings.output_root.clone();

    let cfg = effective_settings.to_run_config(passwords, None);
    let cancel = CancelToken::new();
    let gate = state.quick.gate.clone();
    let attempt_id = crate::allocate_batch_id(&state, crate::ConflictWindow::Quick);
    let owner = crate::ResumeOwner::Quick {
        instance_id: state.quick.current_window_id(),
    };
    let conflict_handler = crate::make_conflict_handler(
        app.clone(),
        crate::EVENT_QUICK_CONFLICT_PROMPT,
        crate::ConflictWindow::Quick,
        attempt_id,
        cancel.clone(),
        gate.clone(),
    );
    let engine = Arc::new(
        Engine::new(SevenZip::new(sevenzip.exe.clone()), cfg)
            .with_conflict_handler(Some(conflict_handler)),
    );
    *crate::lock(&state.quick.cancel) = cancel.clone();
    state.quick.gate.resume();
    state.quick.paused.store(false, Ordering::SeqCst);

    let handle = app.clone();
    let recover = app.clone();

    crate::append_log_line(&format!(
        "快速解压准备扫描：attempt={attempt_id} 输入 {} 项",
        inputs.len()
    ));

    std::thread::Builder::new()
        .name("anyzip-quick".into())
        .spawn(move || {
            let _ = handle.emit(
                EVENT_QUICK_PLAN,
                &QuickPlanPayload {
                    attempt_id,
                    scanning: true,
                    tasks: Vec::new(),
                },
            );
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (scanned, split_index, scan_cancelled) = scan_inputs_streaming(
                    &inputs,
                    recursive,
                    output_root.as_deref(),
                    usize::MAX,
                    &cancel,
                    |_, _, _| {},
                );
                let planned: Vec<crate::ScannedEntryDto> = scanned
                    .iter()
                    .map(|e| crate::ScannedEntryDto {
                        path: crate::display_path(&e.path),
                        size: e.size,
                        split: e.split.clone(),
                    })
                    .collect();
                let files: Vec<PathBuf> = scanned.into_iter().map(|e| e.path).collect();
                let total = files.len();

                if scan_cancelled || cancel.is_cancelled() {
                    let _ = handle.emit(
                        EVENT_QUICK_PLAN,
                        &QuickPlanPayload {
                            attempt_id,
                            scanning: false,
                            tasks: Vec::new(),
                        },
                    );
                    let st = handle.state::<crate::AppState>();
                    st.quick.running.store(false, Ordering::SeqCst);
                    st.quick.paused.store(false, Ordering::SeqCst);
                    crate::cancel_pending_conflicts_for_batch(
                        &handle,
                        &st,
                        crate::ConflictWindow::Quick,
                        attempt_id,
                    );
                    let mut cancelled_summary = Summary::default();
                    cancelled_summary.total = total;
                    cancelled_summary.cancelled = total;
                    crate::append_log_urgent(&format!(
                        "快速解压在扫描阶段已取消：attempt={attempt_id}"
                    ));
                    crate::logger::flush();
                    let _ = handle.emit(
                        EVENT_QUICK_DONE,
                        &QuickDonePayload {
                            attempt_id,
                            summary: cancelled_summary,
                            open_targets: Vec::new(),
                            deleted_count: 0,
                            delete_errors: Vec::new(),
                            outcomes: Vec::new(),
                        },
                    );
                    return;
                }

                let planned_splits: std::collections::HashMap<PathBuf, unpack::SplitGroupInfo> =
                    planned
                        .iter()
                        .filter_map(|e| {
                            e.split.as_ref().map(|s| {
                                (
                                    unpack::util::normalize_path_key(Path::new(&e.path)),
                                    s.clone(),
                                )
                            })
                        })
                        .collect();
                let _ = handle.emit(
                    EVENT_QUICK_PLAN,
                    &QuickPlanPayload {
                        attempt_id,
                        scanning: false,
                        tasks: planned,
                    },
                );

                if files.is_empty() {
                    let st = handle.state::<crate::AppState>();
                    st.quick.running.store(false, Ordering::SeqCst);
                    st.quick.paused.store(false, Ordering::SeqCst);
                    crate::cancel_pending_conflicts_for_batch(
                        &handle,
                        &st,
                        crate::ConflictWindow::Quick,
                        attempt_id,
                    );
                    crate::append_log_urgent(&format!(
                        "快速解压未找到可处理的文件：attempt={attempt_id}"
                    ));
                    crate::logger::flush();
                    let _ = handle.emit(
                        EVENT_QUICK_DONE,
                        &QuickDonePayload {
                            attempt_id,
                            summary: Summary::default(),
                            open_targets: Vec::new(),
                            deleted_count: 0,
                            delete_errors: vec!["没有找到可处理的文件".into()],
                            outcomes: Vec::new(),
                        },
                    );
                    return;
                }

                crate::append_log_line(&format!(
                    "快速解压开始：attempt={attempt_id} 共 {total} 个逻辑任务（目录读取={}）",
                    split_index.dir_read_count()
                ));
                run_quick_thread(
                    handle,
                    engine,
                    files,
                    Arc::new(split_index),
                    planned_splits,
                    cancel,
                    gate,
                    attempt_id,
                    total,
                    owner,
                );
            }));
            if result.is_err() {
                crate::append_log_urgent("快速解压线程 panic：已释放运行标志");
                let st = recover.state::<crate::AppState>();
                st.quick.running.store(false, Ordering::SeqCst);
                st.quick.paused.store(false, Ordering::SeqCst);
                crate::cancel_pending_conflicts_for_batch(
                    &recover,
                    &st,
                    crate::ConflictWindow::Quick,
                    attempt_id,
                );
                let fallback = Summary::default();
                crate::logger::flush();
                let _ = recover.emit(
                    EVENT_QUICK_DONE,
                    &QuickDonePayload {
                        attempt_id,
                        summary: fallback,
                        open_targets: Vec::new(),
                        deleted_count: 0,
                        delete_errors: vec!["快速解压线程发生内部异常".into()],
                        outcomes: Vec::new(),
                    },
                );
            }
        })
        .map_err(|e| format!("无法启动快速解压线程：{e}"))?;

    guard.disarm();
    Ok(attempt_id)
}

#[allow(clippy::too_many_arguments)]
fn run_quick_thread(
    handle: AppHandle,
    engine: Arc<Engine>,
    files: Vec<PathBuf>,
    split_index: Arc<SplitIndex>,
    planned_splits: std::collections::HashMap<PathBuf, unpack::SplitGroupInfo>,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
    attempt_id: u64,
    total: usize,
    owner: crate::ResumeOwner,
) {
    let outcomes: Arc<Mutex<Vec<TaskOutcome>>> = Arc::new(Mutex::new(Vec::new()));
    let sink: Sink = {
        let handle = handle.clone();
        let outcomes = outcomes.clone();
        Arc::new(move |event: TaskEvent| {
            crate::log_task_event(&event);
            if let TaskEvent::TaskFinished { outcome, .. } = &event {
                if let Some(pending) = &outcome.nested_pending {
                    let _ = crate::store_pending_resume_for_owner(&handle, pending, owner);
                }
                crate::lock(&outcomes).push(outcome.clone());
            }
            let _ = handle.emit(
                EVENT_QUICK_TASK,
                &QuickTaskPayload {
                    attempt_id,
                    event,
                },
            );
        })
    };

    let mut batch_panicked = false;
    let summary = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tauri::async_runtime::block_on(run_batch_with_index(
            engine,
            files,
            split_index,
            cancel,
            gate,
            sink,
        ))
    })) {
        Ok(s) => s,
        Err(_) => {
            batch_panicked = true;
            let mut fallback = Summary::default();
            fallback.total = total;
            fallback.failed = total;
            fallback
        }
    };

    let state = handle.state::<crate::AppState>();
    state.quick.running.store(false, Ordering::SeqCst);
    state.quick.paused.store(false, Ordering::SeqCst);
    crate::cancel_pending_conflicts_for_batch(
        &handle,
        &state,
        crate::ConflictWindow::Quick,
        attempt_id,
    );

    let captured = std::mem::take(&mut *crate::lock(&outcomes));
    crate::record_history_outcomes(&handle, &captured, "quick");
    let open_targets = if !batch_panicked && summary.cancelled == 0 {
        resolve_open_targets(&captured)
    } else {
        Vec::new()
    };

    let mut deleted_count = 0usize;
    let mut delete_errors = Vec::new();
    let want_delete = state.quick.delete_archive.load(Ordering::SeqCst);
    let want_open = state.quick.open_folder.load(Ordering::SeqCst);

    if !batch_panicked && summary.cancelled == 0 && want_delete {
        let sources = collect_sources_to_delete(&captured);
        if !sources.is_empty() {
            match move_paths_to_trash(&sources) {
                Ok(n) => {
                    deleted_count = n;
                    let trash_name = if cfg!(target_os = "macos") {
                        "废纸篓"
                    } else {
                        "回收站"
                    };
                    crate::append_log_line(&format!(
                        "快速解压：已将 {n} 个源压缩文件移至{trash_name}"
                    ));
                }
                Err(err) => {
                    crate::append_log_urgent(&format!("快速解压删除源文件失败：{err}"));
                    delete_errors.push(err);
                }
            }
        }
    }

    let auto_open_safe = !batch_panicked
        && summary.cancelled == 0
        && summary.failed == 0
        && summary.needs_password == 0
        && summary.partial_success == 0
        && !captured
            .iter()
            .any(|o| o.integrity_issues || crate::has_actionable_warning(&o.warnings));
    if auto_open_safe && want_open {
        for target in &open_targets {
            if let Err(err) = open_folder_or_select(target) {
                crate::append_log_urgent(&format!("快速解压自动打开目标失败：{err}"));
            }
        }
    }

    let briefs = captured
        .into_iter()
        .map(|o| {
            let split_override = planned_splits
                .get(&unpack::util::normalize_path_key(&o.path))
                .cloned();
            outcome_to_brief(o, split_override)
        })
        .collect();

    let payload = QuickDonePayload {
        attempt_id,
        summary: summary.clone(),
        open_targets: open_targets
            .iter()
            .map(|p| crate::display_path(p))
            .collect(),
        deleted_count,
        delete_errors,
        outcomes: briefs,
    };

    crate::append_log_urgent(&format!(
        "快速解压结束：attempt={attempt_id} success={} partial_success={} skipped={} needs_password={} failed={} cancelled={} deleted={}",
        summary.success,
        summary.partial_success,
        summary.skipped,
        summary.needs_password,
        summary.failed,
        summary.cancelled,
        deleted_count
    ));
    crate::logger::flush();
    let _ = handle.emit(EVENT_QUICK_DONE, &payload);
}

#[tauri::command]
pub fn quick_pause(state: State<'_, crate::AppState>) -> Result<(), String> {
    if !state.quick.running.load(Ordering::SeqCst) {
        return Err("当前没有运行中的快速解压任务".into());
    }
    state.quick.gate.pause();
    state.quick.paused.store(true, Ordering::SeqCst);
    Ok(())
}

#[tauri::command]
pub fn quick_resume(state: State<'_, crate::AppState>) -> Result<(), String> {
    state.quick.paused.store(false, Ordering::SeqCst);
    state.quick.gate.resume();
    Ok(())
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickResumeNestedRequest {
    pub resume_id: String,
    pub password: Option<String>,
    pub remember_password: bool,
}

#[tauri::command]
pub fn quick_resume_nested(
    app: AppHandle,
    state: State<'_, crate::AppState>,
    req: QuickResumeNestedRequest,
) -> Result<u64, String> {
    let (trusted, flight_guard) =
        crate::acquire_pending_resume_for_flight(&state, &req.resume_id)?;
    if state
        .quick
        .running
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        drop(flight_guard);
        return Err("快速解压任务正在运行".into());
    }
    let guard = crate::RunningGuard::new(&state.quick.running);
    let effective_settings = crate::lock(&state.settings).clone();
    let sevenzip = crate::ensure_sevenzip(&state)?;
    let one_time = req.password.as_deref().filter(|p| !p.is_empty());
    let passwords = crate::build_password_pool(one_time, req.remember_password)?;
    let cfg = effective_settings.to_run_config(passwords, None);
    let cancel = CancelToken::new();
    let gate = state.quick.gate.clone();
    let attempt_id = crate::allocate_batch_id(&state, crate::ConflictWindow::Quick);
    let owner = crate::ResumeOwner::Quick {
        instance_id: state.quick.current_window_id(),
    };
    let conflict_handler = crate::make_conflict_handler(
        app.clone(),
        crate::EVENT_QUICK_CONFLICT_PROMPT,
        crate::ConflictWindow::Quick,
        attempt_id,
        cancel.clone(),
        gate.clone(),
    );
    let engine = Arc::new(
        Engine::new(SevenZip::new(sevenzip.exe.clone()), cfg)
            .with_conflict_handler(Some(conflict_handler)),
    );
    *crate::lock(&state.quick.cancel) = cancel.clone();
    state.quick.gate.resume();
    state.quick.paused.store(false, Ordering::SeqCst);

    let entry = trusted.resume_entry.clone();
    let split_info = split::discover(&entry).map(|f| f.to_group_info());
    let size = split_info
        .as_ref()
        .map(|s| s.total_bytes)
        .unwrap_or_else(|| std::fs::metadata(&entry).map(|m| m.len()).unwrap_or(0));
    let _ = app.emit(
        EVENT_QUICK_PLAN,
        &QuickPlanPayload {
            attempt_id,
            scanning: false,
            tasks: vec![crate::ScannedEntryDto {
                path: crate::display_path(&entry),
                size,
                split: split_info.clone(),
            }],
        },
    );

    let handle = app.clone();
    let recover = app.clone();

    std::thread::Builder::new()
        .name("anyzip-quick-resume".into())
        .spawn(move || {
            let _flight_guard = flight_guard;
            let started = std::time::Instant::now();
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let sink_handle = handle.clone();
                let mut emit = |ev: TaskEvent| {
                    crate::log_task_event(&ev);
                    let _ = sink_handle.emit(
                        EVENT_QUICK_TASK,
                        &QuickTaskPayload {
                            attempt_id,
                            event: ev,
                        },
                    );
                };
                emit(TaskEvent::TaskQueued {
                    id: 1,
                    path: entry,
                    size,
                    split: split_info.clone(),
                });
                let outcome = tauri::async_runtime::block_on(engine.resume_nested(
                    1,
                    &trusted,
                    &cancel,
                    &gate,
                    &mut emit,
                ));
                crate::finalize_pending_resume_lifetime(&handle, &trusted, &outcome, owner);
                emit(TaskEvent::TaskFinished {
                    id: 1,
                    outcome: outcome.clone(),
                });
                let mut summary = Summary::default();
                summary.record(&outcome);
                summary.elapsed_ms = started.elapsed().as_millis() as u64;
                let st = handle.state::<crate::AppState>();
                st.quick.running.store(false, Ordering::SeqCst);
                st.quick.paused.store(false, Ordering::SeqCst);
                crate::cancel_pending_conflicts_for_batch(
                    &handle,
                    &st,
                    crate::ConflictWindow::Quick,
                    attempt_id,
                );
                crate::record_history_outcomes(&handle, &[outcome.clone()], "quick");
                let open_targets = if summary.cancelled == 0 {
                    resolve_open_targets(std::slice::from_ref(&outcome))
                } else {
                    Vec::new()
                };
                let brief = outcome_to_brief(outcome, split_info);
                crate::logger::flush();
                let _ = handle.emit(
                    EVENT_QUICK_DONE,
                    &QuickDonePayload {
                        attempt_id,
                        summary,
                        open_targets: open_targets
                            .iter()
                            .map(|p| crate::display_path(p))
                            .collect(),
                        deleted_count: 0,
                        delete_errors: Vec::new(),
                        outcomes: vec![brief],
                    },
                );
            }));
            if result.is_err() {
                crate::append_log_urgent("快速续接线程 panic：已释放运行标志");
                let st = recover.state::<crate::AppState>();
                st.quick.running.store(false, Ordering::SeqCst);
                st.quick.paused.store(false, Ordering::SeqCst);
                crate::cancel_pending_conflicts_for_batch(
                    &recover,
                    &st,
                    crate::ConflictWindow::Quick,
                    attempt_id,
                );
                let mut fallback = Summary::default();
                fallback.total = 1;
                fallback.failed = 1;
                crate::logger::flush();
                let _ = recover.emit(
                    EVENT_QUICK_DONE,
                    &QuickDonePayload {
                        attempt_id,
                        summary: fallback,
                        open_targets: Vec::new(),
                        deleted_count: 0,
                        delete_errors: vec!["快速续接解压线程发生内部异常".into()],
                        outcomes: Vec::new(),
                    },
                );
            }
        })
        .map_err(|e| format!("无法启动快速续接线程：{e}"))?;

    guard.disarm();
    Ok(attempt_id)
}

#[tauri::command]
pub fn quick_cancel(app: AppHandle, state: State<'_, crate::AppState>) -> Result<(), String> {
    crate::lock(&state.quick.cancel).cancel();
    state.quick.paused.store(false, Ordering::SeqCst);
    state.quick.gate.resume();
    crate::cancel_pending_conflicts_for_window(&app, &state, crate::ConflictWindow::Quick);
    Ok(())
}

/// Resolve the exact on-disk path for manual "打开文件夹" reveal of a single
/// outcome, INCLUDING cancelled/failed runs that committed files before stopping.
/// Never used to grant auto-open, auto-trash, or auto-close eligibility.
pub fn resolve_outcome_reveal_target(outcome: &TaskOutcome) -> Option<PathBuf> {
    let existing_outputs: Vec<PathBuf> = outcome
        .outputs
        .iter()
        .filter(|p| p.exists())
        .cloned()
        .collect();
    if existing_outputs.len() == 1 {
        return Some(existing_outputs[0].clone());
    }
    if existing_outputs.len() > 1 {
        return outcome
            .dest
            .as_ref()
            .filter(|d| d.exists())
            .cloned()
            .or_else(|| existing_outputs[0].parent().map(Path::to_path_buf));
    }
    if outcome.files == 0 {
        return None;
    }
    let dest = outcome.dest.as_ref()?;
    let mut target = dest.clone();
    if let Some(det) = outcome.detection.as_ref() {
        if det.top_level.len() == 1 {
            let single = dest.join(&det.top_level[0]);
            if single.exists() {
                target = single;
            }
        }
    }
    if target.exists() {
        Some(target)
    } else if dest.exists() {
        Some(dest.clone())
    } else {
        None
    }
}

/// Filter follow-up open paths received while a quick-extract batch chain is
/// active so duplicate members of an already-covered split family (or identical
/// standalone files) are not dispatched twice, while newly filled missing
/// volumes, different-directory same-name families, and independent archives pass.
pub fn filter_followup_inputs(
    inputs: &[PathBuf],
    recursive: bool,
    output_root: Option<&Path>,
    covered_families: &[CoveredFamilyInput],
    covered_paths: &[PathBuf],
) -> QuickFilterFollowupResult {
    let mut fam_map = std::collections::HashMap::<String, (usize, bool)>::new();
    for fam in covered_families {
        if !fam.family_id.is_empty() {
            fam_map
                .entry(fam.family_id.clone())
                .and_modify(|cur| {
                    cur.0 = cur.0.max(fam.volume_count);
                    cur.1 = cur.1 && fam.had_missing;
                })
                .or_insert((fam.volume_count, fam.had_missing));
        }
    }
    let path_set: HashSet<PathBuf> = covered_paths
        .iter()
        .map(|p| unpack::util::normalize_path_key(p))
        .collect();
    let cancel = CancelToken::new();
    let (scanned, _, _) = scan_inputs_streaming(
        inputs,
        recursive,
        output_root,
        usize::MAX,
        &cancel,
        |_, _, _| {},
    );
    let mut remaining_paths = Vec::new();
    let mut seen_out = HashSet::<PathBuf>::new();
    let mut skipped_count = 0usize;
    for entry in scanned {
        if let Some(split) = &entry.split {
            if let Some(&(prev_count, prev_had_missing)) = fam_map.get(&split.family_id) {
                let refilled = prev_had_missing
                    && (split.volumes.len() > prev_count || split.missing_hint.is_none());
                if !refilled {
                    skipped_count += 1;
                    continue;
                }
            }
            let norm = unpack::util::normalize_path_key(&entry.path);
            if seen_out.insert(norm) {
                remaining_paths.push(crate::display_path(&entry.path));
            }
        } else {
            let norm = unpack::util::normalize_path_key(&entry.path);
            if path_set.contains(&norm) {
                skipped_count += 1;
                continue;
            }
            if seen_out.insert(norm) {
                remaining_paths.push(crate::display_path(&entry.path));
            }
        }
    }
    QuickFilterFollowupResult {
        remaining_paths,
        skipped_count,
    }
}

fn outcome_to_brief(
    o: TaskOutcome,
    split_override: Option<unpack::SplitGroupInfo>,
) -> QuickOutcomeBrief {
    let reveal_target = resolve_outcome_reveal_target(&o).map(|p| crate::display_path(&p));
    let key = crate::display_path(&o.path);
    let format = o.detection.as_ref().and_then(|d| {
        d.format
            .clone()
            .filter(|s| !s.is_empty())
            .or_else(|| (!d.container.is_empty()).then(|| d.container.clone()))
    });
    let split = split_override.or_else(|| {
        if o.related_paths.len() > 1 {
            split::discover(&o.path).map(|f| f.to_group_info())
        } else {
            None
        }
    });
    QuickOutcomeBrief {
        task_id: o.task_id,
        key: key.clone(),
        path: key,
        status: o.status,
        dest: o.dest.as_deref().map(crate::display_path),
        reveal_target,
        reason: o.reason,
        format,
        split,
        files: o.files,
        bytes: o.bytes,
        skipped_files: o.skipped_files,
        renamed_items: o.renamed_items,
        outputs: o.outputs.iter().map(|p| crate::display_path(p)).collect(),
        warnings: o.warnings,
        integrity_issues: o.integrity_issues,
        nested_pending: o.nested_pending,
    }
}

#[tauri::command]
pub fn quick_filter_followup(
    state: State<'_, crate::AppState>,
    req: QuickFilterFollowupRequest,
) -> QuickFilterFollowupResult {
    let (recursive, output_root) = {
        let s = crate::lock(&state.settings);
        (s.recursive, s.output_root.clone())
    };
    let inputs: Vec<PathBuf> = req.paths.iter().map(PathBuf::from).collect();
    let covered_paths: Vec<PathBuf> = req.covered_paths.iter().map(PathBuf::from).collect();
    filter_followup_inputs(
        &inputs,
        recursive,
        output_root.as_deref(),
        &req.covered_families,
        &covered_paths,
    )
}

#[tauri::command]
pub fn open_folder_target(path: String) -> Result<(), String> {
    open_folder_or_select(Path::new(&path))
}

#[tauri::command]
pub fn show_main_window(app: AppHandle) {
    crate::focus_main_window(&app);
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyzip_unpack_core::Detection;

    fn temp_dir(tag: &str) -> PathBuf {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "anyzip-quick-{tag}-{}-{stamp}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn collect_sources_to_delete_respects_status_and_split_volumes() {
        let dir = temp_dir("delete-sources");
        let a = dir.join("ok.zip");
        let v1 = dir.join("split.7z.001");
        let v2 = dir.join("split.7z.002");
        let bad = dir.join("bad.rar");
        let skip = dir.join("skip.zip");
        let zero = dir.join("empty.zip");
        let partial = dir.join("partial.zip");
        let warned = dir.join("warned.zip");
        let skipped_some = dir.join("skipped_some.zip");
        let missing_out = dir.join("missing_out.zip");
        for f in [
            &a,
            &v1,
            &v2,
            &bad,
            &skip,
            &zero,
            &partial,
            &warned,
            &skipped_some,
            &missing_out,
        ] {
            std::fs::write(f, b"x").unwrap();
        }
        let out_a = dir.join("out_a.txt");
        let out_v = dir.join("out_v.bin");
        let out_p = dir.join("out_p.txt");
        let out_w = dir.join("out_w.txt");
        let out_s = dir.join("out_s.txt");
        for f in [&out_a, &out_v, &out_p, &out_w, &out_s] {
            std::fs::write(f, b"ok").unwrap();
        }

        let outcomes = vec![
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: a.clone(),
                files: 1,
                outputs: vec![out_a],
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: v1.clone(),
                related_paths: vec![v1.clone(), v2.clone()],
                files: 1,
                outputs: vec![out_v],
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Failed),
                path: bad.clone(),
                files: 1,
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Skipped),
                path: skip.clone(),
                files: 2,
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: zero.clone(),
                files: 0,
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::PartialSuccess),
                path: partial,
                files: 1,
                outputs: vec![out_p],
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: warned,
                files: 1,
                integrity_issues: true,
                outputs: vec![out_w],
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: skipped_some,
                files: 1,
                skipped_files: 1,
                outputs: vec![out_s],
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: missing_out,
                files: 1,
                outputs: vec![dir.join("does-not-exist.txt")],
                ..Default::default()
            },
        ];

        let collected = collect_sources_to_delete(&outcomes);
        assert_eq!(collected, vec![a, v1, v2]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_open_targets_prefers_recorded_outputs_and_caps_at_three() {
        let dir = temp_dir("open-targets");
        let dest1 = dir.join("d1");
        let inner_dir = dest1.join("pkg");
        std::fs::create_dir_all(&inner_dir).unwrap();

        let dest2 = dir.join("d2");
        std::fs::create_dir_all(&dest2).unwrap();
        let renamed_file = dest2.join("readme (1).txt");
        std::fs::write(&renamed_file, b"hi").unwrap();

        let dest3 = dir.join("d3");
        std::fs::create_dir_all(&dest3).unwrap();
        let partial_file = dest3.join("kept.7z");
        std::fs::write(&partial_file, b"kept").unwrap();
        let dest4 = dir.join("d4");
        std::fs::create_dir_all(&dest4).unwrap();

        let outcomes = vec![
            TaskOutcome {
                status: Some(TaskStatus::Success),
                dest: Some(dest1.clone()),
                detection: Some(Detection {
                    top_level: vec!["pkg".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                dest: Some(dest2.clone()),
                files: 1,
                outputs: vec![renamed_file.clone()],
                detection: Some(Detection {
                    top_level: vec!["readme.txt".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::PartialSuccess),
                dest: Some(dest3.clone()),
                files: 1,
                outputs: vec![partial_file.clone()],
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                dest: Some(dest4),
                ..Default::default()
            },
        ];

        let targets = resolve_open_targets(&outcomes);
        assert_eq!(targets, vec![inner_dir, renamed_file, partial_file]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn encode_double_null_utf16_strips_verbatim_prefix() {
        assert_eq!(strip_verbatim_prefix(r"\\?\C:\Temp\a.zip"), r"C:\Temp\a.zip");
        assert_eq!(
            strip_verbatim_prefix(r"\\?\UNC\server\share\a.zip"),
            r"\\server\share\a.zip"
        );
        let wide = encode_double_null_utf16(&[PathBuf::from(r"\\?\C:\a.zip")]);
        assert!(wide.ends_with(&[0, 0]));
        let decoded = String::from_utf16_lossy(&wide[..wide.len() - 2]);
        assert_eq!(decoded, r"C:\a.zip");
    }

    #[test]
    fn move_paths_to_trash_empty_is_noop() {
        assert_eq!(move_paths_to_trash(&[]).unwrap(), 0);
    }

    #[test]
    fn absolutize_paths_skips_empty_and_prepends_cwd_for_relative() {
        let abs = std::env::temp_dir().join("already-abs.zip");
        let resolved = absolutize_paths(&[
            PathBuf::from(""),
            PathBuf::from("-odd.zip"),
            abs.clone(),
        ])
        .unwrap();
        assert_eq!(resolved.len(), 2);
        assert!(resolved[0].is_absolute());
        assert!(!resolved[0].to_string_lossy().starts_with('-'));
        assert_eq!(resolved[1], abs);
    }

    #[test]
    fn r03_filter_followup_inputs_dedups_same_family_and_allows_refill_or_new() {
        let dir = temp_dir("r03-followup");
        let dir_a = dir.join("a");
        let dir_b = dir.join("b");
        std::fs::create_dir_all(&dir_a).unwrap();
        std::fs::create_dir_all(&dir_b).unwrap();
        for name in ["group.7z.001", "group.7z.002", "group.7z.003", "new.zip"] {
            std::fs::write(dir_a.join(name), b"1").unwrap();
        }
        for name in ["group.7z.001", "group.7z.002", "group.7z.003"] {
            std::fs::write(dir_b.join(name), b"2").unwrap();
        }

        let fam_a = split::discover(&dir_a.join("group.7z.001")).unwrap();
        let covered_complete = vec![CoveredFamilyInput {
            family_id: fam_a.family_id(),
            volume_count: 3,
            had_missing: false,
        }];
        let res = filter_followup_inputs(
            &[dir_a.join("group.7z.003"), dir_a.join("new.zip")],
            true,
            None,
            &covered_complete,
            &[],
        );
        assert_eq!(res.skipped_count, 1);
        assert_eq!(res.remaining_paths.len(), 1);
        assert!(res.remaining_paths[0].ends_with("new.zip"));

        // Different directory same-named family must pass.
        let res_b = filter_followup_inputs(
            &[dir_b.join("group.7z.002")],
            true,
            None,
            &covered_complete,
            &[],
        );
        assert_eq!(res_b.skipped_count, 0);
        assert_eq!(res_b.remaining_paths.len(), 1);

        // Previously missing family refreshed with newly added volume must pass.
        let covered_missing = vec![CoveredFamilyInput {
            family_id: fam_a.family_id(),
            volume_count: 2,
            had_missing: true,
        }];
        let res_refill = filter_followup_inputs(
            &[dir_a.join("group.7z.001")],
            true,
            None,
            &covered_missing,
            &[],
        );
        assert_eq!(res_refill.skipped_count, 0);
        assert_eq!(res_refill.remaining_paths.len(), 1);

        // Covered standalone path is skipped.
        let res_single = filter_followup_inputs(
            &[dir_a.join("new.zip")],
            true,
            None,
            &[],
            &[dir_a.join("new.zip")],
        );
        assert_eq!(res_single.skipped_count, 1);
        assert!(res_single.remaining_paths.is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r06_resolve_outcome_reveal_target_supports_partial_cancel_and_renamed_outputs() {
        let dir = temp_dir("r06-reveal");
        let a = dir.join("a.txt");
        let renamed = dir.join("file000 (1).txt");
        std::fs::write(&a, b"abcd").unwrap();
        std::fs::write(&renamed, b"hello").unwrap();

        let cancelled_with_write = TaskOutcome {
            status: Some(TaskStatus::Cancelled),
            dest: Some(dir.clone()),
            files: 1,
            bytes: 4,
            outputs: vec![a.clone()],
            ..Default::default()
        };
        assert_eq!(
            resolve_outcome_reveal_target(&cancelled_with_write),
            Some(a)
        );
        assert!(collect_sources_to_delete(&[cancelled_with_write]).is_empty());

        let cancelled_zero = TaskOutcome {
            status: Some(TaskStatus::Cancelled),
            dest: Some(dir.clone()),
            files: 0,
            bytes: 0,
            outputs: Vec::new(),
            ..Default::default()
        };
        assert_eq!(resolve_outcome_reveal_target(&cancelled_zero), None);

        let renamed_ok = TaskOutcome {
            status: Some(TaskStatus::Success),
            dest: Some(dir.clone()),
            files: 1,
            bytes: 5,
            outputs: vec![renamed.clone()],
            ..Default::default()
        };
        assert_eq!(resolve_outcome_reveal_target(&renamed_ok), Some(renamed));

        let missing_out = TaskOutcome {
            status: Some(TaskStatus::Failed),
            dest: Some(dir.join("gone")),
            files: 1,
            bytes: 5,
            outputs: vec![dir.join("gone/x.txt")],
            ..Default::default()
        };
        assert_eq!(resolve_outcome_reveal_target(&missing_out), None);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r06_outcome_to_brief_binds_format_and_split_info() {
        let dir = temp_dir("r06-brief");
        let p = dir.join("single.zip");
        std::fs::write(&p, b"zip").unwrap();
        let o = TaskOutcome {
            task_id: 2,
            status: Some(TaskStatus::Success),
            path: p.clone(),
            files: 1,
            bytes: 3,
            detection: Some(Detection {
                format: Some("zip".into()),
                container: "zip".into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let brief = outcome_to_brief(o, None);
        assert_eq!(brief.format.as_deref(), Some("zip"));
        assert!(brief.split.is_none());

        let unknown = TaskOutcome {
            task_id: 3,
            status: Some(TaskStatus::Failed),
            path: p,
            detection: None,
            ..Default::default()
        };
        let brief_u = outcome_to_brief(unknown, None);
        assert!(brief_u.format.is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn quick_session_options_do_not_mutate_settings_and_reset_on_sync() {
        let mut settings = unpack::Settings::default();
        settings.quick_open_folder = false;
        settings.quick_delete_archive = false;
        settings.quick_close_on_done = false;

        let quick = QuickState::new(&settings);
        quick.open_folder.store(true, Ordering::SeqCst);
        quick.delete_archive.store(true, Ordering::SeqCst);
        quick.close_on_done.store(true, Ordering::SeqCst);

        assert!(!settings.quick_open_folder);
        assert!(!settings.quick_delete_archive);
        assert!(!settings.quick_close_on_done);

        quick.sync_from_settings(&settings);
        assert!(!quick.open_folder.load(Ordering::SeqCst));
        assert!(!quick.delete_archive.load(Ordering::SeqCst));
        assert!(!quick.close_on_done.load(Ordering::SeqCst));
    }
}
