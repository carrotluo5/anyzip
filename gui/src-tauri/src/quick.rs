//! Independent Bandizip-style compact progress popup (`quick-extract` window)
//! plus post-extraction "open folder" and "move source archive(s) to Trash"
//! actions.
//!
//! Runs on its own Tauri WebviewWindow (`index.html?window=quick`) and background
//! thread (`anyzip-quick`) so double-clicking an archive or invoking a right-click
//! action when the main window is hidden does not flash or block the main queue.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, State};
use anyzip_unpack_core as unpack;
use anyzip_unpack_core::{
    expand_inputs, run_batch, CancelToken, Engine, LayoutPolicy, PauseGate, SevenZip, Sink,
    Summary, TaskEvent, TaskOutcome, TaskStatus,
};

pub const QUICK_WINDOW_LABEL: &str = "quick-extract";
pub const EVENT_QUICK_TASK: &str = "anyzip://quick-event";
pub const EVENT_QUICK_DONE: &str = "anyzip://quick-done";
pub const EVENT_QUICK_OPEN: &str = "anyzip://quick-open";
pub const EVENT_SETTINGS_CHANGED: &str = "anyzip://settings-changed";

pub struct QuickState {
    pub running: AtomicBool,
    pub paused: AtomicBool,
    pub cancel: Mutex<CancelToken>,
    pub gate: Arc<PauseGate>,
    pub pending_open: Mutex<Vec<crate::OpenPathsPayload>>,
    pub frontend_ready: AtomicBool,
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
            pending_open: Mutex::new(Vec::new()),
            frontend_ready: AtomicBool::new(false),
            open_folder: AtomicBool::new(settings.quick_open_folder),
            delete_archive: AtomicBool::new(settings.quick_delete_archive),
            close_on_done: AtomicBool::new(settings.quick_close_on_done),
        }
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
    pub path: String,
    pub status: Option<TaskStatus>,
    pub dest: Option<String>,
    pub reason: Option<String>,
    pub files: usize,
}

#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickDonePayload {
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

    let settings_theme = crate::lock(&app.state::<crate::AppState>().settings).theme;
    let window = tauri::WebviewWindowBuilder::new(
        app,
        QUICK_WINDOW_LABEL,
        tauri::WebviewUrl::App("index.html?window=quick".into()),
    )
    .title("Anyzip 解压")
    .inner_size(468.0, 316.0)
    .center()
    .resizable(false)
    .maximizable(false)
    .minimizable(true)
    .decorations(!cfg!(target_os = "windows"))
    .visible(true)
    .build()
    .map_err(|e| format!("创建快速解压窗口失败：{e}"))?;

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
        }
        tauri::WindowEvent::Destroyed => {
            let state = app_for_event.state::<crate::AppState>();
            crate::lock(&state.quick.cancel).cancel();
            state.quick.paused.store(false, Ordering::SeqCst);
            state.quick.gate.resume();
            state.quick.frontend_ready.store(false, Ordering::SeqCst);
            crate::lock(&state.quick.pending_open).clear();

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
    if state.quick.frontend_ready.load(Ordering::SeqCst) {
        if let Err(error) = app.emit(EVENT_QUICK_OPEN, &payload) {
            crate::append_log_line(&format!("推送快速解压路径失败，转入队列：{error}"));
            crate::lock(&state.quick.pending_open).push(payload);
        }
    } else {
        crate::lock(&state.quick.pending_open).push(payload);
    }
    Ok(())
}

// ========================================================================= post-actions

/// Collect source archive files safe to move to Recycle Bin / Trash after
/// extraction succeeds cleanly (`Success` with `files > 0`).
pub fn collect_sources_to_delete(outcomes: &[TaskOutcome]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for outcome in outcomes {
        if outcome.status != Some(TaskStatus::Success) || outcome.files == 0 {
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
/// after extraction succeeds.
pub fn resolve_open_targets(outcomes: &[TaskOutcome]) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for outcome in outcomes {
        if outcome.status != Some(TaskStatus::Success) {
            continue;
        }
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
        if !target.exists() {
            if dest.exists() {
                target = dest.clone();
            } else {
                continue;
            }
        }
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
    if !path.exists() {
        return Err(format!("目标路径不存在：{}", path.display()));
    }
    if path.is_dir() {
        #[cfg(target_os = "windows")]
        {
            std::process::Command::new("explorer.exe")
                .arg(path)
                .spawn()
                .map_err(|e| format!("无法打开文件夹：{e}"))?;
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        {
            std::process::Command::new("open")
                .arg(path)
                .spawn()
                .map_err(|e| format!("无法打开 Finder：{e}"))?;
            return Ok(());
        }
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            std::process::Command::new("xdg-open")
                .arg(path)
                .spawn()
                .map_err(|e| format!("无法打开文件管理器：{e}"))?;
            return Ok(());
        }
    }
    crate::reveal_path_impl(&path.to_string_lossy())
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
    state.quick.frontend_ready.store(true, Ordering::SeqCst);
    let mut pending = crate::lock(&state.quick.pending_open);
    std::mem::take(&mut *pending)
}

#[tauri::command]
pub fn quick_update_options(
    app: AppHandle,
    state: State<'_, crate::AppState>,
    open_folder: bool,
    delete_archive: bool,
    close_on_done: bool,
) -> Result<unpack::Settings, String> {
    state.quick.open_folder.store(open_folder, Ordering::SeqCst);
    state
        .quick
        .delete_archive
        .store(delete_archive, Ordering::SeqCst);
    state
        .quick
        .close_on_done
        .store(close_on_done, Ordering::SeqCst);

    let updated = {
        let mut settings = crate::lock(&state.settings);
        settings.quick_open_folder = open_folder;
        settings.quick_delete_archive = delete_archive;
        settings.quick_close_on_done = close_on_done;
        settings.save()?;
        settings.clone()
    };
    let _ = app.emit(EVENT_SETTINGS_CHANGED, &updated);
    Ok(updated)
}

#[tauri::command]
pub fn quick_start(
    app: AppHandle,
    state: State<'_, crate::AppState>,
    req: QuickStartRequest,
) -> Result<(), String> {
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
    let files = expand_inputs(
        &inputs,
        effective_settings.recursive,
        effective_settings.output_root.as_deref(),
    );
    if files.is_empty() {
        return Err("没有找到可处理的文件".into());
    }
    let total = files.len();

    let cfg = effective_settings.to_run_config(passwords, None);
    let engine = Arc::new(Engine::new(SevenZip::new(sevenzip.exe.clone()), cfg));
    let cancel = CancelToken::new();
    *crate::lock(&state.quick.cancel) = cancel.clone();
    state.quick.gate.resume();
    state.quick.paused.store(false, Ordering::SeqCst);

    let gate = state.quick.gate.clone();
    let handle = app.clone();
    let recover = app.clone();

    crate::append_log_line(&format!("快速解压开始：共 {total} 个文件"));

    std::thread::Builder::new()
        .name("anyzip-quick".into())
        .spawn(move || {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_quick_thread(handle, engine, files, cancel, gate, total);
            }));
            if result.is_err() {
                crate::append_log_line("快速解压线程 panic：已释放运行标志");
                let st = recover.state::<crate::AppState>();
                st.quick.running.store(false, Ordering::SeqCst);
                st.quick.paused.store(false, Ordering::SeqCst);
                let mut fallback = Summary::default();
                fallback.total = total;
                fallback.failed = total;
                let _ = recover.emit(
                    EVENT_QUICK_DONE,
                    &QuickDonePayload {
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
    Ok(())
}

fn run_quick_thread(
    handle: AppHandle,
    engine: Arc<Engine>,
    files: Vec<PathBuf>,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
    total: usize,
) {
    let outcomes: Arc<Mutex<Vec<TaskOutcome>>> = Arc::new(Mutex::new(Vec::new()));
    let sink: Sink = {
        let handle = handle.clone();
        let outcomes = outcomes.clone();
        Arc::new(move |event: TaskEvent| {
            crate::append_log_line(&crate::describe_task_event(&event));
            if let TaskEvent::TaskFinished { outcome, .. } = &event {
                crate::lock(&outcomes).push(outcome.clone());
            }
            let _ = handle.emit(EVENT_QUICK_TASK, &event);
        })
    };

    let summary = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tauri::async_runtime::block_on(run_batch(engine.clone(), files, cancel, gate, sink))
    })) {
        Ok(s) => s,
        Err(_) => {
            let mut fallback = Summary::default();
            fallback.total = total;
            fallback.failed = total;
            fallback
        }
    };

    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tauri::async_runtime::block_on(engine.save_processed());
    }));

    let state = handle.state::<crate::AppState>();
    state.quick.running.store(false, Ordering::SeqCst);
    state.quick.paused.store(false, Ordering::SeqCst);

    let captured = crate::lock(&outcomes).clone();
    let open_targets = if summary.cancelled == 0 {
        resolve_open_targets(&captured)
    } else {
        Vec::new()
    };

    let mut deleted_count = 0usize;
    let mut delete_errors = Vec::new();
    let want_delete = state.quick.delete_archive.load(Ordering::SeqCst);
    let want_open = state.quick.open_folder.load(Ordering::SeqCst);

    if summary.cancelled == 0 && want_delete {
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
                    crate::append_log_line(&format!("快速解压删除源文件失败：{err}"));
                    delete_errors.push(err);
                }
            }
        }
    }

    if summary.cancelled == 0 && want_open {
        for target in &open_targets {
            if let Err(err) = open_folder_or_select(target) {
                crate::append_log_line(&format!("快速解压自动打开目标失败：{err}"));
            }
        }
    }

    let briefs = captured
        .into_iter()
        .map(|o| QuickOutcomeBrief {
            path: crate::display_path(&o.path),
            status: o.status,
            dest: o.dest.as_deref().map(crate::display_path),
            reason: o.reason,
            files: o.files,
        })
        .collect();

    let payload = QuickDonePayload {
        summary: summary.clone(),
        open_targets: open_targets
            .iter()
            .map(|p| crate::display_path(p))
            .collect(),
        deleted_count,
        delete_errors,
        outcomes: briefs,
    };

    crate::append_log_line(&format!(
        "快速解压结束：success={} skipped={} needs_password={} failed={} cancelled={} deleted={}",
        summary.success,
        summary.skipped,
        summary.needs_password,
        summary.failed,
        summary.cancelled,
        deleted_count
    ));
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

#[tauri::command]
pub fn quick_cancel(state: State<'_, crate::AppState>) -> Result<(), String> {
    crate::lock(&state.quick.cancel).cancel();
    state.quick.paused.store(false, Ordering::SeqCst);
    state.quick.gate.resume();
    Ok(())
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
        for f in [&a, &v1, &v2, &bad, &skip, &zero] {
            std::fs::write(f, b"x").unwrap();
        }

        let outcomes = vec![
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: a.clone(),
                files: 3,
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                path: v1.clone(),
                related_paths: vec![v1.clone(), v2.clone()],
                files: 1,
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
        ];

        let collected = collect_sources_to_delete(&outcomes);
        assert_eq!(collected, vec![a, v1, v2]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_open_targets_handles_smart_single_child_and_caps_at_three() {
        let dir = temp_dir("open-targets");
        let dest1 = dir.join("d1");
        let inner_dir = dest1.join("pkg");
        std::fs::create_dir_all(&inner_dir).unwrap();

        let dest2 = dir.join("d2");
        std::fs::create_dir_all(&dest2).unwrap();
        let single_file = dest2.join("readme.txt");
        std::fs::write(&single_file, b"hi").unwrap();

        let dest3 = dir.join("d3");
        std::fs::create_dir_all(&dest3).unwrap();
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
                detection: Some(Detection {
                    top_level: vec!["readme.txt".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                dest: Some(dest3.clone()),
                detection: Some(Detection {
                    top_level: vec!["a".into(), "b".into()],
                    ..Default::default()
                }),
                ..Default::default()
            },
            TaskOutcome {
                status: Some(TaskStatus::Success),
                dest: Some(dest4),
                ..Default::default()
            },
        ];

        let targets = resolve_open_targets(&outcomes);
        assert_eq!(targets, vec![inner_dir, single_file, dest3]);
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
}
