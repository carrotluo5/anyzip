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

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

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
    expand_inputs, run_batch, CancelToken, Detection, Engine, PauseGate, ProcessedStore, Settings,
    SevenZip, Sink, Summary, TaskEvent, TaskStatus, LEGACY_TMP_PREFIX, TMP_PREFIX,
};

pub const EVENT_TASK: &str = "anyzip://event";
pub const EVENT_DONE: &str = "anyzip://done";
pub const EVENT_OPEN_PATHS: &str = "anyzip://open-paths";

mod integration;
mod quick;
mod updater;

/// Sub-directory of the configuration directory that holds the persistent log.
const LOG_DIR_NAME: &str = "logs";
/// Persistent GUI log file name; rotated to anyzip.log.1 once it grows
/// past LOG_MAX_BYTES.
const LOG_FILE_NAME: &str = "anyzip.log";
/// Log rotation threshold (2 MiB); exactly one previous file is kept.
const LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;

/// Serializes log writes/rotation between the UI thread, the batch worker and
/// command handlers.
static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Resolved bundled 7-Zip binary + its reported version (resolved once at
/// startup; `None` when no binary could be found at all).
#[derive(Clone, Debug)]
pub(crate) struct SevenZipInfo {
    pub(crate) exe: PathBuf,
    pub(crate) version: String,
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
    /// Queued path open requests received before the frontend finishes mounting.
    pending_open_requests: Mutex<Vec<OpenPathsPayload>>,
    /// Flips to true once the frontend drains initial open requests and listens
    /// for `EVENT_OPEN_PATHS`.
    frontend_ready: AtomicBool,
    /// Independent quick-extract popup state.
    pub(crate) quick: quick::QuickState,
}

impl AppState {
    fn new(
        sevenzip: Option<SevenZipInfo>,
        settings: Settings,
        pending_open_requests: Vec<OpenPathsPayload>,
        quick_pending: Vec<OpenPathsPayload>,
    ) -> Self {
        let quick = quick::QuickState::new(&settings);
        *lock(&quick.pending_open) = quick_pending;
        Self {
            started_at: Instant::now(),
            sevenzip: Mutex::new(sevenzip),
            running: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            cancel: Mutex::new(CancelToken::new()),
            gate: Arc::new(PauseGate::new()),
            summary: Mutex::new(None),
            settings: Mutex::new(settings),
            pending_open_requests: Mutex::new(pending_open_requests),
            frontend_ready: AtomicBool::new(false),
            quick,
        }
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
    if state.frontend_ready.load(Ordering::SeqCst) {
        if let Err(error) = app.emit(EVENT_OPEN_PATHS, &payload) {
            append_log_line(&format!("推送外部打开路径失败，转入待处理队列：{error}"));
            lock(&state.pending_open_requests).push(payload);
        }
    } else {
        lock(&state.pending_open_requests).push(payload);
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

/// Rotate anyzip.log -> anyzip.log.1 when it exceeds the limit.
fn rotate_log_if_needed(path: &std::path::Path) -> std::io::Result<()> {
    let size = match std::fs::metadata(path) {
        Ok(metadata) => metadata.len(),
        Err(_) => return Ok(()), // missing file: nothing to rotate
    };
    if size <= LOG_MAX_BYTES {
        return Ok(());
    }
    let rotated = path.with_extension("log.1");
    let _ = std::fs::remove_file(&rotated);
    std::fs::rename(path, &rotated)
}

/// Append one timestamped line to the persistent log. Creates the directory and
/// rotates the file as needed. Errors bubble up so append_log can report them.
fn try_append_log_line(line: &str) -> std::io::Result<()> {
    let _guard = LOG_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let dir = log_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(LOG_FILE_NAME);
    rotate_log_if_needed(&path)?;
    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    writeln!(file, "{} {}", log_timestamp(), line)?;
    Ok(())
}

/// Best-effort log write used outside command handlers: never fails the caller.
pub(crate) fn append_log_line(line: &str) {
    if let Err(error) = try_append_log_line(line) {
        eprintln!("[anyzip-gui] 写日志失败：{error}");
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
        TaskStatus::Skipped => "skipped",
        TaskStatus::NeedsPassword => "needs_password",
        TaskStatus::Failed => "failed",
        TaskStatus::Cancelled => "cancelled",
    }
}

/// One log line per task event: the variant name plus its diagnostic fields.
pub(crate) fn describe_task_event(event: &TaskEvent) -> String {
    match event {
        TaskEvent::TaskQueued { id, path, size } => {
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
        TaskEvent::TaskProgress { id, percent, line } => {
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
                "finished id={id} status={status} path={} dest={} files={} bytes={} elapsed_ms={} reason={} warnings={}",
                display_path(&outcome.path),
                outcome.dest.as_deref().map(display_path).unwrap_or_default(),
                outcome.files,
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
    let requests = lock(&state.pending_open_requests);
    let mut paths = Vec::new();
    for req in requests.iter() {
        for p in &req.paths {
            if !paths.contains(p) {
                paths.push(p.clone());
            }
        }
    }
    paths
}

#[tauri::command]
fn take_pending_open_paths(state: State<'_, AppState>) -> Vec<OpenPathsPayload> {
    state.frontend_ready.store(true, Ordering::SeqCst);
    let mut pending = lock(&state.pending_open_requests);
    std::mem::take(&mut *pending)
}

/// Expand dropped paths (files + folders) into the queue list. The configured
/// output root is excluded so a second pass never picks up what it extracted.
#[tauri::command]
fn expand_paths(state: State<'_, AppState>, paths: Vec<String>) -> Vec<String> {
    let settings = lock(&state.settings);
    let exclude = settings.output_root.clone();
    let recursive = settings.recursive;
    drop(settings);
    let inputs: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
    expand_inputs(&inputs, recursive, exclude.as_deref())
        .into_iter()
        .map(|path| display_path(&path))
        .collect()
}

#[tauri::command]
async fn inspect_file(state: State<'_, AppState>, path: String) -> Result<Detection, String> {
    let exe = {
        let current = lock(&state.sevenzip).clone();
        match current {
            Some(info) => info.exe,
            None => {
                let info = locate_sevenzip()?;
                let exe = info.exe.clone();
                *lock(&state.sevenzip) = Some(info);
                exe
            }
        }
    };
    let sz = SevenZip::new(exe);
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
    {
        let mut settings = lock(&state.settings);
        *settings = req.settings.clone();
        if let Err(error) = settings.save() {
            eprintln!("[anyzip-gui] 启动前保存设置失败：{error}");
            append_log_line(&format!("启动前保存设置失败：{error}"));
        }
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

    let output_root = req.settings.output_root.clone();
    let inputs: Vec<PathBuf> = req.files.iter().map(PathBuf::from).collect();
    let files = expand_inputs(&inputs, req.settings.recursive, output_root.as_deref());
    if files.is_empty() {
        append_log_line("start_batch 失败：没有找到可处理的文件");
        return Err("没有找到可处理的文件".into());
    }
    let total = files.len();

    append_log_line(&format!("开始批量：{total} 个文件"));
    append_log_line(&format!(
        "运行设置：{}",
        serde_json::to_string(&req.settings).unwrap_or_else(|error| format!("序列化失败：{error}"))
    ));
    for path in files.iter().take(10) {
        append_log_line(&format!("  输入：{}", display_path(path)));
    }
    if files.len() > 10 {
        append_log_line(&format!("  ……其余 {} 个文件省略", files.len() - 10));
    }

    let cfg = req.settings.to_run_config(passwords, None);
    let engine = Arc::new(Engine::new(SevenZip::new(sevenzip.exe.clone()), cfg));
    let cancel = CancelToken::new();
    *lock(&state.cancel) = cancel.clone();
    state.gate.resume();
    state.paused.store(false, Ordering::SeqCst);
    *lock(&state.summary) = None;

    let gate = state.gate.clone();
    eprintln!(
        "[anyzip-gui] 开始批量任务：{total} 个文件（进程启动后 {} ms）",
        state.started_at.elapsed().as_millis()
    );

    let handle = app.clone();
    let recover = app.clone();
    std::thread::Builder::new()
        .name("anyzip-batch".into())
        .spawn(move || {
            // Outer safety net: even if the worker panics outside the run_batch
            // catch (e.g. while persisting state) the UI still receives done and
            // the single-flight flag is released.
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_batch_thread(handle, engine, files, cancel, gate, total);
            }));
            if result.is_err() {
                append_log_line("批量任务线程 panic：已发送失败 summary 并释放运行标志");
                let state = recover.state::<AppState>();
                state.running.store(false, Ordering::SeqCst);
                state.paused.store(false, Ordering::SeqCst);
                let mut fallback = Summary::default();
                fallback.total = total;
                fallback.failed = total;
                *lock(&state.summary) = Some(fallback.clone());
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
fn run_batch_thread(
    handle: AppHandle,
    engine: Arc<Engine>,
    files: Vec<PathBuf>,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
    total: usize,
) {
    let sink: Sink = {
        let handle = handle.clone();
        Arc::new(move |event: TaskEvent| {
            append_log_line(&describe_task_event(&event));
            let _ = handle.emit(EVENT_TASK, &event);
        })
    };

    let run = {
        let engine = engine.clone();
        async move { run_batch(engine, files, cancel, gate, sink).await }
    };
    // The engine only reports a cancelled task; a panic must still end the batch.
    let summary = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tauri::async_runtime::block_on(run)
    })) {
        Ok(summary) => summary,
        Err(_) => {
            append_log_line("批量任务异常中止（内部错误），部分文件可能未处理");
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

    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        tauri::async_runtime::block_on(engine.save_processed());
    }))
    .is_err()
    {
        append_log_line("保存 processed.json 时 panic（处理记录可能不完整）");
    }

    let state = handle.state::<AppState>();
    state.running.store(false, Ordering::SeqCst);
    state.paused.store(false, Ordering::SeqCst);
    *lock(&state.summary) = Some(summary.clone());
    append_log_line(&format!(
        "批次结束：total={} success={} skipped={} needs_password={} failed={} cancelled={} bytes={} elapsed_ms={}",
        summary.total,
        summary.success,
        summary.skipped,
        summary.needs_password,
        summary.failed,
        summary.cancelled,
        summary.bytes,
        summary.elapsed_ms
    ));
    let settings = lock(&state.settings).clone();
    if let Err(error) = settings.save() {
        eprintln!("[anyzip-gui] 批量结束后保存设置失败：{error}");
        append_log_line(&format!("批量结束后保存设置失败：{error}"));
    }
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
fn cancel_batch(state: State<'_, AppState>) -> Result<(), String> {
    lock(&state.cancel).cancel();
    state.paused.store(false, Ordering::SeqCst);
    // Wake workers parked on the pause gate so they observe the cancellation.
    state.gate.resume();
    Ok(())
}

#[tauri::command]
fn settings_get(state: State<'_, AppState>) -> Settings {
    lock(&state.settings).clone()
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
    settings
        .save()
        .map_err(|error| format!("保存设置失败：{error}"))?;
    apply_window_theme(&app, &settings.theme);
    state.quick.sync_from_settings(&settings);
    *lock(&state.settings) = settings.clone();
    let _ = app.emit(quick::EVENT_SETTINGS_CHANGED, &settings);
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
    try_append_log_line(&line).map_err(|error| format!("写日志失败：{error}"))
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
    let settings_json = match serde_json::to_string_pretty(&*lock(&state.settings)) {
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

pub(crate) fn reveal_path_impl(path: &str) -> Result<(), String> {
    if path.trim().is_empty() {
        return Err("路径为空".into());
    }
    let target = PathBuf::from(&path);
    if !target.exists() {
        return Err(format!("路径不存在：{path}"));
    }

    #[cfg(target_os = "macos")]
    {
        let mut command = std::process::Command::new("open");
        if !target.is_dir() {
            command.arg("-R");
        }
        let status = command
            .arg(&target)
            .status()
            .map_err(|error| format!("无法打开 Finder：{error}"))?;
        if !status.success() {
            return Err(format!("打开 Finder 失败（退出码 {status}）"));
        }
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        let clean = quick::strip_verbatim_prefix(&target.to_string_lossy());
        let mut cmd = std::process::Command::new("explorer.exe");
        if target.is_dir() {
            cmd.arg(&clean);
        } else {
            cmd.arg(format!("/select,{clean}"));
        }
        cmd.spawn()
            .map_err(|error| format!("无法打开资源管理器：{error}"))?;
        Ok(())
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let dir = if target.is_dir() {
            target
        } else {
            target
                .parent()
                .map(std::path::Path::to_path_buf)
                .unwrap_or(target)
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

/// Remove leftover staging folders (`.anyzip-tmp-*` / `.upzip-tmp-*`) under the given roots.
#[tauri::command]
fn cleanup_staging(roots: Vec<String>) -> Result<usize, String> {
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
            let ok = if path.is_dir() {
                std::fs::remove_dir_all(&path).is_ok()
            } else {
                std::fs::remove_file(&path).is_ok()
            };
            if ok {
                removed += 1;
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
    if state.running.load(Ordering::SeqCst) {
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
                        }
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
}
