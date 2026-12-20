//! Thin async wrapper around the bundled 7-Zip command line tool.
//!
//! Verified behaviour (7-Zip 23.01 / 25.01, macOS):
//! * `l -slt` is the authoritative format detector: it reports the real
//!   container (`Type = zip`), the payload `Offset` inside masked/containered
//!   files and the SFX `Embedded Stub Size`.
//! * Exit codes: 0 ok, 1 warnings, 2 error (includes "Wrong password"),
//!   255 needs a password / broken pipe.
//! * `t -ir!<entry>` verifies a password against a single entry in ~10-25 ms.
//! * Passwords go over stdin by default so they never show up in the process
//!   list; on Windows the default is `-p<pw>` on the command line instead,
//!   because 7z.exe may read the password through the console API and ignore a
//!   redirected stdin (NOT yet verified on real Windows hardware). Either
//!   behaviour can be forced with `ANYZIP_7Z_PW_MODE=stdin|argv` (legacy
//!   `UPZIP_7Z_PW_MODE` and `UNPARANOIA_7Z_PW_MODE` are still accepted).

use std::collections::{HashSet, VecDeque};
#[cfg(windows)]
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;

use crate::cancel::CancelToken;
use crate::error::{Result, UpError};

pub const EXIT_OK: i32 = 0;
pub const EXIT_WARNING: i32 = 1;
pub const EXIT_ERROR: i32 = 2;
pub const EXIT_NEEDS_PASSWORD: i32 = 255;

const MAX_CAPTURE: usize = 8 * 1024 * 1024;
const STDOUT_TAIL_LIMIT: usize = 256 * 1024;
const STDERR_TAIL_LIMIT: usize = 512 * 1024;
const STREAM_ENTRY_SAMPLE_LIMIT: usize = 2048;
const MAX_WARNING_DETAILS: usize = 20;

/// Windows: never open a console window for a child process. Without this a GUI
/// build flashes a black console window every time 7z.exe is spawned.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Windows spawn errors worth retrying: the executable is momentarily locked by
/// antivirus or the system (5 = access denied, 32 = sharing violation,
/// 225 = scanner still holding a fresh file).
const RETRYABLE_SPAWN_ERRORS: [i32; 3] = [5, 32, 225];
/// How many times a retryable spawn error is retried (150 ms apart).
const SPAWN_RETRIES: u32 = 3;
const SPAWN_RETRY_DELAY: Duration = Duration::from_millis(150);

/// How much of the 7-Zip stderr tail is quoted in an error message.
const ERROR_TAIL_LIMIT: usize = 1000;

#[derive(Debug, Clone, Default)]
pub struct ListEntry {
    /// Normalised path (forward slashes).
    pub path: String,
    /// Path exactly as 7-Zip printed it (native separators).
    pub raw_path: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed: u64,
    pub encrypted: bool,
    pub method: String,
    pub modified: Option<String>,
}

impl ListEntry {
    pub fn top(&self) -> &str {
        self.path.split('/').next().unwrap_or("")
    }
}

#[derive(Debug, Clone, Default)]
pub struct ListResult {
    pub archive_type: String,
    pub offset: u64,
    pub stub_size: u64,
    pub physical_size: u64,
    /// Number of volumes reported for a split container (0 = not split).
    pub volumes: u32,
    /// Sum of all volume sizes reported for a split container.
    pub total_physical_size: u64,
    pub entries: Vec<ListEntry>,
    /// True when populated by [`SltParser`] with O(1) streaming aggregates.
    pub streamed: bool,
    pub file_entries: usize,
    pub dir_entries: usize,
    pub encrypted_file_count: usize,
    pub total_uncompressed_bytes: u64,
    pub smallest_encrypted_entry: Option<ListEntry>,
    pub office_like: bool,
    pub top_level_all: Vec<String>,
    pub top_level_clean: Vec<String>,
}

pub const JUNK_NAMES: &[&str] = &[
    "__MACOSX",
    ".Spotlight-V100",
    ".Trashes",
    ".fseventsd",
    ".DS_Store",
    "Thumbs.db",
    "desktop.ini",
];

fn strip_leading_dots_slashes(path: &str) -> &str {
    let mut cur = path;
    loop {
        if let Some(rest) = cur.strip_prefix("./") {
            cur = rest;
        } else if let Some(rest) = cur.strip_prefix('/') {
            cur = rest;
        } else {
            return cur;
        }
    }
}

fn is_office_path(norm_path: &str) -> bool {
    norm_path == "[Content_Types].xml"
        || norm_path == "META-INF/MANIFEST.MF"
        || norm_path == "mimetype"
        || norm_path.starts_with("docProps/")
}

impl ListResult {
    /// Does any real path component name OS junk? Empty components produced by
    /// trailing or repeated separators (`"docs/"`, `"a//b.txt"`) are not junk
    /// themselves: a plain directory entry must keep counting as content.
    pub fn is_junk_path(path: &str) -> bool {
        path.split('/').filter(|c| !c.is_empty()).any(|c| {
            JUNK_NAMES.iter().any(|j| j.eq_ignore_ascii_case(c)) || c.starts_with("._")
        })
    }

    /// Distinct top-level names. `strip_junk` drops `__MACOSX`, `._*`, ...
    pub fn top_level(&self, strip_junk: bool) -> Vec<String> {
        if self.streamed {
            return if strip_junk {
                self.top_level_clean.clone()
            } else {
                self.top_level_all.clone()
            };
        }
        let mut set: Vec<String> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        for e in &self.entries {
            let p = strip_leading_dots_slashes(&e.path);
            if p.is_empty() {
                continue;
            }
            if strip_junk && Self::is_junk_path(p) {
                continue;
            }
            let t = p.split('/').next().unwrap_or("");
            if t.is_empty() {
                continue;
            }
            if seen.insert(t.to_string()) {
                set.push(t.to_string());
            }
        }
        set
    }

    pub fn encrypted_entries(&self) -> impl Iterator<Item = &ListEntry> {
        self.entries.iter().filter(|e| e.encrypted && !e.is_dir)
    }

    pub fn encrypted_count(&self) -> usize {
        if self.streamed {
            self.encrypted_file_count
        } else {
            self.encrypted_entries().count()
        }
    }

    pub fn smallest_encrypted(&self) -> Option<&ListEntry> {
        if self.streamed {
            return self.smallest_encrypted_entry.as_ref();
        }
        self.encrypted_entries()
            .filter(|e| e.size > 0)
            .min_by_key(|e| e.packed.min(e.size))
    }

    pub fn total_uncompressed(&self) -> u64 {
        if self.streamed {
            return self.total_uncompressed_bytes;
        }
        self.entries
            .iter()
            .filter(|e| !e.is_dir)
            .map(|e| e.size)
            .sum()
    }

    pub fn file_count(&self) -> usize {
        if self.streamed {
            return self.file_entries;
        }
        self.entries.iter().filter(|e| !e.is_dir).count()
    }

    /// Does this look like an OOXML/JAR container (Office document, .jar, .apk)? Those
    /// are ZIP files but users do not want them expanded.
    pub fn looks_like_office(&self) -> bool {
        if self.streamed {
            return self.office_like;
        }
        self.entries
            .iter()
            .any(|e| is_office_path(strip_leading_dots_slashes(&e.path)))
    }
}

#[derive(Debug, Clone)]
pub enum PwCheck {
    Ok,
    Wrong,
    NeedsPassword,
    Other(String),
}

#[derive(Debug, Clone, Default)]
pub struct ExtractStats {
    pub warnings: usize,
    pub warning_details: Vec<String>,
}

/// How the archive password is handed to 7-Zip.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasswordMode {
    /// Feed the password over stdin so it never shows up in the process list.
    Stdin,
    /// Pass `-p<pw>` on the command line. Needed on Windows, where 7z.exe may
    /// read the password through the console API and ignore a redirected stdin.
    Argv,
}

impl PasswordMode {
    /// stdin everywhere except Windows, where the argv form is the safer bet.
    pub fn platform_default() -> Self {
        if cfg!(windows) {
            Self::Argv
        } else {
            Self::Stdin
        }
    }

    /// `ANYZIP_7Z_PW_MODE=stdin|argv` wins (legacy `UPZIP_7Z_PW_MODE` and
    /// `UNPARANOIA_7Z_PW_MODE` still accepted), otherwise the platform default.
    pub fn from_env_or_platform() -> Self {
        let mode = std::env::var("ANYZIP_7Z_PW_MODE")
            .or_else(|_| std::env::var("UPZIP_7Z_PW_MODE"))
            .or_else(|_| std::env::var("UNPARANOIA_7Z_PW_MODE"))
            .ok()
            .map(|s| s.trim().to_ascii_lowercase());
        match mode.as_deref() {
            Some("argv") => Self::Argv,
            Some("stdin") => Self::Stdin,
            _ => Self::platform_default(),
        }
    }
}

pub struct SevenZip {
    pub exe: PathBuf,
    pub password_mode: PasswordMode,
}

impl SevenZip {
    pub fn new(exe: PathBuf) -> Self {
        Self {
            exe,
            password_mode: PasswordMode::from_env_or_platform(),
        }
    }

    pub fn with_password_mode(exe: PathBuf, password_mode: PasswordMode) -> Self {
        Self { exe, password_mode }
    }

    /// Resolve the 7-Zip binary. Search order:
    /// 1. explicit path;
    /// 2. `ANYZIP_7Z` (legacy `UPZIP_7Z` and `UNPARANOIA_7Z` still accepted);
    /// 3. next to the running executable, then its `binaries/` folder and the
    ///    platform subdir (`binaries/mac`, `binaries/win`);
    /// 4. macOS `.app`: `../Resources/binaries/{mac,}`, Windows portable:
    ///    `../binaries/win`, `../Resources/binaries/win`;
    /// 5. the repo's `binaries/{mac,win}/` folder (dev builds: up to 6 parent
    ///    directories of the executable);
    /// 6. `PATH`, 7. common install dirs.
    pub fn locate(explicit: Option<PathBuf>) -> Result<Self> {
        let mut searched: Vec<PathBuf> = Vec::new();

        let (names, subdir): (&[&str], &str) = if cfg!(windows) {
            (&["7z.exe", "7za.exe"], "win")
        } else {
            (&["7zz", "7z", "7za"], "mac")
        };

        if let Some(p) = explicit {
            if p.is_file() {
                return Ok(Self::new(p));
            }
            searched.push(p);
        }
        for var in ["ANYZIP_7Z", "UPZIP_7Z", "UNPARANOIA_7Z"] {
            if let Some(raw) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                let p = PathBuf::from(raw);
                if p.is_file() {
                    return Ok(Self::new(p));
                }
                searched.push(p);
            }
        }

        let mut dirs: Vec<PathBuf> = Vec::new();
        let mut exe_dir: Option<PathBuf> = None;
        if let Ok(exe) = std::env::current_exe() {
            if let Some(d) = exe.parent() {
                exe_dir = Some(d.to_path_buf());
                // Directly next to the app binary, then a bundled binaries/ folder.
                dirs.push(d.to_path_buf());
                dirs.push(d.join("binaries"));
                dirs.push(d.join("binaries").join(subdir));
                // macOS .app: Contents/MacOS/app -> Contents/Resources/binaries/...
                dirs.push(d.join("../Resources/binaries"));
                dirs.push(d.join("../Resources/binaries").join(subdir));
                dirs.push(d.join("../Resources"));
                // Windows portable layout: binaries next to the exe's parent.
                dirs.push(d.join("../binaries"));
                dirs.push(d.join("../binaries").join(subdir));
            }
        }
        // Dev builds: climb towards the repository root and use its binaries/.
        if let Some(d) = &exe_dir {
            let mut cur: Option<&Path> = Some(d.as_path());
            for _ in 0..6 {
                let Some(p) = cur else { break };
                dirs.push(p.join("binaries").join(subdir));
                dirs.push(p.join("binaries"));
                cur = p.parent();
            }
        }
        dirs.push(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../binaries")
                .join(subdir),
        );
        dirs.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../binaries"));
        if let Some(path) = std::env::var_os("PATH") {
            dirs.extend(std::env::split_paths(&path));
        }
        #[cfg(not(windows))]
        for d in ["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"] {
            dirs.push(PathBuf::from(d));
        }
        #[cfg(windows)]
        {
            for var in ["ProgramFiles", "ProgramFiles(x86)"] {
                if let Some(base) = std::env::var_os(var).filter(|v| !v.is_empty()) {
                    dirs.push(PathBuf::from(base).join("7-Zip"));
                }
            }
            for d in [r"C:\Program Files\7-Zip", r"C:\Program Files (x86)\7-Zip"] {
                dirs.push(PathBuf::from(d));
            }
        }

        for d in dirs {
            for n in names {
                let cand = d.join(n);
                if cand.is_file() {
                    return Ok(Self::new(cand));
                }
                searched.push(cand);
            }
        }
        Err(UpError::SevenZipMissing { searched })
    }

    pub fn version(&self) -> String {
        #[allow(unused_mut)]
        let mut cmd = std::process::Command::new(&self.exe);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);
        match cmd.output() {
            Ok(o) => {
                let text = String::from_utf8_lossy(&o.stdout);
                text.lines()
                    .find(|l| l.contains("7-Zip"))
                    .unwrap_or("7-Zip (unknown)")
                    .trim()
                    .to_string()
            }
            Err(e) => format!("error running {:?}: {e}", self.exe),
        }
    }

    /// Run 7-Zip, reading stdout line-by-line (`\r` and `\n` both split lines) so
    /// `-bsp1` progress can be forwarded live. Returns (exit code, stdout, stderr).
    pub async fn run(
        &self,
        args: &[String],
        password: Option<&str>,
        timeout: Option<Duration>,
        cancel: &CancelToken,
        on_line: &mut (dyn FnMut(&str) + Send),
    ) -> Result<(i32, String, String)> {
        self.run_inner(args, password, timeout, cancel, true, on_line)
            .await
    }

    async fn run_streaming(
        &self,
        args: &[String],
        password: Option<&str>,
        timeout: Option<Duration>,
        cancel: &CancelToken,
        on_line: &mut (dyn FnMut(&str) + Send),
    ) -> Result<(i32, String, String)> {
        self.run_inner(args, password, timeout, cancel, false, on_line)
            .await
    }

    async fn run_inner(
        &self,
        args: &[String],
        password: Option<&str>,
        timeout: Option<Duration>,
        cancel: &CancelToken,
        capture_full_stdout: bool,
        on_line: &mut (dyn FnMut(&str) + Send),
    ) -> Result<(i32, String, String)> {
        // Argv mode: inject `-p<pw>` right after the command word. Empty
        // passwords are skipped — a bare `-p` would make 7-Zip prompt, and
        // stdin is closed in that case, so the run would fail confusingly.
        let argv_owned: Vec<String> = match (self.password_mode, password) {
            (PasswordMode::Argv, Some(pw)) if !pw.is_empty() => inject_password(args, pw),
            _ => Vec::new(),
        };
        let effective_args: &[String] = if argv_owned.is_empty() {
            args
        } else {
            &argv_owned
        };
        let stdin_password: Option<&str> = match (self.password_mode, password) {
            (PasswordMode::Stdin, Some(pw)) => Some(pw),
            _ => None,
        };

        // Spawn with a fresh command on every attempt: Windows antivirus or an
        // installer may briefly hold the bundled 7z.exe (5 / 32 / 225).
        let mut attempt: u32 = 0;
        let mut child = loop {
            let mut cmd = base_command(&self.exe);
            cmd.args(effective_args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .stdin(if stdin_password.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                });
            match cmd.spawn() {
                Ok(child) => break child,
                Err(e) if is_retryable_spawn_error(e.raw_os_error()) && attempt < SPAWN_RETRIES => {
                    attempt += 1;
                    tokio::time::sleep(SPAWN_RETRY_DELAY).await;
                }
                Err(e) => return Err(spawn_failure(&self.exe, &e)),
            }
        };

        if let Some(pw) = stdin_password {
            if let Some(mut si) = child.stdin.take() {
                let _ = si.write_all(pw.as_bytes()).await;
                let _ = si.write_all(b"\n").await;
                drop(si);
            }
        }

        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");

        // Accumulate complete stderr lines before UTF-8 decoding so multi-byte
        // characters (e.g. Chinese paths) are never split at chunk boundaries.
        let err_task = tokio::spawn(async move {
            let mut tail = RollingTail::new(STDERR_TAIL_LIMIT);
            let mut pending: Vec<u8> = Vec::new();
            let mut reader = BufReader::new(stderr);
            let mut chunk = [0u8; 8192];
            loop {
                match reader.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        for &b in &chunk[..n] {
                            if b == b'\r' || b == b'\n' {
                                if !pending.is_empty() {
                                    let line = String::from_utf8_lossy(&pending).into_owned();
                                    pending.clear();
                                    tail.push_line(line);
                                }
                            } else {
                                pending.push(b);
                                // Guard against unbounded single-line stderr without newlines.
                                if pending.len() >= STDERR_TAIL_LIMIT {
                                    let line = String::from_utf8_lossy(&pending).into_owned();
                                    pending.clear();
                                    tail.push_line(line);
                                }
                            }
                        }
                    }
                }
            }
            if !pending.is_empty() {
                let line = String::from_utf8_lossy(&pending).into_owned();
                tail.push_line(line);
            }
            tail.into_string()
        });

        let deadline = timeout.map(|t| tokio::time::Instant::now() + t);
        let mut deadline_fut = Box::pin(async move {
            match deadline {
                Some(d) => tokio::time::sleep_until(d).await,
                None => std::future::pending::<()>().await,
            }
        });

        let mut out_buf = String::new();
        let mut out_tail = RollingTail::new(STDOUT_TAIL_LIMIT);
        let mut pending: Vec<u8> = Vec::new();
        let mut reader = BufReader::new(stdout);
        let mut chunk = [0u8; 8192];
        let mut killed: Option<UpError> = None;

        loop {
            tokio::select! {
                _ = cancel.wait_cancelled() => {
                    let _ = child.kill().await;
                    killed = Some(UpError::Cancelled);
                    break;
                }
                _ = &mut deadline_fut => {
                    let _ = child.kill().await;
                    killed = Some(UpError::Other("7-Zip timed out".into()));
                    break;
                }
                read = reader.read(&mut chunk) => {
                    match read {
                        Ok(0) => break,
                        Ok(n) => {
                            for &b in &chunk[..n] {
                                if b == b'\r' || b == b'\n' {
                                    if !pending.is_empty() {
                                        let line = String::from_utf8_lossy(&pending).to_string();
                                        pending.clear();
                                        if capture_full_stdout {
                                            if out_buf.len() < MAX_CAPTURE {
                                                out_buf.push_str(&line);
                                                out_buf.push('\n');
                                            }
                                        } else {
                                            out_tail.push_line(line.clone());
                                        }
                                        on_line(&line);
                                    }
                                } else {
                                    pending.push(b);
                                }
                            }
                        }
                        Err(e) => {
                            killed = Some(UpError::Other(format!("read error: {e}")));
                            break;
                        }
                    }
                }
            }
        }
        if !pending.is_empty() {
            let line = String::from_utf8_lossy(&pending).to_string();
            if capture_full_stdout {
                if out_buf.len() < MAX_CAPTURE {
                    out_buf.push_str(&line);
                    out_buf.push('\n');
                }
            } else {
                out_tail.push_line(line.clone());
            }
            on_line(&line);
        }

        if let Some(e) = killed {
            let _ = child.wait().await;
            return Err(e);
        }

        let status = child.wait().await.map_err(|e| UpError::SevenZipFailed {
            code: -1,
            message: format!(
                "无法等待 7-Zip 进程结束（{}）：{e}。可设置 ANYZIP_7Z 指向已安装的 7-Zip（7zz / 7z.exe）。",
                self.exe.display()
            ),
        })?;
        let err_text = err_task.await.unwrap_or_default();
        let captured_out = if capture_full_stdout {
            out_buf
        } else {
            out_tail.into_string()
        };
        Ok((status.code().unwrap_or(-1), captured_out, err_text))
    }

    /// `l -slt` — authoritative detection + streaming listing (no 8 MiB truncation).
    pub async fn list(
        &self,
        archive: &Path,
        password: Option<&str>,
        cancel: &CancelToken,
    ) -> Result<ListResult> {
        self.list_with_mode(archive, password, false, cancel, &mut |_, _, _| {})
            .await
    }

    /// Full streaming `l -slt` listing that emits every parsed entry as it arrives
    /// (used by pre-extraction preview with live progress and cancellation).
    pub async fn list_with_progress<F>(
        &self,
        archive: &Path,
        password: Option<&str>,
        cancel: &CancelToken,
        mut on_entry: F,
    ) -> Result<ListResult>
    where
        F: FnMut(&ListEntry, usize, u64) + Send,
    {
        self.list_with_mode(archive, password, true, cancel, &mut on_entry)
            .await
    }

    async fn list_with_mode(
        &self,
        archive: &Path,
        password: Option<&str>,
        keep_all_entries: bool,
        cancel: &CancelToken,
        on_entry: &mut (dyn FnMut(&ListEntry, usize, u64) + Send),
    ) -> Result<ListResult> {
        let args = vec![
            "l".to_string(),
            "-slt".to_string(),
            "-sccUTF-8".to_string(),
            archive.to_string_lossy().into_owned(),
        ];
        let mut parser = if keep_all_entries {
            SltParser::new_full()
        } else {
            SltParser::new_streaming()
        };
        let mut saw_wrong_password = false;
        let mut saw_not_archive = false;
        let (code, out, err) = self
            .run_streaming(
                &args,
                password,
                Some(Duration::from_secs(600)),
                cancel,
                &mut |line| {
                    if line.contains("Wrong password") {
                        saw_wrong_password = true;
                    }
                    if looks_like_not_archive(line) {
                        saw_not_archive = true;
                    }
                    parser.feed_line_with_cb(line, on_entry);
                },
            )
            .await?;
        let text = format!("{out}\n{err}");
        match code {
            EXIT_OK | EXIT_WARNING => Ok(parser.finish_with_cb(on_entry)),
            EXIT_NEEDS_PASSWORD => Err(UpError::PasswordRequired),
            EXIT_ERROR => {
                if saw_wrong_password || text.contains("Wrong password") {
                    Err(UpError::PasswordRequired)
                } else if saw_not_archive || looks_like_not_archive(&text) {
                    Err(UpError::NotAnArchive(archive.to_path_buf()))
                } else {
                    Err(sevenzip_failure(&self.exe, code, &text))
                }
            }
            c => Err(sevenzip_failure(&self.exe, c, &text)),
        }
    }

    /// Best-effort streaming listing of a split-volume container.
    ///
    /// 7-Zip can exit with an error while still printing the split header
    /// ("Type = Split", "Volumes = N") and a partial entry list — exactly what
    /// happens when a later volume is missing. Returns `Some` only when the
    /// output proves the file is the first volume of a split family.
    pub async fn list_split(
        &self,
        archive: &Path,
        cancel: &CancelToken,
    ) -> Result<Option<ListResult>> {
        let args = vec![
            "l".to_string(),
            "-slt".to_string(),
            "-sccUTF-8".to_string(),
            archive.to_string_lossy().into_owned(),
        ];
        let mut parser = SltParser::new_streaming();
        let mut saw_split_marker = false;
        let (code, out, err) = self
            .run_streaming(
                &args,
                None,
                Some(Duration::from_secs(600)),
                cancel,
                &mut |line| {
                    if line.contains("Type = Split") {
                        saw_split_marker = true;
                    }
                    parser.feed_line(line);
                },
            )
            .await?;
        if code == EXIT_OK || code == EXIT_WARNING {
            return Ok(None);
        }
        let text = format!("{out}\n{err}");
        let is_split = saw_split_marker || parser.saw_split_type || text.contains("Type = Split");
        if !is_split {
            return Ok(None);
        }
        let mut parsed = parser.finish();
        if parsed.volumes == 0 {
            if let Some(volumes) = header_u32(&text, "Volumes") {
                parsed.volumes = volumes;
            }
        }
        Ok(Some(parsed))
    }

    async fn run_test(
        &self,
        archive: &Path,
        password: Option<&str>,
        pattern: Option<&str>,
        cancel: &CancelToken,
    ) -> Result<(i32, String)> {
        let mut args = vec!["t".to_string(), "-sccUTF-8".to_string()];
        if let Some(p) = pattern {
            args.push(format!("-ir!{p}"));
        }
        args.push(archive.to_string_lossy().into_owned());
        let (code, out, err) = self
            .run(
                &args,
                password,
                Some(Duration::from_secs(1800)),
                cancel,
                &mut |_| {},
            )
            .await?;
        Ok((code, format!("{out}\n{err}")))
    }

    /// Quick password check. If `pattern` is given only that entry is tested
    /// (~10 ms); otherwise the whole archive is tested. A pattern that matches
    /// nothing is retried as a full test so a valid password is never rejected.
    pub async fn test_entry(
        &self,
        archive: &Path,
        password: Option<&str>,
        pattern: Option<&str>,
        cancel: &CancelToken,
    ) -> Result<PwCheck> {
        let (mut code, mut text) = self.run_test(archive, password, pattern, cancel).await?;
        if pattern.is_some() && text.contains("No files to process") {
            let (c2, t2) = self.run_test(archive, password, None, cancel).await?;
            code = c2;
            text = t2;
        }
        Ok(match code {
            EXIT_OK | EXIT_WARNING => PwCheck::Ok,
            EXIT_NEEDS_PASSWORD => PwCheck::NeedsPassword,
            EXIT_ERROR => {
                if text.contains("Wrong password") {
                    PwCheck::Wrong
                } else if looks_like_not_archive(&text) {
                    PwCheck::Other("not an archive".into())
                } else {
                    PwCheck::Other(tail_text(&text))
                }
            }
            c => PwCheck::Other(format!("exit {c}")),
        })
    }

    /// Extract into `dest`, always filtering known OS junk. This keeps the
    /// historical public signature; callers that expose `--no-strip-junk` must
    /// use [`SevenZip::extract_with_options`] instead.
    pub async fn extract(
        &self,
        archive: &Path,
        password: Option<&str>,
        dest: &Path,
        cancel: &CancelToken,
        on_line: &mut (dyn FnMut(&str) + Send),
    ) -> Result<ExtractStats> {
        self.extract_with_options(archive, password, dest, true, cancel, on_line)
            .await
    }

    /// Extract into `dest`. `-aos` keeps the staging dir idempotent; the real
    /// conflict policy is applied when the staging content is moved into place.
    ///
    /// `strip_junk` forwards the `.DS_Store` / `__MACOSX` / `._*` / `Thumbs.db`
    /// exclusions to 7-Zip. With it off nothing is excluded, which is what
    /// `--no-strip-junk` and the GUI "清理系统垃圾条目" switch require.
    pub async fn extract_with_options(
        &self,
        archive: &Path,
        password: Option<&str>,
        dest: &Path,
        strip_junk: bool,
        cancel: &CancelToken,
        on_line: &mut (dyn FnMut(&str) + Send),
    ) -> Result<ExtractStats> {
        std::fs::create_dir_all(dest).map_err(|e| UpError::Io {
            path: dest.to_path_buf(),
            source: e,
        })?;
        let mut args = vec![
            "x".to_string(),
            "-y".to_string(),
            "-sccUTF-8".to_string(),
            "-bsp1".to_string(),
            "-aos".to_string(),
        ];
        if strip_junk {
            for pattern in ["__MACOSX", ".DS_Store", "._*", "Thumbs.db"] {
                args.push(format!("-xr!{pattern}"));
            }
        }
        args.push(format!("-o{}", dest.to_string_lossy()));
        args.push(archive.to_string_lossy().into_owned());
        let mut warning_count = 0usize;
        let mut warning_details: Vec<String> = Vec::new();
        let mut saw_wrong_password = false;
        let mut saw_not_archive = false;
        let mut stream_line = |line: &str| {
            if line.contains("WARNING") {
                warning_count += 1;
                let trimmed = line.trim();
                if !trimmed.is_empty()
                    && warning_details.len() < MAX_WARNING_DETAILS
                    && !warning_details.iter().any(|w| w == trimmed)
                {
                    warning_details.push(trimmed.to_string());
                }
            }
            if line.contains("Wrong password") {
                saw_wrong_password = true;
            }
            if looks_like_not_archive(line) {
                saw_not_archive = true;
            }
            on_line(line);
        };
        let (code, out, err) = self
            .run_streaming(&args, password, None, cancel, &mut stream_line)
            .await?;
        for line in err.lines() {
            if line.contains("WARNING") {
                warning_count += 1;
                let trimmed = line.trim();
                if !trimmed.is_empty()
                    && warning_details.len() < MAX_WARNING_DETAILS
                    && !warning_details.iter().any(|w| w == trimmed)
                {
                    warning_details.push(trimmed.to_string());
                }
            }
        }
        let text = format!("{out}\n{err}");
        match code {
            EXIT_OK => Ok(ExtractStats::default()),
            EXIT_WARNING => Ok(ExtractStats {
                warnings: warning_count.max(1),
                warning_details,
            }),
            EXIT_NEEDS_PASSWORD => Err(UpError::PasswordRequired),
            EXIT_ERROR => {
                if saw_wrong_password || text.contains("Wrong password") {
                    Err(UpError::PasswordRequired)
                } else if saw_not_archive || looks_like_not_archive(&text) {
                    Err(UpError::NotAnArchive(archive.to_path_buf()))
                } else {
                    Err(sevenzip_failure(&self.exe, code, &text))
                }
            }
            c => Err(sevenzip_failure(&self.exe, c, &text)),
        }
    }
}

/// Insert `-p<pw>` right after the 7-Zip command word (e.g. after `t` or `x`),
/// which is a position every 7-Zip build accepts.
fn inject_password(args: &[String], password: &str) -> Vec<String> {
    let mut out = args.to_vec();
    let at = if out.is_empty() { 0 } else { 1 };
    out.insert(at, format!("-p{password}"));
    out
}

pub fn looks_like_not_archive(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "Can not open the file as archive",
        "Cannot open the file as archive",
        "is not supported archive",
        "Is not archive",
        "Unexpected end of archive",
        "Can not open the file as [",
        "Cannot open the file as [",
    ];
    MARKERS.iter().any(|m| text.contains(m))
}

fn tail_text(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| l.contains("ERROR") || l.contains("Wrong password") || l.contains("WARNING"))
        .collect();
    let tail: Vec<&str> = if lines.is_empty() {
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .rev()
            .take(4)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    } else {
        lines
            .into_iter()
            .rev()
            .take(6)
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    };
    tail.join(" | ")
}

/// Build the async 7-Zip command, hiding the extra console window on Windows
/// (tokio's own `creation_flags`, available on Windows builds only).
fn base_command(exe: &Path) -> Command {
    #[allow(unused_mut)]
    let mut cmd = Command::new(exe);
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

fn is_retryable_spawn_error(code: Option<i32>) -> bool {
    matches!(code, Some(c) if RETRYABLE_SPAWN_ERRORS.contains(&c))
}

/// Format a `SevenZipFailed` whose message is actually actionable in the GUI:
/// executable path, exit code, stderr tail (≤ 1000 chars) and a remedy hint.
fn sevenzip_failure(exe: &Path, code: i32, text: &str) -> UpError {
    let detail = tail_chars(&tail_text(text), ERROR_TAIL_LIMIT);
    let mut message = format!("7-Zip 执行失败（{}，退出码 {code}）", exe.display());
    if !detail.is_empty() {
        message.push_str("：");
        message.push_str(&detail);
    }
    message.push_str("。可设置 ANYZIP_7Z 指向已安装的 7-Zip（7zz / 7z.exe）。");
    UpError::SevenZipFailed { code, message }
}

fn spawn_failure(exe: &Path, err: &std::io::Error) -> UpError {
    UpError::SevenZipFailed {
        code: -1,
        message: format!(
            "无法启动 7-Zip（{}）：{err}。可设置 ANYZIP_7Z 指向已安装的 7-Zip（7zz / 7z.exe）。",
            exe.display()
        ),
    }
}

/// Keep at most `limit` characters from the END of `text` (the tail is what
/// explains a 7-Zip failure). A truncated result is prefixed with an ellipsis
/// and is still exactly `limit` characters long.
fn tail_chars(text: &str, limit: usize) -> String {
    let text = text.trim();
    let count = text.chars().count();
    if count <= limit {
        return text.to_string();
    }
    let keep = limit.saturating_sub(1);
    let tail: String = text.chars().skip(count - keep).collect();
    format!("…{tail}")
}

struct RollingTail {
    lines: VecDeque<String>,
    bytes: usize,
    max_bytes: usize,
}

impl RollingTail {
    fn new(max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            bytes: 0,
            max_bytes,
        }
    }

    fn push_line(&mut self, line: String) {
        self.bytes = self.bytes.saturating_add(line.len() + 1);
        self.lines.push_back(line);
        while self.bytes > self.max_bytes && self.lines.len() > 1 {
            if let Some(dropped) = self.lines.pop_front() {
                self.bytes = self.bytes.saturating_sub(dropped.len() + 1);
            }
        }
    }

    fn into_string(self) -> String {
        let mut out = String::with_capacity(self.bytes.min(self.max_bytes));
        for line in self.lines {
            out.push_str(&line);
            out.push('\n');
        }
        out
    }
}

/// Read one numeric header field (e.g. "Volumes") from raw `-slt` output.
fn header_u32(text: &str, key: &str) -> Option<u32> {
    let needle = format!("{key} = ");
    text.lines()
        .find_map(|line| line.trim().strip_prefix(needle.as_str()))
        .and_then(|value| value.trim().parse().ok())
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SltSection {
    Header,
    Entries,
}

/// Streaming parser for `7z l -slt` output with O(1) memory aggregates.
pub struct SltParser {
    section: SltSection,
    keep_all_entries: bool,
    result: ListResult,
    top_all_seen: HashSet<String>,
    top_clean_seen: HashSet<String>,
    pub saw_split_type: bool,
    // Current entry accumulator.
    raw_path: Option<String>,
    folder_explicit: bool,
    is_dir: bool,
    attrs_dir: bool,
    size: u64,
    packed: u64,
    encrypted: bool,
    method: String,
    modified: Option<String>,
}

impl SltParser {
    /// Streaming mode: exact counts/sizes/top-level/smallest-encrypted, while
    /// capping retained `entries` samples to protect memory on huge archives.
    pub fn new_streaming() -> Self {
        Self::with_mode(false)
    }

    /// Full mode: same exact aggregates plus every `ListEntry` retained.
    pub fn new_full() -> Self {
        Self::with_mode(true)
    }

    fn with_mode(keep_all_entries: bool) -> Self {
        Self {
            section: SltSection::Header,
            keep_all_entries,
            result: ListResult {
                streamed: true,
                ..ListResult::default()
            },
            top_all_seen: HashSet::new(),
            top_clean_seen: HashSet::new(),
            saw_split_type: false,
            raw_path: None,
            folder_explicit: false,
            is_dir: false,
            attrs_dir: false,
            size: 0,
            packed: 0,
            encrypted: false,
            method: String::new(),
            modified: None,
        }
    }

    fn reset_entry(&mut self, raw_path: String) {
        self.raw_path = Some(raw_path);
        self.folder_explicit = false;
        self.is_dir = false;
        self.attrs_dir = false;
        self.size = 0;
        self.packed = 0;
        self.encrypted = false;
        self.method.clear();
        self.modified = None;
    }

    fn flush_entry_with_cb(&mut self, on_entry: &mut (dyn FnMut(&ListEntry, usize, u64) + Send)) {
        let Some(raw_path) = self.raw_path.take() else {
            return;
        };
        let is_dir = if self.folder_explicit {
            self.is_dir
        } else {
            self.attrs_dir
        };
        let entry = ListEntry {
            path: raw_path.replace('\\', "/"),
            raw_path,
            is_dir,
            size: self.size,
            packed: self.packed,
            encrypted: self.encrypted,
            method: std::mem::take(&mut self.method),
            modified: self.modified.take(),
        };
        let norm = strip_leading_dots_slashes(&entry.path);
        if !norm.is_empty() {
            if let Some(top) = norm.split('/').next().filter(|t| !t.is_empty()) {
                if self.top_all_seen.insert(top.to_string()) {
                    self.result.top_level_all.push(top.to_string());
                }
                if !ListResult::is_junk_path(norm) && self.top_clean_seen.insert(top.to_string()) {
                    self.result.top_level_clean.push(top.to_string());
                }
            }
            if !self.result.office_like && is_office_path(norm) {
                self.result.office_like = true;
            }
        }
        if entry.is_dir {
            self.result.dir_entries += 1;
        } else {
            self.result.file_entries += 1;
            self.result.total_uncompressed_bytes = self
                .result
                .total_uncompressed_bytes
                .saturating_add(entry.size);
            if entry.encrypted {
                self.result.encrypted_file_count += 1;
                if entry.size > 0 {
                    let cand_key = entry.packed.min(entry.size);
                    let replace = match &self.result.smallest_encrypted_entry {
                        None => true,
                        Some(cur) => cand_key < cur.packed.min(cur.size),
                    };
                    if replace {
                        self.result.smallest_encrypted_entry = Some(entry.clone());
                    }
                }
            }
        }
        on_entry(
            &entry,
            self.result.file_entries + self.result.dir_entries,
            self.result.total_uncompressed_bytes,
        );
        if self.keep_all_entries || self.result.entries.len() < STREAM_ENTRY_SAMPLE_LIMIT {
            self.result.entries.push(entry);
        }
    }

    pub fn feed_line(&mut self, line: &str) {
        self.feed_line_with_cb(line, &mut |_, _, _| {});
    }

    pub fn feed_line_with_cb(
        &mut self,
        line: &str,
        on_entry: &mut (dyn FnMut(&ListEntry, usize, u64) + Send),
    ) {
        let clean = line.trim_end_matches(&['\r', '\n'][..]);
        if self.section == SltSection::Header {
            if clean.len() >= 10 && clean.bytes().all(|b| b == b'-') {
                self.section = SltSection::Entries;
                return;
            }
            if let Some((k, v)) = clean.split_once(" = ") {
                let k = k.trim();
                let v = v.trim();
                if k.is_empty() || k.starts_with('-') {
                    return;
                }
                match k {
                    "Type" => {
                        if v.eq_ignore_ascii_case("Split") {
                            self.saw_split_type = true;
                        }
                        self.result.archive_type = v.to_string();
                    }
                    "Offset" => {
                        self.result.offset = v.parse().unwrap_or(0);
                    }
                    "Embedded Stub Size" => {
                        self.result.stub_size = v.parse().unwrap_or(0);
                    }
                    "Physical Size" => {
                        self.result.physical_size = v.parse().unwrap_or(0);
                    }
                    "Volumes" => {
                        self.result.volumes = v.parse().unwrap_or(0);
                    }
                    "Total Physical Size" => {
                        self.result.total_physical_size = v.parse().unwrap_or(0);
                    }
                    _ => {}
                }
            }
            return;
        }

        // Preserve leading/trailing spaces and UTF-8 characters inside `Path = ...`.
        if let Some(raw_path) = clean.strip_prefix("Path = ") {
            self.flush_entry_with_cb(on_entry);
            self.reset_entry(raw_path.to_string());
            return;
        }
        if clean == "Path =" {
            self.flush_entry_with_cb(on_entry);
            self.reset_entry(String::new());
            return;
        }
        if self.raw_path.is_none() {
            return;
        }
        if let Some((k, v)) = clean.split_once(" = ") {
            let k = k.trim();
            let v = v.trim();
            if k.is_empty() || k.starts_with('-') {
                return;
            }
            match k {
                "Folder" => {
                    self.folder_explicit = true;
                    self.is_dir = v == "+";
                }
                "Attributes" => {
                    if v.starts_with('D') {
                        self.attrs_dir = true;
                    }
                }
                "Size" => {
                    self.size = v.parse().unwrap_or(0);
                }
                "Packed Size" => {
                    self.packed = v.parse().unwrap_or(0);
                }
                "Encrypted" => {
                    self.encrypted = v == "+";
                }
                "Method" => {
                    self.method = v.to_string();
                }
                "Modified" => {
                    if !v.is_empty() {
                        self.modified = Some(v.to_string());
                    }
                }
                _ => {}
            }
        }
    }

    pub fn finish(self) -> ListResult {
        self.finish_with_cb(&mut |_, _, _| {})
    }

    pub fn finish_with_cb(
        mut self,
        on_entry: &mut (dyn FnMut(&ListEntry, usize, u64) + Send),
    ) -> ListResult {
        self.flush_entry_with_cb(on_entry);
        self.result
    }
}

/// Parse `l -slt` output into the archive header + entries.
pub fn parse_slt(text: &str) -> ListResult {
    let mut parser = SltParser::new_full();
    for line in text.split('\n') {
        parser.feed_line(line);
    }
    parser.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\n7-Zip (z) 25.01 (arm64) : Copyright\n\nScanning the drive for archives:\n1 file, 102616600 bytes (98 MiB)\n\nListing archive: /tmp/a.mp4\n\n--\nPath = /tmp/a.mp4\nType = zip\nPhysical Size = 96324661\nOffset = 6291939\n\n----------\nPath = folder/preview.png\nFolder = -\nSize = 1098098\nPacked Size = 1098064\nEncrypted = +\nMethod = AES-256 Deflate\n\nPath = folder/sub\nFolder = +\nSize = 0\n";

    #[test]
    fn parses_header_and_entries() {
        let r = parse_slt(SAMPLE);
        assert_eq!(r.archive_type, "zip");
        assert_eq!(r.offset, 6291939);
        assert_eq!(r.entries.len(), 2);
        assert!(r.entries[0].encrypted);
        assert!(r.entries[1].is_dir);
        assert_eq!(r.top_level(true), vec!["folder".to_string()]);
        assert_eq!(r.smallest_encrypted().unwrap().path, "folder/preview.png");
        assert_eq!(r.total_uncompressed(), 1098098);
    }

    /// Real `-slt` output goes through a line reader that drops blank lines, so
    /// entries must be split on `Path = ` boundaries, not on empty lines.
    #[test]
    fn parses_entries_without_blank_lines() {
        const NO_BLANKS: &str = "Listing archive: /tmp/a.zip\n\n--\nPath = /tmp/a.zip\nType = zip\nOffset = 4242\n\n----------\nPath = pkg/a.txt\nFolder = -\nSize = 1\nEncrypted = +\nMethod = AES-256 Deflate\nPath = pkg/sub\nFolder = +\nSize = 0\nPath = top2.txt\nFolder = -\nSize = 7\n";
        let r = parse_slt(NO_BLANKS);
        assert_eq!(r.offset, 4242);
        assert_eq!(r.entries.len(), 3, "entries = {:?}", r.entries);
        assert_eq!(r.file_count(), 2);
        assert_eq!(
            r.top_level(true),
            vec!["pkg".to_string(), "top2.txt".to_string()]
        );
        assert_eq!(r.total_uncompressed(), 8);
        assert_eq!(r.smallest_encrypted().unwrap().path, "pkg/a.txt");
    }

    #[test]
    fn argv_mode_injects_password_after_command() {
        let args = vec![
            "t".to_string(),
            "-sccUTF-8".to_string(),
            "a.zip".to_string(),
        ];
        let injected = inject_password(&args, "pw1");
        assert_eq!(injected[0], "t");
        assert_eq!(injected[1], "-ppw1");
        assert_eq!(injected.len(), 4);
        assert_eq!(injected[3], "a.zip");
    }

    #[test]
    fn platform_default_matches_target() {
        #[cfg(windows)]
        assert_eq!(PasswordMode::platform_default(), PasswordMode::Argv);
        #[cfg(not(windows))]
        assert_eq!(PasswordMode::platform_default(), PasswordMode::Stdin);
    }

    #[test]
    fn retryable_spawn_errors_are_windows_lock_codes() {
        assert!(is_retryable_spawn_error(Some(5)));
        assert!(is_retryable_spawn_error(Some(32)));
        assert!(is_retryable_spawn_error(Some(225)));
        assert!(!is_retryable_spawn_error(Some(2)));
        assert!(!is_retryable_spawn_error(None));
    }

    #[test]
    fn failure_messages_are_actionable_and_bounded() {
        let exe = PathBuf::from("/opt/paranoia/binaries/mac/7zz");
        let err = sevenzip_failure(&exe, 2, "ERROR: x\nERROR: y\n");
        assert!(matches!(err, UpError::SevenZipFailed { code: 2, .. }));
        let msg = err.to_string();
        assert!(
            msg.contains("/opt/paranoia/binaries/mac/7zz"),
            "message: {msg}"
        );
        assert!(msg.contains("退出码 2"), "message: {msg}");
        assert!(msg.contains("ANYZIP_7Z"), "message: {msg}");

        // A huge stderr tail is truncated from the front, keeping the end.
        let long = format!("PREFIX {} SUFFIX", "x".repeat(5000));
        let msg = sevenzip_failure(&exe, 2, &long).to_string();
        assert!(msg.contains("SUFFIX"), "tail must be kept: {msg}");
        assert!(!msg.contains("PREFIX"), "head must be dropped: {msg}");
        assert!(
            msg.chars().count() < 1200,
            "message too long: {} chars",
            msg.chars().count()
        );

        // Spawn failures still name the executable and the remedy.
        let io_err = std::io::Error::from_raw_os_error(2);
        let msg = spawn_failure(&exe, &io_err).to_string();
        assert!(
            msg.contains("/opt/paranoia/binaries/mac/7zz"),
            "message: {msg}"
        );
        assert!(msg.contains("ANYZIP_7Z"), "message: {msg}");
    }

    #[test]
    fn junk_is_ignored_for_top_level() {
        let mut r = ListResult::default();
        r.entries.push(ListEntry {
            path: "__MACOSX/._x".into(),
            raw_path: String::new(),
            is_dir: false,
            size: 1,
            packed: 1,
            encrypted: false,
            method: String::new(),
            modified: None,
        });
        r.entries.push(ListEntry {
            path: "root/a.txt".into(),
            raw_path: String::new(),
            is_dir: false,
            size: 2,
            packed: 2,
            encrypted: false,
            method: String::new(),
            modified: None,
        });
        assert_eq!(r.top_level(false).len(), 2);
        assert_eq!(r.top_level(true), vec!["root".to_string()]);
    }

    /// Empty components (trailing `/`, `a//b`) are path syntax, not junk: they
    /// used to mark every directory entry as junk and skew `top_level(true)`.
    #[test]
    fn junk_path_ignores_empty_path_components() {
        for path in ["docs/", "", "./docs/", "a//b.txt", "empty_dir/"] {
            assert!(!ListResult::is_junk_path(path), "{path:?} must be content");
        }
        for path in [
            "__MACOSX/",
            "docs/__MACOSX/x",
            ".DS_Store",
            "docs/._x",
            "a//Thumbs.db",
        ] {
            assert!(ListResult::is_junk_path(path), "{path:?} must be junk");
        }
    }

    /// `--no-strip-junk` must reach 7-Zip: with the switch off the exclusions
    /// disappear and `.DS_Store` / `__MACOSX` are extracted again.
    #[tokio::test]
    async fn strip_junk_option_controls_extraction_exclusions() {
        let Ok(sz) = SevenZip::locate(None) else {
            eprintln!("7-Zip not available; skipping strip-junk extraction test");
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-strip-junk-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        std::fs::create_dir_all(src.join("__MACOSX")).unwrap();
        std::fs::write(src.join("keep.txt"), b"keep").unwrap();
        std::fs::write(src.join(".DS_Store"), b"junk").unwrap();
        std::fs::write(src.join("__MACOSX").join("x"), b"junk").unwrap();
        let status = std::process::Command::new(&sz.exe)
            .args([
                "a",
                "-tzip",
                "-mx=0",
                "sample.zip",
                "keep.txt",
                ".DS_Store",
                "__MACOSX/x",
            ])
            .current_dir(&src)
            .status()
            .unwrap();
        assert!(status.success(), "7-Zip failed to build junk fixture");
        let archive = src.join("sample.zip");
        let cancel = CancelToken::new();
        for (strip_junk, junk_expected) in [(false, true), (true, false)] {
            let dest = dir.join(if strip_junk { "filtered" } else { "unfiltered" });
            sz.extract_with_options(
                &archive,
                None,
                &dest,
                strip_junk,
                &cancel,
                &mut |_| {},
            )
            .await
            .unwrap();
            assert!(dest.join("keep.txt").exists(), "payload always extracted");
            assert_eq!(
                dest.join(".DS_Store").exists(),
                junk_expected,
                "strip_junk={strip_junk}: .DS_Store handling"
            );
            assert_eq!(
                dest.join("__MACOSX").join("x").exists(),
                junk_expected,
                "strip_junk={strip_junk}: __MACOSX handling"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_slt_parser_handles_over_8mib_and_chinese_paths() {
        let mut parser = SltParser::new_streaming();
        for line in [
            "7-Zip 25.01 (x64)",
            "Listing archive: D:\\测试\\large.zip",
            "--",
            "Path = D:\\测试\\large.zip",
            "Type = zip",
            "Physical Size = 12345678",
            "----------",
        ] {
            parser.feed_line(line);
        }

        let mut total_bytes = 0usize;
        let mut expected_files = 0usize;
        let mut expected_size = 0u64;
        let count = 65_000usize;
        for i in 0..count {
            let block = [
                format!("Path = 根目录A\\子目录\\文件_{i:05}_测试数据与长路径占位文本_ABCDEFGH.txt"),
                "Folder = -".to_string(),
                "Size = 100".to_string(),
                "Packed Size = 50".to_string(),
                "Encrypted = -".to_string(),
                "Method = Deflate".to_string(),
            ];
            for l in &block {
                total_bytes += l.len() + 1;
                parser.feed_line(l);
            }
            expected_files += 1;
            expected_size += 100;
        }
        assert!(
            total_bytes > 8 * 1024 * 1024,
            "fixture must exceed 8 MiB capture limit, got {total_bytes} bytes"
        );

        // Append extra entries strictly past the 8 MiB mark.
        for l in [
            "Path = 尾目录\\ 含前后空格 .txt",
            "Folder = -",
            "Size = 42",
            "Packed Size = 12",
            "Encrypted = +",
            "Method = AES-256 Deflate",
            "Path = 尾目录\\空目录",
            "Attributes = D",
            "Size = 0",
            "Path = __MACOSX\\._ignored",
            "Folder = -",
            "Size = 5",
            "Path = [Content_Types].xml",
            "Folder = -",
            "Size = 8",
        ] {
            parser.feed_line(l);
        }
        expected_files += 3;
        expected_size += 42 + 5 + 8;

        let res = parser.finish();
        assert!(res.streamed);
        assert_eq!(res.archive_type, "zip");
        assert_eq!(res.file_count(), expected_files);
        assert_eq!(res.dir_entries, 1);
        assert_eq!(res.total_uncompressed(), expected_size);
        assert_eq!(res.encrypted_count(), 1);
        assert!(res.looks_like_office());
        assert_eq!(
            res.entries.len(),
            STREAM_ENTRY_SAMPLE_LIMIT,
            "streaming mode must bound in-memory samples"
        );
        let smallest = res.smallest_encrypted().expect("encrypted entry past 8 MiB");
        assert_eq!(smallest.path, "尾目录/ 含前后空格 .txt");
        assert_eq!(smallest.raw_path, "尾目录\\ 含前后空格 .txt");
        assert_eq!(
            res.top_level(true),
            vec!["根目录A", "尾目录", "[Content_Types].xml"]
        );
        assert_eq!(
            res.top_level(false),
            vec!["根目录A", "尾目录", "__MACOSX", "[Content_Types].xml"]
        );
    }
}
