//! Shared data types for the engine (serde-friendly for the Tauri bridge).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictPolicy {
    /// Never touch existing files; give the extracted item a free name (`name (1)`).
    Rename,
    /// Keep what is already there, drop the freshly extracted item.
    Skip,
    /// Replace existing files with the extracted ones (type conflicts still protected).
    Overwrite,
    /// Only replace an existing file when both timestamps are reliable and incoming is newer.
    OverwriteOlder,
    /// Only replace an existing file when incoming file is strictly larger.
    KeepLarger,
    /// Prompt interactively for each conflict (falls back to Skip when non-interactive).
    Ask,
}

impl Default for ConflictPolicy {
    fn default() -> Self {
        ConflictPolicy::Rename
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LayoutPolicy {
    /// 1 top-level item -> extract into the folder itself; 2+ -> create a folder named after the archive.
    Smart,
    /// Always create a folder named after the archive.
    Folder,
    /// Always extract into the folder itself.
    Direct,
}

impl Default for LayoutPolicy {
    fn default() -> Self {
        LayoutPolicy::Smart
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    /// Plain archive (.zip/.7z/.rar/...)
    Archive,
    /// Archive hidden inside another container (.mp4 + appended zip, etc.)
    MaskedArchive,
    /// PE executable with an appended archive payload (self-extracting)
    SfxExecutable,
    /// Paranoia File Encryption v4 (SSEFE) container — decrypt first, then treat
    /// the inner ZIP as the source archive.
    SsefeEncrypted,
    NotArchive,
    Unknown,
}

impl Default for FileKind {
    fn default() -> Self {
        FileKind::Unknown
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PasswordState {
    NoPassword,
    NeedsPassword,
    Unknown,
}

impl Default for PasswordState {
    fn default() -> Self {
        PasswordState::Unknown
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Detection {
    pub path: PathBuf,
    pub size: u64,
    pub kind: FileKind,
    /// "none" | "pe" | "mp4" | "other" | "ssefe"
    pub container: String,
    pub format: Option<String>,
    /// Byte offset at which the embedded archive payload starts (0 = whole file is the archive).
    pub offset: Option<u64>,
    /// For SFX: size of the executable stub (7-Zip's `Embedded Stub Size`).
    pub stub_size: Option<u64>,
    pub total_entries: usize,
    pub encrypted_entries: usize,
    pub top_level: Vec<String>,
    pub total_uncompressed: u64,
    pub password_state: PasswordState,
    /// Password candidates scraped from archive comments / stub strings.
    pub hints: Vec<String>,
    /// Smallest encrypted entry — used for the ~10 ms password check.
    pub quick_entry: Option<String>,
    /// True when `7zz l` worked without a password (entry-encrypted archives do).
    pub listing_ok_no_pw: bool,
    /// Entry layout looks like an OOXML/JAR document container.
    pub office_like: bool,
    /// Temp file holding a carved-out payload when 7-Zip could not read the container.
    pub carved_path: Option<PathBuf>,
    pub fingerprint: String,
    /// If set, the payload was carved into a temp file starting at this offset.
    pub carved_from: Option<u64>,
    pub notes: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Success,
    PartialSuccess,
    Skipped,
    NeedsPassword,
    Failed,
    Cancelled,
}

/// Metadata for a single volume belonging to a split archive family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitVolumeInfo {
    pub index: u32,
    pub name: String,
    pub path: PathBuf,
    pub size: u64,
}

/// Logical summary of a split / multi-volume archive family.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SplitGroupInfo {
    pub family_id: String,
    pub display_name: String,
    pub format: String,
    pub encrypted: bool,
    pub volumes: Vec<SplitVolumeInfo>,
    pub expected_volumes: Option<u32>,
    pub missing_first: bool,
    pub missing_hint: Option<String>,
    pub total_bytes: u64,
}

/// Immutable identity snapshot for a preserved intermediate file created by a
/// task when nested extraction stops early. Used to detect tampering/replacement
/// before resuming and before cleaning up intermediates.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RetainedFileRecord {
    pub path: PathBuf,
    pub size: u64,
    pub sha256: String,
    #[serde(default)]
    pub mtime_ms: Option<u64>,
    #[serde(default)]
    pub volume_id: Option<u64>,
    #[serde(default)]
    pub file_id: Option<u64>,
}

/// Machine-readable reason why verifying a [`NestedPending`] state failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NestedVerifyFailureKind {
    MissingVolume,
    InputChanged,
    InputMissing,
    UnverifiableIdentity,
    InvalidRecord,
    Expired,
}

/// State persisted on a task outcome when the outer layer succeeded and was
/// landed cleanly, but an inner nested archive still needs follow-up.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NestedPending {
    #[serde(default)]
    pub resume_id: String,
    #[serde(default)]
    pub origin_path: PathBuf,
    pub depth: usize,
    #[serde(default)]
    pub consumed_depth: usize,
    #[serde(default)]
    pub max_depth: usize,
    #[serde(default)]
    pub layout: LayoutPolicy,
    #[serde(default)]
    pub conflict: ConflictPolicy,
    #[serde(default)]
    pub output_root: Option<PathBuf>,
    pub inner_paths: Vec<PathBuf>,
    #[serde(default)]
    pub retained_files: Vec<RetainedFileRecord>,
    #[serde(default)]
    pub is_split: bool,
    #[serde(default)]
    pub expected_first_name: Option<String>,
    pub resume_entry: PathBuf,
    pub dest_dir: PathBuf,
    pub reason: String,
    /// `"needs_password" | "missing_volume" | "max_depth" | "extract_failed"`
    pub cause: String,
    pub missing_hint: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TaskOutcome {
    pub task_id: u64,
    pub status: Option<TaskStatus>,
    pub path: PathBuf,
    /// Every volume path of a split archive family (first volume first, in
    /// volume order). The task is represented by the first volume, so the GUI
    /// uses this to settle the status rows of the sibling volumes too. Empty
    /// for standalone files.
    pub related_paths: Vec<PathBuf>,
    pub detection: Option<Detection>,
    pub dest: Option<PathBuf>,
    pub files: usize,
    pub bytes: u64,
    #[serde(default)]
    pub skipped_files: usize,
    #[serde(default)]
    pub renamed_items: usize,
    /// Concrete top-level paths actually landed on disk (including renamed names
    /// and final nested cascade outputs).
    #[serde(default)]
    pub outputs: Vec<PathBuf>,
    /// True when warnings/skips/type-conflicts/incomplete nesting affect the
    /// completeness of the extracted result.
    #[serde(default)]
    pub integrity_issues: bool,
    /// Set when outer extraction succeeded but an inner archive stopped early.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nested_pending: Option<NestedPending>,
    pub reason: Option<String>,
    pub password_source: Option<String>,
    pub passwords_tried: usize,
    /// Non-fatal problems (skipped unsafe entries, nested archives kept as-is, ...).
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TaskEvent {
    TaskQueued {
        id: u64,
        path: PathBuf,
        size: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        split: Option<SplitGroupInfo>,
    },
    TaskStage {
        id: u64,
        stage: String,
        detail: Option<String>,
    },
    TaskDetected {
        id: u64,
        detection: Detection,
    },
    TaskProgress {
        id: u64,
        percent: Option<u8>,
        line: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        processed_bytes: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        total_bytes: Option<u64>,
    },
    TaskPasswordAttempt {
        id: u64,
        source: String,
        ok: bool,
        tried: usize,
    },
    TaskPasswordMissing {
        id: u64,
        tried: usize,
    },
    TaskFinished {
        id: u64,
        outcome: TaskOutcome,
    },
    Log {
        line: String,
    },
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Summary {
    pub total: usize,
    pub success: usize,
    #[serde(default)]
    pub partial_success: usize,
    pub skipped: usize,
    pub needs_password: usize,
    pub failed: usize,
    pub cancelled: usize,
    pub bytes: u64,
    pub elapsed_ms: u64,
}

impl Summary {
    pub fn record(&mut self, o: &TaskOutcome) {
        self.total += 1;
        self.bytes += o.bytes;
        match o.status {
            Some(TaskStatus::Success) => self.success += 1,
            Some(TaskStatus::PartialSuccess) => self.partial_success += 1,
            Some(TaskStatus::Skipped) => self.skipped += 1,
            Some(TaskStatus::NeedsPassword) => self.needs_password += 1,
            Some(TaskStatus::Failed) => self.failed += 1,
            Some(TaskStatus::Cancelled) => self.cancelled += 1,
            None => self.failed += 1,
        }
    }
}

/// Upper bound for nested cascade depth (protects against archive bombs).
pub const MAX_NESTED_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConcurrencyMode {
    /// Fixed concurrency controlled by `jobs`.
    #[default]
    Manual,
    /// Dynamic storage- and throughput-aware scheduling.
    Auto,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RunConfig {
    /// Where to extract. `None` = next to each archive.
    pub output_root: Option<PathBuf>,
    pub conflict: ConflictPolicy,
    pub layout: LayoutPolicy,
    /// Concurrent archives.
    pub jobs: usize,
    /// Manual fixed concurrency vs dynamic auto-tuning.
    #[serde(default)]
    pub concurrency_mode: ConcurrencyMode,
    /// Keep the staging directory when extraction failed (for inspection).
    pub keep_broken: bool,
    /// Try the empty password as a last resort (off by default: 7-Zip treats an empty
    /// `-p` as "prompt me", which we cannot feed interactively).
    pub try_empty_password: bool,
    /// Skip archives whose fingerprint was already extracted successfully.
    ///
    /// Off by default: silently skipping on stale history records is confusing
    /// (and a record written by a debug run must not hide the user's file).
    /// The GUI/CLI opt in explicitly, and the v2 settings migration resets the
    /// old default once.
    pub skip_processed: bool,
    /// Strip `__MACOSX`, `.DS_Store`, `._*`, `Thumbs.db` from the result.
    pub strip_junk: bool,
    /// Cascade-unpack: when the result is a single archive file (e.g. an mp4
    /// that unpacked to one .rar), keep unpacking until final files/folders.
    pub nested: bool,
    /// Maximum nested cascade depth (clamped to `1..=8` when used).
    pub max_depth: usize,
    /// Abort the batch after the first failed / password-required task.
    pub stop_on_error: bool,
    /// Recurse into dropped folders.
    pub recursive: bool,
    /// Detect + plan only, never write anything.
    pub dry_run: bool,
    /// Expand archives that are really Office/JAR containers (.docx/.jar/...).
    pub force_documents: bool,
    /// Windows-only downgrade path: run a self-extracting .exe when its payload
    /// cannot be read as data. Off by default; never used on macOS.
    pub allow_execute_sfx: bool,
    /// Extra passwords to try first (from the CLI `-p`).
    pub passwords: Vec<String>,
    /// Required free space multiplier (e.g. 1.1 = 10% headroom).
    pub min_free_ratio: f64,
    /// Override for the processed-fingerprint store (`processed.json`).
    pub processed_path: Option<PathBuf>,
}

impl RunConfig {
    /// `max_depth` clamped to the supported range. Config files are user-editable,
    /// so never trust the raw value.
    pub fn effective_max_depth(&self) -> usize {
        self.max_depth.clamp(1, MAX_NESTED_DEPTH)
    }
}

impl Default for RunConfig {
    fn default() -> Self {
        Self {
            output_root: None,
            conflict: ConflictPolicy::default(),
            layout: LayoutPolicy::default(),
            jobs: 2,
            concurrency_mode: ConcurrencyMode::Manual,
            keep_broken: false,
            try_empty_password: false,
            skip_processed: false,
            strip_junk: true,
            nested: true,
            max_depth: 4,
            stop_on_error: false,
            recursive: true,
            dry_run: false,
            force_documents: false,
            allow_execute_sfx: false,
            passwords: Vec::new(),
            min_free_ratio: 1.1,
            processed_path: None,
        }
    }
}

/// Progress line coming out of 7-Zip.
#[derive(Clone, Debug, Serialize)]
pub struct Progress {
    pub percent: Option<u8>,
    pub line: String,
}
