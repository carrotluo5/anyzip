//! anyzip-unpack-core: detection + smart extraction engine for archives,
//! masked archives, self-extracting executables and Paranoia File Encryption v4
//! (`SSEFE`) containers. UI-agnostic; driven by the CLI or the Tauri app.

pub mod cancel;
pub mod concurrency;
pub mod detect;
pub mod engine;
pub mod error;
pub mod history;
pub mod layout;
pub mod preview;
pub mod processed;
pub mod queue;
pub mod settings;
pub mod sevenzip;
pub mod sfx;
pub mod split;
pub mod ssefe;
pub mod types;
pub mod util;

pub use cancel::{CancelToken, PauseGate};
pub use concurrency::{detect_storage_kind, ConcurrencyController, StorageKind};
pub use detect::detect;
pub use engine::{verify_nested_pending, Engine, NestedVerifyResult};
pub use error::{Result, UpError};
pub use history::{HistoryRecord, HistoryStore};
pub use layout::{
    archive_stem, plan_dest, strip_junk_tree, BatchConflictState, ConflictAction, ConflictDecision,
    ConflictHandler, ConflictKind, ConflictPrompt,
};
pub use preview::{
    build_preview_session, PreviewChildrenPage, PreviewConflictKind, PreviewNodeDto,
    PreviewSession, PreviewSummaryDto,
};
pub use processed::ProcessedStore;
pub use queue::{expand_inputs, run_batch, Sink};
pub use settings::Settings;
pub use sevenzip::{PasswordMode, PwCheck, SevenZip};
pub use ssefe::{decrypt_to_path, decrypt_to_temp, enc_probe, SsefeError, SsefeProbe};
pub use types::*;

/// Name prefix of staging folders/files. Cleaned up on the next run by
/// `cleanup-staging` (CLI) and matched by the GUI's `stagingPrefix` app info.
pub const TMP_PREFIX: &str = ".anyzip-tmp-";
/// Previous staging prefix kept for leftover cleanup across upgrades.
pub const LEGACY_TMP_PREFIX: &str = ".upzip-tmp-";
