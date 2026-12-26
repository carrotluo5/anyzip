//! Smart output layout, conflict naming and conflict-aware moves.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::error::{Result, UpError};
use crate::types::{ConflictPolicy, LayoutPolicy};
use crate::util::{
    copy_file_with_identity, count_tree, inspect_file_identity, move_file_with_identity,
    move_path, normalize_path_key, path_exists_no_follow, remove_path,
    replace_file_safely_with_identity, sanitize_component, FileIdentity,
};

/// Earliest plausible file mtime (1980-01-01T00:00:00Z in ms). Older values
/// (e.g. Unix epoch 0 or bogus DOS timestamps) are treated as unreliable.
const MIN_RELIABLE_MTIME_MS: u64 = 315_532_800_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    FileVsFile,
    FileVsDir,
    DirVsFile,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictAction {
    Overwrite,
    Skip,
    Rename,
    Cancel,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictPrompt {
    pub id: u64,
    pub task_id: u64,
    pub archive_path: PathBuf,
    pub target_path: PathBuf,
    pub kind: ConflictKind,
    pub incoming_size: u64,
    pub incoming_mtime_ms: Option<u64>,
    pub existing_size: u64,
    pub existing_mtime_ms: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConflictDecision {
    pub action: ConflictAction,
    pub apply_to_batch: bool,
}

pub type ConflictHandler = Arc<dyn Fn(ConflictPrompt) -> ConflictDecision + Send + Sync>;

/// Per-batch conflict resolution memory (scoped by `ConflictKind` so applying
/// "overwrite" to file-vs-file collisions never silently overrides type conflicts).
pub struct BatchConflictState {
    handler: Option<ConflictHandler>,
    remembered: Mutex<HashMap<ConflictKind, ConflictAction>>,
    prompt_lock: Mutex<()>,
    seq: AtomicU64,
}

impl BatchConflictState {
    pub fn new(handler: Option<ConflictHandler>) -> Self {
        Self {
            handler,
            remembered: Mutex::new(HashMap::new()),
            prompt_lock: Mutex::new(()),
            seq: AtomicU64::new(1),
        }
    }

    fn clamp_action(kind: ConflictKind, action: ConflictAction) -> ConflictAction {
        if kind != ConflictKind::FileVsFile && action == ConflictAction::Overwrite {
            ConflictAction::Skip
        } else {
            action
        }
    }

    fn lookup_remembered(&self, kind: ConflictKind) -> Option<ConflictAction> {
        let map = self.remembered.lock().unwrap_or_else(|p| p.into_inner());
        map.get(&kind).copied().map(|a| Self::clamp_action(kind, a))
    }

    pub fn resolve(
        &self,
        task_id: u64,
        archive_path: &Path,
        target_path: &Path,
        kind: ConflictKind,
        incoming_size: u64,
        incoming_mtime_ms: Option<u64>,
        existing_size: u64,
        existing_mtime_ms: Option<u64>,
        cancel: &CancelToken,
    ) -> ConflictAction {
        if cancel.is_cancelled() {
            return ConflictAction::Cancel;
        }
        if let Some(saved) = self.lookup_remembered(kind) {
            return saved;
        }
        let Some(handler) = &self.handler else {
            // Non-interactive fallback: protect existing files.
            return ConflictAction::Skip;
        };
        // Serialize interactive prompts per batch so concurrent waiters
        // re-check cancellation and any newly published batch decision before
        // invoking the UI handler.
        let _prompt_guard = self.prompt_lock.lock().unwrap_or_else(|p| p.into_inner());
        if cancel.is_cancelled() {
            return ConflictAction::Cancel;
        }
        if let Some(saved) = self.lookup_remembered(kind) {
            return saved;
        }
        let prompt = ConflictPrompt {
            id: self.seq.fetch_add(1, Ordering::Relaxed),
            task_id,
            archive_path: archive_path.to_path_buf(),
            target_path: target_path.to_path_buf(),
            kind,
            incoming_size,
            incoming_mtime_ms,
            existing_size,
            existing_mtime_ms,
        };
        let decision = handler(prompt);
        if decision.action == ConflictAction::Cancel {
            return ConflictAction::Cancel;
        }
        let safe_action = Self::clamp_action(kind, decision.action);
        if decision.apply_to_batch {
            let mut map = self.remembered.lock().unwrap_or_else(|p| p.into_inner());
            map.insert(kind, safe_action);
        }
        safe_action
    }
}

/// Context passed down during landing so `ConflictPolicy::Ask` can prompt per item.
pub struct LandConflictCtx<'a> {
    pub task_id: u64,
    pub archive_path: &'a Path,
    pub batch: &'a BatchConflictState,
    pub cancel: &'a CancelToken,
}

/// Return modification time in Unix epoch milliseconds only when plausible.
pub fn file_mtime_ms(meta: &fs::Metadata) -> Option<u64> {
    let modified = meta.modified().ok()?;
    let ms = modified.duration_since(UNIX_EPOCH).ok()?.as_millis() as u64;
    (ms >= MIN_RELIABLE_MTIME_MS).then_some(ms)
}

pub fn is_junk_name(name: &str) -> bool {
    if name.is_empty() {
        return true;
    }
    if name.starts_with("._") {
        return true;
    }
    let low = name.to_ascii_lowercase();
    matches!(
        low.as_str(),
        "__macosx"
            | ".ds_store"
            | ".spotlight-v100"
            | ".trashes"
            | ".fseventsd"
            | "thumbs.db"
            | "desktop.ini"
    )
}

const COMPOUND_TAR_EXTS: &[&str] = &[
    "gz", "gzip", "xz", "bz2", "bzip2", "zst", "zstd", "lzma", "lz", "lz4", "z", "br",
];

fn strip_compound_tar_stem(file_name: &str) -> Option<&str> {
    let lower = file_name.to_ascii_lowercase();
    let inner = match lower.strip_suffix(".enc") {
        Some(stem) => &file_name[..stem.len()],
        None => file_name,
    };
    let (before_comp, comp) = inner.rsplit_once('.')?;
    if !COMPOUND_TAR_EXTS
        .iter()
        .any(|ext| comp.eq_ignore_ascii_case(ext))
    {
        return None;
    }
    let (stem, tar_ext) = before_comp.rsplit_once('.')?;
    if !tar_ext.eq_ignore_ascii_case("tar") || stem.is_empty() {
        return None;
    }
    Some(stem)
}

/// Sanitised archive base name: "示例 A.mp4" -> "示例 A".
///
/// Split families collapse to the family stem so every volume maps to one output
/// folder: "3138.7z.001" -> "3138", "x.part1.rar" -> "x", "demo.z01" -> "demo",
/// "demo.r00" -> "demo", and SSEFE-encrypted volumes ("3138.7z.001.enc") likewise.
/// Compound `.tar.<comp>` archives strip both suffixes (`foo.tar.gz` -> `foo`).
pub fn archive_stem(archive: &Path) -> String {
    if let Some(name) = archive.file_name().and_then(|name| name.to_str()) {
        if let Some(volume) = crate::split::parse_volume_name(name) {
            return sanitize_component(&volume.stem());
        }
        if let Some(stem) = strip_compound_tar_stem(name) {
            return sanitize_component(stem);
        }
    }
    let stem = archive
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    sanitize_component(&stem)
}

#[derive(Debug, Clone)]
pub struct Plan {
    /// Folder that already exists (parent of the archive, or the output root).
    pub parent: PathBuf,
    /// Folder the extracted top-level items land in.
    pub dest_root: PathBuf,
    /// True when we created a folder named after the archive.
    pub foldered: bool,
}

/// Decide where extracted top-level items go.
///
/// * `Smart`: a single top-level item goes straight into the target folder,
///   two or more go into `<target>/<archive stem>/`.
pub fn plan_dest(
    layout: LayoutPolicy,
    archive: &Path,
    out_root: Option<&Path>,
    top_count: usize,
) -> Plan {
    let parent = out_root
        .map(Path::to_path_buf)
        .or_else(|| archive.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));
    let foldered = match layout {
        LayoutPolicy::Direct => false,
        LayoutPolicy::Folder => true,
        LayoutPolicy::Smart => top_count > 1,
    };
    let dest_root = if foldered {
        parent.join(archive_stem(archive))
    } else {
        parent.clone()
    };
    Plan {
        parent,
        dest_root,
        foldered,
    }
}

/// Free name next to `target`: keeps the old desktop convention (`x.txt` -> `x (1).txt`),
/// directories get the counter appended to the whole name
/// (`pkg.v1.5` -> `pkg.v1.5 (1)`) — never split on the dots inside a folder name.
pub fn unique_sibling(target: &Path, source_is_dir: bool) -> PathBuf {
    if !path_exists_no_follow(target) {
        return target.to_path_buf();
    }
    let parent = target.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let full_name = target
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "item".to_string());

    if source_is_dir {
        for i in 1..10_000 {
            let cand = parent.join(format!("{full_name} ({i})"));
            if !path_exists_no_follow(&cand) {
                return cand;
            }
        }
        let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
        return parent.join(format!("{full_name} ({suffix})"));
    }

    let stem = target
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "item".to_string());
    let ext = target
        .extension()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    for i in 1..10_000 {
        let name = if ext.is_empty() {
            format!("{stem} ({i})")
        } else {
            format!("{stem} ({i}).{ext}")
        };
        let cand = parent.join(name);
        if !path_exists_no_follow(&cand) {
            return cand;
        }
    }
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    if ext.is_empty() {
        parent.join(format!("{stem} ({suffix})"))
    } else {
        parent.join(format!("{stem} ({suffix}).{ext}"))
    }
}

/// Process-wide per-directory landing locks to serialize concurrent tasks
/// targeting the same output directory or destination root.
pub fn with_land_locks<T>(paths: &[&Path], f: impl FnOnce() -> T) -> T {
    static LAND_LOCKS: OnceLock<Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();
    let map_mutex = LAND_LOCKS.get_or_init(|| Mutex::new(HashMap::new()));

    let mut keys: Vec<PathBuf> = paths.iter().map(|p| normalize_path_key(p)).collect();
    keys.sort();
    keys.dedup();

    let lock_arcs: Vec<(PathBuf, Arc<Mutex<()>>)> = {
        let mut map = map_mutex.lock().unwrap_or_else(|p| p.into_inner());
        keys.into_iter()
            .map(|key| {
                let arc = map
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(Mutex::new(())))
                    .clone();
                (key, arc)
            })
            .collect()
    };

    let mut guards = Vec::with_capacity(lock_arcs.len());
    for (_, arc) in &lock_arcs {
        guards.push(arc.lock().unwrap_or_else(|p| p.into_inner()));
    }
    let result = f();
    drop(guards);

    let mut map = map_mutex.lock().unwrap_or_else(|p| p.into_inner());
    for (key, arc) in lock_arcs {
        if Arc::strong_count(&arc) == 2 {
            if let Some(current) = map.get(&key) {
                if Arc::ptr_eq(current, &arc) {
                    map.remove(&key);
                }
            }
        }
    }
    result
}

/// Atomically create `target` or a free sibling directory (`target (1)`, ...).
/// Returns `(created_path, was_renamed)`.
pub fn claim_unique_dir(target: &Path) -> Result<(PathBuf, bool)> {
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| UpError::Io {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }
    if !path_exists_no_follow(target) {
        match fs::create_dir(target) {
            Ok(()) => return Ok((target.to_path_buf(), false)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => {
                return Err(UpError::Io {
                    path: target.to_path_buf(),
                    source: e,
                })
            }
        }
    }
    let parent = target.parent().map(|p| p.to_path_buf()).unwrap_or_default();
    let full_name = target
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| "archive".to_string());
    for i in 1..10_000 {
        let cand = parent.join(format!("{full_name} ({i})"));
        if path_exists_no_follow(&cand) {
            continue;
        }
        match fs::create_dir(&cand) {
            Ok(()) => return Ok((cand, true)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(UpError::Io { path: cand, source: e }),
        }
    }
    let suffix = &uuid::Uuid::new_v4().simple().to_string()[..8];
    let cand = parent.join(format!("{full_name} ({suffix})"));
    fs::create_dir(&cand).map_err(|e| UpError::Io {
        path: cand.clone(),
        source: e,
    })?;
    Ok((cand, true))
}

/// Concrete file/directory entry committed to disk during landing.
#[derive(Debug, Clone)]
pub struct WrittenEntry {
    pub path: PathBuf,
    pub is_dir: bool,
    pub size: Option<u64>,
    /// Commit-time OS object identity captured when `capture_identity` is true.
    pub identity: Option<FileIdentity>,
    /// Error encountered while capturing commit-time identity (if any).
    pub identity_error: Option<String>,
}

#[derive(Default, Debug, Clone)]
pub struct MoveStats {
    pub files: u64,
    pub bytes: u64,
    pub skipped: u64,
    pub renamed: u64,
    pub type_conflicts: u64,
    pub warnings: Vec<String>,
    pub written: Vec<WrittenEntry>,
}

impl MoveStats {
    fn merge(&mut self, other: MoveStats) {
        self.files += other.files;
        self.bytes += other.bytes;
        self.skipped += other.skipped;
        self.renamed += other.renamed;
        self.type_conflicts += other.type_conflicts;
        self.warnings.extend(other.warnings);
        self.written.extend(other.written);
    }

    pub fn merge_public(&mut self, other: MoveStats) {
        self.merge(other);
    }
}

fn collect_written_tree(root: &Path, out: &mut Vec<WrittenEntry>) -> (u64, u64) {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let Ok(meta) = fs::symlink_metadata(root) else {
        return (0, 0);
    };
    if meta.file_type().is_symlink() {
        return (0, 0);
    }
    if meta.is_dir() {
        out.push(WrittenEntry {
            path: root.to_path_buf(),
            is_dir: true,
            size: None,
            identity: None,
            identity_error: None,
        });
        if let Ok(rd) = fs::read_dir(root) {
            let mut children: Vec<(std::ffi::OsString, PathBuf)> = rd
                .flatten()
                .map(|e| (e.file_name(), e.path()))
                .collect();
            children.sort_by(|a, b| a.0.cmp(&b.0));
            for (_, child) in children {
                let (f, b) = collect_written_tree(&child, out);
                files += f;
                bytes += b;
            }
        }
    } else if meta.is_file() {
        files = 1;
        bytes = meta.len();
        out.push(WrittenEntry {
            path: root.to_path_buf(),
            is_dir: false,
            size: Some(bytes),
            identity: None,
            identity_error: None,
        });
    }
    (files, bytes)
}

struct StagedTreeEntry {
    rel: PathBuf,
    is_dir: bool,
    size: Option<u64>,
    identity: Option<FileIdentity>,
    identity_error: Option<String>,
}

fn collect_staging_identities(cur: &Path, rel: &Path, out: &mut Vec<StagedTreeEntry>) {
    let Ok(meta) = fs::symlink_metadata(cur) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_dir() {
        out.push(StagedTreeEntry {
            rel: rel.to_path_buf(),
            is_dir: true,
            size: None,
            identity: None,
            identity_error: None,
        });
        if let Ok(rd) = fs::read_dir(cur) {
            let mut children: Vec<(std::ffi::OsString, PathBuf)> = rd
                .flatten()
                .map(|e| (e.file_name(), e.path()))
                .collect();
            children.sort_by(|a, b| a.0.cmp(&b.0));
            for (name, child) in children {
                collect_staging_identities(&child, &rel.join(name), out);
            }
        }
    } else if meta.is_file() {
        match inspect_file_identity(cur) {
            Ok(id) => {
                out.push(StagedTreeEntry {
                    rel: rel.to_path_buf(),
                    is_dir: false,
                    size: Some(id.size),
                    identity: Some(id),
                    identity_error: None,
                });
            }
            Err(err) => {
                out.push(StagedTreeEntry {
                    rel: rel.to_path_buf(),
                    is_dir: false,
                    size: Some(meta.len()),
                    identity: None,
                    identity_error: Some(err.to_string()),
                });
            }
        }
    }
}

fn copy_dir_with_identity(
    src: &Path,
    dst: &Path,
    out: &mut Vec<WrittenEntry>,
) -> Result<(u64, u64)> {
    fs::create_dir_all(dst).map_err(|e| UpError::Io {
        path: dst.to_path_buf(),
        source: e,
    })?;
    out.push(WrittenEntry {
        path: dst.to_path_buf(),
        is_dir: true,
        size: None,
        identity: None,
        identity_error: None,
    });
    let mut files = 0u64;
    let mut bytes = 0u64;
    let rd = fs::read_dir(src).map_err(|e| UpError::Io {
        path: src.to_path_buf(),
        source: e,
    })?;
    let mut children: Vec<(std::ffi::OsString, PathBuf)> = rd
        .flatten()
        .map(|e| (e.file_name(), e.path()))
        .collect();
    children.sort_by(|a, b| a.0.cmp(&b.0));
    for (name, child) in children {
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let target = dst.join(name);
        if meta.is_dir() {
            let (f, b) = copy_dir_with_identity(&child, &target, out)?;
            files += f;
            bytes += b;
        } else if meta.is_file() {
            let (n, id) = copy_file_with_identity(&child, &target, true)?;
            files += 1;
            bytes += n;
            out.push(WrittenEntry {
                path: target,
                is_dir: false,
                size: Some(n),
                identity: id,
                identity_error: None,
            });
        }
    }
    Ok((files, bytes))
}

fn move_dir_whole_with_identity(
    src: &Path,
    dst: &Path,
    capture: bool,
    out: &mut Vec<WrittenEntry>,
) -> Result<(u64, u64)> {
    if !capture {
        move_path(src, dst)?;
        return Ok(collect_written_tree(dst, out));
    }
    let mut staged = Vec::new();
    collect_staging_identities(src, Path::new(""), &mut staged);
    match fs::rename(src, dst) {
        Ok(()) => {
            let mut files = 0u64;
            let mut bytes = 0u64;
            for entry in staged {
                let target = if entry.rel.as_os_str().is_empty() {
                    dst.to_path_buf()
                } else {
                    dst.join(&entry.rel)
                };
                if !entry.is_dir {
                    files += 1;
                    bytes += entry.size.unwrap_or(0);
                }
                out.push(WrittenEntry {
                    path: target,
                    is_dir: entry.is_dir,
                    size: entry.size,
                    identity: entry.identity,
                    identity_error: entry.identity_error,
                });
            }
            Ok((files, bytes))
        }
        Err(_) => {
            let (files, bytes) = copy_dir_with_identity(src, dst, out)?;
            remove_path(src)?;
            Ok((files, bytes))
        }
    }
}

/// Recursively delete junk entries (`__MACOSX`, `.DS_Store`, `._*`, `Thumbs.db`).
pub fn strip_junk_tree(root: &Path) -> Result<()> {
    let rd = match fs::read_dir(root) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    for e in rd.flatten() {
        let p = e.path();
        let name = e.file_name().to_string_lossy().to_string();
        if is_junk_name(&name) {
            let _ = remove_path(&p);
            continue;
        }
        if p.is_dir() {
            strip_junk_tree(&p)?;
        }
    }
    Ok(())
}

/// Move `src` onto `dst` honouring the conflict policy.
///
/// Files: rename / skip / overwrite per file. Directories: merged entry by
/// entry so an existing folder is never wiped wholesale — except a *top-level*
/// directory under `Rename`, which is moved aside as a whole (`folder_1`) so a
/// re-extraction never interleaves `_1` files into the existing folder.
pub fn move_with_policy(
    src: &Path,
    dst: &Path,
    policy: ConflictPolicy,
    top: bool,
) -> Result<MoveStats> {
    Ok(move_with_policy_landing(src, dst, policy, top)?.0)
}

/// Like [`move_with_policy`], but also reports where the item actually landed
/// (a renamed `name_1` sibling, or the merged existing directory) so callers
/// can record the produced output names for later existence checks.
pub fn move_with_policy_landing(
    src: &Path,
    dst: &Path,
    policy: ConflictPolicy,
    top: bool,
) -> Result<(MoveStats, PathBuf)> {
    move_with_policy_ctx(src, dst, policy, top, None)
}

/// Conflict-aware move with optional interactive `Ask` context.
/// Protects existing data on every type conflict or ambiguous metadata comparison.
pub fn move_with_policy_ctx(
    src: &Path,
    dst: &Path,
    policy: ConflictPolicy,
    top: bool,
    ctx: Option<&LandConflictCtx<'_>>,
) -> Result<(MoveStats, PathBuf)> {
    let mut stats = MoveStats::default();
    let landed = move_with_policy_accum(src, dst, policy, top, ctx, &mut stats)?;
    Ok((stats, landed))
}

/// Accumulating variant of [`move_with_policy_ctx`] that commits each file or
/// directory entry into `stats` immediately as it succeeds so errors and
/// cancellations never lose already-written counts, bytes, or paths.
pub fn move_with_policy_accum(
    src: &Path,
    dst: &Path,
    policy: ConflictPolicy,
    top: bool,
    ctx: Option<&LandConflictCtx<'_>>,
    stats: &mut MoveStats,
) -> Result<PathBuf> {
    move_with_policy_accum_with_capture(src, dst, policy, top, ctx, false, stats)
}

/// Variant of [`move_with_policy_accum`] that, when `capture_identity` is true,
/// captures each committed regular file's OS object identity, size, and SHA-256
/// at the exact moment it is committed (never re-opening destination paths
/// after sibling conflict prompts complete).
pub fn move_with_policy_accum_with_capture(
    src: &Path,
    dst: &Path,
    policy: ConflictPolicy,
    top: bool,
    ctx: Option<&LandConflictCtx<'_>>,
    capture_identity: bool,
    stats: &mut MoveStats,
) -> Result<PathBuf> {
    if let Some(c) = ctx {
        if c.cancel.is_cancelled() {
            return Err(UpError::Cancelled);
        }
    }
    let meta = fs::symlink_metadata(src).map_err(|e| UpError::Io {
        path: src.to_path_buf(),
        source: e,
    })?;
    if meta.file_type().is_symlink() {
        let _ = remove_path(src);
        stats.skipped += 1;
        stats.type_conflicts += 1;
        stats
            .warnings
            .push(format!("已跳过符号链接条目：{}", src.display()));
        return Ok(dst.to_path_buf());
    }

    let dst_meta = fs::symlink_metadata(dst).ok();
    if meta.is_dir() {
        if top && policy == ConflictPolicy::Rename && dst_meta.is_some() {
            let nd = unique_sibling(dst, true);
            let (f, b) =
                move_dir_whole_with_identity(src, &nd, capture_identity, &mut stats.written)?;
            stats.files += f;
            stats.bytes += b;
            stats.renamed += 1;
            return Ok(nd);
        }
        return move_dir_accum(src, dst, dst_meta.as_ref(), policy, ctx, capture_identity, stats);
    }

    if let Some(existing_meta) = dst_meta {
        let type_conflict = existing_meta.is_dir() || existing_meta.file_type().is_symlink();
        if type_conflict {
            let chosen = if policy == ConflictPolicy::Ask {
                match ctx {
                    Some(c) => {
                        let (_, existing_bytes) = if existing_meta.is_dir() {
                            count_tree(dst)
                        } else {
                            (1, existing_meta.len())
                        };
                        c.batch.resolve(
                            c.task_id,
                            c.archive_path,
                            dst,
                            ConflictKind::FileVsDir,
                            meta.len(),
                            file_mtime_ms(&meta),
                            existing_bytes,
                            file_mtime_ms(&existing_meta),
                            c.cancel,
                        )
                    }
                    None => ConflictAction::Skip,
                }
            } else {
                match policy {
                    ConflictPolicy::Rename => ConflictAction::Rename,
                    ConflictPolicy::Skip => ConflictAction::Skip,
                    _ => ConflictAction::Overwrite,
                }
            };
            if chosen == ConflictAction::Cancel {
                return Err(UpError::Cancelled);
            }
            return match chosen {
                ConflictAction::Rename => {
                    let nd = unique_sibling(dst, false);
                    let identity = move_file_with_identity(src, &nd, capture_identity)?;
                    let bytes = identity.as_ref().map(|i| i.size).unwrap_or_else(|| meta.len());
                    stats.files += 1;
                    stats.bytes += bytes;
                    stats.renamed += 1;
                    stats.written.push(WrittenEntry {
                        path: nd.clone(),
                        is_dir: false,
                        size: Some(bytes),
                        identity,
                        identity_error: None,
                    });
                    Ok(nd)
                }
                ConflictAction::Skip if policy == ConflictPolicy::Skip => {
                    remove_path(src)?;
                    stats.skipped += 1;
                    Ok(dst.to_path_buf())
                }
                _ => {
                    remove_path(src)?;
                    stats.skipped += 1;
                    stats.type_conflicts += 1;
                    stats.warnings.push(format!(
                        "目标已存在同名目录或链接，已保护原有数据并跳过文件：{}",
                        dst.display()
                    ));
                    Ok(dst.to_path_buf())
                }
            };
        }

        let effective = match policy {
            ConflictPolicy::Overwrite => ConflictAction::Overwrite,
            ConflictPolicy::Skip => ConflictAction::Skip,
            ConflictPolicy::Rename => ConflictAction::Rename,
            ConflictPolicy::OverwriteOlder => {
                let src_t = file_mtime_ms(&meta);
                let dst_t = file_mtime_ms(&existing_meta);
                match (src_t, dst_t) {
                    (Some(s), Some(d)) if s > d => ConflictAction::Overwrite,
                    (None, _) | (_, None) => {
                        remove_path(src)?;
                        stats.skipped += 1;
                        stats.warnings.push(format!(
                            "无法可靠比较修改时间，已保护原有文件并跳过：{}",
                            dst.display()
                        ));
                        return Ok(dst.to_path_buf());
                    }
                    _ => ConflictAction::Skip,
                }
            }
            ConflictPolicy::KeepLarger => {
                if meta.len() > existing_meta.len() {
                    ConflictAction::Overwrite
                } else {
                    ConflictAction::Skip
                }
            }
            ConflictPolicy::Ask => match ctx {
                Some(c) => c.batch.resolve(
                    c.task_id,
                    c.archive_path,
                    dst,
                    ConflictKind::FileVsFile,
                    meta.len(),
                    file_mtime_ms(&meta),
                    existing_meta.len(),
                    file_mtime_ms(&existing_meta),
                    c.cancel,
                ),
                None => ConflictAction::Skip,
            },
        };
        if effective == ConflictAction::Cancel {
            return Err(UpError::Cancelled);
        }
        return match effective {
            ConflictAction::Overwrite => {
                let identity = replace_file_safely_with_identity(src, dst, capture_identity)?;
                let bytes = identity.as_ref().map(|i| i.size).unwrap_or_else(|| meta.len());
                stats.files += 1;
                stats.bytes += bytes;
                stats.written.push(WrittenEntry {
                    path: dst.to_path_buf(),
                    is_dir: false,
                    size: Some(bytes),
                    identity,
                    identity_error: None,
                });
                Ok(dst.to_path_buf())
            }
            ConflictAction::Skip => {
                remove_path(src)?;
                stats.skipped += 1;
                Ok(dst.to_path_buf())
            }
            ConflictAction::Rename => {
                let nd = unique_sibling(dst, false);
                let identity = move_file_with_identity(src, &nd, capture_identity)?;
                let bytes = identity.as_ref().map(|i| i.size).unwrap_or_else(|| meta.len());
                stats.files += 1;
                stats.bytes += bytes;
                stats.renamed += 1;
                stats.written.push(WrittenEntry {
                    path: nd.clone(),
                    is_dir: false,
                    size: Some(bytes),
                    identity,
                    identity_error: None,
                });
                Ok(nd)
            }
            ConflictAction::Cancel => Err(UpError::Cancelled),
        };
    }
    let identity = move_file_with_identity(src, dst, capture_identity)?;
    let bytes = identity.as_ref().map(|i| i.size).unwrap_or_else(|| meta.len());
    stats.files += 1;
    stats.bytes += bytes;
    stats.written.push(WrittenEntry {
        path: dst.to_path_buf(),
        is_dir: false,
        size: Some(bytes),
        identity,
        identity_error: None,
    });
    Ok(dst.to_path_buf())
}

fn move_dir_accum(
    src: &Path,
    dst: &Path,
    dst_meta: Option<&fs::Metadata>,
    policy: ConflictPolicy,
    ctx: Option<&LandConflictCtx<'_>>,
    capture_identity: bool,
    stats: &mut MoveStats,
) -> Result<PathBuf> {
    if let Some(existing_meta) = dst_meta {
        if existing_meta.is_dir() {
            let rd = fs::read_dir(src).map_err(|e| UpError::Io {
                path: src.to_path_buf(),
                source: e,
            })?;
            let mut children: Vec<(std::ffi::OsString, PathBuf)> = rd
                .flatten()
                .map(|entry| (entry.file_name(), entry.path()))
                .collect();
            children.sort_by(|a, b| a.0.cmp(&b.0));
            let wrote_before = stats.files;
            for (name, child) in children {
                let target = dst.join(name);
                move_with_policy_accum_with_capture(
                    &child,
                    &target,
                    policy,
                    false,
                    ctx,
                    capture_identity,
                    stats,
                )?;
            }
            let _ = fs::remove_dir(src);
            if stats.files > wrote_before {
                stats.written.push(WrittenEntry {
                    path: dst.to_path_buf(),
                    is_dir: true,
                    size: None,
                    identity: None,
                    identity_error: None,
                });
            }
            return Ok(dst.to_path_buf());
        }
        let (src_files, src_bytes) = count_tree(src);
        let skipped_n = src_files.max(1);
        let chosen = if policy == ConflictPolicy::Ask {
            match ctx {
                Some(c) => c.batch.resolve(
                    c.task_id,
                    c.archive_path,
                    dst,
                    ConflictKind::DirVsFile,
                    src_bytes,
                    None,
                    existing_meta.len(),
                    file_mtime_ms(existing_meta),
                    c.cancel,
                ),
                None => ConflictAction::Skip,
            }
        } else {
            match policy {
                ConflictPolicy::Rename => ConflictAction::Rename,
                ConflictPolicy::Skip => ConflictAction::Skip,
                _ => ConflictAction::Overwrite,
            }
        };
        if chosen == ConflictAction::Cancel {
            return Err(UpError::Cancelled);
        }
        return match chosen {
            ConflictAction::Rename => {
                let nd = unique_sibling(dst, true);
                let (f, b) =
                    move_dir_whole_with_identity(src, &nd, capture_identity, &mut stats.written)?;
                stats.files += f;
                stats.bytes += b;
                stats.renamed += 1;
                Ok(nd)
            }
            ConflictAction::Skip if policy == ConflictPolicy::Skip => {
                remove_path(src)?;
                stats.skipped += skipped_n;
                Ok(dst.to_path_buf())
            }
            _ => {
                remove_path(src)?;
                stats.skipped += skipped_n;
                stats.type_conflicts += 1;
                stats.warnings.push(format!(
                    "目标已存在同名文件或链接，已保护原有数据并跳过目录：{}",
                    dst.display()
                ));
                Ok(dst.to_path_buf())
            }
        };
    }
    let (f, b) = move_dir_whole_with_identity(src, dst, capture_identity, &mut stats.written)?;
    stats.files += f;
    stats.bytes += b;
    Ok(dst.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::util::replace_file_safely;

    #[test]
    fn stem_is_sanitized() {
        assert_eq!(archive_stem(Path::new("/tmp/示例 A.mp4")), "示例 A");
        // ":"" and "?" are both replaced, so the stem keeps a trailing underscore.
        assert_eq!(archive_stem(Path::new("/tmp/a:b?.zip")), "a_b_");
        assert_eq!(archive_stem(Path::new("/tmp/x:*?.zip")), "x___");
    }

    #[test]
    fn archive_stem_strips_split_volume_suffix() {
        assert_eq!(archive_stem(Path::new("/tmp/3138.7z.001")), "3138");
        assert_eq!(archive_stem(Path::new("/tmp/3138.7z.001.enc")), "3138");
        assert_eq!(archive_stem(Path::new("/tmp/x.part1.rar")), "x");
        assert_eq!(archive_stem(Path::new("/tmp/x.part12.rar")), "x");
        assert_eq!(archive_stem(Path::new("/tmp/demo.r00")), "demo");
        assert_eq!(archive_stem(Path::new("/tmp/demo.z01")), "demo");
        assert_eq!(archive_stem(Path::new("/tmp/demo.z01.enc")), "demo");
        // Non-volume names keep the old behaviour (SSEFE containers included).
        assert_eq!(archive_stem(Path::new("/tmp/sample.enc")), "sample");
        assert_eq!(archive_stem(Path::new("/tmp/a.zip")), "a");
    }

    #[test]
    fn archive_stem_strips_compound_tar_suffixes() {
        assert_eq!(archive_stem(Path::new("/tmp/foo.tar.gz")), "foo");
        assert_eq!(archive_stem(Path::new("/tmp/foo.tar.xz")), "foo");
        assert_eq!(archive_stem(Path::new("/tmp/foo.tar.bz2")), "foo");
        assert_eq!(archive_stem(Path::new("/tmp/foo.tar.zst")), "foo");
        assert_eq!(archive_stem(Path::new("/tmp/foo.TAR.GZ")), "foo");
        assert_eq!(
            archive_stem(Path::new("/tmp/my.app.v1.2.tar.gz")),
            "my.app.v1.2"
        );
        assert_eq!(archive_stem(Path::new("/tmp/foo.tar.gz.enc")), "foo");
        // Degenerate `.tar.gz` with empty stem keeps `.tar` rather than empty string.
        assert_eq!(archive_stem(Path::new("/tmp/.tar.gz")), ".tar");
    }

    #[test]
    fn smart_layout_branches() {
        let a = Path::new("/tmp/x/示例 A.mp4");
        let p1 = plan_dest(LayoutPolicy::Smart, a, None, 1);
        assert_eq!(p1.dest_root, PathBuf::from("/tmp/x"));
        assert!(!p1.foldered);
        let p3 = plan_dest(LayoutPolicy::Smart, a, None, 3);
        assert_eq!(p3.dest_root, PathBuf::from("/tmp/x/示例 A"));
        assert!(p3.foldered);
        let pf = plan_dest(LayoutPolicy::Folder, a, Some(Path::new("/out")), 1);
        assert_eq!(pf.dest_root, PathBuf::from("/out/示例 A"));
        assert_eq!(pf.parent, PathBuf::from("/out"));
    }

    #[test]
    fn unique_sibling_counts_up() {
        let dir = std::env::temp_dir().join(format!("paranoia-layout-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.txt");
        std::fs::write(&f, b"x").unwrap();
        assert_eq!(unique_sibling(&f, false), dir.join("a (1).txt"));
        std::fs::write(dir.join("a (1).txt"), b"x").unwrap();
        assert_eq!(unique_sibling(&f, false), dir.join("a (2).txt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Folder names routinely contain dots (`mod v1.5`); the counter must be
    /// appended to the whole name, not inserted before "5".
    #[test]
    fn unique_sibling_for_dotted_directory_names() {
        let dir =
            std::env::temp_dir().join(format!("paranoia-layout-dir-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.join("别礼-仙女v1.5（内附切换）by hajimicat");
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(
            unique_sibling(&d, true),
            dir.join("别礼-仙女v1.5（内附切换）by hajimicat (1)")
        );

        let depot = dir.join("mod.v2.depot");
        std::fs::create_dir_all(&depot).unwrap();
        assert_eq!(unique_sibling(&depot, true), dir.join("mod.v2.depot (1)"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn conflict_policies_on_files() {
        let dir = std::env::temp_dir().join(format!("paranoia-move-{}", uuid::Uuid::new_v4()));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        std::fs::write(dest.join("a.txt"), b"OLD").unwrap();
        std::fs::write(staging.join("a.txt"), b"NEW").unwrap();
        let st = move_with_policy(
            &staging.join("a.txt"),
            &dest.join("a.txt"),
            ConflictPolicy::Skip,
            true,
        )
        .unwrap();
        assert_eq!(st.skipped, 1);
        assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"OLD");

        std::fs::write(staging.join("a.txt"), b"NEW").unwrap();
        let st = move_with_policy(
            &staging.join("a.txt"),
            &dest.join("a.txt"),
            ConflictPolicy::Rename,
            true,
        )
        .unwrap();
        assert_eq!(st.renamed, 1);
        assert!(dest.join("a (1).txt").exists());

        std::fs::write(staging.join("a.txt"), b"NEW").unwrap();
        move_with_policy(
            &staging.join("a.txt"),
            &dest.join("a.txt"),
            ConflictPolicy::Overwrite,
            true,
        )
        .unwrap();
        assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"NEW");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn top_level_dir_collision_renames_whole_folder() {
        let dir = std::env::temp_dir().join(format!("paranoia-movedir-{}", uuid::Uuid::new_v4()));
        let staging = dir.join("staging").join("pkg");
        let dest = dir.join("dest").join("pkg");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(staging.join("new.txt"), b"NEW").unwrap();
        std::fs::create_dir(staging.join("sub")).unwrap();
        std::fs::write(staging.join("sub").join("inner.txt"), b"X").unwrap();
        std::fs::write(dest.join("old.txt"), b"OLD").unwrap();

        let st = move_with_policy(&staging, &dest, ConflictPolicy::Rename, true).unwrap();
        assert_eq!(st.renamed, 1);
        assert_eq!(st.files, 2, "moved files = {}", st.files);
        // Existing folder untouched, new copy beside it.
        assert_eq!(std::fs::read(dest.join("old.txt")).unwrap(), b"OLD");
        assert!(!dest.join("new.txt").exists(), "must not interleave");
        let renamed = dir.join("dest").join("pkg (1)");
        assert!(renamed.join("new.txt").exists());
        assert!(renamed.join("sub").join("inner.txt").exists());

        // Nested collisions still merge (that is the 7-Zip-like behaviour).
        let nested = dir.join("nested");
        std::fs::create_dir_all(nested.join("pkg").join("sub")).unwrap();
        std::fs::write(nested.join("pkg").join("sub").join("inner.txt"), b"Y").unwrap();
        let st2 =
            move_with_policy(&nested.join("pkg"), &renamed, ConflictPolicy::Rename, false).unwrap();
        assert_eq!(st2.renamed, 1, "inner file renamed on merge");
        assert!(renamed.join("sub").join("inner (1).txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_file_onto_existing_dir_protects_directory() {
        let dir =
            std::env::temp_dir().join(format!("anyzip-type-f2d-{}", uuid::Uuid::new_v4().simple()));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(dest.join("item").join("sub")).unwrap();
        std::fs::write(dest.join("item").join("keep.txt"), b"PROTECTED").unwrap();
        std::fs::write(dest.join("item").join("sub").join("deep.txt"), b"DEEP").unwrap();
        std::fs::write(staging.join("item"), b"INCOMING").unwrap();

        let (st, _landed) = move_with_policy_landing(
            &staging.join("item"),
            &dest.join("item"),
            ConflictPolicy::Overwrite,
            true,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 1);
        assert_eq!(st.type_conflicts, 1);
        assert!(!st.warnings.is_empty());
        assert_eq!(
            std::fs::read(dest.join("item").join("keep.txt")).unwrap(),
            b"PROTECTED"
        );
        assert_eq!(
            std::fs::read(dest.join("item").join("sub").join("deep.txt")).unwrap(),
            b"DEEP"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_dir_onto_existing_file_protects_file() {
        let dir =
            std::env::temp_dir().join(format!("anyzip-type-d2f-{}", uuid::Uuid::new_v4().simple()));
        let staging_dir = dir.join("staging").join("pkg");
        let dest_file = dir.join("dest").join("pkg");
        std::fs::create_dir_all(&staging_dir).unwrap();
        std::fs::create_dir_all(dir.join("dest")).unwrap();
        std::fs::write(staging_dir.join("a.txt"), b"A").unwrap();
        std::fs::write(staging_dir.join("b.txt"), b"B").unwrap();
        std::fs::write(&dest_file, b"ORIGINAL_FILE").unwrap();

        let (st, _landed) = move_with_policy_landing(
            &staging_dir,
            &dest_file,
            ConflictPolicy::Overwrite,
            true,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 2, "must count every file inside skipped dir");
        assert_eq!(st.type_conflicts, 1);
        assert!(!st.warnings.is_empty());
        assert_eq!(std::fs::read(&dest_file).unwrap(), b"ORIGINAL_FILE");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rename_file_onto_dir_preserves_extension() {
        let dir =
            std::env::temp_dir().join(format!("anyzip-ren-f2d-{}", uuid::Uuid::new_v4().simple()));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(dest.join("report.txt")).unwrap();
        std::fs::write(dest.join("report.txt").join("inside.txt"), b"KEEP").unwrap();
        std::fs::write(staging.join("report.txt"), b"NEW_FILE").unwrap();

        let (st, landed) = move_with_policy_landing(
            &staging.join("report.txt"),
            &dest.join("report.txt"),
            ConflictPolicy::Rename,
            true,
        )
        .unwrap();
        assert_eq!(st.files, 1);
        assert_eq!(st.renamed, 1);
        assert_eq!(st.type_conflicts, 0);
        assert_eq!(landed, dest.join("report (1).txt"));
        assert_eq!(std::fs::read(&landed).unwrap(), b"NEW_FILE");
        assert_eq!(
            std::fs::read(dest.join("report.txt").join("inside.txt")).unwrap(),
            b"KEEP"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_file_replace_preserves_original_on_failure() {
        let dir =
            std::env::temp_dir().join(format!("anyzip-safe-rep-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let dst = dir.join("existing.txt");
        let src = dir.join("incoming.txt");
        std::fs::write(&dst, b"ORIGINAL").unwrap();
        std::fs::write(&src, b"REPLACEMENT").unwrap();

        // Mark destination read-only (Windows denies rename overwrite; on Unix
        // test against a directory target so replacement fails without deletion).
        #[cfg(windows)]
        let mut failed = false;
        #[cfg(windows)]
        {
            let mut perms = std::fs::metadata(&dst).unwrap().permissions();
            perms.set_readonly(true);
            std::fs::set_permissions(&dst, perms).unwrap();
            let res = replace_file_safely(&src, &dst);
            if res.is_err() {
                failed = true;
            }
            let mut restore = std::fs::metadata(&dst).unwrap().permissions();
            restore.set_readonly(false);
            let _ = std::fs::set_permissions(&dst, restore);
        }
        #[cfg(not(windows))]
        let failed = {
            let dir_dst = dir.join("dir_target");
            std::fs::create_dir_all(&dir_dst).unwrap();
            std::fs::write(dir_dst.join("keep.txt"), b"KEEP").unwrap();
            let res = replace_file_safely(&src, &dir_dst);
            assert!(dir_dst.join("keep.txt").exists());
            res.is_err()
        };

        assert_eq!(std::fs::read(&dst).unwrap(), b"ORIGINAL");
        // Verify no leftover temp replacement files in dest directory.
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(crate::TMP_PREFIX)
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover temps: {leftovers:?}");
        if cfg!(windows) {
            // Depending on Win32 filesystem ACLs, read-only rename should fail
            // while keeping ORIGINAL intact.
            assert!(failed, "expected read-only target replace failure on Windows");
            assert_eq!(std::fs::read(&src).unwrap(), b"REPLACEMENT");
        } else {
            assert!(failed);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn concurrent_landing_same_destination_no_clobber() {
        let dir =
            std::env::temp_dir().join(format!("anyzip-conc-land-{}", uuid::Uuid::new_v4().simple()));
        let dest = dir.join("dest");
        std::fs::create_dir_all(&dest).unwrap();

        let workers = 8usize;
        let mut handles = Vec::new();
        for i in 0..workers {
            let src_dir = dir.join(format!("stage-{i}"));
            std::fs::create_dir_all(&src_dir).unwrap();
            let src_file = src_dir.join("same.txt");
            let payload = format!("payload-{i}");
            std::fs::write(&src_file, payload.as_bytes()).unwrap();
            let dest_clone = dest.clone();
            handles.push(std::thread::spawn(move || {
                with_land_locks(&[dest_clone.as_path()], || {
                    move_with_policy_landing(
                        &src_file,
                        &dest_clone.join("same.txt"),
                        ConflictPolicy::Rename,
                        true,
                    )
                })
                .unwrap()
            }));
        }
        let mut landed_paths = Vec::new();
        for h in handles {
            let (st, landed) = h.join().unwrap();
            assert_eq!(st.files, 1);
            landed_paths.push(landed);
        }
        landed_paths.sort();
        landed_paths.dedup();
        assert_eq!(landed_paths.len(), workers);
        let mut contents: Vec<String> = landed_paths
            .iter()
            .map(|p| std::fs::read_to_string(p).unwrap())
            .collect();
        contents.sort();
        let expected: Vec<String> = (0..workers).map(|i| format!("payload-{i}")).collect();
        assert_eq!(contents, expected);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn overwrite_older_respects_mtime_and_protects_when_unreliable() {
        use std::time::Duration;
        let dir = std::env::temp_dir().join(format!(
            "anyzip-older-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        let t_old = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let t_new = UNIX_EPOCH + Duration::from_secs(1_700_010_000);
        let t_bogus = UNIX_EPOCH + Duration::from_secs(10_000); // before 1980

        let write_with_time = |path: &Path, bytes: &[u8], mtime: std::time::SystemTime| {
            let f = fs::File::create(path).unwrap();
            use std::io::Write;
            (&f).write_all(bytes).unwrap();
            f.set_modified(mtime).unwrap();
        };

        // Case 1: incoming newer replaces existing.
        write_with_time(&dest.join("a.txt"), b"OLD", t_old);
        write_with_time(&staging.join("a.txt"), b"NEW", t_new);
        let (st, _) = move_with_policy_ctx(
            &staging.join("a.txt"),
            &dest.join("a.txt"),
            ConflictPolicy::OverwriteOlder,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 1);
        assert_eq!(st.skipped, 0);
        assert_eq!(std::fs::read(dest.join("a.txt")).unwrap(), b"NEW");

        // Case 2: incoming older is skipped and existing kept.
        write_with_time(&dest.join("b.txt"), b"NEWER", t_new);
        write_with_time(&staging.join("b.txt"), b"OLDER", t_old);
        let (st, _) = move_with_policy_ctx(
            &staging.join("b.txt"),
            &dest.join("b.txt"),
            ConflictPolicy::OverwriteOlder,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 1);
        assert_eq!(std::fs::read(dest.join("b.txt")).unwrap(), b"NEWER");

        // Case 3: equal mtime skips (protects existing).
        write_with_time(&dest.join("eq.txt"), b"KEEP", t_new);
        write_with_time(&staging.join("eq.txt"), b"SAME_TIME", t_new);
        let (st, _) = move_with_policy_ctx(
            &staging.join("eq.txt"),
            &dest.join("eq.txt"),
            ConflictPolicy::OverwriteOlder,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 1);
        assert_eq!(std::fs::read(dest.join("eq.txt")).unwrap(), b"KEEP");

        // Case 4: unreliable mtime (< 1980) protects existing and records warning.
        write_with_time(&dest.join("bogus.txt"), b"SAFE", t_bogus);
        write_with_time(&staging.join("bogus.txt"), b"INCOMING", t_new);
        let (st, _) = move_with_policy_ctx(
            &staging.join("bogus.txt"),
            &dest.join("bogus.txt"),
            ConflictPolicy::OverwriteOlder,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 1);
        assert!(!st.warnings.is_empty(), "must warn on unreliable mtime");
        assert_eq!(std::fs::read(dest.join("bogus.txt")).unwrap(), b"SAFE");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keep_larger_respects_size() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-larger-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        // Larger incoming replaces smaller existing.
        std::fs::write(dest.join("a.bin"), b"123").unwrap();
        std::fs::write(staging.join("a.bin"), b"123456789").unwrap();
        let (st, _) = move_with_policy_ctx(
            &staging.join("a.bin"),
            &dest.join("a.bin"),
            ConflictPolicy::KeepLarger,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 1);
        assert_eq!(st.skipped, 0);
        assert_eq!(std::fs::read(dest.join("a.bin")).unwrap(), b"123456789");

        // Smaller incoming is skipped.
        std::fs::write(dest.join("b.bin"), b"abcdefghij").unwrap();
        std::fs::write(staging.join("b.bin"), b"xy").unwrap();
        let (st, _) = move_with_policy_ctx(
            &staging.join("b.bin"),
            &dest.join("b.bin"),
            ConflictPolicy::KeepLarger,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 1);
        assert_eq!(std::fs::read(dest.join("b.bin")).unwrap(), b"abcdefghij");

        // Equal size protects existing.
        std::fs::write(dest.join("c.bin"), b"KEEP").unwrap();
        std::fs::write(staging.join("c.bin"), b"DROP").unwrap();
        let (st, _) = move_with_policy_ctx(
            &staging.join("c.bin"),
            &dest.join("c.bin"),
            ConflictPolicy::KeepLarger,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 1);
        assert_eq!(std::fs::read(dest.join("c.bin")).unwrap(), b"KEEP");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ask_policy_scopes_batch_memory_by_kind_and_coerces_type_overwrite() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-ask-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(&dest).unwrap();

        let calls = Arc::new(Mutex::new(Vec::<ConflictKind>::new()));
        let calls_clone = calls.clone();
        let handler: ConflictHandler = Arc::new(move |prompt| {
            calls_clone.lock().unwrap().push(prompt.kind);
            match prompt.kind {
                ConflictKind::FileVsFile => ConflictDecision {
                    action: ConflictAction::Overwrite,
                    apply_to_batch: true,
                },
                // Even if UI/caller returns Overwrite for type conflict, it must coerce to Skip.
                ConflictKind::FileVsDir => ConflictDecision {
                    action: ConflictAction::Overwrite,
                    apply_to_batch: false,
                },
                ConflictKind::DirVsFile => ConflictDecision {
                    action: ConflictAction::Cancel,
                    apply_to_batch: false,
                },
            }
        });
        let batch = BatchConflictState::new(Some(handler));
        let cancel = CancelToken::new();
        let arch = dir.join("src.zip");
        let ctx = LandConflictCtx {
            task_id: 1,
            archive_path: &arch,
            batch: &batch,
            cancel: &cancel,
        };

        // First file-vs-file prompts and remembers Overwrite for FileVsFile.
        std::fs::write(dest.join("f1.txt"), b"OLD1").unwrap();
        std::fs::write(staging.join("f1.txt"), b"NEW1").unwrap();
        let (st1, _) = move_with_policy_ctx(
            &staging.join("f1.txt"),
            &dest.join("f1.txt"),
            ConflictPolicy::Ask,
            true,
            Some(&ctx),
        )
        .unwrap();
        assert_eq!(st1.files, 1);
        assert_eq!(std::fs::read(dest.join("f1.txt")).unwrap(), b"NEW1");

        // Second file-vs-file reuses remembered decision without prompting again.
        std::fs::write(dest.join("f2.txt"), b"OLD2").unwrap();
        std::fs::write(staging.join("f2.txt"), b"NEW2").unwrap();
        let (st2, _) = move_with_policy_ctx(
            &staging.join("f2.txt"),
            &dest.join("f2.txt"),
            ConflictPolicy::Ask,
            true,
            Some(&ctx),
        )
        .unwrap();
        assert_eq!(st2.files, 1);
        assert_eq!(std::fs::read(dest.join("f2.txt")).unwrap(), b"NEW2");

        // File-vs-dir MUST prompt separately and coerce Overwrite -> Skip, keeping dir intact.
        std::fs::create_dir_all(dest.join("clash")).unwrap();
        std::fs::write(dest.join("clash").join("keep.txt"), b"DIR").unwrap();
        std::fs::write(staging.join("clash"), b"FILE").unwrap();
        let (st3, _) = move_with_policy_ctx(
            &staging.join("clash"),
            &dest.join("clash"),
            ConflictPolicy::Ask,
            true,
            Some(&ctx),
        )
        .unwrap();
        assert_eq!(st3.skipped, 1);
        assert_eq!(st3.type_conflicts, 1);
        assert_eq!(std::fs::read(dest.join("clash").join("keep.txt")).unwrap(), b"DIR");

        // Dir-vs-file returning Cancel must return UpError::Cancelled and protect file.
        std::fs::create_dir_all(staging.join("dclash")).unwrap();
        std::fs::write(staging.join("dclash").join("in.txt"), b"IN").unwrap();
        std::fs::write(dest.join("dclash"), b"EXISTING_FILE").unwrap();
        let err = move_with_policy_ctx(
            &staging.join("dclash"),
            &dest.join("dclash"),
            ConflictPolicy::Ask,
            true,
            Some(&ctx),
        )
        .unwrap_err();
        assert!(matches!(err, UpError::Cancelled), "got {err:?}");
        assert_eq!(std::fs::read(dest.join("dclash")).unwrap(), b"EXISTING_FILE");

        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                ConflictKind::FileVsFile,
                ConflictKind::FileVsDir,
                ConflictKind::DirVsFile,
            ]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ask_policy_without_handler_protects_existing() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-ask-none-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(&staging).unwrap();
        std::fs::create_dir_all(&dest).unwrap();
        std::fs::write(dest.join("x.txt"), b"KEEP").unwrap();
        std::fs::write(staging.join("x.txt"), b"NEW").unwrap();

        let (st, _) = move_with_policy_ctx(
            &staging.join("x.txt"),
            &dest.join("x.txt"),
            ConflictPolicy::Ask,
            true,
            None,
        )
        .unwrap();
        assert_eq!(st.files, 0);
        assert_eq!(st.skipped, 1);
        assert_eq!(std::fs::read(dest.join("x.txt")).unwrap(), b"KEEP");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn r05_concurrent_same_kind_conflicts_prompt_only_once_when_applied_to_batch() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Barrier;

        let barrier = Arc::new(Barrier::new(3));
        let prompt_count = Arc::new(AtomicUsize::new(0));
        let prompt_count_cb = Arc::clone(&prompt_count);
        let state = Arc::new(BatchConflictState::new(Some(Arc::new(move |p| {
            let idx = prompt_count_cb.fetch_add(1, Ordering::SeqCst);
            assert_eq!(idx, 0, "expected single prompt for same-kind batch apply, got {p:?}");
            // Give sibling threads time to queue on prompt_lock.
            std::thread::sleep(std::time::Duration::from_millis(25));
            ConflictDecision {
                action: ConflictAction::Rename,
                apply_to_batch: true,
            }
        }))));
        let cancel = CancelToken::new();
        let mut handles = Vec::new();
        for i in 0..3u64 {
            let b = Arc::clone(&barrier);
            let s = Arc::clone(&state);
            let c = cancel.clone();
            handles.push(std::thread::spawn(move || {
                b.wait();
                s.resolve(
                    i + 1,
                    Path::new(&format!("d{i}/a.zip")),
                    Path::new(&format!("d{i}/dup.txt")),
                    ConflictKind::FileVsFile,
                    10,
                    None,
                    10,
                    None,
                    &c,
                )
            }));
        }
        let actions: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert_eq!(actions, vec![ConflictAction::Rename; 3]);
        assert_eq!(prompt_count.load(Ordering::SeqCst), 1);

        // Different conflict kind still prompts independently, and Overwrite is clamped to Skip.
        let type_prompts = Arc::new(AtomicUsize::new(0));
        let tp = Arc::clone(&type_prompts);
        let state2 = BatchConflictState::new(Some(Arc::new(move |_| {
            tp.fetch_add(1, Ordering::SeqCst);
            ConflictDecision {
                action: ConflictAction::Overwrite,
                apply_to_batch: true,
            }
        })));
        assert_eq!(
            state2.resolve(
                1,
                Path::new("a.zip"),
                Path::new("x"),
                ConflictKind::FileVsDir,
                1,
                None,
                1,
                None,
                &cancel
            ),
            ConflictAction::Skip
        );
        assert_eq!(
            state2.resolve(
                2,
                Path::new("b.zip"),
                Path::new("y"),
                ConflictKind::FileVsDir,
                1,
                None,
                1,
                None,
                &cancel
            ),
            ConflictAction::Skip
        );
        assert_eq!(type_prompts.load(Ordering::SeqCst), 1);

        // Unchecked apply_to_batch prompts every concurrent waiter.
        let unchecked_count = Arc::new(AtomicUsize::new(0));
        let uc = Arc::clone(&unchecked_count);
        let state3 = Arc::new(BatchConflictState::new(Some(Arc::new(move |_| {
            uc.fetch_add(1, Ordering::SeqCst);
            ConflictDecision {
                action: ConflictAction::Skip,
                apply_to_batch: false,
            }
        }))));
        let b3 = Arc::new(Barrier::new(3));
        let mut h3 = Vec::new();
        for i in 0..3u64 {
            let b = Arc::clone(&b3);
            let s = Arc::clone(&state3);
            let c = cancel.clone();
            h3.push(std::thread::spawn(move || {
                b.wait();
                s.resolve(
                    i + 1,
                    Path::new("z.zip"),
                    Path::new("dup.txt"),
                    ConflictKind::FileVsFile,
                    1,
                    None,
                    1,
                    None,
                    &c,
                )
            }));
        }
        for h in h3 {
            assert_eq!(h.join().unwrap(), ConflictAction::Skip);
        }
        assert_eq!(unchecked_count.load(Ordering::SeqCst), 3);

        // Cancelled token skips prompting queued waiters.
        let cancel_count = Arc::new(AtomicUsize::new(0));
        let cc = Arc::clone(&cancel_count);
        let cancel_tok = CancelToken::new();
        let cancel_tok_cb = cancel_tok.clone();
        let state4 = Arc::new(BatchConflictState::new(Some(Arc::new(move |_| {
            cc.fetch_add(1, Ordering::SeqCst);
            cancel_tok_cb.cancel();
            ConflictDecision {
                action: ConflictAction::Cancel,
                apply_to_batch: false,
            }
        }))));
        let b4 = Arc::new(Barrier::new(3));
        let mut h4 = Vec::new();
        for i in 0..3u64 {
            let b = Arc::clone(&b4);
            let s = Arc::clone(&state4);
            let c = cancel_tok.clone();
            h4.push(std::thread::spawn(move || {
                b.wait();
                s.resolve(
                    i + 1,
                    Path::new("z.zip"),
                    Path::new("dup.txt"),
                    ConflictKind::FileVsFile,
                    1,
                    None,
                    1,
                    None,
                    &c,
                )
            }));
        }
        for h in h4 {
            assert_eq!(h.join().unwrap(), ConflictAction::Cancel);
        }
        assert_eq!(cancel_count.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn r01_layout_capture_records_commit_time_identities_for_dirs_renames_and_skips() {
        let dir =
            std::env::temp_dir().join(format!("anyzip-r01-layout-{}", uuid::Uuid::new_v4()));
        let staging = dir.join("staging");
        let dest = dir.join("dest");
        std::fs::create_dir_all(staging.join("sub")).unwrap();
        std::fs::create_dir_all(dest.join("sub")).unwrap();
        std::fs::write(staging.join("sub/a.bin"), b"first-commit").unwrap();
        std::fs::write(staging.join("sub/b.bin"), b"second-commit").unwrap();
        std::fs::write(dest.join("sub/b.bin"), b"pre-existing-keep").unwrap();

        let pre_a = inspect_file_identity(&staging.join("sub/a.bin")).unwrap();
        let mut stats = MoveStats::default();
        move_with_policy_accum_with_capture(
            &staging.join("sub"),
            &dest.join("sub"),
            ConflictPolicy::Skip,
            false,
            None,
            true,
            &mut stats,
        )
        .unwrap();
        // Only a.bin was committed; skipped b.bin must NOT appear in written entries.
        let file_entries: Vec<&WrittenEntry> = stats.written.iter().filter(|w| !w.is_dir).collect();
        assert_eq!(file_entries.len(), 1);
        assert_eq!(file_entries[0].path, dest.join("sub/a.bin"));
        let rec = file_entries[0].identity.as_ref().expect("captured id");
        assert_eq!(rec.sha256, pre_a.sha256);
        #[cfg(any(windows, unix))]
        {
            assert_eq!(rec.volume_id, pre_a.volume_id);
            assert_eq!(rec.file_id, pre_a.file_id);
        }

        // Whole-dir move under Rename preserves pre-captured identity without re-opening dst.
        let whole_src = dir.join("whole");
        let whole_dst = dest.join("whole");
        std::fs::create_dir_all(&whole_src).unwrap();
        std::fs::write(whole_src.join("item.bin"), b"whole-dir-bytes").unwrap();
        let pre_item = inspect_file_identity(&whole_src.join("item.bin")).unwrap();
        std::fs::create_dir_all(&whole_dst).unwrap();
        let mut stats2 = MoveStats::default();
        let landed = move_with_policy_accum_with_capture(
            &whole_src,
            &whole_dst,
            ConflictPolicy::Rename,
            true,
            None,
            true,
            &mut stats2,
        )
        .unwrap();
        assert_eq!(landed, dest.join("whole (1)"));
        let entry = stats2
            .written
            .iter()
            .find(|w| !w.is_dir)
            .expect("whole dir file entry");
        assert_eq!(entry.path, landed.join("item.bin"));
        let w_id = entry.identity.as_ref().expect("whole dir file id");
        assert_eq!(w_id.sha256, pre_item.sha256);
        #[cfg(any(windows, unix))]
        {
            assert_eq!(w_id.volume_id, pre_item.volume_id);
            assert_eq!(w_id.file_id, pre_item.file_id);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
