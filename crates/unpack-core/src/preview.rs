//! Streaming pre-extraction archive preview with lazy directory pagination,
//! free-space checks, and disk conflict detection.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::cancel::CancelToken;
use crate::detect;
use crate::error::{Result, UpError};
use crate::layout::{self, file_mtime_ms};
use crate::sevenzip::{ListEntry, ListResult, SevenZip};
use crate::split;
use crate::ssefe;
use crate::types::{FileKind, LayoutPolicy, PasswordState, SplitGroupInfo};
use crate::util::{free_space, remove_path};

const MAX_PREVIEW_NODES: usize = 100_000;
const MAX_CONFLICT_PROBES: usize = 4_000;
const MAX_CONFLICT_SAMPLES: usize = 100;
const DEFAULT_PAGE_LIMIT: usize = 200;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PreviewConflictKind {
    FileExists,
    DirExists,
    TypeConflict,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewNodeDto {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub packed: u64,
    pub encrypted: bool,
    pub modified: Option<String>,
    pub child_count: usize,
    pub file_count: usize,
    pub conflict: Option<PreviewConflictKind>,
    pub existing_size: Option<u64>,
    pub existing_mtime_ms: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewChildrenPage {
    pub parent_path: String,
    pub nodes: Vec<PreviewNodeDto>,
    pub total: usize,
    pub offset: usize,
    pub has_more: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PreviewSummaryDto {
    pub preview_id: u64,
    pub path: String,
    pub name: String,
    pub kind: FileKind,
    pub format: Option<String>,
    pub archive_size: u64,
    pub total_files: usize,
    pub total_dirs: usize,
    pub total_uncompressed: u64,
    #[serde(default)]
    pub has_nested_archives: bool,
    #[serde(default)]
    pub size_estimate_scope: String,
    pub encrypted: bool,
    pub needs_password: bool,
    pub password_error: Option<String>,
    pub dest_root: String,
    pub foldered: bool,
    pub free_space: Option<u64>,
    pub required_space: u64,
    pub space_warning: bool,
    pub conflict_count: usize,
    pub conflicts_truncated: bool,
    pub conflicts_sample: Vec<PreviewNodeDto>,
    pub split: Option<SplitGroupInfo>,
    pub root_children: Vec<PreviewNodeDto>,
    pub root_total: usize,
    pub root_has_more: bool,
    pub tree_truncated: bool,
    pub notes: Vec<String>,
}

pub struct PreviewSession {
    pub summary: PreviewSummaryDto,
    children_by_parent: HashMap<String, Vec<PreviewNodeDto>>,
}

impl PreviewSession {
    pub fn list_children(
        &self,
        parent_path: &str,
        offset: usize,
        limit: usize,
    ) -> PreviewChildrenPage {
        let key = normalize_rel_path(parent_path);
        let safe_limit = if limit == 0 { DEFAULT_PAGE_LIMIT } else { limit.min(500) };
        let Some(all) = self.children_by_parent.get(&key) else {
            return PreviewChildrenPage {
                parent_path: key,
                nodes: Vec::new(),
                total: 0,
                offset,
                has_more: false,
            };
        };
        let total = all.len();
        let start = offset.min(total);
        let end = start.saturating_add(safe_limit).min(total);
        PreviewChildrenPage {
            parent_path: key,
            nodes: all[start..end].to_vec(),
            total,
            offset: start,
            has_more: end < total,
        }
    }
}

struct TempCleanup(Option<PathBuf>);
impl Drop for TempCleanup {
    fn drop(&mut self) {
        if let Some(p) = &self.0 {
            let _ = remove_path(p);
        }
    }
}

fn normalize_rel_path(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts: Vec<&str> = Vec::new();
    for seg in replaced.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            continue;
        }
        parts.push(seg);
    }
    parts.join("/")
}

fn parent_of(norm: &str) -> String {
    match norm.rsplit_once('/') {
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

fn name_of(norm: &str) -> String {
    match norm.rsplit_once('/') {
        Some((_, name)) => name.to_string(),
        None => norm.to_string(),
    }
}

fn has_valid_disk_path(norm: &str) -> bool {
    !norm.is_empty()
        && !norm.contains(':')
        && norm
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn looks_like_nested_archive_name(name: &str) -> bool {
    if split::parse_volume_name(name).is_some() {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    const EXTS: &[&str] = &[
        ".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".zip", ".7z", ".rar", ".tar", ".tgz",
        ".tbz2", ".txz", ".tzst", ".gz", ".bz2", ".xz", ".zst", ".enc", ".iso", ".cab", ".lzma",
        ".arj", ".lzh",
    ];
    EXTS.iter().any(|ext| lower.ends_with(ext))
}

#[derive(Default)]
struct TreeNodeAccum {
    path: String,
    name: String,
    is_dir: bool,
    size: u64,
    packed: u64,
    encrypted: bool,
    modified: Option<String>,
    file_count: usize,
    conflict: Option<PreviewConflictKind>,
    existing_size: Option<u64>,
    existing_mtime_ms: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
pub async fn build_preview_session<F>(
    preview_id: u64,
    sz: &SevenZip,
    path: &Path,
    passwords: &[String],
    layout_policy: LayoutPolicy,
    output_root: Option<&Path>,
    min_free_ratio: f64,
    strip_junk: bool,
    cancel: &CancelToken,
    mut on_progress: F,
) -> Result<PreviewSession>
where
    F: FnMut(usize, u64) + Send,
{
    if cancel.is_cancelled() {
        return Err(UpError::Cancelled);
    }

    let split_family = split::discover(path);
    let split_info = split_family.as_ref().map(|f| f.to_group_info());
    let source_path = split_family
        .as_ref()
        .and_then(|f| f.representative_path().map(Path::to_path_buf))
        .unwrap_or_else(|| path.to_path_buf());
    let archive_name = split_info
        .as_ref()
        .map(|s| s.display_name.clone())
        .or_else(|| path.file_name().map(|n| n.to_string_lossy().to_string()))
        .unwrap_or_else(|| path.to_string_lossy().to_string());

    let det = detect::detect_with_context(
        sz,
        &source_path,
        cancel,
        None,
        detect::KnownSplit::Checked(split_family.as_ref()),
    )
    .await?;
    let _carved_guard = TempCleanup(det.carved_path.clone());
    let mut notes = det.notes.clone();
    let archive_size = split_info
        .as_ref()
        .map(|s| s.total_bytes)
        .unwrap_or(det.size);

    let mut temp_plain = TempCleanup(None);
    let mut read_path = det.carved_path.clone().unwrap_or_else(|| source_path.clone());
    let mut list_password: Option<String> = None;

    // Build deduplicated password pool (caller password(s) + hints).
    let mut pw_pool: Vec<String> = Vec::new();
    for pw in passwords {
        if !pw.is_empty() && !pw_pool.contains(pw) {
            pw_pool.push(pw.clone());
        }
    }
    for hint in &det.hints {
        if !hint.is_empty() && !pw_pool.contains(hint) {
            pw_pool.push(hint.clone());
        }
    }

    let plan_placeholder = layout::plan_dest(layout_policy, &source_path, output_root, 2);
    let free = free_space(&plan_placeholder.parent);

    // Handle SSEFE v4 (.enc) containers: decrypt into temp zip only if a password works.
    if det.kind == FileKind::SsefeEncrypted {
        if split_family.as_ref().is_some_and(|f| f.encrypted) {
            notes.push("加密分卷不支持免解压快速预览，请提供密码后直接解压。".to_string());
            return Ok(PreviewSession {
                summary: PreviewSummaryDto {
                    preview_id,
                    path: path.to_string_lossy().to_string(),
                    name: archive_name,
                    kind: det.kind,
                    format: det.format,
                    archive_size,
                    total_files: 0,
                    total_dirs: 0,
                    total_uncompressed: 0,
                    has_nested_archives: false,
                    size_estimate_scope: "outer_only".into(),
                    encrypted: true,
                    needs_password: true,
                    password_error: Some("加密分卷暂不支持直接预览目录，请直接解压查看".into()),
                    dest_root: plan_placeholder.dest_root.to_string_lossy().to_string(),
                    foldered: plan_placeholder.foldered,
                    free_space: free,
                    required_space: 0,
                    space_warning: false,
                    conflict_count: 0,
                    conflicts_truncated: false,
                    conflicts_sample: Vec::new(),
                    split: split_info,
                    root_children: Vec::new(),
                    root_total: 0,
                    root_has_more: false,
                    tree_truncated: false,
                    notes,
                },
                children_by_parent: HashMap::new(),
            });
        }
        let mut matched: Option<(String, anyzip_core::Keys)> = None;
        for pw in &pw_pool {
            if cancel.is_cancelled() {
                return Err(UpError::Cancelled);
            }
            if let Ok(Some(keys)) = ssefe::verify_password_keys(&source_path, pw) {
                matched = Some((pw.clone(), keys));
                break;
            }
        }
        let Some((pw, keys)) = matched else {
            let err_msg = if pw_pool.is_empty() {
                "此 .enc 容器需要密码才能预览内容".to_string()
            } else {
                "当前提供的密码无法解锁此 .enc 容器".to_string()
            };
            return Ok(PreviewSession {
                summary: PreviewSummaryDto {
                    preview_id,
                    path: path.to_string_lossy().to_string(),
                    name: archive_name,
                    kind: det.kind,
                    format: det.format,
                    archive_size,
                    total_files: 0,
                    total_dirs: 0,
                    total_uncompressed: 0,
                    has_nested_archives: false,
                    size_estimate_scope: "outer_only".into(),
                    encrypted: true,
                    needs_password: true,
                    password_error: Some(err_msg),
                    dest_root: plan_placeholder.dest_root.to_string_lossy().to_string(),
                    foldered: plan_placeholder.foldered,
                    free_space: free,
                    required_space: 0,
                    space_warning: false,
                    conflict_count: 0,
                    conflicts_truncated: false,
                    conflicts_sample: Vec::new(),
                    split: split_info,
                    root_children: Vec::new(),
                    root_total: 0,
                    root_has_more: false,
                    tree_truncated: false,
                    notes,
                },
                children_by_parent: HashMap::new(),
            });
        };
        let mut noop = |_ev| {};
        let plain = ssefe::decrypt_to_temp_with_keys(
            preview_id,
            &source_path,
            &pw,
            Some(keys),
            None,
            cancel,
            &mut noop,
        )
        .await
        .map_err(|e| match e {
            ssefe::SsefeError::Cancelled => UpError::Cancelled,
            other => UpError::Other(other.message()),
        })?;
        temp_plain.0 = Some(plain.clone());
        read_path = plain;
        list_password = Some(pw);
        notes.push("已临时解密 .enc 容器用于目录预览（预览结束后自动清理）".to_string());
    }

    if matches!(det.kind, FileKind::NotArchive | FileKind::Unknown) && temp_plain.0.is_none() {
        return Err(UpError::NotAnArchive(path.to_path_buf()));
    }

    // Attempt listing without password first, then try candidate passwords.
    let mut last_emit = Instant::now();
    let list_res: Result<ListResult> = if det.password_state == PasswordState::NeedsPassword
        && !det.listing_ok_no_pw
    {
        Err(UpError::PasswordRequired)
    } else {
        let mut cb = |_e: &ListEntry, count: usize, bytes: u64| {
            if last_emit.elapsed() >= Duration::from_millis(100) {
                on_progress(count, bytes);
                last_emit = Instant::now();
            }
        };
        sz.list_with_progress(&read_path, None, cancel, &mut cb).await
    };

    let list = match list_res {
        Ok(l) => l,
        Err(UpError::Cancelled) => return Err(UpError::Cancelled),
        Err(UpError::PasswordRequired) => {
            let mut unlocked: Option<ListResult> = None;
            for pw in &pw_pool {
                if cancel.is_cancelled() {
                    return Err(UpError::Cancelled);
                }
                let mut cb = |_e: &ListEntry, count: usize, bytes: u64| {
                    if last_emit.elapsed() >= Duration::from_millis(100) {
                        on_progress(count, bytes);
                        last_emit = Instant::now();
                    }
                };
                match sz
                    .list_with_progress(&read_path, Some(pw.as_str()), cancel, &mut cb)
                    .await
                {
                    Ok(l) => {
                        list_password = Some(pw.clone());
                        unlocked = Some(l);
                        break;
                    }
                    Err(UpError::Cancelled) => return Err(UpError::Cancelled),
                    Err(UpError::PasswordRequired) => continue,
                    Err(_) => continue,
                }
            }
            let Some(l) = unlocked else {
                let err_msg = if pw_pool.is_empty() {
                    "文件头已加密，请输入密码后预览内容".to_string()
                } else {
                    "密码不正确，无法读取压缩包目录".to_string()
                };
                return Ok(PreviewSession {
                    summary: PreviewSummaryDto {
                        preview_id,
                        path: path.to_string_lossy().to_string(),
                        name: archive_name,
                        kind: det.kind,
                        format: det.format,
                        archive_size,
                        total_files: 0,
                        total_dirs: 0,
                        total_uncompressed: 0,
                        has_nested_archives: false,
                        size_estimate_scope: "outer_only".into(),
                        encrypted: true,
                        needs_password: true,
                        password_error: Some(err_msg),
                        dest_root: plan_placeholder.dest_root.to_string_lossy().to_string(),
                        foldered: plan_placeholder.foldered,
                        free_space: free,
                        required_space: 0,
                        space_warning: false,
                        conflict_count: 0,
                        conflicts_truncated: false,
                        conflicts_sample: Vec::new(),
                        split: split_info,
                        root_children: Vec::new(),
                        root_total: 0,
                        root_has_more: false,
                        tree_truncated: false,
                        notes,
                    },
                    children_by_parent: HashMap::new(),
                });
            };
            l
        }
        Err(other) => return Err(other),
    };
    let _ = list_password;

    let top_level = list.top_level(strip_junk);
    let plan = layout::plan_dest(layout_policy, &source_path, output_root, top_level.len().max(1));
    let dest_free = free_space(&plan.parent);
    let total_files = list.file_count();
    let total_uncompressed = list.total_uncompressed();
    let safe_ratio = crate::settings::sanitize_min_free_ratio(min_free_ratio);
    let required_space = (total_uncompressed as f64 * safe_ratio).clamp(0.0, u64::MAX as f64) as u64;
    let space_warning = dest_free.is_some_and(|f| total_uncompressed > 0 && f < required_space);

    // Build tree map + synthesize missing parent directories.
    let mut nodes: HashMap<String, TreeNodeAccum> = HashMap::new();
    let mut tree_truncated = false;
    let mut has_nested_archives = false;
    for entry in &list.entries {
        if cancel.is_cancelled() {
            return Err(UpError::Cancelled);
        }
        let norm = normalize_rel_path(&entry.path);
        if norm.is_empty() {
            continue;
        }
        if strip_junk && ListResult::is_junk_path(&norm) {
            continue;
        }
        if !entry.is_dir && looks_like_nested_archive_name(&name_of(&norm)) {
            has_nested_archives = true;
        }
        // Synthesize ancestors.
        let mut cur = parent_of(&norm);
        while !cur.is_empty() {
            if !nodes.contains_key(&cur) {
                if nodes.len() >= MAX_PREVIEW_NODES {
                    tree_truncated = true;
                    break;
                }
                nodes.insert(
                    cur.clone(),
                    TreeNodeAccum {
                        path: cur.clone(),
                        name: name_of(&cur),
                        is_dir: true,
                        ..Default::default()
                    },
                );
            }
            cur = parent_of(&cur);
        }
        if let Some(existing) = nodes.get_mut(&norm) {
            if entry.is_dir {
                existing.is_dir = true;
            } else {
                existing.size = entry.size;
                existing.packed = entry.packed;
                existing.encrypted = existing.encrypted || entry.encrypted;
                if existing.modified.is_none() {
                    existing.modified = entry.modified.clone();
                }
            }
            continue;
        }
        if nodes.len() >= MAX_PREVIEW_NODES {
            tree_truncated = true;
            continue;
        }
        nodes.insert(
            norm.clone(),
            TreeNodeAccum {
                path: norm.clone(),
                name: name_of(&norm),
                is_dir: entry.is_dir,
                size: if entry.is_dir { 0 } else { entry.size },
                packed: if entry.is_dir { 0 } else { entry.packed },
                encrypted: entry.encrypted,
                modified: entry.modified.clone(),
                file_count: if entry.is_dir { 0 } else { 1 },
                ..Default::default()
            },
        );
    }

    // Roll up directory sizes & file counts from bottom up (addition/OR are commutative).
    let file_keys: Vec<String> = nodes
        .iter()
        .filter(|(_, n)| !n.is_dir)
        .map(|(k, _)| k.clone())
        .collect();
    for file_key in file_keys {
        let (fsize, fpacked, fenc) = {
            let n = &nodes[&file_key];
            (n.size, n.packed, n.encrypted)
        };
        let mut p = parent_of(&file_key);
        while !p.is_empty() {
            if let Some(parent_node) = nodes.get_mut(&p) {
                parent_node.size = parent_node.size.saturating_add(fsize);
                parent_node.packed = parent_node.packed.saturating_add(fpacked);
                parent_node.file_count += 1;
                parent_node.encrypted = parent_node.encrypted || fenc;
            }
            p = parent_of(&p);
        }
    }

    // Probe potential conflicts on disk (bounded so huge archives remain instant).
    let mut conflict_count = 0usize;
    let mut conflicts_truncated = false;
    let mut conflicts_sample: Vec<PreviewNodeDto> = Vec::new();
    let mut probes = 0usize;
    let mut all_paths: Vec<String> = nodes.keys().cloned().collect();
    all_paths.sort();

    if plan.dest_root.exists() {
        for rel in &all_paths {
            if cancel.is_cancelled() {
                return Err(UpError::Cancelled);
            }
            if !has_valid_disk_path(rel) {
                continue;
            }
            if probes >= MAX_CONFLICT_PROBES {
                conflicts_truncated = true;
                break;
            }
            probes += 1;
            let mut target = plan.dest_root.clone();
            for seg in rel.split('/') {
                target.push(seg);
            }
            let Ok(meta) = fs::symlink_metadata(&target) else {
                continue;
            };
            let is_dir_entry = nodes[rel].is_dir;
            let kind = if meta.file_type().is_symlink()
                || (is_dir_entry && !meta.is_dir())
                || (!is_dir_entry && meta.is_dir())
            {
                PreviewConflictKind::TypeConflict
            } else if is_dir_entry {
                PreviewConflictKind::DirExists
            } else {
                PreviewConflictKind::FileExists
            };
            let ex_size = if meta.is_dir() { 0 } else { meta.len() };
            let ex_mtime = file_mtime_ms(&meta);
            if let Some(node) = nodes.get_mut(rel) {
                node.conflict = Some(kind);
                node.existing_size = Some(ex_size);
                node.existing_mtime_ms = ex_mtime;
            }
            if matches!(
                kind,
                PreviewConflictKind::FileExists | PreviewConflictKind::TypeConflict
            ) {
                conflict_count += 1;
                if conflicts_sample.len() < MAX_CONFLICT_SAMPLES {
                    let n = &nodes[rel];
                    conflicts_sample.push(PreviewNodeDto {
                        path: n.path.clone(),
                        name: n.name.clone(),
                        is_dir: n.is_dir,
                        size: n.size,
                        packed: n.packed,
                        encrypted: n.encrypted,
                        modified: n.modified.clone(),
                        child_count: 0,
                        file_count: n.file_count,
                        conflict: Some(kind),
                        existing_size: n.existing_size,
                        existing_mtime_ms: n.existing_mtime_ms,
                    });
                }
            }
        }
    }

    // Group children by parent path.
    let mut children_counts: HashMap<String, usize> = HashMap::new();
    for rel in nodes.keys() {
        let p = parent_of(rel);
        *children_counts.entry(p).or_insert(0) += 1;
    }

    let total_dirs = nodes.values().filter(|n| n.is_dir).count();
    let mut children_by_parent: HashMap<String, Vec<PreviewNodeDto>> = HashMap::new();
    for (_, acc) in nodes {
        let parent = parent_of(&acc.path);
        let child_count = if acc.is_dir {
            *children_counts.get(&acc.path).unwrap_or(&0)
        } else {
            0
        };
        children_by_parent
            .entry(parent)
            .or_default()
            .push(PreviewNodeDto {
                path: acc.path,
                name: acc.name,
                is_dir: acc.is_dir,
                size: acc.size,
                packed: acc.packed,
                encrypted: acc.encrypted,
                modified: acc.modified,
                child_count,
                file_count: acc.file_count,
                conflict: acc.conflict,
                existing_size: acc.existing_size,
                existing_mtime_ms: acc.existing_mtime_ms,
            });
    }

    for vec in children_by_parent.values_mut() {
        vec.sort_by(|a, b| match (a.is_dir, b.is_dir) {
            (true, false) => std::cmp::Ordering::Less,
            (false, true) => std::cmp::Ordering::Greater,
            _ => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
        });
    }

    on_progress(total_files + total_dirs, total_uncompressed);

    let root_all = children_by_parent.get("").cloned().unwrap_or_default();
    let root_total = root_all.len();
    let root_end = DEFAULT_PAGE_LIMIT.min(root_total);
    let root_children = root_all[..root_end].to_vec();
    let root_has_more = root_end < root_total;

    let format = if !list.archive_type.is_empty() {
        Some(list.archive_type.clone())
    } else {
        det.format
    };

    let size_estimate_scope = if has_nested_archives {
        notes.push("包含嵌套压缩包：预计占用仅统计外层，内层展开后的最终占用未知".to_string());
        "outer_only".to_string()
    } else {
        "exact".to_string()
    };

    Ok(PreviewSession {
        summary: PreviewSummaryDto {
            preview_id,
            path: path.to_string_lossy().to_string(),
            name: archive_name,
            kind: det.kind,
            format,
            archive_size,
            total_files,
            total_dirs,
            total_uncompressed,
            has_nested_archives,
            size_estimate_scope,
            encrypted: det.encrypted_entries > 0 || list.encrypted_count() > 0,
            needs_password: false,
            password_error: None,
            dest_root: plan.dest_root.to_string_lossy().to_string(),
            foldered: plan.foldered,
            free_space: dest_free,
            required_space,
            space_warning,
            conflict_count,
            conflicts_truncated,
            conflicts_sample,
            split: split_info,
            root_children,
            root_total,
            root_has_more,
            tree_truncated,
            notes,
        },
        children_by_parent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_zip(sz: &SevenZip, dir: &Path, zip_name: &str, files: &[(&str, &[u8])], pw: Option<&str>) -> PathBuf {
        let src = dir.join(format!("src_{zip_name}"));
        for (rel, data) in files {
            let p = src.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(&p, data).unwrap();
        }
        let archive = dir.join(zip_name);
        let mut cmd = std::process::Command::new(&sz.exe);
        cmd.args(["a", "-tzip", "-mx=0"]);
        if let Some(p) = pw {
            cmd.arg(format!("-p{p}"));
            cmd.arg("-mem=AES256");
        }
        cmd.arg(archive.to_str().unwrap());
        cmd.arg(".");
        cmd.current_dir(&src);
        assert!(cmd.status().unwrap().success());
        archive
    }

    #[tokio::test]
    async fn preview_lists_tree_detects_conflicts_and_paginates() {
        let Ok(sz) = SevenZip::locate(None) else {
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-preview-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let out = dir.join("out");
        fs::create_dir_all(out.join("pkg").join("docs")).unwrap();
        fs::write(out.join("pkg").join("docs").join("a.txt"), b"old").unwrap();
        fs::create_dir_all(out.join("pkg").join("collision")).unwrap();

        let archive = make_zip(
            &sz,
            &dir,
            "pkg.zip",
            &[
                ("docs/a.txt", b"new-content"),
                ("docs/b.txt", b"hello"),
                ("collision", b"file-vs-dir"),
            ],
            None,
        );
        let session = build_preview_session(
            1,
            &sz,
            &archive,
            &[],
            LayoutPolicy::Folder,
            Some(&out),
            1.1,
            true,
            &CancelToken::new(),
            |_, _| {},
        )
        .await
        .unwrap();
        assert_eq!(session.summary.total_files, 3);
        assert!(!session.summary.needs_password);
        assert_eq!(session.summary.conflict_count, 2);
        assert!(session.summary.root_children.len() >= 2);

        let docs_page = session.list_children("docs", 0, 1);
        assert_eq!(docs_page.total, 2);
        assert_eq!(docs_page.nodes.len(), 1);
        assert!(docs_page.has_more);
        let docs_page2 = session.list_children("docs", 1, 1);
        assert_eq!(docs_page2.nodes.len(), 1);
        assert!(!docs_page2.has_more);

        // Cancelled token returns Cancelled cleanly.
        let cancel = CancelToken::new();
        cancel.cancel();
        let err = build_preview_session(
            2,
            &sz,
            &archive,
            &[],
            LayoutPolicy::Smart,
            Some(&out),
            1.1,
            true,
            &cancel,
            |_, _| {},
        )
        .await;
        assert!(matches!(err, Err(UpError::Cancelled)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn preview_encrypted_7z_prompts_password_then_unlocks() {
        let Ok(sz) = SevenZip::locate(None) else {
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-preview-enc-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let src = dir.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("secret.txt"), b"top-secret").unwrap();
        let archive = dir.join("locked.7z");
        let status = std::process::Command::new(&sz.exe)
            .args([
                "a",
                "-t7z",
                "-mhe=on",
                "-p1234",
                archive.to_str().unwrap(),
                "secret.txt",
            ])
            .current_dir(&src)
            .status()
            .unwrap();
        assert!(status.success());

        let locked = build_preview_session(
            1,
            &sz,
            &archive,
            &[],
            LayoutPolicy::Smart,
            None,
            1.1,
            true,
            &CancelToken::new(),
            |_, _| {},
        )
        .await
        .unwrap();
        assert!(locked.summary.needs_password);
        assert_eq!(locked.summary.total_files, 0);

        let unlocked = build_preview_session(
            2,
            &sz,
            &archive,
            &["1234".to_string()],
            LayoutPolicy::Smart,
            None,
            1.1,
            true,
            &CancelToken::new(),
            |_, _| {},
        )
        .await
        .unwrap();
        assert!(!unlocked.summary.needs_password);
        assert_eq!(unlocked.summary.total_files, 1);
        assert_eq!(unlocked.summary.root_children[0].name, "secret.txt");

        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn f14_preview_marks_nested_archive_as_outer_only_estimate() {
        let Ok(sz) = SevenZip::locate(None) else {
            return;
        };
        let dir = std::env::temp_dir().join(format!(
            "anyzip-preview-nested-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let payload = vec![b'A'; 8192];
        let inner = make_zip(&sz, &dir, "inner.zip", &[("payload.bin", &payload)], None);
        let inner_bytes = fs::read(&inner).unwrap();
        let outer = make_zip(&sz, &dir, "outer.zip", &[("inner.zip", &inner_bytes)], None);

        let session = build_preview_session(
            99,
            &sz,
            &outer,
            &[],
            LayoutPolicy::Smart,
            Some(&dir.join("out")),
            1.1,
            true,
            &CancelToken::new(),
            |_, _| {},
        )
        .await
        .unwrap();
        assert!(session.summary.has_nested_archives);
        assert_eq!(session.summary.size_estimate_scope, "outer_only");
        assert!(
            session.summary.notes.iter().any(|n| n.contains("仅统计外层")),
            "expected outer-only note, got {:?}",
            session.summary.notes
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn list_children_handles_extreme_offsets_without_overflow() {
        let mut children_by_parent = HashMap::new();
        children_by_parent.insert(
            "docs".to_string(),
            vec![PreviewNodeDto {
                path: "docs/a.txt".into(),
                name: "a.txt".into(),
                is_dir: false,
                size: 10,
                packed: 10,
                encrypted: false,
                modified: None,
                child_count: 0,
                file_count: 1,
                conflict: None,
                existing_size: None,
                existing_mtime_ms: None,
            }],
        );
        let session = PreviewSession {
            summary: PreviewSummaryDto {
                preview_id: 1,
                path: "a.zip".into(),
                name: "a.zip".into(),
                kind: FileKind::Archive,
                format: Some("zip".into()),
                archive_size: 10,
                total_files: 1,
                total_dirs: 1,
                total_uncompressed: 10,
                has_nested_archives: false,
                size_estimate_scope: "exact".into(),
                encrypted: false,
                needs_password: false,
                password_error: None,
                dest_root: "out".into(),
                foldered: false,
                free_space: None,
                required_space: 11,
                space_warning: false,
                conflict_count: 0,
                conflicts_truncated: false,
                conflicts_sample: Vec::new(),
                split: None,
                root_children: Vec::new(),
                root_total: 0,
                root_has_more: false,
                tree_truncated: false,
                notes: Vec::new(),
            },
            children_by_parent,
        };
        let page = session.list_children("docs", usize::MAX, usize::MAX);
        assert_eq!(page.total, 1);
        assert_eq!(page.offset, 1);
        assert!(page.nodes.is_empty());
        assert!(!page.has_more);
    }
}
