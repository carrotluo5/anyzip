//! Split / multi-volume archive families.
//!
//! 7-Zip writes <stem>.7z.001, <stem>.zip.001, ...; WinRAR writes
//! <stem>.part1.rar, ... . Only the first volume is a valid 7-Zip entry point:
//! 7-Zip locates the sibling volumes by name in the same directory.
//!
//! This module parses those names, discovers the whole family on disk (including
//! SSEFE-encrypted volumes such as <stem>.7z.001.enc) and groups batch inputs
//! so one logical archive becomes one task.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Archive formats that can be split into numbered volumes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SplitKind {
    SevenZip,
    Zip,
    Rar,
}

impl SplitKind {
    /// Archive extension (7z, zip, rar).
    pub fn ext(self) -> &'static str {
        match self {
            SplitKind::SevenZip => "7z",
            SplitKind::Zip => "zip",
            SplitKind::Rar => "rar",
        }
    }

    /// Detection.container value for the first volume of this family.
    pub fn container(self) -> &'static str {
        match self {
            SplitKind::SevenZip => "7z-volume",
            SplitKind::Zip => "zip-volume",
            SplitKind::Rar => "rar-volume",
        }
    }

    fn from_ext(ext: &str) -> Option<Self> {
        match ext {
            "7z" => Some(SplitKind::SevenZip),
            "zip" => Some(SplitKind::Zip),
            "rar" => Some(SplitKind::Rar),
            _ => None,
        }
    }
}

/// Naming style of a split / multi-volume archive family.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SplitStyle {
    /// `<stem>.7z.001` / `<stem>.zip.001` / `<stem>.rar.001`
    Numbered,
    /// `<stem>.part1.rar` / `<stem>.part01.rar`
    PartRar,
    /// Legacy WinRAR split: `<stem>.rar` (primary, index 1) + `<stem>.r00` (index 2), `.r01`, `.s00`...
    LegacyRar,
    /// Legacy WinZip split: `<stem>.zip` (primary CD, index 1) + `<stem>.z01` (index 2), `.z02`...
    LegacyZip,
}

/// A parsed split-volume file name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VolumeName {
    /// Family key: <stem>.<ext> (e.g. 3138.7z, x.rar, foo.zip).
    pub base: String,
    pub kind: SplitKind,
    pub style: SplitStyle,
    /// 1-based volume number (`1` = first/primary volume).
    pub index: u32,
    /// True when the volume itself is a Paranoia v4 container (....001.enc).
    pub encrypted: bool,
    /// File name exactly as it appears on disk.
    pub name: String,
}

impl VolumeName {
    /// Archive stem of the family (3138.7z -> 3138, x.rar -> x).
    pub fn stem(&self) -> String {
        self.base
            .rsplit_once('.')
            .map(|(stem, _)| stem.to_string())
            .unwrap_or_else(|| self.base.clone())
    }

    /// Name of the decrypted plain volume (x.7z.001.enc -> x.7z.001).
    pub fn plain_name(&self) -> String {
        if self.encrypted {
            self.name
                .strip_suffix(".enc")
                .map(str::to_string)
                .unwrap_or_else(|| self.name.clone())
        } else {
            self.name.clone()
        }
    }
}

/// Parse a continuation / numbered file name that belongs to a split family.
///
/// Accepted shapes:
/// * name.7z.001 / name.zip.012 / name.rar.001 (7-Zip style, up to 5 digits),
/// * name.part1.rar / name.part01.rar (WinRAR modern style),
/// * name.z01 / name.z02 / name.z100 (WinZip legacy split continuation, 2-4 digits >= 1),
/// * name.r00 / name.r01 / name.s00 (WinRAR legacy split continuation, r..=y + 2 digits),
/// * any of the above with a trailing .enc (SSEFE-encrypted volume).
///
/// A plain name.7z / name.zip / name.rar is *not* a split volume here (plain
/// `.rar`/`.zip` are only treated as legacy primary volumes when sibling `.r00`/`.z01`
/// continuations exist).
pub fn parse_volume_name(name: &str) -> Option<VolumeName> {
    if name.is_empty() {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let (inner, encrypted) = match lower.strip_suffix(".enc") {
        Some(stem) => (&name[..stem.len()], true),
        None => (name, false),
    };
    let inner_lower = inner.to_ascii_lowercase();

    // WinRAR modern style: <stem>.part<N>.rar
    if let Some(prefix) = inner_lower.strip_suffix(".rar") {
        if let Some((stem, part)) = prefix.rsplit_once(".part") {
            let digits = part.trim_start_matches('0');
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) || digits.is_empty() {
                return None;
            }
            let index: u32 = part.parse().ok()?;
            if index == 0 || stem.is_empty() {
                return None;
            }
            let base = format!("{}.rar", &inner[..stem.len()]);
            return Some(VolumeName {
                base,
                kind: SplitKind::Rar,
                style: SplitStyle::PartRar,
                index,
                encrypted,
                name: name.to_string(),
            });
        }
    }

    let (prefix, ext_lower) = inner_lower.rsplit_once('.')?;
    let stem = &inner[..prefix.len()];
    if stem.is_empty() {
        return None;
    }

    // 7-Zip numbered style: <stem>.<ext>.<digits>
    if !ext_lower.is_empty() && ext_lower.len() <= 5 && ext_lower.bytes().all(|b| b.is_ascii_digit())
    {
        let index: u32 = ext_lower.parse().ok()?;
        if index == 0 {
            return None;
        }
        let archive_ext = prefix.rsplit_once('.').map(|(_, ext)| ext)?;
        let kind = SplitKind::from_ext(archive_ext)?;
        let outer_stem = &inner[..prefix.len() - archive_ext.len() - 1];
        if outer_stem.is_empty() {
            return None;
        }
        return Some(VolumeName {
            base: stem.to_string(),
            kind,
            style: SplitStyle::Numbered,
            index,
            encrypted,
            name: name.to_string(),
        });
    }

    // Legacy WinZip continuation: <stem>.z01 .. <stem>.z9999
    if let Some(digits) = ext_lower.strip_prefix('z') {
        if (2..=4).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit()) {
            let num: u32 = digits.parse().ok()?;
            if num == 0 {
                return None;
            }
            return Some(VolumeName {
                base: format!("{stem}.zip"),
                kind: SplitKind::Zip,
                style: SplitStyle::LegacyZip,
                index: 1 + num,
                encrypted,
                name: name.to_string(),
            });
        }
    }

    // Legacy WinRAR continuation: <stem>.r00 .. <stem>.y99 (excluding 'z' to avoid .z01)
    let bytes = ext_lower.as_bytes();
    if bytes.len() == 3
        && (b'r'..=b'y').contains(&bytes[0])
        && bytes[1].is_ascii_digit()
        && bytes[2].is_ascii_digit()
    {
        let dd: u32 = ext_lower[1..].parse().ok()?;
        let letter_offset = u32::from(bytes[0] - b'r');
        return Some(VolumeName {
            base: format!("{stem}.rar"),
            kind: SplitKind::Rar,
            style: SplitStyle::LegacyRar,
            index: 2 + letter_offset * 100 + dd,
            encrypted,
            name: name.to_string(),
        });
    }

    None
}

/// Match a candidate primary file (`<stem>.rar` or `<stem>.zip`, with optional `.enc`)
/// for a legacy split family. Not matching `parse_volume_name` guarantees `.partN.rar`
/// does not collide.
fn parse_legacy_primary(name: &str) -> Option<(String, SplitKind, SplitStyle, bool)> {
    if name.is_empty() || parse_volume_name(name).is_some() {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    let (inner, encrypted) = match lower.strip_suffix(".enc") {
        Some(stem) => (&name[..stem.len()], true),
        None => (name, false),
    };
    let inner_lower = inner.to_ascii_lowercase();
    if let Some(stem) = inner_lower.strip_suffix(".rar") {
        if stem.is_empty() {
            return None;
        }
        return Some((
            inner.to_string(),
            SplitKind::Rar,
            SplitStyle::LegacyRar,
            encrypted,
        ));
    }
    if let Some(stem) = inner_lower.strip_suffix(".zip") {
        if stem.is_empty() {
            return None;
        }
        return Some((
            inner.to_string(),
            SplitKind::Zip,
            SplitStyle::LegacyZip,
            encrypted,
        ));
    }
    None
}

/// One existing volume on disk.
#[derive(Clone, Debug)]
pub struct VolumeEntry {
    pub index: u32,
    pub path: PathBuf,
    pub size: u64,
}

/// A complete family discovered in one directory.
#[derive(Clone, Debug)]
pub struct SplitFamily {
    pub kind: SplitKind,
    pub style: SplitStyle,
    /// Family key (3138.7z, x.rar, foo.zip).
    pub base: String,
    /// True when every volume is an SSEFE container.
    pub encrypted: bool,
    /// Volumes sorted by index (may start above 1 when the first one is missing).
    pub volumes: Vec<VolumeEntry>,
    pub total_bytes: u64,
    pub dir: PathBuf,
}

impl SplitFamily {
    pub fn first(&self) -> Option<&VolumeEntry> {
        self.volumes.iter().find(|v| v.index == 1)
    }

    pub fn missing_first(&self) -> bool {
        self.first().is_none()
    }

    pub fn volume_count(&self) -> usize {
        self.volumes.len()
    }

    /// Short human readable summary used in detection notes and errors.
    pub fn describe(&self) -> String {
        format!(
            "分卷压缩包（{} 卷，合计 {}）",
            self.volumes.len(),
            crate::util::human_bytes(self.total_bytes)
        )
    }

    /// Expected first-volume name, used when the user dragged a later volume only.
    pub fn expected_first_name(&self) -> String {
        let enc = if self.encrypted { ".enc" } else { "" };
        match self.style {
            SplitStyle::PartRar => format!("{}.part1.rar{enc}", self.stem()),
            SplitStyle::Numbered => format!("{}.001{enc}", self.base),
            SplitStyle::LegacyRar | SplitStyle::LegacyZip => format!("{}{enc}", self.base),
        }
    }

    /// When the primary volume exists (`index == 1`) and there is a gap before the
    /// highest continuation on disk (e.g. `.zip` + `.z02` missing `.z01`, or `.rar`
    /// + `.r01` missing `.r00`), return the first missing volume's expected file name.
    pub fn missing_continuation_hint(&self) -> Option<String> {
        if self.missing_first() {
            return None;
        }
        let max_idx = self.volumes.last()?.index;
        if max_idx <= 1 {
            return None;
        }
        let present: HashSet<u32> = self.volumes.iter().map(|v| v.index).collect();
        let missing_idx = (2..=max_idx).find(|idx| !present.contains(idx))?;
        let enc = if self.encrypted { ".enc" } else { "" };
        let stem = self.stem();
        let name = match self.style {
            SplitStyle::LegacyZip => {
                let n = missing_idx - 1;
                if n < 100 {
                    format!("{stem}.z{n:02}{enc}")
                } else {
                    format!("{stem}.z{n:03}{enc}")
                }
            }
            SplitStyle::LegacyRar => {
                let off = missing_idx - 2;
                let letter = (b'r' + (off / 100) as u8) as char;
                let dd = off % 100;
                format!("{stem}.{letter}{dd:02}{enc}")
            }
            SplitStyle::PartRar => format!("{stem}.part{missing_idx}.rar{enc}"),
            SplitStyle::Numbered => format!("{}.{missing_idx:03}{enc}", self.base),
        };
        Some(name)
    }

    /// Archive stem without volume number / extension (3138.7z -> 3138).
    pub fn stem(&self) -> String {
        self.base
            .rsplit_once('.')
            .map(|(stem, _)| stem.to_string())
            .unwrap_or_else(|| self.base.clone())
    }

    /// Stable logical identity scoped to the normalized parent directory so
    /// same-named families in different folders never collide.
    pub fn family_id(&self) -> String {
        let dir_key = crate::util::normalize_path_key(&self.dir);
        format!(
            "{}|{}|{:?}|{:?}|{}",
            dir_key.to_string_lossy(),
            self.base.to_ascii_lowercase(),
            self.kind,
            self.style,
            self.encrypted
        )
    }

    /// Representative volume path (volume 1 when present, else lowest index on disk).
    pub fn representative_path(&self) -> Option<&Path> {
        self.first()
            .or_else(|| self.volumes.first())
            .map(|v| v.path.as_path())
    }

    /// Serializable summary for unified GUI/popup display.
    pub fn to_group_info(&self) -> crate::types::SplitGroupInfo {
        let expected_volumes = if !self.encrypted && self.kind == SplitKind::SevenZip {
            self.first().and_then(|v| expected_7z_volumes(&v.path))
        } else {
            None
        };
        let missing_first = self.missing_first();
        let missing_hint = if missing_first {
            Some(format!("缺少首卷/主卷：{}", self.expected_first_name()))
        } else if let Some(gap) = self.missing_continuation_hint() {
            Some(format!("缺少后续卷：{gap}"))
        } else if let Some(expected) = expected_volumes {
            let found = self.volume_count() as u32;
            if expected > found {
                Some(format!("缺少后续卷（找到 {found}/{expected} 卷）"))
            } else {
                None
            }
        } else {
            None
        };
        let display_name = if self.encrypted {
            format!("{}.enc", self.base)
        } else {
            self.base.clone()
        };
        let volumes = self
            .volumes
            .iter()
            .map(|v| crate::types::SplitVolumeInfo {
                index: v.index,
                name: v
                    .path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| v.path.to_string_lossy().to_string()),
                path: v.path.clone(),
                size: v.size,
            })
            .collect();
        crate::types::SplitGroupInfo {
            family_id: self.family_id(),
            display_name,
            format: self.kind.ext().to_string(),
            encrypted: self.encrypted,
            volumes,
            expected_volumes,
            missing_first,
            missing_hint,
            total_bytes: self.total_bytes,
        }
    }
}

/// Discover the whole family that path belongs to by scanning its directory.
///
/// Only volumes with the same family key and the same encrypted flag are
/// collected: plain siblings next to .enc volumes (a previous manual decryption)
/// must not be mixed into an encrypted family.
///
/// For legacy `.rar`/`.zip` primaries (`foo.rar`, `foo.zip`), returns `None` when
/// no `.r00`/`.z01`-style continuation exists in the directory so ordinary single
/// archives keep their normal single-file handling.
pub fn discover(path: &Path) -> Option<SplitFamily> {
    let name = path.file_name()?.to_str()?;
    let dir = path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));

    if let Some(probe) = parse_volume_name(name) {
        let legacy = matches!(probe.style, SplitStyle::LegacyRar | SplitStyle::LegacyZip);
        let mut base = probe.base.clone();
        let mut volumes: Vec<VolumeEntry> = Vec::new();
        let mut seen: HashSet<u32> = HashSet::new();
        if let Ok(rd) = fs::read_dir(&dir) {
            for entry in rd.flatten() {
                let file_name = entry.file_name();
                let Some(file_name) = file_name.to_str() else {
                    continue;
                };
                if let Some(candidate) = parse_volume_name(file_name) {
                    if !candidate.base.eq_ignore_ascii_case(&probe.base)
                        || candidate.kind != probe.kind
                        || candidate.style != probe.style
                        || candidate.encrypted != probe.encrypted
                    {
                        continue;
                    }
                    if seen.insert(candidate.index) {
                        let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                        volumes.push(VolumeEntry {
                            index: candidate.index,
                            path: entry.path(),
                            size,
                        });
                    }
                } else if legacy {
                    if let Some((p_base, p_kind, p_style, p_enc)) = parse_legacy_primary(file_name)
                    {
                        if p_base.eq_ignore_ascii_case(&probe.base)
                            && p_kind == probe.kind
                            && p_style == probe.style
                            && p_enc == probe.encrypted
                            && seen.insert(1)
                        {
                            // Prefer primary file's exact base casing for stem/naming.
                            base = p_base;
                            let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                            volumes.push(VolumeEntry {
                                index: 1,
                                path: entry.path(),
                                size,
                            });
                        }
                    }
                }
            }
        }
        if !seen.contains(&probe.index) {
            let size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
            volumes.push(VolumeEntry {
                index: probe.index,
                path: path.to_path_buf(),
                size,
            });
        }
        volumes.sort_by_key(|v| v.index);
        let total_bytes = volumes.iter().map(|v| v.size).sum();
        return Some(SplitFamily {
            kind: probe.kind,
            style: probe.style,
            base,
            encrypted: probe.encrypted,
            volumes,
            total_bytes,
            dir,
        });
    }

    let (base, kind, style, encrypted) = parse_legacy_primary(name)?;
    let mut continuations: Vec<VolumeEntry> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    if let Ok(rd) = fs::read_dir(&dir) {
        for entry in rd.flatten() {
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                continue;
            };
            let Some(candidate) = parse_volume_name(file_name) else {
                continue;
            };
            if candidate.style != style
                || candidate.kind != kind
                || candidate.encrypted != encrypted
                || !candidate.base.eq_ignore_ascii_case(&base)
            {
                continue;
            }
            if seen.insert(candidate.index) {
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                continuations.push(VolumeEntry {
                    index: candidate.index,
                    path: entry.path(),
                    size,
                });
            }
        }
    }
    if continuations.is_empty() {
        return None;
    }

    let mut volumes = continuations;
    let primary_size = fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    volumes.push(VolumeEntry {
        index: 1,
        path: path.to_path_buf(),
        size: primary_size,
    });
    volumes.sort_by_key(|v| v.index);
    let total_bytes = volumes.iter().map(|v| v.size).sum();
    Some(SplitFamily {
        kind,
        style,
        base,
        encrypted,
        volumes,
        total_bytes,
        dir,
    })
}

/// Build a split family from entries that ALL belong to one split family,
/// including incomplete families missing their first/primary volume (e.g.
/// `[group.7z.002, group.7z.003]` or `[demo.z01]`).
///
/// Rejects ordinary multi-file directories, mixed families, subdirectories,
/// symlinks, and standalone `.zip`/`.rar` files without any continuation volume.
pub fn family_from_entries_any(entries: &[PathBuf]) -> Option<SplitFamily> {
    if entries.is_empty() {
        return None;
    }
    let mut kind: Option<SplitKind> = None;
    let mut style: Option<SplitStyle> = None;
    let mut base = String::new();
    let mut encrypted = false;
    let mut dir: Option<PathBuf> = None;
    let mut dir_key: Option<PathBuf> = None;
    let mut volumes: Vec<VolumeEntry> = Vec::new();
    let mut seen_indices: HashSet<u32> = HashSet::new();
    let mut has_continuation = false;
    let mut primaries: Vec<(String, SplitKind, SplitStyle, bool, &PathBuf)> = Vec::new();

    for path in entries {
        // Require regular non-symlink files; folders/links are never split volumes.
        if let Ok(meta) = fs::symlink_metadata(path) {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return None;
            }
        }
        let name = path.file_name()?.to_str()?;
        let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let parent_key = crate::util::normalize_path_key(&parent);
        match &dir_key {
            None => {
                dir = Some(parent);
                dir_key = Some(parent_key);
            }
            Some(existing_key) if *existing_key != parent_key => {
                return None;
            }
            _ => {}
        }
        if let Some(parsed) = parse_volume_name(name) {
            has_continuation = true;
            match (kind, style) {
                (None, None) => {
                    kind = Some(parsed.kind);
                    style = Some(parsed.style);
                    base = parsed.base.clone();
                    encrypted = parsed.encrypted;
                }
                (Some(k), Some(s)) => {
                    if parsed.kind != k
                        || parsed.style != s
                        || !parsed.base.eq_ignore_ascii_case(&base)
                        || parsed.encrypted != encrypted
                    {
                        return None;
                    }
                }
                _ => return None,
            }
            if seen_indices.insert(parsed.index) {
                volumes.push(VolumeEntry {
                    index: parsed.index,
                    path: path.clone(),
                    size: fs::metadata(path).map(|m| m.len()).unwrap_or(0),
                });
            }
        } else if let Some((p_base, p_kind, p_style, p_enc)) = parse_legacy_primary(name) {
            primaries.push((p_base, p_kind, p_style, p_enc, path));
        } else {
            return None;
        }
    }

    if !has_continuation {
        return None;
    }
    let kind = kind?;
    let style = style?;
    for (p_base, p_kind, p_style, p_enc, path) in primaries {
        if p_kind != kind
            || p_style != style
            || p_enc != encrypted
            || !p_base.eq_ignore_ascii_case(&base)
        {
            return None;
        }
        base = p_base;
        if seen_indices.insert(1) {
            volumes.push(VolumeEntry {
                index: 1,
                path: path.clone(),
                size: fs::metadata(path).map(|m| m.len()).unwrap_or(0),
            });
        }
    }

    volumes.sort_by_key(|v| v.index);
    if volumes.is_empty() {
        return None;
    }
    let total_bytes = volumes.iter().map(|v| v.size).sum();
    Some(SplitFamily {
        kind,
        style,
        base,
        encrypted,
        volumes,
        total_bytes,
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
    })
}

/// Build a family from a list of entries that all belong to one split family.
///
/// Used by the nested cascade: an archive may contain <stem>.7z.001 +
/// <stem>.7z.002 (or <stem>.zip + <stem>.z01 / <stem>.rar + <stem>.r00) as
/// separate files. Returns None when the entries are not all volumes of the same
/// family or when the first volume is missing.
pub fn family_from_entries(entries: &[PathBuf]) -> Option<SplitFamily> {
    family_from_entries_any(entries).filter(|f| !f.missing_first())
}

type FamilyKey = (PathBuf, String, SplitKind, SplitStyle, bool);

fn file_key_in_dir(dir_key: &Path, file_name: &str) -> PathBuf {
    #[cfg(windows)]
    {
        dir_key.join(file_name.to_lowercase())
    }
    #[cfg(not(windows))]
    {
        dir_key.join(file_name)
    }
}

fn dir_mtime_ns(dir: &Path) -> Option<u128> {
    fs::metadata(dir)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
}

/// Pre-indexed directory cache for split / multi-volume archive families and
/// file sizes. Built once per unique directory per batch and shared across
/// enqueue, detection, and extraction so every directory is read at most once.
#[derive(Clone, Debug, Default)]
pub struct SplitIndex {
    scanned_dirs: HashSet<PathBuf>,
    dir_stamps: HashMap<PathBuf, Option<u128>>,
    dir_read_count: usize,
    families: HashMap<FamilyKey, Arc<SplitFamily>>,
    file_sizes: HashMap<PathBuf, u64>,
}

impl SplitIndex {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.scanned_dirs.is_empty()
    }

    pub fn dir_read_count(&self) -> usize {
        self.dir_read_count
    }

    pub fn is_dir_scanned(&self, dir: &Path) -> bool {
        let key = crate::util::normalize_path_key(dir);
        self.scanned_dirs.contains(&key)
    }

    /// True only when `dir` is cached and its filesystem modification timestamp
    /// matches the snapshot captured when indexed.
    pub fn is_dir_fresh(&self, dir: &Path) -> bool {
        let key = crate::util::normalize_path_key(dir);
        if !self.scanned_dirs.contains(&key) {
            return false;
        }
        let Some(cached_stamp) = self.dir_stamps.get(&key).copied().flatten() else {
            return false;
        };
        dir_mtime_ns(dir) == Some(cached_stamp)
    }

    /// Drop cached split families and file sizes for a single directory.
    pub fn invalidate_dir(&mut self, dir: &Path) {
        let key = crate::util::normalize_path_key(dir);
        self.scanned_dirs.remove(&key);
        self.dir_stamps.remove(&key);
        self.families.retain(|k, _| k.0 != key);
        self.file_sizes
            .retain(|k, _| k.parent() != Some(key.as_path()));
    }

    /// Copy one directory's cached snapshot from `other` into `self` if it is
    /// still fresh on disk. Returns `true` when reused (zero `read_dir` calls).
    pub fn copy_dir_from(&mut self, other: &SplitIndex, dir: &Path) -> bool {
        if !other.is_dir_fresh(dir) {
            return false;
        }
        let key = crate::util::normalize_path_key(dir);
        self.invalidate_dir(dir);
        self.scanned_dirs.insert(key.clone());
        if let Some(stamp) = other.dir_stamps.get(&key) {
            self.dir_stamps.insert(key.clone(), *stamp);
        }
        for (fk, fam) in &other.families {
            if fk.0 == key {
                self.families.insert(fk.clone(), Arc::clone(fam));
            }
        }
        for (pk, size) in &other.file_sizes {
            if pk.parent() == Some(key.as_path()) {
                self.file_sizes.insert(pk.clone(), *size);
            }
        }
        true
    }

    /// Merge cloned entries from `other` into `self`, replacing any prior data
    /// for directories present in `other`.
    pub fn merge_from(&mut self, other: &SplitIndex) {
        for dir_key in &other.scanned_dirs {
            self.scanned_dirs.insert(dir_key.clone());
            self.families.retain(|k, _| &k.0 != dir_key);
            self.file_sizes
                .retain(|k, _| k.parent() != Some(dir_key.as_path()));
            if let Some(stamp) = other.dir_stamps.get(dir_key) {
                self.dir_stamps.insert(dir_key.clone(), *stamp);
            }
        }
        for (k, v) in &other.families {
            self.families.insert(k.clone(), Arc::clone(v));
        }
        for (k, v) in &other.file_sizes {
            self.file_sizes.insert(k.clone(), *v);
        }
    }

    pub fn scanned_dir_count(&self) -> usize {
        self.scanned_dirs.len()
    }

    pub fn family_count(&self) -> usize {
        self.families.len()
    }

    /// Read `dir` once (if not already indexed) and record all split families
    /// and file sizes inside it.
    pub fn index_directory(&mut self, dir: &Path) {
        let _ = self.index_directory_cancellable(dir, &crate::cancel::CancelToken::new());
    }

    /// Read `dir` once with periodic cancellation checks. Returns `true` if
    /// cancelled before completion (leaving `dir` unindexed so no partial
    /// snapshot is ever cached).
    pub fn index_directory_cancellable(
        &mut self,
        dir: &Path,
        cancel: &crate::cancel::CancelToken,
    ) -> bool {
        if cancel.is_cancelled() {
            return true;
        }
        let dir_key = crate::util::normalize_path_key(dir);
        if self.scanned_dirs.contains(&dir_key) {
            return false;
        }
        let stamp = dir_mtime_ns(dir);
        let mut entries: Vec<(PathBuf, u64)> = Vec::new();
        if let Ok(rd) = fs::read_dir(dir) {
            self.dir_read_count = self.dir_read_count.saturating_add(1);
            for (idx, entry) in rd.flatten().enumerate() {
                if idx & 127 == 0 && cancel.is_cancelled() {
                    return true;
                }
                let path = entry.path();
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_dir() {
                    continue;
                }
                let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                entries.push((path, size));
            }
        }
        if cancel.is_cancelled() {
            return true;
        }
        self.ingest_directory_entries_with_stamp(dir, dir_key, stamp, &entries);
        false
    }

    /// Ingest already-scanned direct file entries of `dir` without re-reading
    /// the directory from disk.
    pub fn ingest_directory_entries(&mut self, dir: &Path, entries: &[(PathBuf, u64)]) {
        let dir_key = crate::util::normalize_path_key(dir);
        let stamp = dir_mtime_ns(dir);
        self.ingest_directory_entries_with_stamp(dir, dir_key, stamp, entries);
    }

    fn ingest_directory_entries_with_stamp(
        &mut self,
        dir: &Path,
        dir_key: PathBuf,
        stamp: Option<u128>,
        entries: &[(PathBuf, u64)],
    ) {
        if !self.scanned_dirs.insert(dir_key.clone()) {
            return;
        }
        self.dir_stamps.insert(dir_key.clone(), stamp);
        let mut continuations: HashMap<(String, SplitKind, SplitStyle, bool), (String, Vec<VolumeEntry>, HashSet<u32>)> =
            HashMap::new();
        let mut legacy_primaries: HashMap<(String, SplitKind, SplitStyle, bool), (String, VolumeEntry)> =
            HashMap::new();

        for (path, size) in entries {
            let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            self.file_sizes
                .insert(file_key_in_dir(&dir_key, file_name), *size);
            if let Some(candidate) = parse_volume_name(file_name) {
                let key = (
                    candidate.base.to_ascii_lowercase(),
                    candidate.kind,
                    candidate.style,
                    candidate.encrypted,
                );
                let entry = continuations.entry(key).or_insert_with(|| {
                    (candidate.base.clone(), Vec::new(), HashSet::new())
                });
                if entry.2.insert(candidate.index) {
                    entry.1.push(VolumeEntry {
                        index: candidate.index,
                        path: path.clone(),
                        size: *size,
                    });
                }
            } else if let Some((p_base, p_kind, p_style, p_enc)) = parse_legacy_primary(file_name) {
                let key = (p_base.to_ascii_lowercase(), p_kind, p_style, p_enc);
                legacy_primaries.entry(key).or_insert_with(|| {
                    (
                        p_base,
                        VolumeEntry {
                            index: 1,
                            path: path.clone(),
                            size: *size,
                        },
                    )
                });
            }
        }

        for ((base_lower, kind, style, encrypted), (mut base, mut volumes, mut seen)) in
            continuations
        {
            if matches!(style, SplitStyle::LegacyRar | SplitStyle::LegacyZip) {
                let key = (base_lower.clone(), kind, style, encrypted);
                if let Some((p_base, primary)) = legacy_primaries.remove(&key) {
                    if seen.insert(1) {
                        base = p_base;
                        volumes.push(primary);
                    }
                }
            }
            volumes.sort_by_key(|v| v.index);
            let total_bytes = volumes.iter().map(|v| v.size).sum();
            let fam_key = (dir_key.clone(), base_lower, kind, style, encrypted);
            self.families.insert(
                fam_key,
                Arc::new(SplitFamily {
                    kind,
                    style,
                    base,
                    encrypted,
                    volumes,
                    total_bytes,
                    dir: dir.to_path_buf(),
                }),
            );
        }
    }

    /// Index every unique parent directory appearing in `files` once.
    pub fn build_for_files(files: &[PathBuf]) -> Self {
        let mut index = Self::new();
        let mut seen_raw: HashSet<PathBuf> = HashSet::new();
        for file in files {
            let parent = match file.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            if seen_raw.insert(parent.to_path_buf()) {
                index.index_directory(parent);
            }
        }
        index
    }

    /// Merge another index into `self` (used when merging streamed scan chunks).
    pub fn merge(&mut self, other: SplitIndex) {
        self.scanned_dirs.extend(other.scanned_dirs);
        self.dir_stamps.extend(other.dir_stamps);
        self.dir_read_count = self.dir_read_count.saturating_add(other.dir_read_count);
        self.families.extend(other.families);
        self.file_sizes.extend(other.file_sizes);
    }

    /// Look up the cached size of `path` recorded during indexing.
    pub fn file_size(&self, path: &Path) -> Option<u64> {
        let file_name = path.file_name()?.to_str()?;
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir_key = crate::util::normalize_path_key(parent);
        self.file_sizes
            .get(&file_key_in_dir(&dir_key, file_name))
            .copied()
    }

    /// O(1) lookup using a pre-normalized directory key.
    pub fn lookup_with_dir_key(&self, path: &Path, dir_key: &Path) -> Option<Arc<SplitFamily>> {
        if !self.scanned_dirs.contains(dir_key) {
            return None;
        }
        let name = path.file_name()?.to_str()?;
        if let Some(parsed) = parse_volume_name(name) {
            let key = (
                dir_key.to_path_buf(),
                parsed.base.to_ascii_lowercase(),
                parsed.kind,
                parsed.style,
                parsed.encrypted,
            );
            return self.families.get(&key).cloned();
        }
        let (base, kind, style, encrypted) = parse_legacy_primary(name)?;
        let key = (
            dir_key.to_path_buf(),
            base.to_ascii_lowercase(),
            kind,
            style,
            encrypted,
        );
        self.families.get(&key).cloned()
    }

    /// O(1) lookup for a file whose parent directory has been indexed.
    pub fn lookup(&self, path: &Path) -> Option<Arc<SplitFamily>> {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir_key = crate::util::normalize_path_key(parent);
        self.lookup_with_dir_key(path, &dir_key)
    }

    /// Return the indexed family when the parent directory was already scanned;
    /// otherwise fall back to `discover(path)` so standalone single-volume drops
    /// still locate their siblings.
    pub fn lookup_or_discover(&self, path: &Path) -> Option<Arc<SplitFamily>> {
        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        let dir_key = crate::util::normalize_path_key(parent);
        if self.scanned_dirs.contains(&dir_key) {
            self.lookup_with_dir_key(path, &dir_key)
        } else {
            discover(path).map(Arc::new)
        }
    }
}

/// Group batch inputs: all volumes of one family collapse into a single task whose
/// path is the first volume (or, when the first volume is not part of the batch,
/// the lowest-numbered one so the engine can report the actionable skip reason).
pub fn group_inputs(files: &[PathBuf]) -> Vec<PathBuf> {
    struct FamilyInfo {
        first: Option<PathBuf>,
        lowest: (u32, PathBuf),
    }

    let mut dir_cache: HashMap<PathBuf, String> = HashMap::new();
    let mut parsed: Vec<Option<(String, u32)>> = Vec::with_capacity(files.len());
    let mut legacy_active_keys: HashSet<String> = HashSet::new();

    for file in files {
        if let Some((key, index, is_legacy)) = volume_family_key_cached(file, &mut dir_cache) {
            if is_legacy {
                legacy_active_keys.insert(key.clone());
            }
            parsed.push(Some((key, index)));
        } else {
            parsed.push(None);
        }
    }

    // Bind `<stem>.rar` / `<stem>.zip` primaries into any active legacy family present
    // in the same batch so `[foo.z01, foo.zip]` collapses into `[foo.zip]`.
    for (file, slot) in files.iter().zip(parsed.iter_mut()) {
        if slot.is_none() {
            if let Some(key) = legacy_primary_family_key_cached(file, &mut dir_cache) {
                if legacy_active_keys.contains(&key) {
                    *slot = Some((key, 1));
                }
            }
        }
    }

    let mut families: HashMap<String, FamilyInfo> = HashMap::new();
    for (file, parsed) in files.iter().zip(&parsed) {
        let Some((key, index)) = parsed else { continue };
        let info = families.entry(key.clone()).or_insert_with(|| FamilyInfo {
            first: None,
            lowest: (*index, file.clone()),
        });
        if *index == 1 {
            info.first = Some(file.clone());
        }
        if *index < info.lowest.0 {
            info.lowest = (*index, file.clone());
        }
    }

    let mut out: Vec<PathBuf> = Vec::new();
    let mut emitted: HashSet<String> = HashSet::new();
    for (file, parsed) in files.iter().zip(&parsed) {
        match parsed {
            None => out.push(file.clone()),
            Some((key, _)) => {
                if emitted.insert(key.clone()) {
                    let representative = families
                        .get(key)
                        .map(|info| info.first.clone().unwrap_or_else(|| info.lowest.1.clone()))
                        .unwrap_or_else(|| file.clone());
                    out.push(representative);
                }
            }
        }
    }
    out
}

fn cached_family_dir(file: &Path, cache: &mut HashMap<PathBuf, String>) -> String {
    let parent = match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Some(hit) = cache.get(parent) {
        return hit.clone();
    }
    let resolved = family_dir(file).display().to_string();
    cache.insert(parent.to_path_buf(), resolved.clone());
    resolved
}

fn volume_family_key_cached(
    file: &Path,
    dir_cache: &mut HashMap<PathBuf, String>,
) -> Option<(String, u32, bool)> {
    let name = file.file_name()?.to_str()?;
    let parsed = parse_volume_name(name)?;
    let is_legacy = matches!(parsed.style, SplitStyle::LegacyRar | SplitStyle::LegacyZip);
    Some((
        format!(
            "{}|{:?}|{:?}|{}|{}",
            parsed.base.to_ascii_lowercase(),
            parsed.kind,
            parsed.style,
            parsed.encrypted,
            cached_family_dir(file, dir_cache)
        ),
        parsed.index,
        is_legacy,
    ))
}

fn legacy_primary_family_key_cached(
    file: &Path,
    dir_cache: &mut HashMap<PathBuf, String>,
) -> Option<String> {
    let name = file.file_name()?.to_str()?;
    let (base, kind, style, encrypted) = parse_legacy_primary(name)?;
    Some(format!(
        "{}|{:?}|{:?}|{}|{}",
        base.to_ascii_lowercase(),
        kind,
        style,
        encrypted,
        cached_family_dir(file, dir_cache)
    ))
}

/// Directory that owns a volume, normalised so that `a.7z.001` in `/dirA` and in
/// `/dirB` never collapse into one task. `canonicalize` resolves `.`/`..` and
/// symlinks; nonexistent paths fall back to a lexical cleanup of the absolute
/// form so relative inputs still group correctly.
fn family_dir(file: &Path) -> PathBuf {
    let parent = match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::canonicalize(&parent).unwrap_or_else(|_| {
        let absolute = if parent.is_absolute() {
            parent.clone()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(&parent))
                .unwrap_or_else(|_| parent.clone())
        };
        lexical_normalize(&absolute)
    })
}

fn lexical_normalize(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let folds = matches!(out.components().next_back(), Some(Component::Normal(_)));
                if folds {
                    out.pop();
                } else {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Expected number of volumes of a split 7z archive, derived from its start header.
///
/// A 7z stream's logical length is 32 + NextHeaderOffset + NextHeaderSize; the
/// first volume is a fixed-size chunk of that stream, so the volume count is
/// ceil(logical / first_volume_size). This lets us tell "missing volume" apart
/// from "corrupt archive" without trusting 7-Zip's error text.
pub fn expected_7z_volumes(first: &Path) -> Option<u32> {
    use std::io::Read;
    const SIGNATURE: &[u8; 6] = b"\x37\x7a\xbc\xaf\x27\x1c";
    let first_size = fs::metadata(first).ok()?.len();
    if first_size == 0 {
        return None;
    }
    let mut head = [0u8; 32];
    let mut file = fs::File::open(first).ok()?;
    file.read_exact(&mut head).ok()?;
    if &head[..6] != SIGNATURE {
        return None;
    }
    let offset = u64::from_le_bytes(head[12..20].try_into().ok()?);
    let size = u64::from_le_bytes(head[20..28].try_into().ok()?);
    let logical = 32u64.checked_add(offset)?.checked_add(size)?;
    if logical == 0 {
        return None;
    }
    let expected = (logical + first_size - 1) / first_size;
    u32::try_from(expected).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-split-{tag}-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn parses_sevenzip_zip_and_rar_volume_names() {
        let v = parse_volume_name("3138.7z.001").unwrap();
        assert_eq!(v.base, "3138.7z");
        assert_eq!(v.kind, SplitKind::SevenZip);
        assert_eq!(v.index, 1);
        assert!(!v.encrypted);
        assert_eq!(v.plain_name(), "3138.7z.001");

        let v = parse_volume_name("a.zip.012").unwrap();
        assert_eq!(v.base, "a.zip");
        assert_eq!(v.kind, SplitKind::Zip);
        assert_eq!(v.index, 12);

        let v = parse_volume_name("x.part1.rar").unwrap();
        assert_eq!(v.base, "x.rar");
        assert_eq!(v.kind, SplitKind::Rar);
        assert_eq!(v.index, 1);
        assert_eq!(v.plain_name(), "x.part1.rar");

        let v = parse_volume_name("x.part007.rar").unwrap();
        assert_eq!(v.index, 7);

        let v = parse_volume_name("3138.7z.002.enc").unwrap();
        assert_eq!(v.base, "3138.7z");
        assert_eq!(v.index, 2);
        assert!(v.encrypted);
        assert_eq!(v.plain_name(), "3138.7z.002");

        // Extension case is preserved in the base but matched case-insensitively.
        let v = parse_volume_name("Demo.7Z.003").unwrap();
        assert_eq!(v.base, "Demo.7Z");
        assert_eq!(v.style, SplitStyle::Numbered);
        assert_eq!(v.index, 3);

        // Legacy WinZip continuations (.z01, .z02, .z01.enc).
        let v = parse_volume_name("archive.z01").unwrap();
        assert_eq!(v.base, "archive.zip");
        assert_eq!(v.kind, SplitKind::Zip);
        assert_eq!(v.style, SplitStyle::LegacyZip);
        assert_eq!(v.index, 2);
        assert!(!v.encrypted);

        let v = parse_volume_name("archive.Z012.enc").unwrap();
        assert_eq!(v.base, "archive.zip");
        assert_eq!(v.kind, SplitKind::Zip);
        assert_eq!(v.style, SplitStyle::LegacyZip);
        assert_eq!(v.index, 13);
        assert!(v.encrypted);

        // Legacy WinRAR continuations (.r00, .r01, .s00, .r00.enc).
        let v = parse_volume_name("bar.r00").unwrap();
        assert_eq!(v.base, "bar.rar");
        assert_eq!(v.kind, SplitKind::Rar);
        assert_eq!(v.style, SplitStyle::LegacyRar);
        assert_eq!(v.index, 2);

        let v = parse_volume_name("bar.R99").unwrap();
        assert_eq!(v.index, 101);

        let v = parse_volume_name("bar.s00").unwrap();
        assert_eq!(v.index, 102);

        let v = parse_volume_name("bar.r00.enc").unwrap();
        assert!(v.encrypted);
        assert_eq!(v.index, 2);
    }

    #[test]
    fn rejects_plain_and_malformed_names() {
        for name in [
            "a.7z",
            "a.zip",
            "a.rar",
            "a.7z.000",
            "a.7z.abc",
            "a.7z.001.tmp",
            "a.part1.zip",
            "a.z00",
            "a.z1",
            "a.q00",
            "random.txt",
            "",
            ".7z.001",
            ".z01",
            ".r00",
        ] {
            assert!(
                parse_volume_name(name).is_none(),
                "{name:?} must not parse as a split volume"
            );
        }
    }

    #[test]
    fn legacy_zip_and_rar_discover_and_group() {
        let dir = temp_dir("legacy");
        // Standalone .zip / .rar without continuations must NOT be treated as split.
        let solo_zip = dir.join("solo.zip");
        let solo_rar = dir.join("solo.rar");
        fs::write(&solo_zip, b"z").unwrap();
        fs::write(&solo_rar, b"r").unwrap();
        assert!(discover(&solo_zip).is_none());
        assert!(discover(&solo_rar).is_none());

        // Legacy ZIP family: foo.zip + foo.z01 + foo.z02.
        let foo_zip = dir.join("foo.zip");
        let foo_z01 = dir.join("foo.z01");
        let foo_z02 = dir.join("foo.z02");
        fs::write(&foo_zip, b"cd").unwrap();
        fs::write(&foo_z01, b"p1").unwrap();
        fs::write(&foo_z02, b"p2").unwrap();

        let from_primary = discover(&foo_zip).unwrap();
        assert_eq!(from_primary.style, SplitStyle::LegacyZip);
        assert_eq!(from_primary.kind, SplitKind::Zip);
        assert_eq!(from_primary.volume_count(), 3);
        assert!(!from_primary.missing_first());
        assert_eq!(from_primary.first().unwrap().path, foo_zip);
        assert_eq!(from_primary.missing_continuation_hint(), None);

        let from_cont = discover(&foo_z02).unwrap();
        assert_eq!(from_cont.volume_count(), 3);
        assert_eq!(from_cont.first().unwrap().path, foo_zip);

        // Legacy RAR family with mixed case: Demo.RAR + demo.r00 + demo.r01.
        let demo_rar = dir.join("Demo.RAR");
        let demo_r00 = dir.join("demo.r00");
        let demo_r01 = dir.join("demo.r01");
        fs::write(&demo_rar, b"r0").unwrap();
        fs::write(&demo_r00, b"r1").unwrap();
        fs::write(&demo_r01, b"r2").unwrap();

        let rar_fam = discover(&demo_r00).unwrap();
        assert_eq!(rar_fam.style, SplitStyle::LegacyRar);
        assert_eq!(rar_fam.kind, SplitKind::Rar);
        assert_eq!(rar_fam.volume_count(), 3);
        assert_eq!(rar_fam.first().unwrap().path, demo_rar);

        // Missing continuation gap check (.z01 removed).
        fs::remove_file(&foo_z01).unwrap();
        let gapped = discover(&foo_zip).unwrap();
        assert_eq!(gapped.missing_continuation_hint().as_deref(), Some("foo.z01"));

        // Missing primary check.
        fs::remove_file(&demo_rar).unwrap();
        let missing_primary = discover(&demo_r00).unwrap();
        assert!(missing_primary.missing_first());
        assert_eq!(missing_primary.expected_first_name(), "demo.rar");

        // Batch grouping collapses continuations to primary and leaves solos alone.
        let grouped = group_inputs(&[
            dir.join("foo.z02"),
            solo_zip.clone(),
            foo_zip.clone(),
            dir.join("foo.z01"),
            solo_rar.clone(),
        ]);
        assert_eq!(grouped, vec![foo_zip.clone(), solo_zip, solo_rar]);

        let grouped_rar = group_inputs(&[
            dir.join("demo.r01"),
            dir.join("Demo.RAR"),
            dir.join("demo.r00"),
        ]);
        assert_eq!(grouped_rar, vec![dir.join("Demo.RAR")]);

        // Nested cascade helper: family_from_entries with legacy zip.
        fs::write(&foo_z01, b"p1").unwrap();
        let nested = family_from_entries(&[foo_z02, foo_zip, foo_z01]).unwrap();
        assert_eq!(nested.volume_count(), 3);
        assert_eq!(nested.style, SplitStyle::LegacyZip);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn discover_collects_siblings_and_ignores_other_families() {
        let dir = temp_dir("discover");
        for name in [
            "3138.7z.001",
            "3138.7z.002",
            "3138.7z.003",
            "3138.7z.004.enc",
            "other.7z.001",
            "3138.7z.001.bak",
        ] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let family = discover(&dir.join("3138.7z.001")).unwrap();
        assert_eq!(family.kind, SplitKind::SevenZip);
        assert_eq!(family.base, "3138.7z");
        assert_eq!(family.volume_count(), 3);
        assert_eq!(family.first().unwrap().index, 1);
        assert!(!family.encrypted);
        assert_eq!(family.stem(), "3138");
        assert!(family.describe().contains("3 卷"));

        let encrypted = discover(&dir.join("3138.7z.004.enc")).unwrap();
        assert_eq!(encrypted.volume_count(), 1);
        assert!(encrypted.encrypted);
        assert!(encrypted.missing_first());
        assert_eq!(encrypted.expected_first_name(), "3138.7z.001.enc");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn group_inputs_merges_families_and_keeps_first_volume_order() {
        let files = vec![
            PathBuf::from("/in/b.7z.002"),
            PathBuf::from("/in/a.7z.001"),
            PathBuf::from("/in/a.7z.002"),
            PathBuf::from("/in/plain.zip"),
            PathBuf::from("/in/b.7z.001"),
            PathBuf::from("/in/a.7z.001"),
        ];
        let grouped = group_inputs(&files);
        assert_eq!(
            grouped,
            vec![
                PathBuf::from("/in/b.7z.001"),
                PathBuf::from("/in/a.7z.001"),
                PathBuf::from("/in/plain.zip"),
            ]
        );
    }

    /// Same-named families in different folders are different archives; the key
    /// must include the normalised parent, not only the file name.
    #[test]
    fn group_inputs_keeps_same_named_families_in_different_dirs_apart() {
        let files = vec![
            PathBuf::from("/dirA/a.7z.001"),
            PathBuf::from("/dirB/a.7z.001"),
            PathBuf::from("/dirA/a.7z.002"),
            PathBuf::from("/dirB/a.7z.002"),
        ];
        let grouped = group_inputs(&files);
        assert_eq!(
            grouped,
            vec![
                PathBuf::from("/dirA/a.7z.001"),
                PathBuf::from("/dirB/a.7z.001"),
            ]
        );
    }

    /// Relative spellings of one folder (`./relA`, `relA`, `relA/.`) must still
    /// collapse into a single family even when the folder does not exist yet.
    #[test]
    fn group_inputs_merges_equivalent_relative_parent_dirs() {
        let files = vec![
            PathBuf::from("./relA/a.7z.002"),
            PathBuf::from("relA/a.7z.001"),
            PathBuf::from("relA/./a.7z.003"),
        ];
        let grouped = group_inputs(&files);
        assert_eq!(grouped, vec![PathBuf::from("relA/a.7z.001")]);
    }

    #[test]
    fn group_inputs_keeps_later_volume_representative_when_first_missing() {
        let files = vec![PathBuf::from("/in/x.7z.003"), PathBuf::from("/in/x.7z.002")];
        let grouped = group_inputs(&files);
        assert_eq!(grouped, vec![PathBuf::from("/in/x.7z.002")]);
    }

    #[test]
    fn family_from_entries_requires_same_family_and_first_volume() {
        let dir = temp_dir("entries");
        for name in ["p.7z.001", "p.7z.002"] {
            fs::write(dir.join(name), b"x").unwrap();
        }
        let entries = vec![dir.join("p.7z.002"), dir.join("p.7z.001")];
        let family = family_from_entries(&entries).unwrap();
        assert_eq!(family.volume_count(), 2);
        assert_eq!(family.first().unwrap().index, 1);

        assert!(family_from_entries(&[dir.join("p.7z.002")]).is_none());
        assert!(family_from_entries(&[dir.join("p.7z.001"), dir.join("q.7z.002")]).is_none());
        assert!(family_from_entries(&[dir.join("p.7z.001"), dir.join("notes.txt")]).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn expected_7z_volumes_uses_start_header() {
        let dir = temp_dir("expected");
        let first = dir.join("a.7z.001");
        // 100-byte first volume; logical stream = 32 + 100 + 50 = 182 -> 2 volumes.
        let mut head = Vec::new();
        head.extend_from_slice(b"\x37\x7a\xbc\xaf\x27\x1c");
        head.extend_from_slice(&[0u8; 6]); // version + crc
        head.extend_from_slice(&100u64.to_le_bytes()); // next header offset
        head.extend_from_slice(&50u64.to_le_bytes()); // next header size
        head.extend_from_slice(&[0u8; 4]); // crc
        head.resize(100, 0);
        fs::write(&first, &head).unwrap();
        assert_eq!(expected_7z_volumes(&first), Some(2));

        // Not a 7z stream.
        fs::write(&first, b"not-a-7z").unwrap();
        assert_eq!(expected_7z_volumes(&first), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn split_index_indexes_once_and_preserves_standalone_and_encryption_isolation() {
        let dir = temp_dir("index-1024");
        let mut all_paths = Vec::with_capacity(1024);
        for i in 0..1000 {
            let p = dir.join(format!("item_{i:04}.zip"));
            fs::write(&p, b"zip!").unwrap();
            all_paths.push(p);
        }
        // Plain split 7z family (2 volumes)
        let s1 = dir.join("bundle.7z.001");
        let s2 = dir.join("bundle.7z.002");
        fs::write(&s1, b"1111").unwrap();
        fs::write(&s2, b"2222").unwrap();
        all_paths.push(s1.clone());
        all_paths.push(s2.clone());
        // Encrypted split 7z family with same base name
        let e1 = dir.join("bundle.7z.001.enc");
        let e2 = dir.join("bundle.7z.002.enc");
        fs::write(&e1, b"eeee1").unwrap();
        fs::write(&e2, b"eeee2").unwrap();
        all_paths.push(e1.clone());
        all_paths.push(e2.clone());
        // Legacy WinZip family
        let lz = dir.join("old.zip");
        let l1 = dir.join("old.z01");
        fs::write(&lz, b"pk00").unwrap();
        fs::write(&l1, b"pk01").unwrap();
        all_paths.push(lz.clone());
        all_paths.push(l1.clone());

        let index = SplitIndex::build_for_files(&all_paths);
        assert_eq!(index.scanned_dir_count(), 1);
        assert!(index.is_dir_scanned(&dir));
        assert_eq!(index.family_count(), 3);
        assert_eq!(index.file_size(&all_paths[0]), Some(4));

        // Plain vs encrypted stay separate.
        let plain_fam = index.lookup(&s2).unwrap();
        assert!(!plain_fam.encrypted);
        assert_eq!(plain_fam.volume_count(), 2);
        assert_eq!(plain_fam.total_bytes, 8);
        assert_eq!(plain_fam.first().unwrap().path, s1);

        let enc_fam = index.lookup(&e2).unwrap();
        assert!(enc_fam.encrypted);
        assert_eq!(enc_fam.volume_count(), 2);
        assert_eq!(enc_fam.total_bytes, 10);

        let legacy_fam = index.lookup(&l1).unwrap();
        assert_eq!(legacy_fam.style, SplitStyle::LegacyZip);
        assert_eq!(legacy_fam.first().unwrap().path, lz);

        // Non-split file returns None without re-reading disk.
        assert!(index.lookup(&all_paths[0]).is_none());

        // Standalone lookup against an empty index still discovers siblings on disk.
        let empty = SplitIndex::new();
        let solo_found = empty.lookup_or_discover(&l1).unwrap();
        assert_eq!(solo_found.volume_count(), 2);
        assert_eq!(solo_found.first().unwrap().path, lz);
        let solo_7z = empty.lookup_or_discover(&s2).unwrap();
        assert_eq!(solo_7z.volume_count(), 2);
        assert_eq!(solo_7z.first().unwrap().path, s1);

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn to_group_info_reports_missing_hints_and_scopes_family_id_by_dir() {
        let dir_a = temp_dir("grp-a");
        let dir_b = temp_dir("grp-b");
        for (dir, names) in [
            (&dir_a, vec!["pack.7z.001", "pack.7z.003"]),
            (&dir_b, vec!["pack.7z.002"]),
        ] {
            for name in names {
                fs::write(dir.join(name), b"12345").unwrap();
            }
        }
        let fam_a = discover(&dir_a.join("pack.7z.001")).unwrap();
        let fam_b = discover(&dir_b.join("pack.7z.002")).unwrap();
        assert_ne!(fam_a.family_id(), fam_b.family_id());

        let info_a = fam_a.to_group_info();
        assert_eq!(info_a.volumes.len(), 2);
        assert_eq!(info_a.total_bytes, 10);
        assert!(!info_a.missing_first);
        assert!(
            info_a
                .missing_hint
                .as_deref()
                .is_some_and(|h| h.contains("pack.7z.002")),
            "unexpected hint: {:?}",
            info_a.missing_hint
        );

        let info_b = fam_b.to_group_info();
        assert_eq!(info_b.volumes.len(), 1);
        assert!(info_b.missing_first);
        assert!(
            info_b
                .missing_hint
                .as_deref()
                .is_some_and(|h| h.contains("pack.7z.001")),
            "unexpected hint: {:?}",
            info_b.missing_hint
        );

        let _ = fs::remove_dir_all(&dir_a);
        let _ = fs::remove_dir_all(&dir_b);
    }
}
