//! Small filesystem / naming helpers shared across the engine.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{io_ctx, Result};

/// Bytes sampled from head and tail of a file to build its fingerprint.
pub const SAMPLE_CHUNK: u64 = 8 * 1024 * 1024;

/// Read up to `buf.len()` bytes at absolute offset; returns bytes actually read.
pub fn read_at(f: &mut File, off: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    f.seek(SeekFrom::Start(off))?;
    let mut n = 0usize;
    while n < buf.len() {
        let r = f.read(&mut buf[n..])?;
        if r == 0 {
            break;
        }
        n += r;
    }
    Ok(n)
}

/// Size + head/tail sample hashed with SHA-256. Cheap and stable across renames.
pub fn fingerprint(path: &Path) -> Result<String> {
    let meta = fs::metadata(path).map_err(|e| crate::error::UpError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    let size = meta.len();
    let mut hasher = Sha256::new();
    hasher.update(size.to_le_bytes());
    hasher.update(
        path.file_name()
            .map(|n| n.to_string_lossy().to_lowercase())
            .unwrap_or_default()
            .as_bytes(),
    );
    let mut f = File::open(path).map_err(|e| crate::error::UpError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;

    let head_len = SAMPLE_CHUNK.min(size) as usize;
    if head_len > 0 {
        let mut buf = vec![0u8; head_len];
        let n = read_at(&mut f, 0, &mut buf)?;
        hasher.update(&buf[..n]);
    }
    if size > SAMPLE_CHUNK.saturating_mul(2) {
        let tail_len = SAMPLE_CHUNK as usize;
        let mut buf = vec![0u8; tail_len];
        let n = read_at(&mut f, size - tail_len as u64, &mut buf)?;
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Verified identity snapshot obtained from a single open file handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    pub size: u64,
    pub sha256: String,
    pub mtime_ms: Option<u64>,
    pub volume_id: Option<u64>,
    pub file_id: Option<u64>,
}

/// Result of attempting to delete a task-owned intermediate file strictly via
/// identity and content verification (never falling back to recursive removal).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeleteVerifiedOutcome {
    Deleted,
    Missing,
    UnverifiableIdentity,
    NotRegularFile,
    IdentityChanged,
    ContentChanged,
    Failed(String),
}

#[cfg(windows)]
mod win_file_id {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;

    pub const GENERIC_READ: u32 = 0x8000_0000;
    pub const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
    pub const DELETE: u32 = 0x0001_0000;
    pub const FILE_SHARE_READ: u32 = 0x0000_0001;
    pub const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    pub const FILE_SHARE_DELETE: u32 = 0x0000_0004;
    pub const OPEN_EXISTING: u32 = 3;
    pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x0000_0010;
    pub const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    pub const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    pub const FILE_DISPOSITION_INFO_CLASS: i32 = 4;
    pub const INVALID_HANDLE_VALUE: isize = -1;

    #[repr(C)]
    pub struct FileTime {
        pub dw_low_date_time: u32,
        pub dw_high_date_time: u32,
    }

    #[repr(C)]
    pub struct ByHandleFileInformation {
        pub dw_file_attributes: u32,
        pub ft_creation_time: FileTime,
        pub ft_last_access_time: FileTime,
        pub ft_last_write_time: FileTime,
        pub dw_volume_serial_number: u32,
        pub n_file_size_high: u32,
        pub n_file_size_low: u32,
        pub n_number_of_links: u32,
        pub n_file_index_high: u32,
        pub n_file_index_low: u32,
    }

    #[repr(C)]
    pub struct FileDispositionInfo {
        pub delete_file: u8,
    }

    #[link(name = "kernel32")]
    extern "system" {
        pub fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;
        pub fn GetFileInformationByHandle(
            h_file: isize,
            lp_file_information: *mut ByHandleFileInformation,
        ) -> i32;
        pub fn SetFileInformationByHandle(
            h_file: isize,
            file_information_class: i32,
            lp_file_information: *const c_void,
            dw_buffer_size: u32,
        ) -> i32;
    }

    pub fn api_file_path(path: &Path) -> Vec<u16> {
        const BS: u16 = b'\\' as u16;
        let mut units: Vec<u16> = path
            .as_os_str()
            .encode_wide()
            .map(|c| if c == b'/' as u16 { BS } else { c })
            .collect();
        let verbatim = units.len() >= 4 && units[..4] == [BS, BS, b'?' as u16, BS];
        if !verbatim && units.len() >= 248 {
            if units.len() >= 2 && units[0] == BS && units[1] == BS {
                let mut prefixed = vec![
                    BS,
                    BS,
                    b'?' as u16,
                    BS,
                    b'U' as u16,
                    b'N' as u16,
                    b'C' as u16,
                    BS,
                ];
                prefixed.extend_from_slice(&units[2..]);
                units = prefixed;
            } else if units.len() >= 2 && units[1] == b':' as u16 {
                let mut prefixed = vec![BS, BS, b'?' as u16, BS];
                prefixed.extend_from_slice(&units);
                units = prefixed;
            }
        }
        units.push(0);
        units
    }

    pub fn filetime_to_unix_ms(ft: &FileTime) -> Option<u64> {
        let ticks = ((ft.dw_high_date_time as u64) << 32) | (ft.dw_low_date_time as u64);
        const EPOCH_DIFF_100NS: u64 = 116_444_736_000_000_000;
        let since_unix = ticks.checked_sub(EPOCH_DIFF_100NS)?;
        let ms = since_unix / 10_000;
        // Match layout::MIN_RELIABLE_MTIME_MS (1980-01-01T00:00:00Z).
        (ms >= 315_532_800_000).then_some(ms)
    }

    pub fn query_handle_info(handle: isize) -> std::io::Result<ByHandleFileInformation> {
        let mut info = std::mem::MaybeUninit::<ByHandleFileInformation>::zeroed();
        let ok = unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { info.assume_init() })
    }

    pub fn extract_ids(info: &ByHandleFileInformation) -> (Option<u64>, Option<u64>) {
        let fid = ((info.n_file_index_high as u64) << 32) | (info.n_file_index_low as u64);
        if fid == 0 {
            return (None, None);
        }
        let vol = info.dw_volume_serial_number as u64;
        (Some(vol), Some(fid))
    }
}

fn hash_open_file_exact(path: &Path, f: &mut File, expected_size: u64) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > expected_size {
            return Err(crate::error::UpError::Other(format!(
                "读取期间文件大小发生变化：{}",
                path.display()
            )));
        }
        hasher.update(&buf[..n]);
    }
    if total != expected_size {
        return Err(crate::error::UpError::Other(format!(
            "读取期间文件大小发生变化：{}",
            path.display()
        )));
    }
    Ok(hex::encode(hasher.finalize()))
}

fn open_regular_read_nofollow(path: &Path) -> Result<File> {
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
        let wide = win_file_id::api_file_path(path);
        let raw = unsafe {
            win_file_id::CreateFileW(
                wide.as_ptr(),
                win_file_id::GENERIC_READ | win_file_id::FILE_READ_ATTRIBUTES,
                win_file_id::FILE_SHARE_READ
                    | win_file_id::FILE_SHARE_WRITE
                    | win_file_id::FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                win_file_id::OPEN_EXISTING,
                win_file_id::FILE_FLAG_OPEN_REPARSE_POINT,
                0,
            )
        };
        if raw == win_file_id::INVALID_HANDLE_VALUE {
            return Err(crate::error::UpError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        let f = unsafe { File::from_raw_handle(raw as RawHandle) };
        let handle = f.as_raw_handle() as isize;
        let info = win_file_id::query_handle_info(handle).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if info.dw_file_attributes
            & (win_file_id::FILE_ATTRIBUTE_DIRECTORY | win_file_id::FILE_ATTRIBUTE_REPARSE_POINT)
            != 0
        {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        Ok(f)
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| crate::error::UpError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
        let meta = f.metadata().map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if !meta.is_file() {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        Ok(f)
    }
    #[cfg(not(any(windows, unix)))]
    {
        let meta = fs::symlink_metadata(path).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        File::open(path).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })
    }
}

fn identity_from_open_file(path: &Path, f: &File, expected_size: u64, sha256: String) -> Result<FileIdentity> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        let handle = f.as_raw_handle() as isize;
        let info = win_file_id::query_handle_info(handle).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if info.dw_file_attributes
            & (win_file_id::FILE_ATTRIBUTE_DIRECTORY | win_file_id::FILE_ATTRIBUTE_REPARSE_POINT)
            != 0
        {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        let size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
        if size != expected_size {
            return Err(crate::error::UpError::Other(format!(
                "提交期间文件大小发生变化：{}",
                path.display()
            )));
        }
        let mtime_ms = win_file_id::filetime_to_unix_ms(&info.ft_last_write_time);
        let (volume_id, file_id) = win_file_id::extract_ids(&info);
        Ok(FileIdentity {
            size,
            sha256,
            mtime_ms,
            volume_id,
            file_id,
        })
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = f.metadata().map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if !meta.is_file() {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        let size = meta.len();
        if size != expected_size {
            return Err(crate::error::UpError::Other(format!(
                "提交期间文件大小发生变化：{}",
                path.display()
            )));
        }
        Ok(FileIdentity {
            size,
            sha256,
            mtime_ms: crate::layout::file_mtime_ms(&meta),
            volume_id: Some(meta.dev()),
            file_id: Some(meta.ino()),
        })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let meta = f.metadata().map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if !meta.is_file() {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        let size = meta.len();
        if size != expected_size {
            return Err(crate::error::UpError::Other(format!(
                "提交期间文件大小发生变化：{}",
                path.display()
            )));
        }
        Ok(FileIdentity {
            size,
            sha256,
            mtime_ms: crate::layout::file_mtime_ms(&meta),
            volume_id: None,
            file_id: None,
        })
    }
}

/// Copy a regular file to `dst`. When `capture` is true, creates a brand-new
/// destination file (`create_new`), streams bytes while computing SHA-256,
/// syncs the file handle, and captures OS object identity from that exact
/// destination handle before closing it (never re-opening by path).
pub fn copy_file_with_identity(
    src: &Path,
    dst: &Path,
    capture: bool,
) -> Result<(u64, Option<FileIdentity>)> {
    if !capture {
        let mut in_f = File::open(src).map_err(|e| crate::error::UpError::Io {
            path: src.to_path_buf(),
            source: e,
        })?;
        let mut out_f = File::create(dst).map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
        let n = std::io::copy(&mut in_f, &mut out_f).map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
        out_f.flush().ok();
        return Ok((n, None));
    }

    let mut in_f = open_regular_read_nofollow(src)?;
    let mut out_f = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(dst)
        .map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
    let copy_res = (|| -> Result<FileIdentity> {
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = in_f.read(&mut buf).map_err(|e| crate::error::UpError::Io {
                path: src.to_path_buf(),
                source: e,
            })?;
            if n == 0 {
                break;
            }
            out_f
                .write_all(&buf[..n])
                .map_err(|e| crate::error::UpError::Io {
                    path: dst.to_path_buf(),
                    source: e,
                })?;
            hasher.update(&buf[..n]);
            total = total.saturating_add(n as u64);
        }
        out_f.flush().map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
        out_f.sync_all().map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
        let sha256 = hex::encode(hasher.finalize());
        identity_from_open_file(dst, &out_f, total, sha256)
    })();
    match copy_res {
        Ok(id) => {
            let n = id.size;
            Ok((n, Some(id)))
        }
        Err(err) => {
            drop(out_f);
            let _ = fs::remove_file(dst);
            Err(err)
        }
    }
}

/// Move a regular file from private staging `src` to `dst`. When `capture` is
/// true, captures OS object identity on `src` before same-volume rename (which
/// atomically preserves object identity), or binds the newly created `dst`
/// handle on cross-device copy fallback. Never re-opens `dst` by path.
pub fn move_file_with_identity(
    src: &Path,
    dst: &Path,
    capture: bool,
) -> Result<Option<FileIdentity>> {
    if !capture {
        move_path(src, dst)?;
        return Ok(None);
    }
    let src_id = inspect_file_identity(src)?;
    match fs::rename(src, dst) {
        Ok(()) => Ok(Some(src_id)),
        Err(_) => {
            let (_, dst_id) = copy_file_with_identity(src, dst, true)?;
            remove_path(src)?;
            Ok(dst_id)
        }
    }
}

/// Open `path` without following symlinks/reparse points and capture its OS
/// object identity, byte size, plausible mtime (ms), and streaming SHA-256 from
/// the **same** open file handle.
pub fn inspect_file_identity(path: &Path) -> Result<FileIdentity> {
    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
        let wide = win_file_id::api_file_path(path);
        let raw = unsafe {
            win_file_id::CreateFileW(
                wide.as_ptr(),
                win_file_id::GENERIC_READ | win_file_id::FILE_READ_ATTRIBUTES,
                win_file_id::FILE_SHARE_READ
                    | win_file_id::FILE_SHARE_WRITE
                    | win_file_id::FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                win_file_id::OPEN_EXISTING,
                win_file_id::FILE_FLAG_OPEN_REPARSE_POINT,
                0,
            )
        };
        if raw == win_file_id::INVALID_HANDLE_VALUE {
            return Err(crate::error::UpError::Io {
                path: path.to_path_buf(),
                source: std::io::Error::last_os_error(),
            });
        }
        let mut f = unsafe { File::from_raw_handle(raw as RawHandle) };
        let handle = f.as_raw_handle() as isize;
        let info = win_file_id::query_handle_info(handle).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if info.dw_file_attributes
            & (win_file_id::FILE_ATTRIBUTE_DIRECTORY | win_file_id::FILE_ATTRIBUTE_REPARSE_POINT)
            != 0
        {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        let size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
        let mtime_ms = win_file_id::filetime_to_unix_ms(&info.ft_last_write_time);
        let (volume_id, file_id) = win_file_id::extract_ids(&info);
        let sha256 = hash_open_file_exact(path, &mut f, size)?;
        Ok(FileIdentity {
            size,
            sha256,
            mtime_ms,
            volume_id,
            file_id,
        })
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| crate::error::UpError::Io {
                path: path.to_path_buf(),
                source: e,
            })?;
        let meta = f.metadata().map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if !meta.is_file() {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        let size = meta.len();
        let mtime_ms = crate::layout::file_mtime_ms(&meta);
        let volume_id = Some(meta.dev());
        let file_id = Some(meta.ino());
        let sha256 = hash_open_file_exact(path, &mut f, size)?;
        Ok(FileIdentity {
            size,
            sha256,
            mtime_ms,
            volume_id,
            file_id,
        })
    }
    #[cfg(not(any(windows, unix)))]
    {
        let meta = fs::symlink_metadata(path).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(crate::error::UpError::Other(format!(
                "路径不是普通文件（拒绝处理目录或链接）：{}",
                path.display()
            )));
        }
        let size = meta.len();
        let mtime_ms = crate::layout::file_mtime_ms(&meta);
        let mut f = File::open(path).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
        let sha256 = hash_open_file_exact(path, &mut f, size)?;
        Ok(FileIdentity {
            size,
            sha256,
            mtime_ms,
            volume_id: None,
            file_id: None,
        })
    }
}

/// Verify `path` is a regular file (never following symlinks) and compute its
/// byte size, full streaming SHA-256 hex digest, and plausible mtime (ms).
pub fn file_identity_sha256(path: &Path) -> Result<(u64, String, Option<u64>)> {
    let id = inspect_file_identity(path)?;
    Ok((id.size, id.sha256, id.mtime_ms))
}

/// Delete a regular file ONLY when its OS object identity, size, and SHA-256
/// digest all match the expected values captured when this task created it.
/// On Windows, verification and deletion occur on the exact same open handle
/// via `SetFileInformationByHandle(FileDispositionInfo)`. Never falls back to
/// recursive directory deletion.
pub fn delete_verified_file(
    path: &Path,
    expected_size: u64,
    expected_sha256: &str,
    expected_volume_id: Option<u64>,
    expected_file_id: Option<u64>,
) -> DeleteVerifiedOutcome {
    let (Some(exp_vol), Some(exp_fid)) = (expected_volume_id, expected_file_id) else {
        return DeleteVerifiedOutcome::UnverifiableIdentity;
    };

    #[cfg(windows)]
    {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
        let wide = win_file_id::api_file_path(path);
        let raw = unsafe {
            win_file_id::CreateFileW(
                wide.as_ptr(),
                win_file_id::DELETE
                    | win_file_id::GENERIC_READ
                    | win_file_id::FILE_READ_ATTRIBUTES,
                win_file_id::FILE_SHARE_READ
                    | win_file_id::FILE_SHARE_WRITE
                    | win_file_id::FILE_SHARE_DELETE,
                std::ptr::null_mut(),
                win_file_id::OPEN_EXISTING,
                win_file_id::FILE_FLAG_OPEN_REPARSE_POINT,
                0,
            )
        };
        if raw == win_file_id::INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            return match err.kind() {
                std::io::ErrorKind::NotFound => DeleteVerifiedOutcome::Missing,
                _ => DeleteVerifiedOutcome::Failed(err.to_string()),
            };
        }
        let mut f = unsafe { File::from_raw_handle(raw as RawHandle) };
        let handle = f.as_raw_handle() as isize;
        let info = match win_file_id::query_handle_info(handle) {
            Ok(info) => info,
            Err(err) => return DeleteVerifiedOutcome::Failed(err.to_string()),
        };
        if info.dw_file_attributes
            & (win_file_id::FILE_ATTRIBUTE_DIRECTORY | win_file_id::FILE_ATTRIBUTE_REPARSE_POINT)
            != 0
        {
            return DeleteVerifiedOutcome::NotRegularFile;
        }
        let (cur_vol, cur_fid) = win_file_id::extract_ids(&info);
        let (Some(cur_vol), Some(cur_fid)) = (cur_vol, cur_fid) else {
            return DeleteVerifiedOutcome::UnverifiableIdentity;
        };
        if cur_vol != exp_vol || cur_fid != exp_fid {
            return DeleteVerifiedOutcome::IdentityChanged;
        }
        let cur_size = ((info.n_file_size_high as u64) << 32) | (info.n_file_size_low as u64);
        if cur_size != expected_size {
            return DeleteVerifiedOutcome::ContentChanged;
        }
        let sha256 = match hash_open_file_exact(path, &mut f, expected_size) {
            Ok(s) => s,
            Err(_) => return DeleteVerifiedOutcome::ContentChanged,
        };
        if !sha256.eq_ignore_ascii_case(expected_sha256) {
            return DeleteVerifiedOutcome::ContentChanged;
        }
        let disp = win_file_id::FileDispositionInfo { delete_file: 1 };
        let ok = unsafe {
            win_file_id::SetFileInformationByHandle(
                handle,
                win_file_id::FILE_DISPOSITION_INFO_CLASS,
                (&disp as *const win_file_id::FileDispositionInfo).cast(),
                std::mem::size_of::<win_file_id::FileDispositionInfo>() as u32,
            )
        };
        if ok == 0 {
            let err = std::io::Error::last_os_error();
            return DeleteVerifiedOutcome::Failed(err.to_string());
        }
        drop(f);
        DeleteVerifiedOutcome::Deleted
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let mut f = match fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
        {
            Ok(f) => f,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return DeleteVerifiedOutcome::Missing;
            }
            Err(err) => return DeleteVerifiedOutcome::Failed(err.to_string()),
        };
        let meta = match f.metadata() {
            Ok(m) => m,
            Err(err) => return DeleteVerifiedOutcome::Failed(err.to_string()),
        };
        if !meta.is_file() {
            return DeleteVerifiedOutcome::NotRegularFile;
        }
        if meta.dev() != exp_vol || meta.ino() != exp_fid {
            return DeleteVerifiedOutcome::IdentityChanged;
        }
        if meta.len() != expected_size {
            return DeleteVerifiedOutcome::ContentChanged;
        }
        let sha256 = match hash_open_file_exact(path, &mut f, expected_size) {
            Ok(s) => s,
            Err(_) => return DeleteVerifiedOutcome::ContentChanged,
        };
        if !sha256.eq_ignore_ascii_case(expected_sha256) {
            return DeleteVerifiedOutcome::ContentChanged;
        }
        let meta_after = match fs::symlink_metadata(path) {
            Ok(m) => m,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                return DeleteVerifiedOutcome::Missing;
            }
            Err(err) => return DeleteVerifiedOutcome::Failed(err.to_string()),
        };
        if meta_after.file_type().is_symlink() || !meta_after.is_file() {
            return DeleteVerifiedOutcome::NotRegularFile;
        }
        if meta_after.dev() != exp_vol || meta_after.ino() != exp_fid {
            return DeleteVerifiedOutcome::IdentityChanged;
        }
        drop(f);
        match fs::remove_file(path) {
            Ok(()) => DeleteVerifiedOutcome::Deleted,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                DeleteVerifiedOutcome::Missing
            }
            Err(err) => DeleteVerifiedOutcome::Failed(err.to_string()),
        }
    }

    #[cfg(not(any(windows, unix)))]
    {
        let _ = (path, expected_size, expected_sha256, exp_vol, exp_fid);
        DeleteVerifiedOutcome::UnverifiableIdentity
    }
}

/// Make a string safe as a single path component on Windows *and* macOS.
pub fn sanitize_component(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_control() || matches!(ch, '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|') {
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    // Windows: no trailing dots / spaces.
    while out.ends_with(' ') || out.ends_with('.') {
        out.pop();
    }
    let trimmed = out.trim_start();
    if trimmed.is_empty() {
        return "archive".to_string();
    }
    let mut s = trimmed.to_string();
    const RESERVED: &[&str] = &[
        "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
        "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    ];
    let upper = s.to_ascii_uppercase();
    if RESERVED.contains(&upper.as_str()) {
        s = format!("_{s}");
    }
    if s.chars().count() > 150 {
        s = s.chars().take(150).collect();
    }
    s
}

/// Free bytes on the volume that holds `path` (None when not determinable).
#[cfg(unix)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    fn statvfs_free(dir: &Path) -> Option<u64> {
        let c = CString::new(dir.as_os_str().as_bytes()).ok()?;
        unsafe {
            let mut st: libc::statvfs = std::mem::zeroed();
            if libc::statvfs(c.as_ptr(), &mut st) == 0 {
                Some(st.f_bavail as u64 * st.f_frsize as u64)
            } else {
                None
            }
        }
    }

    // The output folder may not exist yet; fall back to its closest ancestor.
    let mut current = Some(path);
    while let Some(dir) = current {
        if let Some(free) = statvfs_free(dir) {
            return Some(free);
        }
        current = dir.parent();
    }
    None
}

/// Free bytes on the volume that holds `path` (None when not determinable).
#[cfg(windows)]
pub fn free_space(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetDiskFreeSpaceExW(
            directory: *const u16,
            free_to_caller: *mut u64,
            total_bytes: *mut u64,
            total_free: *mut u64,
        ) -> i32;
    }

    /// UTF-16, NUL-terminated, without a trailing separator (volume roots keep
    /// theirs). Over-long paths are switched to the verbatim form Win32 needs:
    /// `\\?\C:\…` for drives and `\\?\UNC\…` for UNC shares.
    fn api_path(dir: &Path) -> Vec<u16> {
        const BS: u16 = b'\\' as u16;
        let mut units: Vec<u16> = dir.as_os_str().encode_wide().collect();
        while units.len() > 1
            && matches!(units.last(), Some(&c) if c == BS || c == b'/' as u16)
        {
            if units.len() == 3 && units[1] == b':' as u16 {
                break;
            }
            if units.len() == 2 && units[0] == BS {
                break;
            }
            units.pop();
        }
        let verbatim = units.len() >= 4 && units[..4] == [BS, BS, b'?' as u16, BS];
        if !verbatim && units.len() >= 248 {
            if units.len() >= 2 && units[0] == BS && units[1] == BS {
                let mut prefixed = vec![
                    BS,
                    BS,
                    b'?' as u16,
                    BS,
                    b'U' as u16,
                    b'N' as u16,
                    b'C' as u16,
                    BS,
                ];
                prefixed.extend_from_slice(&units[2..]);
                units = prefixed;
            } else if units.len() >= 2 && units[1] == b':' as u16 {
                let mut prefixed = vec![BS, BS, b'?' as u16, BS];
                prefixed.extend_from_slice(&units);
                units = prefixed;
            }
        }
        units.push(0);
        units
    }

    fn probe(dir: &Path) -> Option<u64> {
        let wide = api_path(dir);
        let mut free_to_caller = 0u64;
        let ok = unsafe {
            GetDiskFreeSpaceExW(
                wide.as_ptr(),
                &mut free_to_caller,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        (ok != 0).then_some(free_to_caller)
    }

    // The output folder may not exist yet, so walk up to the first ancestor the
    // API can resolve; a volume root always can.
    let mut current = Some(path);
    while let Some(dir) = current {
        if let Some(free) = probe(dir) {
            return Some(free);
        }
        current = dir.parent();
    }
    None
}

#[cfg(not(any(unix, windows)))]
pub fn free_space(_path: &Path) -> Option<u64> {
    None
}

/// Recursively remove a file or directory; missing paths are ignored.
pub fn remove_path(path: &Path) -> Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(crate::error::UpError::Io {
                path: path.to_path_buf(),
                source: e,
            })
        }
    };
    if meta.is_dir() {
        fs::remove_dir_all(path).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    } else {
        fs::remove_file(path).map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    }
    Ok(())
}

/// Return true if a filesystem entry exists at `path` without following symlinks
/// (unlike `Path::exists()`, this catches dangling symlinks).
pub fn path_exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Normalize a path for lock keys and output-root comparisons.
///
/// Canonicalizes the longest existing ancestor, resolves `.` / `..`, strips
/// Windows verbatim prefixes (`\\?\` / `\\?\UNC\`), and lowercases on Windows.
pub fn normalize_path_key(path: &Path) -> PathBuf {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(path))
            .unwrap_or_else(|_| path.to_path_buf())
    };
    let mut existing = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    let resolved = loop {
        if let Ok(canon) = fs::canonicalize(existing) {
            let mut out = canon;
            for part in tail.iter().rev() {
                out.push(part);
            }
            break out;
        }
        match existing.parent() {
            Some(parent) => {
                if let Some(name) = existing.file_name() {
                    tail.push(name.to_os_string());
                }
                existing = parent;
            }
            None => break abs.clone(),
        }
    };
    let mut clean = PathBuf::new();
    for comp in resolved.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            other => clean.push(other.as_os_str()),
        }
    }
    #[cfg(windows)]
    {
        let raw = clean.to_string_lossy();
        let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            format!(r"\\{rest}")
        } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
            rest.to_string()
        } else {
            raw.into_owned()
        };
        let trimmed = stripped.trim_end_matches(|c| c == '\\' || c == '/');
        let normalized = if trimmed.len() == 2 && trimmed.as_bytes()[1] == b':' {
            format!("{trimmed}\\")
        } else if trimmed.is_empty() {
            stripped
        } else {
            trimmed.to_string()
        };
        PathBuf::from(normalized.to_lowercase())
    }
    #[cfg(not(windows))]
    {
        clean
    }
}

/// Safely replace an existing regular file `dst` with regular file `src`.
///
/// Stages the incoming file in `dst`'s parent directory before replacing `dst`,
/// so failures (cross-device copy errors, read-only/locked targets, type
/// mismatches) leave the original `dst` intact.
pub fn replace_file_safely(src: &Path, dst: &Path) -> Result<()> {
    replace_file_safely_with_identity(src, dst, false).map(|_| ())
}

/// Variant of [`replace_file_safely`] that, when `capture` is true, records the
/// OS object identity, size, and SHA-256 of the staged replacement file before
/// swapping it into `dst` (same-directory rename preserves that identity).
/// Cross-device copy fallback binds the newly created staged handle directly.
pub fn replace_file_safely_with_identity(
    src: &Path,
    dst: &Path,
    capture: bool,
) -> Result<Option<FileIdentity>> {
    let dst_meta = fs::symlink_metadata(dst).map_err(|e| crate::error::UpError::Io {
        path: dst.to_path_buf(),
        source: e,
    })?;
    if !dst_meta.is_file() {
        return Err(crate::error::UpError::Other(format!(
            "目标不是普通文件，拒绝覆盖：{}",
            dst.display()
        )));
    }
    let src_meta = fs::symlink_metadata(src).map_err(|e| crate::error::UpError::Io {
        path: src.to_path_buf(),
        source: e,
    })?;
    if !src_meta.is_file() {
        return Err(crate::error::UpError::Other(format!(
            "源路径不是普通文件，拒绝覆盖：{}",
            src.display()
        )));
    }

    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let staged = parent.join(format!(
        "{}replace-{}",
        crate::TMP_PREFIX,
        uuid::Uuid::new_v4().simple()
    ));

    let restore_staged = |moved: bool, staged_path: &Path, src_path: &Path| {
        if moved {
            if fs::rename(staged_path, src_path).is_err() {
                let _ = fs::remove_file(staged_path);
            }
        } else {
            let _ = fs::remove_file(staged_path);
        }
    };

    let (moved_src, staged_id) = match fs::rename(src, &staged) {
        Ok(()) => {
            let id = if capture {
                match inspect_file_identity(&staged) {
                    Ok(v) => Some(v),
                    Err(e) => {
                        restore_staged(true, &staged, src);
                        return Err(e);
                    }
                }
            } else {
                None
            };
            (true, id)
        }
        Err(_) => {
            if capture {
                let (_, id) = copy_file_with_identity(src, &staged, true)?;
                (false, id)
            } else {
                let copy_res = (|| -> std::io::Result<()> {
                    let mut in_f = File::open(src)?;
                    let mut out_f = File::create(&staged)?;
                    std::io::copy(&mut in_f, &mut out_f)?;
                    out_f.sync_all()?;
                    Ok(())
                })();
                if let Err(e) = copy_res {
                    let _ = fs::remove_file(&staged);
                    return Err(crate::error::UpError::Io {
                        path: dst.to_path_buf(),
                        source: e,
                    });
                }
                (false, None)
            }
        }
    };

    match fs::rename(&staged, dst) {
        Ok(()) => {
            if !moved_src {
                let _ = remove_path(src);
            }
            Ok(staged_id)
        }
        Err(rename_err) => {
            #[cfg(windows)]
            if rename_err.kind() == std::io::ErrorKind::AlreadyExists {
                let backup = parent.join(format!(
                    "{}bak-{}",
                    crate::TMP_PREFIX,
                    uuid::Uuid::new_v4().simple()
                ));
                if fs::rename(dst, &backup).is_ok() {
                    match fs::rename(&staged, dst) {
                        Ok(()) => {
                            let _ = fs::remove_file(&backup);
                            if !moved_src {
                                let _ = remove_path(src);
                            }
                            return Ok(staged_id);
                        }
                        Err(second_err) => {
                            let _ = fs::rename(&backup, dst);
                            restore_staged(moved_src, &staged, src);
                            return Err(crate::error::UpError::Io {
                                path: dst.to_path_buf(),
                                source: second_err,
                            });
                        }
                    }
                }
            }
            restore_staged(moved_src, &staged, src);
            Err(crate::error::UpError::Io {
                path: dst.to_path_buf(),
                source: rename_err,
            })
        }
    }
}

/// Move a path, falling back to copy + delete across devices.
pub fn move_path(src: &Path, dst: &Path) -> Result<()> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            copy_recursive(src, dst)?;
            remove_path(src)
        }
    }
}

/// Copy file or directory tree; returns (files, bytes) copied.
pub fn copy_recursive(src: &Path, dst: &Path) -> Result<(u64, u64)> {
    let meta = fs::symlink_metadata(src).map_err(|e| crate::error::UpError::Io {
        path: src.to_path_buf(),
        source: e,
    })?;
    if meta.is_dir() {
        fs::create_dir_all(dst).map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
        let mut files = 0u64;
        let mut bytes = 0u64;
        for entry in fs::read_dir(src).map_err(|e| crate::error::UpError::Io {
            path: src.to_path_buf(),
            source: e,
        })? {
            let entry = entry.map_err(|e| crate::error::UpError::Io {
                path: src.to_path_buf(),
                source: e,
            })?;
            let (f, b) = copy_recursive(&entry.path(), &dst.join(entry.file_name()))?;
            files += f;
            bytes += b;
        }
        Ok((files, bytes))
    } else {
        let mut in_f = File::open(src).map_err(|e| crate::error::UpError::Io {
            path: src.to_path_buf(),
            source: e,
        })?;
        let mut out_f = File::create(dst).map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
        let n = std::io::copy(&mut in_f, &mut out_f).map_err(|e| crate::error::UpError::Io {
            path: dst.to_path_buf(),
            source: e,
        })?;
        out_f.flush().ok();
        Ok((1, n))
    }
}

/// Count files + bytes under a path.
pub fn count_tree(path: &Path) -> (u64, u64) {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };
    if meta.is_dir() {
        let mut files = 0u64;
        let mut bytes = 0u64;
        if let Ok(rd) = fs::read_dir(path) {
            for e in rd.flatten() {
                let (f, b) = count_tree(&e.path());
                files += f;
                bytes += b;
            }
        }
        (files, bytes)
    } else {
        (1, meta.len())
    }
}

pub fn write_file(path: &Path, content: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| crate::error::UpError::Io {
            path: parent.to_path_buf(),
            source: e,
        })?;
    }
    let mut f = File::create(path).map_err(|e| crate::error::UpError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    f.write_all(content).map_err(|e| crate::error::UpError::Io {
        path: path.to_path_buf(),
        source: e,
    })
}

fn atomic_parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Write bytes atomically: same-directory temp file, fsync, rename (0600 on unix).
/// A crash mid-write leaves the previous file intact instead of a truncated one —
/// which matters for `settings.json`, `processed.json`, and `history.json`.
pub fn write_file_atomic(path: &Path, content: &[u8]) -> Result<()> {
    let parent = atomic_parent_dir(path);
    fs::create_dir_all(parent).map_err(|e| crate::error::UpError::Io {
        path: parent.to_path_buf(),
        source: e,
    })?;
    let stem = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "file".to_string());
    let tmp = parent.join(format!(".{stem}.tmp-{}", uuid::Uuid::new_v4().simple()));

    let write = (|| -> std::io::Result<()> {
        let mut f = File::create(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    })();
    if let Err(e) = write {
        let _ = fs::remove_file(&tmp);
        return Err(crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        });
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        });
    }
    Ok(())
}

pub fn read_to_string(path: &Path) -> Result<String> {
    let mut s = String::new();
    let mut f = File::open(path).map_err(|e| crate::error::UpError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    f.read_to_string(&mut s)
        .map_err(|e| crate::error::UpError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    Ok(s)
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i + 1 < UNITS.len() {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.2} {}", UNITS[i])
    }
}

pub fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn data_dir() -> PathBuf {
    for var in [
        "ANYZIP_DATA_DIR",
        "UPZIP_DATA_DIR",
        "UNPARANOIA_DATA_DIR",
        "PARANOIA_DATA_DIR",
    ] {
        if let Ok(p) = std::env::var(var) {
            if !p.trim().is_empty() {
                return PathBuf::from(p);
            }
        }
    }
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("anyzip")
}

/// Guard for `std::fs` calls that carry a path for context.
pub fn fs_err<T>(path: &Path, r: std::io::Result<T>) -> Result<T> {
    io_ctx(path, r)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Free space must resolve for an existing folder and for a not-yet-created
    /// subfolder (the output directory is created only at land time).
    #[test]
    fn free_space_resolves_existing_dirs_and_future_children() {
        let dir = std::env::temp_dir();
        let missing = dir.join(format!("anyzip-free-space-{}/nested", std::process::id()));
        #[cfg(any(unix, windows))]
        {
            let free = free_space(&dir).expect("free space for the temp dir");
            assert!(free > 0, "free = {free}");
            let via_ancestor = free_space(&missing).expect("ancestor fallback");
            assert!(via_ancestor > 0, "ancestor free = {via_ancestor}");
        }
        #[cfg(not(any(unix, windows)))]
        {
            assert!(free_space(&dir).is_none());
            assert!(free_space(&missing).is_none());
        }
    }

    #[test]
    fn r01_copy_move_replace_capture_commit_time_identity() {
        let dir = std::env::temp_dir().join(format!("anyzip-r01-util-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src.bin");
        let dst = dir.join("dst.bin");
        let payload = b"commit-time-identity-bytes";
        std::fs::write(&src, payload).unwrap();

        let (copied, copy_id) = copy_file_with_identity(&src, &dst, true).unwrap();
        assert_eq!(copied, payload.len() as u64);
        let copy_id = copy_id.expect("copy identity");
        let disk_id = inspect_file_identity(&dst).unwrap();
        assert_eq!(copy_id.size, disk_id.size);
        assert_eq!(copy_id.sha256, disk_id.sha256);
        #[cfg(any(windows, unix))]
        {
            assert_eq!(copy_id.volume_id, disk_id.volume_id);
            assert_eq!(copy_id.file_id, disk_id.file_id);
        }

        // create_new protects an existing destination from being overwritten.
        assert!(copy_file_with_identity(&src, &dst, true).is_err());

        // Move preserves object identity from private staging.
        let src2 = dir.join("src2.bin");
        let dst2 = dir.join("dst2.bin");
        std::fs::write(&src2, b"move-payload").unwrap();
        let pre = inspect_file_identity(&src2).unwrap();
        let moved_id = move_file_with_identity(&src2, &dst2, true)
            .unwrap()
            .expect("move identity");
        let post = inspect_file_identity(&dst2).unwrap();
        assert_eq!(moved_id.sha256, pre.sha256);
        assert_eq!(moved_id.sha256, post.sha256);
        #[cfg(any(windows, unix))]
        {
            assert_eq!(moved_id.volume_id, pre.volume_id);
            assert_eq!(moved_id.file_id, pre.file_id);
            assert_eq!(moved_id.volume_id, post.volume_id);
            assert_eq!(moved_id.file_id, post.file_id);
        }

        // Replace binds staged replacement identity rather than old destination.
        let old_id = inspect_file_identity(&dst).unwrap();
        let repl_src = dir.join("repl.bin");
        std::fs::write(&repl_src, b"replacement-content-v2").unwrap();
        let repl_id = replace_file_safely_with_identity(&repl_src, &dst, true)
            .unwrap()
            .expect("replace identity");
        let after_id = inspect_file_identity(&dst).unwrap();
        assert_eq!(repl_id.sha256, after_id.sha256);
        #[cfg(any(windows, unix))]
        {
            assert_eq!(repl_id.volume_id, after_id.volume_id);
            assert_eq!(repl_id.file_id, after_id.file_id);
            assert_ne!(old_id.file_id, after_id.file_id);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_file_atomic_handles_bare_filenames_and_replaces_cleanly() {
        assert_eq!(atomic_parent_dir(Path::new("settings.json")), Path::new("."));
        assert_eq!(
            atomic_parent_dir(Path::new("dir/settings.json")),
            Path::new("dir")
        );

        let dir = std::env::temp_dir().join(format!(
            "anyzip-atomic-util-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let path = dir.join("nested").join("data.json");
        write_file_atomic(&path, br#"{"v":1}"#).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), br#"{"v":1}"#);
        write_file_atomic(&path, br#"{"v":2}"#).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), br#"{"v":2}"#);
        let leftovers: Vec<_> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(leftovers.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
