//! Dynamic concurrency control with optional storage-aware auto-tuning.
//!
//! `ConcurrencyMode::Manual` preserves the exact user-specified fixed limit
//! (`1..=8`). `ConcurrencyMode::Auto` adapts concurrency using detected storage
//! characteristics (SSD vs HDD vs Unknown), EWMA throughput/latency feedback,
//! queue depth, and a large-archive contention cap.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use tokio::sync::Notify;

use crate::cancel::CancelToken;
use crate::types::ConcurrencyMode;

/// Archives at or above this size are treated as large sequential I/O tasks.
pub const LARGE_TASK_BYTES: u64 = 32 * 1024 * 1024;
const SMALL_AVG_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageKind {
    Ssd,
    Hdd,
    Unknown,
}

impl StorageKind {
    pub fn label(self) -> &'static str {
        match self {
            StorageKind::Ssd => "SSD",
            StorageKind::Hdd => "HDD",
            StorageKind::Unknown => "未知介质",
        }
    }
}

/// Best-effort storage media detection without requiring elevated privileges.
/// Returns `StorageKind::Unknown` on virtual/network paths or query failure so
/// auto mode falls back safely to a conservative fixed concurrency.
#[cfg(windows)]
pub fn detect_storage_kind(path: &Path) -> StorageKind {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    #[repr(C)]
    struct StoragePropertyQuery {
        property_id: u32,
        query_type: u32,
        additional_parameters: [u8; 1],
    }

    #[repr(C)]
    struct DeviceSeekPenaltyDescriptor {
        version: u32,
        size: u32,
        incurs_seek_penalty: u8,
    }

    const FILE_SHARE_READ: u32 = 0x0000_0001;
    const FILE_SHARE_WRITE: u32 = 0x0000_0002;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: isize = -1;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
    const PROPERTY_STANDARD_QUERY: u32 = 0;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            lp_file_name: *const u16,
            dw_desired_access: u32,
            dw_share_mode: u32,
            lp_security_attributes: *mut c_void,
            dw_creation_disposition: u32,
            dw_flags_and_attributes: u32,
            h_template_file: isize,
        ) -> isize;

        fn DeviceIoControl(
            h_device: isize,
            dw_io_control_code: u32,
            lp_in_buffer: *const c_void,
            n_in_buffer_size: u32,
            lp_out_buffer: *mut c_void,
            n_out_buffer_size: u32,
            lp_bytes_returned: *mut u32,
            lp_overlapped: *mut c_void,
        ) -> i32;

        fn CloseHandle(h_object: isize) -> i32;
    }

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(_) => return StorageKind::Unknown,
        }
    };
    let raw = abs.to_string_lossy();
    let stripped = if raw.starts_with(r"\\?\UNC\") {
        return StorageKind::Unknown;
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest
    } else if raw.starts_with(r"\\") {
        return StorageKind::Unknown;
    } else {
        raw.as_ref()
    };
    let bytes = stripped.as_bytes();
    if bytes.len() < 2 || bytes[1] != b':' || !bytes[0].is_ascii_alphabetic() {
        return StorageKind::Unknown;
    }
    let drive = (bytes[0] as char).to_ascii_uppercase();
    let device_path = format!(r"\\.\{drive}:");
    let wide: Vec<u16> = std::ffi::OsStr::new(&device_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null_mut(),
            OPEN_EXISTING,
            0,
            0,
        );
        if handle == INVALID_HANDLE_VALUE || handle == 0 {
            return StorageKind::Unknown;
        }
        let query = StoragePropertyQuery {
            property_id: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            additional_parameters: [0],
        };
        let mut out = DeviceSeekPenaltyDescriptor {
            version: 0,
            size: 0,
            incurs_seek_penalty: 0,
        };
        let mut returned: u32 = 0;
        let ok = DeviceIoControl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            (&query as *const StoragePropertyQuery).cast(),
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            (&mut out as *mut DeviceSeekPenaltyDescriptor).cast(),
            std::mem::size_of::<DeviceSeekPenaltyDescriptor>() as u32,
            &mut returned,
            ptr::null_mut(),
        );
        CloseHandle(handle);
        if ok != 0 && returned >= 9 {
            if out.incurs_seek_penalty == 0 {
                StorageKind::Ssd
            } else {
                StorageKind::Hdd
            }
        } else {
            StorageKind::Unknown
        }
    }
}

#[cfg(target_os = "linux")]
pub fn detect_storage_kind(path: &Path) -> StorageKind {
    use std::fs;
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let mounts = match fs::read_to_string("/proc/mounts") {
        Ok(text) => text,
        Err(_) => return StorageKind::Unknown,
    };
    let mut best_len = 0usize;
    let mut best_dev: Option<String> = None;
    for line in mounts.lines() {
        let mut parts = line.split_whitespace();
        let Some(dev) = parts.next() else { continue };
        let Some(mp) = parts.next() else { continue };
        let mp_path = Path::new(mp);
        if abs.starts_with(mp_path) && mp.len() >= best_len && dev.starts_with("/dev/") {
            best_len = mp.len();
            best_dev = Some(dev.to_string());
        }
    }
    let Some(dev) = best_dev else {
        return StorageKind::Unknown;
    };
    let name = dev.trim_start_matches("/dev/");
    let sys_base = if name.starts_with("nvme") {
        name.split('p').next().unwrap_or(name)
    } else {
        name.trim_end_matches(|c: char| c.is_ascii_digit())
    };
    let rot_path = format!("/sys/block/{sys_base}/queue/rotational");
    match fs::read_to_string(rot_path).ok().as_deref().map(str::trim) {
        Some("0") => StorageKind::Ssd,
        Some("1") => StorageKind::Hdd,
        _ => StorageKind::Unknown,
    }
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn detect_storage_kind(_path: &Path) -> StorageKind {
    StorageKind::Unknown
}

/// Pure policy function for dynamic concurrency adjustment (easy to unit-test).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_adjustment(
    current: usize,
    min: usize,
    max: usize,
    throughput_bps: f64,
    peak_bps: f64,
    avg_ms: f64,
    baseline_ms: f64,
    consecutive_errors: usize,
    queue_depth: usize,
    active_large: usize,
) -> usize {
    if consecutive_errors >= 2 && current > min {
        return current - 1;
    }
    if peak_bps > 0.0 && throughput_bps > 0.0 && throughput_bps < peak_bps * 0.75 && current > min {
        return current - 1;
    }
    if baseline_ms > 0.0 && avg_ms > baseline_ms * 2.0 && current > min {
        return current - 1;
    }
    if queue_depth > current && current < max && active_large == 0 {
        return current + 1;
    }
    current
}

struct ControllerState {
    target: usize,
    in_flight: usize,
    in_flight_large: usize,
    completed_since_eval: usize,
    last_eval: Instant,
    throughput_ewma: f64,
    peak_throughput: f64,
    latency_ewma_ms: f64,
    baseline_latency_ms: f64,
    consecutive_errors: usize,
}

pub struct ConcurrencyController {
    mode: ConcurrencyMode,
    storage: StorageKind,
    min: usize,
    max: usize,
    max_large: usize,
    state: Mutex<ControllerState>,
    notify: Notify,
}

pub struct ConcurrencyPermit {
    controller: Arc<ConcurrencyController>,
    is_large: bool,
}

impl Drop for ConcurrencyPermit {
    fn drop(&mut self) {
        let mut st = self
            .controller
            .state
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        st.in_flight = st.in_flight.saturating_sub(1);
        if self.is_large {
            st.in_flight_large = st.in_flight_large.saturating_sub(1);
        }
        drop(st);
        self.controller.notify.notify_waiters();
    }
}

impl ConcurrencyController {
    pub fn new(
        mode: ConcurrencyMode,
        manual_jobs: usize,
        storage: StorageKind,
        avg_task_bytes: u64,
    ) -> Arc<Self> {
        let fallback = manual_jobs.clamp(1, 8);
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let (min, max, initial, max_large) = match mode {
            ConcurrencyMode::Manual => (fallback, fallback, fallback, fallback),
            ConcurrencyMode::Auto => match storage {
                StorageKind::Ssd => {
                    let max_c = cores.min(6).max(2);
                    let init = if avg_task_bytes > 0 && avg_task_bytes < SMALL_AVG_BYTES {
                        max_c.min(4)
                    } else {
                        (cores / 2).clamp(2, 4)
                    };
                    (1, max_c, init, 2)
                }
                StorageKind::Hdd => (1, 2, 1, 1),
                StorageKind::Unknown => (fallback, fallback, fallback, fallback),
            },
        };
        Arc::new(Self {
            mode,
            storage,
            min,
            max,
            max_large,
            state: Mutex::new(ControllerState {
                target: initial,
                in_flight: 0,
                in_flight_large: 0,
                completed_since_eval: 0,
                last_eval: Instant::now(),
                throughput_ewma: 0.0,
                peak_throughput: 0.0,
                latency_ewma_ms: 0.0,
                baseline_latency_ms: 0.0,
                consecutive_errors: 0,
            }),
            notify: Notify::new(),
        })
    }

    pub fn new_for_path(
        mode: ConcurrencyMode,
        manual_jobs: usize,
        target_path: &Path,
        avg_task_bytes: u64,
    ) -> Arc<Self> {
        let storage = match mode {
            ConcurrencyMode::Auto => detect_storage_kind(target_path),
            ConcurrencyMode::Manual => StorageKind::Unknown,
        };
        Self::new(mode, manual_jobs, storage, avg_task_bytes)
    }

    pub fn mode(&self) -> ConcurrencyMode {
        self.mode
    }

    pub fn storage_kind(&self) -> StorageKind {
        self.storage
    }

    pub fn max_concurrency(&self) -> usize {
        self.max
    }

    pub fn current_limit(&self) -> usize {
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .target
    }

    pub fn describe(&self) -> String {
        match self.mode {
            ConcurrencyMode::Manual => format!("固定并发 {}", self.max),
            ConcurrencyMode::Auto if self.storage == StorageKind::Unknown => {
                format!("智能并发（未知介质，已固定回退为 {}）", self.max)
            }
            ConcurrencyMode::Auto => format!(
                "智能并发（{}，初始 {}，范围 {}–{}，大包上限 {}）",
                self.storage.label(),
                self.current_limit(),
                self.min,
                self.max,
                self.max_large
            ),
        }
    }

    pub async fn acquire(
        self: &Arc<Self>,
        task_size: u64,
        cancel: &CancelToken,
    ) -> Option<ConcurrencyPermit> {
        let is_large = self.mode == ConcurrencyMode::Auto
            && self.storage != StorageKind::Unknown
            && task_size >= LARGE_TASK_BYTES;
        loop {
            if cancel.is_cancelled() {
                return None;
            }
            let notified = self.notify.notified();
            {
                let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
                let large_ok = !is_large || st.in_flight_large < self.max_large;
                if st.in_flight < st.target && large_ok {
                    st.in_flight += 1;
                    if is_large {
                        st.in_flight_large += 1;
                    }
                    return Some(ConcurrencyPermit {
                        controller: Arc::clone(self),
                        is_large,
                    });
                }
            }
            tokio::select! {
                _ = notified => {}
                _ = cancel.wait_cancelled() => return None,
            }
        }
    }

    pub fn report_completion(
        &self,
        input_bytes: u64,
        output_bytes: u64,
        elapsed_ms: u64,
        had_error: bool,
        queue_depth: usize,
    ) {
        if self.mode != ConcurrencyMode::Auto || self.storage == StorageKind::Unknown {
            return;
        }
        let mut st = self.state.lock().unwrap_or_else(|p| p.into_inner());
        let secs = (elapsed_ms.max(1) as f64) / 1000.0;
        let bytes = input_bytes.max(output_bytes) as f64;
        if bytes > 0.0 {
            let sample_bps = bytes / secs;
            st.throughput_ewma = if st.throughput_ewma == 0.0 {
                sample_bps
            } else {
                st.throughput_ewma * 0.65 + sample_bps * 0.35
            };
            if st.throughput_ewma > st.peak_throughput {
                st.peak_throughput = st.throughput_ewma;
            }
        }
        let ms = elapsed_ms.max(1) as f64;
        st.latency_ewma_ms = if st.latency_ewma_ms == 0.0 {
            ms
        } else {
            st.latency_ewma_ms * 0.65 + ms * 0.35
        };
        if st.baseline_latency_ms == 0.0 || st.latency_ewma_ms < st.baseline_latency_ms {
            st.baseline_latency_ms = st.latency_ewma_ms;
        }
        if had_error {
            st.consecutive_errors += 1;
        } else {
            st.consecutive_errors = 0;
        }
        st.completed_since_eval += 1;

        let due = st.completed_since_eval >= 4 || st.last_eval.elapsed().as_millis() >= 400;
        if due {
            let next = evaluate_adjustment(
                st.target,
                self.min,
                self.max,
                st.throughput_ewma,
                st.peak_throughput,
                st.latency_ewma_ms,
                st.baseline_latency_ms,
                st.consecutive_errors,
                queue_depth,
                st.in_flight_large,
            );
            let increased = next > st.target;
            st.target = next;
            st.completed_since_eval = 0;
            st.last_eval = Instant::now();
            drop(st);
            if increased {
                self.notify.notify_waiters();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_mode_stays_fixed() {
        let ctrl = ConcurrencyController::new(ConcurrencyMode::Manual, 3, StorageKind::Hdd, 0);
        assert_eq!(ctrl.max_concurrency(), 3);
        assert_eq!(ctrl.current_limit(), 3);
        for _ in 0..8 {
            ctrl.report_completion(1024, 1024, 50, true, 10);
        }
        assert_eq!(ctrl.current_limit(), 3);
    }

    #[test]
    fn auto_mode_respects_storage_profiles_and_large_cap() {
        let hdd = ConcurrencyController::new(ConcurrencyMode::Auto, 4, StorageKind::Hdd, 1024);
        assert_eq!(hdd.current_limit(), 1);
        assert_eq!(hdd.max_concurrency(), 2);

        let ssd = ConcurrencyController::new(ConcurrencyMode::Auto, 2, StorageKind::Ssd, 1024);
        assert!(ssd.current_limit() >= 2);
        assert!(ssd.max_concurrency() >= 2);

        let unknown =
            ConcurrencyController::new(ConcurrencyMode::Auto, 3, StorageKind::Unknown, 1024);
        assert_eq!(unknown.current_limit(), 3, "unknown falls back to manual jobs");
        assert_eq!(unknown.max_concurrency(), 3);
    }

    #[test]
    fn f13_unknown_media_and_manual_stay_strictly_fixed_at_1_2_8() {
        for jobs in [1usize, 2, 8] {
            for mode in [ConcurrencyMode::Manual, ConcurrencyMode::Auto] {
                let ctrl = ConcurrencyController::new(mode, jobs, StorageKind::Unknown, 1024);
                assert_eq!(ctrl.current_limit(), jobs);
                assert_eq!(ctrl.max_concurrency(), jobs);
                for _ in 0..4 {
                    ctrl.report_completion(1024 * 1024, 2 * 1024 * 1024, 10, false, 100);
                }
                assert_eq!(ctrl.current_limit(), jobs, "mode={mode:?} jobs={jobs} drifted after fast ok");
                for _ in 0..4 {
                    ctrl.report_completion(1024 * 1024, 0, 5000, true, 100);
                }
                assert_eq!(ctrl.current_limit(), jobs, "mode={mode:?} jobs={jobs} drifted after slow err");
            }
        }
    }

    #[test]
    fn evaluate_adjustment_throttles_down_and_scales_up() {
        // Throughput drop > 25% -> scale down.
        assert_eq!(
            evaluate_adjustment(4, 1, 6, 60.0, 100.0, 10.0, 10.0, 0, 20, 0),
            3
        );
        // Latency spike > 2x -> scale down.
        assert_eq!(
            evaluate_adjustment(4, 1, 6, 100.0, 100.0, 250.0, 100.0, 0, 20, 0),
            3
        );
        // Repeated errors -> scale down.
        assert_eq!(
            evaluate_adjustment(3, 1, 6, 100.0, 100.0, 10.0, 10.0, 2, 20, 0),
            2
        );
        // Healthy throughput + backlog + no active large task -> scale up.
        assert_eq!(
            evaluate_adjustment(2, 1, 6, 100.0, 100.0, 10.0, 10.0, 0, 20, 0),
            3
        );
        // Active large task blocks scale-up.
        assert_eq!(
            evaluate_adjustment(2, 1, 6, 100.0, 100.0, 10.0, 10.0, 0, 20, 1),
            2
        );
    }

    #[tokio::test]
    async fn auto_hdd_serializes_large_tasks() {
        let ctrl =
            ConcurrencyController::new(ConcurrencyMode::Auto, 4, StorageKind::Hdd, LARGE_TASK_BYTES);
        let cancel = CancelToken::new();
        let p1 = ctrl.acquire(LARGE_TASK_BYTES, &cancel).await;
        assert!(p1.is_some());
        let p2 = tokio::time::timeout(
            std::time::Duration::from_millis(60),
            ctrl.acquire(LARGE_TASK_BYTES, &cancel),
        )
        .await;
        assert!(p2.is_err(), "second large task must wait while first holds permit");
        drop(p1);
        let p2 = ctrl.acquire(LARGE_TASK_BYTES, &cancel).await;
        assert!(p2.is_some());
    }
}
