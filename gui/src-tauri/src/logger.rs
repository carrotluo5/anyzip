//! Background buffered file logger with priority-aware bounded FIFO queue,
//! lossless delivery for terminal/urgent records on healthy disks, batched writes,
//! in-memory byte tracking, rotation, explicit flush, and graceful shutdown.

use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const SOFT_PROGRESS_CAP: usize = 2048;
const HARD_QUEUE_CAP: usize = 4096;
const CRITICAL_WAIT_TIMEOUT: Duration = Duration::from_secs(2);
const WRITER_BUF_BYTES: usize = 64 * 1024;
const FLUSH_THRESHOLD_BYTES: usize = 16 * 1024;
const FLUSH_INTERVAL: Duration = Duration::from_millis(150);
const MAX_DRAIN_PER_BATCH: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogPriority {
    /// High-frequency progress / stage lines: droppable when queue reaches soft cap.
    Progress,
    /// Normal task lifecycle / terminal lines: preserved on healthy disks.
    Terminal,
    /// Errors, warnings, partial/cancelled/needs-password outcomes, batch summaries:
    /// preserved on healthy disks and triggers an immediate flush.
    Urgent,
}

enum LogCmd {
    Line { text: String, priority: LogPriority },
    Flush(std::sync::mpsc::SyncSender<()>),
    Shutdown(std::sync::mpsc::SyncSender<()>),
}

struct QueueState {
    buf: VecDeque<LogCmd>,
    closed: bool,
}

struct SharedQueue {
    state: Mutex<QueueState>,
    not_empty: Condvar,
    not_full: Condvar,
    disk_unhealthy: AtomicBool,
    dropped_progress: AtomicU64,
    dropped_critical: AtomicU64,
}

pub struct AsyncFileLogger {
    shared: Arc<SharedQueue>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

struct WriterState {
    dir: PathBuf,
    file_name: String,
    rotated_name: String,
    max_bytes: u64,
    writer: Option<BufWriter<File>>,
    written_bytes: u64,
    buffered_bytes: usize,
    rotate_backoff_until: u64,
    disk_unhealthy: Arc<AtomicBool>,
}

const ROTATE_RETRY_BYTES: u64 = 64 * 1024;

impl WriterState {
    fn new(
        dir: PathBuf,
        file_name: String,
        max_bytes: u64,
        disk_unhealthy: Arc<AtomicBool>,
    ) -> Self {
        let rotated_name = format!("{file_name}.1");
        Self {
            dir,
            file_name,
            rotated_name,
            max_bytes,
            writer: None,
            written_bytes: 0,
            buffered_bytes: 0,
            rotate_backoff_until: 0,
            disk_unhealthy,
        }
    }

    fn log_path(&self) -> PathBuf {
        self.dir.join(&self.file_name)
    }

    fn rotated_path(&self) -> PathBuf {
        self.dir.join(&self.rotated_name)
    }

    fn needs_rotation(&self) -> bool {
        self.max_bytes > 0
            && self.written_bytes >= self.max_bytes
            && self.written_bytes >= self.rotate_backoff_until
    }

    fn ensure_open(&mut self) -> std::io::Result<()> {
        if self.writer.is_some() {
            return Ok(());
        }
        fs::create_dir_all(&self.dir)?;
        let path = self.log_path();
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        self.written_bytes = file.metadata().map(|m| m.len()).unwrap_or(0);
        self.buffered_bytes = 0;
        if self.max_bytes == 0 || self.written_bytes < self.max_bytes {
            self.rotate_backoff_until = 0;
        }
        self.writer = Some(BufWriter::with_capacity(WRITER_BUF_BYTES, file));
        self.disk_unhealthy.store(false, Ordering::Release);
        Ok(())
    }

    fn rotate(&mut self) -> bool {
        self.flush();
        self.writer = None;
        let path = self.log_path();
        let rotated = self.rotated_path();
        let _ = fs::remove_file(&rotated);
        match fs::rename(&path, &rotated) {
            Ok(()) => {
                self.written_bytes = 0;
                self.buffered_bytes = 0;
                self.rotate_backoff_until = 0;
                true
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                self.written_bytes = 0;
                self.buffered_bytes = 0;
                self.rotate_backoff_until = 0;
                true
            }
            Err(err) => {
                // Keep written_bytes accurate and back off so a locked .1 file
                // never spins in a per-line rotate/reopen loop or drops records.
                self.rotate_backoff_until = self.written_bytes.saturating_add(ROTATE_RETRY_BYTES);
                self.disk_unhealthy.store(true, Ordering::Release);
                eprintln!("[anyzip-gui] 日志轮转失败：{err}");
                false
            }
        }
    }

    fn write_line(&mut self, text: &str) {
        if self.writer.is_some() && self.needs_rotation() {
            self.rotate();
        }
        if let Err(err) = self.ensure_open() {
            self.disk_unhealthy.store(true, Ordering::Release);
            eprintln!("[anyzip-gui] 打开日志文件失败：{err}");
            return;
        }
        if self.needs_rotation() {
            // `rotate()` always clears `self.writer`, so reopen even when rename
            // fails (backoff is already set) to avoid dropping this log line.
            self.rotate();
            if let Err(err) = self.ensure_open() {
                self.disk_unhealthy.store(true, Ordering::Release);
                eprintln!("[anyzip-gui] 轮转后重开日志文件失败：{err}");
                return;
            }
        }
        if let Some(writer) = self.writer.as_mut() {
            if writeln!(writer, "{text}").is_ok() {
                let n = text.len() + 1;
                self.written_bytes = self.written_bytes.saturating_add(n as u64);
                self.buffered_bytes = self.buffered_bytes.saturating_add(n);
            } else {
                // Mark unhealthy briefly and force reopen on next write.
                self.disk_unhealthy.store(true, Ordering::Release);
                self.writer = None;
            }
        }
    }

    fn flush(&mut self) {
        if let Some(writer) = self.writer.as_mut() {
            if let Err(err) = writer.flush() {
                self.disk_unhealthy.store(true, Ordering::Release);
                eprintln!("[anyzip-gui] 刷盘日志失败：{err}");
                self.writer = None;
            } else {
                self.disk_unhealthy.store(false, Ordering::Release);
            }
        }
        self.buffered_bytes = 0;
    }
}

impl AsyncFileLogger {
    pub fn new(dir: PathBuf, file_name: impl Into<String>, max_bytes: u64) -> Self {
        let shared = Arc::new(SharedQueue {
            state: Mutex::new(QueueState {
                buf: VecDeque::with_capacity(256),
                closed: false,
            }),
            not_empty: Condvar::new(),
            not_full: Condvar::new(),
            disk_unhealthy: AtomicBool::new(false),
            dropped_progress: AtomicU64::new(0),
            dropped_critical: AtomicU64::new(0),
        });
        let bg_shared = Arc::clone(&shared);
        let mut state = WriterState::new(
            dir,
            file_name.into(),
            max_bytes,
            Arc::new(AtomicBool::new(false)),
        );
        let writer_unhealthy = Arc::clone(&state.disk_unhealthy);

        let handle = std::thread::Builder::new()
            .name("anyzip-logger".into())
            .spawn(move || {
                let flush_dropped = |st: &mut WriterState| {
                    let dp = bg_shared.dropped_progress.swap(0, Ordering::Relaxed);
                    if dp > 0 {
                        st.write_line(&format!(
                            "{} [logger] 日志队列繁忙，已合并/跳过 {dp} 条低优先级进度日志",
                            crate::log_timestamp()
                        ));
                    }
                    let dc = bg_shared.dropped_critical.swap(0, Ordering::Relaxed);
                    if dc > 0 {
                        st.write_line(&format!(
                            "{} [logger] 警告：磁盘写入异常或超时，丢弃 {dc} 条关键日志",
                            crate::log_timestamp()
                        ));
                    }
                };
                let mut local_batch: Vec<LogCmd> = Vec::with_capacity(MAX_DRAIN_PER_BATCH);
                loop {
                    local_batch.clear();
                    let closed_now;
                    {
                        let mut q = bg_shared
                            .state
                            .lock()
                            .unwrap_or_else(|p| p.into_inner());
                        if q.buf.is_empty() && !q.closed {
                            let (guard, _) = bg_shared
                                .not_empty
                                .wait_timeout(q, FLUSH_INTERVAL)
                                .unwrap_or_else(|p| p.into_inner());
                            q = guard;
                        }
                        while local_batch.len() < MAX_DRAIN_PER_BATCH {
                            if let Some(cmd) = q.buf.pop_front() {
                                local_batch.push(cmd);
                            } else {
                                break;
                            }
                        }
                        closed_now = q.closed && q.buf.is_empty();
                        if !local_batch.is_empty() {
                            bg_shared.not_full.notify_all();
                        }
                    }

                    if local_batch.is_empty() {
                        flush_dropped(&mut state);
                        if state.buffered_bytes > 0 {
                            state.flush();
                        }
                        bg_shared
                            .disk_unhealthy
                            .store(writer_unhealthy.load(Ordering::Acquire), Ordering::Release);
                        if closed_now {
                            break;
                        }
                        continue;
                    }

                    let mut saw_urgent = false;
                    let mut flush_acks = Vec::new();
                    let mut shutdown_acks = Vec::new();
                    for cmd in local_batch.drain(..) {
                        match cmd {
                            LogCmd::Line { text, priority } => {
                                state.write_line(&text);
                                if priority == LogPriority::Urgent {
                                    saw_urgent = true;
                                }
                            }
                            LogCmd::Flush(ack) => {
                                flush_acks.push(ack);
                            }
                            LogCmd::Shutdown(ack) => {
                                shutdown_acks.push(ack);
                            }
                        }
                    }
                    bg_shared
                        .disk_unhealthy
                        .store(writer_unhealthy.load(Ordering::Acquire), Ordering::Release);

                    let should_shutdown = !shutdown_acks.is_empty();
                    if should_shutdown {
                        loop {
                            let next = {
                                let mut q = bg_shared
                                    .state
                                    .lock()
                                    .unwrap_or_else(|p| p.into_inner());
                                let item = q.buf.pop_front();
                                if item.is_some() {
                                    bg_shared.not_full.notify_all();
                                }
                                item
                            };
                            match next {
                                Some(LogCmd::Line { text, .. }) => state.write_line(&text),
                                Some(LogCmd::Flush(ack)) => flush_acks.push(ack),
                                Some(LogCmd::Shutdown(ack)) => shutdown_acks.push(ack),
                                None => break,
                            }
                        }
                        flush_dropped(&mut state);
                        state.flush();
                        for ack in flush_acks {
                            let _ = ack.send(());
                        }
                        for ack in shutdown_acks {
                            let _ = ack.send(());
                        }
                        break;
                    }

                    flush_dropped(&mut state);
                    if saw_urgent
                        || !flush_acks.is_empty()
                        || state.buffered_bytes >= FLUSH_THRESHOLD_BYTES
                    {
                        state.flush();
                    }
                    bg_shared
                        .disk_unhealthy
                        .store(writer_unhealthy.load(Ordering::Acquire), Ordering::Release);
                    for ack in flush_acks {
                        let _ = ack.send(());
                    }
                }
            })
            .expect("spawn anyzip-logger thread");

        Self {
            shared,
            worker: Mutex::new(Some(handle)),
        }
    }

    pub fn log_with_priority(&self, line: &str, priority: LogPriority) {
        let formatted = format!("{} {}", crate::log_timestamp(), line);
        let mut q = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
        if q.closed {
            return;
        }
        if priority == LogPriority::Progress {
            if self.shared.disk_unhealthy.load(Ordering::Acquire) || q.buf.len() >= SOFT_PROGRESS_CAP
            {
                self.shared.dropped_progress.fetch_add(1, Ordering::Relaxed);
                return;
            }
            q.buf.push_back(LogCmd::Line {
                text: formatted,
                priority,
            });
            self.shared.not_empty.notify_one();
            return;
        }

        // Terminal & Urgent lines wait briefly for room while disk is healthy so
        // no completion, warning, or error record is dropped under bursts.
        let deadline = Instant::now() + CRITICAL_WAIT_TIMEOUT;
        while q.buf.len() >= HARD_QUEUE_CAP {
            if q.closed || self.shared.disk_unhealthy.load(Ordering::Acquire) {
                self.shared.dropped_critical.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let now = Instant::now();
            if now >= deadline {
                self.shared.dropped_critical.fetch_add(1, Ordering::Relaxed);
                return;
            }
            let (guard, timeout) = self
                .shared
                .not_full
                .wait_timeout(q, deadline - now)
                .unwrap_or_else(|p| p.into_inner());
            q = guard;
            if timeout.timed_out() && q.buf.len() >= HARD_QUEUE_CAP {
                self.shared.dropped_critical.fetch_add(1, Ordering::Relaxed);
                return;
            }
        }
        q.buf.push_back(LogCmd::Line {
            text: formatted,
            priority,
        });
        self.shared.not_empty.notify_one();
    }

    pub fn log_progress(&self, line: &str) {
        self.log_with_priority(line, LogPriority::Progress);
    }

    pub fn log_terminal(&self, line: &str) {
        self.log_with_priority(line, LogPriority::Terminal);
    }

    pub fn log_urgent(&self, line: &str) {
        self.log_with_priority(line, LogPriority::Urgent);
    }

    /// Compatibility wrapper: `true` maps to `Urgent`, `false` maps to `Terminal`
    /// so ordinary completion records are never silently dropped on healthy disks.
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn log_line(&self, line: &str, urgent: bool) {
        let prio = if urgent {
            LogPriority::Urgent
        } else {
            LogPriority::Terminal
        };
        self.log_with_priority(line, prio);
    }

    pub fn flush(&self) {
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        {
            let mut q = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            if q.closed {
                return;
            }
            q.buf.push_back(LogCmd::Flush(ack_tx));
            self.shared.not_empty.notify_one();
        }
        let _ = ack_rx.recv_timeout(Duration::from_secs(5));
    }

    pub fn shutdown(&self) {
        let (ack_tx, ack_rx) = std::sync::mpsc::sync_channel(1);
        {
            let mut q = self.shared.state.lock().unwrap_or_else(|p| p.into_inner());
            if !q.closed {
                q.closed = true;
                q.buf.push_back(LogCmd::Shutdown(ack_tx));
                self.shared.not_empty.notify_all();
                self.shared.not_full.notify_all();
            } else {
                drop(ack_tx);
            }
        }
        let _ = ack_rx.recv_timeout(Duration::from_secs(5));
        if let Ok(mut guard) = self.worker.lock() {
            if let Some(handle) = guard.take() {
                let _ = handle.join();
            }
        }
    }
}

impl Drop for AsyncFileLogger {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn global_logger() -> &'static AsyncFileLogger {
    static LOGGER: OnceLock<AsyncFileLogger> = OnceLock::new();
    LOGGER.get_or_init(|| {
        AsyncFileLogger::new(
            crate::log_dir(),
            crate::LOG_FILE_NAME.to_string(),
            crate::LOG_MAX_BYTES,
        )
    })
}

pub fn log(line: &str) {
    global_logger().log_terminal(line);
}

pub fn log_progress(line: &str) {
    global_logger().log_progress(line);
}

pub fn log_terminal(line: &str) {
    global_logger().log_terminal(line);
}

pub fn log_urgent(line: &str) {
    global_logger().log_urgent(line);
}

pub fn flush() {
    global_logger().flush();
}

pub fn shutdown() {
    global_logger().shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;

    #[test]
    fn async_logger_writes_all_lines_rotates_and_flushes() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-logger-test-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let logger = AsyncFileLogger::new(dir.clone(), "anyzip.log", 128 * 1024);
        let total = 3_000usize;
        for i in 0..total {
            logger.log_line(
                &format!("entry #{i:05} payload=0123456789abcdefghijklmnopqrstuvwxyz"),
                i % 500 == 0,
            );
        }
        logger.shutdown();

        let p0 = dir.join("anyzip.log");
        let p1 = dir.join("anyzip.log.1");
        assert!(p0.exists(), "active log must exist");
        assert!(p1.exists(), "rotated log must exist after exceeding max_bytes");
        let content0 = fs::read_to_string(&p0).unwrap();
        assert!(
            content0.contains("entry #02999"),
            "last line must be flushed on shutdown"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f08_logger_preserves_all_terminal_and_urgent_under_8x5000_burst() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-logger-burst-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        for round in 0..3 {
            let name = format!("burst-{round}.log");
            let logger = Arc::new(AsyncFileLogger::new(dir.clone(), name.clone(), 512 * 1024 * 1024));
            let barrier = Arc::new(Barrier::new(8));
            let mut handles = Vec::new();
            for tid in 0..8 {
                let b = Arc::clone(&barrier);
                let l = Arc::clone(&logger);
                handles.push(std::thread::spawn(move || {
                    b.wait();
                    for i in 0..5000 {
                        if i % 5 == 4 {
                            l.log_with_priority(&format!("urgent-end {tid}-{i}"), LogPriority::Urgent);
                        } else if i % 5 == 3 {
                            l.log_with_priority(&format!("normal-end {tid}-{i}"), LogPriority::Terminal);
                        } else {
                            l.log_with_priority(&format!("progress {tid}-{i}"), LogPriority::Progress);
                        }
                    }
                }));
            }
            for h in handles {
                h.join().unwrap();
            }
            logger.flush();
            logger.shutdown();
            let text = fs::read_to_string(dir.join(&name)).unwrap();
            let urgent = text.matches("urgent-end ").count();
            let normal = text.matches("normal-end ").count();
            assert_eq!(urgent, 8000, "round {round}: urgent dropped ({urgent}/8000)");
            assert_eq!(normal, 8000, "round {round}: terminal dropped ({normal}/8000)");
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f08_logger_does_not_block_on_unwritable_dir() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-logger-bad-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        // Create a regular file where the log directory is expected so create_dir_all fails.
        fs::write(&dir, b"not a directory").unwrap();
        let started = Instant::now();
        let logger = AsyncFileLogger::new(dir.clone(), "fail.log", 1024 * 1024);
        for i in 0..6000 {
            logger.log_with_priority(&format!("msg {i}"), LogPriority::Urgent);
        }
        logger.flush();
        logger.shutdown();
        assert!(started.elapsed() < Duration::from_secs(5), "logger blocked on bad disk");
        let _ = fs::remove_file(&dir);
    }

    #[test]
    fn rotation_failure_backs_off_without_dropping_lines() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-logger-rotfail-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("app.log.1").join("blocker")).unwrap();
        let logger = AsyncFileLogger::new(dir.clone(), "app.log", 64);
        for i in 0..20 {
            logger.log_terminal(&format!("retained-entry-{i:02} payload=0123456789"));
        }
        logger.flush();
        logger.shutdown();
        let text = fs::read_to_string(dir.join("app.log")).unwrap();
        for i in 0..20 {
            assert!(
                text.contains(&format!("retained-entry-{i:02}")),
                "missing entry {i}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_failure_on_preexisting_oversized_log_keeps_first_line() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-logger-rotfail-reopen-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(dir.join("app.log.1").join("blocker")).unwrap();
        // Seed an oversized app.log before AsyncFileLogger opens it so the very
        // first write takes the reopen -> needs_rotation() -> rotate() -> false path.
        fs::write(dir.join("app.log"), vec![b'x'; 128]).unwrap();
        let logger = AsyncFileLogger::new(dir.clone(), "app.log", 64);
        logger.log_terminal("first-entry-after-reopen");
        logger.log_terminal("second-entry-after-reopen");
        logger.flush();
        logger.shutdown();
        let text = fs::read_to_string(dir.join("app.log")).unwrap();
        assert!(
            text.contains("first-entry-after-reopen"),
            "first line dropped on failed rotation after reopen"
        );
        assert!(
            text.contains("second-entry-after-reopen"),
            "second line dropped on failed rotation after reopen"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
