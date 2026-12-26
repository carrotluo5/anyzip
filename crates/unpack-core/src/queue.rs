//! Batch driver: streaming folder scanner with single-pass split indexing,
//! bounded task queue, dynamic concurrency control, and isolated worker pool.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::{mpsc, Mutex};

use crate::cancel::{wait_pause_or_cancel, CancelToken, PauseGate};
use crate::concurrency::ConcurrencyController;
use crate::engine::Engine;
use crate::split::{self, SplitFamily, SplitIndex};
use crate::types::{ConcurrencyMode, SplitGroupInfo, Summary, TaskEvent, TaskOutcome, TaskStatus};

pub type Sink = Arc<dyn Fn(TaskEvent) + Send + Sync>;

/// One logical item discovered during recursive input scanning.
/// Sibling split volumes collapse into a single entry carrying `split`.
#[derive(Clone, Debug, Serialize)]
pub struct ScannedEntry {
    pub path: PathBuf,
    pub size: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub split: Option<SplitGroupInfo>,
}

/// Expand files/folders into a deduplicated, sorted file list. `exclude` is a
/// directory skipped during recursion (the run's output root) so a second run
/// does not walk over what the first one extracted.
pub fn expand_inputs(inputs: &[PathBuf], recursive: bool, exclude: Option<&Path>) -> Vec<PathBuf> {
    let (entries, _index, _cancelled) = scan_inputs_streaming(
        inputs,
        recursive,
        exclude,
        usize::MAX,
        &CancelToken::new(),
        |_, _, _| {},
    );
    entries.into_iter().map(|e| e.path).collect()
}

/// Streamingly scan files/folders while building a single-pass [`SplitIndex`].
///
/// Calls `on_batch(chunk, total_found, dirs_scanned)` every `batch_size` files
/// (or at least every 60 ms while scanning). Checks `cancel` between directories
/// and every 128 directory entries so large folder scans cancel promptly.
/// Returns `(sorted_entries, split_index, cancelled)`.
pub fn scan_inputs_streaming<F>(
    inputs: &[PathBuf],
    recursive: bool,
    exclude: Option<&Path>,
    batch_size: usize,
    cancel: &CancelToken,
    on_batch: F,
) -> (Vec<ScannedEntry>, SplitIndex, bool)
where
    F: FnMut(&[ScannedEntry], usize, usize),
{
    scan_inputs_streaming_with_cache(inputs, recursive, exclude, batch_size, None, cancel, on_batch)
}

/// Like [`scan_inputs_streaming`], but reuses fresh per-directory entries from
/// `cached_index` for explicit file inputs and cancels cleanly while indexing.
pub fn scan_inputs_streaming_with_cache<F>(
    inputs: &[PathBuf],
    recursive: bool,
    exclude: Option<&Path>,
    batch_size: usize,
    cached_index: Option<&SplitIndex>,
    cancel: &CancelToken,
    mut on_batch: F,
) -> (Vec<ScannedEntry>, SplitIndex, bool)
where
    F: FnMut(&[ScannedEntry], usize, usize),
{
    let excluded = exclude.and_then(|e| fs::canonicalize(e).ok());
    let batch_cap = batch_size.max(1);
    let mut out: Vec<ScannedEntry> = Vec::new();
    let mut chunk: Vec<ScannedEntry> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut seen_families: HashSet<String> = HashSet::new();
    let mut index = SplitIndex::new();
    let mut dirs_scanned = 0usize;
    let mut last_emit = Instant::now();
    let mut cancelled = false;
    let mut explicit_files: Vec<(PathBuf, u64, PathBuf)> = Vec::new();
    let mut explicit_parents_seen: HashSet<PathBuf> = HashSet::new();
    let mut explicit_file_parents: Vec<PathBuf> = Vec::new();

    // Explicit iterative stack avoids call-stack overflows on deeply nested trees.
    let mut stack: Vec<(PathBuf, bool)> = inputs.iter().rev().cloned().map(|p| (p, true)).collect();

    while let Some((p, is_root)) = stack.pop() {
        if cancel.is_cancelled() {
            cancelled = true;
            break;
        }
        let meta = match fs::symlink_metadata(&p) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            // With recursion off an explicit root folder is still scanned one level
            // deep (its direct files only); descending into its children is what
            // stops here.
            if !recursive && !is_root {
                continue;
            }
            if !is_root {
                if let Some(ex) = excluded.as_deref() {
                    if fs::canonicalize(&p).map(|c| c == ex).unwrap_or(false) {
                        continue;
                    }
                }
            }
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.starts_with(crate::TMP_PREFIX) || name.starts_with(crate::LEGACY_TMP_PREFIX) {
                continue;
            }
            dirs_scanned += 1;
            let mut dir_files: Vec<(PathBuf, u64)> = Vec::new();
            let mut candidate_files: Vec<(PathBuf, u64)> = Vec::new();
            let mut subdirs: Vec<PathBuf> = Vec::new();
            if let Ok(rd) = fs::read_dir(&p) {
                for (entry_idx, entry) in rd.flatten().enumerate() {
                    if entry_idx & 127 == 0 && cancel.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                    let child = entry.path();
                    let ft = match entry.file_type() {
                        Ok(ft) => ft,
                        Err(_) => continue,
                    };
                    if ft.is_dir() {
                        if recursive {
                            subdirs.push(child);
                        }
                        continue;
                    }
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    dir_files.push((child.clone(), size));
                    let file_name = entry.file_name().to_string_lossy().to_string();
                    if file_name.starts_with(crate::TMP_PREFIX)
                        || file_name.starts_with(crate::LEGACY_TMP_PREFIX)
                        || file_name == ".DS_Store"
                    {
                        continue;
                    }
                    candidate_files.push((child, size));
                }
            }
            if cancelled {
                break;
            }
            index.ingest_directory_entries(&p, &dir_files);
            let dir_key = crate::util::normalize_path_key(&p);
            for (child, size) in candidate_files {
                if cancel.is_cancelled() {
                    cancelled = true;
                    break;
                }
                let maybe_fam = index.lookup_with_dir_key(&child, &dir_key);
                let item = if let Some(fam) = maybe_fam {
                    let fid = fam.family_id();
                    if !seen_families.insert(fid) {
                        continue;
                    }
                    let rep_path = fam
                        .representative_path()
                        .map(Path::to_path_buf)
                        .unwrap_or(child);
                    if !seen.insert(rep_path.clone()) {
                        continue;
                    }
                    ScannedEntry {
                        path: rep_path,
                        size: fam.total_bytes,
                        split: Some(fam.to_group_info()),
                    }
                } else {
                    if !seen.insert(child.clone()) {
                        continue;
                    }
                    ScannedEntry {
                        path: child,
                        size,
                        split: None,
                    }
                };
                out.push(item.clone());
                chunk.push(item);
                if chunk.len() >= batch_cap
                    || (last_emit.elapsed() >= Duration::from_millis(60) && !chunk.is_empty())
                {
                    on_batch(&chunk, out.len(), dirs_scanned);
                    chunk.clear();
                    last_emit = Instant::now();
                    if cancel.is_cancelled() {
                        cancelled = true;
                        break;
                    }
                }
            }
            if cancelled {
                break;
            }
            for sub in subdirs.into_iter().rev() {
                stack.push((sub, false));
            }
        } else {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if name.starts_with(crate::TMP_PREFIX)
                || name.starts_with(crate::LEGACY_TMP_PREFIX)
                || name == ".DS_Store"
            {
                continue;
            }
            let size = meta.len();
            let parent = p
                .parent()
                .filter(|par| !par.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf();
            if explicit_parents_seen.insert(parent.clone()) {
                explicit_file_parents.push(parent.clone());
            }
            explicit_files.push((p, size, parent));
        }
    }

    if !cancelled && !explicit_files.is_empty() {
        for parent in &explicit_file_parents {
            if cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            if !index.is_dir_scanned(parent) {
                let reused = cached_index.is_some_and(|c| index.copy_dir_from(c, parent));
                if !reused && index.index_directory_cancellable(parent, cancel) {
                    cancelled = true;
                    break;
                }
            }
        }
        let mut parent_dir_keys: std::collections::HashMap<PathBuf, PathBuf> =
            std::collections::HashMap::new();
        for (p, size, parent) in explicit_files {
            if cancelled || cancel.is_cancelled() {
                cancelled = true;
                break;
            }
            let dir_key = parent_dir_keys
                .entry(parent.clone())
                .or_insert_with(|| crate::util::normalize_path_key(&parent));
            let item = if let Some(fam) = index.lookup_with_dir_key(&p, dir_key) {
                let fid = fam.family_id();
                if !seen_families.insert(fid) {
                    continue;
                }
                let rep_path = fam
                    .representative_path()
                    .map(Path::to_path_buf)
                    .unwrap_or(p);
                if !seen.insert(rep_path.clone()) {
                    continue;
                }
                ScannedEntry {
                    path: rep_path,
                    size: fam.total_bytes,
                    split: Some(fam.to_group_info()),
                }
            } else {
                if !seen.insert(p.clone()) {
                    continue;
                }
                ScannedEntry {
                    path: p,
                    size,
                    split: None,
                }
            };
            out.push(item.clone());
            chunk.push(item);
            if chunk.len() >= batch_cap
                || (last_emit.elapsed() >= Duration::from_millis(60) && !chunk.is_empty())
            {
                on_batch(&chunk, out.len(), dirs_scanned);
                chunk.clear();
                last_emit = Instant::now();
            }
        }
    }
    if !chunk.is_empty() {
        on_batch(&chunk, out.len(), dirs_scanned);
        chunk.clear();
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    (out, index, cancelled)
}

/// A task outcome that should halt the rest of the batch when
/// `stop_on_error` is enabled.
fn is_fatal(status: Option<TaskStatus>) -> bool {
    matches!(
        status,
        Some(TaskStatus::Failed) | Some(TaskStatus::NeedsPassword)
    )
}

struct QueuedTask {
    id: u64,
    path: PathBuf,
    split: Option<Arc<SplitFamily>>,
    size: u64,
}

/// Run every file through the engine with bounded queueing and configurable
/// manual or storage-aware auto concurrency.
///
/// * `stop_on_error` — after the first Failed / NeedsPassword outcome no new
///   task is started; remaining files are reported as Cancelled. Tasks that
///   are already running finish naturally.
/// * A panicking task must never take the batch down: the join error is turned
///   into a Failed outcome (and counts towards `stop_on_error`).
/// * The processed-fingerprint store is flushed once the batch ends, only when
///   `skip_processed` is enabled, `!dry_run`, and mutated.
pub async fn run_batch(
    engine: Arc<Engine>,
    files: Vec<PathBuf>,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
    sink: Sink,
) -> Summary {
    let index = Arc::new(SplitIndex::build_for_files(&files));
    run_batch_with_index(engine, files, index, cancel, gate, sink).await
}

/// Same as [`run_batch`], reusing a pre-built [`SplitIndex`] from scanning so
/// directories are never traversed more than once per batch.
pub async fn run_batch_with_index(
    engine: Arc<Engine>,
    files: Vec<PathBuf>,
    split_index: Arc<SplitIndex>,
    cancel: CancelToken,
    gate: Arc<PauseGate>,
    sink: Sink,
) -> Summary {
    let started = Instant::now();
    let stop_on_error = engine.cfg.stop_on_error;
    let grouped = split::group_inputs(&files);

    let mut tasks: Vec<QueuedTask> = Vec::with_capacity(grouped.len());
    let mut seen_families: HashSet<String> = HashSet::new();
    let mut total_size: u64 = 0;
    for file in grouped {
        let family = split_index.lookup_or_discover(&file);
        if let Some(fam) = &family {
            if !seen_families.insert(fam.family_id()) {
                continue;
            }
        }
        let id = (tasks.len() + 1) as u64;
        let size = match &family {
            Some(fam) => fam.total_bytes,
            None => split_index
                .file_size(&file)
                .unwrap_or_else(|| fs::metadata(&file).map(|m| m.len()).unwrap_or(0)),
        };
        total_size = total_size.saturating_add(size);
        tasks.push(QueuedTask {
            id,
            path: file,
            split: family,
            size,
        });
    }

    let avg_task_bytes = if tasks.is_empty() {
        0
    } else {
        total_size / (tasks.len() as u64)
    };
    let probe_path = engine
        .cfg
        .output_root
        .as_deref()
        .or_else(|| tasks.first().and_then(|t| t.path.parent()))
        .unwrap_or_else(|| Path::new("."));
    let controller = ConcurrencyController::new_for_path(
        engine.cfg.concurrency_mode,
        engine.cfg.jobs,
        probe_path,
        avg_task_bytes,
    );
    if engine.cfg.concurrency_mode == ConcurrencyMode::Auto {
        sink(TaskEvent::Log {
            line: format!("调度策略：{}", controller.describe()),
        });
    }

    let worker_slots = controller.max_concurrency().clamp(1, 8);
    let queue_cap = (worker_slots * 4).clamp(16, 64);
    let (tx, rx) = mpsc::channel::<QueuedTask>(queue_cap);
    let rx = Arc::new(Mutex::new(rx));
    let pending_count = Arc::new(AtomicUsize::new(tasks.len()));
    let stopped = Arc::new(AtomicBool::new(false));
    let outcomes: Arc<Mutex<Vec<TaskOutcome>>> =
        Arc::new(Mutex::new(Vec::with_capacity(tasks.len())));

    // Fixed bounded worker pool avoids spawning 10,000 Tokio tasks up front.
    let mut workers = Vec::with_capacity(worker_slots);
    for _ in 0..worker_slots {
        let rx = Arc::clone(&rx);
        let engine = Arc::clone(&engine);
        let cancel = cancel.clone();
        let gate = Arc::clone(&gate);
        let sink = Arc::clone(&sink);
        let controller = Arc::clone(&controller);
        let stopped = Arc::clone(&stopped);
        let pending_count = Arc::clone(&pending_count);
        let outcomes = Arc::clone(&outcomes);
        workers.push(tokio::spawn(async move {
            loop {
                let maybe_task = {
                    let mut guard = rx.lock().await;
                    guard.recv().await
                };
                let Some(task) = maybe_task else {
                    break;
                };
                if stop_on_error && stopped.load(Ordering::SeqCst) {
                    let outcome = TaskOutcome {
                        task_id: task.id,
                        status: Some(TaskStatus::Cancelled),
                        path: task.path,
                        reason: Some("前序任务失败，已停止派发（stop_on_error）".to_string()),
                        ..Default::default()
                    };
                    sink(TaskEvent::TaskFinished {
                        id: task.id,
                        outcome: outcome.clone(),
                    });
                    pending_count.fetch_sub(1, Ordering::Relaxed);
                    outcomes.lock().await.push(outcome);
                    continue;
                }
                if !wait_pause_or_cancel(&gate, &cancel).await {
                    let outcome = TaskOutcome {
                        task_id: task.id,
                        status: Some(TaskStatus::Cancelled),
                        path: task.path,
                        reason: Some("已取消".to_string()),
                        ..Default::default()
                    };
                    sink(TaskEvent::TaskFinished {
                        id: task.id,
                        outcome: outcome.clone(),
                    });
                    pending_count.fetch_sub(1, Ordering::Relaxed);
                    outcomes.lock().await.push(outcome);
                    continue;
                }
                let Some(_permit) = controller.acquire(task.size, &cancel).await else {
                    let outcome = TaskOutcome {
                        task_id: task.id,
                        status: Some(TaskStatus::Cancelled),
                        path: task.path,
                        reason: Some("已取消".to_string()),
                        ..Default::default()
                    };
                    sink(TaskEvent::TaskFinished {
                        id: task.id,
                        outcome: outcome.clone(),
                    });
                    pending_count.fetch_sub(1, Ordering::Relaxed);
                    outcomes.lock().await.push(outcome);
                    continue;
                };
                if stop_on_error && stopped.load(Ordering::SeqCst) {
                    drop(_permit);
                    let outcome = TaskOutcome {
                        task_id: task.id,
                        status: Some(TaskStatus::Cancelled),
                        path: task.path,
                        reason: Some("前序任务失败，已停止派发（stop_on_error）".to_string()),
                        ..Default::default()
                    };
                    sink(TaskEvent::TaskFinished {
                        id: task.id,
                        outcome: outcome.clone(),
                    });
                    pending_count.fetch_sub(1, Ordering::Relaxed);
                    outcomes.lock().await.push(outcome);
                    continue;
                }

                let task_id = task.id;
                let task_path = task.path.clone();
                let task_size = task.size;
                let task_split = task.split;
                let engine_run = Arc::clone(&engine);
                let cancel_run = cancel.clone();
                let gate_run = Arc::clone(&gate);
                let sink_run = Arc::clone(&sink);
                let join_res = tokio::spawn(async move {
                    let mut emit = |e: TaskEvent| sink_run(e);
                    engine_run
                        .process_file_with_split(
                            task_id,
                            &task_path,
                            Some(task_split),
                            &cancel_run,
                            &gate_run,
                            &mut emit,
                        )
                        .await
                })
                .await;

                let outcome = match join_res {
                    Ok(outcome) => outcome,
                    Err(join_err) => {
                        let (status, reason) = if join_err.is_panic() {
                            (
                                TaskStatus::Failed,
                                "任务内部错误（已隔离 panic），标记失败",
                            )
                        } else {
                            (TaskStatus::Cancelled, "任务被中止")
                        };
                        TaskOutcome {
                            task_id,
                            status: Some(status),
                            path: task.path,
                            reason: Some(reason.to_string()),
                            ..Default::default()
                        }
                    }
                };
                let left = pending_count.fetch_sub(1, Ordering::Relaxed).saturating_sub(1);
                let fatal = is_fatal(outcome.status);
                controller.report_completion(
                    task_size,
                    outcome.bytes,
                    outcome.elapsed_ms,
                    fatal,
                    left,
                );
                sink(TaskEvent::TaskFinished {
                    id: task_id,
                    outcome: outcome.clone(),
                });
                if stop_on_error && fatal {
                    stopped.store(true, Ordering::SeqCst);
                }
                outcomes.lock().await.push(outcome);
            }
        }));
    }

    // Dispatch tasks sequentially into the bounded channel.
    for task in tasks {
        sink(TaskEvent::TaskQueued {
            id: task.id,
            path: task.path.clone(),
            size: task.size,
            split: task.split.as_ref().map(|f| f.to_group_info()),
        });
        if stop_on_error && stopped.load(Ordering::SeqCst) {
            let outcome = TaskOutcome {
                task_id: task.id,
                status: Some(TaskStatus::Cancelled),
                path: task.path,
                reason: Some("前序任务失败，已停止派发（stop_on_error）".to_string()),
                ..Default::default()
            };
            sink(TaskEvent::TaskFinished {
                id: task.id,
                outcome: outcome.clone(),
            });
            pending_count.fetch_sub(1, Ordering::Relaxed);
            outcomes.lock().await.push(outcome);
            continue;
        }
        if cancel.is_cancelled() {
            let outcome = TaskOutcome {
                task_id: task.id,
                status: Some(TaskStatus::Cancelled),
                path: task.path,
                reason: Some("已取消".to_string()),
                ..Default::default()
            };
            sink(TaskEvent::TaskFinished {
                id: task.id,
                outcome: outcome.clone(),
            });
            pending_count.fetch_sub(1, Ordering::Relaxed);
            outcomes.lock().await.push(outcome);
            continue;
        }
        tokio::select! {
            res = tx.reserve() => match res {
                Ok(permit) => permit.send(task),
                Err(_) => {
                    let outcome = TaskOutcome {
                        task_id: task.id,
                        status: Some(TaskStatus::Cancelled),
                        path: task.path,
                        reason: Some("任务调度已关闭".to_string()),
                        ..Default::default()
                    };
                    sink(TaskEvent::TaskFinished {
                        id: task.id,
                        outcome: outcome.clone(),
                    });
                    pending_count.fetch_sub(1, Ordering::Relaxed);
                    outcomes.lock().await.push(outcome);
                }
            },
            _ = cancel.wait_cancelled() => {
                let outcome = TaskOutcome {
                    task_id: task.id,
                    status: Some(TaskStatus::Cancelled),
                    path: task.path,
                    reason: Some("已取消".to_string()),
                    ..Default::default()
                };
                sink(TaskEvent::TaskFinished {
                    id: task.id,
                    outcome: outcome.clone(),
                });
                pending_count.fetch_sub(1, Ordering::Relaxed);
                outcomes.lock().await.push(outcome);
            }
        }
    }
    drop(tx);

    for worker in workers {
        let _ = worker.await;
    }

    // Flush the processed fingerprints once per batch when dirty. With
    // skip_processed off (the default) or dry-run active, nothing is written.
    if engine.cfg.skip_processed && !engine.cfg.dry_run {
        engine.save_processed().await;
    }

    let mut summary = Summary::default();
    let mut final_outcomes = outcomes.lock().await;
    final_outcomes.sort_by_key(|o| o.task_id);
    for o in final_outcomes.iter() {
        summary.record(o);
    }
    summary.elapsed_ms = started.elapsed().as_millis() as u64;
    summary
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sevenzip::SevenZip;
    use crate::types::RunConfig;

    /// `--no-recursive` still treats an explicitly given folder as input: scan
    /// its direct files, but never descend into its subfolders.
    #[test]
    fn non_recursive_root_scan_collects_direct_files_only() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-queue-recursive-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("top.zip"), b"x").unwrap();
        fs::write(dir.join("sub").join("inner.zip"), b"x").unwrap();

        let direct = expand_inputs(std::slice::from_ref(&dir), false, None);
        assert_eq!(direct, vec![dir.join("top.zip")]);

        let deep = expand_inputs(std::slice::from_ref(&dir), true, None);
        assert_eq!(deep.len(), 2, "recursive scan: {deep:?}");

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn streaming_scan_batches_and_cancels_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-queue-stream-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        for i in 0..300 {
            fs::write(dir.join(format!("file_{i:04}.zip")), b"zip").unwrap();
        }
        let mut batches = 0usize;
        let (entries, index, cancelled) = scan_inputs_streaming(
            std::slice::from_ref(&dir),
            true,
            None,
            64,
            &CancelToken::new(),
            |chunk, _, _| {
                assert!(!chunk.is_empty());
                batches += 1;
            },
        );
        assert!(!cancelled);
        assert_eq!(entries.len(), 300);
        assert!(batches >= 4, "expected batched callbacks, got {batches}");
        assert!(index.is_dir_scanned(&dir));

        let cancel = CancelToken::new();
        let (_partial, _idx, was_cancelled) = scan_inputs_streaming(
            std::slice::from_ref(&dir),
            true,
            None,
            32,
            &cancel,
            |_, _, _| {
                cancel.cancel();
            },
        );
        assert!(was_cancelled, "scan must honor cancel token");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fatal_statuses() {
        assert!(is_fatal(Some(TaskStatus::Failed)));
        assert!(is_fatal(Some(TaskStatus::NeedsPassword)));
        assert!(!is_fatal(Some(TaskStatus::Success)));
        assert!(!is_fatal(Some(TaskStatus::PartialSuccess)));
        assert!(!is_fatal(Some(TaskStatus::Skipped)));
        assert!(!is_fatal(Some(TaskStatus::Cancelled)));
        assert!(!is_fatal(None));
    }

    #[tokio::test]
    async fn stop_on_error_marks_remaining_cancelled() {
        let dir =
            std::env::temp_dir().join(format!("paranoia-queue-{}", uuid::Uuid::new_v4().simple()));
        fs::create_dir_all(&dir).unwrap();
        let sz = SevenZip::new(PathBuf::from("/definitely/not/7z-exe"));
        let mut cfg = RunConfig::default();
        cfg.jobs = 1;
        cfg.stop_on_error = true;
        cfg.skip_processed = false;
        cfg.nested = false;
        cfg.output_root = Some(dir.join("out"));
        cfg.processed_path = Some(dir.join("processed.json"));
        let engine = Arc::new(Engine::new(sz, cfg));
        // Nonexistent inputs fail at the detect step (metadata error), which is
        // enough to exercise the stop-on-error path without a 7-Zip binary.
        let files = vec![dir.join("a.enc"), dir.join("b.enc"), dir.join("c.enc")];
        let sink: Sink = Arc::new(|_: TaskEvent| {});
        let summary = run_batch(
            engine,
            files,
            CancelToken::new(),
            Arc::new(PauseGate::new()),
            sink,
        )
        .await;
        assert_eq!(summary.total, 3);
        assert_eq!(summary.failed, 1);
        assert_eq!(summary.cancelled, 2);
        assert_eq!(summary.success, 0);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The processed store is only persisted when `skip_processed` is enabled AND
    /// at least one task succeeded completely (failures must never create processed.json).
    #[tokio::test]
    async fn processed_file_is_only_saved_when_skip_is_enabled() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-queue-processed-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let missing_files = vec![dir.join("a.enc")];

        for skip in [false, true] {
            let tag = if skip { "fail-skip" } else { "fail-noskip" };
            let processed_path = dir.join(format!("{tag}.json"));
            let mut cfg = RunConfig::default();
            cfg.jobs = 1;
            cfg.nested = false;
            cfg.skip_processed = skip;
            cfg.output_root = Some(dir.join(format!("out-{tag}")));
            cfg.processed_path = Some(processed_path.clone());
            let engine = Arc::new(Engine::new(
                SevenZip::new(PathBuf::from("/definitely/not/7z-exe")),
                cfg,
            ));
            let sink: Sink = Arc::new(|_: TaskEvent| {});
            let summary = run_batch(
                engine,
                missing_files.clone(),
                CancelToken::new(),
                Arc::new(PauseGate::new()),
                sink,
            )
            .await;
            assert_eq!(summary.failed, 1);
            assert!(
                !processed_path.exists(),
                "failed batch with skip_processed={skip} must not create processed.json"
            );
        }

        if let Ok(sz) = SevenZip::locate(None) {
            fs::write(dir.join("ok.txt"), b"ok").unwrap();
            assert!(std::process::Command::new(&sz.exe)
                .args(["a", "-tzip", "-mx=0", "ok.zip", "ok.txt"])
                .current_dir(&dir)
                .status()
                .unwrap()
                .success());
            let archive = dir.join("ok.zip");
            let processed_path = dir.join("ok-skip.json");
            let out_dir = dir.join("out-ok");
            fs::create_dir_all(&out_dir).unwrap();
            let mut cfg = RunConfig::default();
            cfg.jobs = 1;
            cfg.nested = false;
            cfg.skip_processed = true;
            cfg.output_root = Some(out_dir);
            cfg.processed_path = Some(processed_path.clone());
            let engine = Arc::new(Engine::new(sz, cfg));
            let summary = run_batch(
                engine,
                vec![archive],
                CancelToken::new(),
                Arc::new(PauseGate::new()),
                Arc::new(|_: TaskEvent| {}),
            )
            .await;
            assert_eq!(summary.success, 1);
            assert!(
                processed_path.exists(),
                "complete success with skip_processed=true must persist processed.json"
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_scan_deduplicates_split_families_and_attaches_group_info() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-queue-split-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let sub_a = dir.join("dirA");
        let sub_b = dir.join("dirB");
        fs::create_dir_all(&sub_a).unwrap();
        fs::create_dir_all(&sub_b).unwrap();
        fs::write(sub_a.join("demo.7z.001"), b"aaaa").unwrap();
        fs::write(sub_a.join("demo.7z.002"), b"bbbb").unwrap();
        fs::write(sub_b.join("demo.7z.001"), b"cccccc").unwrap();
        fs::write(sub_b.join("demo.7z.002"), b"dddddd").unwrap();
        fs::write(dir.join("solo.zip"), b"zz").unwrap();

        let (entries, _idx, cancelled) = scan_inputs_streaming(
            std::slice::from_ref(&dir),
            true,
            None,
            64,
            &CancelToken::new(),
            |_, _, _| {},
        );
        assert!(!cancelled);
        assert_eq!(entries.len(), 3, "expected 2 split families + 1 solo, got {entries:?}");
        let splits: Vec<_> = entries.iter().filter_map(|e| e.split.as_ref()).collect();
        assert_eq!(splits.len(), 2);
        assert_ne!(splits[0].family_id, splits[1].family_id);
        assert!(splits.iter().all(|s| s.volumes.len() == 2));
        let mut totals: Vec<u64> = splits.iter().map(|s| s.total_bytes).collect();
        totals.sort();
        assert_eq!(totals, vec![8, 12]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f12_cached_index_avoids_re_reading_unchanged_dir_and_refreshes_on_added_volume() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-queue-cache-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let v1 = dir.join("pack.7z.001");
        fs::write(&v1, b"1111").unwrap();

        let (e1, cached, c1) = scan_inputs_streaming_with_cache(
            std::slice::from_ref(&v1),
            false,
            None,
            64,
            None,
            &CancelToken::new(),
            |_, _, _| {},
        );
        assert!(!c1);
        assert_eq!(e1.len(), 1);
        assert_eq!(cached.dir_read_count(), 1);

        // Reuse unchanged cached index: zero read_dir calls.
        let (e2, reused, c2) = scan_inputs_streaming_with_cache(
            std::slice::from_ref(&v1),
            false,
            None,
            64,
            Some(&cached),
            &CancelToken::new(),
            |_, _, _| {},
        );
        assert!(!c2);
        assert_eq!(e2.len(), 1);
        assert_eq!(reused.dir_read_count(), 0);
        assert_eq!(e2[0].split.as_ref().unwrap().volumes.len(), 1);

        // Adding a sibling volume invalidates freshness via directory mtime.
        std::thread::sleep(Duration::from_millis(20));
        let v2 = dir.join("pack.7z.002");
        fs::write(&v2, b"2222").unwrap();
        let (e3, refreshed, c3) = scan_inputs_streaming_with_cache(
            std::slice::from_ref(&v1),
            false,
            None,
            64,
            Some(&cached),
            &CancelToken::new(),
            |_, _, _| {},
        );
        assert!(!c3);
        assert_eq!(e3.len(), 1);
        assert_eq!(refreshed.dir_read_count(), 1);
        assert_eq!(e3[0].split.as_ref().unwrap().volumes.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn f12_indexing_respects_cancel_token() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-queue-cancel-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("a.zip");
        fs::write(&f, b"x").unwrap();
        let cancel = CancelToken::new();
        cancel.cancel();
        let (entries, idx, cancelled) = scan_inputs_streaming_with_cache(
            &[f],
            false,
            None,
            64,
            None,
            &cancel,
            |_, _, _| {},
        );
        assert!(cancelled);
        assert!(entries.is_empty());
        assert_eq!(idx.dir_read_count(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_skips_current_and_legacy_staging_prefixes() {
        let dir = std::env::temp_dir().join(format!(
            "anyzip-queue-staging-skip-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(dir.join(".anyzip-tmp-1")).unwrap();
        fs::create_dir_all(dir.join(".upzip-tmp-2")).unwrap();
        fs::write(dir.join(".anyzip-tmp-1").join("staged.zip"), b"x").unwrap();
        fs::write(dir.join(".upzip-tmp-2").join("staged.zip"), b"x").unwrap();
        fs::write(dir.join(".upzip-tmp-file"), b"x").unwrap();
        fs::write(dir.join("real.zip"), b"ok").unwrap();

        let (entries, _, cancelled) = scan_inputs_streaming(
            std::slice::from_ref(&dir),
            true,
            None,
            64,
            &CancelToken::new(),
            |_, _, _| {},
        );
        assert!(!cancelled);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, dir.join("real.zip"));

        let (explicit, _, _) = scan_inputs_streaming(
            &[dir.join(".upzip-tmp-file"), dir.join("real.zip")],
            false,
            None,
            64,
            &CancelToken::new(),
            |_, _, _| {},
        );
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].path, dir.join("real.zip"));
        let _ = fs::remove_dir_all(&dir);
    }
}
