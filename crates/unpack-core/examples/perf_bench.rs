//! Phase 2 performance benchmark harness for `anyzip-unpack-core`.
//!
//! Run before optimization:
//!   cargo run --release -p anyzip-unpack-core --example perf_bench -- --mode before --out <path>
//! Run after optimization:
//!   cargo run --release -p anyzip-unpack-core --example perf_bench -- --mode after --out <path>

use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyzip_unpack_core::cancel::{CancelToken, PauseGate};
use anyzip_unpack_core::concurrency::detect_storage_kind;
use anyzip_unpack_core::engine::Engine;
use anyzip_unpack_core::queue::{expand_inputs, run_batch, run_batch_with_index, scan_inputs_streaming};
use anyzip_unpack_core::sevenzip::SevenZip;
use anyzip_unpack_core::split;
use anyzip_unpack_core::types::{ConcurrencyMode, ConflictPolicy, LayoutPolicy, RunConfig, TaskEvent};

const LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;

fn arg_val(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let bytes = state.to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
    out
}

fn create_scan_dir(dir: &Path, count: usize) -> usize {
    fs::create_dir_all(dir).unwrap();
    // Mix regular .zip files with .7z.001/.002 and .zip/.z01 split pairs.
    let mut created = 0usize;
    let mut i = 0usize;
    while created < count {
        if created + 2 <= count && i % 8 == 0 {
            fs::write(dir.join(format!("split7z_{i:04}.7z.001")), b"0123").unwrap();
            fs::write(dir.join(format!("split7z_{i:04}.7z.002")), b"4567").unwrap();
            created += 2;
        } else if created + 2 <= count && i % 8 == 4 {
            fs::write(dir.join(format!("legacy_{i:04}.zip")), b"pk00").unwrap();
            fs::write(dir.join(format!("legacy_{i:04}.z01")), b"pk01").unwrap();
            created += 2;
        } else {
            fs::write(dir.join(format!("archive_{i:04}.zip")), b"zip!").unwrap();
            created += 1;
        }
        i += 1;
    }
    created
}

fn create_small_archives(sz: &SevenZip, dir: &Path, count: usize) -> Vec<PathBuf> {
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    let p1 = pseudo_random_bytes(5 * 1024, 1);
    let p2 = pseudo_random_bytes(5 * 1024, 2);
    let p3 = pseudo_random_bytes(6 * 1024, 3);
    fs::write(src.join("a.bin"), &p1).unwrap();
    fs::write(src.join("b.bin"), &p2).unwrap();
    fs::write(src.join("c.bin"), &p3).unwrap();

    let mut archives = Vec::with_capacity(count);
    for i in 0..count {
        let zip_path = dir.join(format!("small_{i:03}.zip"));
        let status = std::process::Command::new(&sz.exe)
            .args([
                "a",
                "-tzip",
                "-mx=0",
                zip_path.to_str().unwrap(),
                "a.bin",
                "b.bin",
                "c.bin",
            ])
            .current_dir(&src)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "failed to build small archive {i}");
        archives.push(zip_path);
    }
    archives
}

fn create_large_archives(sz: &SevenZip, dir: &Path, count: usize, mb_each: usize) -> Vec<PathBuf> {
    let src = dir.join("src");
    fs::create_dir_all(&src).unwrap();
    let mut archives = Vec::with_capacity(count);
    for i in 0..count {
        let payload = pseudo_random_bytes(mb_each * 1024 * 1024, 100 + i as u64);
        let data_name = format!("big_{i:02}.bin");
        fs::write(src.join(&data_name), &payload).unwrap();
        let zip_path = dir.join(format!("large_{i:02}.zip"));
        let status = std::process::Command::new(&sz.exe)
            .args([
                "a",
                "-tzip",
                "-mx=0",
                zip_path.to_str().unwrap(),
                &data_name,
            ])
            .current_dir(&src)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "failed to build large archive {i}");
        let _ = fs::remove_file(src.join(&data_name));
        archives.push(zip_path);
    }
    archives
}

fn bench_sync_log(dir: &Path, lines: usize) -> serde_json::Value {
    fs::create_dir_all(dir).unwrap();
    let log_path = dir.join("anyzip.log");
    let rotated = dir.join("anyzip.log.1");
    let sample = "progress id=1 percent=42 line=Extracting archive_0001/docs/payload_data_file_example.bin";
    let start = Instant::now();
    for i in 0..lines {
        let _ = fs::create_dir_all(dir);
        let size = fs::metadata(&log_path).map(|m| m.len()).unwrap_or(0);
        if size > LOG_MAX_BYTES {
            let _ = fs::remove_file(&rotated);
            let _ = fs::rename(&log_path, &rotated);
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .unwrap();
        writeln!(f, "2026-12-20T02:30:00.000Z [{i}] {sample}").unwrap();
    }
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let total_lines = [log_path, rotated]
        .iter()
        .filter(|p| p.exists())
        .map(|p| fs::read_to_string(p).unwrap().lines().count())
        .sum::<usize>();
    serde_json::json!({
        "lines": lines,
        "verified_lines": total_lines,
        "elapsed_ms": elapsed_ms,
        "lines_per_sec": (lines as f64) / (elapsed_ms / 1000.0),
    })
}

fn bench_async_log(dir: &Path, lines: usize) -> serde_json::Value {
    // Mirrors gui/src-tauri/src/logger.rs (sync_channel 4096, 64 KiB BufWriter, 2 MiB rotation).
    enum Cmd {
        Line(String),
        Shutdown,
    }
    fs::create_dir_all(dir).unwrap();
    let log_path = dir.join("anyzip.log");
    let rotated = dir.join("anyzip.log.1");
    let (tx, rx) = mpsc::sync_channel::<Cmd>(4096);
    let lp = log_path.clone();
    let rp = rotated.clone();
    let dir_bg = dir.to_path_buf();
    let writer_thread = std::thread::spawn(move || {
        struct St {
            dir: PathBuf,
            lp: PathBuf,
            rp: PathBuf,
            writer: Option<BufWriter<File>>,
            written_bytes: u64,
            buffered_bytes: usize,
        }
        impl St {
            fn ensure_open(&mut self) {
                if self.writer.is_some() {
                    return;
                }
                fs::create_dir_all(&self.dir).unwrap();
                let f = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.lp)
                    .unwrap();
                self.written_bytes = f.metadata().map(|m| m.len()).unwrap_or(0);
                self.writer = Some(BufWriter::with_capacity(64 * 1024, f));
            }
            fn flush(&mut self) {
                if let Some(w) = self.writer.as_mut() {
                    w.flush().unwrap();
                }
                self.buffered_bytes = 0;
            }
            fn handle_line(&mut self, text: &str) {
                if self.written_bytes > LOG_MAX_BYTES {
                    self.flush();
                    self.writer = None;
                    let _ = fs::remove_file(&self.rp);
                    let _ = fs::rename(&self.lp, &self.rp);
                    self.written_bytes = 0;
                }
                self.ensure_open();
                if let Some(w) = self.writer.as_mut() {
                    writeln!(w, "{text}").unwrap();
                    let n = text.len() + 1;
                    self.written_bytes += n as u64;
                    self.buffered_bytes += n;
                    if self.buffered_bytes >= 16 * 1024 {
                        self.flush();
                    }
                }
            }
        }
        let mut st = St {
            dir: dir_bg,
            lp,
            rp,
            writer: None,
            written_bytes: 0,
            buffered_bytes: 0,
        };
        loop {
            match rx.recv_timeout(Duration::from_millis(150)) {
                Ok(Cmd::Line(text)) => {
                    st.handle_line(&text);
                    for _ in 1..128 {
                        match rx.try_recv() {
                            Ok(Cmd::Line(t)) => st.handle_line(&t),
                            Ok(Cmd::Shutdown) => {
                                st.flush();
                                return;
                            }
                            Err(_) => break,
                        }
                    }
                }
                Ok(Cmd::Shutdown) => {
                    st.flush();
                    return;
                }
                Err(RecvTimeoutError::Timeout) => {
                    if st.buffered_bytes > 0 {
                        st.flush();
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    st.flush();
                    return;
                }
            }
        }
    });

    let sample = "progress id=1 percent=42 line=Extracting archive_0001/docs/payload_data_file_example.bin";
    let start = Instant::now();
    for i in 0..lines {
        tx.send(Cmd::Line(format!("2026-12-20T02:30:00.000Z [{i}] {sample}")))
            .unwrap();
    }
    let enqueue_ms = start.elapsed().as_secs_f64() * 1000.0;
    tx.send(Cmd::Shutdown).unwrap();
    writer_thread.join().unwrap();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    let total_lines = [log_path, rotated]
        .iter()
        .filter(|p| p.exists())
        .map(|p| fs::read_to_string(p).unwrap().lines().count())
        .sum::<usize>();
    serde_json::json!({
        "lines": lines,
        "verified_lines": total_lines,
        "enqueue_ms": enqueue_ms,
        "elapsed_ms": elapsed_ms,
        "lines_per_sec": (lines as f64) / (elapsed_ms / 1000.0),
    })
}

async fn run_extract_bench(
    sz: &SevenZip,
    archives: &[PathBuf],
    out_dir: &Path,
    processed_path: &Path,
    mode_cfg: ConcurrencyMode,
    jobs: usize,
    use_index: bool,
) -> (f64, u64, usize) {
    fs::create_dir_all(out_dir).unwrap();
    let mut cfg = RunConfig::default();
    cfg.output_root = Some(out_dir.to_path_buf());
    cfg.conflict = ConflictPolicy::Rename;
    cfg.layout = LayoutPolicy::Folder;
    cfg.jobs = jobs;
    cfg.concurrency_mode = mode_cfg;
    cfg.nested = false;
    cfg.skip_processed = false;
    cfg.processed_path = Some(processed_path.to_path_buf());
    let engine = Arc::new(Engine::new(SevenZip::new(sz.exe.clone()), cfg));
    let t0 = Instant::now();
    let summary = if use_index {
        let index = Arc::new(anyzip_unpack_core::split::SplitIndex::build_for_files(archives));
        run_batch_with_index(
            engine,
            archives.to_vec(),
            index,
            CancelToken::new(),
            Arc::new(PauseGate::new()),
            Arc::new(|_: TaskEvent| {}),
        )
        .await
    } else {
        run_batch(
            engine,
            archives.to_vec(),
            CancelToken::new(),
            Arc::new(PauseGate::new()),
            Arc::new(|_: TaskEvent| {}),
        )
        .await
    };
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    (elapsed_ms, summary.bytes, summary.success)
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = arg_val(&args, "--mode").unwrap_or_else(|| "before".to_string());
    let out_path = arg_val(&args, "--out").map(PathBuf::from);
    let is_after = mode == "after";

    let sz = SevenZip::locate(None).expect("7-Zip required for perf_bench");
    let root = std::env::temp_dir().join(format!(
        "anyzip-phase2-bench-{}-{}",
        mode,
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&root).unwrap();
    let storage_kind = format!("{:?}", detect_storage_kind(&root));
    println!("== perf_bench mode={mode} storage={storage_kind} ==");

    // 1. Scan benchmark: 48, 1024, 4096 files
    let mut scan_results = Vec::new();
    for &count in &[48usize, 1024usize, 4096usize] {
        let dir = root.join(format!("scan_{count}"));
        let actual = create_scan_dir(&dir, count);
        if is_after {
            let t0 = Instant::now();
            let mut dirs_scanned = 0usize;
            let mut chunk_count = 0usize;
            let (entries, index, cancelled) = scan_inputs_streaming(
                std::slice::from_ref(&dir),
                true,
                None,
                256,
                &CancelToken::new(),
                |_chunk, _total, dirs| {
                    dirs_scanned = dirs;
                    chunk_count += 1;
                },
            );
            assert!(!cancelled);
            let t_expand = t0.elapsed().as_secs_f64() * 1000.0;
            let files: Vec<PathBuf> = entries.into_iter().map(|e| e.path).collect();
            let t1 = Instant::now();
            let grouped = split::group_inputs(&files);
            let t_group = t1.elapsed().as_secs_f64() * 1000.0;
            let t2 = Instant::now();
            let mut discovered_families = 0usize;
            // After optimization: run_batch + engine + detect share the single SplitIndex (0 extra read_dir).
            for path in &grouped {
                for _ in 0..3 {
                    if index.lookup_or_discover(path).is_some() {
                        discovered_families += 1;
                    }
                }
            }
            let t_discover = t2.elapsed().as_secs_f64() * 1000.0;
            let total_ms = t_expand + t_group + t_discover;
            scan_results.push(serde_json::json!({
                "file_count": actual,
                "task_count": grouped.len(),
                "expand_ms": t_expand,
                "group_ms": t_group,
                "split_discover_ms": t_discover,
                "total_ms": total_ms,
                "discover_calls": grouped.len() * 3,
                "families_hit": discovered_families / 3,
                "dirs_scanned": dirs_scanned,
                "chunks": chunk_count,
                "estimated_read_dir_calls": index.scanned_dir_count(),
            }));
            println!(
                "[scan {count:>4}] tasks={:>4} expand={:.2}ms group={:.2}ms lookup={:.2}ms total={:.2}ms read_dir={}",
                grouped.len(),
                t_expand,
                t_group,
                t_discover,
                total_ms,
                index.scanned_dir_count()
            );
        } else {
            let t0 = Instant::now();
            let files = expand_inputs(std::slice::from_ref(&dir), true, None);
            let t_expand = t0.elapsed().as_secs_f64() * 1000.0;
            let t1 = Instant::now();
            let grouped = split::group_inputs(&files);
            let t_group = t1.elapsed().as_secs_f64() * 1000.0;
            let t2 = Instant::now();
            let mut discovered_families = 0usize;
            // Simulate baseline: run_batch + engine::process_file + detect::detect each call split::discover
            for path in &grouped {
                for _ in 0..3 {
                    if split::discover(path).is_some() {
                        discovered_families += 1;
                    }
                }
            }
            let t_discover = t2.elapsed().as_secs_f64() * 1000.0;
            let total_ms = t_expand + t_group + t_discover;
            scan_results.push(serde_json::json!({
                "file_count": actual,
                "task_count": grouped.len(),
                "expand_ms": t_expand,
                "group_ms": t_group,
                "split_discover_ms": t_discover,
                "total_ms": total_ms,
                "discover_calls": grouped.len() * 3,
                "families_hit": discovered_families / 3,
                "estimated_read_dir_calls": 1 + grouped.len() * 3,
            }));
            println!(
                "[scan {count:>4}] tasks={:>4} expand={:.2}ms group={:.2}ms discover={:.2}ms total={:.2}ms",
                grouped.len(),
                t_expand,
                t_group,
                t_discover,
                total_ms
            );
        }
    }

    // 2. Small archives benchmark (64 x ~16 KiB)
    let small_dir = root.join("small_pkgs");
    let small_archives = create_small_archives(&sz, &small_dir, 64);
    let (small_ms, small_bytes, small_ok) = run_extract_bench(
        &sz,
        &small_archives,
        &root.join("small_out"),
        &root.join("small-processed.json"),
        ConcurrencyMode::Manual,
        2,
        is_after,
    )
    .await;
    assert_eq!(small_ok, 64, "small batch failed");
    let mut small_res = serde_json::json!({
        "archives": 64,
        "jobs": 2,
        "elapsed_ms": small_ms,
        "archives_per_sec": 64.0 / (small_ms / 1000.0),
        "bytes": small_bytes,
        "success": small_ok,
    });
    println!(
        "[small 64] jobs=2 elapsed={:.2}ms rate={:.2} pkg/s bytes={}",
        small_ms,
        64.0 / (small_ms / 1000.0),
        small_bytes
    );

    let mut small_auto_res = serde_json::Value::Null;
    if is_after {
        let (ms_auto, bytes_auto, ok_auto) = run_extract_bench(
            &sz,
            &small_archives,
            &root.join("small_out_auto"),
            &root.join("small-auto-processed.json"),
            ConcurrencyMode::Auto,
            2,
            true,
        )
        .await;
        assert_eq!(ok_auto, 64, "small auto batch failed");
        small_auto_res = serde_json::json!({
            "archives": 64,
            "mode": "auto",
            "elapsed_ms": ms_auto,
            "archives_per_sec": 64.0 / (ms_auto / 1000.0),
            "bytes": bytes_auto,
            "success": ok_auto,
        });
        small_res["auto"] = small_auto_res.clone();
        println!(
            "[small 64] auto   elapsed={:.2}ms rate={:.2} pkg/s bytes={}",
            ms_auto,
            64.0 / (ms_auto / 1000.0),
            bytes_auto
        );
    }

    // 3. Large archives benchmark (4 x 32 MiB = 128 MiB)
    let large_dir = root.join("large_pkgs");
    let large_archives = create_large_archives(&sz, &large_dir, 4, 32);
    let (large_ms, large_bytes, large_ok) = run_extract_bench(
        &sz,
        &large_archives,
        &root.join("large_out"),
        &root.join("large-processed.json"),
        ConcurrencyMode::Manual,
        2,
        is_after,
    )
    .await;
    assert_eq!(large_ok, 4, "large batch failed");
    let mib = (large_bytes as f64) / (1024.0 * 1024.0);
    let mut large_res = serde_json::json!({
        "archives": 4,
        "jobs": 2,
        "elapsed_ms": large_ms,
        "mib": mib,
        "mib_per_sec": mib / (large_ms / 1000.0),
        "success": large_ok,
    });
    println!(
        "[large  4] jobs=2 elapsed={:.2}ms size={:.1}MiB throughput={:.2} MiB/s",
        large_ms,
        mib,
        mib / (large_ms / 1000.0)
    );
    if is_after {
        let (ms_auto, bytes_auto, ok_auto) = run_extract_bench(
            &sz,
            &large_archives,
            &root.join("large_out_auto"),
            &root.join("large-auto-processed.json"),
            ConcurrencyMode::Auto,
            2,
            true,
        )
        .await;
        assert_eq!(ok_auto, 4, "large auto batch failed");
        let mib_auto = (bytes_auto as f64) / (1024.0 * 1024.0);
        let auto_obj = serde_json::json!({
            "archives": 4,
            "mode": "auto",
            "elapsed_ms": ms_auto,
            "mib": mib_auto,
            "mib_per_sec": mib_auto / (ms_auto / 1000.0),
            "success": ok_auto,
        });
        large_res["auto"] = auto_obj;
        println!(
            "[large  4] auto   elapsed={:.2}ms size={:.1}MiB throughput={:.2} MiB/s",
            ms_auto,
            mib_auto,
            mib_auto / (ms_auto / 1000.0)
        );
    }

    // 4. Logging benchmark (10,000 lines)
    let log_res = if is_after {
        bench_async_log(&root.join("logs"), 10_000)
    } else {
        bench_sync_log(&root.join("logs"), 10_000)
    };
    if is_after {
        println!(
            "[log 10k] enqueue={:.2}ms total={:.2}ms rate={:.0} lines/s verified={}",
            log_res["enqueue_ms"].as_f64().unwrap(),
            log_res["elapsed_ms"].as_f64().unwrap(),
            log_res["lines_per_sec"].as_f64().unwrap(),
            log_res["verified_lines"].as_u64().unwrap(),
        );
    } else {
        println!(
            "[log 10k] elapsed={:.2}ms rate={:.0} lines/s verified={}",
            log_res["elapsed_ms"].as_f64().unwrap(),
            log_res["lines_per_sec"].as_f64().unwrap(),
            log_res["verified_lines"].as_u64().unwrap(),
        );
    }

    let report = serde_json::json!({
        "mode": mode,
        "storage_kind": storage_kind,
        "scan": scan_results,
        "small_archives": small_res,
        "small_archives_auto": small_auto_res,
        "large_archives": large_res,
        "log_io": log_res,
    });
    if let Some(path) = out_path {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
    }

    let _ = fs::remove_dir_all(&root);
}
