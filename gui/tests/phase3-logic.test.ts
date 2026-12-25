import assert from "node:assert/strict";
import test from "node:test";

import { ScanLifecycleManager } from "../src/scan-lifecycle.ts";
import { canAutoCloseQuickPopup, computeBatchPercent } from "../src/task-logic.ts";
import { TaskIndex } from "../src/task-store.ts";
import { BatchThroughputMeter } from "../src/throughput.ts";
import {
  DEFAULT_SETTINGS,
  type ConflictMode,
  type QuickDonePayload,
  type SplitGroupInfo,
} from "../src/types.ts";
import { conflictLabel, formatEta, formatSpeed, humanBytes, normalizeSettings } from "../src/utils.ts";
import { VariableHeightIndex } from "../src/virtual-list.ts";

test("BatchThroughputMeter smooths speed/ETA, pauses cleanly, and keeps nested totals monotonic", () => {
  const meter = new BatchThroughputMeter();
  meter.reset(0);
  meter.registerTask("a", 1000, 0);
  meter.registerTask("b", 1000, 0);

  // During warm-up (< 500 ms and < 2 samples), snapshot reports estimating.
  meter.updateProgress("a", 200, 1000, 200);
  const warm = meter.snapshot(200);
  assert.equal(warm.estimating, true);
  assert.equal(warm.etaSeconds, null);

  // After warm-up with 2+ samples, speed and ETA stabilize.
  meter.updateProgress("a", 500, 1000, 500);
  meter.updateProgress("b", 300, 1000, 800);
  const s1 = meter.snapshot(800);
  assert.equal(s1.estimating, false);
  assert.equal(s1.totalKnown, true);
  assert.equal(s1.processedBytes, 800);
  assert.equal(s1.totalBytes, 2000);
  assert.ok(s1.speedBps > 0, `expected speed > 0, got ${s1.speedBps}`);
  assert.ok(s1.etaSeconds !== null && s1.etaSeconds > 0, `expected eta > 0, got ${s1.etaSeconds}`);

  // Pause freezes speed & ETA and excludes paused duration.
  meter.setPaused(true, 1000);
  const paused = meter.snapshot(10_000);
  assert.equal(paused.paused, true);
  assert.equal(paused.speedBps, 0);
  assert.equal(paused.etaSeconds, null);

  meter.setPaused(false, 10_000);
  meter.updateProgress("a", 650, 1000, 10_300);
  const resumed = meter.snapshot(10_300);
  assert.equal(resumed.paused, false);
  assert.ok(resumed.speedBps > 100, `speed should not collapse across pause, got ${resumed.speedBps}`);

  // Nested layer keeps byte totals monotonic and marks total unknown until inner size arrives.
  const beforeNested = resumed.processedBytes;
  meter.onNestedLayer("a", 10_400);
  meter.updateProgress("a", 100, null, 10_700);
  const nestedUnknown = meter.snapshot(10_700);
  assert.ok(nestedUnknown.processedBytes >= beforeNested);
  assert.equal(nestedUnknown.totalKnown, false);
  assert.equal(nestedUnknown.estimating, true);
  assert.equal(nestedUnknown.etaSeconds, null);

  // Supplying inner layer total restores ETA calculation.
  meter.updateProgress("a", 250, 500, 11_000);
  const nestedKnown = meter.snapshot(11_000);
  assert.equal(nestedKnown.totalKnown, true);
  assert.equal(nestedKnown.totalBytes, 2150); // a: 650 offset + 500 layer + b: 1000
  assert.equal(nestedKnown.processedBytes, 1200); // a: 650 + 250 + b: 300
  assert.equal(nestedKnown.estimating, false);
});

test("TaskIndex merges split families, re-keys to volume 1, requeues on appended volume, and isolates dirs", () => {
  const store = new TaskIndex();

  const makeSplit = (
    dir: string,
    volumes: Array<{ index: number; name: string; size: number }>,
    missingFirst: boolean,
    missingHint: string | null,
  ): SplitGroupInfo => ({
    familyId: `${dir}|demo.7z|SevenZip|Numbered|false`,
    displayName: "demo.7z",
    format: "7z",
    encrypted: false,
    volumes: volumes.map((v) => ({ ...v, path: `${dir}\\${v.name}` })),
    expectedVolumes: 2,
    missingFirst,
    missingHint,
    totalBytes: volumes.reduce((acc, v) => acc + v.size, 0),
  });

  // Start with only volume 2 in dirA, plus same-named family in dirB.
  const dirAOnly2 = makeSplit("D:\\dirA", [{ index: 2, name: "demo.7z.002", size: 200 }], true, "缺少首卷/主卷：demo.7z.001");
  const dirBFull = makeSplit(
    "D:\\dirB",
    [
      { index: 1, name: "demo.7z.001", size: 300 },
      { index: 2, name: "demo.7z.002", size: 400 },
    ],
    false,
    null,
  );
  const r1 = store.addBatch([
    { path: "D:\\dirA\\demo.7z.002", size: 200, split: dirAOnly2 },
    { path: "D:\\dirB\\demo.7z.001", size: 300, split: dirBFull },
  ]);
  assert.equal(r1.added, 2);
  assert.equal(store.size, 2);

  // Mark dirA task failed, then append volume 1 -> must collapse into same logical task,
  // re-key to volume 1, update total bytes, and requeue automatically.
  store.setIdMapping(10, "D:\\dirA\\demo.7z.002");
  store.patchById(10, { phase: "done", status: "failed", reason: "缺少首卷" });

  const dirAFull = makeSplit(
    "D:\\dirA",
    [
      { index: 1, name: "demo.7z.001", size: 500 },
      { index: 2, name: "demo.7z.002", size: 200 },
    ],
    false,
    null,
  );
  const r2 = store.addBatch([{ path: "D:\\dirA\\demo.7z.001", size: 500, split: dirAFull }]);
  assert.equal(r2.added, 0);
  assert.equal(r2.requeued, 1);
  assert.equal(store.size, 2);
  assert.equal(store.get("D:\\dirA\\demo.7z.002"), undefined);
  const merged = store.get("D:\\dirA\\demo.7z.001");
  assert.ok(merged);
  assert.equal(merged.phase, "queued");
  assert.equal(merged.size, 700);
  assert.equal(merged.splitGroup?.volumes.length, 2);
  assert.equal(store.keyForId(10), "D:\\dirA\\demo.7z.001");

  // Completing the merged split task hits 100% cleanly and keeps dirB isolated.
  store.patchByKey("D:\\dirA\\demo.7z.001", { phase: "done", status: "success", percent: 100 });
  assert.equal(store.get("D:\\dirA\\demo.7z.001")?.percent, 100);
  assert.equal(store.get("D:\\dirB\\demo.7z.001")?.phase, "queued");
});

test("normalizeSettings accepts all 6 conflict modes and falls back safely", () => {
  const modes: ConflictMode[] = [
    "rename",
    "skip",
    "overwrite",
    "overwrite_older",
    "keep_larger",
    "ask",
  ];
  for (const mode of modes) {
    const s = normalizeSettings({ ...DEFAULT_SETTINGS, conflict: mode });
    assert.equal(s.conflict, mode);
    assert.ok(conflictLabel(mode).length > 0);
  }
  const fallback = normalizeSettings({
    ...DEFAULT_SETTINGS,
    conflict: "invalid_mode" as ConflictMode,
  });
  assert.equal(fallback.conflict, "rename");
  assert.equal(formatSpeed(0), "计算中…");
  assert.equal(formatSpeed(2 * 1024 * 1024), "2.0 MB/s");
  assert.equal(formatEta(null), "估算中…");
  assert.equal(formatEta(45), "剩余 45 秒");
  assert.equal(formatEta(125), "剩余 2 分 5 秒");
});

test("canAutoCloseQuickPopup forbids auto-close when nestedPending is present", () => {
  const base: QuickDonePayload = {
    summary: {
      total: 1,
      success: 1,
      partial_success: 0,
      skipped: 0,
      needs_password: 0,
      failed: 0,
      cancelled: 0,
      bytes: 100,
      elapsed_ms: 10,
    },
    openTargets: ["D:\\out"],
    deletedCount: 0,
    deleteErrors: [],
    outcomes: [
      {
        path: "D:\\outer.zip",
        status: "success",
        dest: "D:\\out",
        reason: null,
        files: 1,
        skippedFiles: 0,
        integrityIssues: false,
        nestedPending: {
          depth: 1,
          innerPaths: ["D:\\out\\inner.7z"],
          resumeEntry: "D:\\out\\inner.7z",
          destDir: "D:\\out",
          reason: "需要密码",
          cause: "needs_password",
        },
      },
    ],
  };
  assert.equal(
    canAutoCloseQuickPopup(base, {
      running: false,
      closeOnDone: true,
      hasQueuedFollowups: false,
    }),
    false,
  );
});

test("computeBatchPercent caps at 99 until backend settles", () => {
  assert.equal(
    computeBatchPercent({ total: 256, done: 255, sumPercent: 25599, running: true, settled: false }),
    99,
  );
  assert.equal(
    computeBatchPercent({ total: 256, done: 256, sumPercent: 25600, running: true, settled: false }),
    99,
  );
  assert.equal(
    computeBatchPercent({ total: 256, done: 256, sumPercent: 25600, running: false, settled: false }),
    99,
  );
  assert.equal(
    computeBatchPercent({ total: 256, done: 256, sumPercent: 25600, running: false, settled: true }),
    100,
  );
});

test("BatchThroughputMeter expires stale samples and distinguishes waiting alone vs concurrent workers", () => {
  const meter = new BatchThroughputMeter();
  meter.reset(0);
  meter.registerTask("a", 10_000, 0);
  meter.registerTask("b", 10_000, 0);
  meter.updateProgress("a", 2000, 10_000, 400);
  meter.updateProgress("b", 2000, 10_000, 800);
  const live = meter.snapshot(800);
  assert.ok(live.speedBps > 0);
  assert.equal(live.stale, false);

  // Waiting alone freezes clock and clears speed/ETA immediately.
  meter.setWaitingInput(true, false, 1000);
  const alone = meter.snapshot(16_000);
  assert.equal(alone.waitingInput, true);
  assert.equal(alone.speedBps, 0);
  assert.equal(alone.etaSeconds, null);
  assert.equal(alone.paused, false);

  // Waiting while another worker runs keeps estimating from live worker progress.
  meter.setWaitingInput(true, true, 16_000);
  meter.updateProgress("b", 3500, 10_000, 16_400);
  const concurrent = meter.snapshot(16_400);
  assert.equal(concurrent.waitingInput, true);
  assert.ok(concurrent.speedBps > 0);
  assert.equal(concurrent.stale, false);

  // 30 seconds with zero progress expires stale speed and ETA.
  meter.setWaitingInput(false, false, 16_400);
  const stale = meter.snapshot(46_500);
  assert.equal(stale.stale, true);
  assert.equal(stale.speedBps, 0);
  assert.equal(stale.etaSeconds, null);
  assert.equal(stale.estimating, true);
});

test("ScanLifecycleManager handles done-before-invoke, invoke-before-done, interleaving, and bounded cap", () => {
  const mgr = new ScanLifecycleManager();

  // Case 1: done arrives BEFORE invoke returns -> late registerFromInvoke must NOT resurrect banner.
  const s1 = mgr.applyEvent({
    scanId: 1,
    source: "拖放",
    autoStart: true,
    totalFound: 1,
    done: true,
  });
  assert.equal(s1.completedNow, true);
  assert.equal(s1.banner, null);
  const reg1 = mgr.registerFromInvoke(1, { source: "拖放", autoStart: true, layout: null });
  assert.equal(reg1.registered, false);
  assert.equal(reg1.banner, null);
  assert.equal(mgr.activeCount, 0);

  // Duplicate done is ignored (never double auto-starts).
  const dup = mgr.applyEvent({
    scanId: 1,
    source: "拖放",
    autoStart: true,
    totalFound: 1,
    done: true,
  });
  assert.equal(dup.ignored, true);
  assert.equal(dup.completedNow, false);

  // Case 2: invoke returns before done + two interleaved scans.
  const reg2 = mgr.registerFromInvoke(2, { source: "队列", autoStart: false, layout: null });
  assert.equal(reg2.registered, true);
  assert.equal(reg2.banner?.source, "队列");
  const reg3 = mgr.registerFromInvoke(3, { source: "历史", autoStart: true, layout: null });
  assert.equal(reg3.registered, true);
  const fin2 = mgr.applyEvent({
    scanId: 2,
    source: "队列",
    autoStart: false,
    totalFound: 3,
    done: true,
  });
  assert.equal(fin2.completedNow, true);
  assert.equal(fin2.banner?.source, "历史");
  const fin3 = mgr.applyEvent({
    scanId: 3,
    source: "历史",
    autoStart: true,
    totalFound: 1,
    done: true,
  });
  assert.equal(fin3.completedNow, true);
  assert.equal(fin3.banner, null);

  // Case 3: bounded completed set capped at 512.
  for (let id = 100; id < 700; id += 1) {
    mgr.applyEvent({ scanId: id, source: "bulk", autoStart: false, totalFound: 0, done: true });
  }
  assert.ok(mgr.completedCount <= 512, `expected <= 512 completed IDs, got ${mgr.completedCount}`);
});

test("R08 B: humanBytes and formatSpeed format low speeds and boundaries cleanly", () => {
  assert.equal(humanBytes(0), "0 B");
  assert.equal(humanBytes(-5), "0 B");
  assert.equal(humanBytes(Number.NaN), "0 B");
  assert.equal(humanBytes(0.1852066), "0 B");
  assert.equal(humanBytes(512.4), "512 B");
  assert.equal(humanBytes(1023.6), "1.0 KB");
  assert.equal(humanBytes(1024), "1.0 KB");
  assert.equal(humanBytes(1024 * 1024), "1.0 MB");

  assert.equal(formatSpeed(0), "计算中…");
  assert.equal(formatSpeed(-1), "计算中…");
  assert.equal(formatSpeed(Number.NaN), "计算中…");
  assert.equal(formatSpeed(Number.POSITIVE_INFINITY), "计算中…");
  assert.equal(formatSpeed(0.1852066), "小于 1 B/s");
  assert.equal(formatSpeed(0.99), "小于 1 B/s");
  assert.equal(formatSpeed(1), "1 B/s");
  assert.equal(formatSpeed(63.9771137), "64 B/s");
  assert.equal(formatSpeed(1023.6), "1.0 KB/s");
  assert.equal(formatSpeed(1024), "1.0 KB/s");
  assert.equal(formatSpeed(1024 * 1024), "1.0 MB/s");
});

test("R08 C: VariableHeightIndex uses estimated heights only until real measurement arrives", () => {
  const idx = new VariableHeightIndex(56);
  const keys = ["a", "b", "c"];
  idx.setKeys(keys);
  idx.setEstimatedHeight("b", 138, 1);
  assert.equal(idx.heightOfKey("b"), 138);
  assert.equal(idx.totalHeight(), 56 + 138 + 56);
  assert.equal(idx.setHeight("b", 160, 1), 22);
  // Real measurement must not be overwritten by later estimate updates.
  idx.setEstimatedHeight("b", 56, 1);
  assert.equal(idx.heightOfKey("b"), 160);
  idx.pruneHeights(new Set(["a"]));
  assert.equal(idx.heightOfKey("b"), 56);
});

test("TaskIndex upgrades plain missingFirst continuation row when encrypted first volume arrives", () => {
  const store = new TaskIndex();
  const plainMissing: SplitGroupInfo = {
    familyId: "G:\\Download\\mod|3374.7z|SevenZip|Numbered|false",
    displayName: "3374.7z",
    format: "7z",
    encrypted: false,
    volumes: [
      { index: 2, name: "3374.7z.002", path: "G:\\Download\\mod\\3374.7z.002", size: 1000 },
      { index: 3, name: "3374.7z.003", path: "G:\\Download\\mod\\3374.7z.003", size: 900 },
    ],
    expectedVolumes: null,
    missingFirst: true,
    missingHint: "缺少首卷/主卷：3374.7z.001",
    totalBytes: 1900,
  };
  const r1 = store.addBatch([
    { path: "G:\\Download\\mod\\3374.7z.002", size: 1900, split: plainMissing },
  ]);
  assert.equal(r1.added, 1);
  assert.equal(store.size, 1);

  store.patchByKey("G:\\Download\\mod\\3374.7z.002", {
    phase: "done",
    status: "skipped",
    reason: "缺少首卷/主卷：3374.7z.001",
  });

  const mergedMixed: SplitGroupInfo = {
    familyId: "G:\\Download\\mod|3374.7z|SevenZip|Numbered|true",
    displayName: "3374.7z.enc",
    format: "7z",
    encrypted: true,
    volumes: [
      { index: 1, name: "3374.7z.001.enc", path: "G:\\Download\\mod\\3374.7z.001.enc", size: 1000 },
      { index: 2, name: "3374.7z.002", path: "G:\\Download\\mod\\3374.7z.002", size: 1000 },
      { index: 3, name: "3374.7z.003", path: "G:\\Download\\mod\\3374.7z.003", size: 900 },
    ],
    expectedVolumes: null,
    missingFirst: false,
    missingHint: null,
    totalBytes: 2900,
  };
  const r2 = store.addBatch([
    { path: "G:\\Download\\mod\\3374.7z.001.enc", size: 2900, split: mergedMixed },
  ]);
  assert.equal(r2.added, 0);
  assert.equal(r2.requeued, 1);
  assert.equal(store.size, 1);
  assert.equal(store.get("G:\\Download\\mod\\3374.7z.002"), undefined);
  const upgraded = store.get("G:\\Download\\mod\\3374.7z.001.enc");
  assert.ok(upgraded);
  assert.equal(upgraded.phase, "queued");
  assert.equal(upgraded.size, 2900);
  assert.equal(upgraded.splitGroup?.volumes.length, 3);
  assert.equal(upgraded.splitGroup?.familyId, mergedMixed.familyId);
});
