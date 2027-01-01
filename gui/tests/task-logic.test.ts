import assert from "node:assert/strict";
import test from "node:test";

import {
  FINISHED_TASK_RESET,
  canAutoCloseQuickPopup,
  compareConflictMtimeSeconds,
  computeMainBatchProgress,
  displayVersion,
  finishedPercent,
  groupOpenPayloadsByLayout,
  isHistorySkipReason,
  isPasswordEmpty,
  isQuickOptionsLocked,
  mergeOpenPayloads,
  mergeQuickOutcomesWithRetainedPending,
  mergeQuickResumeOutcome,
  passwordToSubmit,
  primaryRevealTarget,
  rebuildQuickSummaryFromOutcomes,
} from "../src/task-logic.ts";
import { DEFAULT_SETTINGS, type QuickDonePayload } from "../src/types.ts";

test("passwords keep leading and trailing spaces", () => {
  assert.equal(isPasswordEmpty(""), true);
  assert.equal(isPasswordEmpty(" "), false);
  assert.equal(isPasswordEmpty("  secret  "), false);
  assert.equal(passwordToSubmit("  secret  "), "  secret  ");
  assert.equal(passwordToSubmit(""), null);
});

test("finished tasks always clear stale progress text", () => {
  assert.ok("line" in FINISHED_TASK_RESET && FINISHED_TASK_RESET.line === null);
  assert.ok("stage" in FINISHED_TASK_RESET && FINISHED_TASK_RESET.stage === undefined);
  assert.ok("stageDetail" in FINISHED_TASK_RESET && FINISHED_TASK_RESET.stageDetail === null);
});

test("percent is only set for success and skipped", () => {
  assert.equal(finishedPercent("success"), 100);
  assert.equal(finishedPercent("skipped"), 100);
  assert.equal(finishedPercent(null), null);
  for (const status of ["partial_success", "failed", "cancelled", "needs_password"] as const) {
    assert.equal(finishedPercent(status), null);
  }
});

test("version falls back to the bundled package version", () => {
  assert.equal(displayVersion({ version: "9.9.9" }, "0.4.0"), "9.9.9");
  assert.equal(displayVersion(null, "0.4.0"), "0.4.0");
});

test("GUI defaults match anyzip-core", () => {
  assert.equal(DEFAULT_SETTINGS.tryEmptyPassword, false);
});

test("mergeOpenPayloads coalesces Explorer bursts and deduplicates paths", () => {
  assert.equal(mergeOpenPayloads([]), null);
  assert.equal(
    mergeOpenPayloads([{ paths: ["  ", ""], autoStart: true, layout: "smart", source: "右键菜单" }]),
    null,
  );

  const merged = mergeOpenPayloads([
    { paths: ["C:\\a.zip", "C:\\b.7z"], autoStart: false, layout: null, source: "单实例唤醒" },
    { paths: ["C:\\b.7z", " C:\\c.rar "], autoStart: true, layout: "folder", source: "右键菜单" },
  ]);
  assert.deepEqual(merged, {
    paths: ["C:\\a.zip", "C:\\b.7z", "C:\\c.rar"],
    autoStart: true,
    layout: "folder",
    source: "单实例唤醒",
  });
});

test("primaryRevealTarget prefers recorded real outputs", () => {
  assert.equal(
    primaryRevealTarget({
      status: "success",
      dest: "D:\\out",
      outputs: ["D:\\out\\file (1).txt"],
      files: 1,
    }),
    "D:\\out\\file (1).txt",
  );
  assert.equal(
    primaryRevealTarget({
      status: "partial_success",
      dest: "D:\\out\\pkg (1)",
      outputs: ["D:\\out\\pkg (1)\\a.txt", "D:\\out\\pkg (1)\\b.txt"],
      files: 2,
    }),
    "D:\\out\\pkg (1)",
  );
  assert.equal(
    primaryRevealTarget({
      status: "skipped",
      dest: "D:\\out",
      outputs: [],
      files: 0,
    }),
    null,
  );
});

test("isHistorySkipReason only matches processed.json skips", () => {
  assert.equal(isHistorySkipReason("已处理过（历史记录跳过）：如需重新解压..."), true);
  assert.equal(isHistorySkipReason("保留 2 个已存在条目"), false);
  assert.equal(isHistorySkipReason("不是压缩包"), false);
  assert.equal(isHistorySkipReason(null), false);
});

test("canAutoCloseQuickPopup forbids close on any unresolved issue", () => {
  const clean: QuickDonePayload = {
    summary: {
      total: 1,
      success: 1,
      partial_success: 0,
      skipped: 0,
      needs_password: 0,
      failed: 0,
      cancelled: 0,
      bytes: 10,
      elapsed_ms: 5,
    },
    openTargets: ["D:\\out\\a.txt"],
    deletedCount: 0,
    deleteErrors: [],
    outcomes: [
      {
        path: "D:\\a.zip",
        status: "success",
        dest: "D:\\out",
        reason: null,
        files: 1,
        skippedFiles: 0,
        integrityIssues: false,
      },
    ],
  };
  const opts = { running: false, closeOnDone: true, hasQueuedFollowups: false };
  assert.equal(canAutoCloseQuickPopup(clean, opts), true);
  assert.equal(canAutoCloseQuickPopup(clean, { ...opts, running: true }), false);
  assert.equal(canAutoCloseQuickPopup(clean, { ...opts, closeOnDone: false }), false);
  assert.equal(canAutoCloseQuickPopup(clean, { ...opts, hasQueuedFollowups: true }), false);
  assert.equal(
    canAutoCloseQuickPopup({ ...clean, deleteErrors: ["回收站失败"] }, opts),
    false,
  );
  assert.equal(
    canAutoCloseQuickPopup(
      { ...clean, summary: { ...clean.summary, partial_success: 1, success: 0 } },
      opts,
    ),
    false,
  );
  assert.equal(
    canAutoCloseQuickPopup(
      { ...clean, summary: { ...clean.summary, skipped: 1, success: 0 } },
      opts,
    ),
    false,
  );
  assert.equal(
    canAutoCloseQuickPopup(
      { ...clean, outcomes: [{ ...clean.outcomes[0], integrityIssues: true }] },
      opts,
    ),
    false,
  );
  assert.equal(
    canAutoCloseQuickPopup(
      { ...clean, outcomes: [{ ...clean.outcomes[0], skippedFiles: 1 }] },
      opts,
    ),
    false,
  );
  assert.equal(
    canAutoCloseQuickPopup(
      {
        ...clean,
        outcomes: [{ ...clean.outcomes[0], warnings: ["使用候选密码 #2 成功"] }],
      },
      opts,
    ),
    true,
  );
  assert.equal(
    canAutoCloseQuickPopup(
      {
        ...clean,
        outcomes: [{ ...clean.outcomes[0], warnings: ["中间文件对象已被替换，已保留未删除：x"] }],
      },
      opts,
    ),
    false,
  );
  assert.equal(
    canAutoCloseQuickPopup(
      { ...clean, summary: { ...clean.summary, total: 0, success: 0 }, outcomes: [] },
      opts,
    ),
    false,
  );
});

test("R03: groupOpenPayloadsByLayout preserves order and coalesces only matching consecutive layouts", () => {
  const groups = groupOpenPayloadsByLayout([
    { paths: ["C:\\a.zip", "C:\\b.zip"], autoStart: true, layout: "folder", source: "右键菜单" },
    { paths: ["C:\\b.zip", "C:\\c.zip"], autoStart: true, layout: "folder", source: "右键菜单" },
    { paths: ["C:\\d.zip"], autoStart: true, layout: "direct", source: "右键菜单" },
    { paths: ["C:\\e.zip"], autoStart: true, layout: "folder", source: "右键菜单" },
  ]);
  assert.equal(groups.length, 3);
  assert.equal(groups[0].layout, "folder");
  assert.deepEqual(groups[0].paths, ["C:\\a.zip", "C:\\b.zip", "C:\\c.zip"]);
  assert.equal(groups[1].layout, "direct");
  assert.deepEqual(groups[1].paths, ["C:\\d.zip"]);
  assert.equal(groups[2].layout, "folder");
  assert.deepEqual(groups[2].paths, ["C:\\e.zip"]);
});

test("R04: mergeQuickResumeOutcome replaces only target item, keeps siblings, and rebuilds totals without doubling", () => {
  const mkPending = (id: string, path: string, reason: string) => ({
    taskId: 1,
    key: path,
    path,
    status: "partial_success" as const,
    dest: path + ".out",
    revealTarget: path + ".out",
    reason,
    files: 2,
    bytes: 200,
    skippedFiles: 0,
    integrityIssues: true,
    nestedPending: {
      resumeId: id,
      originPath: path,
      depth: 2,
      innerPaths: [],
      resumeEntry: path + ".out\\group.7z.001",
      destDir: path + ".out",
      reason,
      cause: "missing_volume",
    },
  });
  const initDone: QuickDonePayload = {
    attemptId: 1,
    summary: rebuildQuickSummaryFromOutcomes([
      mkPending("ra", "X:/a.zip", "pending a"),
      mkPending("rb", "X:/b.zip", "pending b"),
      mkPending("rc", "X:/c.zip", "pending c"),
    ]),
    openTargets: [],
    deletedCount: 0,
    deleteErrors: [],
    outcomes: [
      mkPending("ra", "X:/a.zip", "pending a"),
      mkPending("rb", "X:/b.zip", "pending b"),
      mkPending("rc", "X:/c.zip", "pending c"),
    ],
  };

  // Resume b first (b -> c -> a): must keep a and c intact and auto-select next pending (a).
  const bDone: QuickDonePayload = {
    attemptId: 2,
    summary: rebuildQuickSummaryFromOutcomes([
      {
        taskId: 1,
        key: "X:/b.zip",
        path: "X:/b.zip",
        status: "success",
        dest: "X:/b.zip.out",
        revealTarget: "X:/b.zip.out/payload.bin",
        reason: null,
        files: 1,
        bytes: 135000,
        nestedPending: null,
      },
    ]),
    openTargets: ["X:/b.zip.out/payload.bin"],
    deletedCount: 0,
    deleteErrors: [],
    outcomes: [
      {
        taskId: 1,
        key: "X:/b.zip",
        path: "X:/b.zip",
        status: "success",
        dest: "X:/b.zip.out",
        revealTarget: "X:/b.zip.out/payload.bin",
        reason: null,
        files: 1,
        bytes: 135000,
        nestedPending: null,
      },
    ],
  };
  const step1 = mergeQuickResumeOutcome(
    initDone,
    { resumeId: "rb", originKey: "X:/b.zip", targetIndex: 1 },
    bDone,
  );
  assert.equal(step1.merged.outcomes.length, 3);
  assert.equal(step1.merged.summary.success, 1);
  assert.equal(step1.merged.summary.partial_success, 2);
  assert.equal(step1.merged.summary.bytes, 135400); // 200 (a) + 135000 (b) + 200 (c), NOT 135600
  assert.equal(step1.merged.outcomes[0].nestedPending?.resumeId, "ra");
  assert.equal(step1.merged.outcomes[1].nestedPending, null);
  assert.equal(step1.merged.outcomes[2].nestedPending?.resumeId, "rc");
  assert.equal(step1.nextSelectedIdx, 0);

  // Merge an appended independent archive while a and c remain pending.
  const extraDone: QuickDonePayload = {
    attemptId: 3,
    summary: rebuildQuickSummaryFromOutcomes([
      {
        taskId: 1,
        key: "X:/extra.zip",
        path: "X:/extra.zip",
        status: "success",
        dest: "X:/extra",
        revealTarget: "X:/extra/ok.txt",
        reason: null,
        files: 1,
        bytes: 10,
        nestedPending: null,
      },
    ]),
    openTargets: ["X:/extra/ok.txt"],
    deletedCount: 0,
    deleteErrors: [],
    outcomes: [
      {
        taskId: 1,
        key: "X:/extra.zip",
        path: "X:/extra.zip",
        status: "success",
        dest: "X:/extra",
        revealTarget: "X:/extra/ok.txt",
        reason: null,
        files: 1,
        bytes: 10,
        nestedPending: null,
      },
    ],
  };
  const appended = mergeQuickOutcomesWithRetainedPending(
    step1.merged.outcomes.filter((o) => Boolean(o.nestedPending)),
    extraDone,
  );
  assert.equal(appended.merged.outcomes.length, 3);
  assert.equal(appended.merged.outcomes.filter((o) => Boolean(o.nestedPending)).length, 2);
  assert.equal(appended.nextSelectedIdx, 0);
});

test("R08 A: computeMainBatchProgress keeps settled snapshot consistent after removing a row", () => {
  const settledSummary = {
    total: 2,
    success: 2,
    partial_success: 0,
    skipped: 0,
    needs_password: 0,
    failed: 0,
    cancelled: 0,
    bytes: 12,
    elapsed_ms: 100,
  };
  const progAfterRemove = computeMainBatchProgress({
    running: false,
    waitingInput: false,
    batchKeys: ["a.zip", "b.zip"],
    // Simulate b.zip having been removed from queue while snapshot stays intact.
    getTask: (k) => (k === "a.zip" ? ({ key: "a.zip", phase: "done", percent: 100 } as never) : undefined),
    settledBatch: { total: 2, settled: 2, summary: settledSummary },
    summary: settledSummary,
  });
  assert.deepEqual(progAfterRemove, {
    settled: 2,
    total: 2,
    percent: 100,
    known: true,
    waitingInput: false,
  });

  // Clearing list clears settledBatch and returns empty progress.
  const progCleared = computeMainBatchProgress({
    running: false,
    waitingInput: false,
    batchKeys: [],
    getTask: () => undefined,
    settledBatch: null,
    summary: null,
  });
  assert.equal(progCleared.total, 0);
  assert.equal(progCleared.settled, 0);
  assert.equal(progCleared.known, false);
});

test("oil-ux: isQuickOptionsLocked locks only settled batches without pending actions", () => {
  assert.equal(
    isQuickOptionsLocked({ running: true, hasDone: false, hasPendingRetryAction: false }),
    false,
  );
  assert.equal(
    isQuickOptionsLocked({ running: true, hasDone: true, hasPendingRetryAction: false }),
    false,
  );
  assert.equal(
    isQuickOptionsLocked({ running: false, hasDone: false, hasPendingRetryAction: false }),
    false,
  );
  assert.equal(
    isQuickOptionsLocked({ running: false, hasDone: true, hasPendingRetryAction: true }),
    false,
  );
  assert.equal(
    isQuickOptionsLocked({ running: false, hasDone: true, hasPendingRetryAction: false }),
    true,
  );
});

test("oil-ux: compareConflictMtimeSeconds aligns comparisons to whole-second display", () => {
  const base = Date.UTC(2027, 0, 2, 3, 32, 11, 120);
  assert.equal(compareConflictMtimeSeconds(base + 800, base), "same");
  assert.equal(compareConflictMtimeSeconds(base, base + 800), "same");
  assert.equal(compareConflictMtimeSeconds(base + 1000, base), "incoming");
  assert.equal(compareConflictMtimeSeconds(base, base + 1000), "existing");
  assert.equal(compareConflictMtimeSeconds(null, base), "same");
  assert.equal(compareConflictMtimeSeconds(base, undefined), "same");
});
