import assert from "node:assert/strict";
import test from "node:test";

import { EventCoalescer, TaskIndex } from "../src/task-store.ts";
import { VariableHeightIndex } from "../src/virtual-list.ts";

test("VariableHeightIndex handles 10k rows, dynamic heights, and pruning", () => {
  const keys = Array.from({ length: 10_000 }, (_, i) => `D:\\Queue\\item_${i}.zip`);
  const index = new VariableHeightIndex(56);
  index.setKeys(keys);

  assert.equal(index.totalHeight(), 560_000);
  const top = index.computeRange(0, 500, 6);
  assert.equal(top.start, 0);
  assert.equal(top.offsetTop, 0);
  assert.ok(top.end > 8 && top.end < 25);

  // Grow row 5 (e.g. expanded warnings / inline password drawer)
  const delta = index.setHeight(keys[5], 128, 5);
  assert.equal(delta, 72);
  assert.equal(index.totalHeight(), 560_072);
  assert.equal(index.offsetOf(6), 5 * 56 + 128);

  // Binary search finds accurate row near the middle and end
  const midIdx = index.findIndexAtOffset(280_072);
  assert.equal(midIdx, 5_000);
  const bottom = index.computeRange(560_072, 480, 6);
  assert.equal(bottom.end, 10_000);
  assert.ok(bottom.start >= 9_980);

  // Pruning removes stale keys and resets offsets cleanly
  index.pruneHeights(new Set([keys[0]]));
  assert.equal(index.heightOfKey(keys[5]), 56);
  assert.equal(index.totalHeight(), 560_000);
});

test("TaskIndex patches in O(1), guards finished tasks, and caches stats", () => {
  const store = new TaskIndex();
  const res1 = store.addBatch([
    { path: "D:\\a.zip", size: 100 },
    { path: "D:\\b.zip", size: 200 },
    { path: "D:\\a.zip", size: 100 },
  ]);
  assert.equal(res1.added, 2);
  assert.equal(res1.requeued, 0);
  assert.equal(store.size, 2);

  store.setIdMapping(1, "D:\\a.zip");
  store.setIdMapping(2, "D:\\b.zip");

  const stats0 = store.getStats();
  assert.equal(stats0.queued, 2);
  assert.equal(stats0.queuedSize, 300);
  const structBefore = store.structVersion;

  // Progress update on running task keeps cached structure version after transitioning once
  assert.equal(store.patchById(1, { phase: "running", percent: 10 }), true);
  const structAfterRunning = store.structVersion;
  assert.ok(structAfterRunning > structBefore);
  const statsRun1 = store.getStats();
  assert.equal(store.patchById(1, { percent: 50, line: "file.bin" }), true);
  assert.equal(store.structVersion, structAfterRunning);
  assert.equal(store.getStats(), statsRun1);

  // Finish task 1, then ensure guarded late progress does NOT regress it
  assert.equal(
    store.patchById(1, { phase: "done", status: "success", percent: 100, line: null }),
    true,
  );
  assert.equal(
    store.patchById(1, { phase: "running", percent: 99 }, (cur) => cur.phase !== "done"),
    false,
  );
  assert.equal(store.get("D:\\a.zip")?.phase, "done");
  assert.equal(store.get("D:\\a.zip")?.status, "success");

  // Issue bucket includes partial_success, retryableKeys excludes it
  assert.equal(store.patchById(2, { phase: "done", status: "partial_success" }), true);
  const finalStats = store.getStats();
  assert.equal(finalStats.done, 2);
  assert.equal(finalStats.issue, 1);
  assert.deepEqual(finalStats.retryableKeys, []);
  assert.deepEqual(store.getFilteredKeys("issue"), ["D:\\b.zip"]);
});

test("EventCoalescer merges rapid ticks and flushes immediately on flushNow", async () => {
  const flushes: Array<Array<[string, { percent: number; line?: string }]>> = [];
  const coalescer = new EventCoalescer<{ percent: number; line?: string }>(
    50,
    (batch) => {
      flushes.push(Array.from(batch.entries()));
    },
    (prev, next) => ({ ...prev, ...next }),
  );

  coalescer.enqueue("a", { percent: 10, line: "one" });
  coalescer.enqueue("a", { percent: 45 });
  coalescer.enqueue("b", { percent: 20, line: "two" });
  assert.equal(coalescer.pendingCount, 2);
  assert.equal(flushes.length, 0);

  coalescer.flushNow();
  assert.equal(flushes.length, 1);
  assert.deepEqual(flushes[0], [
    ["a", { percent: 45, line: "one" }],
    ["b", { percent: 20, line: "two" }],
  ]);

  // Scheduled flush delivers automatically after window
  coalescer.enqueue("c", { percent: 80 });
  await new Promise((r) => setTimeout(r, 90));
  assert.equal(flushes.length, 2);
  assert.deepEqual(flushes[1], [["c", { percent: 80 }]]);
  coalescer.dispose();
});
