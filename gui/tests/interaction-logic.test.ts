import assert from "node:assert/strict";
import test from "node:test";

import { TaskIndex } from "../src/task-store.ts";
import { clampMenuPosition, isComposingKeyEvent, isEditableTarget } from "../src/utils.ts";
import type { SplitGroupInfo } from "../src/types.ts";

test("isEditableTarget detects form inputs, selects, textareas, and contentEditable", () => {
  assert.equal(isEditableTarget(null), false);
  assert.equal(isEditableTarget(undefined), false);
  assert.equal(isEditableTarget({ tagName: "BUTTON" } as unknown as EventTarget), false);
  assert.equal(isEditableTarget({ tagName: "div" } as unknown as EventTarget), false);
  assert.equal(isEditableTarget({ tagName: "INPUT" } as unknown as EventTarget), true);
  assert.equal(isEditableTarget({ tagName: "textarea" } as unknown as EventTarget), true);
  assert.equal(isEditableTarget({ tagName: "SELECT" } as unknown as EventTarget), true);
  assert.equal(
    isEditableTarget({ tagName: "DIV", isContentEditable: true } as unknown as EventTarget),
    true,
  );
});

test("isComposingKeyEvent recognizes DOM and React synthetic IME composition events", () => {
  assert.equal(isComposingKeyEvent({ isComposing: false, keyCode: 13 }), false);
  assert.equal(isComposingKeyEvent({ isComposing: true, keyCode: 13 }), true);
  assert.equal(isComposingKeyEvent({ isComposing: false, keyCode: 229 }), true);
  assert.equal(isComposingKeyEvent({ nativeEvent: { isComposing: true } }), true);
  assert.equal(isComposingKeyEvent({ nativeEvent: { keyCode: 229 } }), true);
});

test("clampMenuPosition flips and clamps menus strictly inside viewport bounds", () => {
  // Plenty of space: keeps pointer position.
  assert.deepEqual(clampMenuPosition(100, 120, 188, 210, 880, 620, 8), {
    left: 100,
    top: 120,
  });

  // Near right/bottom edge: flips left/up from pointer.
  assert.deepEqual(clampMenuPosition(820, 560, 188, 210, 880, 620, 8), {
    left: 632,
    top: 350,
  });

  // Negative or tiny coordinates clamp to margin.
  assert.deepEqual(clampMenuPosition(-40, 2, 188, 210, 640, 480, 8), {
    left: 8,
    top: 8,
  });

  // Viewport smaller than menu still pins safely at margin instead of going negative.
  assert.deepEqual(clampMenuPosition(120, 120, 300, 300, 200, 180, 8), {
    left: 8,
    top: 8,
  });
});

test("TaskIndex.removeKey purges stale idToKey mappings so late events never resurrect removed rows", () => {
  const store = new TaskIndex();
  store.addBatch([{ path: "D:\\a.zip", size: 100 }]);
  store.setIdMapping(42, "D:\\a.zip");

  assert.equal(store.removeKey("D:\\a.zip"), true);
  assert.equal(store.size, 0);
  assert.equal(store.keyForId(42), undefined);
  assert.equal(store.patchById(42, { phase: "running", percent: 50 }), false);
  assert.equal(store.size, 0);
});

test("TaskIndex.removeKey keeps familyId mapping when another key owns it", () => {
  const store = new TaskIndex();
  const split: SplitGroupInfo = {
    familyId: "D:\\dir|pkg.7z|SevenZip|Numbered|false",
    displayName: "pkg.7z",
    format: "7z",
    encrypted: false,
    volumes: [{ index: 1, name: "pkg.7z.001", path: "D:\\dir\\pkg.7z.001", size: 100 }],
    expectedVolumes: 1,
    missingFirst: false,
    missingHint: null,
    totalBytes: 100,
  };
  store.addBatch([{ path: "D:\\dir\\pkg.7z.001", size: 100, split }]);
  // Simulate a distinct sibling key holding stale split metadata with same familyId.
  store.patchByKey("D:\\dir\\stale.7z.002", { splitGroup: split });
  assert.equal(store.removeKey("D:\\dir\\stale.7z.002"), true);
  // Adding the family again must still deduplicate against pkg.7z.001.
  const res = store.addBatch([{ path: "D:\\dir\\pkg.7z.001", size: 100, split }]);
  assert.equal(res.added, 0);
  assert.equal(store.size, 1);
});
