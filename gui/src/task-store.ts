// O(1) indexed task store + high-frequency progress event coalescer.
// Keeps 1,000-10,000 task queues responsive without cloning large arrays on
// every progress tick. Zero React dependencies for direct unit testing.

import { REQUEUE, type SplitGroupInfo, type Task } from "./types.ts";

export type QueueFilter = "all" | "queued" | "running" | "done" | "issue";

export interface QueueStats {
  all: number;
  queued: number;
  running: number;
  done: number;
  issue: number;
  queuedCount: number;
  queuedSize: number;
  retryableKeys: string[];
  queuedKeys: string[];
}

function isIssueStatus(status: Task["status"]): boolean {
  return status === "failed" || status === "needs_password" || status === "partial_success";
}

function basenameQuick(p: string): string {
  const slash = Math.max(p.lastIndexOf("/"), p.lastIndexOf("\\"));
  return slash >= 0 ? p.slice(slash + 1) : p;
}

export class TaskIndex {
  readonly byKey: Map<string, Task> = new Map();
  private order: string[] = [];
  private idToKey: Map<number, string> = new Map();
  private familyIdToKey: Map<string, string> = new Map();
  private structureVersion = 0;
  private dataVersion = 0;
  private statsCache: { ver: number; stats: QueueStats } | null = null;
  private filterCache: Map<QueueFilter, { ver: number; keys: string[] }> = new Map();

  get size(): number {
    return this.order.length;
  }

  get version(): number {
    return this.dataVersion;
  }

  get structVersion(): number {
    return this.structureVersion;
  }

  keys(): readonly string[] {
    return this.order;
  }

  get(key: string): Task | undefined {
    return this.byKey.get(key);
  }

  getById(id: number): Task | undefined {
    const key = this.idToKey.get(id);
    return key === undefined ? undefined : this.byKey.get(key);
  }

  keyForId(id: number): string | undefined {
    return this.idToKey.get(id);
  }

  setIdMapping(id: number, key: string): void {
    this.idToKey.set(id, key);
  }

  clearIds(): void {
    this.idToKey.clear();
  }

  clear(): void {
    this.order = [];
    this.byKey.clear();
    this.idToKey.clear();
    this.familyIdToKey.clear();
    this.structureVersion += 1;
    this.dataVersion += 1;
    this.statsCache = null;
    this.filterCache.clear();
  }

  /// Update split metadata for an existing task (e.g., after retry or late `task_queued`).
  syncSplitGroup(pathOrKey: string, split: SplitGroupInfo): string {
    const existingFamilyKey = this.familyIdToKey.get(split.familyId);
    const key = existingFamilyKey ?? (this.byKey.has(pathOrKey) ? pathOrKey : undefined);
    if (!key) return pathOrKey;
    const cur = this.byKey.get(key);
    if (!cur) return pathOrKey;
    const repPath =
      split.volumes.find((v) => v.index === 1)?.path ?? split.volumes[0]?.path ?? cur.path;
    if (repPath !== key && !this.byKey.has(repPath)) {
      this.byKey.delete(key);
      const pos = this.order.indexOf(key);
      if (pos >= 0) this.order[pos] = repPath;
      for (const [id, mapped] of this.idToKey) {
        if (mapped === key) this.idToKey.set(id, repPath);
      }
      this.familyIdToKey.set(split.familyId, repPath);
      this.byKey.set(repPath, {
        ...cur,
        key: repPath,
        path: repPath,
        name: split.displayName,
        size: split.totalBytes,
        splitGroup: split,
      });
      this.structureVersion += 1;
      this.dataVersion += 1;
      return repPath;
    }
    this.familyIdToKey.set(split.familyId, key);
    this.byKey.set(key, {
      ...cur,
      name: split.displayName,
      size: split.totalBytes,
      splitGroup: split,
    });
    this.structureVersion += 1;
    this.dataVersion += 1;
    return key;
  }

  addBatch(
    entries: Array<{ path: string; size?: number | null; split?: SplitGroupInfo | null }>,
  ): { added: number; requeued: number; activeKeys: string[] } {
    if (entries.length === 0) return { added: 0, requeued: 0, activeKeys: [] };
    let added = 0;
    let requeued = 0;
    let updated = 0;
    const activeKeys: string[] = [];
    const seen = new Set<string>();
    let structChanged = false;

    for (const entry of entries) {
      const p = entry.path.trim();
      if (!p || seen.has(p)) continue;
      seen.add(p);
      const split = entry.split ?? null;

      if (split) {
        let existingKey = this.familyIdToKey.get(split.familyId);
        // When a plain continuation-only row (`missingFirst: true`, `...|false`)
        // is already present and the encrypted first volume arrives later, the
        // merged mixed-encryption family switches `familyId` to `...|true`.
        // Upgrade that stale row in place instead of showing a duplicate task.
        if (!existingKey && !split.missingFirst) {
          for (const vol of split.volumes) {
            const candidate = this.byKey.get(vol.path);
            if (candidate?.splitGroup?.missingFirst) {
              this.familyIdToKey.delete(candidate.splitGroup.familyId);
              existingKey = candidate.key;
              break;
            }
          }
        }
        if (existingKey) {
          const cur = this.byKey.get(existingKey);
          if (cur) {
            const repPath =
              split.volumes.find((v) => v.index === 1)?.path ?? split.volumes[0]?.path ?? p;
            const targetKey = repPath !== existingKey && !this.byKey.has(repPath) ? repPath : existingKey;
            const shouldRequeue =
              cur.phase === "done" &&
              (cur.splitGroup?.volumes.length !== split.volumes.length ||
                cur.splitGroup?.missingFirst !== split.missingFirst ||
                cur.splitGroup?.missingHint !== split.missingHint);
            const nextTask: Task = {
              ...cur,
              ...(shouldRequeue ? REQUEUE : {}),
              key: targetKey,
              path: targetKey,
              name: split.displayName,
              size: split.totalBytes,
              splitGroup: split,
            };
            if (targetKey !== existingKey) {
              this.byKey.delete(existingKey);
              const pos = this.order.indexOf(existingKey);
              if (pos >= 0) this.order[pos] = targetKey;
              for (const [id, mapped] of this.idToKey) {
                if (mapped === existingKey) this.idToKey.set(id, targetKey);
              }
            }
            this.familyIdToKey.set(split.familyId, targetKey);
            this.byKey.set(targetKey, nextTask);
            if (shouldRequeue) {
              requeued += 1;
              activeKeys.push(targetKey);
            } else {
              updated += 1;
            }
            structChanged = true;
            continue;
          }
        }
      }

      const current = this.byKey.get(p);
      if (!current) {
        const task: Task = {
          key: p,
          path: p,
          name: split ? split.displayName : basenameQuick(p),
          size: split ? split.totalBytes : (entry.size ?? null),
          phase: "queued",
          splitGroup: split,
          volumesOpen: false,
        };
        this.byKey.set(p, task);
        this.order.push(p);
        if (split) {
          this.familyIdToKey.set(split.familyId, p);
        }
        added += 1;
        activeKeys.push(p);
        structChanged = true;
      } else if (current.phase === "done") {
        this.byKey.set(p, {
          ...current,
          ...REQUEUE,
          name: split ? split.displayName : current.name,
          size: split ? split.totalBytes : (entry.size ?? current.size ?? null),
          splitGroup: split ?? current.splitGroup ?? null,
        });
        if (split) this.familyIdToKey.set(split.familyId, p);
        requeued += 1;
        activeKeys.push(p);
        structChanged = true;
      } else if (split) {
        this.byKey.set(p, {
          ...current,
          name: split.displayName,
          size: split.totalBytes,
          splitGroup: split,
        });
        this.familyIdToKey.set(split.familyId, p);
        updated += 1;
        structChanged = true;
      }
    }

    if (added > 0 || requeued > 0 || updated > 0) {
      this.dataVersion += 1;
      if (structChanged) this.structureVersion += 1;
    }
    return { added, requeued, activeKeys };
  }

  /// O(1) patch. Only bumps `structureVersion` when phase/status/size bucket changes.
  patchByKey(
    key: string,
    patch: Partial<Task>,
    guard?: (current: Task) => boolean,
  ): boolean {
    const current = this.byKey.get(key);
    if (!current) {
      const created: Task = {
        key,
        path: key,
        name: basenameQuick(key),
        size: null,
        phase: "queued",
        ...patch,
      };
      this.byKey.set(key, created);
      this.order.push(key);
      this.structureVersion += 1;
      this.dataVersion += 1;
      return true;
    }
    if (guard && !guard(current)) {
      return false;
    }
    const next: Task = { ...current, ...patch };
    const structChanged =
      current.phase !== next.phase ||
      current.status !== next.status ||
      (current.phase === "queued" && current.size !== next.size);
    this.byKey.set(key, next);
    if (structChanged) this.structureVersion += 1;
    this.dataVersion += 1;
    return true;
  }

  patchById(
    id: number,
    patch: Partial<Task>,
    guard?: (current: Task) => boolean,
  ): boolean {
    const key = this.idToKey.get(id);
    if (key === undefined) return false;
    return this.patchByKey(key, patch, guard);
  }

  requeueKeys(keys: Set<string>): number {
    let changed = 0;
    for (const key of keys) {
      const cur = this.byKey.get(key);
      if (!cur) continue;
      this.byKey.set(key, { ...cur, ...REQUEUE });
      changed += 1;
    }
    if (changed > 0) {
      this.structureVersion += 1;
      this.dataVersion += 1;
    }
    return changed;
  }

  removeKey(key: string): boolean {
    const existing = this.byKey.get(key);
    if (!existing) return false;
    this.byKey.delete(key);
    if (
      existing.splitGroup &&
      this.familyIdToKey.get(existing.splitGroup.familyId) === key
    ) {
      this.familyIdToKey.delete(existing.splitGroup.familyId);
    }
    for (const [id, mapped] of this.idToKey) {
      if (mapped === key) this.idToKey.delete(id);
    }
    const idx = this.order.indexOf(key);
    if (idx >= 0) this.order.splice(idx, 1);
    this.structureVersion += 1;
    this.dataVersion += 1;
    return true;
  }

  settleRemaining(keys: Set<string>, patch: Partial<Task>): number {
    let changed = 0;
    for (const key of keys) {
      const cur = this.byKey.get(key);
      if (!cur || (cur.phase !== "queued" && cur.phase !== "running")) continue;
      this.byKey.set(key, { ...cur, ...patch });
      changed += 1;
    }
    if (changed > 0) {
      this.structureVersion += 1;
      this.dataVersion += 1;
    }
    return changed;
  }

  getStats(): QueueStats {
    if (this.statsCache && this.statsCache.ver === this.structureVersion) {
      return this.statsCache.stats;
    }
    let queued = 0;
    let running = 0;
    let done = 0;
    let issue = 0;
    let queuedSize = 0;
    const queuedKeys: string[] = [];
    const retryableKeys: string[] = [];

    for (let i = 0; i < this.order.length; i += 1) {
      const t = this.byKey.get(this.order[i]);
      if (!t) continue;
      if (t.phase === "queued") {
        queued += 1;
        queuedKeys.push(t.key);
        queuedSize += t.size ?? 0;
      } else if (t.phase === "running") {
        running += 1;
      } else {
        done += 1;
        if (isIssueStatus(t.status)) {
          issue += 1;
        }
        if (t.status === "failed" || t.status === "needs_password") {
          retryableKeys.push(t.key);
        }
      }
    }

    const stats: QueueStats = {
      all: this.order.length,
      queued,
      running,
      done,
      issue,
      queuedCount: queued,
      queuedSize,
      queuedKeys,
      retryableKeys,
    };
    this.statsCache = { ver: this.structureVersion, stats };
    return stats;
  }

  getFilteredKeys(filter: QueueFilter): string[] {
    const cached = this.filterCache.get(filter);
    if (cached && cached.ver === this.structureVersion) {
      return cached.keys;
    }
    if (filter === "all") {
      const all = this.order.slice();
      this.filterCache.set(filter, { ver: this.structureVersion, keys: all });
      return all;
    }
    const out: string[] = [];
    for (let i = 0; i < this.order.length; i += 1) {
      const key = this.order[i];
      const t = this.byKey.get(key);
      if (!t) continue;
      if (
        (filter === "queued" && t.phase === "queued") ||
        (filter === "running" && t.phase === "running") ||
        (filter === "done" && t.phase === "done") ||
        (filter === "issue" && t.phase === "done" && isIssueStatus(t.status))
      ) {
        out.push(key);
      }
    }
    this.filterCache.set(filter, { ver: this.structureVersion, keys: out });
    return out;
  }
}

/// Coalesces high-frequency keyed updates into ~10-15 Hz flush batches (default 80 ms),
/// while letting critical events invoke `flushNow()` with zero delay.
export class EventCoalescer<T> {
  private pending: Map<string, T> = new Map();
  private timer: ReturnType<typeof setTimeout> | null = null;
  readonly intervalMs: number;
  private onFlush: (batch: Map<string, T>) => void;
  private merge: (prev: T, next: T) => T;

  constructor(
    intervalMs: number,
    onFlush: (batch: Map<string, T>) => void,
    merge: (prev: T, next: T) => T = (_prev, next) => next,
  ) {
    this.intervalMs = intervalMs;
    this.onFlush = onFlush;
    this.merge = merge;
  }

  get pendingCount(): number {
    return this.pending.size;
  }

  enqueue(key: string, value: T): void {
    const existing = this.pending.get(key);
    this.pending.set(key, existing === undefined ? value : this.merge(existing, value));
    if (this.timer === null) {
      this.timer = setTimeout(() => {
        this.timer = null;
        this.drain();
      }, this.intervalMs);
    }
  }

  flushNow(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.drain();
  }

  dispose(): void {
    if (this.timer !== null) {
      clearTimeout(this.timer);
      this.timer = null;
    }
    this.pending.clear();
  }

  private drain(): void {
    if (this.pending.size === 0) return;
    const batch = this.pending;
    this.pending = new Map();
    this.onFlush(batch);
  }
}
