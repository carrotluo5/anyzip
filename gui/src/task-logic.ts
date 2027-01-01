// Pure helpers shared by the GUI shell. They hold the behaviours that are easy
// to regress and cheap to unit-test without a DOM: password whitespace rules,
// the progress reset applied to finished tasks, and the version fallback.

import type {
  LayoutMode,
  OpenPathsPayload,
  QuickDonePayload,
  QuickOutcomeBrief,
  Summary,
  Task,
  TaskStatus,
} from "./types";

/// Fields every finished task must reset so no stale progress text survives.
export const FINISHED_TASK_RESET: Pick<Task, "line" | "stage" | "stageDetail"> = {
  line: null,
  stage: undefined,
  stageDetail: null,
};

/// Only success/skipped are fully done; everything else has no percentage.
export function finishedPercent(status: TaskStatus | null): number | null {
  return status === "success" || status === "skipped" ? 100 : null;
}

/// Passwords may legitimately start or end with spaces: only "" is invalid,
/// matching anyzip-core / anyzip-cli.
export function isPasswordEmpty(raw: string): boolean {
  return raw.length === 0;
}

/// Wire form of the one-off password: `null` means "no password supplied".
export function passwordToSubmit(raw: string): string | null {
  return raw.length === 0 ? null : raw;
}

/// App version reported by the backend, falling back to the bundled one.
export function displayVersion(info: { version: string } | null, bundled: string): string {
  return info ? info.version : bundled;
}

/// Coalesce rapid secondary-instance open bursts (e.g., selecting multiple files
/// in Windows Explorer context menu) into a single deduplicated request.
export function mergeOpenPayloads(batch: OpenPathsPayload[]): OpenPathsPayload | null {
  if (batch.length === 0) return null;
  const seen = new Set<string>();
  const paths: string[] = [];
  let autoStart = false;
  let layout: LayoutMode | null = null;
  const sources: string[] = [];

  for (const item of batch) {
    if (item.autoStart) autoStart = true;
    if (item.layout) layout = item.layout;
    if (item.source && !sources.includes(item.source)) {
      sources.push(item.source);
    }
    for (const raw of item.paths) {
      const p = raw.trim();
      if (p.length > 0 && !seen.has(p)) {
        seen.add(p);
        paths.push(p);
      }
    }
  }

  if (paths.length === 0) return null;
  return {
    paths,
    autoStart,
    layout,
    source: sources[0] ?? "外部打开",
  };
}

/// Group open requests preserving FIFO arrival order and per-request layout.
/// Only consecutive requests with the same effective layout are coalesced;
/// different layouts (`folder` vs `direct` vs `smart`) are kept as distinct
/// serial batches so one request never overwrites another's layout.
export function groupOpenPayloadsByLayout(batch: OpenPathsPayload[]): OpenPathsPayload[] {
  const groups: OpenPathsPayload[] = [];
  for (const item of batch) {
    if (!item || !Array.isArray(item.paths)) continue;
    const cleanedPaths: string[] = [];
    const localSeen = new Set<string>();
    for (const raw of item.paths) {
      const p = raw.trim();
      if (p.length > 0 && !localSeen.has(p)) {
        localSeen.add(p);
        cleanedPaths.push(p);
      }
    }
    if (cleanedPaths.length === 0) continue;
    const effLayout: LayoutMode | null = item.layout ?? null;
    const last = groups[groups.length - 1];
    if (last && (last.layout ?? null) === effLayout) {
      const existing = new Set(last.paths);
      for (const p of cleanedPaths) {
        if (!existing.has(p)) {
          existing.add(p);
          last.paths.push(p);
        }
      }
      if (item.autoStart) last.autoStart = true;
    } else {
      groups.push({
        paths: cleanedPaths,
        autoStart: Boolean(item.autoStart),
        layout: effLayout,
        source: item.source || "外部打开",
      });
    }
  }
  return groups;
}

/// Rebuild a quick-extract Summary strictly from the authoritative outcome list
/// so resuming or replacing one task never double-counts old bytes or counts.
export function rebuildQuickSummaryFromOutcomes(
  outcomes: QuickOutcomeBrief[],
  elapsedMs = 0,
): Summary {
  const summary: Summary = {
    total: outcomes.length,
    success: 0,
    partial_success: 0,
    skipped: 0,
    needs_password: 0,
    failed: 0,
    cancelled: 0,
    bytes: 0,
    elapsed_ms: elapsedMs,
  };
  for (const o of outcomes) {
    summary.bytes += o.bytes ?? 0;
    switch (o.status) {
      case "success":
        summary.success += 1;
        break;
      case "partial_success":
        summary.partial_success += 1;
        break;
      case "skipped":
        summary.skipped += 1;
        break;
      case "needs_password":
        summary.needs_password += 1;
        break;
      case "cancelled":
        summary.cancelled += 1;
        break;
      case "failed":
      default:
        summary.failed += 1;
        break;
    }
  }
  return summary;
}

function outcomeIdentity(o: QuickOutcomeBrief): string {
  return o.key ?? o.path;
}

/// Merge a single resumed (or restarted) task result back into a multi-outcome
/// quick-extract batch without dropping sibling outcomes or their pending
/// resume entries. Picks the next pending item when the current item finished.
export function mergeQuickResumeOutcome(
  prevDone: QuickDonePayload,
  ctx: { resumeId?: string | null; originKey: string; targetIndex: number },
  resumeDone: QuickDonePayload,
): { merged: QuickDonePayload; nextSelectedIdx: number } {
  const nextOutcomes = prevDone.outcomes.slice();
  let matchIdx = -1;
  if (ctx.resumeId) {
    matchIdx = nextOutcomes.findIndex((o) => o.nestedPending?.resumeId === ctx.resumeId);
  }
  if (matchIdx < 0 && ctx.originKey) {
    matchIdx = nextOutcomes.findIndex((o) => outcomeIdentity(o) === ctx.originKey || o.path === ctx.originKey);
  }
  if (matchIdx < 0 && ctx.targetIndex >= 0 && ctx.targetIndex < nextOutcomes.length) {
    matchIdx = ctx.targetIndex;
  }

  const replacement = resumeDone.outcomes[0] ?? null;
  if (matchIdx >= 0 && replacement) {
    nextOutcomes[matchIdx] = replacement;
  } else if (matchIdx < 0 && replacement) {
    nextOutcomes.push(replacement);
    matchIdx = nextOutcomes.length - 1;
  }

  const summary = rebuildQuickSummaryFromOutcomes(
    nextOutcomes,
    (prevDone.summary.elapsed_ms ?? 0) + (resumeDone.summary.elapsed_ms ?? 0),
  );
  const openTargets: string[] = [];
  const seenTargets = new Set<string>();
  for (const o of nextOutcomes) {
    const ok =
      o.status === "success" ||
      (o.status === "partial_success" && ((o.files ?? 0) > 0 || (o.outputs?.length ?? 0) > 0));
    if (!ok) continue;
    const t = o.revealTarget ?? o.dest ?? null;
    if (t && !seenTargets.has(t)) {
      seenTargets.add(t);
      openTargets.push(t);
    }
  }
  const merged: QuickDonePayload = {
    attemptId: resumeDone.attemptId ?? prevDone.attemptId,
    summary,
    openTargets,
    deletedCount: (prevDone.deletedCount ?? 0) + (resumeDone.deletedCount ?? 0),
    deleteErrors: [...(prevDone.deleteErrors ?? []), ...(resumeDone.deleteErrors ?? [])],
    outcomes: nextOutcomes,
  };

  let nextSelectedIdx = matchIdx >= 0 ? matchIdx : 0;
  const replaced = nextOutcomes[nextSelectedIdx];
  if (!replaced?.nestedPending) {
    const nextPendingIdx = nextOutcomes.findIndex((o) => Boolean(o.nestedPending));
    if (nextPendingIdx >= 0) {
      nextSelectedIdx = nextPendingIdx;
    }
  }
  return { merged, nextSelectedIdx };
}

/// Merge newly completed outcomes with previously retained pending-nested items
/// so appending an independent archive while other tasks await missing volumes
/// never hides those pending continue entries.
export function mergeQuickOutcomesWithRetainedPending(
  retainedPending: QuickOutcomeBrief[],
  newDone: QuickDonePayload,
): { merged: QuickDonePayload; nextSelectedIdx: number } {
  const nextOutcomes = retainedPending.slice();
  for (const incoming of newDone.outcomes) {
    const id = outcomeIdentity(incoming);
    const existingIdx = nextOutcomes.findIndex((o) => outcomeIdentity(o) === id || o.path === incoming.path);
    if (existingIdx >= 0) {
      nextOutcomes[existingIdx] = incoming;
    } else {
      nextOutcomes.push(incoming);
    }
  }
  const summary = rebuildQuickSummaryFromOutcomes(nextOutcomes, newDone.summary.elapsed_ms ?? 0);
  const openTargets = Array.from(
    new Set(
      nextOutcomes
        .filter((o) => o.status === "success" || (o.status === "partial_success" && (o.files ?? 0) > 0))
        .map((o) => o.revealTarget ?? o.dest)
        .filter((v): v is string => Boolean(v)),
    ),
  );
  const firstPending = nextOutcomes.findIndex((o) => Boolean(o.nestedPending));
  return {
    merged: {
      ...newDone,
      summary,
      openTargets,
      outcomes: nextOutcomes,
    },
    nextSelectedIdx: firstPending >= 0 ? firstPending : Math.max(0, nextOutcomes.length - 1),
  };
}

/// True only when a task was skipped because of a persisted `processed.json` entry.
export function isHistorySkipReason(reason: string | null | undefined): boolean {
  return typeof reason === "string" && reason.includes("历史记录跳过");
}

/// Best real path to reveal/open for a finished task (handles auto-renaming and nesting).
export function primaryRevealTarget(
  task: Pick<Task, "status" | "dest" | "outputs" | "files">,
): string | null {
  const outputs = (task.outputs ?? []).filter((p) => p.trim().length > 0);
  if (outputs.length === 1) return outputs[0];
  if (outputs.length > 1) return task.dest || outputs[0];
  if (
    task.dest &&
    (task.status === "success" || task.status === "partial_success") &&
    (task.files ?? 0) > 0
  ) {
    return task.dest;
  }
  return null;
}

/// Immutable snapshot of the latest settled Main-window batch so removing a
/// queue row never contradicts the settled batch's denominator, status counts,
/// or total bytes.
export interface SettledBatchSnapshot {
  total: number;
  settled: number;
  summary: Summary;
}

export interface MainBatchProgress {
  settled: number;
  total: number;
  percent: number;
  known: boolean;
  waitingInput: boolean;
}

export function computeMainBatchProgress(opts: {
  running: boolean;
  waitingInput: boolean;
  batchKeys: readonly string[];
  getTask: (key: string) => Task | undefined;
  settledBatch: SettledBatchSnapshot | null;
  summary: Summary | null;
}): MainBatchProgress {
  const waitingInput = opts.running && opts.waitingInput;
  if (!opts.running && opts.settledBatch) {
    const total = Math.max(0, opts.settledBatch.total);
    const settled = Math.max(0, Math.min(opts.settledBatch.settled, total));
    return {
      settled,
      total,
      percent: computeBatchPercent({
        total,
        done: settled,
        sumPercent: settled * 100,
        running: false,
        settled: total > 0,
      }),
      known: total > 0,
      waitingInput: false,
    };
  }
  if (opts.batchKeys.length === 0) {
    return { settled: 0, total: 0, percent: 0, known: false, waitingInput };
  }
  const seen = new Set<string>();
  let doneCount = 0;
  let anyPercent = false;
  let sum = 0;
  let present = 0;
  for (let i = 0; i < opts.batchKeys.length; i += 1) {
    const k = opts.batchKeys[i];
    if (seen.has(k)) continue;
    seen.add(k);
    const t = opts.getTask(k);
    if (!t) continue;
    present += 1;
    if (t.phase === "done") {
      doneCount += 1;
      anyPercent = true;
      sum += 100;
    } else if (t.percent != null) {
      anyPercent = true;
      sum += t.percent;
    }
  }
  if (present === 0) {
    return { settled: 0, total: 0, percent: 0, known: false, waitingInput };
  }
  const settled = !opts.running && Boolean(opts.summary);
  if (anyPercent || settled) {
    return {
      settled: doneCount,
      total: present,
      percent: computeBatchPercent({
        total: present,
        done: doneCount,
        sumPercent: sum,
        running: opts.running,
        settled,
      }),
      known: true,
      waitingInput,
    };
  }
  const finished = opts.summary ? Math.min(opts.summary.total, present) : 0;
  return {
    settled: finished,
    total: present,
    percent: computeBatchPercent({
      total: present,
      done: finished,
      sumPercent: finished * 100,
      running: opts.running,
      settled,
    }),
    known: finished > 0,
    waitingInput,
  };
}

/// Unified batch progress percentage: never reports 100% until the backend
/// confirms the batch has settled and every logical task is done.
export function computeBatchPercent(opts: {
  total: number;
  done: number;
  sumPercent: number;
  running: boolean;
  settled: boolean;
}): number {
  if (opts.total <= 0) return 0;
  if (opts.settled && opts.done >= opts.total) return 100;
  const raw = Math.round(opts.sumPercent / opts.total);
  const clamped = Math.max(0, Math.min(100, raw));
  if (opts.running || !opts.settled || opts.done < opts.total) {
    return Math.min(99, clamped);
  }
  return clamped;
}

/// Returns true when warnings contain anything beyond non-first password candidate hints.
export function hasActionableWarnings(warnings?: readonly string[] | null): boolean {
  if (!warnings || warnings.length === 0) return false;
  return warnings.some((w) => !w.startsWith("使用候选密码"));
}

/// Lock quick-extract popup checkboxes once the current batch has settled with
/// no retry/resume/follow-up action left, so users never toggle options thinking
/// they will retroactively run on an already-finished task.
export function isQuickOptionsLocked(opts: {
  running: boolean;
  hasDone: boolean;
  hasPendingRetryAction: boolean;
}): boolean {
  return !opts.running && opts.hasDone && !opts.hasPendingRetryAction;
}

/// Compare two file modification timestamps at whole-second precision to match
/// `formatTimestamp` display strings (prevents contradicting `较新` chips on
/// sub-second differences).
export function compareConflictMtimeSeconds(
  incomingMtimeMs: number | null | undefined,
  existingMtimeMs: number | null | undefined,
): "incoming" | "existing" | "same" {
  if (incomingMtimeMs == null || existingMtimeMs == null) return "same";
  const inSec = Math.floor(incomingMtimeMs / 1000);
  const exSec = Math.floor(existingMtimeMs / 1000);
  if (inSec > exSec) return "incoming";
  if (exSec > inSec) return "existing";
  return "same";
}

/// Strict guard for auto-closing the quick-extract popup: forbid auto-close on
/// any unresolved issue (partial success, skips, integrity warnings, cleanup
/// warnings, missing passwords, failures, cancellations, or trash errors).
export function canAutoCloseQuickPopup(
  done: QuickDonePayload | null,
  options: { running: boolean; closeOnDone: boolean; hasQueuedFollowups: boolean },
): boolean {
  if (options.running || !options.closeOnDone || options.hasQueuedFollowups || !done) {
    return false;
  }
  const s = done.summary;
  if (
    s.total <= 0 ||
    s.success !== s.total ||
    (s.partial_success ?? 0) > 0 ||
    s.skipped > 0 ||
    s.needs_password > 0 ||
    s.failed > 0 ||
    s.cancelled > 0 ||
    done.deleteErrors.length > 0
  ) {
    return false;
  }
  return done.outcomes.every(
    (o) =>
      o.status === "success" &&
      !o.integrityIssues &&
      (o.skippedFiles ?? 0) === 0 &&
      !o.nestedPending &&
      !hasActionableWarnings(o.warnings),
  );
}
