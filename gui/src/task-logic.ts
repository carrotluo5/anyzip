// Pure helpers shared by the GUI shell. They hold the behaviours that are easy
// to regress and cheap to unit-test without a DOM: password whitespace rules,
// the progress reset applied to finished tasks, and the version fallback.

import type { LayoutMode, OpenPathsPayload, Task, TaskStatus } from "./types";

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
