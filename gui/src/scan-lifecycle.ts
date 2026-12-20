// Deterministic lifecycle tracker for background scan IDs.
// Handles both "invoke returns before done" and "done arrives before invoke
// returns" without leaving stale banners or double-triggering auto-start.
// Zero React dependencies.

import type { LayoutMode } from "./types";

export interface ActiveScanEntry {
  source: string;
  autoStart: boolean;
  layout: LayoutMode | null;
  activeKeys: string[];
  added: number;
  requeued: number;
  closedDrawer: boolean;
  found: number;
}

export interface ScanBannerState {
  active: true;
  found: number;
  source: string;
}

const MAX_COMPLETED_SCANS = 512;

export class ScanLifecycleManager {
  private active = new Map<number, ActiveScanEntry>();
  private completed = new Set<number>();
  private completedOrder: number[] = [];

  get activeCount(): number {
    return this.active.size;
  }

  get completedCount(): number {
    return this.completed.size;
  }

  private markCompleted(scanId: number): void {
    if (this.completed.has(scanId)) return;
    this.completed.add(scanId);
    this.completedOrder.push(scanId);
    while (this.completedOrder.length > MAX_COMPLETED_SCANS) {
      const oldest = this.completedOrder.shift();
      if (oldest !== undefined) {
        this.completed.delete(oldest);
      }
    }
  }

  /// Register metadata returned by `invoke("start_scan_paths")`.
  /// If the terminal `done` event already arrived and finalized this `scanId`,
  /// ignore the late invoke return so no ghost banner reappears.
  registerFromInvoke(
    scanId: number,
    meta: { source: string; autoStart: boolean; layout: LayoutMode | null },
  ): { registered: boolean; banner: ScanBannerState | null } {
    if (this.completed.has(scanId)) {
      return { registered: false, banner: this.currentBanner() };
    }
    const existing = this.active.get(scanId);
    if (existing) {
      existing.source = meta.source;
      existing.autoStart = meta.autoStart;
      existing.layout = meta.layout;
      return { registered: false, banner: this.currentBanner() };
    }
    this.active.set(scanId, {
      source: meta.source,
      autoStart: meta.autoStart,
      layout: meta.layout,
      activeKeys: [],
      added: 0,
      requeued: 0,
      closedDrawer: false,
      found: 0,
    });
    return { registered: true, banner: this.currentBanner() };
  }

  /// Process an incoming `anyzip://scan` event.
  /// Returns `completedNow: true` strictly once per `scanId` so `finalizeAdded`
  /// and auto-start can never run twice.
  applyEvent(payload: {
    scanId: number;
    source: string;
    autoStart: boolean;
    layout?: LayoutMode | null;
    totalFound: number;
    done: boolean;
  }): {
    entry: ActiveScanEntry | null;
    ignored: boolean;
    completedNow: boolean;
    banner: ScanBannerState | null;
  } {
    if (this.completed.has(payload.scanId)) {
      return {
        entry: null,
        ignored: true,
        completedNow: false,
        banner: this.currentBanner(),
      };
    }
    let entry = this.active.get(payload.scanId);
    if (!entry) {
      entry = {
        source: payload.source,
        autoStart: payload.autoStart,
        layout: payload.layout ?? null,
        activeKeys: [],
        added: 0,
        requeued: 0,
        closedDrawer: false,
        found: payload.totalFound,
      };
      this.active.set(payload.scanId, entry);
    } else {
      entry.found = Math.max(entry.found, payload.totalFound);
    }

    if (payload.done) {
      this.active.delete(payload.scanId);
      this.markCompleted(payload.scanId);
      return {
        entry,
        ignored: false,
        completedNow: true,
        banner: this.currentBanner(),
      };
    }

    return {
      entry,
      ignored: false,
      completedNow: false,
      banner: this.currentBanner(),
    };
  }

  /// Cancel/clear all active scans (e.g. when clearing queue).
  /// Marks active scan IDs completed so late events cannot resurrect a banner.
  clear(): void {
    for (const id of this.active.keys()) {
      this.markCompleted(id);
    }
    this.active.clear();
  }

  currentBanner(): ScanBannerState | null {
    if (this.active.size === 0) return null;
    const first = this.active.values().next().value;
    if (!first) return null;
    return { active: true, found: first.found, source: first.source };
  }
}
