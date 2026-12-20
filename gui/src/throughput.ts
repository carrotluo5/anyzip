// Adaptive EWMA throughput & ETA estimator for multi-task batches, pause/resume,
// conflict-input waits, stale-sample expiration, unknown totals, and nested layers.
// Zero React dependencies.

export interface ThroughputSnapshot {
  speedBps: number;
  processedBytes: number;
  totalBytes: number;
  totalKnown: boolean;
  etaSeconds: number | null;
  estimating: boolean;
  paused: boolean;
  waitingInput: boolean;
  stale: boolean;
}

interface TaskSample {
  layerOffset: number;
  currentLayerProcessed: number;
  currentLayerTotal: number | null;
  done: boolean;
  finalBytes: number;
}

const SPEED_ALPHA = 0.28;
const ETA_ALPHA = 0.25;
const WARMUP_MS = 500;
const MIN_SAMPLE_DT_MS = 120;
const STALE_SAMPLE_MS = 5000;

export class BatchThroughputMeter {
  private tasks: Map<string, TaskSample> = new Map();
  private startedAtMs: number | null = null;
  private pausedAtMs: number | null = null;
  private pausedTotalMs = 0;
  private waitingInput = false;
  private waitFreezesClock = false;
  private lastProgressActiveMs = 0;
  private lastSampleActiveMs = 0;
  private lastSampleBytes = 0;
  private sampleCount = 0;
  private smoothedSpeed = 0;
  private smoothedEta: number | null = null;

  reset(nowMs = Date.now()): void {
    this.tasks.clear();
    this.startedAtMs = nowMs;
    this.pausedAtMs = null;
    this.pausedTotalMs = 0;
    this.waitingInput = false;
    this.waitFreezesClock = false;
    this.lastProgressActiveMs = 0;
    this.lastSampleActiveMs = 0;
    this.lastSampleBytes = 0;
    this.sampleCount = 0;
    this.smoothedSpeed = 0;
    this.smoothedEta = null;
  }

  private ensureStarted(nowMs: number): void {
    if (this.startedAtMs === null) {
      this.startedAtMs = nowMs;
    }
  }

  private isClockFrozen(): boolean {
    return this.pausedAtMs !== null;
  }

  private syncFreeze(shouldFreeze: boolean, nowMs: number): void {
    if (shouldFreeze && this.pausedAtMs === null) {
      this.pausedAtMs = nowMs;
    } else if (!shouldFreeze && this.pausedAtMs !== null) {
      this.pausedTotalMs += Math.max(0, nowMs - this.pausedAtMs);
      this.pausedAtMs = null;
      const active = this.activeElapsedMs(nowMs);
      this.lastSampleActiveMs = active;
      this.lastProgressActiveMs = active;
      this.lastSampleBytes = this.totalProcessed();
    }
  }

  private activeElapsedMs(nowMs: number): number {
    if (this.startedAtMs === null) return 0;
    const effectiveNow = this.pausedAtMs !== null ? this.pausedAtMs : nowMs;
    return Math.max(0, effectiveNow - this.startedAtMs - this.pausedTotalMs);
  }

  private manualPaused = false;

  setPaused(paused: boolean, nowMs = Date.now()): void {
    this.ensureStarted(nowMs);
    this.manualPaused = paused;
    this.syncFreeze(this.manualPaused || this.waitFreezesClock, nowMs);
  }

  setWaitingInput(waiting: boolean, hasOtherActiveWorkers: boolean, nowMs = Date.now()): void {
    this.ensureStarted(nowMs);
    this.waitingInput = waiting;
    this.waitFreezesClock = waiting && !hasOtherActiveWorkers;
    this.syncFreeze(this.manualPaused || this.waitFreezesClock, nowMs);
  }

  registerTask(key: string, expectedTotalBytes: number | null = null, nowMs = Date.now()): void {
    this.ensureStarted(nowMs);
    const existing = this.tasks.get(key);
    if (existing) {
      if (expectedTotalBytes != null && expectedTotalBytes > 0) {
        existing.currentLayerTotal = expectedTotalBytes;
      }
      return;
    }
    this.tasks.set(key, {
      layerOffset: 0,
      currentLayerProcessed: 0,
      currentLayerTotal: expectedTotalBytes != null && expectedTotalBytes > 0 ? expectedTotalBytes : null,
      done: false,
      finalBytes: 0,
    });
  }

  setTaskTotal(key: string, totalBytes: number | null | undefined, nowMs = Date.now()): void {
    if (totalBytes == null || totalBytes <= 0) return;
    this.ensureStarted(nowMs);
    const cur = this.tasks.get(key);
    if (!cur) {
      this.registerTask(key, totalBytes, nowMs);
      return;
    }
    if (!cur.done) {
      cur.currentLayerTotal = totalBytes;
    }
  }

  /// Advances a task into a nested archive layer so byte totals never regress.
  onNestedLayer(key: string, nowMs = Date.now()): void {
    this.ensureStarted(nowMs);
    const cur = this.tasks.get(key);
    if (!cur || cur.done) return;
    cur.layerOffset += cur.currentLayerProcessed;
    cur.currentLayerProcessed = 0;
    cur.currentLayerTotal = null;
  }

  updateProgress(
    key: string,
    processedBytes: number | null | undefined,
    totalBytes: number | null | undefined,
    nowMs = Date.now(),
  ): void {
    this.ensureStarted(nowMs);
    let cur = this.tasks.get(key);
    if (!cur) {
      this.registerTask(key, totalBytes ?? null, nowMs);
      cur = this.tasks.get(key)!;
    }
    if (cur.done) return;
    if (totalBytes != null && totalBytes > 0) {
      cur.currentLayerTotal = totalBytes;
    }
    if (processedBytes != null && processedBytes >= 0) {
      const nextVal = Math.max(cur.currentLayerProcessed, processedBytes);
      if (nextVal > cur.currentLayerProcessed) {
        this.lastProgressActiveMs = this.activeElapsedMs(nowMs);
      }
      cur.currentLayerProcessed = nextVal;
      if (cur.currentLayerTotal != null && cur.currentLayerProcessed > cur.currentLayerTotal) {
        cur.currentLayerTotal = cur.currentLayerProcessed;
      }
    }
    this.sample(nowMs);
  }

  finishTask(key: string, actualBytes: number | null | undefined, nowMs = Date.now()): void {
    this.ensureStarted(nowMs);
    let cur = this.tasks.get(key);
    if (!cur) {
      this.registerTask(key, actualBytes ?? null, nowMs);
      cur = this.tasks.get(key)!;
    }
    const accumulated = cur.layerOffset + cur.currentLayerProcessed;
    const nextFinal = Math.max(accumulated, actualBytes ?? 0);
    if (nextFinal > accumulated) {
      this.lastProgressActiveMs = this.activeElapsedMs(nowMs);
    }
    cur.finalBytes = nextFinal;
    cur.done = true;
    this.sample(nowMs);
  }

  private totalProcessed(): number {
    let sum = 0;
    for (const t of this.tasks.values()) {
      sum += t.done ? t.finalBytes : t.layerOffset + t.currentLayerProcessed;
    }
    return sum;
  }

  private aggregateTotals(): { totalBytes: number; totalKnown: boolean } {
    if (this.tasks.size === 0) return { totalBytes: 0, totalKnown: false };
    let sum = 0;
    let unknown = false;
    for (const t of this.tasks.values()) {
      if (t.done) {
        sum += t.finalBytes;
      } else if (t.currentLayerTotal != null && t.currentLayerTotal > 0) {
        sum += t.layerOffset + Math.max(t.currentLayerTotal, t.currentLayerProcessed);
      } else {
        unknown = true;
      }
    }
    return { totalBytes: sum, totalKnown: !unknown && sum > 0 };
  }

  private sample(nowMs: number): void {
    if (this.isClockFrozen()) return;
    const activeMs = this.activeElapsedMs(nowMs);
    const bytes = this.totalProcessed();
    const dtMs = activeMs - this.lastSampleActiveMs;
    const db = bytes - this.lastSampleBytes;
    if (dtMs < MIN_SAMPLE_DT_MS || db < 0) return;

    const instSpeed = db > 0 ? (db * 1000) / dtMs : 0;
    if (this.sampleCount === 0 && instSpeed > 0) {
      this.smoothedSpeed = instSpeed;
    } else if (instSpeed > 0) {
      this.smoothedSpeed = SPEED_ALPHA * instSpeed + (1 - SPEED_ALPHA) * this.smoothedSpeed;
    } else if (dtMs >= 1000) {
      this.smoothedSpeed *= 0.65;
    }
    this.lastSampleActiveMs = activeMs;
    this.lastSampleBytes = bytes;
    this.sampleCount += 1;

    const { totalBytes, totalKnown } = this.aggregateTotals();
    if (totalKnown && this.smoothedSpeed > 1) {
      const remaining = Math.max(0, totalBytes - bytes);
      const rawEta = remaining / this.smoothedSpeed;
      if (this.smoothedEta === null) {
        this.smoothedEta = rawEta;
      } else {
        this.smoothedEta = ETA_ALPHA * rawEta + (1 - ETA_ALPHA) * this.smoothedEta;
      }
    } else if (!totalKnown) {
      this.smoothedEta = null;
    }
  }

  snapshot(nowMs = Date.now()): ThroughputSnapshot {
    const processedBytes = this.totalProcessed();
    const { totalBytes, totalKnown } = this.aggregateTotals();
    const paused = this.manualPaused;
    const waitingFrozen = this.waitFreezesClock;
    const activeMs = this.activeElapsedMs(nowMs);
    const stale =
      !paused &&
      !waitingFrozen &&
      this.sampleCount > 0 &&
      activeMs - this.lastProgressActiveMs >= STALE_SAMPLE_MS;
    const warmedUp = activeMs >= WARMUP_MS || this.sampleCount >= 2;
    const estimating =
      !paused &&
      !waitingFrozen &&
      (stale || !warmedUp || this.smoothedSpeed <= 0 || !totalKnown);
    const etaSeconds =
      !paused &&
      !waitingFrozen &&
      !stale &&
      warmedUp &&
      totalKnown &&
      this.smoothedSpeed > 1 &&
      this.smoothedEta !== null
        ? Math.max(0, this.smoothedEta)
        : null;
    return {
      speedBps: paused || waitingFrozen || stale ? 0 : warmedUp ? this.smoothedSpeed : 0,
      processedBytes,
      totalBytes: totalKnown ? totalBytes : 0,
      totalKnown,
      etaSeconds,
      estimating,
      paused,
      waitingInput: this.waitingInput,
      stale,
    };
  }
}
