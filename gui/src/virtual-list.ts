// Dynamic-height virtual list index using lazy prefix sums + binary search.
// Zero React dependencies so it can be unit-tested directly under node --test.

export const DEFAULT_ROW_HEIGHT = 56;

export interface VisibleRange {
  start: number;
  end: number; // exclusive
  totalHeight: number;
  offsetTop: number;
}

export class VariableHeightIndex {
  private keys: string[] = [];
  private heights: Map<string, number> = new Map();
  private estimatedHeights: Map<string, number> = new Map();
  private offsets: Float64Array = new Float64Array(1);
  private dirtyFrom = 0;
  readonly defaultHeight: number;

  constructor(defaultHeight = DEFAULT_ROW_HEIGHT) {
    this.defaultHeight = defaultHeight;
  }

  get count(): number {
    return this.keys.length;
  }

  setKeys(keys: string[]): void {
    const prev = this.keys;
    if (prev.length === keys.length) {
      let same = true;
      for (let i = 0; i < keys.length; i += 1) {
        if (prev[i] !== keys[i]) {
          same = false;
          break;
        }
      }
      if (same) return;
    }
    this.keys = keys;
    if (this.offsets.length !== keys.length + 1) {
      this.offsets = new Float64Array(keys.length + 1);
    }
    this.dirtyFrom = 0;
  }

  heightOfKey(key: string): number {
    return this.heights.get(key) ?? this.estimatedHeights.get(key) ?? this.defaultHeight;
  }

  /// Provide a fallback height estimate for unmeasured rows (never overrides a
  /// real measured height recorded by `setHeight`).
  setEstimatedHeight(key: string, nextHeight: number, indexHint?: number): void {
    if (this.heights.has(key)) return;
    const normalized = Math.max(24, Math.round(nextHeight));
    const prev = this.estimatedHeights.get(key) ?? this.defaultHeight;
    if (prev === normalized) return;
    if (normalized === this.defaultHeight) {
      this.estimatedHeights.delete(key);
    } else {
      this.estimatedHeights.set(key, normalized);
    }
    if (indexHint !== undefined && this.keys[indexHint] === key) {
      if (indexHint < this.dirtyFrom) this.dirtyFrom = indexHint;
    } else {
      const idx = this.keys.indexOf(key);
      if (idx >= 0 && idx < this.dirtyFrom) {
        this.dirtyFrom = idx;
      }
    }
  }

  heightOf(index: number): number {
    const key = this.keys[index];
    return key === undefined ? this.defaultHeight : this.heightOfKey(key);
  }

  /// Update measured height for `key`. Returns `next - prev` pixel delta.
  setHeight(key: string, nextHeight: number, indexHint?: number): number {
    const normalized = Math.max(24, Math.round(nextHeight));
    const prev = this.heights.get(key) ?? this.estimatedHeights.get(key) ?? this.defaultHeight;
    if (this.heights.get(key) === normalized) return 0;
    this.heights.set(key, normalized);
    this.estimatedHeights.delete(key);
    if (prev === normalized) return 0;
    if (indexHint !== undefined && this.keys[indexHint] === key) {
      if (indexHint < this.dirtyFrom) this.dirtyFrom = indexHint;
    } else {
      const idx = this.keys.indexOf(key);
      if (idx >= 0 && idx < this.dirtyFrom) {
        this.dirtyFrom = idx;
      }
    }
    return normalized - prev;
  }

  pruneHeights(validKeys: Set<string>): void {
    for (const key of this.heights.keys()) {
      if (!validKeys.has(key)) this.heights.delete(key);
    }
    for (const key of this.estimatedHeights.keys()) {
      if (!validKeys.has(key)) this.estimatedHeights.delete(key);
    }
    this.dirtyFrom = 0;
  }

  private ensureOffsets(): void {
    const len = this.keys.length;
    if (this.dirtyFrom > len) return;
    if (this.offsets.length !== len + 1) {
      this.offsets = new Float64Array(len + 1);
      this.dirtyFrom = 0;
    }
    let acc = this.dirtyFrom === 0 ? 0 : this.offsets[this.dirtyFrom];
    this.offsets[this.dirtyFrom] = acc;
    for (let i = this.dirtyFrom; i < len; i += 1) {
      const key = this.keys[i];
      acc += this.heights.get(key) ?? this.estimatedHeights.get(key) ?? this.defaultHeight;
      this.offsets[i + 1] = acc;
    }
    this.dirtyFrom = len + 1;
  }

  totalHeight(): number {
    this.ensureOffsets();
    return this.offsets[this.keys.length];
  }

  offsetOf(index: number): number {
    if (index <= 0) return 0;
    this.ensureOffsets();
    const clamped = Math.min(index, this.keys.length);
    return this.offsets[clamped];
  }

  /// Largest index `i` such that `offsetOf(i) <= y` (0 when empty or y <= 0).
  findIndexAtOffset(y: number): number {
    const len = this.keys.length;
    if (len === 0 || y <= 0) return 0;
    this.ensureOffsets();
    if (y >= this.offsets[len]) return len - 1;
    let lo = 0;
    let hi = len - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (this.offsets[mid] <= y) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  }

  computeRange(scrollTop: number, viewportHeight: number, overscan = 6): VisibleRange {
    const len = this.keys.length;
    if (len === 0) {
      return { start: 0, end: 0, totalHeight: 0, offsetTop: 0 };
    }
    this.ensureOffsets();
    const totalHeight = this.offsets[len];
    const safeViewport = Math.max(viewportHeight, this.defaultHeight);
    const first = this.findIndexAtOffset(Math.max(0, scrollTop));
    const last = this.findIndexAtOffset(Math.max(0, scrollTop) + safeViewport);
    const start = Math.max(0, first - overscan);
    const end = Math.min(len, last + 1 + overscan);
    return {
      start,
      end,
      totalHeight,
      offsetTop: this.offsets[start],
    };
  }
}
