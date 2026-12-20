import { useCallback, useEffect, useLayoutEffect, useRef, useState } from "react";
import { flushSync } from "react-dom";
import type { Task } from "../types";
import { DEFAULT_ROW_HEIGHT, VariableHeightIndex } from "../virtual-list";
import { TaskRow, type InlinePwDraft } from "./TaskRow";

interface VirtualTaskListProps {
  keys: string[];
  taskMap: Map<string, Task>;
  listVersion: number;
  running: boolean;
  onRetry: (path: string) => void;
  onRetryWithPassword: (path: string, password: string, remember: boolean) => void;
  onReextract: (path: string) => void;
  onReveal: (path: string) => void;
  onInspect: (path: string) => void;
  onPreview: (path: string) => void;
  onRemove: (key: string) => void;
  onToggleWarnings: (key: string) => void;
  onToggleVolumes: (key: string) => void;
  onResumeNested: (task: Task, inlinePassword?: string | null, remember?: boolean) => void;
  onContextMenu?: (e: React.MouseEvent, task: Task) => void;
  emptySlot: React.ReactNode;
}

const OVERSCAN_ROWS = 10;
const ESTIMATED_NESTED_ROW_HEIGHT = 138;

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return true;
  return target.isContentEditable;
}

function measureRowHeight(el: HTMLElement, entry?: ResizeObserverEntry): number {
  if (entry && "borderBoxSize" in entry && entry.borderBoxSize) {
    const raw = entry.borderBoxSize as unknown as
      | ResizeObserverSize
      | readonly ResizeObserverSize[];
    const box = Array.isArray(raw) ? raw[0] : (raw as ResizeObserverSize);
    if (box && typeof box.blockSize === "number" && box.blockSize > 0) {
      return Math.ceil(box.blockSize);
    }
  }
  if (typeof el.getBoundingClientRect === "function") {
    const h = el.getBoundingClientRect().height;
    if (h > 0) return Math.ceil(h);
  }
  if (el.offsetHeight > 0) return Math.ceil(el.offsetHeight);
  return entry ? Math.ceil(entry.contentRect.height) : 0;
}

function getVerticalPadding(el: HTMLElement): { padTop: number; padBottom: number } {
  if (typeof window === "undefined" || typeof window.getComputedStyle !== "function") {
    return { padTop: 0, padBottom: 0 };
  }
  const cs = window.getComputedStyle(el);
  return {
    padTop: Number.parseFloat(cs.paddingTop) || 0,
    padBottom: Number.parseFloat(cs.paddingBottom) || 0,
  };
}

function computeMaxScroll(el: HTMLElement, contentHeight: number): number {
  const { padTop, padBottom } = getVerticalPadding(el);
  const expected = contentHeight + padTop + padBottom;
  const actual = el.scrollHeight || 0;
  return Math.max(0, Math.ceil(Math.max(actual, expected) - el.clientHeight));
}

export function VirtualTaskList({
  keys,
  taskMap,
  listVersion,
  running,
  onRetry,
  onRetryWithPassword,
  onReextract,
  onReveal,
  onInspect,
  onPreview,
  onRemove,
  onToggleWarnings,
  onToggleVolumes,
  onResumeNested,
  onContextMenu,
  emptySlot,
}: VirtualTaskListProps) {
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const indexRef = useRef<VariableHeightIndex>(new VariableHeightIndex(DEFAULT_ROW_HEIGHT));
  const rowElsRef = useRef<Map<string, HTMLElement>>(new Map());
  const rowIndexRef = useRef<Map<string, number>>(new Map());
  const observerRef = useRef<ResizeObserver | null>(null);
  const rafRef = useRef<number | null>(null);
  const settleRafRef = useRef<number | null>(null);
  const settleAttemptsRef = useRef(0);
  const scrollTopRef = useRef(0);
  const pinToBottomRef = useRef(false);
  const programmaticTargetRef = useRef<number | null>(null);
  const keysRef = useRef<string[]>(keys);
  keysRef.current = keys;

  const cancelBottomPin = useCallback(() => {
    pinToBottomRef.current = false;
    settleAttemptsRef.current = 0;
    if (settleRafRef.current !== null && typeof window !== "undefined") {
      window.cancelAnimationFrame(settleRafRef.current);
      settleRafRef.current = null;
    }
  }, []);

  const setProgrammaticScroll = useCallback((el: HTMLElement, target: number) => {
    const prevTop = el.scrollTop;
    el.scrollTop = target;
    const applied = el.scrollTop;
    scrollTopRef.current = applied;
    if (Math.abs(applied - prevTop) > 0.5) {
      programmaticTargetRef.current = applied;
    } else {
      programmaticTargetRef.current = null;
    }
    return applied;
  }, []);

  const measureAllMountedRows = useCallback((): boolean => {
    const idxStore = indexRef.current;
    let changed = false;
    for (const [k, rowEl] of rowElsRef.current.entries()) {
      const idx = rowIndexRef.current.get(k);
      if (idx === undefined) continue;
      const measured = measureRowHeight(rowEl);
      if (measured <= 0) continue;
      if (idxStore.setHeight(k, measured, idx) !== 0) {
        changed = true;
      }
    }
    return changed;
  }, []);

  const runBottomSettleStep = useCallback(() => {
    settleRafRef.current = null;
    const el = scrollRef.current;
    if (!pinToBottomRef.current || !el || keysRef.current.length === 0) {
      cancelBottomPin();
      return;
    }
    const heightsChanged = measureAllMountedRows();
    if (heightsChanged) {
      flushSync(() => {
        setMeasureTick((v) => v + 1);
      });
    }
    const maxScroll = computeMaxScroll(el, indexRef.current.totalHeight());
    const needsScroll = Math.abs(el.scrollTop - maxScroll) > 0.5;
    if (needsScroll) {
      const applied = setProgrammaticScroll(el, maxScroll);
      flushSync(() => {
        setScrollTop(applied);
      });
    }

    const lastKey = keysRef.current[keysRef.current.length - 1];
    const lastRowEl = lastKey ? rowElsRef.current.get(lastKey) : undefined;
    const remaining = Math.max(0, (el.scrollHeight || 0) - el.clientHeight - el.scrollTop);
    let lastFullyVisible = false;
    if (lastRowEl && typeof lastRowEl.getBoundingClientRect === "function") {
      const viewRect = el.getBoundingClientRect();
      const innerBottom =
        viewRect.height > 0 ? viewRect.top + el.clientTop + el.clientHeight : 0;
      if (innerBottom > 0) {
        const rowBottom = lastRowEl.getBoundingClientRect().bottom;
        const btn = lastRowEl.querySelector(".task-nested-resume .btn-primary") as HTMLElement | null;
        const btnBottom = btn ? btn.getBoundingClientRect().bottom : rowBottom;
        lastFullyVisible =
          rowBottom <= innerBottom + 0.5 && btnBottom <= innerBottom + 0.5 && remaining <= 1;
      } else {
        lastFullyVisible = remaining <= 1;
      }
    } else if (lastRowEl) {
      lastFullyVisible = remaining <= 1;
    }

    if (lastFullyVisible && !heightsChanged && !needsScroll) {
      cancelBottomPin();
      return;
    }
    settleAttemptsRef.current += 1;
    if (settleAttemptsRef.current < 8 && typeof window !== "undefined") {
      settleRafRef.current = window.requestAnimationFrame(runBottomSettleStep);
    } else {
      cancelBottomPin();
    }
  }, [cancelBottomPin, measureAllMountedRows, setProgrammaticScroll]);

  const scheduleBottomSettle = useCallback(() => {
    if (settleRafRef.current !== null || typeof window === "undefined") return;
    settleRafRef.current = window.requestAnimationFrame(runBottomSettleStep);
  }, [runBottomSettleStep]);

  const [scrollTop, setScrollTop] = useState(0);
  const [viewportHeight, setViewportHeight] = useState(480);
  const [, setMeasureTick] = useState(0);

  // Preserve inline password & nested-resume draft state separately per task key
  // even while rows scroll out of view or are temporarily hidden by filters.
  const [pwOpenKeys, setPwOpenKeys] = useState<Set<string>>(() => new Set());
  const [pwDrafts, setPwDrafts] = useState<Record<string, InlinePwDraft>>({});
  const [resumeDrafts, setResumeDrafts] = useState<Record<string, InlinePwDraft>>({});

  indexRef.current.setKeys(keys);

  // Keep a lookup table from key -> position in `keys` for O(1) ResizeObserver updates,
  // and seed fallback height estimates for expanded nested-resume rows.
  useLayoutEffect(() => {
    const map = new Map<string, number>();
    const idxStore = indexRef.current;
    for (let i = 0; i < keys.length; i += 1) {
      const k = keys[i];
      map.set(k, i);
      const t = taskMap.get(k);
      idxStore.setEstimatedHeight(
        k,
        t && t.phase === "done" && t.nestedPending ? ESTIMATED_NESTED_ROW_HEIGHT : DEFAULT_ROW_HEIGHT,
        i,
      );
    }
    rowIndexRef.current = map;
    if (pinToBottomRef.current && scrollRef.current && keys.length > 0) {
      const el = scrollRef.current;
      const maxScroll = computeMaxScroll(el, idxStore.totalHeight());
      if (Math.abs(el.scrollTop - maxScroll) > 0.5) {
        const applied = setProgrammaticScroll(el, maxScroll);
        setScrollTop(applied);
      }
      scheduleBottomSettle();
    }
  }, [keys, taskMap, listVersion, scheduleBottomSettle, setProgrammaticScroll]);

  // Prune drafts ONLY when tasks are removed from `taskMap` or the queue is
  // cleared (`taskMap.size === 0`) — never when hidden by a non-empty filter.
  useEffect(() => {
    if (taskMap.size === 0) {
      indexRef.current.pruneHeights(new Set());
      setPwOpenKeys(new Set());
      setPwDrafts({});
      setResumeDrafts({});
      return;
    }
    setPwOpenKeys((prev) => {
      if (prev.size === 0) return prev;
      let changed = false;
      const next = new Set<string>();
      for (const k of prev) {
        if (taskMap.has(k)) next.add(k);
        else changed = true;
      }
      return changed ? next : prev;
    });
    setPwDrafts((prev) => {
      const ks = Object.keys(prev);
      if (ks.length === 0) return prev;
      const stale = ks.filter((k) => !taskMap.has(k));
      if (stale.length === 0) return prev;
      const next = { ...prev };
      for (const k of stale) delete next[k];
      return next;
    });
    setResumeDrafts((prev) => {
      const ks = Object.keys(prev);
      if (ks.length === 0) return prev;
      const stale = ks.filter((k) => !taskMap.has(k));
      if (stale.length === 0) return prev;
      const next = { ...prev };
      for (const k of stale) delete next[k];
      return next;
    });
  }, [taskMap, taskMap.size, listVersion]);

  // Clamp scrollTop and cancel any pending bottom pin when filtered list changes.
  useEffect(() => {
    cancelBottomPin();
    const el = scrollRef.current;
    if (keys.length === 0) {
      if (el) {
        setProgrammaticScroll(el, 0);
      } else {
        scrollTopRef.current = 0;
      }
      setScrollTop(0);
      return;
    }
    if (el) {
      const maxScroll = computeMaxScroll(el, indexRef.current.totalHeight());
      if (scrollTopRef.current > maxScroll) {
        const applied = setProgrammaticScroll(el, maxScroll);
        setScrollTop(applied);
      }
    }
  }, [keys.length, cancelBottomPin, setProgrammaticScroll]);

  useLayoutEffect(() => {
    const el = scrollRef.current;
    if (!el) return;
    const syncSize = () => {
      const h = el.clientHeight;
      if (h > 0) setViewportHeight(h);
    };
    syncSize();
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(syncSize);
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    if (typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver((entries) => {
      let changed = false;
      let aboveDelta = 0;
      const curScroll = scrollTopRef.current;
      const listEl = scrollRef.current;
      const contentScroll = listEl
        ? Math.max(0, curScroll - getVerticalPadding(listEl).padTop)
        : curScroll;
      for (const entry of entries) {
        const el = entry.target as HTMLElement;
        const key = el.dataset.taskKey;
        if (!key) continue;
        const idx = rowIndexRef.current.get(key);
        if (idx === undefined) continue;
        const measured = measureRowHeight(el, entry);
        if (measured <= 0) continue;
        const offsetBefore = indexRef.current.offsetOf(idx);
        const delta = indexRef.current.setHeight(key, measured, idx);
        if (delta !== 0) {
          changed = true;
          if (curScroll > 0 && offsetBefore + indexRef.current.heightOf(idx) - delta <= contentScroll) {
            aboveDelta += delta;
          }
        }
      }
      if (changed) {
        const el = scrollRef.current;
        if (pinToBottomRef.current && el) {
          const maxScroll = computeMaxScroll(el, indexRef.current.totalHeight());
          if (Math.abs(el.scrollTop - maxScroll) > 0.5) {
            const applied = setProgrammaticScroll(el, maxScroll);
            setScrollTop(applied);
          }
          scheduleBottomSettle();
        } else if (curScroll > 0 && aboveDelta !== 0 && el) {
          const nextScroll = Math.max(0, el.scrollTop + aboveDelta);
          const applied = setProgrammaticScroll(el, nextScroll);
          setScrollTop(applied);
        }
        setMeasureTick((v) => v + 1);
      }
    });
    observerRef.current = ro;
    for (const el of rowElsRef.current.values()) {
      ro.observe(el);
    }
    return () => {
      ro.disconnect();
      observerRef.current = null;
    };
  }, []);

  const bindRowEl = useCallback((key: string, el: HTMLDivElement | null) => {
    const prev = rowElsRef.current.get(key);
    const ro = observerRef.current;
    if (prev && prev !== el) {
      ro?.unobserve(prev);
      rowElsRef.current.delete(key);
    }
    if (el) {
      el.dataset.taskKey = key;
      rowElsRef.current.set(key, el);
      ro?.observe(el);
    }
  }, []);

  const handleScroll = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    const nextTop = el.scrollTop;
    const progTarget = programmaticTargetRef.current;
    if (progTarget !== null && Math.abs(nextTop - progTarget) <= 2) {
      programmaticTargetRef.current = null;
    } else {
      programmaticTargetRef.current = null;
      if (nextTop < scrollTopRef.current - 2) {
        cancelBottomPin();
      }
    }
    const delta = Math.abs(nextTop - scrollTopRef.current);
    scrollTopRef.current = nextTop;
    // Flush synchronously on large jumps to eliminate transient blank frames.
    if (delta > viewportHeight) {
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      setScrollTop(nextTop);
      return;
    }
    if (rafRef.current !== null) return;
    rafRef.current = window.requestAnimationFrame(() => {
      rafRef.current = null;
      setScrollTop(scrollTopRef.current);
    });
  }, [viewportHeight, cancelBottomPin]);

  const handleWheel = useCallback((e: React.WheelEvent<HTMLDivElement>) => {
    if (e.deltaY < 0) {
      cancelBottomPin();
    }
  }, [cancelBottomPin]);

  const handleKeyDown = useCallback((e: React.KeyboardEvent<HTMLDivElement>) => {
    if (isEditableTarget(e.target)) return;
    const el = scrollRef.current;
    if (!el || keys.length === 0) return;
    if (e.key === "ArrowUp" || e.key === "PageUp") {
      cancelBottomPin();
      return;
    }
    if (e.key === "End") {
      e.preventDefault();
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      pinToBottomRef.current = true;
      settleAttemptsRef.current = 0;
      measureAllMountedRows();
      const maxScroll = computeMaxScroll(el, indexRef.current.totalHeight());
      const applied = setProgrammaticScroll(el, maxScroll);
      flushSync(() => {
        setScrollTop(applied);
      });
      // Immediately re-measure newly mounted tail rows and align to true scrollHeight.
      if (measureAllMountedRows()) {
        flushSync(() => {
          setMeasureTick((v) => v + 1);
        });
      }
      const settledMax = computeMaxScroll(el, indexRef.current.totalHeight());
      if (Math.abs(el.scrollTop - settledMax) > 0.5) {
        const applied2 = setProgrammaticScroll(el, settledMax);
        flushSync(() => {
          setScrollTop(applied2);
        });
      }
      scheduleBottomSettle();
      return;
    }
    if (e.key === "Home") {
      e.preventDefault();
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
      cancelBottomPin();
      const applied = setProgrammaticScroll(el, 0);
      flushSync(() => {
        setScrollTop(applied);
      });
    }
  }, [keys.length, cancelBottomPin, measureAllMountedRows, scheduleBottomSettle, setProgrammaticScroll]);

  useEffect(() => {
    return () => {
      cancelBottomPin();
      if (rafRef.current !== null) {
        window.cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, [cancelBottomPin]);

  const handlePwToggle = useCallback((key: string, nextOpen: boolean) => {
    setPwOpenKeys((prev) => {
      const next = new Set(prev);
      if (nextOpen) next.add(key);
      else next.delete(key);
      return next;
    });
  }, []);

  const handlePwDraftChange = useCallback((key: string, draft: InlinePwDraft | null) => {
    setPwDrafts((prev) => {
      if (draft === null) {
        if (!(key in prev)) return prev;
        const copy = { ...prev };
        delete copy[key];
        return copy;
      }
      return { ...prev, [key]: draft };
    });
  }, []);

  const handleResumeDraftChange = useCallback((key: string, draft: InlinePwDraft | null) => {
    setResumeDrafts((prev) => {
      if (draft === null) {
        if (!(key in prev)) return prev;
        const copy = { ...prev };
        delete copy[key];
        return copy;
      }
      return { ...prev, [key]: draft };
    });
  }, []);

  const padTop = scrollRef.current ? getVerticalPadding(scrollRef.current).padTop : 0;
  const range = indexRef.current.computeRange(Math.max(0, scrollTop - padTop), viewportHeight, OVERSCAN_ROWS);

  // Reference listVersion so updates to existing task objects trigger visible range read.
  void listVersion;

  return (
    <div
      ref={scrollRef}
      className="task-list virtual-scroll"
      role="list"
      tabIndex={0}
      onScroll={handleScroll}
      onWheel={handleWheel}
      onKeyDown={handleKeyDown}
    >
      {keys.length === 0 ? (
        emptySlot
      ) : (
        <div
          className="virtual-spacer"
          style={{ height: `${range.totalHeight}px` }}
        >
          <div
            className="virtual-window"
            style={{ transform: `translate3d(0, ${range.offsetTop}px, 0)` }}
          >
            {keys.slice(range.start, range.end).map((key) => {
              const task = taskMap.get(key);
              if (!task) return null;
              return (
                <div
                  key={key}
                  ref={(el) => bindRowEl(key, el)}
                  className="virtual-row"
                >
                  <TaskRow
                    task={task}
                    running={running}
                    pwOpenControlled={pwOpenKeys.has(key)}
                    pwDraft={pwDrafts[key]}
                    resumeDraft={resumeDrafts[key]}
                    onPwToggle={handlePwToggle}
                    onPwDraftChange={handlePwDraftChange}
                    onResumeDraftChange={handleResumeDraftChange}
                    onRetry={onRetry}
                    onRetryWithPassword={onRetryWithPassword}
                    onReextract={onReextract}
                    onReveal={onReveal}
                    onInspect={onInspect}
                    onPreview={onPreview}
                    onRemove={onRemove}
                    onToggleWarnings={onToggleWarnings}
                    onToggleVolumes={onToggleVolumes}
                    onResumeNested={onResumeNested}
                    onContextMenu={onContextMenu}
                  />
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
