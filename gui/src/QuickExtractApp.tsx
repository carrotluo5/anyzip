import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  ConflictClearedPayload,
  ConflictPromptDto,
  DEFAULT_SETTINGS,
  LayoutMode,
  NestedPending,
  NestedResumeCheckDto,
  OpenPathsPayload,
  QuickDonePayload,
  QuickOutcomeBrief,
  QuickPlanPayload,
  Settings,
  SplitGroupInfo,
  TaskEvent,
} from "./types";
import {
  canAutoCloseQuickPopup,
  computeBatchPercent,
  groupOpenPayloadsByLayout,
  hasActionableWarnings,
  isQuickOptionsLocked,
  mergeQuickOutcomesWithRetainedPending,
  mergeQuickResumeOutcome,
  passwordToSubmit,
} from "./task-logic";
import { EventCoalescer } from "./task-store";
import { BatchThroughputMeter, type ThroughputSnapshot } from "./throughput";
import {
  CSS_MASK_SUPPORTED,
  applyTheme,
  basename,
  errText,
  formatEta,
  formatSpeed,
  humanBytes,
  isComposingKeyEvent,
  normalizeSettings,
  stageLabel,
  statusLabel,
} from "./utils";
import {
  AlertCircleIcon,
  AlertTriangleIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  EyeIcon,
  FolderIcon,
  LayersIcon,
  LockIcon,
  PlayIcon,
  WinCloseIcon,
  WinMinIcon,
} from "./components/Icons";
import { ConflictDialog } from "./components/ConflictDialog";
import "./App.css";

interface QuickItem {
  key: string;
  id?: number;
  name: string;
  format?: string | null;
  percent: number | null;
  line: string;
  stage: string;
  dest: string | null;
  outputs?: string[];
  skippedFiles?: number;
  renamedItems?: number;
  integrityIssues?: boolean;
  nestedPending?: NestedPending | null;
  splitGroup?: SplitGroupInfo | null;
  volumesOpen?: boolean;
  done: boolean;
  status?: string | null;
  reason?: string | null;
}

interface QuickViewState {
  totalCount: number;
  doneCount: number;
  knownCount: number;
  sumPercent: number;
  currentItem: QuickItem | null;
}

const EMPTY_QUICK_VIEW: QuickViewState = {
  totalCount: 0,
  doneCount: 0,
  knownCount: 0,
  sumPercent: 0,
  currentItem: null,
};

interface QuickFilterFollowupResult {
  remainingPaths: string[];
  skippedCount: number;
}

function formatQuickTelemetry(snap: ThroughputSnapshot): string {
  if (snap.paused) return "已暂停";
  const bytesPart = snap.totalKnown
    ? `${humanBytes(snap.processedBytes)} / ${humanBytes(snap.totalBytes)}`
    : snap.processedBytes > 0
      ? `已处理 ${humanBytes(snap.processedBytes)}`
      : "";
  if (snap.waitingInput && snap.speedBps <= 0) {
    return ["等待冲突选择…", bytesPart].filter(Boolean).join(" · ");
  }
  const prefix = snap.waitingInput ? "等待选择 · 其余任务进行中" : "";
  if (snap.stale) {
    return [prefix, "估算中…", bytesPart].filter(Boolean).join(" · ");
  }
  const parts: string[] = [];
  if (prefix) parts.push(prefix);
  if (snap.speedBps > 0) parts.push(formatSpeed(snap.speedBps));
  if (bytesPart) parts.push(bytesPart);
  if (snap.etaSeconds != null) parts.push(formatEta(snap.etaSeconds));
  else if (snap.estimating) parts.push("估算中…");
  return parts.join(" · ");
}

function isWindowsAgent(): boolean {
  return typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);
}

function isMacAgent(): boolean {
  return typeof navigator !== "undefined" && /Mac/i.test(navigator.userAgent);
}

export default function QuickExtractApp() {
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS);
  const [openFolder, setOpenFolder] = useState<boolean>(DEFAULT_SETTINGS.quickOpenFolder);
  const [deleteArchive, setDeleteArchive] = useState<boolean>(DEFAULT_SETTINGS.quickDeleteArchive);
  const [closeOnDone, setCloseOnDone] = useState<boolean>(DEFAULT_SETTINGS.quickCloseOnDone);

  const [quickView, setQuickView] = useState<QuickViewState>(EMPTY_QUICK_VIEW);
  const [scanning, setScanning] = useState(false);
  const [running, setRunning] = useState(false);
  const [filteringFollowup, setFilteringFollowup] = useState(false);
  const [paused, setPaused] = useState(false);
  const [donePayload, setDonePayload] = useState<QuickDonePayload | null>(null);
  const [selectedOutcomeIdx, setSelectedOutcomeIdx] = useState(0);
  const [restartPathsByKey, setRestartPathsByKey] = useState<Record<string, string>>({});
  const [queuedFollowupCount, setQueuedFollowupCount] = useState(0);
  const [failedFollowup, setFailedFollowup] = useState<{
    req: OpenPathsPayload;
    error: string;
  } | null>(null);
  const [activity, setActivity] = useState("正在准备解压…");
  const [telemetryText, setTelemetryText] = useState("");
  const [conflictPrompt, setConflictPrompt] = useState<ConflictPromptDto | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [revealError, setRevealError] = useState<string | null>(null);
  const [openVolumesByKey, setOpenVolumesByKey] = useState<Record<string, boolean>>({});

  const [inlinePw, setInlinePw] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [rememberPw, setRememberPw] = useState(false);

  const runningRef = useRef(false);
  const filteringFollowupRef = useRef(false);
  const resumeInFlightRef = useRef(false);
  const disposedRef = useRef(false);
  const optionsRef = useRef({
    openFolder: DEFAULT_SETTINGS.quickOpenFolder,
    deleteArchive: DEFAULT_SETTINGS.quickDeleteArchive,
    closeOnDone: DEFAULT_SETTINGS.quickCloseOnDone,
  });
  const queueEpochRef = useRef(0);
  const donePayloadRef = useRef<QuickDonePayload | null>(null);
  const activeResumeCtxRef = useRef<{
    resumeId: string | null;
    originKey: string;
    targetIndex: number;
    previousDone: QuickDonePayload;
  } | null>(null);
  const retainedPendingBatchRef = useRef<QuickOutcomeBrief[]>([]);
  const acceptedAttemptRef = useRef(0);
  const acceptingNextRef = useRef(false);
  const itemMapRef = useRef<Map<string, QuickItem>>(new Map());
  const itemOrderRef = useRef<string[]>([]);
  const idToKeyRef = useRef<Map<number, string>>(new Map());
  const familyToKeyRef = useRef<Map<string, string>>(new Map());
  const activeCursorRef = useRef(0);
  const doneCountRef = useRef(0);
  const knownCountRef = useRef(0);
  const sumPercentRef = useRef(0);
  const otherActiveRef = useRef(0);
  const batchChainCoveredFamiliesRef = useRef<
    Map<string, { volumeCount: number; hadMissing: boolean }>
  >(new Map());
  const batchChainCoveredPathsRef = useRef<Set<string>>(new Set());
  const throughputRef = useRef<BatchThroughputMeter>(new BatchThroughputMeter());
  const progressCoalescerRef = useRef<EventCoalescer<Partial<QuickItem>> | null>(null);
  const activityCoalescerRef = useRef<EventCoalescer<string> | null>(null);
  const viewCoalescerRef = useRef<EventCoalescer<boolean> | null>(null);
  const activeLayoutRef = useRef<LayoutMode | null>("smart");
  const burstBufferRef = useRef<OpenPathsPayload[]>([]);
  const burstTimerRef = useRef<number | null>(null);
  const queuedFollowupsRef = useRef<OpenPathsPayload[]>([]);
  const drainFollowupRef = useRef<(epoch: number) => void>(() => {});

  useEffect(() => {
    donePayloadRef.current = donePayload;
  }, [donePayload]);

  useEffect(() => {
    optionsRef.current = { openFolder, deleteArchive, closeOnDone };
  }, [openFolder, deleteArchive, closeOnDone]);

  const resolveCurrentItem = useCallback((): QuickItem | null => {
    const order = itemOrderRef.current;
    const map = itemMapRef.current;
    while (activeCursorRef.current < order.length) {
      const it = map.get(order[activeCursorRef.current]);
      if (it && !it.done) return it;
      activeCursorRef.current += 1;
    }
    for (let i = order.length - 1; i >= 0; i -= 1) {
      const it = map.get(order[i]);
      if (it) return it;
    }
    return null;
  }, []);

  const commitQuickView = useCallback(() => {
    const cur = resolveCurrentItem();
    setQuickView({
      totalCount: itemOrderRef.current.length,
      doneCount: doneCountRef.current,
      knownCount: knownCountRef.current,
      sumPercent: sumPercentRef.current,
      currentItem: cur ? { ...cur } : null,
    });
  }, [resolveCurrentItem]);

  const clearChainCoverage = useCallback(() => {
    batchChainCoveredFamiliesRef.current.clear();
    batchChainCoveredPathsRef.current.clear();
  }, []);

  const recordCoverage = useCallback((path: string, split: SplitGroupInfo | null) => {
    if (split && split.familyId) {
      const hadMissing = Boolean(split.missingHint || split.missingFirst);
      const prev = batchChainCoveredFamiliesRef.current.get(split.familyId);
      if (prev) {
        batchChainCoveredFamiliesRef.current.set(split.familyId, {
          volumeCount: Math.max(prev.volumeCount, split.volumes.length),
          hadMissing: prev.hadMissing && hadMissing,
        });
      } else {
        batchChainCoveredFamiliesRef.current.set(split.familyId, {
          volumeCount: split.volumes.length,
          hadMissing,
        });
      }
      return;
    }
    if (path) {
      batchChainCoveredPathsRef.current.add(path);
    }
  }, []);

  const applyItemStatsDelta = useCallback((prev: QuickItem | undefined, next: QuickItem | undefined) => {
    if (prev) {
      if (prev.done) doneCountRef.current -= 1;
      if (prev.done || prev.percent != null) knownCountRef.current -= 1;
      sumPercentRef.current -= prev.done ? 100 : (prev.percent ?? 0);
      if (!prev.done && prev.stage !== "queued" && prev.id != null) otherActiveRef.current -= 1;
    }
    if (next) {
      if (next.done) doneCountRef.current += 1;
      if (next.done || next.percent != null) knownCountRef.current += 1;
      sumPercentRef.current += next.done ? 100 : (next.percent ?? 0);
      if (!next.done && next.stage !== "queued" && next.id != null) otherActiveRef.current += 1;
    }
  }, []);

  const resetItemStore = useCallback(() => {
    itemMapRef.current.clear();
    itemOrderRef.current = [];
    idToKeyRef.current.clear();
    familyToKeyRef.current.clear();
    activeCursorRef.current = 0;
    doneCountRef.current = 0;
    knownCountRef.current = 0;
    sumPercentRef.current = 0;
    otherActiveRef.current = 0;
  }, []);

  if (!progressCoalescerRef.current) {
    progressCoalescerRef.current = new EventCoalescer<Partial<QuickItem>>(
      80,
      (batch) => {
        const map = itemMapRef.current;
        let changed = false;
        for (const [key, patch] of batch) {
          const cur = map.get(key);
          if (!cur || cur.done) continue;
          const next = { ...cur, ...patch };
          applyItemStatsDelta(cur, next);
          map.set(key, next);
          changed = true;
        }
        if (changed) commitQuickView();
      },
      (prev, next) => ({ ...prev, ...next }),
    );
  }
  if (!activityCoalescerRef.current) {
    activityCoalescerRef.current = new EventCoalescer<string>(80, (batch) => {
      const latest = batch.get("activity");
      if (latest !== undefined) setActivity(latest);
    });
  }
  if (!viewCoalescerRef.current) {
    viewCoalescerRef.current = new EventCoalescer<boolean>(80, (batch) => {
      if (batch.get("view")) commitQuickView();
    });
  }

  const flushCoalesced = useCallback(() => {
    progressCoalescerRef.current?.flushNow();
    viewCoalescerRef.current?.flushNow();
    activityCoalescerRef.current?.flushNow();
  }, []);

  const disposeCoalesced = useCallback(() => {
    progressCoalescerRef.current?.dispose();
    viewCoalescerRef.current?.dispose();
    activityCoalescerRef.current?.dispose();
  }, []);

  useEffect(() => {
    return () => {
      disposeCoalesced();
    };
  }, [disposeCoalesced]);

  const startBatch = useCallback(
    async (
      paths: string[],
      options?: {
        layout?: LayoutMode | null;
        password?: string | null;
        rememberPassword?: boolean;
        preserveChainCoverage?: boolean;
        queueEpoch?: number;
        replaceOutcomeCtx?: {
          resumeId: string | null;
          originKey: string;
          targetIndex: number;
          previousDone: QuickDonePayload;
        };
        retainPendingFrom?: QuickOutcomeBrief[];
      },
    ) => {
      const unique = Array.from(new Set(paths.map((p) => p.trim()).filter((p) => p.length > 0)));
      if (unique.length === 0) return;

      const layout = options?.layout ?? activeLayoutRef.current ?? "smart";
      activeLayoutRef.current = layout;

      if (typeof options?.queueEpoch === "number") {
        queueEpochRef.current = options.queueEpoch;
      } else if (!options?.preserveChainCoverage && !options?.replaceOutcomeCtx) {
        queueEpochRef.current += 1;
      }

      if (options?.replaceOutcomeCtx) {
        activeResumeCtxRef.current = options.replaceOutcomeCtx;
        retainedPendingBatchRef.current = [];
      } else {
        activeResumeCtxRef.current = null;
        retainedPendingBatchRef.current = options?.retainPendingFrom ?? [];
      }

      disposeCoalesced();
      if (!options?.preserveChainCoverage) {
        clearChainCoverage();
      }
      runningRef.current = true;
      acceptingNextRef.current = true;
      resetItemStore();
      throughputRef.current.reset();
      setTelemetryText("估算中…");
      setConflictPrompt(null);
      setScanning(true);
      setRunning(true);
      setPaused(false);
      setFailedFollowup(null);
      setDonePayload(null);
      setSelectedOutcomeIdx(0);
      if (options?.replaceOutcomeCtx) {
        const rk = options.replaceOutcomeCtx.originKey;
        setRestartPathsByKey((prev) => {
          if (!(rk in prev)) return prev;
          const copy = { ...prev };
          delete copy[rk];
          return copy;
        });
      } else {
        setRestartPathsByKey({});
      }
      setErrorMsg(null);
      setRevealError(null);
      setActivity("正在扫描与归组文件…");
      // Replace raw input/folder placeholders with Rust's canonical logical task plan.
      setQuickView(EMPTY_QUICK_VIEW);

      try {
        const attemptId = await invoke<number>("quick_start", {
          req: {
            files: unique,
            password: options?.password ?? null,
            rememberPassword: Boolean(options?.rememberPassword),
            layout,
          },
        });
        if (typeof attemptId === "number" && attemptId >= acceptedAttemptRef.current) {
          acceptedAttemptRef.current = attemptId;
          acceptingNextRef.current = false;
        }
      } catch (error) {
        runningRef.current = false;
        acceptingNextRef.current = false;
        const rctx = activeResumeCtxRef.current;
        activeResumeCtxRef.current = null;
        retainedPendingBatchRef.current = [];
        if (rctx) {
          setDonePayload(rctx.previousDone);
          setSelectedOutcomeIdx(Math.min(rctx.targetIndex, Math.max(0, rctx.previousDone.outcomes.length - 1)));
          setQuickView({
            totalCount: rctx.previousDone.outcomes.length,
            doneCount: rctx.previousDone.outcomes.length,
            knownCount: rctx.previousDone.outcomes.length,
            sumPercent: rctx.previousDone.outcomes.length * 100,
            currentItem: null,
          });
        }
        setScanning(false);
        setRunning(false);
        setPaused(false);
        setErrorMsg(errText(error));
        setActivity("启动失败");
      }
    },
    [clearChainCoverage, disposeCoalesced, resetItemStore],
  );

  const enqueueIncoming = useCallback(
    (payload: OpenPathsPayload) => {
      if (!payload || !Array.isArray(payload.paths) || payload.paths.length === 0) return;
      if (runningRef.current || filteringFollowupRef.current) {
        queuedFollowupsRef.current.push(payload);
        setQueuedFollowupCount(queuedFollowupsRef.current.length);
        return;
      }
      burstBufferRef.current.push(payload);
      if (burstTimerRef.current != null) {
        window.clearTimeout(burstTimerRef.current);
      }
      burstTimerRef.current = window.setTimeout(() => {
        burstTimerRef.current = null;
        const batch = burstBufferRef.current.splice(0);
        const groups = groupOpenPayloadsByLayout(batch);
        if (groups.length === 0) return;
        if (runningRef.current || filteringFollowupRef.current) {
          queuedFollowupsRef.current.push(...groups);
          setQueuedFollowupCount(queuedFollowupsRef.current.length);
          return;
        }
        const epoch = ++queueEpochRef.current;
        const [first, ...rest] = groups;
        if (rest.length > 0) {
          queuedFollowupsRef.current.push(...rest);
        }
        setQueuedFollowupCount(queuedFollowupsRef.current.length);
        const curDone = donePayloadRef.current;
        const retainPending = curDone
          ? curDone.outcomes.filter((o) => Boolean(o.nestedPending))
          : [];
        void startBatch(first.paths, {
          layout: first.layout ?? "smart",
          queueEpoch: epoch,
          ...(retainPending.length > 0 ? { retainPendingFrom: retainPending } : {}),
        });
      }, 220);
    },
    [startBatch],
  );

  const drainNextFollowup = useCallback(
    (epoch: number) => {
      if (
        disposedRef.current ||
        epoch !== queueEpochRef.current ||
        runningRef.current ||
        filteringFollowupRef.current
      ) {
        return;
      }
      const pendingGroups = groupOpenPayloadsByLayout(queuedFollowupsRef.current);
      if (pendingGroups.length === 0) {
        queuedFollowupsRef.current = [];
        setQueuedFollowupCount(0);
        clearChainCoverage();
        return;
      }
      const [head, ...rest] = pendingGroups;
      queuedFollowupsRef.current = rest;
      setQueuedFollowupCount(rest.length);
      filteringFollowupRef.current = true;
      setFilteringFollowup(true);
      const coveredFamilies = Array.from(batchChainCoveredFamiliesRef.current.entries()).map(
        ([familyId, meta]) => ({
          familyId,
          volumeCount: meta.volumeCount,
          hadMissing: meta.hadMissing,
        }),
      );
      const coveredPaths = Array.from(batchChainCoveredPathsRef.current.values());
      void invoke<QuickFilterFollowupResult>("quick_filter_followup", {
        req: {
          paths: head.paths,
          coveredFamilies,
          coveredPaths,
        },
      })
        .then((filtered) => {
          filteringFollowupRef.current = false;
          if (disposedRef.current || epoch !== queueEpochRef.current) return;
          setFilteringFollowup(false);
          if (filtered.remainingPaths.length > 0) {
            const curDone = donePayloadRef.current;
            const retainPending = curDone
              ? curDone.outcomes.filter((o) => Boolean(o.nestedPending))
              : [];
            void startBatch(filtered.remainingPaths, {
              layout: head.layout ?? "smart",
              preserveChainCoverage: true,
              queueEpoch: epoch,
              ...(retainPending.length > 0 ? { retainPendingFrom: retainPending } : {}),
            });
          } else if (queuedFollowupsRef.current.length > 0) {
            drainFollowupRef.current(epoch);
          } else {
            clearChainCoverage();
          }
        })
        .catch((err) => {
          filteringFollowupRef.current = false;
          if (disposedRef.current || epoch !== queueEpochRef.current) return;
          setFilteringFollowup(false);
          const msg = errText(err);
          setFailedFollowup({ req: head, error: msg });
          setErrorMsg(`追加任务校验失败：${msg}`);
        });
    },
    [clearChainCoverage, startBatch],
  );

  useEffect(() => {
    drainFollowupRef.current = drainNextFollowup;
  }, [drainNextFollowup]);

  /* ---------- 主题监听 ---------- */

  useEffect(() => {
    applyTheme(settings.theme);
    if (settings.theme !== "system" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => applyTheme("system");
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, [settings.theme]);

  /* ---------- 事件绑定与冷启动接管 ---------- */

  useEffect(() => {
    let disposed = false;
    disposedRef.current = false;
    const unsubs: Array<() => void> = [];

    (async () => {
      try {
        const loaded = normalizeSettings(await invoke<Partial<Settings>>("settings_get"));
        if (!disposed) {
          setSettings(loaded);
          setOpenFolder(loaded.quickOpenFolder);
          setDeleteArchive(loaded.quickDeleteArchive);
          setCloseOnDone(loaded.quickCloseOnDone);
        }
      } catch {
        /* ignore */
      }

      const uSettings = await listen<Settings>("anyzip://settings-changed", (ev) => {
        if (disposed) return;
        const next = normalizeSettings(ev.payload);
        setSettings(next);
        setOpenFolder(next.quickOpenFolder);
        setDeleteArchive(next.quickDeleteArchive);
        setCloseOnDone(next.quickCloseOnDone);
      });
      if (disposed) uSettings();
      else unsubs.push(uSettings);

      const acceptAttempt = (attemptId?: number): boolean => {
        if (typeof attemptId !== "number") return true;
        if (attemptId < acceptedAttemptRef.current) return false;
        if (attemptId > acceptedAttemptRef.current) {
          if (acceptingNextRef.current || acceptedAttemptRef.current === 0) {
            acceptedAttemptRef.current = attemptId;
            acceptingNextRef.current = false;
            return true;
          }
          return false;
        }
        return true;
      };

      const uConflict = await listen<ConflictPromptDto>("anyzip://quick-conflict-prompt", (ev) => {
        if (!disposed && ev.payload) {
          flushCoalesced();
          setConflictPrompt(ev.payload);
        }
      });
      if (disposed) uConflict();
      else unsubs.push(uConflict);

      const uConflictCleared = await listen<ConflictClearedPayload>(
        "anyzip://conflict-cleared",
        (ev) => {
          const payload = ev.payload;
          if (disposed || !payload || payload.window !== "quick") return;
          setConflictPrompt((cur) => {
            if (!cur) return null;
            if (payload.conflictId == null || cur.id === payload.conflictId) {
              return null;
            }
            return cur;
          });
        },
      );
      if (disposed) uConflictCleared();
      else unsubs.push(uConflictCleared);

      const uPlan = await listen<QuickPlanPayload>("anyzip://quick-plan", (ev) => {
        const plan = ev.payload;
        if (disposed || !plan || !acceptAttempt(plan.attemptId)) return;
        if (plan.scanning) {
          setScanning(true);
          setActivity("正在扫描与归组文件…");
          return;
        }
        setScanning(false);
        disposeCoalesced();
        resetItemStore();
        const nextOrder: string[] = [];
        for (const t of plan.tasks) {
          const split = t.split ?? null;
          recordCoverage(t.path, split);
          if (split) {
            familyToKeyRef.current.set(split.familyId, t.path);
          }
          if (!itemMapRef.current.has(t.path)) {
            nextOrder.push(t.path);
          }
          const prev = itemMapRef.current.get(t.path);
          const item: QuickItem = {
            key: t.path,
            name: split ? split.displayName : basename(t.path),
            percent: 0,
            line: "",
            stage: "queued",
            dest: null,
            splitGroup: split,
            volumesOpen: false,
            done: false,
          };
          applyItemStatsDelta(prev, item);
          itemMapRef.current.set(t.path, item);
        }
        itemOrderRef.current = nextOrder;
        commitQuickView();
        setActivity(nextOrder.length > 0 ? `准备解压 ${nextOrder.length} 个任务…` : "没有找到可处理的文件");
      });
      if (disposed) uPlan();
      else unsubs.push(uPlan);

      const uEvent = await listen<TaskEvent & { attemptId?: number }>("anyzip://quick-event", (ev) => {
        if (disposed) return;
        const payload = ev.payload;
        if (!acceptAttempt(payload.attemptId)) return;
        switch (payload.type) {
          case "task_queued": {
            const split = payload.split ?? null;
            recordCoverage(payload.path, split);
            let mappedKey = payload.path;
            if (split) {
              const existingFamKey = familyToKeyRef.current.get(split.familyId);
              if (existingFamKey) mappedKey = existingFamKey;
              else familyToKeyRef.current.set(split.familyId, payload.path);
              // Collapse any sibling raw volume placeholders into one logical entry.
              for (const v of split.volumes) {
                if (v.path !== mappedKey) {
                  const removed = itemMapRef.current.get(v.path);
                  if (removed) {
                    applyItemStatsDelta(removed, undefined);
                    itemMapRef.current.delete(v.path);
                    itemOrderRef.current = itemOrderRef.current.filter((k) => k !== v.path);
                  }
                }
              }
            }
            idToKeyRef.current.set(payload.id, mappedKey);
            throughputRef.current.registerTask(mappedKey, null);
            const cur = itemMapRef.current.get(mappedKey);
            if (!cur) {
              itemOrderRef.current.push(mappedKey);
              const next: QuickItem = {
                key: mappedKey,
                id: payload.id,
                name: split ? split.displayName : basename(payload.path),
                percent: 0,
                line: "",
                stage: "queued",
                dest: null,
                splitGroup: split,
                volumesOpen: false,
                done: false,
              };
              applyItemStatsDelta(undefined, next);
              itemMapRef.current.set(mappedKey, next);
            } else {
              const next: QuickItem = {
                ...cur,
                id: payload.id,
                name: split ? split.displayName : cur.name,
                splitGroup: split ?? cur.splitGroup ?? null,
              };
              applyItemStatsDelta(cur, next);
              itemMapRef.current.set(mappedKey, next);
            }
            if (!cur || itemOrderRef.current[activeCursorRef.current] === mappedKey) {
              viewCoalescerRef.current?.enqueue("view", true);
            }
            break;
          }
          case "task_detected": {
            const key = idToKeyRef.current.get(payload.id);
            if (!key) break;
            if (payload.detection.total_uncompressed > 0) {
              throughputRef.current.setTaskTotal(key, payload.detection.total_uncompressed);
            }
            const cur = itemMapRef.current.get(key);
            if (cur && !cur.done) {
              itemMapRef.current.set(key, {
                ...cur,
                format: payload.detection.format ?? payload.detection.container,
              });
              if (itemOrderRef.current[activeCursorRef.current] === key) {
                viewCoalescerRef.current?.enqueue("view", true);
              }
            }
            break;
          }
          case "task_stage": {
            const key = idToKeyRef.current.get(payload.id);
            if (!key) break;
            const cur = itemMapRef.current.get(key);
            if (!cur || cur.done) break;
            if (payload.stage === "nested") {
              throughputRef.current.onNestedLayer(key);
            }
            const label = stageLabel(payload.stage) + (payload.detail ? ` · ${payload.detail}` : "");
            activityCoalescerRef.current?.enqueue("activity", `${basename(key)} · ${label}`);
            progressCoalescerRef.current?.enqueue(key, { stage: payload.stage });
            break;
          }
          case "task_progress": {
            const key = idToKeyRef.current.get(payload.id);
            if (!key) break;
            const cur = itemMapRef.current.get(key);
            if (!cur || cur.done) break;
            throughputRef.current.updateProgress(key, payload.processed_bytes, payload.total_bytes);
            if (payload.line) {
              activityCoalescerRef.current?.enqueue("activity", `${basename(key)} · ${payload.line}`);
            }
            progressCoalescerRef.current?.enqueue(key, {
              ...(payload.percent != null ? { percent: payload.percent } : {}),
              ...(payload.line ? { line: payload.line } : {}),
            });
            break;
          }
          case "task_finished": {
            flushCoalesced();
            const o = payload.outcome;
            const key = idToKeyRef.current.get(payload.id) ?? o.path;
            throughputRef.current.finishTask(key, o.bytes);
            const cur = itemMapRef.current.get(key);
            if (cur) {
              const next: QuickItem = {
                ...cur,
                done: true,
                status: o.status,
                dest: o.dest ?? cur.dest,
                outputs: o.outputs ?? [],
                skippedFiles: o.skipped_files ?? 0,
                renamedItems: o.renamed_items ?? 0,
                integrityIssues: Boolean(o.integrity_issues),
                nestedPending: o.nested_pending ?? null,
                reason: o.reason ?? null,
                percent: o.status === "success" || o.status === "skipped" ? 100 : cur.percent,
              };
              applyItemStatsDelta(cur, next);
              itemMapRef.current.set(key, next);
              commitQuickView();
            }
            break;
          }
          default:
            break;
        }
      });
      if (disposed) uEvent();
      else unsubs.push(uEvent);

      const uDone = await listen<QuickDonePayload>("anyzip://quick-done", (ev) => {
        if (disposed) return;
        const done = ev.payload;
        if (!acceptAttempt(done.attemptId)) return;
        flushCoalesced();
        runningRef.current = false;
        acceptingNextRef.current = false;
        setScanning(false);
        setConflictPrompt(null);
        setRunning(false);
        setPaused(false);
        setTelemetryText("");

        const rctx = activeResumeCtxRef.current;
        activeResumeCtxRef.current = null;
        const retainedPending = retainedPendingBatchRef.current;
        retainedPendingBatchRef.current = [];

        let finalDone = done;
        let nextSel = Math.max(0, done.outcomes.findIndex((o) => Boolean(o.nestedPending)));
        if (rctx) {
          const out = mergeQuickResumeOutcome(rctx.previousDone, rctx, done);
          finalDone = out.merged;
          nextSel = out.nextSelectedIdx;
        } else if (retainedPending.length > 0) {
          const out = mergeQuickOutcomesWithRetainedPending(retainedPending, done);
          finalDone = out.merged;
          nextSel = out.nextSelectedIdx;
        }

        donePayloadRef.current = finalDone;
        setDonePayload(finalDone);
        setSelectedOutcomeIdx(nextSel);
        setRevealError(null);
        if (rctx || retainedPending.length > 0) {
          const totalN = finalDone.outcomes.length;
          setQuickView((prev) => ({
            ...prev,
            totalCount: totalN,
            doneCount: totalN,
            knownCount: totalN,
            sumPercent: totalN * 100,
          }));
        } else {
          commitQuickView();
        }

        if (finalDone.deleteErrors.length > 0) {
          setErrorMsg(finalDone.deleteErrors[0]);
        }

        if (done.summary.cancelled > 0) {
          queueEpochRef.current += 1;
          queuedFollowupsRef.current = [];
          setQueuedFollowupCount(0);
          setFailedFollowup(null);
          clearChainCoverage();
          return;
        }
        drainFollowupRef.current(queueEpochRef.current);
      });
      if (disposed) uDone();
      else unsubs.push(uDone);

      const uOpen = await listen<OpenPathsPayload>("anyzip://quick-open", (ev) => {
        if (!disposed) enqueueIncoming(ev.payload);
      });
      if (disposed) uOpen();
      else unsubs.push(uOpen);

      try {
        const pending = await invoke<OpenPathsPayload[]>("quick_take_pending");
        if (!disposed && Array.isArray(pending) && pending.length > 0) {
          const groups = groupOpenPayloadsByLayout(pending);
          if (groups.length > 0) {
            const epoch = ++queueEpochRef.current;
            const [first, ...rest] = groups;
            if (rest.length > 0) {
              queuedFollowupsRef.current.push(...rest);
              setQueuedFollowupCount(queuedFollowupsRef.current.length);
            }
            void startBatch(first.paths, {
              layout: first.layout ?? "smart",
              queueEpoch: epoch,
            });
          }
        }
      } catch (error) {
        if (!disposed) setErrorMsg(errText(error));
      }
    })();

    return () => {
      disposed = true;
      disposedRef.current = true;
      queueEpochRef.current += 1;
      for (const unsub of unsubs) unsub();
      if (burstTimerRef.current != null) {
        window.clearTimeout(burstTimerRef.current);
        burstTimerRef.current = null;
      }
    };
  }, [
    applyItemStatsDelta,
    clearChainCoverage,
    commitQuickView,
    disposeCoalesced,
    enqueueIncoming,
    flushCoalesced,
    recordCoverage,
    resetItemStore,
    startBatch,
  ]);

  /* ---------- 自动关闭弹窗 ---------- */

  useEffect(() => {
    const canClose = canAutoCloseQuickPopup(donePayload, {
      running,
      closeOnDone,
      hasQueuedFollowups:
        queuedFollowupCount > 0 ||
        queuedFollowupsRef.current.length > 0 ||
        filteringFollowup ||
        filteringFollowupRef.current ||
        failedFollowup !== null,
    });
    if (!canClose) return;

    const timer = window.setTimeout(() => {
      void getCurrentWindow().close().catch(() => {});
    }, 450);
    return () => window.clearTimeout(timer);
  }, [running, donePayload, closeOnDone, filteringFollowup, queuedFollowupCount, failedFollowup]);

  useEffect(() => {
    if (!running) {
      throughputRef.current.setWaitingInput(false, false);
      setTelemetryText("");
      return;
    }
    const tick = () => {
      const waiting = conflictPrompt !== null;
      const conflictTaskActive =
        waiting &&
        (() => {
          const ck = idToKeyRef.current.get(conflictPrompt.taskId);
          if (!ck) return false;
          const it = itemMapRef.current.get(ck);
          return Boolean(it && !it.done && it.stage !== "queued");
        })();
      const otherActive = waiting && otherActiveRef.current - (conflictTaskActive ? 1 : 0) > 0;
      throughputRef.current.setWaitingInput(waiting, otherActive);
      setTelemetryText(formatQuickTelemetry(throughputRef.current.snapshot()));
    };
    tick();
    const timer = window.setInterval(tick, 350);
    return () => window.clearInterval(timer);
  }, [running, paused, conflictPrompt]);

  /* ---------- 选项同步 & 操作 ---------- */

  async function updateOptions(patch: {
    openFolder?: boolean;
    deleteArchive?: boolean;
    closeOnDone?: boolean;
  }) {
    const prev = optionsRef.current;
    const next = { ...prev, ...patch };
    optionsRef.current = next;
    setOpenFolder(next.openFolder);
    setDeleteArchive(next.deleteArchive);
    setCloseOnDone(next.closeOnDone);
    try {
      const saved = await invoke<{
        openFolder: boolean;
        deleteArchive: boolean;
        closeOnDone: boolean;
      }>("quick_update_options", next);
      if (optionsRef.current === next) {
        optionsRef.current = {
          openFolder: saved.openFolder,
          deleteArchive: saved.deleteArchive,
          closeOnDone: saved.closeOnDone,
        };
        setOpenFolder(saved.openFolder);
        setDeleteArchive(saved.deleteArchive);
        setCloseOnDone(saved.closeOnDone);
      }
    } catch (error) {
      if (optionsRef.current === next) {
        optionsRef.current = prev;
        setOpenFolder(prev.openFolder);
        setDeleteArchive(prev.deleteArchive);
        setCloseOnDone(prev.closeOnDone);
      }
      setErrorMsg(errText(error));
    }
  }

  async function handlePauseToggle() {
    try {
      if (paused) {
        await invoke("quick_resume");
        throughputRef.current.setPaused(false);
        setTelemetryText(formatQuickTelemetry(throughputRef.current.snapshot()));
        setPaused(false);
      } else {
        await invoke("quick_pause");
        throughputRef.current.setPaused(true);
        setTelemetryText(formatQuickTelemetry(throughputRef.current.snapshot()));
        setPaused(true);
      }
    } catch (error) {
      setErrorMsg(errText(error));
    }
  }

  async function handleCancel() {
    queueEpochRef.current += 1;
    queuedFollowupsRef.current = [];
    setQueuedFollowupCount(0);
    setFailedFollowup(null);
    filteringFollowupRef.current = false;
    setFilteringFollowup(false);
    clearChainCoverage();
    setConflictPrompt(null);
    try {
      await invoke("quick_cancel");
      setPaused(false);
    } catch {
      /* ignore */
    }
  }

  const handleResolveConflict = useCallback(
    (conflictId: number, action: "overwrite" | "skip" | "rename" | "cancel", applyToBatch: boolean) => {
      setConflictPrompt((cur) => (cur && cur.id === conflictId ? null : cur));
      void invoke("resolve_conflict", { conflictId, action, applyToBatch }).catch((err) => {
        setErrorMsg(errText(err));
      });
    },
    [],
  );

  async function handleResumeNested(
    targetOutcome: QuickOutcomeBrief,
    targetIndex: number,
    pending: NestedPending,
    pw?: string | null,
  ) {
    if (runningRef.current || resumeInFlightRef.current) return;
    const originKey = targetOutcome.key ?? targetOutcome.path;
    const prevDone = donePayloadRef.current;
    if (!pending.resumeId) {
      setErrorMsg("缺少可信的中间文件记录，请点击「重新开始」从原始压缩包重新解压");
      const src = pending.originPath ?? targetOutcome.path;
      if (src) {
        setRestartPathsByKey((prev) => ({ ...prev, [originKey]: src }));
      }
      return;
    }
    resumeInFlightRef.current = true;
    try {
      const check = await invoke<NestedResumeCheckDto>("check_nested_resume", {
        resumeId: pending.resumeId,
      });
      if (runningRef.current) return;
      if (!check.valid) {
        if (check.failureKind === "missing_volume") {
          const nextReason =
            check.reason ??
            (check.split?.missingHint
              ? `内层分卷尚未齐备：${check.split.missingHint}`
              : pending.reason);
          setDonePayload((cur) => {
            if (!cur) return cur;
            return {
              ...cur,
              outcomes: cur.outcomes.map((o) => {
                const curPending = o.nestedPending;
                if (!curPending || curPending.resumeId !== pending.resumeId) return o;
                return {
                  ...o,
                  reason: nextReason,
                  nestedPending: {
                    ...curPending,
                    reason: nextReason,
                    missingHint: check.split?.missingHint ?? curPending.missingHint ?? null,
                  },
                };
              }),
            };
          });
          setErrorMsg(null);
          return;
        }
        const reason =
          check.reason ?? "中间内层文件已失效，请点击「重新开始」从原始压缩包重新解压";
        setDonePayload((cur) => {
          if (!cur) return cur;
          return {
            ...cur,
            outcomes: cur.outcomes.map((o) =>
              o.nestedPending?.resumeId === pending.resumeId
                ? { ...o, nestedPending: null, reason }
                : o,
            ),
          };
        });
        const src =
          pending.originPath && pending.originPath.length > 0
            ? pending.originPath
            : targetOutcome.path;
        if (src) {
          setRestartPathsByKey((prev) => ({ ...prev, [originKey]: src }));
        }
        setErrorMsg(reason);
        return;
      }
    } catch (err) {
      setErrorMsg(`检查中间文件失败：${errText(err)}`);
      return;
    } finally {
      resumeInFlightRef.current = false;
    }

    if (prevDone) {
      activeResumeCtxRef.current = {
        resumeId: pending.resumeId,
        originKey,
        targetIndex,
        previousDone: prevDone,
      };
    } else {
      activeResumeCtxRef.current = null;
    }
    disposeCoalesced();
    clearChainCoverage();
    runningRef.current = true;
    acceptingNextRef.current = true;
    idToKeyRef.current.clear();
    familyToKeyRef.current.clear();
    throughputRef.current.reset();
    setTelemetryText("估算中…");
    setConflictPrompt(null);
    setScanning(false);
    setRunning(true);
    setPaused(false);
    setDonePayload(null);
    setRestartPathsByKey((prev) => {
      if (!(originKey in prev)) return prev;
      const copy = { ...prev };
      delete copy[originKey];
      return copy;
    });
    setErrorMsg(null);
    setRevealError(null);
    setActivity(`继续解压内层：${basename(pending.resumeEntry)}`);
    try {
      const attemptId = await invoke<number>("quick_resume_nested", {
        req: {
          resumeId: pending.resumeId,
          password: pw && pw.length > 0 ? pw : null,
          rememberPassword: rememberPw,
        },
      });
      if (typeof attemptId === "number" && attemptId >= acceptedAttemptRef.current) {
        acceptedAttemptRef.current = attemptId;
        acceptingNextRef.current = false;
      }
    } catch (err) {
      runningRef.current = false;
      acceptingNextRef.current = false;
      const rctx = activeResumeCtxRef.current;
      activeResumeCtxRef.current = null;
      if (rctx) {
        setDonePayload(rctx.previousDone);
        setSelectedOutcomeIdx(
          Math.min(rctx.targetIndex, Math.max(0, rctx.previousDone.outcomes.length - 1)),
        );
      }
      setRunning(false);
      setPaused(false);
      setErrorMsg(errText(err));
    }
  }

  async function handleCloseWindow() {
    queueEpochRef.current += 1;
    queuedFollowupsRef.current = [];
    setQueuedFollowupCount(0);
    setFailedFollowup(null);
    filteringFollowupRef.current = false;
    setFilteringFollowup(false);
    clearChainCoverage();
    if (runningRef.current) {
      try {
        await invoke("quick_cancel");
      } catch {
        /* ignore */
      }
    }
    try {
      await getCurrentWindow().close();
    } catch {
      /* ignore */
    }
  }

  async function handleMinimizeWindow() {
    try {
      await getCurrentWindow().minimize();
    } catch {
      /* ignore */
    }
  }

  async function handleOpenMainWindow() {
    try {
      await invoke("show_main_window");
    } catch {
      /* ignore */
    }
  }

  async function handleOpenPath(target: string | null | undefined) {
    if (!target) return;
    setRevealError(null);
    try {
      await invoke("open_folder_target", { path: target });
    } catch (error) {
      // Keep extraction outcome/title intact when only manual reveal fails.
      setRevealError(errText(error));
    }
  }

  const outcomes = donePayload?.outcomes ?? [];
  const clampedOutcomeIdx =
    outcomes.length > 0 ? Math.min(selectedOutcomeIdx, outcomes.length - 1) : 0;
  const selectedOutcome: QuickOutcomeBrief | null =
    !running && outcomes.length > 0 ? (outcomes[clampedOutcomeIdx] ?? outcomes[0]) : null;
  const selectedOutcomeKey = selectedOutcome ? (selectedOutcome.key ?? selectedOutcome.path) : null;
  const selectedRestartPath = selectedOutcomeKey ? (restartPathsByKey[selectedOutcomeKey] ?? null) : null;
  const totalWrittenFiles = outcomes.reduce((acc, o) => acc + (o.files ?? 0), 0);
  const totalWrittenBytes = outcomes.reduce((acc, o) => acc + (o.bytes ?? 0), 0);
  const selectedRevealTarget =
    selectedOutcome?.revealTarget ??
    (donePayload && outcomes.length === 0 ? donePayload.openTargets[0] ?? null : null);

  const needsPwOutcomes = outcomes.filter((o) => o.status === "needs_password");
  const failedOutcomes = outcomes.filter((o) => o.status === "failed");
  const partialOutcomes = outcomes.filter((o) => o.status === "partial_success");
  const skippedOutcomes = outcomes.filter((o) => o.status === "skipped");
  // Strictly bind the nested continue bar to the currently selected outcome so
  // switching to a finished item never shows another task's Continue button.
  const pendingNestedOutcome = selectedOutcome?.nestedPending ? selectedOutcome : null;

  function handlePasswordSubmit(event: FormEvent) {
    event.preventDefault();
    const submitted = passwordToSubmit(inlinePw);
    if (!submitted || needsPwOutcomes.length === 0) return;
    const targets = needsPwOutcomes.map((o) => o.path);
    setInlinePw("");
    void startBatch(targets, {
      password: submitted,
      rememberPassword: rememberPw,
    });
  }

  const summary = donePayload?.summary;
  const totalCount =
    !running && summary && summary.total > 0 ? summary.total : quickView.totalCount;
  const doneCount = quickView.doneCount;
  const currentItem = quickView.currentItem;
  const selectedItemCache = selectedOutcomeKey ? itemMapRef.current.get(selectedOutcomeKey) : undefined;
  const activeFormat = selectedOutcome
    ? (selectedOutcome.format ?? selectedItemCache?.format ?? null)
    : (currentItem?.format ?? null);
  const activeSplit = selectedOutcome
    ? (selectedOutcome.split ?? selectedItemCache?.splitGroup ?? null)
    : (currentItem?.splitGroup ?? null);
  const activeVolumesKey = selectedOutcomeKey ?? currentItem?.key ?? "";
  const activeVolumesOpen = Boolean(activeVolumesKey && openVolumesByKey[activeVolumesKey]);
  const anyKnownPercent = !scanning && quickView.knownCount > 0;
  const overallPercent = scanning
    ? 0
    : computeBatchPercent({
        total: totalCount,
        done: doneCount,
        sumPercent: quickView.sumPercent,
        running,
        settled: !running && Boolean(summary),
      });
  const hasDeleteErrors = Boolean(donePayload && donePayload.deleteErrors.length > 0);
  const hasIntegrityWarn = Boolean(
    donePayload &&
      donePayload.outcomes.some(
        (o) => o.integrityIssues || (o.skippedFiles ?? 0) > 0 || hasActionableWarnings(o.warnings),
      ),
  );
  const firstActionableWarning =
    donePayload?.outcomes
      .flatMap((o) => o.warnings ?? [])
      .find((w) => !w.startsWith("使用候选密码")) ?? null;
  const isCleanOk =
    Boolean(summary) &&
    summary!.total > 0 &&
    summary!.success === summary!.total &&
    (summary!.partial_success ?? 0) === 0 &&
    summary!.skipped === 0 &&
    summary!.needs_password === 0 &&
    summary!.failed === 0 &&
    summary!.cancelled === 0 &&
    !hasDeleteErrors &&
    !hasIntegrityWarn;
  const hasHardError =
    Boolean(errorMsg) ||
    Boolean(summary && (summary.failed > 0 || summary.needs_password > 0));
  const hasWarn =
    !hasHardError &&
    Boolean(
      summary &&
        ((summary.partial_success ?? 0) > 0 || summary.skipped > 0 || hasIntegrityWarn),
    );

  const firstWarnText =
    partialOutcomes[0]?.reason ??
    partialOutcomes[0]?.warnings?.find((w) => !w.startsWith("使用候选密码")) ??
    firstActionableWarning ??
    skippedOutcomes[0]?.reason ??
    null;

  const titleText = running
    ? paused
      ? "已暂停解压"
      : "正在智能解压…"
    : errorMsg
      ? "解压遇到问题"
      : summary
        ? summary.needs_password > 0
          ? "需要解压密码"
          : summary.failed > 0
            ? "部分或全部失败"
            : summary.cancelled > 0
              ? "已取消解压"
              : (summary.partial_success ?? 0) > 0
                ? "部分成功（存在警告或跳过）"
                : hasIntegrityWarn
                  ? "完成但有警告"
                  : summary.skipped > 0 && summary.success === 0
                    ? "已跳过"
                    : summary.skipped > 0
                      ? "完成（部分已跳过）"
                      : summary.success > 0
                        ? "解压完成"
                        : "已完成"
        : "准备就绪";

  const hasPendingRetryAction =
    needsPwOutcomes.length > 0 ||
    failedOutcomes.length > 0 ||
    Boolean(pendingNestedOutcome) ||
    Boolean(selectedRestartPath) ||
    Boolean(failedFollowup) ||
    queuedFollowupCount > 0 ||
    filteringFollowup;
  const optionsLocked = isQuickOptionsLocked({
    running,
    hasDone: Boolean(donePayload),
    hasPendingRetryAction,
  });

  const showCustomBar = isWindowsAgent();
  const trashLabel = isMacAgent() ? "废纸篓" : "回收站";

  return (
    <div className={`quick-shell${showCustomBar ? " frameless" : ""}`}>
      {showCustomBar ? (
        <header className="quick-titlebar" data-tauri-drag-region>
          <div className="quick-brand" data-tauri-drag-region>
            <img src="/icon.png" alt="" width={16} height={16} />
            <span>Anyzip · 快速解压</span>
          </div>
          <div className="quick-controls">
            <button
              type="button"
              className="quick-main-link"
              onClick={() => void handleOpenMainWindow()}
              title="打开 Anyzip 主窗口"
            >
              主窗口
            </button>
            <button
              type="button"
              className="win-btn quick-win-btn"
              onClick={() => void handleMinimizeWindow()}
              title="最小化"
              aria-label="最小化"
            >
              <WinMinIcon />
            </button>
            <button
              type="button"
              className="win-btn close quick-win-btn"
              onClick={() => void handleCloseWindow()}
              title="关闭"
              aria-label="关闭"
            >
              <WinCloseIcon />
            </button>
          </div>
        </header>
      ) : (
        <header className="quick-titlebar mac" data-tauri-drag-region>
          <span className="quick-brand-title" data-tauri-drag-region>
            Anyzip · 快速解压
          </span>
          <button
            type="button"
            className="quick-main-link"
            onClick={() => void handleOpenMainWindow()}
          >
            主窗口
          </button>
        </header>
      )}

      <main className="quick-body">
        <div className="quick-head">
          <div className="quick-title-line">
            {!running && summary ? (
              isCleanOk ? (
                <CheckCircleIcon size={17} className="quick-icon ok" />
              ) : hasHardError ? (
                <AlertCircleIcon size={17} className="quick-icon bad" />
              ) : (
                <AlertTriangleIcon size={17} className="quick-icon warn" />
              )
            ) : null}
            <span className="quick-status-title">{titleText}</span>
            {!scanning && totalCount >= 1 ? (
              <span className="task-tag">
                {Math.min(doneCount, totalCount)} / {totalCount}
              </span>
            ) : null}
            {activeFormat ? <span className="task-tag">{activeFormat}</span> : null}
          </div>
          <div className="quick-file-line">
            <div
              className="quick-file-name"
              title={selectedOutcome ? (selectedOutcome.key ?? selectedOutcome.path) : (currentItem?.key ?? "")}
            >
              {selectedOutcome
                ? basename(selectedOutcome.path)
                : (currentItem?.name ?? "等待文件…")}
            </div>
            {activeSplit ? (
              <button
                type="button"
                className={`split-chip${activeSplit.missingHint ? " warn" : ""}${activeVolumesOpen ? " open" : ""}`}
                onClick={() => {
                  if (!activeVolumesKey) return;
                  setOpenVolumesByKey((prev) => ({
                    ...prev,
                    [activeVolumesKey]: !prev[activeVolumesKey],
                  }));
                }}
              >
                <LayersIcon size={11} />
                <span>
                  {activeSplit.missingHint
                    ? activeSplit.missingFirst
                      ? "缺首卷"
                      : activeSplit.expectedVolumes
                        ? `缺卷 ${activeSplit.volumes.length}/${activeSplit.expectedVolumes}`
                        : "缺卷"
                    : `${activeSplit.volumes.length} 卷`}
                </span>
                <ChevronDownIcon size={11} className={activeVolumesOpen ? "rot180" : ""} />
              </button>
            ) : null}
          </div>
          {!running && outcomes.length > 1 ? (
            <select
              className="select-clean sm quick-outcome-select"
              aria-label="查看任务结果"
              value={clampedOutcomeIdx}
              onChange={(e) => {
                setSelectedOutcomeIdx(Number(e.target.value));
                setRevealError(null);
              }}
            >
              {outcomes.map((o, idx) => {
                const targetLabel = o.revealTarget ? ` · ${basename(o.revealTarget)}` : "";
                const statLabel =
                  (o.files ?? 0) > 0
                    ? ` · ${o.files} 项 (${humanBytes(o.bytes ?? 0)})`
                    : "";
                return (
                  <option key={`${o.taskId ?? idx}-${o.path}`} value={idx}>
                    {`${basename(o.path)} · ${statusLabel(o.status)}${statLabel}${targetLabel}`}
                  </option>
                );
              })}
            </select>
          ) : null}
          {activeSplit && activeVolumesOpen ? (
            <div className="quick-volumes">
              <div className="quick-vol-row muted">
                <span>共 {activeSplit.volumes.length} 卷</span>
                <span className="mono">{humanBytes(activeSplit.totalBytes)}</span>
              </div>
              {activeSplit.volumes.map((v) => (
                <div key={v.path} className="quick-vol-row">
                  <span className="vol-idx mono">#{v.index}</span>
                  <span className="mono-ellipsis" title={v.path}>
                    {v.path}
                  </span>
                  <span className="muted mono">{humanBytes(v.size)}</span>
                </div>
              ))}
              {activeSplit.missingHint ? (
                <div className="quick-vol-warn">{activeSplit.missingHint}</div>
              ) : null}
            </div>
          ) : null}
        </div>

        <div className="quick-prog-wrap">
          <div className="batch-track quick-track">
            <div
              className={
                "batch-fill" +
                (running && !anyKnownPercent ? " indeterminate" : "") +
                (hasHardError && !running ? " has-bad" : hasWarn && !running ? " has-warn" : "")
              }
              style={!running || anyKnownPercent ? { width: `${overallPercent}%` } : undefined}
            />
          </div>
          <div className="quick-prog-meta">
            <span
              className="quick-activity"
              title={
                running && telemetryText
                  ? `${telemetryText} · ${activity}`
                  : (selectedRevealTarget ?? activity)
              }
            >
              {donePayload && !running
                ? donePayload.deletedCount > 0
                  ? `已解压并移至${trashLabel}（${donePayload.deletedCount} 个源文件）`
                  : selectedOutcome
                    ? (() => {
                        const wrote =
                          (selectedOutcome.files ?? 0) > 0
                            ? `已写入 ${selectedOutcome.files} 项（${humanBytes(selectedOutcome.bytes ?? 0)}）`
                            : totalWrittenFiles > 0 && outcomes.length > 1
                              ? `本批已写入 ${totalWrittenFiles} 项（${humanBytes(totalWrittenBytes)}）`
                              : "";
                        const destText =
                          selectedOutcome.revealTarget ??
                          selectedOutcome.dest ??
                          selectedOutcome.reason ??
                          activity;
                        return [wrote, destText].filter(Boolean).join(" · ");
                      })()
                    : donePayload.openTargets[0] ?? activity
                : running && telemetryText
                  ? telemetryText
                  : activity}
            </span>
            <span className="mono">
              {anyKnownPercent && !(!running && summary && (summary.cancelled > 0 || summary.failed > 0))
                ? `${overallPercent}%`
                : ""}
            </span>
          </div>
        </div>

        {!running && pendingNestedOutcome?.nestedPending ? (
          <div className="quick-nested-bar">
            <div className="quick-nested-head">
              <span className="task-tag warn">第 {pendingNestedOutcome.nestedPending.depth} 层未完成</span>
              <span className="quick-nested-reason" title={pendingNestedOutcome.nestedPending.reason}>
                {pendingNestedOutcome.nestedPending.reason}
              </span>
            </div>
            <div className="quick-nested-actions">
              {pendingNestedOutcome.nestedPending.cause === "needs_password" ? (
                <div className="pw-field compact quick-nested-pw">
                  <input
                    type={showPw || CSS_MASK_SUPPORTED ? "text" : "password"}
                    className={"input-clean sm" + (!showPw && CSS_MASK_SUPPORTED ? " masked" : "")}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="内层密码…"
                    value={inlinePw}
                    onChange={(e) => setInlinePw(e.target.value)}
                    onKeyDown={(e) => {
                      if (isComposingKeyEvent(e)) return;
                      if (e.key === "Enter" && inlinePw.length > 0) {
                        e.preventDefault();
                        const pending = pendingNestedOutcome.nestedPending!;
                        const pw = inlinePw;
                        setInlinePw("");
                        void handleResumeNested(pendingNestedOutcome, clampedOutcomeIdx, pending, pw);
                      }
                    }}
                  />
                  <button
                    type="button"
                    className="icon-btn tiny"
                    onClick={() => setShowPw((v) => !v)}
                    aria-label={showPw ? "隐藏密码" : "显示密码"}
                  >
                    <EyeIcon off={showPw} size={13} />
                  </button>
                </div>
              ) : null}
              {pendingNestedOutcome.nestedPending.cause === "missing_volume" ? (
                <button
                  type="button"
                  className="btn-soft sm"
                  onClick={() => void handleOpenPath(pendingNestedOutcome.nestedPending!.destDir)}
                >
                  <FolderIcon size={11} />
                  <span>打开中间目录</span>
                </button>
              ) : null}
              <button
                type="button"
                className="btn-primary sm"
                disabled={
                  pendingNestedOutcome.nestedPending.cause === "needs_password" &&
                  inlinePw.length === 0
                }
                onClick={() => {
                  const pending = pendingNestedOutcome.nestedPending!;
                  const pw = pending.cause === "needs_password" ? inlinePw : null;
                  setInlinePw("");
                  void handleResumeNested(pendingNestedOutcome, clampedOutcomeIdx, pending, pw);
                }}
              >
                <PlayIcon size={11} />
                <span>继续解压</span>
              </button>
              <button
                type="button"
                className="btn-ghost sm"
                onClick={() => {
                  const rid = pendingNestedOutcome.nestedPending?.resumeId;
                  if (rid) {
                    void invoke("release_pending_resumes", { resumeIds: [rid] }).catch(() => {});
                  }
                  const curDone = donePayloadRef.current;
                  void startBatch([pendingNestedOutcome.path], {
                    preserveChainCoverage: false,
                    ...(curDone && curDone.outcomes.length > 1
                      ? {
                          replaceOutcomeCtx: {
                            resumeId: rid ?? null,
                            originKey: pendingNestedOutcome.key ?? pendingNestedOutcome.path,
                            targetIndex: clampedOutcomeIdx,
                            previousDone: curDone,
                          },
                        }
                      : {}),
                  });
                }}
              >
                重新开始
              </button>
            </div>
          </div>
        ) : null}

        {!running && needsPwOutcomes.length > 0 ? (
          <form className="quick-pw-bar" onSubmit={handlePasswordSubmit}>
            <LockIcon size={14} className="quick-pw-icon" />
            <div className="pw-field compact quick-pw-input-wrap">
              <input
                type={showPw || CSS_MASK_SUPPORTED ? "text" : "password"}
                className={
                  "input-clean sm" + (!showPw && CSS_MASK_SUPPORTED ? " masked" : "")
                }
                placeholder={`输入「${basename(needsPwOutcomes[0].path)}」密码`}
                value={inlinePw}
                autoFocus
                onChange={(e) => setInlinePw(e.target.value)}
              />
              <button
                type="button"
                className="icon-btn tiny"
                onClick={() => setShowPw((v) => !v)}
                aria-label={showPw ? "隐藏密码" : "显示密码"}
              >
                <EyeIcon off={showPw} size={13} />
              </button>
            </div>
            <label className="pill-check small" title="添加到本地密码库">
              <input
                type="checkbox"
                checked={rememberPw}
                onChange={(e) => setRememberPw(e.target.checked)}
              />
              <span>记住</span>
            </label>
            <button type="submit" className="btn-primary sm" disabled={inlinePw.length === 0}>
              继续
            </button>
          </form>
        ) : null}

        {!running && revealError ? (
          <div className="quick-warn" title={revealError}>
            定位失败：{revealError}
          </div>
        ) : null}

        {!running && (errorMsg || selectedOutcome?.status === "failed" || failedOutcomes.length > 0) ? (
          <div
            className="quick-error"
            title={
              errorMsg ??
              (selectedOutcome?.status === "failed" ? selectedOutcome.reason : failedOutcomes[0]?.reason) ??
              ""
            }
          >
            {errorMsg ??
              (selectedOutcome?.status === "failed" ? selectedOutcome.reason : failedOutcomes[0]?.reason) ??
              "解压失败，请在主窗口查看详情"}
          </div>
        ) : !running &&
          !pendingNestedOutcome &&
          (selectedOutcome?.status === "partial_success" ||
            selectedOutcome?.status === "skipped" ||
            hasActionableWarnings(selectedOutcome?.warnings) ||
            partialOutcomes.length > 0 ||
            skippedOutcomes.length > 0 ||
            Boolean(firstActionableWarning)) ? (
          <div
            className="quick-warn"
            title={
              selectedOutcome?.warnings?.find((w) => !w.startsWith("使用候选密码")) ??
              (selectedOutcome?.status === "partial_success" || selectedOutcome?.status === "skipped"
                ? selectedOutcome.reason
                : null) ??
              firstWarnText ??
              "存在跳过项或警告，源文件已保留"
            }
          >
            {selectedOutcome?.warnings?.find((w) => !w.startsWith("使用候选密码")) ??
              (selectedOutcome?.status === "partial_success" || selectedOutcome?.status === "skipped"
                ? selectedOutcome.reason
                : null) ??
              firstWarnText ??
              "存在跳过项或警告"}
            {deleteArchive && (donePayload?.deletedCount ?? 0) === 0 ? "（已保留源文件）" : ""}
          </div>
        ) : null}

        <div className={`quick-options${optionsLocked ? " is-locked" : ""}`}>
          <div className="quick-options-hint">
            {optionsLocked
              ? "本次已结束 · 长期默认可在主窗口「设置」调整"
              : "仅本次生效 · 长期默认见主窗口「设置」"}
          </div>
          <label className="quick-check">
            <input
              type="checkbox"
              checked={openFolder}
              disabled={optionsLocked}
              onChange={(e) => void updateOptions({ openFolder: e.target.checked })}
            />
            <span>解压后打开文件夹</span>
          </label>
          <label
            className={`quick-check${deleteArchive && !optionsLocked ? " is-danger" : ""}`}
          >
            <input
              type="checkbox"
              checked={deleteArchive}
              disabled={optionsLocked}
              onChange={(e) => void updateOptions({ deleteArchive: e.target.checked })}
            />
            <span>解压后删除压缩文件（移至{trashLabel}）</span>
          </label>
          <label className="quick-check">
            <input
              type="checkbox"
              checked={closeOnDone}
              disabled={optionsLocked}
              onChange={(e) => void updateOptions({ closeOnDone: e.target.checked })}
            />
            <span>完成后自动关闭窗口</span>
          </label>
        </div>

        <footer className="quick-footer">
          {running ? (
            <>
              <button type="button" className="btn-soft sm" onClick={() => void handlePauseToggle()}>
                {paused ? "继续" : "暂停"}
              </button>
              <button type="button" className="btn-ghost sm" onClick={() => void handleCancel()}>
                取消
              </button>
            </>
          ) : (
            <>
              {selectedRevealTarget ? (
                <button
                  type="button"
                  className="btn-soft sm"
                  onClick={() => void handleOpenPath(selectedRevealTarget)}
                  title={selectedRevealTarget}
                >
                  <FolderIcon size={13} />
                  <span>打开文件夹</span>
                </button>
              ) : null}
              {failedFollowup ? (
                <button
                  type="button"
                  className="btn-primary sm"
                  onClick={() => {
                    const retryReq = failedFollowup.req;
                    setFailedFollowup(null);
                    setErrorMsg(null);
                    queuedFollowupsRef.current.unshift(retryReq);
                    setQueuedFollowupCount(queuedFollowupsRef.current.length);
                    drainFollowupRef.current(queueEpochRef.current);
                  }}
                >
                  重试追加
                </button>
              ) : selectedRestartPath ? (
                <button
                  type="button"
                  className="btn-primary sm"
                  onClick={() => {
                    const curDone = donePayloadRef.current;
                    void startBatch([selectedRestartPath], {
                      ...(curDone && selectedOutcomeKey && curDone.outcomes.length > 1
                        ? {
                            replaceOutcomeCtx: {
                              resumeId: null,
                              originKey: selectedOutcomeKey,
                              targetIndex: clampedOutcomeIdx,
                              previousDone: curDone,
                            },
                          }
                        : {}),
                    });
                  }}
                >
                  重新开始
                </button>
              ) : failedOutcomes.length > 0 ? (
                <button
                  type="button"
                  className="btn-primary sm"
                  onClick={() => void startBatch(failedOutcomes.map((o) => o.path))}
                >
                  重试
                </button>
              ) : null}
              <button type="button" className="btn-ghost sm" onClick={() => void handleCloseWindow()}>
                关闭
              </button>
            </>
          )}
        </footer>
      </main>
      <ConflictDialog prompt={conflictPrompt} onResolve={handleResolveConflict} />
    </div>
  );
}
