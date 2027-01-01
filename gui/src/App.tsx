import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWebview } from "@tauri-apps/api/webview";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { confirm as confirmDialog, open as openDialog } from "@tauri-apps/plugin-dialog";
import {
  AppInfo,
  BatchState,
  ConflictClearedPayload,
  ConflictPromptDto,
  DEFAULT_SETTINGS,
  Detection,
  EMPTY_COUNTS,
  HistoryRecord,
  LayoutMode,
  LiveCounts,
  NestedResumeCheckDto,
  OpenPathsPayload,
  ScanBatchPayload,
  Settings,
  StartRequest,
  Summary,
  Task,
  TaskEvent,
  ThemeMode,
} from "./types";
import { EventCoalescer, type QueueFilter, TaskIndex } from "./task-store";
import { ScanLifecycleManager } from "./scan-lifecycle";
import { BatchThroughputMeter, type ThroughputSnapshot } from "./throughput";
import {
  applyTheme,
  asPathList,
  BACKSLASH,
  basename,
  bootstrapTheme,
  errText,
  formatEta,
  formatSpeed,
  humanBytes,
  isComposingKeyEvent,
  isEditableTarget,
  kindLabel,
  normalizeSettings,
  passwordStateLabel,
  stageLabel,
  statusLabel,
  themeLabel,
} from "./utils";
import {
  FINISHED_TASK_RESET,
  type SettledBatchSnapshot,
  computeMainBatchProgress,
  displayVersion,
  finishedPercent,
  isHistorySkipReason,
  isPasswordEmpty,
  mergeOpenPayloads,
  passwordToSubmit,
} from "./task-logic";
import {
  HistoryIcon,
  KeyIcon,
  LogIcon,
  MonitorIcon,
  MoonIcon,
  SettingsIcon,
  SunIcon,
  UploadIcon,
  WinCloseIcon,
  WinMaxIcon,
  WinMinIcon,
  WinRestoreIcon,
} from "./components/Icons";
import { QueueCanvas } from "./components/QueueCanvas";
import { PasswordsDrawer } from "./components/PasswordsDrawer";
import { LogsDrawer } from "./components/LogsDrawer";
import { SettingsDrawer } from "./components/SettingsDrawer";
import { HistoryDrawer } from "./components/HistoryDrawer";
import { PreviewDrawer } from "./components/PreviewDrawer";
import { ConflictDialog } from "./components/ConflictDialog";
import { TaskContextMenu, type ContextMenuState } from "./components/TaskContextMenu";
import "./App.css";

export { bootstrapTheme };

type DrawerPanel = "passwords" | "history" | "logs" | "settings" | null;

function formatThroughputSummary(snap: ThroughputSnapshot): string {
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
  const speedPart = snap.speedBps > 0 ? formatSpeed(snap.speedBps) : "估算中…";
  const etaPart = snap.etaSeconds != null ? formatEta(snap.etaSeconds) : snap.estimating ? "估算中…" : "";
  return [prefix, speedPart, bytesPart, etaPart].filter(Boolean).join(" · ");
}

interface StartOptions {
  settingsOverride?: Partial<Settings>;
  passwordOverride?: string | null;
  rememberPasswordOverride?: boolean;
}

const UI_FLUSH_MS = 80;
const AUTO_START_KEY = "anyzip.autoStart";
const LEGACY_AUTO_START_KEY = "upzip.autoStart";

function readAutoStart(): boolean {
  try {
    const val =
      window.localStorage.getItem(AUTO_START_KEY) ??
      window.localStorage.getItem(LEGACY_AUTO_START_KEY);
    return val === "1";
  } catch {
    return false;
  }
}

function writeAutoStart(enabled: boolean): void {
  try {
    window.localStorage.setItem(AUTO_START_KEY, enabled ? "1" : "0");
  } catch {
    /* ignore */
  }
}

function nextThemeMode(current: ThemeMode): ThemeMode {
  switch (current) {
    case "system":
      return "light";
    case "light":
      return "dark";
    default:
      return "system";
  }
}

function isWindowsAgent(): boolean {
  return typeof navigator !== "undefined" && /Windows/i.test(navigator.userAgent);
}

export default function App() {
  const [info, setInfo] = useState<AppInfo | null>(null);
  const [settings, setSettings] = useState<Settings>(DEFAULT_SETTINGS);
  const [autoStart, setAutoStart] = useState<boolean>(readAutoStart);
  const [configPath, setConfigPath] = useState("");
  const [password, setPassword] = useState("");
  const [rememberPassword, setRememberPassword] = useState(false);
  const [passwords, setPasswords] = useState<string[]>([]);
  const [iconOk, setIconOk] = useState(true);
  const [listVersion, setListVersion] = useState(0);
  const [logs, setLogs] = useState<string[]>([]);
  const [running, setRunning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [summary, setSummary] = useState<Summary | null>(null);
  const [settledBatch, setSettledBatch] = useState<SettledBatchSnapshot | null>(null);
  const [live, setLive] = useState<LiveCounts>({ ...EMPTY_COUNTS });
  const [batchKeys, setBatchKeys] = useState<string[]>([]);
  const [skipNotice, setSkipNotice] = useState<string[] | null>(null);
  const [activity, setActivity] = useState("");
  const [scanState, setScanState] = useState<{
    active: boolean;
    found: number;
    source: string;
  } | null>(null);
  const [dragging, setDragging] = useState(false);
  const [drawer, setDrawer] = useState<DrawerPanel>(null);
  const [previewPath, setPreviewPath] = useState<string | null>(null);
  const [conflictPrompt, setConflictPrompt] = useState<ConflictPromptDto | null>(null);
  const [historyRecords, setHistoryRecords] = useState<HistoryRecord[]>([]);
  const [contextMenu, setContextMenu] = useState<ContextMenuState | null>(null);
  const [throughputText, setThroughputText] = useState("");
  const [toast, setToast] = useState<string | null>(null);
  const [maximized, setMaximized] = useState(false);
  const [updateAvailable, setUpdateAvailable] = useState(false);

  const taskIndexRef = useRef<TaskIndex>(new TaskIndex());
  const throughputRef = useRef<BatchThroughputMeter>(new BatchThroughputMeter());
  const resumeOriginKeyRef = useRef<string | null>(null);
  const historySkippedKeysRef = useRef<Set<string>>(new Set());
  const batchKeysRef = useRef<string[]>([]);
  const runningRef = useRef<boolean>(false);
  const autoStartRef = useRef<boolean>(autoStart);
  const settingsRef = useRef<Settings>(settings);
  const pendingAutoRunRef = useRef<{ keys: string[]; layout: LayoutMode | null } | null>(null);
  const pendingAutoTimerRef = useRef<number | null>(null);
  const resumeCheckInFlightRef = useRef<boolean>(false);
  const conflictPromptRef = useRef<ConflictPromptDto | null>(null);
  const scanLifecycleRef = useRef<ScanLifecycleManager>(new ScanLifecycleManager());
  const openBurstBufferRef = useRef<OpenPathsPayload[]>([]);
  const openBurstTimerRef = useRef<number | null>(null);
  const liveRef = useRef<LiveCounts>({ ...EMPTY_COUNTS });
  const logsRef = useRef<string[]>([]);

  const progressCoalescerRef = useRef<EventCoalescer<Partial<Task>> | null>(null);
  const activityCoalescerRef = useRef<EventCoalescer<string> | null>(null);
  const logCoalescerRef = useRef<EventCoalescer<string[]> | null>(null);
  const liveCoalescerRef = useRef<EventCoalescer<LiveCounts> | null>(null);

  const bumpList = useCallback(() => {
    setListVersion((v) => v + 1);
  }, []);

  if (!progressCoalescerRef.current) {
    progressCoalescerRef.current = new EventCoalescer<Partial<Task>>(
      UI_FLUSH_MS,
      (batch) => {
        const idx = taskIndexRef.current;
        let changed = false;
        for (const [key, patch] of batch) {
          if (idx.patchByKey(key, patch, (cur) => cur.phase !== "done")) {
            changed = true;
          }
        }
        if (changed) setListVersion((v) => v + 1);
      },
      (prev, next) => ({ ...prev, ...next }),
    );
  }
  if (!activityCoalescerRef.current) {
    activityCoalescerRef.current = new EventCoalescer<string>(UI_FLUSH_MS, (batch) => {
      const latest = batch.get("activity");
      if (latest !== undefined) setActivity(latest);
    });
  }
  if (!logCoalescerRef.current) {
    logCoalescerRef.current = new EventCoalescer<string[]>(
      UI_FLUSH_MS,
      (batch) => {
        const lines = batch.get("lines");
        if (!lines || lines.length === 0) return;
        const next = logsRef.current.concat(lines);
        const capped = next.length > 2000 ? next.slice(next.length - 2000) : next;
        logsRef.current = capped;
        setLogs(capped);
      },
      (prev, next) => prev.concat(next),
    );
  }
  if (!liveCoalescerRef.current) {
    liveCoalescerRef.current = new EventCoalescer<LiveCounts>(UI_FLUSH_MS, (batch) => {
      const latest = batch.get("live");
      if (latest) setLive(latest);
    });
  }

  const flushCoalesced = useCallback(() => {
    progressCoalescerRef.current?.flushNow();
    activityCoalescerRef.current?.flushNow();
    liveCoalescerRef.current?.flushNow();
  }, []);

  const openDrawer = useCallback((panel: Exclude<DrawerPanel, null>) => {
    setContextMenu(null);
    setPreviewPath(null);
    setDrawer(panel);
  }, []);

  const toggleDrawer = useCallback((panel: Exclude<DrawerPanel, null>) => {
    setContextMenu(null);
    setPreviewPath(null);
    setDrawer((cur) => (cur === panel ? null : panel));
  }, []);

  const openPreview = useCallback((path: string) => {
    setContextMenu(null);
    setDrawer(null);
    setPreviewPath(path);
  }, []);

  const closeAllOverlays = useCallback(() => {
    setContextMenu(null);
    setPreviewPath(null);
    setDrawer(null);
  }, []);

  useEffect(() => {
    return () => {
      if (pendingAutoTimerRef.current != null) {
        window.clearTimeout(pendingAutoTimerRef.current);
        pendingAutoTimerRef.current = null;
      }
      progressCoalescerRef.current?.dispose();
      activityCoalescerRef.current?.dispose();
      logCoalescerRef.current?.dispose();
      liveCoalescerRef.current?.dispose();
    };
  }, []);

  useEffect(() => {
    conflictPromptRef.current = conflictPrompt;
  }, [conflictPrompt]);

  useEffect(() => {
    runningRef.current = running;
  }, [running]);

  useEffect(() => {
    autoStartRef.current = autoStart;
  }, [autoStart]);

  useEffect(() => {
    settingsRef.current = settings;
  }, [settings]);

  // The backend already writes every TaskEvent into anyzip.log, so lines that
  // only mirror backend events pass `persist = false` instead of duplicating
  // them on disk.
  const pushLog = useCallback((line: string, persist = true) => {
    const stamp = new Date().toLocaleTimeString("zh-CN", { hour12: false });
    const entry = "[" + stamp + "] " + line;
    logCoalescerRef.current?.enqueue("lines", [entry]);
    if (persist) void invoke("append_log", { line }).catch(() => {});
  }, []);

  const patchByKey = useCallback(
    (key: string, patch: Partial<Task>, guard?: (current: Task) => boolean) => {
      if (taskIndexRef.current.patchByKey(key, patch, guard)) {
        bumpList();
      }
    },
    [bumpList],
  );

  const addPaths = useCallback(
    (
      entries: Array<{ path: string; size?: number | null }>,
    ): { added: number; requeued: number; activeKeys: string[] } => {
      const result = taskIndexRef.current.addBatch(entries);
      if (result.added > 0 || result.requeued > 0) {
        bumpList();
      }
      return result;
    },
    [bumpList],
  );

  const cancelActiveScan = useCallback(() => {
    void invoke("cancel_scan", { scanId: null }).catch(() => {});
  }, []);

  const loadHistory = useCallback(async () => {
    try {
      const list = await invoke<HistoryRecord[]>("list_history");
      setHistoryRecords(Array.isArray(list) ? list : []);
    } catch {
      /* ignore outside Tauri */
    }
  }, []);

  const removeHistoryItem = useCallback(
    async (id: string) => {
      try {
        await invoke("remove_history_item", { id });
        await loadHistory();
      } catch (err) {
        setToast("删除历史失败: " + errText(err));
      }
    },
    [loadHistory],
  );

  const clearAllHistory = useCallback(async () => {
    try {
      const removed = await invoke<number>("clear_history");
      setHistoryRecords([]);
      setToast(removed > 0 ? `已清空 ${removed} 条历史记录` : "历史记录已为空");
    } catch (err) {
      setToast("清空历史失败: " + errText(err));
    }
  }, []);

  const handleResolveConflict = useCallback(
    (conflictId: number, action: "overwrite" | "skip" | "rename" | "cancel", applyToBatch: boolean) => {
      setConflictPrompt((cur) => (cur && cur.id === conflictId ? null : cur));
      void invoke("resolve_conflict", { conflictId, action, applyToBatch }).catch((err) => {
        setToast("处理冲突失败: " + errText(err));
      });
    },
    [],
  );

  const refreshInfo = useCallback(async () => {
    try {
      setInfo(await invoke<AppInfo>("app_info"));
    } catch (error) {
      pushLog("app_info 失败: " + errText(error));
    }
  }, [pushLog]);

  /* ---------- 密码库 ---------- */

  const loadPasswords = useCallback(async () => {
    try {
      const list = await invoke<string[]>("list_passwords");
      setPasswords(Array.isArray(list) ? list : []);
    } catch (error) {
      pushLog("读取密码库失败: " + errText(error));
    }
  }, [pushLog]);

  const addPassword = useCallback(
    async (raw: string): Promise<boolean> => {
      // Passwords may legitimately start or end with spaces: reject only the
      // empty string, matching anyzip-core / anyzip-cli.
      if (isPasswordEmpty(raw)) {
        setToast("密码不能为空");
        return false;
      }
      try {
        const added = await invoke<boolean>("add_password", { password: raw });
        if (added) {
          pushLog("已添加密码到密码库（明文保存）");
          setToast("已添加到密码库");
        } else {
          setToast("该密码已在密码库中");
        }
        await loadPasswords();
        return true;
      } catch (error) {
        setToast("添加密码失败: " + errText(error));
        return false;
      }
    },
    [loadPasswords, pushLog],
  );

  const removePassword = useCallback(
    async (index: number) => {
      try {
        const removed = await invoke<boolean>("remove_password", { index });
        if (removed) {
          pushLog("已删除密码库第 " + (index + 1) + " 条");
          setToast("已删除该密码");
        } else {
          setToast("密码不存在，密码库可能已变化");
        }
        await loadPasswords();
      } catch (error) {
        setToast("删除密码失败: " + errText(error));
      }
    },
    [loadPasswords, pushLog],
  );

  const clearPasswords = useCallback(async () => {
    if (passwords.length === 0) return;
    const ok = await confirmDialog("清空密码库？所有保存的密码都会从配置文件中删除。", {
      title: "清空密码库",
      kind: "warning",
    });
    if (!ok) return;
    try {
      await invoke("clear_passwords");
      await loadPasswords();
      pushLog("已清空密码库");
      setToast("已清空密码库");
    } catch (error) {
      setToast("清空密码库失败: " + errText(error));
    }
  }, [passwords.length, loadPasswords, pushLog]);

  /* ---------- 主题与偏好 ---------- */

  const changeTheme = useCallback(
    async (theme: ThemeMode) => {
      const next: Settings = { ...settingsRef.current, theme };
      settingsRef.current = next;
      setSettings(next);
      applyTheme(theme);
      try {
        await invoke("settings_set", { settings: next });
        pushLog("外观主题已切换为" + themeLabel(theme));
      } catch (error) {
        const text = errText(error);
        pushLog("保存主题失败: " + text);
        setToast("保存主题失败: " + text);
      }
    },
    [pushLog],
  );

  const changeAutoStart = useCallback(
    (enabled: boolean) => {
      setAutoStart(enabled);
      autoStartRef.current = enabled;
      writeAutoStart(enabled);
      pushLog(enabled ? "已开启拖入自动开始解压" : "已关闭拖入自动开始解压");
    },
    [pushLog],
  );

  const saveSettings = useCallback(
    async (next: Settings, silent = false) => {
      settingsRef.current = next;
      setSettings(next);
      applyTheme(next.theme);
      try {
        await invoke("settings_set", { settings: next });
        if (!silent) {
          pushLog("设置已保存");
          setToast("设置已保存");
        }
        await refreshInfo();
      } catch (error) {
        const text = errText(error);
        setToast("保存设置失败: " + text);
        pushLog("保存设置失败: " + text);
      }
    },
    [pushLog, refreshInfo],
  );

  const pickOutputDir = useCallback(async (): Promise<string | null> => {
    try {
      const picked = await invoke<string | null>("pick_output_dir");
      if (picked) return picked;
    } catch {
      /* fallback */
    }
    try {
      const dir = await openDialog({
        multiple: false,
        directory: true,
        title: "选择输出根目录",
      });
      if (typeof dir === "string" && dir.length > 0) return dir;
    } catch (error) {
      setToast("选择目录失败: " + errText(error));
    }
    return null;
  }, []);

  /* ---------- 批次控制 ---------- */

  const startPaths = useCallback(
    async (paths: string[], options?: StartOptions) => {
      const files = Array.from(new Set(paths));
      if (files.length === 0) {
        setToast("请先添加文件或文件夹");
        return;
      }
      if (runningRef.current) {
        setToast("已有批次正在运行");
        return;
      }
      const effective: Settings = { ...settingsRef.current, ...(options?.settingsOverride ?? {}) };
      const useOverridePw = options?.passwordOverride !== undefined;
      const submittedPw = useOverridePw
        ? (options.passwordOverride ?? null)
        : passwordToSubmit(password);
      const submittedRemember = useOverridePw
        ? Boolean(options.rememberPasswordOverride)
        : rememberPassword;

      progressCoalescerRef.current?.dispose();
      activityCoalescerRef.current?.dispose();
      liveCoalescerRef.current?.dispose();
      runningRef.current = true;
      liveRef.current = { ...EMPTY_COUNTS };
      resumeOriginKeyRef.current = null;
      throughputRef.current.reset();
      setThroughputText("估算中…");
      setConflictPrompt(null);
      setSummary(null);
      setSettledBatch(null);
      setLive({ ...EMPTY_COUNTS });
      setBatchKeys(files);
      batchKeysRef.current = files;
      setSkipNotice(null);
      setActivity("");
      setRunning(true);
      setPaused(false);
      taskIndexRef.current.clearIds();
      historySkippedKeysRef.current.clear();
      if (taskIndexRef.current.requeueKeys(new Set(files)) > 0) {
        bumpList();
      }
      const req: StartRequest = {
        files,
        password: submittedPw,
        rememberPassword: submittedRemember,
        settings: effective,
      };
      closeAllOverlays();
      pushLog("开始批次：共 " + files.length + " 个文件");
      try {
        await invoke("start_batch", { req });
        if (submittedRemember && submittedPw != null && submittedPw.length > 0) {
          if (!useOverridePw) {
            setPassword("");
            setRememberPassword(false);
          }
          pushLog("本次密码已保存到密码库");
          await loadPasswords();
        }
      } catch (error) {
        const text = errText(error);
        runningRef.current = false;
        batchKeysRef.current = [];
        setBatchKeys([]);
        setRunning(false);
        setPaused(false);
        setActivity("");
        setThroughputText("");
        pushLog("启动失败: " + text);
        setToast("启动失败: " + text);
      }
    },
    [password, rememberPassword, closeAllOverlays, pushLog, loadPasswords, bumpList],
  );

  const startPathsRef = useRef(startPaths);
  useEffect(() => {
    startPathsRef.current = startPaths;
  }, [startPaths]);

  const finalizeAdded = useCallback(
    (
      result: { added: number; requeued: number; activeKeys: string[] },
      source: string,
      shouldAutoStart: boolean,
      layoutOverride: LayoutMode | null,
      options?: { emptyMessage?: string; cancelled?: boolean; totalFound?: number },
    ) => {
      if (result.added === 0 && result.requeued === 0) {
        if (options?.cancelled) {
          setToast("已取消扫描");
          pushLog(source + "：已取消扫描（已发现 " + (options.totalFound ?? 0) + " 项）");
        } else if (options?.emptyMessage) {
          setToast(options.emptyMessage);
          pushLog(source + "：展开后为空");
        } else {
          setToast("没有新增文件（均已在队列中）");
        }
        return;
      }
      closeAllOverlays();
      if (shouldAutoStart && runningRef.current && result.activeKeys.length > 0) {
        const prev = pendingAutoRunRef.current;
        const mergedKeys = Array.from(
          new Set([...(prev?.keys ?? []), ...result.activeKeys]),
        );
        pendingAutoRunRef.current = {
          keys: mergedKeys,
          layout: layoutOverride ?? prev?.layout ?? null,
        };
        setToast(
          "已追加 " +
            result.activeKeys.length +
            " 个文件到队列，当前批次完成后将自动开始",
        );
      } else {
        setToast(
          "已加入 " +
            result.added +
            " 个文件" +
            (result.requeued > 0 ? "，重新排队 " + result.requeued + " 个" : ""),
        );
      }
      pushLog(
        source +
          "：新增 " +
          result.added +
          " 个" +
          (result.requeued > 0 ? "，重新排队 " + result.requeued + " 个" : "") +
          (layoutOverride ? "（布局：" + layoutOverride + "）" : ""),
      );
      if (!options?.cancelled && shouldAutoStart && !runningRef.current && result.activeKeys.length > 0) {
        void startPathsRef.current(
          result.activeKeys,
          layoutOverride ? { settingsOverride: { layout: layoutOverride } } : undefined,
        );
      }
    },
    [closeAllOverlays, pushLog],
  );

  const addRaw = useCallback(
    async (
      raw: string[],
      source: string,
      options?: { forceAutoStart?: boolean; layoutOverride?: LayoutMode | null },
    ) => {
      if (raw.length === 0) return;
      const shouldAutoStart = Boolean(options?.forceAutoStart || autoStartRef.current);
      const layoutOverride = options?.layoutOverride ?? null;
      try {
        const scanId = await invoke<number>("start_scan_paths", {
          paths: raw,
          source,
          autoStart: shouldAutoStart,
          layout: layoutOverride,
        });
        const reg = scanLifecycleRef.current.registerFromInvoke(scanId, {
          source,
          autoStart: shouldAutoStart,
          layout: layoutOverride,
        });
        setScanState(reg.banner);
        return;
      } catch {
        // Fallback for older backend / mock environments without start_scan_paths.
      }
      try {
        const expanded = asPathList(await invoke<unknown>("expand_paths", { paths: raw }));
        if (expanded.length === 0) {
          setToast("没有可加入的文件（路径不存在或已被输出根目录排除）");
          pushLog(source + "：展开后为空（原始 " + raw.length + " 个路径）");
          return;
        }
        const result = addPaths(expanded.map((path) => ({ path })));
        finalizeAdded(result, source, shouldAutoStart, layoutOverride);
      } catch (error) {
        const text = errText(error);
        pushLog("展开路径失败: " + text);
        setToast("展开路径失败: " + text);
      }
    },
    [addPaths, finalizeAdded, pushLog],
  );

  const enqueueIncomingOpen = useCallback(
    (payload: OpenPathsPayload) => {
      if (!payload || !Array.isArray(payload.paths) || payload.paths.length === 0) return;
      openBurstBufferRef.current.push(payload);
      if (openBurstTimerRef.current != null) {
        window.clearTimeout(openBurstTimerRef.current);
      }
      openBurstTimerRef.current = window.setTimeout(() => {
        openBurstTimerRef.current = null;
        const batch = openBurstBufferRef.current.splice(0);
        const merged = mergeOpenPayloads(batch);
        if (!merged) return;
        void addRaw(merged.paths, merged.source, {
          forceAutoStart: merged.autoStart,
          layoutOverride: merged.layout ?? null,
        });
      }, 220);
    },
    [addRaw],
  );

  const start = useCallback(() => {
    const queuedKeys = taskIndexRef.current.getStats().queuedKeys;
    if (queuedKeys.length === 0) {
      setToast("没有待处理的文件");
      return;
    }
    void startPaths(queuedKeys);
  }, [startPaths]);

  const pauseBatch = useCallback(async () => {
    try {
      await invoke("pause_batch");
      throughputRef.current.setPaused(true);
      setThroughputText(formatThroughputSummary(throughputRef.current.snapshot()));
      setPaused(true);
      pushLog("已请求暂停（当前任务完成后暂停）");
    } catch (error) {
      setToast("暂停失败: " + errText(error));
    }
  }, [pushLog]);

  const resumeBatch = useCallback(async () => {
    try {
      await invoke("resume_batch");
      throughputRef.current.setPaused(false);
      setThroughputText(formatThroughputSummary(throughputRef.current.snapshot()));
      setPaused(false);
      pushLog("已继续批次");
    } catch (error) {
      setToast("继续失败: " + errText(error));
    }
  }, [pushLog]);

  const cancelBatch = useCallback(async () => {
    setConflictPrompt(null);
    try {
      await invoke("cancel_batch");
      setPaused(false);
      pushLog("已请求取消批次…");
    } catch (error) {
      setToast("取消失败: " + errText(error));
    }
  }, [pushLog]);

  const retryOne = useCallback(
    (path: string, override?: Partial<Settings>) => {
      if (runningRef.current) {
        setToast("当前批次仍在运行");
        return;
      }
      void startPaths([path], { settingsOverride: override });
    },
    [startPaths],
  );

  const retryWithPassword = useCallback(
    (path: string, inlinePassword: string, remember: boolean) => {
      if (runningRef.current) {
        setToast("当前批次仍在运行");
        return;
      }
      void startPaths([path], {
        passwordOverride: passwordToSubmit(inlinePassword),
        rememberPasswordOverride: remember,
      });
    },
    [startPaths],
  );

  const reextractOne = useCallback(
    (path: string) => {
      if (runningRef.current) {
        setToast("当前批次仍在运行");
        return;
      }
      const existing = taskIndexRef.current.get(path);
      const rid = existing?.nestedPending?.resumeId;
      if (rid) {
        void invoke("release_pending_resumes", { resumeIds: [rid] }).catch(() => {});
      }
      retryOne(path, { skipProcessed: false });
    },
    [retryOne],
  );

  const retryFailed = useCallback(() => {
    if (runningRef.current) {
      setToast("当前批次仍在运行");
      return;
    }
    const retryableKeys = taskIndexRef.current.getStats().retryableKeys;
    if (retryableKeys.length === 0) {
      setToast("没有失败或需密码的条目");
      return;
    }
    void startPaths(retryableKeys);
  }, [startPaths]);

  const removeTask = useCallback(
    (key: string) => {
      flushCoalesced();
      if (pendingAutoRunRef.current) {
        pendingAutoRunRef.current = {
          ...pendingAutoRunRef.current,
          keys: pendingAutoRunRef.current.keys.filter((k) => k !== key),
        };
        if (pendingAutoRunRef.current.keys.length === 0) {
          pendingAutoRunRef.current = null;
        }
      }
      const removedTask = taskIndexRef.current.get(key);
      const rid = removedTask?.nestedPending?.resumeId;
      setContextMenu((cur) => (cur && cur.task.key === key ? null : cur));
      if (taskIndexRef.current.removeKey(key)) {
        if (rid) {
          void invoke("release_pending_resumes", { resumeIds: [rid] }).catch(() => {});
        }
        bumpList();
      }
    },
    [bumpList, flushCoalesced],
  );

  const toggleWarnings = useCallback(
    (key: string) => {
      const current = taskIndexRef.current.get(key);
      if (!current) return;
      patchByKey(key, { warningsOpen: !current.warningsOpen });
    },
    [patchByKey],
  );

  const toggleVolumes = useCallback(
    (key: string) => {
      const current = taskIndexRef.current.get(key);
      if (!current) return;
      patchByKey(key, { volumesOpen: !current.volumesOpen });
    },
    [patchByKey],
  );

  const resumeNested = useCallback(
    async (task: Task, inlinePassword?: string | null, remember = false) => {
      const pending = task.nestedPending;
      if (!pending) return;
      if (runningRef.current || resumeCheckInFlightRef.current) {
        if (runningRef.current) setToast("已有批次正在运行");
        return;
      }
      if (!pending.resumeId) {
        setToast("缺少可信的中间文件记录，请点击「重新开始」从原始压缩包重新解压");
        return;
      }
      resumeCheckInFlightRef.current = true;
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
            patchByKey(task.key, {
              nestedPending: {
                ...pending,
                reason: nextReason,
                missingHint: check.split?.missingHint ?? pending.missingHint ?? null,
              },
            });
            setToast(nextReason);
          } else {
            const reason =
              check.reason ?? "中间内层文件已失效，请点击「重新开始」从原始压缩包重新解压";
            patchByKey(task.key, {
              nestedPending: null,
              reason,
            });
            setToast(reason);
          }
          return;
        }
      } catch (err) {
        setToast("检查中间文件失败: " + errText(err));
        return;
      } finally {
        resumeCheckInFlightRef.current = false;
      }

      const prevSnap = taskIndexRef.current.get(task.key);
      const prevStage = prevSnap?.stage;
      const prevStageDetail = prevSnap?.stageDetail ?? null;
      const prevLine = prevSnap?.line ?? null;
      const prevPercent = prevSnap?.percent ?? null;

      progressCoalescerRef.current?.dispose();
      activityCoalescerRef.current?.dispose();
      liveCoalescerRef.current?.dispose();
      runningRef.current = true;
      resumeOriginKeyRef.current = task.key;
      throughputRef.current.reset();
      setThroughputText("估算中…");
      setConflictPrompt(null);
      setSummary(null);
      setSettledBatch(null);
      setLive({ ...EMPTY_COUNTS });
      liveRef.current = { ...EMPTY_COUNTS };
      setBatchKeys([task.key]);
      batchKeysRef.current = [task.key];
      setSkipNotice(null);
      setActivity(`继续解压内层：${basename(pending.resumeEntry)}`);
      setRunning(true);
      setPaused(false);
      closeAllOverlays();
      taskIndexRef.current.clearIds();
      patchByKey(task.key, {
        phase: "running",
        stage: "nested",
        stageDetail: `续接第 ${pending.depth} 层`,
        percent: 0,
        line: null,
        warningsOpen: false,
      });

      try {
        await invoke("resume_nested", {
          req: {
            resumeId: pending.resumeId,
            password: inlinePassword && inlinePassword.length > 0 ? inlinePassword : null,
            rememberPassword: remember,
            settings: settingsRef.current,
          },
        });
        if (remember && inlinePassword && inlinePassword.length > 0) {
          await loadPasswords();
        }
      } catch (error) {
        runningRef.current = false;
        resumeOriginKeyRef.current = null;
        setRunning(false);
        setPaused(false);
        setActivity("");
        setThroughputText("");
        patchByKey(task.key, {
          phase: "done",
          stage: prevStage,
          stageDetail: prevStageDetail,
          line: prevLine,
          percent: prevPercent,
        });
        setToast("续接解压失败: " + errText(error));
      }
    },
    [closeAllOverlays, loadPasswords, patchByKey],
  );

  const reveal = useCallback(async (path: string | null | undefined) => {
    if (!path) return;
    try {
      await invoke("reveal_path", { path });
    } catch (error) {
      setToast("定位失败: " + errText(error));
    }
  }, []);

  const inspectFile = useCallback(
    async (path: string) => {
      try {
        const detection = await invoke<Detection>("inspect_file", { path });
        patchByKey(path, { detection, size: detection.size });
        const notes = detection.notes.join("；");
        pushLog(
          "探测 " +
            basename(path) +
            "：" +
            kindLabel(detection.kind) +
            (detection.format ? " / " + detection.format : "") +
            " · " +
            humanBytes(detection.size) +
            " · " +
            passwordStateLabel(detection.password_state) +
            (notes ? " · " + notes : ""),
        );
        setToast(
          basename(path) +
            "：" +
            kindLabel(detection.kind) +
            " · " +
            passwordStateLabel(detection.password_state),
        );
      } catch (error) {
        setToast("探测失败: " + errText(error));
      }
    },
    [patchByKey, pushLog],
  );

  const clearList = useCallback(async () => {
    const idx = taskIndexRef.current;
    if (idx.size === 0 && scanLifecycleRef.current.activeCount === 0) return;
    if (running || idx.getStats().done > 0) {
      const ok = await confirmDialog("清空任务列表？已写入磁盘的文件不受影响。", {
        title: "清空列表",
        kind: "warning",
      });
      if (!ok) return;
    }
    cancelActiveScan();
    scanLifecycleRef.current.clear();
    setScanState(null);
    progressCoalescerRef.current?.dispose();
    activityCoalescerRef.current?.dispose();
    liveCoalescerRef.current?.dispose();
    const pendingIds: string[] = [];
    for (const k of idx.keys()) {
      const rid = idx.get(k)?.nestedPending?.resumeId;
      if (rid) pendingIds.push(rid);
    }
    if (pendingIds.length > 0) {
      void invoke("release_pending_resumes", { resumeIds: pendingIds }).catch(() => {});
    }
    if (pendingAutoTimerRef.current != null) {
      window.clearTimeout(pendingAutoTimerRef.current);
      pendingAutoTimerRef.current = null;
    }
    pendingAutoRunRef.current = null;
    setContextMenu(null);
    idx.clear();
    liveRef.current = { ...EMPTY_COUNTS };
    bumpList();
    setSummary(null);
    setSettledBatch(null);
    setLive({ ...EMPTY_COUNTS });
    setBatchKeys([]);
    batchKeysRef.current = [];
    setSkipNotice(null);
    setActivity("");
    pushLog("已清空任务列表");
  }, [bumpList, cancelActiveScan, running, pushLog]);

  const cleanupStaging = useCallback(
    async (outputRoot: string | null) => {
      const roots = outputRoot && outputRoot.trim().length > 0 ? [outputRoot.trim()] : [];
      try {
        const deleted = await invoke<number>("cleanup_staging", { roots });
        pushLog("清理临时残留：删除 " + deleted + " 个残留");
        setToast("已清理 " + deleted + " 个临时残留");
      } catch (error) {
        const text = errText(error);
        pushLog("清理临时残留失败: " + text);
        setToast("清理失败: " + text);
      }
    },
    [pushLog],
  );

  const forgetProcessed = useCallback(async () => {
    const ok = await confirmDialog(
      "清除处理记录？删除 processed.json 后，已成功解压过的文件不会再被跳过。",
      { title: "清除处理记录", kind: "warning" },
    );
    if (!ok) return;
    try {
      const removed = await invoke<number>("forget_processed");
      pushLog("清除处理记录：" + removed + " 条");
      setToast(removed > 0 ? "已清除 " + removed + " 条处理记录" : "没有处理记录");
    } catch (error) {
      setToast("清除失败: " + errText(error));
    }
  }, [pushLog]);

  const copyLogs = useCallback(async () => {
    logCoalescerRef.current?.flushNow();
    try {
      await navigator.clipboard.writeText(logsRef.current.join("\n"));
      setToast("日志已复制到剪贴板");
    } catch (error) {
      setToast("复制失败: " + errText(error));
    }
  }, []);

  const revealLogDir = useCallback(async () => {
    let dir: string | null = null;
    if (info) {
      if (info.logDir) {
        dir = info.logDir;
      } else if (info.configDir) {
        const sep = info.configDir.includes(BACKSLASH) ? BACKSLASH : "/";
        dir = info.configDir.replace(/[\\/]+$/, "") + sep + "logs";
      }
    }
    if (!dir) {
      setToast("日志目录未知");
      return;
    }
    try {
      await invoke("reveal_path", { path: dir });
    } catch (error) {
      setToast("打开日志目录失败: " + errText(error));
    }
  }, [info]);

  const pickInput = useCallback(
    async (mode: "files" | "folder") => {
      try {
        let raw: string[] = [];
        if (mode === "files") {
          try {
            raw = asPathList(await invoke<unknown>("pick_input_files"));
          } catch {
            const picked = await openDialog({
              multiple: true,
              directory: false,
              title: "选择要解压的文件",
            });
            raw = Array.isArray(picked) ? picked : picked ? [picked] : [];
          }
        } else {
          const picked = await openDialog({
            multiple: false,
            directory: true,
            title: "选择文件夹（递归展开）",
          });
          raw = Array.isArray(picked) ? picked : picked ? [picked] : [];
        }
        if (raw.length === 0) return;
        await addRaw(raw, mode === "files" ? "选择文件" : "选择文件夹");
      } catch (error) {
        setToast("选择失败: " + errText(error));
      }
    },
    [addRaw],
  );

  /* ---------- 窗口控制 ---------- */

  const minimizeWin = useCallback(() => {
    try {
      void getCurrentWindow().minimize().catch(() => {});
    } catch {
      /* ignore */
    }
  }, []);

  const toggleMaximizeWin = useCallback(() => {
    try {
      void getCurrentWindow().toggleMaximize().catch(() => {});
    } catch {
      /* ignore */
    }
  }, []);

  const closeWin = useCallback(() => {
    try {
      void getCurrentWindow().close().catch(() => {});
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    let disposed = false;
    let unlistenResize: null | (() => void) = null;
    try {
      const win = getCurrentWindow();
      const syncMax = () => {
        void win
          .isMaximized()
          .then((val) => {
            if (!disposed) setMaximized(val);
          })
          .catch(() => {});
      };
      syncMax();
      void win
        .onResized(() => {
          syncMax();
        })
        .then((fn) => {
          if (disposed) fn();
          else unlistenResize = fn;
        })
        .catch(() => {});
    } catch {
      /* Outside Tauri runtime */
    }
    return () => {
      disposed = true;
      if (unlistenResize) unlistenResize();
    };
  }, []);

  /* ---------- 启动加载 ---------- */

  useEffect(() => {
    let disposed = false;
    let unlistenOpen: null | (() => void) = null;
    (async () => {
      try {
        const appInfo = await invoke<AppInfo>("app_info");
        if (!disposed) setInfo(appInfo);
      } catch (error) {
        pushLog("app_info 失败: " + errText(error));
      }
      try {
        const loaded = normalizeSettings(await invoke<Partial<Settings>>("settings_get"));
        if (!disposed) {
          settingsRef.current = loaded;
          setSettings(loaded);
        }
      } catch (error) {
        pushLog("settings_get 失败: " + errText(error));
      }
      try {
        const list = await invoke<string[]>("list_passwords");
        if (!disposed) setPasswords(Array.isArray(list) ? list : []);
      } catch (error) {
        pushLog("读取密码库失败: " + errText(error));
      }
      try {
        const hist = await invoke<HistoryRecord[]>("list_history");
        if (!disposed && Array.isArray(hist)) setHistoryRecords(hist);
      } catch {
        /* ignore outside tauri */
      }
      try {
        const path = await invoke<string>("get_config_path");
        if (!disposed) setConfigPath(path);
      } catch {
        /* ignore */
      }
      try {
        const state = await invoke<BatchState>("batch_state");
        if (!disposed) {
          if (state.running) {
            runningRef.current = true;
            setRunning(true);
            setPaused(state.paused);
          }
          if (state.summary) {
            setSummary(state.summary);
            setSettledBatch(
              state.summary.total > 0
                ? { total: state.summary.total, settled: state.summary.total, summary: state.summary }
                : null,
            );
          }
        }
      } catch {
        /* ignore */
      }
      try {
        const unlisten = await listen<OpenPathsPayload>("anyzip://open-paths", (event) => {
          if (!disposed) enqueueIncomingOpen(event.payload);
        });
        if (disposed) unlisten();
        else unlistenOpen = unlisten;
      } catch {
        /* outside Tauri preview */
      }
      try {
        const unlistenSettings = await listen<Settings>("anyzip://settings-changed", (event) => {
          if (disposed) return;
          const synced = normalizeSettings(event.payload);
          settingsRef.current = synced;
          setSettings(synced);
        });
        const prevUnlisten = unlistenOpen;
        unlistenOpen = () => {
          if (prevUnlisten) prevUnlisten();
          unlistenSettings();
        };
      } catch {
        /* outside Tauri preview */
      }
      try {
        const pending = await invoke<OpenPathsPayload[]>("take_pending_open_paths");
        if (!disposed && Array.isArray(pending) && pending.length > 0) {
          const merged = mergeOpenPayloads(pending);
          if (merged) {
            await addRaw(merged.paths, merged.source, {
              forceAutoStart: merged.autoStart,
              layoutOverride: merged.layout ?? null,
            });
          }
        }
      } catch {
        try {
          const startup = asPathList(await invoke<unknown>("startup_paths"));
          if (!disposed && startup.length > 0) {
            await addRaw(startup, "启动参数");
          }
        } catch {
          /* ignore */
        }
      }
    })();
    return () => {
      disposed = true;
      if (unlistenOpen) unlistenOpen();
      if (openBurstTimerRef.current != null) {
        window.clearTimeout(openBurstTimerRef.current);
        openBurstTimerRef.current = null;
      }
    };
  }, [addRaw, enqueueIncomingOpen, pushLog]);

  /* ---------- 主题监听与快捷键 ---------- */

  useEffect(() => {
    applyTheme(settings.theme);
    if (settings.theme !== "system" || typeof window.matchMedia !== "function") return;
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const onChange = () => applyTheme("system");
    media.addEventListener("change", onChange);
    return () => media.removeEventListener("change", onChange);
  }, [settings.theme]);

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (isComposingKeyEvent(event) || isEditableTarget(event.target)) return;
      if (conflictPromptRef.current) return;
      if ((event.metaKey || event.ctrlKey) && !event.altKey && !event.shiftKey && event.key === ",") {
        event.preventDefault();
        toggleDrawer("settings");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [toggleDrawer]);

  /* ---------- 后端事件 ---------- */

  useEffect(() => {
    let disposed = false;
    const unsubs: Array<() => void> = [];

    (async () => {
      const unlistenScan = await listen<ScanBatchPayload>("anyzip://scan", (event) => {
        const payload = event.payload;
        if (!payload) return;
        const step = scanLifecycleRef.current.applyEvent({
          scanId: payload.scanId,
          source: payload.source,
          autoStart: payload.autoStart,
          layout: payload.layout ?? null,
          totalFound: payload.totalFound,
          done: payload.done,
        });
        if (step.ignored || !step.entry) return;
        const meta = step.entry;
        if (payload.entries.length > 0) {
          const batchRes = addPaths(payload.entries);
          meta.added += batchRes.added;
          meta.requeued += batchRes.requeued;
          if (batchRes.activeKeys.length > 0) {
            meta.activeKeys.push(...batchRes.activeKeys);
          }
          if (!meta.closedDrawer && (batchRes.added > 0 || batchRes.requeued > 0)) {
            meta.closedDrawer = true;
            closeAllOverlays();
          }
        }
        setScanState(step.banner);
        if (step.completedNow) {
          finalizeAdded(
            {
              added: meta.added,
              requeued: meta.requeued,
              activeKeys: meta.activeKeys,
            },
            meta.source,
            meta.autoStart,
            meta.layout,
            {
              emptyMessage:
                payload.totalFound === 0
                  ? "没有可加入的文件（路径不存在或已被输出根目录排除）"
                  : undefined,
              cancelled: payload.cancelled,
              totalFound: payload.totalFound,
            },
          );
        }
      });
      if (disposed) {
        unlistenScan();
        return;
      }
      unsubs.push(unlistenScan);

      const unlistenHistory = await listen("anyzip://history-updated", () => {
        if (!disposed) void loadHistory();
      });
      if (disposed) {
        unlistenHistory();
        return;
      }
      unsubs.push(unlistenHistory);

      const unlistenConflict = await listen<ConflictPromptDto>("anyzip://conflict-prompt", (event) => {
        if (!disposed && event.payload) {
          progressCoalescerRef.current?.flushNow();
          setContextMenu(null);
          setConflictPrompt(event.payload);
        }
      });
      if (disposed) {
        unlistenConflict();
        return;
      }
      unsubs.push(unlistenConflict);

      const unlistenConflictCleared = await listen<ConflictClearedPayload>(
        "anyzip://conflict-cleared",
        (event) => {
          const payload = event.payload;
          if (disposed || !payload || payload.window !== "main") return;
          setConflictPrompt((cur) => {
            if (!cur) return null;
            if (payload.conflictId == null || cur.id === payload.conflictId) {
              return null;
            }
            return cur;
          });
        },
      );
      if (disposed) {
        unlistenConflictCleared();
        return;
      }
      unsubs.push(unlistenConflictCleared);

      const unlistenEvent = await listen<TaskEvent>("anyzip://event", (event) => {
        const ev = event.payload;
        // Backend events are already persisted by run_batch_thread; only show
        // them in the UI log.
        const logEvent = (line: string) => pushLog(line, false);
        const idx = taskIndexRef.current;
        switch (ev.type) {
          case "task_queued": {
            const originKey = resumeOriginKeyRef.current;
            const mappedKey = originKey ?? (ev.split ? idx.syncSplitGroup(ev.path, ev.split) : ev.path);
            if (!originKey && mappedKey !== ev.path && batchKeysRef.current.includes(ev.path)) {
              const updated = Array.from(
                new Set(batchKeysRef.current.map((k) => (k === ev.path ? mappedKey : k))),
              );
              batchKeysRef.current = updated;
              setBatchKeys(updated);
            }
            idx.setIdMapping(ev.id, mappedKey);
            throughputRef.current.registerTask(mappedKey, null);
            if (!originKey) {
              const existing = idx.get(mappedKey);
              if (!existing) {
                progressCoalescerRef.current?.enqueue(mappedKey, {
                  id: ev.id,
                  name: ev.split ? ev.split.displayName : basename(ev.path),
                  size: ev.split ? ev.split.totalBytes : ev.size,
                  splitGroup: ev.split ?? null,
                  phase: "queued",
                });
              } else {
                const keptSplit = ev.split ?? existing.splitGroup ?? null;
                idx.patchByKey(mappedKey, {
                  id: ev.id,
                  name: keptSplit ? keptSplit.displayName : basename(ev.path),
                  size: keptSplit ? keptSplit.totalBytes : ev.size,
                  splitGroup: keptSplit,
                  phase: "queued",
                });
              }
            }
            break;
          }
          case "task_stage": {
            const key = idx.keyForId(ev.id);
            if (key && ev.stage === "nested") {
              throughputRef.current.onNestedLayer(key);
            }
            if (key) {
              const cur = idx.get(key);
              if (cur && cur.phase !== "done") {
                progressCoalescerRef.current?.enqueue(key, {
                  stage: ev.stage,
                  stageDetail: ev.detail ?? null,
                  phase: "running",
                });
              }
            }
            const detail = ev.detail ? " · " + ev.detail : "";
            activityCoalescerRef.current?.enqueue(
              "activity",
              (key ? basename(key) + " · " : "") + stageLabel(ev.stage) + detail,
            );
            break;
          }
          case "task_detected": {
            const key = idx.keyForId(ev.id);
            if (key) {
              if (ev.detection.total_uncompressed > 0) {
                throughputRef.current.setTaskTotal(key, ev.detection.total_uncompressed);
              }
              const cur = idx.get(key);
              idx.patchByKey(key, {
                detection: ev.detection,
                size: cur?.splitGroup ? cur.splitGroup.totalBytes : ev.detection.size,
              });
            }
            logEvent(
              "识别 " +
                (key ? basename(key) : "#" + ev.id) +
                "：" +
                kindLabel(ev.detection.kind) +
                (ev.detection.format ? " / " + ev.detection.format : "") +
                " · " +
                humanBytes(ev.detection.size) +
                " · " +
                passwordStateLabel(ev.detection.password_state),
            );
            break;
          }
          case "task_progress": {
            const key = idx.keyForId(ev.id);
            if (key) {
              throughputRef.current.updateProgress(key, ev.processed_bytes, ev.total_bytes);
              const cur = idx.get(key);
              if (cur && cur.phase !== "done") {
                progressCoalescerRef.current?.enqueue(key, {
                  percent: ev.percent,
                  line: ev.line ?? null,
                  processedBytes: ev.processed_bytes ?? null,
                  totalBytes: ev.total_bytes ?? null,
                  phase: "running",
                });
              }
            }
            if (ev.line) {
              activityCoalescerRef.current?.enqueue(
                "activity",
                (key ? basename(key) + " · " : "") + ev.line,
              );
            }
            break;
          }
          case "task_password_attempt": {
            logEvent(
              "#" +
                ev.id +
                " 尝试密码（" +
                ev.source +
                "）：" +
                (ev.ok ? "通过" : "失败") +
                "，第 " +
                ev.tried +
                " 次",
            );
            break;
          }
          case "task_password_missing": {
            logEvent("#" + ev.id + " 没有可用密码（已尝试 " + ev.tried + " 个）");
            logCoalescerRef.current?.flushNow();
            break;
          }
          case "task_finished": {
            const outcome = ev.outcome;
            // Flush pending progress patches first, then apply final state immediately (0 ms lag).
            progressCoalescerRef.current?.flushNow();
            const prev = liveRef.current;
            const next: LiveCounts = {
              ...prev,
              total: prev.total + 1,
              bytes: prev.bytes + (outcome.bytes || 0),
            };
            switch (outcome.status) {
              case "success":
                next.success += 1;
                break;
              case "partial_success":
                next.partial_success += 1;
                break;
              case "skipped":
                next.skipped += 1;
                break;
              case "needs_password":
                next.needs_password += 1;
                break;
              case "failed":
                next.failed += 1;
                break;
              case "cancelled":
                next.cancelled += 1;
                break;
              default:
                next.failed += 1;
                break;
            }
            liveRef.current = next;
            setLive(next);

            if (outcome.status === "skipped" && isHistorySkipReason(outcome.reason)) {
              historySkippedKeysRef.current.add(outcome.path);
            }
            const finishKey = idx.keyForId(ev.id) ?? outcome.path;
            throughputRef.current.finishTask(finishKey, outcome.bytes);
            const patch: Partial<Task> = {
              phase: "done",
              status: outcome.status,
              dest: outcome.dest ?? null,
              reason: outcome.reason ?? null,
              warnings: outcome.warnings ?? [],
              warningsOpen: false,
              files: outcome.files,
              bytes: outcome.bytes,
              skipped_files: outcome.skipped_files ?? 0,
              renamed_items: outcome.renamed_items ?? 0,
              outputs: outcome.outputs ?? [],
              integrity_issues: Boolean(outcome.integrity_issues),
              nestedPending: outcome.nested_pending ?? null,
              elapsed_ms: outcome.elapsed_ms,
              password_source: outcome.password_source ?? null,
              percent: finishedPercent(outcome.status),
              // Finished tasks must not keep showing stale progress text.
              ...FINISHED_TASK_RESET,
            };
            if (outcome.detection) patch.detection = outcome.detection;
            idx.patchById(ev.id, patch);
            const related = outcome.related_paths ?? [];
            if (related.length > 0) {
              const mergedReason = "已并入 " + basename(outcome.path) + "（分卷）";
              const relatedPatch: Partial<Task> = {
                phase: "done",
                status: outcome.status,
                percent: finishedPercent(outcome.status),
                reason: mergedReason,
                ...FINISHED_TASK_RESET,
              };
              for (const rel of related) {
                if (!rel || rel === outcome.path) continue;
                if (!idx.get(rel)) continue;
                idx.patchByKey(rel, relatedPatch);
              }
            }
            bumpList();
            if (
              outcome.status === "failed" ||
              outcome.status === "needs_password" ||
              outcome.status === "partial_success"
            ) {
              logEvent(
                basename(outcome.path) +
                  " " +
                  statusLabel(outcome.status) +
                  "：" +
                  (outcome.reason ?? "无详情"),
              );
              logCoalescerRef.current?.flushNow();
            }
            break;
          }
          case "log": {
            logEvent(ev.line);
            break;
          }
        }
      });
      if (disposed) {
        unlistenEvent();
        return;
      }
      unsubs.push(unlistenEvent);

      const unlistenDone = await listen<Summary>("anyzip://done", (event) => {
        const done = event.payload;
        flushCoalesced();
        const idx = taskIndexRef.current;
        const batch = batchKeysRef.current;
        const settleKeys =
          batch.length > 0
            ? batch
            : idx.getFilteredKeys("queued").concat(idx.getFilteredKeys("running"));
        runningRef.current = false;
        resumeOriginKeyRef.current = null;
        setConflictPrompt(null);
        setSummary(done);
        setSettledBatch(done.total > 0 ? { total: done.total, settled: done.total, summary: done } : null);
        setRunning(false);
        setPaused(false);
        setActivity("");
        setThroughputText("");
        const normalDone = done.cancelled === 0 && done.failed === 0;
        if (normalDone && settleKeys.length > 0) {
          if (
            idx.settleRemaining(new Set(settleKeys), {
              phase: "done",
              status: "skipped",
              percent: 100,
              reason: "未处理：同一分卷任务已由首卷处理",
              ...FINISHED_TASK_RESET,
            }) > 0
          ) {
            bumpList();
          }
        }
        pushLog(
          "批次完成：成功 " +
            done.success +
            " / 部分成功 " +
            (done.partial_success ?? 0) +
            " / 跳过 " +
            done.skipped +
            " / 需密码 " +
            done.needs_password +
            " / 失败 " +
            done.failed +
            " / 取消 " +
            done.cancelled +
            "，共 " +
            humanBytes(done.bytes) +
            "，用时 " +
            (done.elapsed_ms / 1000).toFixed(1) +
            " 秒",
        );
        logCoalescerRef.current?.flushNow();
        const historySkippedKeys = Array.from(historySkippedKeysRef.current);
        if (
          normalDone &&
          done.success === 0 &&
          (done.partial_success ?? 0) === 0 &&
          done.needs_password === 0 &&
          historySkippedKeys.length > 0
        ) {
          const message = "文件因历史处理记录被跳过：可点「重新解压」，或在设置中清除处理记录";
          pushLog(message);
          setToast(message);
          setSkipNotice(historySkippedKeys);
        } else {
          setSkipNotice(null);
        }
        void refreshInfo();
        const pendingAuto = pendingAutoRunRef.current;
        pendingAutoRunRef.current = null;
        if (pendingAuto && done.cancelled === 0 && pendingAuto.keys.length > 0) {
          const queuedSet = new Set(idx.getStats().queuedKeys);
          const nextKeys = pendingAuto.keys.filter((k) => queuedSet.has(k));
          if (nextKeys.length > 0) {
            const layoutOverride = pendingAuto.layout;
            if (pendingAutoTimerRef.current != null) {
              window.clearTimeout(pendingAutoTimerRef.current);
            }
            pendingAutoTimerRef.current = window.setTimeout(() => {
              pendingAutoTimerRef.current = null;
              if (!runningRef.current) {
                void startPathsRef.current(
                  nextKeys,
                  layoutOverride ? { settingsOverride: { layout: layoutOverride } } : undefined,
                );
              }
            }, 50);
          }
        }
      });
      if (disposed) {
        unlistenDone();
        return;
      }
      unsubs.push(unlistenDone);
    })().catch((error: unknown) => {
      pushLog("事件监听失败: " + errText(error));
    });

    return () => {
      disposed = true;
      for (const unlisten of unsubs) unlisten();
    };
  }, [addPaths, bumpList, closeAllOverlays, finalizeAdded, flushCoalesced, loadHistory, pushLog, refreshInfo]);

  /* ---------- Tauri 拖放 ---------- */

  useEffect(() => {
    let disposed = false;
    const holder: { unlisten: null | (() => void) } = { unlisten: null };
    const clearDrag = () => setDragging(false);
    const onVisibility = () => {
      if (document.hidden) clearDrag();
    };
    const onEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape") clearDrag();
    };
    window.addEventListener("blur", clearDrag);
    window.addEventListener("dragend", clearDrag);
    window.addEventListener("drop", clearDrag);
    window.addEventListener("mousedown", clearDrag);
    window.addEventListener("keydown", onEscape);
    document.addEventListener("visibilitychange", onVisibility);
    try {
      getCurrentWebview()
        .onDragDropEvent((event) => {
          const payload = event.payload;
          if (payload.type === "over" || payload.type === "enter") {
            setDragging(true);
            return;
          }
          if (payload.type === "leave") {
            clearDrag();
            return;
          }
          if (payload.type === "drop") {
            clearDrag();
            if (payload.paths.length === 0) return;
            void addRaw(payload.paths, "拖放");
          } else {
            clearDrag();
          }
        })
        .then((unlisten) => {
          if (disposed) unlisten();
          else holder.unlisten = unlisten;
        })
        .catch((error: unknown) => {
          pushLog("拖放监听失败: " + errText(error));
        });
    } catch {
      /* Outside Tauri runtime (e.g., standalone browser preview) */
    }
    return () => {
      disposed = true;
      window.removeEventListener("blur", clearDrag);
      window.removeEventListener("dragend", clearDrag);
      window.removeEventListener("drop", clearDrag);
      window.removeEventListener("mousedown", clearDrag);
      window.removeEventListener("keydown", onEscape);
      document.removeEventListener("visibilitychange", onVisibility);
      if (holder.unlisten) holder.unlisten();
    };
  }, [addRaw, pushLog]);

  /* ---------- Toast & 轮询兜底 ---------- */

  useEffect(() => {
    if (!toast) return;
    const timer = window.setTimeout(() => setToast(null), 3200);
    return () => window.clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    if (!running) return;
    let cancelled = false;
    const reconcile = async () => {
      try {
        const state = await invoke<BatchState>("batch_state");
        if (cancelled) return;
        if (!state.running) {
          flushCoalesced();
          runningRef.current = false;
          resumeOriginKeyRef.current = null;
          setConflictPrompt(null);
          setRunning(false);
          setPaused(false);
          setActivity("");
          setThroughputText("");
          if (state.summary) {
            setSummary(state.summary);
            setSettledBatch(
              state.summary.total > 0
                ? { total: state.summary.total, settled: state.summary.total, summary: state.summary }
                : null,
            );
          }
          void refreshInfo();
        }
      } catch {
        /* ignore */
      }
    };
    const timer = window.setInterval(() => void reconcile(), 2000);
    const onFocus = () => void reconcile();
    window.addEventListener("focus", onFocus);
    return () => {
      cancelled = true;
      window.clearInterval(timer);
      window.removeEventListener("focus", onFocus);
    };
  }, [running, flushCoalesced, refreshInfo]);

  useEffect(() => {
    if (!running) {
      throughputRef.current.setWaitingInput(false, false);
      setThroughputText("");
      return;
    }
    const tick = () => {
      const waiting = conflictPrompt !== null;
      const otherActive =
        waiting &&
        taskIndexRef.current
          .getFilteredKeys("running")
          .some((k) => taskIndexRef.current.get(k)?.id !== conflictPrompt.taskId);
      throughputRef.current.setWaitingInput(waiting, otherActive);
      setThroughputText(formatThroughputSummary(throughputRef.current.snapshot()));
    };
    tick();
    const timer = window.setInterval(tick, 350);
    return () => window.clearInterval(timer);
  }, [running, paused, conflictPrompt]);

  /* ---------- 派生数据 ---------- */

  const counts: LiveCounts =
    settledBatch?.summary
      ? {
          total: settledBatch.summary.total,
          success: settledBatch.summary.success,
          partial_success: settledBatch.summary.partial_success ?? 0,
          skipped: settledBatch.summary.skipped,
          needs_password: settledBatch.summary.needs_password,
          failed: settledBatch.summary.failed,
          cancelled: settledBatch.summary.cancelled,
          bytes: settledBatch.summary.bytes,
        }
      : summary
        ? {
            total: summary.total,
            success: summary.success,
            partial_success: summary.partial_success ?? 0,
            skipped: summary.skipped,
            needs_password: summary.needs_password,
            failed: summary.failed,
            cancelled: summary.cancelled,
            bytes: summary.bytes,
          }
        : live;

  const structVersion = taskIndexRef.current.structVersion;
  const queueStats = useMemo(() => {
    void structVersion;
    return taskIndexRef.current.getStats();
  }, [structVersion]);

  const getFilteredKeys = useCallback((filter: QueueFilter) => {
    return taskIndexRef.current.getFilteredKeys(filter);
  }, []);

  const batchProgress = useMemo(() => {
    void listVersion;
    return computeMainBatchProgress({
      running,
      waitingInput: conflictPrompt !== null,
      batchKeys,
      getTask: (k) => taskIndexRef.current.get(k),
      settledBatch,
      summary,
    });
  }, [batchKeys, listVersion, running, settledBatch, summary, conflictPrompt]);

  const canOpenLogDir = Boolean(info && (info.logDir || info.configDir));
  const sevenZipMissing = Boolean(info && !info.sevenZip);
  const customTitlebar = info?.customTitlebar ?? isWindowsAgent();

  const handleQuickPickOutputDir = useCallback(async () => {
    const dir = await pickOutputDir();
    if (dir) void saveSettings({ ...settings, outputRoot: dir }, true);
  }, [pickOutputDir, saveSettings, settings]);

  const openDrawerWidth = previewPath
    ? 560
    : drawer === "logs"
      ? 540
      : drawer === "history"
        ? 520
        : drawer === "settings"
          ? 460
          : drawer === "passwords"
            ? 440
            : 0;

  return (
    <div
      className={
        "app-shell" +
        (dragging ? " dragging" : "") +
        (customTitlebar ? " frameless" : "") +
        (maximized ? " maximized" : "")
      }
      data-drawer-open={openDrawerWidth > 0 ? "true" : undefined}
      style={
        openDrawerWidth > 0
          ? ({ "--open-drawer-width": `${openDrawerWidth}px` } as React.CSSProperties)
          : undefined
      }
    >
      {/* 一体化顶栏：Windows 使用单行自绘标题栏（消除重复图标与名称），macOS 仅保留版本与工具入口 */}
      <header className="topbar" data-tauri-drag-region>
        <div className="topbar-left" data-tauri-drag-region>
          {customTitlebar ? (
            <div className="brand-lockup" data-tauri-drag-region>
              {iconOk ? (
                <img
                  className="brand-icon"
                  src="/icon.png"
                  alt=""
                  width={18}
                  height={18}
                  onError={() => setIconOk(false)}
                />
              ) : (
                <span className="brand-fallback">A</span>
              )}
              <span className="brand-title">Anyzip</span>
              <span className="brand-version">v{displayVersion(info, __APP_VERSION__)}</span>
            </div>
          ) : (
            <span className="brand-version" data-tauri-drag-region>
              v{displayVersion(info, __APP_VERSION__)}
            </span>
          )}

          {sevenZipMissing ? (
            <span className="engine-alert" title="未检测到 7-Zip 内核，请检查随附二进制">
              <span className="status-dot bad" />
              <span>未找到 7-Zip</span>
            </span>
          ) : (
            <span
              className="engine-dot"
              title={
                info?.sevenZip
                  ? `7-Zip 就绪${info.sevenZipVersion ? ` · ${info.sevenZipVersion}` : ""}`
                  : "正在检测 7-Zip…"
              }
            >
              <span className={"status-dot " + (info?.sevenZip ? "ok" : "idle")} />
            </span>
          )}
        </div>

        <div
          className="topbar-drag-spacer"
          data-tauri-drag-region
          onDoubleClick={customTitlebar ? toggleMaximizeWin : undefined}
        />

        <div className="topbar-right">
          <nav className="topbar-nav" aria-label="工具栏">
            <button
              type="button"
              className={"nav-chip" + (drawer === "passwords" ? " active" : "")}
              aria-expanded={drawer === "passwords"}
              onClick={() => toggleDrawer("passwords")}
              title="管理本地密码库"
            >
              <KeyIcon size={14} />
              <span>密码库</span>
              {passwords.length > 0 ? <span className="chip-badge">{passwords.length}</span> : null}
            </button>

            <button
              type="button"
              className={"nav-chip" + (drawer === "history" ? " active" : "")}
              aria-expanded={drawer === "history"}
              onClick={() => {
                const opening = drawer !== "history";
                toggleDrawer("history");
                if (opening) void loadHistory();
              }}
              title="查看本地解压历史"
            >
              <HistoryIcon size={14} />
              <span>历史</span>
            </button>

            <button
              type="button"
              className={"nav-chip" + (drawer === "logs" ? " active" : "")}
              aria-expanded={drawer === "logs"}
              onClick={() => toggleDrawer("logs")}
              title="查看运行日志"
            >
              <LogIcon size={14} />
              <span>日志</span>
            </button>

            <button
              type="button"
              className="icon-btn"
              onClick={() => void changeTheme(nextThemeMode(settings.theme))}
              title={`外观主题：${themeLabel(settings.theme)}（点击切换）`}
              aria-label={`外观主题：${themeLabel(settings.theme)}`}
            >
              {settings.theme === "light" ? (
                <SunIcon size={15} />
              ) : settings.theme === "dark" ? (
                <MoonIcon size={15} />
              ) : (
                <MonitorIcon size={15} />
              )}
            </button>

            <button
              type="button"
              className={"nav-chip" + (drawer === "settings" ? " active" : "")}
              aria-expanded={drawer === "settings"}
              onClick={() => toggleDrawer("settings")}
              title="偏好设置 (Ctrl/Cmd + ,)"
            >
              <SettingsIcon size={14} />
              <span>设置</span>
              {updateAvailable ? <span className="update-dot" aria-label="有新版本" /> : null}
            </button>
          </nav>

          {customTitlebar ? (
            <>
              <span className="topbar-sep" aria-hidden="true" />
              <div className="win-controls" aria-label="窗口控制">
                <button
                  type="button"
                  className="win-btn"
                  onClick={minimizeWin}
                  title="最小化"
                  aria-label="最小化"
                >
                  <WinMinIcon />
                </button>
                <button
                  type="button"
                  className="win-btn"
                  onClick={toggleMaximizeWin}
                  title={maximized ? "还原" : "最大化"}
                  aria-label={maximized ? "还原" : "最大化"}
                >
                  {maximized ? <WinRestoreIcon /> : <WinMaxIcon />}
                </button>
                <button
                  type="button"
                  className="win-btn close"
                  onClick={closeWin}
                  title="关闭"
                  aria-label="关闭"
                >
                  <WinCloseIcon />
                </button>
              </div>
            </>
          ) : null}
        </div>
      </header>

      {/* 单画布主工作区 */}
      <main className="workspace">
        <QueueCanvas
          taskMap={taskIndexRef.current.byKey}
          listVersion={listVersion}
          queueStats={queueStats}
          getFilteredKeys={getFilteredKeys}
          scanState={scanState}
          onCancelScan={cancelActiveScan}
          running={running}
          paused={paused}
          password={password}
          rememberPassword={rememberPassword}
          passwordCount={passwords.length}
          settings={settings}
          autoStart={autoStart}
          summary={summary}
          counts={counts}
          batchProgress={batchProgress}
          throughputText={throughputText}
          activity={activity}
          skipNotice={skipNotice}
          overlayOpen={
            drawer !== null ||
            previewPath !== null ||
            conflictPrompt !== null ||
            contextMenu !== null
          }
          onPasswordChange={setPassword}
          onRememberPasswordChange={setRememberPassword}
          onAutoStartChange={changeAutoStart}
          onSettingsPatch={(patch) => void saveSettings({ ...settings, ...patch }, true)}
          onPickOutputDir={handleQuickPickOutputDir}
          onOpenPasswords={() => openDrawer("passwords")}
          onOpenSettings={() => openDrawer("settings")}
          onPickInput={(mode) => void pickInput(mode)}
          onStart={start}
          onPause={() => void pauseBatch()}
          onResume={() => void resumeBatch()}
          onCancel={() => void cancelBatch()}
          onRetryFailed={retryFailed}
          onClearList={() => void clearList()}
          onForgetProcessed={forgetProcessed}
          onDismissSkipNotice={() => setSkipNotice(null)}
          onReextractAllSkipped={(keys) =>
            void startPaths(keys, { settingsOverride: { skipProcessed: false } })
          }
          onRetryOne={retryOne}
          onRetryWithPassword={retryWithPassword}
          onReextractOne={reextractOne}
          onReveal={(p) => void reveal(p)}
          onInspect={(p) => void inspectFile(p)}
          onPreview={openPreview}
          onRemoveTask={removeTask}
          onToggleWarnings={toggleWarnings}
          onToggleVolumes={toggleVolumes}
          onResumeNested={(task, pw, remember) => void resumeNested(task, pw, remember)}
          onTaskContextMenu={(e, task) => {
            e.preventDefault();
            setContextMenu({ x: e.clientX, y: e.clientY, task });
          }}
        />
      </main>

      {/* 全窗磨砂拖放提示层 */}
      {dragging ? (
        <div className="drag-overlay" aria-hidden="true">
          <div className="drag-box">
            <div className="drag-icon">
              <UploadIcon size={28} />
            </div>
            <div className="drag-title">松开以加入解压队列</div>
            <div className="drag-sub">支持批量压缩包、文件夹、分卷、伪装容器与 .enc 文件</div>
          </div>
        </div>
      ) : null}

      {/* 右侧抽屉 */}
      <PasswordsDrawer
        open={drawer === "passwords"}
        passwords={passwords}
        configPath={configPath || (info ? info.configPath : "")}
        onClose={() => setDrawer(null)}
        onRefresh={loadPasswords}
        onAdd={addPassword}
        onRemove={removePassword}
        onClear={clearPasswords}
      />

      <HistoryDrawer
        open={drawer === "history"}
        records={historyRecords}
        onClose={() => setDrawer(null)}
        onRefresh={loadHistory}
        onReveal={reveal}
        onReextract={(p) => {
          closeAllOverlays();
          void addRaw([p], "历史记录", { forceAutoStart: true });
        }}
        onRemoveOne={removeHistoryItem}
        onClearAll={clearAllHistory}
      />

      <PreviewDrawer
        open={previewPath !== null}
        path={previewPath}
        layout={settings.layout}
        outputRoot={settings.outputRoot}
        running={running}
        onClose={() => setPreviewPath(null)}
        onExtractNow={(p, pwOverride) =>
          void startPaths(
            [p],
            pwOverride && pwOverride.length > 0
              ? { passwordOverride: pwOverride, rememberPasswordOverride: false }
              : undefined,
          )
        }
      />

      <ConflictDialog prompt={conflictPrompt} onResolve={handleResolveConflict} />

      <TaskContextMenu
        menu={contextMenu}
        running={running}
        onClose={() => setContextMenu(null)}
        onPreview={openPreview}
        onInspect={(p) => void inspectFile(p)}
        onExtractOrReextract={(task) => {
          if (task.phase === "done") reextractOne(task.path);
          else void startPaths([task.path]);
        }}
        onReveal={(p) => void reveal(p)}
        onToggleVolumes={toggleVolumes}
        onRemove={removeTask}
      />

      <LogsDrawer
        open={drawer === "logs"}
        logs={logs}
        canOpenDir={canOpenLogDir}
        onClose={() => setDrawer(null)}
        onCopy={() => void copyLogs()}
        onClear={() => {
          logCoalescerRef.current?.dispose();
          logsRef.current = [];
          setLogs([]);
        }}
        onOpenDir={() => void revealLogDir()}
      />

      <SettingsDrawer
        open={drawer === "settings"}
        settings={settings}
        autoStart={autoStart}
        info={info}
        configPath={configPath}
        onClose={() => setDrawer(null)}
        onSave={saveSettings}
        onThemeChange={changeTheme}
        onAutoStartChange={changeAutoStart}
        onPickOutputDir={pickOutputDir}
        onCleanupStaging={cleanupStaging}
        onForgetProcessed={forgetProcessed}
        onOpenLogDir={revealLogDir}
        onRevealPath={reveal}
        onUpdateAvailableChange={setUpdateAvailable}
        notify={setToast}
        pushLog={pushLog}
      />

      {toast ? (
        <div className="toast" role="status" aria-live="polite">
          {toast}
        </div>
      ) : null}
    </div>
  );
}
