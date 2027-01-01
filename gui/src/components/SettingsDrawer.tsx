import { useCallback, useEffect, useId, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  AppInfo,
  ApplyUpdateResult,
  ConflictMode,
  DEFAULT_SETTINGS,
  Diagnostics,
  DownloadedUpdate,
  IntegrationStatus,
  LayoutMode,
  Settings,
  ThemeMode,
  UpdateCheckResult,
  UpdateConfig,
  UpdateProgressEvent,
} from "../types";
import { clampInt, clampNum, errText, humanBytes } from "../utils";
import { Drawer } from "./Drawer";
import {
  AlertCircleIcon,
  AlertTriangleIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  CopyIcon,
  DownloadIcon,
  ExternalLinkIcon,
  MonitorIcon,
  MoonIcon,
  RefreshIcon,
  SunIcon,
} from "./Icons";
import "../styles/settings-drawer.css";

interface SettingsDrawerProps {
  open: boolean;
  settings: Settings;
  autoStart: boolean;
  info: AppInfo | null;
  configPath: string;
  onClose: () => void;
  onSave: (next: Settings, silent?: boolean) => Promise<void>;
  onThemeChange: (theme: ThemeMode) => Promise<void>;
  onAutoStartChange: (enabled: boolean) => void;
  onPickOutputDir: () => Promise<string | null>;
  onCleanupStaging: (outputRoot: string | null) => Promise<void>;
  onForgetProcessed: () => Promise<void>;
  onOpenLogDir: () => Promise<void>;
  onRevealPath: (path: string) => Promise<void>;
  onUpdateAvailableChange: (available: boolean) => void;
  notify: (message: string) => void;
  pushLog: (line: string) => void;
}

interface ToggleRowProps {
  label: string;
  hint?: string;
  checked: boolean;
  disabled?: boolean;
  onChange: (checked: boolean) => void;
}

type UpdateStatus =
  | "idle"
  | "checking"
  | "up-to-date"
  | "available"
  | "downloading"
  | "downloaded"
  | "applying"
  | "error";

type FeedbackTone = "ok" | "bad" | "warn" | "info";
interface InlineFeedback {
  tone: FeedbackTone;
  text: string;
}

type SectionKey = "appearance" | "extract" | "integration" | "updates" | "advanced";

function ToggleRow({ label, hint, checked, disabled = false, onChange }: ToggleRowProps) {
  const inputId = useId();
  const hintId = useId();
  return (
    <label className={`sd-toggle-row${disabled ? " is-disabled" : ""}`} htmlFor={inputId}>
      <div className="sd-toggle-text">
        <span className="sd-toggle-label">{label}</span>
        {hint ? (
          <span id={hintId} className="sd-toggle-hint">
            {hint}
          </span>
        ) : null}
      </div>
      <span className={`sd-switch${checked ? " is-on" : ""}${disabled ? " is-disabled" : ""}`}>
        <input
          id={inputId}
          type="checkbox"
          role="switch"
          checked={checked}
          disabled={disabled}
          aria-describedby={hint ? hintId : undefined}
          onChange={(e) => {
            if (!disabled) onChange(e.target.checked);
          }}
        />
        <span className="sd-switch-thumb" aria-hidden="true" />
      </span>
    </label>
  );
}

function validateIntDraft(raw: string, min: number, max: number): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return `请输入 ${min}–${max} 的整数，失焦后将恢复为 ${min}`;
  const num = Number(trimmed);
  if (!Number.isFinite(num)) return `请输入有效数字（${min}–${max}）`;
  const clamped = clampInt(num, min, max);
  if (!Number.isInteger(num) || num < min || num > max) {
    return `范围 ${min}–${max}，失焦后将自动修正为 ${clamped}`;
  }
  return null;
}

function roundRatio(value: number): number {
  return Math.round(value * 1000) / 1000;
}

function validateRatioDraft(raw: string, min: number, max: number, fallback: number): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return `请输入 ${min}–${max} 的数值，失焦后将恢复为 ${fallback}`;
  const num = Number(trimmed);
  if (!Number.isFinite(num)) return `请输入有效数字（${min}–${max}）`;
  if (num < min || num > max) {
    const clamped = roundRatio(clampNum(num, min, max, fallback));
    return `范围 ${min}–${max}，失焦后将自动修正为 ${clamped}`;
  }
  return null;
}

function formatPublishedDate(iso: string | null | undefined): string | null {
  if (!iso) return null;
  const parsed = Date.parse(iso);
  if (!Number.isFinite(parsed)) return null;
  const d = new Date(parsed);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

export function SettingsDrawer({
  open,
  settings,
  autoStart,
  info,
  configPath,
  onClose,
  onSave,
  onThemeChange,
  onAutoStartChange,
  onPickOutputDir,
  onCleanupStaging,
  onForgetProcessed,
  onOpenLogDir,
  onRevealPath,
  onUpdateAvailableChange,
  notify,
  pushLog,
}: SettingsDrawerProps) {
  const [jobsDraft, setJobsDraft] = useState(String(settings.jobs));
  const [depthDraft, setDepthDraft] = useState(String(settings.maxDepth));
  const [ratioDraft, setRatioDraft] = useState(String(settings.minFreeRatio));
  const [outputDraft, setOutputDraft] = useState(settings.outputRoot ?? "");
  const [advancedOpen, setAdvancedOpen] = useState(false);
  const [activeSection, setActiveSection] = useState<SectionKey>("appearance");

  const [licenseOpen, setLicenseOpen] = useState(false);
  const [licenseText, setLicenseText] = useState<string | null>(null);
  const [licenseLoading, setLicenseLoading] = useState(false);
  const [licenseError, setLicenseError] = useState<string | null>(null);
  const [diag, setDiag] = useState<Diagnostics | null>(null);
  const [diagRefreshing, setDiagRefreshing] = useState(false);
  const [diagFeedback, setDiagFeedback] = useState<InlineFeedback | null>(null);
  const [copiedDiag, setCopiedDiag] = useState(false);
  const [copiedPathKey, setCopiedPathKey] = useState<string | null>(null);
  const [maintBusy, setMaintBusy] = useState<null | "staging" | "processed" | "logdir">(null);
  const [resetConfirmOpen, setResetConfirmOpen] = useState(false);

  const [updateConfig, setUpdateConfig] = useState<UpdateConfig | null>(null);
  const [updateStatus, setUpdateStatus] = useState<UpdateStatus>("idle");
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [downloadedUpdate, setDownloadedUpdate] = useState<DownloadedUpdate | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [updateErrorPhase, setUpdateErrorPhase] = useState<"check" | "download" | "apply" | null>(null);
  const [applyNotice, setApplyNotice] = useState<string | null>(null);
  const [notesExpanded, setNotesExpanded] = useState(false);

  const [integ, setInteg] = useState<IntegrationStatus | null>(null);
  const [integBusy, setIntegBusy] = useState(false);
  const [integFeedback, setIntegFeedback] = useState<InlineFeedback | null>(null);

  const rootRef = useRef<HTMLDivElement | null>(null);
  const licenseBtnRef = useRef<HTMLButtonElement | null>(null);
  const licenseCloseBtnRef = useRef<HTMLButtonElement | null>(null);
  const licenseModalRef = useRef<HTMLDivElement | null>(null);

  const settingsRef = useRef<Settings>(settings);
  const onSaveRef = useRef(onSave);
  const pendingPatchRef = useRef<Partial<Settings>>({});
  const debounceRef = useRef<number | null>(null);
  const prevOpenRef = useRef(open);
  const mountedRef = useRef(true);
  const updateStatusRef = useRef<UpdateStatus>(updateStatus);
  const updateReqSeqRef = useRef(0);
  const metaReqSeqRef = useRef(0);
  const licenseReqSeqRef = useRef(0);
  const copyDiagTimerRef = useRef<number | null>(null);
  const copyPathTimerRef = useRef<number | null>(null);

  useEffect(() => {
    settingsRef.current = settings;
  }, [settings]);

  useEffect(() => {
    onSaveRef.current = onSave;
  }, [onSave]);

  useEffect(() => {
    updateStatusRef.current = updateStatus;
  }, [updateStatus]);

  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (debounceRef.current != null) {
        window.clearTimeout(debounceRef.current);
        debounceRef.current = null;
        const pending = pendingPatchRef.current;
        if (Object.keys(pending).length > 0) {
          pendingPatchRef.current = {};
          void onSaveRef.current({ ...settingsRef.current, ...pending }, true);
        }
      }
      if (copyDiagTimerRef.current != null) window.clearTimeout(copyDiagTimerRef.current);
      if (copyPathTimerRef.current != null) window.clearTimeout(copyPathTimerRef.current);
    };
  }, []);

  // Per-field sync avoids clobbering an in-progress draft when unrelated toggles change
  // or while the user is actively typing in that field.
  useEffect(() => {
    if (document.activeElement?.id !== "sd-jobs-input") {
      setJobsDraft(String(settings.jobs));
    }
  }, [settings.jobs]);

  useEffect(() => {
    if (document.activeElement?.id !== "sd-depth-input") {
      setDepthDraft(String(settings.maxDepth));
    }
  }, [settings.maxDepth]);

  useEffect(() => {
    if (document.activeElement?.id !== "sd-ratio-input") {
      setRatioDraft(String(settings.minFreeRatio));
    }
  }, [settings.minFreeRatio]);

  useEffect(() => {
    if (document.activeElement?.id !== "sd-output-root") {
      setOutputDraft(settings.outputRoot ?? "");
    }
  }, [settings.outputRoot]);

  const flushPending = useCallback(() => {
    if (debounceRef.current != null) {
      window.clearTimeout(debounceRef.current);
      debounceRef.current = null;
    }
    const pending = pendingPatchRef.current;
    if (Object.keys(pending).length === 0) return;
    pendingPatchRef.current = {};
    const merged: Settings = { ...settingsRef.current, ...pending };
    settingsRef.current = merged;
    void onSave(merged, true);
  }, [onSave]);

  const refreshDiagnostics = useCallback(async (showFeedback = false) => {
    setDiagRefreshing(true);
    try {
      const data = await invoke<Diagnostics>("diagnostics");
      if (!mountedRef.current) return;
      setDiag(data ?? null);
      if (showFeedback) {
        setDiagFeedback({ tone: "ok", text: "诊断信息已刷新" });
      }
    } catch (error) {
      if (!mountedRef.current) return;
      if (showFeedback) {
        setDiagFeedback({ tone: "bad", text: "刷新诊断信息失败：" + errText(error) });
      }
    } finally {
      if (mountedRef.current) setDiagRefreshing(false);
    }
  }, []);

  useEffect(() => {
    const wasOpen = prevOpenRef.current;
    prevOpenRef.current = open;
    if (wasOpen && !open) {
      flushPending();
      setJobsDraft(String(settingsRef.current.jobs));
      setDepthDraft(String(settingsRef.current.maxDepth));
      setRatioDraft(String(settingsRef.current.minFreeRatio));
      setOutputDraft(settingsRef.current.outputRoot ?? "");
      setResetConfirmOpen(false);
      return;
    }
    if (!open) return;

    const seq = ++metaReqSeqRef.current;
    setIntegFeedback(null);
    setDiagFeedback(null);
    void (async () => {
      try {
        const data = await invoke<Diagnostics>("diagnostics");
        if (mountedRef.current && metaReqSeqRef.current === seq) setDiag(data ?? null);
      } catch {
        /* fallback to AppInfo */
      }
      try {
        const cfg = await invoke<UpdateConfig>("update_config");
        if (mountedRef.current && metaReqSeqRef.current === seq) setUpdateConfig(cfg ?? null);
      } catch {
        /* ignore outside tauri */
      }
      try {
        const st = await invoke<IntegrationStatus>("integration_status");
        if (mountedRef.current && metaReqSeqRef.current === seq) setInteg(st ?? null);
      } catch {
        /* ignore outside tauri */
      }
    })();
  }, [open, flushPending]);

  useEffect(() => {
    let disposed = false;
    let unlistenFn: null | (() => void) = null;
    (async () => {
      try {
        const unlisten = await listen<UpdateProgressEvent>("anyzip://update-progress", (event) => {
          if (disposed || updateStatusRef.current !== "downloading") return;
          const payload = event.payload;
          setUpdateProgress({
            downloaded: Math.max(0, payload.downloaded ?? 0),
            total: payload.total ?? null,
            percent:
              payload.percent != null
                ? Math.min(100, Math.max(0, Math.round(payload.percent)))
                : null,
            routeLabel: payload.routeLabel ?? null,
          });
        });
        if (disposed) unlisten();
        else unlistenFn = unlisten;
      } catch {
        /* outside tauri preview */
      }
    })();
    return () => {
      disposed = true;
      if (unlistenFn) unlistenFn();
    };
  }, []);

  // Accessible Escape handling & focus management for the 7-Zip license modal.
  useEffect(() => {
    if (!licenseOpen) return;
    const prevTrigger = licenseBtnRef.current;
    const focusTimer = window.setTimeout(() => {
      licenseCloseBtnRef.current?.focus();
    }, 0);

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing) return;
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        setLicenseOpen(false);
        return;
      }
      if (event.key === "Tab" && licenseModalRef.current) {
        const focusables = licenseModalRef.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (event.shiftKey && document.activeElement === first) {
          event.preventDefault();
          last.focus();
        } else if (!event.shiftKey && document.activeElement === last) {
          event.preventDefault();
          first.focus();
        }
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener("keydown", onKeyDown, true);
      prevTrigger?.focus();
    };
  }, [licenseOpen]);

  // Lightweight scroll spy to keep sticky section chip highlighted.
  useEffect(() => {
    if (!open) return;
    const scroller = rootRef.current?.closest(".drawer-body");
    if (!scroller) return;

    const sectionOrder: SectionKey[] = integ
      ? ["appearance", "extract", "integration", "updates", "advanced"]
      : ["appearance", "extract", "updates", "advanced"];

    const updateActive = () => {
      const containerTop = scroller.getBoundingClientRect().top;
      let current: SectionKey = "appearance";
      for (const key of sectionOrder) {
        const el = rootRef.current?.querySelector<HTMLElement>(`[data-sd-section="${key}"]`);
        if (!el) continue;
        const top = el.getBoundingClientRect().top - containerTop;
        if (top <= 72) current = key;
      }
      setActiveSection(current);
    };

    updateActive();
    scroller.addEventListener("scroll", updateActive, { passive: true });
    return () => scroller.removeEventListener("scroll", updateActive);
  }, [open, integ]);

  function scrollToSection(key: SectionKey) {
    setActiveSection(key);
    if (key === "advanced") setAdvancedOpen(true);
    const el = rootRef.current?.querySelector<HTMLElement>(`[data-sd-section="${key}"]`);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "start" });
    }
  }

  function commitImmediate(patch: Partial<Settings>) {
    if (debounceRef.current != null) {
      window.clearTimeout(debounceRef.current);
      debounceRef.current = null;
    }
    const merged: Settings = { ...settingsRef.current, ...pendingPatchRef.current, ...patch };
    pendingPatchRef.current = {};
    settingsRef.current = merged;
    void onSave(merged, true);
  }

  function schedulePatch(patch: Partial<Settings>) {
    pendingPatchRef.current = { ...pendingPatchRef.current, ...patch };
    if (debounceRef.current != null) window.clearTimeout(debounceRef.current);
    debounceRef.current = window.setTimeout(() => {
      debounceRef.current = null;
      const pending = pendingPatchRef.current;
      if (Object.keys(pending).length === 0) return;
      pendingPatchRef.current = {};
      const merged: Settings = { ...settingsRef.current, ...pending };
      settingsRef.current = merged;
      void onSave(merged, true);
    }, 280);
  }

  async function pickOutputRoot() {
    const dir = await onPickOutputDir();
    if (dir) {
      setOutputDraft(dir);
      commitImmediate({ outputRoot: dir });
    }
  }

  function commitOutputText() {
    const trimmed = outputDraft.trim();
    const nextVal = trimmed.length > 0 ? trimmed : null;
    setOutputDraft(nextVal ?? "");
    if (nextVal !== settingsRef.current.outputRoot || "outputRoot" in pendingPatchRef.current) {
      commitImmediate({ outputRoot: nextVal });
    }
  }

  function commitJobs(blur = false) {
    const num = clampInt(Number(jobsDraft), 1, 8);
    if (blur) setJobsDraft(String(num));
    if (num !== settingsRef.current.jobs || "jobs" in pendingPatchRef.current) {
      if (blur) commitImmediate({ jobs: num });
      else schedulePatch({ jobs: num });
    }
  }

  function commitMaxDepth(blur = false) {
    const num = clampInt(Number(depthDraft), 1, 8);
    if (blur) setDepthDraft(String(num));
    if (num !== settingsRef.current.maxDepth || "maxDepth" in pendingPatchRef.current) {
      if (blur) commitImmediate({ maxDepth: num });
      else schedulePatch({ maxDepth: num });
    }
  }

  function commitMinFreeRatio(blur = false) {
    const num = roundRatio(clampNum(Number(ratioDraft), 1, 3, 1.1));
    if (blur) setRatioDraft(String(num));
    if (num !== settingsRef.current.minFreeRatio || "minFreeRatio" in pendingPatchRef.current) {
      if (blur) commitImmediate({ minFreeRatio: num });
      else schedulePatch({ minFreeRatio: num });
    }
  }

  async function openLicense() {
    setLicenseOpen(true);
    if (licenseText !== null && !licenseError) return;
    const seq = ++licenseReqSeqRef.current;
    setLicenseLoading(true);
    setLicenseError(null);
    try {
      const text = await invoke<string>("seven_zip_license");
      if (!mountedRef.current || licenseReqSeqRef.current !== seq) return;
      setLicenseText(typeof text === "string" ? text : String(text));
    } catch (error) {
      if (!mountedRef.current || licenseReqSeqRef.current !== seq) return;
      const message = "读取 7-Zip 许可证失败: " + errText(error);
      setLicenseError(message);
      notify(message);
      pushLog(message);
    } finally {
      if (mountedRef.current && licenseReqSeqRef.current === seq) {
        setLicenseLoading(false);
      }
    }
  }

  async function copyPathValue(key: string, value: string) {
    try {
      await navigator.clipboard.writeText(value);
      if (!mountedRef.current) return;
      setCopiedPathKey(key);
      if (copyPathTimerRef.current != null) window.clearTimeout(copyPathTimerRef.current);
      copyPathTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopiedPathKey(null);
      }, 1500);
      notify("路径已复制到剪贴板");
    } catch (error) {
      notify("复制路径失败: " + errText(error));
    }
  }

  async function copyDiagnostics() {
    let payload: Diagnostics | null = diag;
    try {
      payload = await invoke<Diagnostics>("diagnostics");
      if (mountedRef.current) setDiag(payload);
    } catch {
      payload = payload ?? {
        version: info?.version,
        configDir: info?.configDir,
        settingsPath: info?.settingsPath,
        sevenZip: info?.sevenZip ?? null,
        sevenZipVersion: info?.sevenZipVersion ?? null,
        logPath: info?.logPath ?? null,
        logDir: info?.logDir ?? null,
        stagingPrefix: info?.stagingPrefix,
        settingsJson: JSON.stringify(settingsRef.current, null, 2),
      };
    }
    try {
      await navigator.clipboard.writeText(JSON.stringify(payload ?? {}, null, 2));
      if (!mountedRef.current) return;
      setCopiedDiag(true);
      if (copyDiagTimerRef.current != null) window.clearTimeout(copyDiagTimerRef.current);
      copyDiagTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopiedDiag(false);
      }, 1800);
      setDiagFeedback({ tone: "ok", text: "诊断信息 JSON 已复制到剪贴板" });
      notify("诊断信息已复制到剪贴板");
    } catch (error) {
      const msg = "复制诊断信息失败: " + errText(error);
      if (mountedRef.current) setDiagFeedback({ tone: "bad", text: msg });
      notify(msg);
    }
  }

  async function handleCleanupStaging() {
    if (maintBusy) return;
    setMaintBusy("staging");
    setDiagFeedback(null);
    try {
      await onCleanupStaging(settingsRef.current.outputRoot ?? null);
      if (mountedRef.current) {
        setDiagFeedback({ tone: "ok", text: "临时残留清理操作已完成" });
      }
    } catch (error) {
      if (mountedRef.current) {
        setDiagFeedback({ tone: "bad", text: "清理临时残留失败：" + errText(error) });
      }
    } finally {
      if (mountedRef.current) setMaintBusy(null);
    }
  }

  async function handleForgetProcessed() {
    if (maintBusy) return;
    setMaintBusy("processed");
    setDiagFeedback(null);
    try {
      await onForgetProcessed();
      await refreshDiagnostics(false);
      if (mountedRef.current) {
        setDiagFeedback({ tone: "info", text: "处理记录状态已同步" });
      }
    } catch (error) {
      if (mountedRef.current) {
        setDiagFeedback({ tone: "bad", text: "清除处理记录失败：" + errText(error) });
      }
    } finally {
      if (mountedRef.current) setMaintBusy(null);
    }
  }

  async function handleOpenLogDir() {
    if (maintBusy) return;
    setMaintBusy("logdir");
    try {
      await onOpenLogDir();
    } catch (error) {
      if (mountedRef.current) {
        setDiagFeedback({ tone: "bad", text: "打开日志目录失败：" + errText(error) });
      }
    } finally {
      if (mountedRef.current) setMaintBusy(null);
    }
  }

  function handleResetDefaults() {
    const next: Settings = {
      ...DEFAULT_SETTINGS,
      theme: settingsRef.current.theme,
    };
    setJobsDraft(String(next.jobs));
    setDepthDraft(String(next.maxDepth));
    setRatioDraft(String(next.minFreeRatio));
    setOutputDraft(next.outputRoot ?? "");
    pendingPatchRef.current = {};
    if (debounceRef.current != null) {
      window.clearTimeout(debounceRef.current);
      debounceRef.current = null;
    }
    settingsRef.current = next;
    void onSave(next, true);
    setResetConfirmOpen(false);
    setDiagFeedback({ tone: "ok", text: "已恢复默认解压与弹窗参数（保留当前主题与密码库）" });
    notify("已恢复默认设置");
    pushLog("设置：已恢复默认解压与弹窗参数");
  }

  async function handleCheckUpdate() {
    const seq = ++updateReqSeqRef.current;
    updateStatusRef.current = "checking";
    setUpdateStatus("checking");
    setUpdateError(null);
    setUpdateErrorPhase(null);
    setApplyNotice(null);
    setDownloadedUpdate(null);
    setUpdateProgress(null);
    try {
      const res = await invoke<UpdateCheckResult>("check_for_update");
      if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
      setUpdateInfo(res);
      setNotesExpanded(false);
      onUpdateAvailableChange(res.hasUpdate);
      const nextStatus: UpdateStatus = res.hasUpdate ? "available" : "up-to-date";
      updateStatusRef.current = nextStatus;
      setUpdateStatus(nextStatus);
      pushLog(
        `检查更新：当前 v${res.currentVersion}，最新 v${res.latestVersion}（${
          res.routeLabel ? `${res.source} · ${res.routeLabel}` : res.source
        }）`,
      );
      if (!res.hasUpdate) {
        notify(`已是最新版本 v${res.currentVersion}`);
      }
    } catch (error) {
      if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
      const msg = errText(error);
      updateStatusRef.current = "error";
      setUpdateStatus("error");
      setUpdateError(msg);
      setUpdateErrorPhase("check");
      pushLog("检查更新失败: " + msg);
    }
  }

  async function applyDownloadedPackage(pkg: DownloadedUpdate, seq: number) {
    updateStatusRef.current = "applying";
    setUpdateStatus("applying");
    setUpdateError(null);
    setUpdateErrorPhase(null);
    setApplyNotice(null);
    try {
      const res = await invoke<ApplyUpdateResult>("apply_update", {
        packagePath: pkg.path,
      });
      if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
      notify(res.message);
      if (res.mode === "manual_reveal") {
        setApplyNotice(res.message);
        updateStatusRef.current = "downloaded";
        setUpdateStatus("downloaded");
      }
    } catch (error) {
      if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
      const msg = errText(error);
      updateStatusRef.current = "error";
      setUpdateStatus("error");
      setUpdateError(msg);
      setUpdateErrorPhase("apply");
      notify("应用更新失败: " + msg);
    }
  }

  async function handleDownloadUpdate() {
    if (!updateInfo?.assetUrl || !updateInfo.assetName) return;
    const seq = ++updateReqSeqRef.current;
    updateStatusRef.current = "downloading";
    setUpdateStatus("downloading");
    setUpdateError(null);
    setUpdateErrorPhase(null);
    setApplyNotice(null);
    setUpdateProgress({
      downloaded: 0,
      total: updateInfo.assetSize,
      percent: 0,
      routeLabel: null,
    });
    try {
      const res = await invoke<DownloadedUpdate>("download_update", {
        url: updateInfo.assetUrl,
        assetName: updateInfo.assetName,
        expectedSha256: updateInfo.assetSha256,
      });
      if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
      setDownloadedUpdate(res);
      updateStatusRef.current = "downloaded";
      setUpdateStatus("downloaded");
      pushLog(
        `下载更新完成：${res.assetName}（${humanBytes(res.size)}${
          res.routeLabel ? `，线路：${res.routeLabel}` : ""
        }）`,
      );
      notify(`更新包下载完成 (${humanBytes(res.size)})`);
    } catch (error) {
      if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
      const msg = errText(error);
      updateStatusRef.current = "error";
      setUpdateStatus("error");
      setUpdateError(msg);
      setUpdateErrorPhase("download");
      pushLog("下载更新失败: " + msg);
      notify("下载更新失败: " + msg);
    }
  }

  async function handleInstallUpdate() {
    if (!updateInfo?.assetUrl || !updateInfo.assetName) return;
    const seq = ++updateReqSeqRef.current;
    updateStatusRef.current = "downloading";
    setUpdateStatus("downloading");
    setUpdateError(null);
    setUpdateErrorPhase(null);
    setApplyNotice(null);
    setUpdateProgress({
      downloaded: 0,
      total: updateInfo.assetSize,
      percent: 0,
      routeLabel: null,
    });
    let downloaded: DownloadedUpdate;
    try {
      downloaded = await invoke<DownloadedUpdate>("download_update", {
        url: updateInfo.assetUrl,
        assetName: updateInfo.assetName,
        expectedSha256: updateInfo.assetSha256,
      });
    } catch (error) {
      if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
      const msg = errText(error);
      updateStatusRef.current = "error";
      setUpdateStatus("error");
      setUpdateError(msg);
      setUpdateErrorPhase("download");
      pushLog("下载更新失败: " + msg);
      notify("下载更新失败: " + msg);
      return;
    }
    if (!mountedRef.current || updateReqSeqRef.current !== seq) return;
    setDownloadedUpdate(downloaded);
    pushLog(
      `下载更新完成：${downloaded.assetName}（${humanBytes(downloaded.size)}${
        downloaded.routeLabel ? `，线路：${downloaded.routeLabel}` : ""
      }）`,
    );
    if (canAutoApply) {
      await applyDownloadedPackage(downloaded, seq);
    } else {
      updateStatusRef.current = "downloaded";
      setUpdateStatus("downloaded");
      notify(`更新包下载完成 (${humanBytes(downloaded.size)})`);
    }
  }

  async function handleApplyUpdate() {
    if (!downloadedUpdate) return;
    const seq = ++updateReqSeqRef.current;
    await applyDownloadedPackage(downloadedUpdate, seq);
  }

  async function handleOpenReleasePage() {
    const url = updateInfo?.releaseUrl || updateConfig?.releasesUrl;
    if (!url) return;
    try {
      await invoke("open_release_page", { url });
    } catch (error) {
      const msg = "打开发布页失败: " + errText(error);
      notify(msg);
      pushLog(msg);
    }
  }

  async function handleToggleContextMenu(enable: boolean) {
    if (integBusy) return;
    setIntegBusy(true);
    setIntegFeedback(null);
    try {
      const next = await invoke<IntegrationStatus>("set_context_menu", { enable });
      if (!mountedRef.current) return;
      setInteg(next);
      const msg = enable ? "已注册右键菜单" : "已移除右键菜单";
      setIntegFeedback({ tone: "ok", text: msg });
      notify(msg);
      pushLog("系统集成：" + (enable ? "已开启右键菜单" : "已关闭右键菜单"));
    } catch (error) {
      const msg = "更新右键菜单失败: " + errText(error);
      if (mountedRef.current) setIntegFeedback({ tone: "bad", text: msg });
      notify(msg);
      pushLog(msg);
    } finally {
      if (mountedRef.current) setIntegBusy(false);
    }
  }

  async function handleToggleFileAssoc(enable: boolean) {
    if (integBusy) return;
    setIntegBusy(true);
    setIntegFeedback(null);
    try {
      const next = await invoke<IntegrationStatus>("set_file_associations", { enable });
      if (!mountedRef.current) return;
      setInteg(next);
      const msg = enable ? "已关联常见压缩包格式" : "已取消压缩包文件关联";
      setIntegFeedback({ tone: "ok", text: msg });
      notify(msg);
      pushLog("系统集成：" + (enable ? "已关联压缩格式" : "已取消文件关联"));
    } catch (error) {
      const msg = "更新文件关联失败: " + errText(error);
      if (mountedRef.current) setIntegFeedback({ tone: "bad", text: msg });
      notify(msg);
      pushLog(msg);
    } finally {
      if (mountedRef.current) setIntegBusy(false);
    }
  }

  async function handleRefreshInteg() {
    if (integBusy) return;
    setIntegBusy(true);
    setIntegFeedback(null);
    try {
      const next = await invoke<IntegrationStatus>("refresh_integrations");
      if (!mountedRef.current) return;
      setInteg(next);
      setIntegFeedback({ tone: "ok", text: "已刷新当前应用路径的系统集成注册" });
      notify("已刷新系统集成路径");
      pushLog("系统集成：已重新注册当前路径");
    } catch (error) {
      const msg = "刷新系统集成失败: " + errText(error);
      if (mountedRef.current) setIntegFeedback({ tone: "bad", text: msg });
      notify(msg);
    } finally {
      if (mountedRef.current) setIntegBusy(false);
    }
  }

  async function handleEnableAllWinInteg() {
    if (integBusy) return;
    setIntegBusy(true);
    setIntegFeedback(null);
    try {
      const afterMenu = await invoke<IntegrationStatus>("set_context_menu", { enable: true });
      if (mountedRef.current) setInteg(afterMenu);
      const next = await invoke<IntegrationStatus>("set_file_associations", { enable: true });
      if (!mountedRef.current) return;
      setInteg(next);
      setIntegFeedback({ tone: "ok", text: "已启用右键菜单与压缩包文件关联" });
      notify("已启用右键菜单与压缩包文件关联");
      pushLog("系统集成：已一键启用右键菜单与文件关联");
    } catch (error) {
      const msg = "启用系统集成失败: " + errText(error);
      if (mountedRef.current) setIntegFeedback({ tone: "bad", text: msg });
      notify(msg);
      // Re-sync actual registry state if the first step succeeded and second failed.
      try {
        const refreshed = await invoke<IntegrationStatus>("integration_status");
        if (mountedRef.current) setInteg(refreshed);
      } catch {
        /* ignore */
      }
    } finally {
      if (mountedRef.current) setIntegBusy(false);
    }
  }

  async function handleOpenDefaultApps() {
    try {
      await invoke("open_default_apps_settings");
    } catch (error) {
      const msg = "打开系统设置失败: " + errText(error);
      if (mountedRef.current) setIntegFeedback({ tone: "bad", text: msg });
      notify(msg);
    }
  }

  const jobsError = validateIntDraft(jobsDraft, 1, 8);
  const depthError = settings.nested ? validateIntDraft(depthDraft, 1, 8) : null;
  const ratioError = validateRatioDraft(ratioDraft, 1, 3, 1.1);

  const currentVer = info?.version ?? updateConfig?.currentVersion ?? __APP_VERSION__;
  const busyUpdating =
    updateStatus === "checking" || updateStatus === "downloading" || updateStatus === "applying";
  const isMacUpdate = Boolean(
    updateConfig?.platform.startsWith("darwin-") || diag?.os === "macos" || integ?.platform === "macos",
  );
  const canAutoApply = updateConfig?.canAutoApply ?? !isMacUpdate;
  const publishedDate = formatPublishedDate(updateInfo?.publishedAt);

  const integMeta = integ
    ? integ.platform === "windows"
      ? `已启用 ${(integ.contextMenuEnabled ? 1 : 0) + (integ.fileAssocEnabled ? 1 : 0)}/2`
      : integ.platform === "macos"
        ? integ.contextMenuEnabled
          ? "快速操作已启用"
          : "随包注册"
        : "受限平台"
    : null;

  const updateErrorLabel =
    updateErrorPhase === "download"
      ? "下载失败："
      : updateErrorPhase === "apply"
        ? "应用更新失败："
        : "检查更新失败：";

  const configDirVal = diag?.configDir ?? info?.configDir ?? "";
  const configFileVal = configPath || info?.configPath || "";
  const settingsFileVal = diag?.settingsPath ?? info?.settingsPath ?? "";
  const logFileVal = diag?.logPath ?? info?.logPath ?? "";

  const navItems: { key: SectionKey; label: string }[] = [
    { key: "appearance", label: "外观" },
    { key: "extract", label: "解压" },
    ...(integ ? [{ key: "integration" as SectionKey, label: "集成" }] : []),
    { key: "updates", label: "更新" },
    { key: "advanced", label: "高级" },
  ];

  return (
    <>
      <Drawer
        open={open}
        title="设置"
        subtitle="所有调整即时生效并自动保存"
        width={460}
        closeOnEscape={!licenseOpen}
        onClose={onClose}
      >
        <div className="sd-root" ref={rootRef}>
          {/* 顶部吸顶快捷导航 */}
          <nav className="sd-nav" aria-label="设置分区">
            {navItems.map((item) => (
              <button
                key={item.key}
                type="button"
                className={`sd-nav-btn${activeSection === item.key ? " is-active" : ""}`}
                aria-current={activeSection === item.key ? "location" : undefined}
                onClick={() => scrollToSection(item.key)}
              >
                <span>{item.label}</span>
                {item.key === "updates" && updateInfo?.hasUpdate ? (
                  <span className="sd-nav-dot" aria-label="有可用更新" />
                ) : null}
              </button>
            ))}
          </nav>

          {/* 外观与交互 */}
          <section className="sd-group" data-sd-section="appearance">
            <div className="sd-group-head">
              <h3 className="sd-group-title">外观与交互</h3>
            </div>
            <div className="sd-card">
              <div className="sd-row">
                <div className="sd-row-text">
                  <div className="sd-label">界面主题</div>
                  <div className="sd-hint">跟随系统或固定浅色 / 深色</div>
                </div>
                <div className="sd-segmented" role="group" aria-label="界面主题">
                  {(
                    [
                      { mode: "system", label: "跟随", Icon: MonitorIcon },
                      { mode: "light", label: "浅色", Icon: SunIcon },
                      { mode: "dark", label: "深色", Icon: MoonIcon },
                    ] as { mode: ThemeMode; label: string; Icon: typeof SunIcon }[]
                  ).map(({ mode, label, Icon }) => {
                    const active = settings.theme === mode;
                    return (
                      <button
                        key={mode}
                        type="button"
                        className={`sd-seg-btn${active ? " is-active" : ""}`}
                        aria-pressed={active}
                        onClick={() => void onThemeChange(mode)}
                      >
                        <Icon size={13} />
                        <span>{label}</span>
                      </button>
                    );
                  })}
                </div>
              </div>
              <div className="sd-divider" />
              <ToggleRow
                label="拖入文件后自动开始"
                hint="拖入或选择压缩包后立即执行解压"
                checked={autoStart}
                onChange={onAutoStartChange}
              />
            </div>
          </section>

          {/* 输出与解压 */}
          <section className="sd-group" data-sd-section="extract">
            <div className="sd-group-head">
              <h3 className="sd-group-title">输出与解压</h3>
              <span className="sd-group-meta">
                {settings.concurrencyMode === "auto" ? "自动并发" : `固定 ${settings.jobs} 线程`}
              </span>
            </div>
            <div className="sd-card">
              <div className="sd-field">
                <label className="sd-label" htmlFor="sd-output-root">
                  默认输出目录
                </label>
                <div className="sd-field-inline">
                  <input
                    id="sd-output-root"
                    type="text"
                    className="sd-input"
                    value={outputDraft}
                    placeholder="留空 = 解压到原压缩包所在目录"
                    onChange={(e) => {
                      const val = e.target.value;
                      setOutputDraft(val);
                      const trimmed = val.trim();
                      schedulePatch({ outputRoot: trimmed.length > 0 ? trimmed : null });
                    }}
                    onBlur={commitOutputText}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.currentTarget.blur();
                      }
                    }}
                  />
                  <div className="sd-field-inline-btns">
                    <button type="button" className="btn-soft sm" onClick={() => void pickOutputRoot()}>
                      浏览…
                    </button>
                    {outputDraft ? (
                      <button
                        type="button"
                        className="btn-ghost sm"
                        aria-label="清除默认输出目录"
                        onClick={() => {
                          setOutputDraft("");
                          commitImmediate({ outputRoot: null });
                        }}
                      >
                        清除
                      </button>
                    ) : null}
                  </div>
                </div>
              </div>

              <div className="sd-grid2">
                <div className="sd-field">
                  <label className="sd-label" htmlFor="sd-layout-select">
                    目录结构
                  </label>
                  <select
                    id="sd-layout-select"
                    className="sd-select"
                    value={settings.layout}
                    onChange={(e) => commitImmediate({ layout: e.target.value as LayoutMode })}
                  >
                    <option value="smart">智能展开 (smart)</option>
                    <option value="folder">总是新建文件夹 (folder)</option>
                    <option value="direct">直接解到根目录 (direct)</option>
                  </select>
                </div>

                <div className="sd-field">
                  <label className="sd-label" htmlFor="sd-conflict-select">
                    文件冲突
                  </label>
                  <select
                    id="sd-conflict-select"
                    className="sd-select"
                    value={settings.conflict}
                    onChange={(e) => commitImmediate({ conflict: e.target.value as ConflictMode })}
                  >
                    <option value="rename">自动重命名 (rename)</option>
                    <option value="skip">跳过已存在 (skip)</option>
                    <option value="overwrite">直接覆盖 (overwrite)</option>
                    <option value="overwrite_older">仅覆盖较旧 (overwrite_older)</option>
                    <option value="keep_larger">保留较大文件 (keep_larger)</option>
                    <option value="ask">逐项询问 (ask)</option>
                  </select>
                </div>
              </div>

              <div className="sd-control-row">
                <div className="sd-control-main">
                  <label className="sd-label" htmlFor="sd-jobs-input">
                    {settings.concurrencyMode === "auto" ? "并发调度（上限参考）" : "并发任务数（1–8）"}
                  </label>
                  <div className="sd-control-right">
                    <div className="sd-segmented compact" role="group" aria-label="并发模式">
                      <button
                        type="button"
                        className={`sd-seg-btn${settings.concurrencyMode === "manual" ? " is-active" : ""}`}
                        aria-pressed={settings.concurrencyMode === "manual"}
                        onClick={() => commitImmediate({ concurrencyMode: "manual" })}
                      >
                        固定
                      </button>
                      <button
                        type="button"
                        className={`sd-seg-btn${settings.concurrencyMode === "auto" ? " is-active" : ""}`}
                        aria-pressed={settings.concurrencyMode === "auto"}
                        onClick={() => commitImmediate({ concurrencyMode: "auto" })}
                      >
                        自动
                      </button>
                    </div>
                    <input
                      id="sd-jobs-input"
                      type="number"
                      className={`sd-input sd-input-num${jobsError ? " is-invalid" : ""}`}
                      min={1}
                      max={8}
                      step={1}
                      value={jobsDraft}
                      aria-invalid={Boolean(jobsError)}
                      aria-describedby={jobsError ? "sd-jobs-err" : settings.concurrencyMode === "auto" ? "sd-jobs-hint" : undefined}
                      onChange={(e) => {
                        const raw = e.target.value;
                        setJobsDraft(raw);
                        const trimmed = raw.trim();
                        if (trimmed !== "") {
                          const v = Number(trimmed);
                          if (Number.isInteger(v) && v >= 1 && v <= 8) {
                            schedulePatch({ jobs: v });
                          }
                        }
                      }}
                      onBlur={() => commitJobs(true)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.currentTarget.blur();
                        }
                      }}
                    />
                  </div>
                </div>
                {settings.concurrencyMode === "auto" ? (
                  <span id="sd-jobs-hint" className="sd-hint">
                    自动识别 SSD/HDD 与吞吐动态调优；无法判断存储介质时回退此数值
                  </span>
                ) : null}
                {jobsError ? (
                  <span id="sd-jobs-err" className="sd-field-error" role="alert">
                    {jobsError}
                  </span>
                ) : null}
              </div>

              <div className="sd-divider" />

              <div className="sd-toggle-list">
                <ToggleRow
                  label="级联解压内层压缩包"
                  hint="自动递归展开嵌套在压缩包内部的归档文件"
                  checked={settings.nested}
                  onChange={(v) => commitImmediate({ nested: v })}
                />
                <div className={`sd-subpanel${settings.nested ? "" : " is-disabled"}`}>
                  <div className="sd-subrow-inline">
                    <label className="sd-label" htmlFor="sd-depth-input">
                      最大嵌套层数（1–8）
                    </label>
                    <input
                      id="sd-depth-input"
                      type="number"
                      className={`sd-input sd-input-num${depthError ? " is-invalid" : ""}`}
                      min={1}
                      max={8}
                      step={1}
                      disabled={!settings.nested}
                      value={depthDraft}
                      aria-invalid={Boolean(depthError)}
                      aria-describedby={depthError ? "sd-depth-err" : !settings.nested ? "sd-depth-hint" : undefined}
                      onChange={(e) => {
                        const raw = e.target.value;
                        setDepthDraft(raw);
                        const trimmed = raw.trim();
                        if (trimmed !== "") {
                          const v = Number(trimmed);
                          if (Number.isInteger(v) && v >= 1 && v <= 8) {
                            schedulePatch({ maxDepth: v });
                          }
                        }
                      }}
                      onBlur={() => commitMaxDepth(true)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.currentTarget.blur();
                        }
                      }}
                    />
                  </div>
                  {!settings.nested ? (
                    <span id="sd-depth-hint" className="sd-hint">
                      需先开启「级联解压内层压缩包」才会生效
                    </span>
                  ) : depthError ? (
                    <span id="sd-depth-err" className="sd-field-error" role="alert">
                      {depthError}
                    </span>
                  ) : null}
                </div>

                <ToggleRow
                  label="递归展开文件夹"
                  hint="拖入或选择文件夹时扫描其全部子目录"
                  checked={settings.recursive}
                  onChange={(v) => commitImmediate({ recursive: v })}
                />
                <ToggleRow
                  label="清理系统垃圾条目"
                  hint="自动移除 __MACOSX、.DS_Store、._*、Thumbs.db 等"
                  checked={settings.stripJunk}
                  onChange={(v) => commitImmediate({ stripJunk: v })}
                />
                <ToggleRow
                  label="跳过已成功处理的文件"
                  hint="按本地记录指纹跳过历史已解压文件"
                  checked={settings.skipProcessed}
                  onChange={(v) => commitImmediate({ skipProcessed: v })}
                />
                <ToggleRow
                  label="最后尝试空密码"
                  hint="候选密码均未命中时尝试空密码"
                  checked={settings.tryEmptyPassword}
                  onChange={(v) => commitImmediate({ tryEmptyPassword: v })}
                />
              </div>
            </div>
          </section>

          {/* 系统集成 */}
          {integ ? (
            <section className="sd-group" data-sd-section="integration">
              <div className="sd-group-head">
                <h3 className="sd-group-title">系统集成</h3>
                {integMeta ? <span className="sd-group-meta">{integMeta}</span> : null}
              </div>
              <div className="sd-card">
                {integ.platform === "windows" ? (
                  <>
                    <div className="sd-toggle-list">
                      <ToggleRow
                        label="资源管理器右键菜单"
                        hint="添加「Anyzip 解压」子菜单（Win11 在「显示更多选项」中）；支持单实例追加队列"
                        checked={integ.contextMenuEnabled}
                        disabled={integBusy}
                        onChange={(v) => void handleToggleContextMenu(v)}
                      />
                      <ToggleRow
                        label="压缩包文件关联"
                        hint={`注册为 zip / 7z / rar / tar.* / enc / 001 / z01 / r00 等 ${integ.extensions.length} 种格式打开方式`}
                        checked={integ.fileAssocEnabled}
                        disabled={integBusy}
                        onChange={(v) => void handleToggleFileAssoc(v)}
                      />
                    </div>

                    {integ.needsPathRefresh ? (
                      <div className="sd-banner warn" role="status">
                        <span className="sd-banner-text">
                          <AlertTriangleIcon size={14} />
                          <span>当前运行路径与已注册路径不一致，建议刷新注册</span>
                        </span>
                        <button
                          type="button"
                          className="link-btn"
                          disabled={integBusy}
                          onClick={() => void handleRefreshInteg()}
                        >
                          重新注册
                        </button>
                      </div>
                    ) : null}

                    <div className="sd-divider" />
                    <div className="sd-toggle-list">
                      <ToggleRow
                        label="双击压缩包自动智能解压"
                        hint="双击关联压缩包时弹出独立进度条小窗口立即解压；关闭后仅加入主窗口队列"
                        checked={settings.doubleClickAutoExtract}
                        onChange={(v) => commitImmediate({ doubleClickAutoExtract: v })}
                      />
                      {settings.doubleClickAutoExtract ? (
                        <div className="sd-subpanel">
                          <ToggleRow
                            label="弹窗解压后打开文件夹"
                            checked={settings.quickOpenFolder}
                            onChange={(v) => commitImmediate({ quickOpenFolder: v })}
                          />
                          <ToggleRow
                            label="弹窗解压后移至回收站"
                            hint="仅在完全解压成功后安全移入回收站（含分卷全部卷）"
                            checked={settings.quickDeleteArchive}
                            onChange={(v) => commitImmediate({ quickDeleteArchive: v })}
                          />
                          <ToggleRow
                            label="弹窗完成后自动关闭"
                            checked={settings.quickCloseOnDone}
                            onChange={(v) => commitImmediate({ quickCloseOnDone: v })}
                          />
                        </div>
                      ) : null}
                    </div>

                    <div className="sd-btn-row">
                      {!integ.contextMenuEnabled || !integ.fileAssocEnabled ? (
                        <button
                          type="button"
                          className="btn-soft sm"
                          disabled={integBusy}
                          onClick={() => void handleEnableAllWinInteg()}
                        >
                          {integBusy ? "正在更新…" : "一键全部启用"}
                        </button>
                      ) : null}
                      <button
                        type="button"
                        className="btn-soft sm"
                        disabled={integBusy}
                        onClick={() => void handleOpenDefaultApps()}
                      >
                        打开默认应用设置
                      </button>
                    </div>
                  </>
                ) : integ.platform === "macos" ? (
                  <>
                    <div className="sd-row">
                      <div className="sd-row-text">
                        <div className="sd-label">打开方式与文件关联</div>
                        <div className="sd-hint">
                          已随 Anyzip.app 的 Info.plist 自动声明常见压缩包；在访达「显示简介 → 打开方式 → 全部更改」可设为默认
                        </div>
                      </div>
                      <span className="sd-badge ok">随包注册</span>
                    </div>
                    <div className="sd-divider" />
                    <div className="sd-toggle-list">
                      <ToggleRow
                        label="访达右键「快速操作」"
                        hint="在 ~/Library/Services/ 安装「用 Anyzip 解压」，右键文件或文件夹即可直接解压"
                        checked={integ.contextMenuEnabled}
                        disabled={integBusy}
                        onChange={(v) => void handleToggleContextMenu(v)}
                      />
                    </div>
                    {integ.needsPathRefresh ? (
                      <div className="sd-banner warn" role="status">
                        <span className="sd-banner-text">
                          <AlertTriangleIcon size={14} />
                          <span>快速操作指向的应用路径已变更，建议更新路径</span>
                        </span>
                        <button
                          type="button"
                          className="link-btn"
                          disabled={integBusy}
                          onClick={() => void handleRefreshInteg()}
                        >
                          更新路径
                        </button>
                      </div>
                    ) : null}
                    <div className="sd-divider" />
                    <div className="sd-toggle-list">
                      <ToggleRow
                        label="双击压缩包自动智能解压"
                        hint="双击关联压缩包时弹出独立进度条小窗口立即解压；关闭后仅加入主窗口队列"
                        checked={settings.doubleClickAutoExtract}
                        onChange={(v) => commitImmediate({ doubleClickAutoExtract: v })}
                      />
                      {settings.doubleClickAutoExtract ? (
                        <div className="sd-subpanel">
                          <ToggleRow
                            label="弹窗解压后打开文件夹"
                            checked={settings.quickOpenFolder}
                            onChange={(v) => commitImmediate({ quickOpenFolder: v })}
                          />
                          <ToggleRow
                            label="弹窗解压后移至废纸篓"
                            hint="仅在完全解压成功后移入废纸篓（含分卷全部卷）"
                            checked={settings.quickDeleteArchive}
                            onChange={(v) => commitImmediate({ quickDeleteArchive: v })}
                          />
                          <ToggleRow
                            label="弹窗完成后自动关闭"
                            checked={settings.quickCloseOnDone}
                            onChange={(v) => commitImmediate({ quickCloseOnDone: v })}
                          />
                        </div>
                      ) : null}
                    </div>
                  </>
                ) : (
                  <div className="sd-hint">
                    当前平台暂不支持自动写入资源管理器右键菜单，可通过命令行传参或系统「打开方式」拉起。
                  </div>
                )}

                {integFeedback ? (
                  <div className={`sd-feedback ${integFeedback.tone}`} role="status" aria-live="polite">
                    <span className="sd-feedback-text">
                      {integFeedback.tone === "ok" ? (
                        <CheckCircleIcon size={13} />
                      ) : (
                        <AlertCircleIcon size={13} />
                      )}
                      <span>{integFeedback.text}</span>
                    </span>
                  </div>
                ) : null}
              </div>
            </section>
          ) : null}

          {/* 软件更新 */}
          <section className="sd-group" data-sd-section="updates">
            <div className="sd-group-head">
              <h3 className="sd-group-title">软件更新</h3>
            </div>
            <div className="sd-card">
              <div className="sd-row">
                <div className="sd-row-text">
                  <div className="sd-label">
                    当前版本 <span className="mono">v{currentVer}</span>
                  </div>
                  <div className="sd-hint">
                    <div>来源：{updateConfig?.repo ?? "carrotluo5/anyzip"}</div>
                    <div>
                      <span className="sd-nowrap">默认优先加速镜像</span>，
                      <span className="sd-nowrap">GitHub 兜底</span>
                    </div>
                  </div>
                </div>
                <button
                  type="button"
                  className="btn-soft sm"
                  disabled={busyUpdating}
                  onClick={() => void handleCheckUpdate()}
                >
                  <RefreshIcon size={13} className={updateStatus === "checking" ? "spin" : ""} />
                  <span>{updateStatus === "checking" ? "检查中…" : "检查更新"}</span>
                </button>
              </div>

              <div className="sd-divider" />
              <div className="sd-field">
                <label className="sd-label" htmlFor="sd-update-mirror-select">
                  更新线路
                </label>
                <select
                  id="sd-update-mirror-select"
                  className="sd-select"
                  value={settings.updateMirror}
                  disabled={busyUpdating || Boolean(updateConfig?.envMirrorOverride)}
                  onChange={(e) => commitImmediate({ updateMirror: e.target.value })}
                >
                  <option value="auto">加速镜像优先（自动切换，GitHub 兜底）</option>
                  {(updateConfig?.mirrors ?? []).map((mirror) => (
                    <option key={mirror.id} value={mirror.id}>
                      {mirror.label}（失败自动兜底）
                    </option>
                  ))}
                  <option value="direct">仅 GitHub 直连</option>
                </select>
                {updateConfig?.envMirrorOverride ? (
                  <div className="sd-hint">
                    当前由环境变量 ANYZIP_UPDATE_MIRROR 覆盖：{updateConfig.envMirrorOverride}
                  </div>
                ) : null}
              </div>

              {updateStatus === "up-to-date" && updateInfo ? (
                <div className="sd-banner ok" role="status" aria-live="polite">
                  <span className="sd-banner-text">
                    <CheckCircleIcon size={13} />
                    <span>
                      已是最新版本（v{updateInfo.latestVersion} ·{" "}
                      {updateInfo.routeLabel ??
                        (updateInfo.source === "manifest" ? "清单" : "GitHub API")}
                      ）
                    </span>
                  </span>
                  <button type="button" className="link-btn" onClick={() => void handleOpenReleasePage()}>
                    发布页
                  </button>
                </div>
              ) : null}

              {updateInfo && updateInfo.hasUpdate && updateStatus !== "up-to-date" ? (
                <div className="sd-update-box">
                  <div className="sd-update-head">
                    <div className="sd-update-ver-row">
                      <span className="sd-update-ver">发现新版本 v{updateInfo.latestVersion}</span>
                      {updateInfo.packageKind ? (
                        <span className="sd-badge accent">
                          {updateInfo.packageKind === "update" ? "更新包" : "完整包"}
                        </span>
                      ) : null}
                      {updateInfo.assetSize != null ? (
                        <span className="sd-muted-sm">{humanBytes(updateInfo.assetSize)}</span>
                      ) : null}
                      {publishedDate ? <span className="sd-muted-sm">{publishedDate}</span> : null}
                    </div>
                    <button
                      type="button"
                      className="link-btn inline-icon"
                      onClick={() => void handleOpenReleasePage()}
                    >
                      <span>GitHub</span>
                      <ExternalLinkIcon size={12} />
                    </button>
                  </div>

                  {updateInfo.notes ? (
                    <div className="sd-update-notes-wrap">
                      <button
                        type="button"
                        className="link-btn"
                        aria-expanded={notesExpanded}
                        onClick={() => setNotesExpanded((v) => !v)}
                      >
                        {notesExpanded ? "收起更新说明" : "查看更新说明"}
                      </button>
                      {notesExpanded ? <pre className="sd-update-notes">{updateInfo.notes}</pre> : null}
                    </div>
                  ) : null}

                  {updateStatus === "downloading" ? (
                    <div className="sd-progress-wrap" aria-live="polite">
                      <div
                        className="sd-progress-track"
                        role="progressbar"
                        aria-label="更新包下载进度"
                        aria-valuemin={0}
                        aria-valuemax={100}
                        aria-valuenow={updateProgress?.percent ?? undefined}
                      >
                        <div
                          className={`sd-progress-fill${updateProgress?.percent == null ? " is-indeterminate" : ""}`}
                          style={
                            updateProgress?.percent != null
                              ? { width: `${updateProgress.percent}%` }
                              : undefined
                          }
                        />
                      </div>
                      <div className="sd-progress-meta">
                        <span>
                          {updateProgress?.routeLabel
                            ? `正在通过 ${updateProgress.routeLabel} 下载 ${updateInfo.assetName ?? "更新包"}… `
                            : `正在下载 ${updateInfo.assetName ?? "更新包"}… `}
                          {humanBytes(updateProgress?.downloaded ?? 0)}
                          {updateProgress?.total ? ` / ${humanBytes(updateProgress.total)}` : ""}
                        </span>
                        <span className="mono">
                          {updateProgress?.percent != null ? `${updateProgress.percent}%` : ""}
                        </span>
                      </div>
                    </div>
                  ) : null}

                  {updateStatus === "downloaded" && downloadedUpdate ? (
                    <>
                      {applyNotice ? (
                        <div className="sd-banner warn" role="status" aria-live="polite">
                          <span className="sd-banner-text">
                            <AlertTriangleIcon size={13} />
                            <span>{applyNotice}</span>
                          </span>
                        </div>
                      ) : null}
                      <div className="sd-update-actions">
                        <button
                          type="button"
                          className="btn-primary sm"
                          onClick={() => void handleApplyUpdate()}
                        >
                          {canAutoApply && !applyNotice
                            ? "立即重启并更新"
                            : isMacUpdate
                              ? "在访达中打开更新包"
                              : "打开更新包"}
                        </button>
                        {canAutoApply && !applyNotice ? (
                          <button
                            type="button"
                            className="btn-soft sm"
                            onClick={() => void onRevealPath(downloadedUpdate.path)}
                          >
                            打开文件位置
                          </button>
                        ) : null}
                        <span
                          className={`sd-badge ${downloadedUpdate.verified ? "ok" : "neutral"}`}
                          title={downloadedUpdate.sha256 ? `SHA-256: ${downloadedUpdate.sha256}` : undefined}
                        >
                          {downloadedUpdate.verified ? "SHA-256 已校验" : "已就绪"}
                        </span>
                        {downloadedUpdate.routeLabel ? (
                          <span className="sd-badge neutral" title="本次下载所用线路">
                            {downloadedUpdate.routeLabel}
                          </span>
                        ) : null}
                      </div>
                    </>
                  ) : updateStatus === "applying" ? (
                    <div className="sd-banner ok" role="status" aria-live="polite">
                      <span className="sd-banner-text">
                        <RefreshIcon size={13} className="spin" />
                        <span>正在解压校验并准备重启更新…</span>
                      </span>
                    </div>
                  ) : updateStatus === "error" && updateErrorPhase === "apply" && downloadedUpdate ? (
                    <div className="sd-update-actions">
                      <button
                        type="button"
                        className="btn-primary sm"
                        onClick={() => void handleApplyUpdate()}
                      >
                        重试安装
                      </button>
                      <button
                        type="button"
                        className="btn-soft sm"
                        onClick={() => void onRevealPath(downloadedUpdate.path)}
                      >
                        打开文件位置
                      </button>
                      <span
                        className={`sd-badge ${downloadedUpdate.verified ? "ok" : "neutral"}`}
                        title={downloadedUpdate.sha256 ? `SHA-256: ${downloadedUpdate.sha256}` : undefined}
                      >
                        {downloadedUpdate.verified ? "SHA-256 已校验" : "已就绪"}
                      </span>
                      {downloadedUpdate.routeLabel ? (
                        <span className="sd-badge neutral" title="本次下载所用线路">
                          {downloadedUpdate.routeLabel}
                        </span>
                      ) : null}
                    </div>
                  ) : updateStatus !== "downloading" ? (
                    <div className="sd-update-actions">
                      {updateInfo.assetUrl && updateInfo.assetName ? (
                        canAutoApply ? (
                          <>
                            <button
                              type="button"
                              className="btn-primary sm"
                              onClick={() => void handleInstallUpdate()}
                            >
                              <DownloadIcon size={13} />
                              <span>{updateErrorPhase === "download" ? "重试更新" : "立即更新"}</span>
                            </button>
                            <button
                              type="button"
                              className="btn-soft sm"
                              onClick={() => void handleDownloadUpdate()}
                            >
                              仅下载
                            </button>
                          </>
                        ) : (
                          <button
                            type="button"
                            className="btn-primary sm"
                            onClick={() => void handleDownloadUpdate()}
                          >
                            <DownloadIcon size={13} />
                            <span>{updateErrorPhase === "download" ? "重试下载" : "下载更新"}</span>
                          </button>
                        )
                      ) : (
                        <button
                          type="button"
                          className="btn-primary sm"
                          onClick={() => void handleOpenReleasePage()}
                        >
                          前往 GitHub 下载
                        </button>
                      )}
                    </div>
                  ) : null}
                </div>
              ) : null}

              {updateStatus === "error" && updateError ? (
                <div className="sd-banner bad" role="alert" aria-live="polite">
                  <span className="sd-banner-text">
                    <AlertCircleIcon size={13} />
                    <span>
                      {updateErrorLabel}
                      {updateError}
                    </span>
                  </span>
                  <button type="button" className="link-btn" onClick={() => void handleOpenReleasePage()}>
                    打开 Releases
                  </button>
                </div>
              ) : null}
            </div>
          </section>

          {/* 高级与诊断 */}
          <section className="sd-group" data-sd-section="advanced">
            <button
              type="button"
              className="sd-disclosure-btn"
              aria-expanded={advancedOpen}
              aria-controls="sd-advanced-panel"
              onClick={() => setAdvancedOpen((v) => !v)}
            >
              <span className="sd-disclosure-left">
                <span className="sd-group-title">高级与诊断</span>
                <span className="sd-hint">异常策略 · 空间倍率 · 清理与恢复默认 · 环境信息</span>
              </span>
              <ChevronDownIcon size={15} className={advancedOpen ? "rot180" : ""} />
            </button>

            <div
              id="sd-advanced-panel"
              className={`sd-disclosure-body${advancedOpen ? " is-open" : ""}`}
              aria-hidden={!advancedOpen}
            >
              <div className="sd-disclosure-inner">
                <div className="sd-card">
                  <div className="sd-toggle-list">
                    <ToggleRow
                      label="遇错立即停止整批"
                      hint="首个任务失败或缺密码后停止派发后续任务"
                      checked={settings.stopOnError}
                      onChange={(v) => commitImmediate({ stopOnError: v })}
                    />
                    <ToggleRow
                      label="展开 Office / JAR 文档容器"
                      hint="把 docx / xlsx / pptx / jar / apk 等当作压缩包解开"
                      checked={settings.forceDocuments}
                      onChange={(v) => commitImmediate({ forceDocuments: v })}
                    />
                    <ToggleRow
                      label="失败时保留临时目录"
                      hint="便于排查损坏压缩包的残留内容"
                      checked={settings.keepBroken}
                      onChange={(v) => commitImmediate({ keepBroken: v })}
                    />
                    <ToggleRow
                      label="允许执行 Windows 自解压 EXE"
                      hint="仅 Windows 有效；默认仅按数据解析，不运行可执行文件"
                      checked={settings.allowExecuteSfx}
                      onChange={(v) => commitImmediate({ allowExecuteSfx: v })}
                    />
                  </div>

                  <div className="sd-field">
                    <div className="sd-subrow-inline">
                      <label className="sd-label" htmlFor="sd-ratio-input">
                        最小剩余空间倍率（1–3）
                      </label>
                      <input
                        id="sd-ratio-input"
                        type="number"
                        className={`sd-input sd-input-num${ratioError ? " is-invalid" : ""}`}
                        min={1}
                        max={3}
                        step={0.05}
                        value={ratioDraft}
                        aria-invalid={Boolean(ratioError)}
                        aria-describedby={ratioError ? "sd-ratio-err" : "sd-ratio-hint"}
                        onChange={(e) => {
                          const raw = e.target.value;
                          setRatioDraft(raw);
                          const trimmed = raw.trim();
                          if (trimmed !== "" && !trimmed.endsWith(".")) {
                            const v = Number(trimmed);
                            if (Number.isFinite(v) && v >= 1 && v <= 3) {
                              schedulePatch({ minFreeRatio: roundRatio(v) });
                            }
                          }
                        }}
                        onBlur={() => commitMinFreeRatio(true)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") {
                            e.currentTarget.blur();
                          }
                        }}
                      />
                    </div>
                    <span id="sd-ratio-hint" className="sd-hint">
                      解压前校验磁盘可用空间，建议保持默认 1.1 倍以防中途写满
                    </span>
                    {ratioError ? (
                      <span id="sd-ratio-err" className="sd-field-error" role="alert">
                        {ratioError}
                      </span>
                    ) : null}
                  </div>

                  <div className="sd-divider" />

                  <div className="sd-btn-row">
                    <button
                      type="button"
                      className="btn-soft sm"
                      disabled={maintBusy !== null}
                      onClick={() => void handleCleanupStaging()}
                    >
                      {maintBusy === "staging" ? "清理中…" : "清理临时残留"}
                    </button>
                    <button
                      type="button"
                      className="btn-soft sm"
                      disabled={maintBusy !== null}
                      onClick={() => void handleForgetProcessed()}
                    >
                      {maintBusy === "processed" ? "处理中…" : "清除处理记录"}
                    </button>
                    <button
                      type="button"
                      className="btn-soft sm"
                      disabled={maintBusy !== null}
                      onClick={() => void handleOpenLogDir()}
                    >
                      打开日志目录
                    </button>
                    <button type="button" className="btn-soft sm" onClick={() => void copyDiagnostics()}>
                      {copiedDiag ? "已复制 ✓" : "复制诊断 JSON"}
                    </button>
                    <button
                      ref={licenseBtnRef}
                      type="button"
                      className="btn-soft sm"
                      onClick={() => void openLicense()}
                    >
                      7-Zip 许可证
                    </button>
                    <button
                      type="button"
                      className="btn-ghost sm danger"
                      onClick={() => setResetConfirmOpen((v) => !v)}
                    >
                      恢复默认设置
                    </button>
                  </div>

                  {resetConfirmOpen ? (
                    <div className="sd-confirm-bar" role="alertdialog" aria-label="确认恢复默认设置">
                      <span>确认将所有解压与弹窗参数恢复为默认值？（保留当前主题与已保存密码）</span>
                      <div className="sd-confirm-actions">
                        <button type="button" className="btn-danger-soft sm" onClick={handleResetDefaults}>
                          确认恢复
                        </button>
                        <button type="button" className="btn-ghost sm" onClick={() => setResetConfirmOpen(false)}>
                          取消
                        </button>
                      </div>
                    </div>
                  ) : null}

                  {diagFeedback ? (
                    <div className={`sd-feedback ${diagFeedback.tone}`} role="status" aria-live="polite">
                      <span className="sd-feedback-text">
                        {diagFeedback.tone === "ok" ? (
                          <CheckCircleIcon size={13} />
                        ) : diagFeedback.tone === "bad" ? (
                          <AlertCircleIcon size={13} />
                        ) : (
                          <AlertTriangleIcon size={13} />
                        )}
                        <span>{diagFeedback.text}</span>
                      </span>
                    </div>
                  ) : null}

                  <div className="sd-divider" />

                  <div className="sd-diag-head">
                    <span className="sd-diag-title">环境诊断信息</span>
                    <button
                      type="button"
                      className="link-btn"
                      disabled={diagRefreshing}
                      onClick={() => void refreshDiagnostics(true)}
                    >
                      {diagRefreshing ? "刷新中…" : "刷新"}
                    </button>
                  </div>

                  <div className="sd-kv-grid">
                    <div className="sd-kv-item">
                      <span className="sd-kv-k">版本 / 平台</span>
                      <span className="sd-kv-v mono">
                        v{diag?.version ?? info?.version ?? currentVer}
                        {diag && (diag.os || diag.arch) ? ` · ${diag.os ?? "?"}/${diag.arch ?? "?"}` : ""}
                      </span>
                    </div>
                    <div className="sd-kv-item">
                      <span className="sd-kv-k">7-Zip 内核</span>
                      <span className="sd-kv-v mono" title={diag?.sevenZip ?? info?.sevenZip ?? ""}>
                        {diag?.sevenZipVersion ?? info?.sevenZipVersion ?? "未找到"}
                      </span>
                    </div>
                    <div className="sd-kv-item">
                      <span className="sd-kv-k">处理记录</span>
                      <span className="sd-kv-v mono">
                        {diag?.processedCount != null ? `${diag.processedCount} 条` : "—"}
                      </span>
                    </div>
                    <div className="sd-kv-item">
                      <span className="sd-kv-k">密码条目</span>
                      <span className="sd-kv-v mono">
                        {diag?.passwordCount != null ? `${diag.passwordCount} 条` : "—"}
                      </span>
                    </div>

                    {[
                      { key: "configDir", label: "配置目录", value: configDirVal },
                      { key: "configFile", label: "核心配置", value: configFileVal },
                      { key: "settingsFile", label: "设置文件", value: settingsFileVal },
                      { key: "logFile", label: "日志文件", value: logFileVal },
                    ].map(({ key, label, value }) => (
                      <div key={key} className="sd-kv-item full">
                        <span className="sd-kv-k">{label}</span>
                        {value ? (
                          <div className="sd-kv-path-row">
                            <span className="sd-kv-path" title={value}>
                              {value}
                            </span>
                            <button
                              type="button"
                              className={`sd-path-copy${copiedPathKey === key ? " is-copied" : ""}`}
                              title={`复制${label}路径`}
                              aria-label={`复制${label}路径`}
                              onClick={() => void copyPathValue(key, value)}
                            >
                              {copiedPathKey === key ? <CheckCircleIcon size={12} /> : <CopyIcon size={12} />}
                            </button>
                          </div>
                        ) : (
                          <span className="sd-kv-v mono">—</span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </div>
          </section>
        </div>
      </Drawer>

      {licenseOpen ? (
        <div
          className="sd-modal-overlay"
          role="presentation"
          onClick={() => setLicenseOpen(false)}
        >
          <div
            ref={licenseModalRef}
            className="sd-modal-box"
            role="dialog"
            aria-modal="true"
            aria-label="7-Zip 许可证"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="sd-modal-head">
              <h4>7-Zip 许可证（GNU LGPL 2.1 + unRAR 限制）</h4>
              <button
                ref={licenseCloseBtnRef}
                type="button"
                className="btn-ghost sm"
                onClick={() => setLicenseOpen(false)}
              >
                关闭
              </button>
            </div>
            <div className="sd-modal-body">
              {licenseLoading ? (
                <div className="sd-muted-sm">正在读取许可证…</div>
              ) : licenseError ? (
                <div className="sd-modal-error">{licenseError}</div>
              ) : (
                <pre className="sd-license-pre">{licenseText ?? ""}</pre>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
