import { FormEvent, useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { getCurrentWindow } from "@tauri-apps/api/window";
import {
  DEFAULT_SETTINGS,
  LayoutMode,
  OpenPathsPayload,
  QuickDonePayload,
  Settings,
  TaskEvent,
} from "./types";
import { mergeOpenPayloads, passwordToSubmit } from "./task-logic";
import {
  CSS_MASK_SUPPORTED,
  applyTheme,
  basename,
  errText,
  normalizeSettings,
  stageLabel,
} from "./utils";
import {
  AlertCircleIcon,
  CheckCircleIcon,
  EyeIcon,
  FolderIcon,
  LockIcon,
  WinCloseIcon,
  WinMinIcon,
} from "./components/Icons";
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
  done: boolean;
  status?: string | null;
  reason?: string | null;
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

  const [items, setItems] = useState<QuickItem[]>([]);
  const [running, setRunning] = useState(false);
  const [paused, setPaused] = useState(false);
  const [donePayload, setDonePayload] = useState<QuickDonePayload | null>(null);
  const [activity, setActivity] = useState("正在准备解压…");
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [inlinePw, setInlinePw] = useState("");
  const [showPw, setShowPw] = useState(false);
  const [rememberPw, setRememberPw] = useState(false);

  const runningRef = useRef(false);
  const itemsRef = useRef<QuickItem[]>([]);
  const idToKeyRef = useRef<Map<number, string>>(new Map());
  const activeLayoutRef = useRef<LayoutMode | null>("smart");
  const burstBufferRef = useRef<OpenPathsPayload[]>([]);
  const burstTimerRef = useRef<number | null>(null);
  const queuedFollowupsRef = useRef<OpenPathsPayload[]>([]);

  useEffect(() => {
    itemsRef.current = items;
  }, [items]);

  const startBatch = useCallback(
    async (
      paths: string[],
      options?: {
        layout?: LayoutMode | null;
        password?: string | null;
        rememberPassword?: boolean;
      },
    ) => {
      const unique = Array.from(new Set(paths.map((p) => p.trim()).filter((p) => p.length > 0)));
      if (unique.length === 0) return;

      const layout = options?.layout ?? activeLayoutRef.current ?? "smart";
      activeLayoutRef.current = layout;

      runningRef.current = true;
      idToKeyRef.current.clear();
      setRunning(true);
      setPaused(false);
      setDonePayload(null);
      setErrorMsg(null);
      setActivity(`准备解压 ${unique.length} 个项目…`);
      setItems(
        unique.map((p) => ({
          key: p,
          name: basename(p),
          percent: null,
          line: "",
          stage: "detect",
          dest: null,
          done: false,
        })),
      );

      try {
        await invoke("quick_start", {
          req: {
            files: unique,
            password: options?.password ?? null,
            rememberPassword: Boolean(options?.rememberPassword),
            layout,
          },
        });
      } catch (error) {
        runningRef.current = false;
        setRunning(false);
        setPaused(false);
        setErrorMsg(errText(error));
        setActivity("启动失败");
      }
    },
    [],
  );

  const enqueueIncoming = useCallback(
    (payload: OpenPathsPayload) => {
      if (!payload || !Array.isArray(payload.paths) || payload.paths.length === 0) return;
      if (runningRef.current) {
        queuedFollowupsRef.current.push(payload);
        return;
      }
      burstBufferRef.current.push(payload);
      if (burstTimerRef.current != null) {
        window.clearTimeout(burstTimerRef.current);
      }
      burstTimerRef.current = window.setTimeout(() => {
        burstTimerRef.current = null;
        const batch = burstBufferRef.current.splice(0);
        const merged = mergeOpenPayloads(batch);
        if (!merged) return;
        if (runningRef.current) {
          queuedFollowupsRef.current.push(merged);
          return;
        }
        void startBatch(merged.paths, { layout: merged.layout ?? "smart" });
      }, 220);
    },
    [startBatch],
  );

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

      const uEvent = await listen<TaskEvent>("anyzip://quick-event", (ev) => {
        if (disposed) return;
        const payload = ev.payload;
        switch (payload.type) {
          case "task_queued": {
            idToKeyRef.current.set(payload.id, payload.path);
            setItems((prev) => {
              const idx = prev.findIndex((t) => t.key === payload.path);
              if (idx < 0) {
                return prev.concat({
                  key: payload.path,
                  id: payload.id,
                  name: basename(payload.path),
                  percent: 0,
                  line: "",
                  stage: "queued",
                  dest: null,
                  done: false,
                });
              }
              const next = prev.slice();
              next[idx] = { ...next[idx], id: payload.id };
              return next;
            });
            break;
          }
          case "task_detected": {
            const key = idToKeyRef.current.get(payload.id);
            if (!key) break;
            setItems((prev) =>
              prev.map((t) =>
                t.key === key
                  ? { ...t, format: payload.detection.format ?? payload.detection.container }
                  : t,
              ),
            );
            break;
          }
          case "task_stage": {
            const key = idToKeyRef.current.get(payload.id);
            const label = stageLabel(payload.stage) + (payload.detail ? ` · ${payload.detail}` : "");
            setActivity((key ? `${basename(key)} · ` : "") + label);
            if (key) {
              setItems((prev) =>
                prev.map((t) => (t.key === key ? { ...t, stage: payload.stage } : t)),
              );
            }
            break;
          }
          case "task_progress": {
            const key = idToKeyRef.current.get(payload.id);
            if (payload.line) {
              setActivity((key ? `${basename(key)} · ` : "") + payload.line);
            }
            if (key) {
              setItems((prev) =>
                prev.map((t) =>
                  t.key === key
                    ? {
                        ...t,
                        percent: payload.percent ?? t.percent,
                        line: payload.line ?? t.line,
                      }
                    : t,
                ),
              );
            }
            break;
          }
          case "task_finished": {
            const o = payload.outcome;
            const key = idToKeyRef.current.get(payload.id) ?? o.path;
            setItems((prev) =>
              prev.map((t) =>
                t.key === key
                  ? {
                      ...t,
                      done: true,
                      status: o.status,
                      dest: o.dest ?? t.dest,
                      reason: o.reason ?? null,
                      percent: o.status === "success" || o.status === "skipped" ? 100 : t.percent,
                    }
                  : t,
              ),
            );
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
        runningRef.current = false;
        setRunning(false);
        setPaused(false);
        setDonePayload(done);

        if (done.deleteErrors.length > 0) {
          setErrorMsg(done.deleteErrors[0]);
        }

        const followups = queuedFollowupsRef.current.splice(0);
        if (followups.length > 0 && done.summary.cancelled === 0) {
          const merged = mergeOpenPayloads(followups);
          if (merged) {
            window.setTimeout(() => {
              if (!disposed) {
                void startBatch(merged.paths, { layout: merged.layout ?? "smart" });
              }
            }, 60);
          }
        }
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
          const merged = mergeOpenPayloads(pending);
          if (merged) {
            void startBatch(merged.paths, { layout: merged.layout ?? "smart" });
          }
        }
      } catch (error) {
        if (!disposed) setErrorMsg(errText(error));
      }
    })();

    return () => {
      disposed = true;
      for (const unsub of unsubs) unsub();
      if (burstTimerRef.current != null) {
        window.clearTimeout(burstTimerRef.current);
        burstTimerRef.current = null;
      }
    };
  }, [enqueueIncoming, startBatch]);

  /* ---------- 自动关闭弹窗 ---------- */

  useEffect(() => {
    if (running || !donePayload || !closeOnDone) return;
    if (queuedFollowupsRef.current.length > 0) return;
    const s = donePayload.summary;
    const cleanSuccess =
      s.failed === 0 &&
      s.needs_password === 0 &&
      s.cancelled === 0 &&
      s.success > 0 &&
      donePayload.deleteErrors.length === 0;
    if (!cleanSuccess) return;

    const timer = window.setTimeout(() => {
      void getCurrentWindow().close().catch(() => {});
    }, 450);
    return () => window.clearTimeout(timer);
  }, [running, donePayload, closeOnDone]);

  /* ---------- 选项同步 & 操作 ---------- */

  async function updateOptions(next: {
    openFolder: boolean;
    deleteArchive: boolean;
    closeOnDone: boolean;
  }) {
    setOpenFolder(next.openFolder);
    setDeleteArchive(next.deleteArchive);
    setCloseOnDone(next.closeOnDone);
    try {
      const saved = await invoke<Settings>("quick_update_options", next);
      setSettings(normalizeSettings(saved));
    } catch (error) {
      setErrorMsg(errText(error));
    }
  }

  async function handlePauseToggle() {
    try {
      if (paused) {
        await invoke("quick_resume");
        setPaused(false);
      } else {
        await invoke("quick_pause");
        setPaused(true);
      }
    } catch (error) {
      setErrorMsg(errText(error));
    }
  }

  async function handleCancel() {
    queuedFollowupsRef.current = [];
    try {
      await invoke("quick_cancel");
    } catch {
      /* ignore */
    }
  }

  async function handleCloseWindow() {
    queuedFollowupsRef.current = [];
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

  async function handleOpenTarget() {
    const target = donePayload?.openTargets[0] ?? items.find((i) => i.dest)?.dest;
    if (!target) return;
    try {
      await invoke("open_folder_target", { path: target });
    } catch (error) {
      setErrorMsg(errText(error));
    }
  }

  const needsPwOutcomes =
    donePayload?.outcomes.filter((o) => o.status === "needs_password") ?? [];
  const failedOutcomes = donePayload?.outcomes.filter((o) => o.status === "failed") ?? [];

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

  const totalCount = items.length;
  const doneCount = items.filter((t) => t.done).length;
  const currentItem = items.find((t) => !t.done) ?? items[items.length - 1];
  const anyKnownPercent = items.some((t) => t.done || t.percent != null);
  const overallPercent =
    totalCount === 0
      ? 0
      : Math.min(
          100,
          Math.round(
            items.reduce((acc, t) => acc + (t.done ? 100 : (t.percent ?? 0)), 0) / totalCount,
          ),
        );

  const summary = donePayload?.summary;
  const isCleanOk =
    Boolean(summary) &&
    summary!.failed === 0 &&
    summary!.needs_password === 0 &&
    summary!.cancelled === 0 &&
    summary!.success > 0;
  const hasIssue =
    Boolean(errorMsg) ||
    Boolean(summary && (summary.failed > 0 || summary.needs_password > 0));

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
              : summary.success > 0
                ? "解压完成"
                : "已跳过"
        : "准备就绪";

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
              ) : (
                <AlertCircleIcon size={17} className="quick-icon bad" />
              )
            ) : null}
            <span className="quick-status-title">{titleText}</span>
            {totalCount > 1 ? (
              <span className="task-tag">
                {Math.min(doneCount + (running ? 1 : 0), totalCount)} / {totalCount}
              </span>
            ) : null}
            {currentItem?.format ? <span className="task-tag">{currentItem.format}</span> : null}
          </div>
          <div className="quick-file-name" title={currentItem?.key ?? ""}>
            {currentItem?.name ?? "等待文件…"}
          </div>
        </div>

        <div className="quick-prog-wrap">
          <div className="batch-track quick-track">
            <div
              className={
                "batch-fill" +
                (running && !anyKnownPercent ? " indeterminate" : "") +
                (hasIssue && !running ? " has-bad" : "")
              }
              style={!running || anyKnownPercent ? { width: `${overallPercent}%` } : undefined}
            />
          </div>
          <div className="quick-prog-meta">
            <span className="quick-activity" title={activity}>
              {donePayload && !running
                ? donePayload.deletedCount > 0
                  ? `已解压并移至${trashLabel}（${donePayload.deletedCount} 个源文件）`
                  : donePayload.openTargets[0] ?? activity
                : activity}
            </span>
            <span className="mono">{anyKnownPercent ? `${overallPercent}%` : ""}</span>
          </div>
        </div>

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

        {!running && (errorMsg || failedOutcomes.length > 0) ? (
          <div className="quick-error" title={errorMsg ?? failedOutcomes[0]?.reason ?? ""}>
            {errorMsg ?? failedOutcomes[0]?.reason ?? "解压失败，请在主窗口查看详情"}
          </div>
        ) : null}

        <div className="quick-options">
          <label className="quick-check">
            <input
              type="checkbox"
              checked={openFolder}
              onChange={(e) =>
                void updateOptions({
                  openFolder: e.target.checked,
                  deleteArchive,
                  closeOnDone,
                })
              }
            />
            <span>解压后打开文件夹</span>
          </label>
          <label className="quick-check">
            <input
              type="checkbox"
              checked={deleteArchive}
              onChange={(e) =>
                void updateOptions({
                  openFolder,
                  deleteArchive: e.target.checked,
                  closeOnDone,
                })
              }
            />
            <span>解压后删除压缩文件（移至{trashLabel}）</span>
          </label>
          <label className="quick-check">
            <input
              type="checkbox"
              checked={closeOnDone}
              onChange={(e) =>
                void updateOptions({
                  openFolder,
                  deleteArchive,
                  closeOnDone: e.target.checked,
                })
              }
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
              {(donePayload?.openTargets.length ?? 0) > 0 || items.some((i) => i.dest) ? (
                <button
                  type="button"
                  className="btn-soft sm"
                  onClick={() => void handleOpenTarget()}
                >
                  <FolderIcon size={13} />
                  <span>打开文件夹</span>
                </button>
              ) : null}
              {failedOutcomes.length > 0 ? (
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
    </div>
  );
}
