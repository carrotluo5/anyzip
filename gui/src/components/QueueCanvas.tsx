import { useEffect, useMemo, useRef, useState } from "react";
import { ConflictMode, LayoutMode, LiveCounts, Settings, Summary, Task } from "../types";
import type { QueueFilter, QueueStats } from "../task-store";
import { basename, CSS_MASK_SUPPORTED, humanBytes, isComposingKeyEvent } from "../utils";
import {
  ChevronDownIcon,
  EyeIcon,
  FolderIcon,
  LockIcon,
  PlusIcon,
  RefreshIcon,
  TrashIcon,
  UploadIcon,
  XIcon,
} from "./Icons";
import { VirtualTaskList } from "./VirtualTaskList";

type PopoverKind = "pw" | "output" | null;

interface ScanState {
  active: boolean;
  found: number;
  source: string;
}

interface QueueCanvasProps {
  taskMap: Map<string, Task>;
  listVersion: number;
  queueStats: QueueStats;
  getFilteredKeys: (filter: QueueFilter) => string[];
  scanState: ScanState | null;
  onCancelScan: () => void;
  running: boolean;
  paused: boolean;
  password: string;
  rememberPassword: boolean;
  passwordCount: number;
  settings: Settings;
  autoStart: boolean;
  summary: Summary | null;
  counts: LiveCounts;
  batchProgress: {
    settled: number;
    total: number;
    percent: number;
    known: boolean;
    waitingInput?: boolean;
  };
  throughputText: string;
  activity: string;
  skipNotice: string[] | null;
  overlayOpen?: boolean;
  onPasswordChange: (value: string) => void;
  onRememberPasswordChange: (checked: boolean) => void;
  onAutoStartChange: (enabled: boolean) => void;
  onSettingsPatch: (patch: Partial<Settings>) => void;
  onPickOutputDir: () => Promise<void>;
  onOpenPasswords: () => void;
  onOpenSettings: () => void;
  onPickInput: (mode: "files" | "folder") => void;
  onStart: () => void;
  onPause: () => void;
  onResume: () => void;
  onCancel: () => void;
  onRetryFailed: () => void;
  onClearList: () => void;
  onForgetProcessed: () => Promise<void>;
  onDismissSkipNotice: () => void;
  onReextractAllSkipped: (keys: string[]) => void;
  onRetryOne: (path: string) => void;
  onRetryWithPassword: (path: string, password: string, remember: boolean) => void;
  onReextractOne: (path: string) => void;
  onReveal: (path: string) => void;
  onInspect: (path: string) => void;
  onPreview: (path: string) => void;
  onRemoveTask: (key: string) => void;
  onToggleWarnings: (key: string) => void;
  onToggleVolumes: (key: string) => void;
  onResumeNested: (task: Task, inlinePassword?: string | null, remember?: boolean) => void;
  onTaskContextMenu?: (e: React.MouseEvent, task: Task) => void;
}

export function QueueCanvas({
  taskMap,
  listVersion,
  queueStats,
  getFilteredKeys,
  scanState,
  onCancelScan,
  running,
  paused,
  password,
  rememberPassword,
  passwordCount,
  settings,
  autoStart,
  summary,
  counts,
  batchProgress,
  throughputText,
  activity,
  skipNotice,
  overlayOpen = false,
  onPasswordChange,
  onRememberPasswordChange,
  onAutoStartChange,
  onSettingsPatch,
  onPickOutputDir,
  onOpenPasswords,
  onOpenSettings,
  onPickInput,
  onStart,
  onPause,
  onResume,
  onCancel,
  onRetryFailed,
  onClearList,
  onForgetProcessed,
  onDismissSkipNotice,
  onReextractAllSkipped,
  onRetryOne,
  onRetryWithPassword,
  onReextractOne,
  onReveal,
  onInspect,
  onPreview,
  onRemoveTask,
  onToggleWarnings,
  onToggleVolumes,
  onResumeNested,
  onTaskContextMenu,
}: QueueCanvasProps) {
  const [filter, setFilter] = useState<QueueFilter>("all");
  const [popover, setPopover] = useState<PopoverKind>(null);
  const [showPw, setShowPw] = useState(false);

  const popoverHostRef = useRef<HTMLDivElement | null>(null);
  const pwInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (overlayOpen) setPopover(null);
  }, [overlayOpen]);

  useEffect(() => {
    if (!popover) return;
    const onPointerDown = (event: MouseEvent) => {
      if (popoverHostRef.current && !popoverHostRef.current.contains(event.target as Node)) {
        setPopover(null);
      }
    };
    const onKeyDown = (event: KeyboardEvent) => {
      if (isComposingKeyEvent(event)) return;
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        setPopover(null);
      }
    };
    window.addEventListener("mousedown", onPointerDown);
    window.addEventListener("keydown", onKeyDown, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown);
      window.removeEventListener("keydown", onKeyDown, true);
    };
  }, [popover]);

  useEffect(() => {
    if (popover === "pw") {
      pwInputRef.current?.focus();
    }
  }, [popover]);

  const bucketCounts = useMemo(
    () => ({
      all: queueStats.all,
      queued: queueStats.queued,
      running: queueStats.running,
      done: queueStats.done,
      issue: queueStats.issue,
    }),
    [queueStats],
  );

  const activeFilter: QueueFilter = filter !== "all" && bucketCounts[filter] === 0 ? "all" : filter;

  const visibleKeys = useMemo(
    () => getFilteredKeys(activeFilter),
    [getFilteredKeys, activeFilter, queueStats],
  );

  const queuedCount = queueStats.queuedCount;
  const queuedSize = queueStats.queuedSize;
  const retryableCount = queueStats.retryableKeys.length;

  const outputShortLabel = settings.outputRoot ? basename(settings.outputRoot) : "原文件目录";

  function renderOutputPopover() {
    return (
      <div className="dock-popover output-popover" role="dialog" aria-label="快速输出设置">
        <div className="popover-head">
          <span className="popover-title">输出与规则</span>
          <button
            type="button"
            className="link-btn"
            onClick={() => {
              setPopover(null);
              onOpenSettings();
            }}
          >
            全部设置…
          </button>
        </div>

        <div className="popover-field">
          <span className="popover-label">解压位置</span>
          <div className="popover-path" title={settings.outputRoot ?? "原压缩包所在目录"}>
            {settings.outputRoot || "默认：解压到原压缩包所在目录"}
          </div>
          <div className="btn-group">
            <button
              type="button"
              className="btn-soft sm"
              disabled={running}
              onClick={() => void onPickOutputDir()}
            >
              选择目录…
            </button>
            {settings.outputRoot ? (
              <button
                type="button"
                className="btn-ghost sm"
                disabled={running}
                onClick={() => onSettingsPatch({ outputRoot: null })}
              >
                恢复原目录
              </button>
            ) : null}
          </div>
        </div>

        <div className="popover-grid2">
          <label className="popover-field">
            <span className="popover-label">目录结构</span>
            <select
              className="select-clean sm"
              value={settings.layout}
              disabled={running}
              onChange={(e) => onSettingsPatch({ layout: e.target.value as LayoutMode })}
            >
              <option value="smart">智能展开</option>
              <option value="folder">总是建文件夹</option>
              <option value="direct">直接解到根目录</option>
            </select>
          </label>
          <label className="popover-field">
            <span className="popover-label">文件冲突</span>
            <select
              className="select-clean sm"
              value={settings.conflict}
              disabled={running}
              onChange={(e) => onSettingsPatch({ conflict: e.target.value as ConflictMode })}
            >
              <option value="rename">自动重命名</option>
              <option value="skip">跳过已存在</option>
              <option value="overwrite">直接覆盖</option>
              <option value="overwrite_older">仅覆盖较旧文件</option>
              <option value="keep_larger">保留较大文件</option>
              <option value="ask">逐项询问</option>
            </select>
          </label>
        </div>

        <label className="popover-switch">
          <span>拖入文件后自动开始</span>
          <span className={"switch sm" + (autoStart ? " on" : "")}>
            <input
              type="checkbox"
              checked={autoStart}
              onChange={(e) => onAutoStartChange(e.target.checked)}
            />
            <span className="thumb" />
          </span>
        </label>
      </div>
    );
  }

  /* ==================== 空态：极致单画布拖放区 ==================== */
  if (bucketCounts.all === 0) {
    return (
      <div className="canvas empty-state">
        <div className="empty-center">
          <div className="empty-emblem">
            <UploadIcon size={28} />
          </div>
          <h1 className="empty-title">拖入压缩包或文件夹</h1>
          <p className="empty-sub">
            zip · 7z · rar · 分卷 · 伪装包 · 自解压 EXE · .enc · 多层嵌套自动拆解
          </p>
          {scanState?.active ? (
            <div className="scan-banner inline">
              <span>正在扫描（{scanState.source}）：已发现 {scanState.found} 项…</span>
              <button type="button" className="btn-ghost sm" onClick={onCancelScan}>
                取消扫描
              </button>
            </div>
          ) : null}
          <div className="empty-actions">
            <button
              type="button"
              className="btn-primary"
              onClick={() => {
                setPopover(null);
                onPickInput("files");
              }}
            >
              选择文件
            </button>
            <button
              type="button"
              className="btn-soft"
              onClick={() => {
                setPopover(null);
                onPickInput("folder");
              }}
            >
              选择文件夹
            </button>
          </div>
        </div>

        <div className="empty-foot" ref={popoverHostRef}>
          <div className="popover-anchor">
            {popover === "output" ? renderOutputPopover() : null}
            <button
              type="button"
              className={`meta-pill${popover === "output" ? " active" : ""}`}
              aria-haspopup="dialog"
              aria-expanded={popover === "output"}
              onClick={() => setPopover((cur) => (cur === "output" ? null : "output"))}
              title={settings.outputRoot ?? "原压缩包所在目录"}
            >
              <FolderIcon size={13} />
              <span>输出：{outputShortLabel}</span>
              <ChevronDownIcon size={12} />
            </button>
          </div>

          <label className="meta-pill toggle" title="开启后，拖入或选择文件将立即开始解压">
            <input
              type="checkbox"
              checked={autoStart}
              onChange={(e) => onAutoStartChange(e.target.checked)}
            />
            <span className={`meta-switch${autoStart ? " on" : ""}`} aria-hidden="true">
              <span className="meta-switch-thumb" />
            </span>
            <span>拖入自动开始</span>
          </label>
        </div>
      </div>
    );
  }

  /* ==================== 队列态：简洁任务流 + 底部 Dock ==================== */
  const filterTabs: Array<{ id: QueueFilter; label: string; count: number }> = [
    { id: "all", label: "全部", count: bucketCounts.all },
    { id: "queued", label: "待处理", count: bucketCounts.queued },
    { id: "running", label: "进行中", count: bucketCounts.running },
    { id: "done", label: "已结束", count: bucketCounts.done },
    { id: "issue", label: "异常", count: bucketCounts.issue },
  ];

  return (
    <div className="canvas queue-state">
      {/* 顶部队列操作条 */}
      <div className="queue-bar">
        <div className="filter-pills" role="tablist" aria-label="任务筛选">
          {filterTabs
            .filter((item) => item.id === "all" || item.count > 0)
            .map((item) => (
              <button
                key={item.id}
                type="button"
                role="tab"
                aria-selected={activeFilter === item.id}
                className={`filter-pill${activeFilter === item.id ? " active" : ""}${
                  item.id === "issue" ? " issue" : ""
                }`}
                onClick={() => setFilter(item.id)}
              >
                <span>{item.label}</span>
                <span className="filter-count">{item.count}</span>
              </button>
            ))}
        </div>

        <div className="queue-bar-actions">
          <button
            type="button"
            className="btn-ghost sm"
            disabled={running}
            onClick={() => onPickInput("files")}
          >
            <PlusIcon size={13} />
            <span>文件</span>
          </button>
          <button
            type="button"
            className="btn-ghost sm"
            disabled={running}
            onClick={() => onPickInput("folder")}
          >
            <FolderIcon size={13} />
            <span>文件夹</span>
          </button>
          <button
            type="button"
            className="btn-ghost sm danger"
            disabled={running}
            onClick={onClearList}
            title="清空队列"
          >
            <TrashIcon size={13} />
            <span>清空</span>
          </button>
        </div>
      </div>

      {/* 扫描进度条 */}
      {scanState?.active ? (
        <div className="scan-banner">
          <span>正在后台扫描（{scanState.source}），已发现 {scanState.found} 项…</span>
          <button type="button" className="btn-ghost sm" onClick={onCancelScan}>
            取消扫描
          </button>
        </div>
      ) : null}

      {/* 跳过提示条 */}
      {skipNotice ? (
        <div className="banner-warn">
          <span>文件因历史处理记录被跳过，可重新解压或清除记录。</span>
          <div className="btn-group">
            <button
              type="button"
              className="btn-ghost sm"
              disabled={running}
              onClick={() => {
                void onForgetProcessed();
                onDismissSkipNotice();
              }}
            >
              清除记录
            </button>
            <button
              type="button"
              className="btn-primary sm"
              disabled={running}
              onClick={() => onReextractAllSkipped(skipNotice)}
            >
              全部重新解压
            </button>
          </div>
        </div>
      ) : null}

      {/* 批次实时进度条 */}
      {running || summary ? (
        <div className="batch-strip">
          <div className="batch-track">
            {(() => {
              const totalCount =
                counts.success +
                counts.partial_success +
                counts.needs_password +
                counts.failed +
                counts.skipped +
                counts.cancelled;
              const hasMixedOutcome =
                !running &&
                totalCount > 0 &&
                (counts.failed > 0 ||
                  counts.partial_success > 0 ||
                  counts.needs_password > 0 ||
                  counts.skipped > 0 ||
                  counts.cancelled > 0);
              if (hasMixedOutcome) {
                const segs: Array<{ cls: string; count: number }> = [
                  { cls: "ok", count: counts.success },
                  { cls: "warn", count: counts.partial_success + counts.needs_password },
                  { cls: "bad", count: counts.failed },
                  { cls: "muted", count: counts.skipped + counts.cancelled },
                ];
                return (
                  <div className="batch-segments">
                    {segs
                      .filter((s) => s.count > 0)
                      .map((s) => (
                        <div
                          key={s.cls}
                          className={`batch-seg ${s.cls}`}
                          style={{ width: `${(s.count / totalCount) * 100}%` }}
                        />
                      ))}
                  </div>
                );
              }
              return (
                <div
                  className={`batch-fill${running && !batchProgress.known ? " indeterminate" : ""}${
                    !running && counts.success > 0 && totalCount === counts.success ? " is-ok" : ""
                  }`}
                  style={
                    batchProgress.known || !running
                      ? { width: `${batchProgress.percent}%` }
                      : undefined
                  }
                />
              );
            })()}
          </div>
          <div className="batch-meta">
            <span className="batch-activity" title={activity}>
              {running
                ? paused
                  ? "已暂停 · 等待当前任务完成"
                  : batchProgress.waitingInput && !throughputText.includes("其余任务进行中")
                    ? "等待冲突选择…"
                    : activity || "正在处理队列…"
                : "批次已结束"}
            </span>
            <div className="batch-stats">
              {batchProgress.total > 0 ? (
                <span className="stat-chip">
                  本批 {batchProgress.settled} / {batchProgress.total}
                </span>
              ) : null}
              {queueStats.all !== batchProgress.total && batchProgress.total > 0 ? (
                <span className="stat-chip">队列共 {queueStats.all}</span>
              ) : null}
              {counts.success > 0 ? <span className="stat-chip ok">成功 {counts.success}</span> : null}
              {counts.partial_success > 0 ? (
                <span className="stat-chip warn">部分成功 {counts.partial_success}</span>
              ) : null}
              {counts.skipped > 0 ? <span className="stat-chip">跳过 {counts.skipped}</span> : null}
              {counts.needs_password > 0 ? (
                <span className="stat-chip warn">需密码 {counts.needs_password}</span>
              ) : null}
              {counts.failed > 0 ? <span className="stat-chip bad">失败 {counts.failed}</span> : null}
              {counts.cancelled > 0 ? <span className="stat-chip">取消 {counts.cancelled}</span> : null}
              <span className="batch-numbers">
                {running && throughputText ? `${throughputText} · ` : ""}
                {batchProgress.known ? `${batchProgress.percent}% · ` : ""}
                {humanBytes(counts.bytes)}
                {summary ? ` · ${(summary.elapsed_ms / 1000).toFixed(1)}s` : ""}
              </span>
            </div>
          </div>
        </div>
      ) : null}

      {/* 虚拟滚动任务列表 */}
      <VirtualTaskList
        keys={visibleKeys}
        taskMap={taskMap}
        listVersion={listVersion}
        running={running}
        onRetry={onRetryOne}
        onRetryWithPassword={onRetryWithPassword}
        onReextract={onReextractOne}
        onReveal={onReveal}
        onInspect={onInspect}
        onPreview={onPreview}
        onRemove={onRemoveTask}
        onToggleWarnings={onToggleWarnings}
        onToggleVolumes={onToggleVolumes}
        onResumeNested={onResumeNested}
        onContextMenu={onTaskContextMenu}
        emptySlot={
          <div className="empty-filter">
            <span>当前筛选下没有任务</span>
            <button type="button" className="link-btn" onClick={() => setFilter("all")}>
              查看全部
            </button>
          </div>
        }
      />

      {/* 底部动作栏 Dock */}
      <footer className="action-dock">
        <div className="dock-left" ref={popoverHostRef}>
          {/* 临时密码 Popover */}
          <div className="popover-anchor">
            {popover === "pw" ? (
              <div className="dock-popover pw-popover" role="dialog" aria-label="临时解压密码">
                <div className="popover-head">
                  <span className="popover-title">本次解压密码</span>
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      setPopover(null);
                      onOpenPasswords();
                    }}
                  >
                    密码库 ({passwordCount})
                  </button>
                </div>
                <p className="popover-hint">留空则依次自动尝试密码库中的密码</p>
                <div className="pw-field">
                  <input
                    ref={pwInputRef}
                    id="pw-input"
                    className={"input-clean" + (!showPw && CSS_MASK_SUPPORTED ? " masked" : "")}
                    type={showPw || CSS_MASK_SUPPORTED ? "text" : "password"}
                    autoComplete="off"
                    spellCheck={false}
                    placeholder="输入临时密码…"
                    value={password}
                    onChange={(e) => onPasswordChange(e.target.value)}
                    onKeyDown={(e) => {
                      if (isComposingKeyEvent(e)) return;
                      if (e.key === "Enter") {
                        e.preventDefault();
                        setPopover(null);
                        onStart();
                      }
                    }}
                  />
                  {password.length > 0 ? (
                    <button
                      type="button"
                      className="icon-btn sm clear-pw"
                      onClick={() => onPasswordChange("")}
                      title="清除输入"
                      aria-label="清除输入"
                    >
                      <XIcon size={12} />
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="icon-btn sm"
                    onClick={() => setShowPw((v) => !v)}
                    title={showPw ? "隐藏密码" : "显示密码"}
                    aria-label={showPw ? "隐藏密码" : "显示密码"}
                  >
                    <EyeIcon off={showPw} size={13} />
                  </button>
                </div>

                <label className="pill-check">
                  <input
                    type="checkbox"
                    checked={rememberPassword}
                    onChange={(e) => onRememberPasswordChange(e.target.checked)}
                  />
                  <span>解压时记住到本机密码库</span>
                </label>
              </div>
            ) : null}

            <button
              type="button"
              className={`dock-pill${password.length > 0 ? " has-value" : ""}${
                popover === "pw" ? " active" : ""
              }`}
              aria-haspopup="dialog"
              aria-expanded={popover === "pw"}
              onClick={() => setPopover((cur) => (cur === "pw" ? null : "pw"))}
            >
              <LockIcon size={13} />
              <span>{password.length > 0 ? "已设临时密码" : "临时密码"}</span>
            </button>
          </div>

          {/* 输出位置 Popover */}
          <div className="popover-anchor">
            {popover === "output" ? renderOutputPopover() : null}
            <button
              type="button"
              className={`dock-pill dock-pill-output${settings.outputRoot ? " has-value" : ""}${
                popover === "output" ? " active" : ""
              }`}
              aria-haspopup="dialog"
              aria-expanded={popover === "output"}
              onClick={() => setPopover((cur) => (cur === "output" ? null : "output"))}
              title={settings.outputRoot ?? "原压缩包所在目录"}
            >
              <FolderIcon size={13} />
              <span className="dock-pill-text">输出：{outputShortLabel}</span>
              <ChevronDownIcon size={12} />
            </button>
          </div>

          {queuedCount > 0 ? (
            <span className="dock-summary">
              待解 {queuedCount} 项 · {humanBytes(queuedSize)}
            </span>
          ) : null}
        </div>

        <div className="dock-right">
          {!running ? (
            <>
              {retryableCount > 0 ? (
                <button type="button" className="btn-soft" onClick={onRetryFailed}>
                  <RefreshIcon size={13} />
                  <span>重试异常 ({retryableCount})</span>
                </button>
              ) : null}
              <button
                type="button"
                className="btn-primary"
                disabled={queuedCount === 0}
                onClick={() => {
                  setPopover(null);
                  onStart();
                }}
              >
                开始解压{queuedCount > 0 ? ` (${queuedCount})` : ""}
              </button>
            </>
          ) : (
            <>
              {paused ? (
                <button type="button" className="btn-soft" onClick={onResume}>
                  继续
                </button>
              ) : (
                <button type="button" className="btn-soft" onClick={onPause}>
                  暂停
                </button>
              )}
              <button type="button" className="btn-danger-soft" onClick={onCancel}>
                取消
              </button>
            </>
          )}
        </div>
      </footer>
    </div>
  );
}
