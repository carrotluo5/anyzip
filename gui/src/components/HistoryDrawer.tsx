import { type KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import type { HistoryRecord } from "../types";
import { errText, formatTimestamp, humanBytes, statusLabel } from "../utils";
import { Drawer } from "./Drawer";
import {
  AlertTriangleIcon,
  FolderIcon,
  HistoryIcon,
  RefreshIcon,
  SearchIcon,
  TrashIcon,
  XIcon,
} from "./Icons";

type HistoryFilter = "all" | "success" | "issue" | "skipped";

interface HistoryDrawerProps {
  open: boolean;
  records: HistoryRecord[];
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onReveal: (path: string) => Promise<void>;
  onReextract: (path: string) => void;
  onRemoveOne: (id: string) => Promise<void>;
  onClearAll: () => Promise<void>;
}

const FEEDBACK_TIMEOUT_MS = 2600;

function statusTone(status: HistoryRecord["status"]): "ok" | "warn" | "bad" | "muted" {
  switch (status) {
    case "success":
      return "ok";
    case "partial_success":
    case "needs_password":
      return "warn";
    case "failed":
      return "bad";
    default:
      return "muted";
  }
}

function isIssueStatus(status: HistoryRecord["status"]): boolean {
  return (
    status === "failed" ||
    status === "partial_success" ||
    status === "needs_password" ||
    status === "cancelled"
  );
}

function formatDuration(elapsedMs: number): string {
  if (!Number.isFinite(elapsedMs) || elapsedMs < 0) return "0.00s";
  if (elapsedMs < 60_000) return `${(elapsedMs / 1000).toFixed(2)}s`;
  const totalSec = Math.round(elapsedMs / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins < 60) return `${mins}m ${String(secs).padStart(2, "0")}s`;
  const hrs = Math.floor(mins / 60);
  const remMins = mins % 60;
  return `${hrs}h ${String(remMins).padStart(2, "0")}m`;
}

export function HistoryDrawer({
  open,
  records,
  onClose,
  onRefresh,
  onReveal,
  onReextract,
  onRemoveOne,
  onClearAll,
}: HistoryDrawerProps) {
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<HistoryFilter>("all");
  const [confirmingClear, setConfirmingClear] = useState(false);
  const [clearing, setClearing] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const [removingIds, setRemovingIds] = useState<string[]>([]);
  const [revealingId, setRevealingId] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{
    text: string;
    tone: "muted" | "ok" | "bad";
  } | null>(null);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const cancelClearBtnRef = useRef<HTMLButtonElement | null>(null);
  const feedbackTimerRef = useRef<number | null>(null);
  const pendingTimerRef = useRef<number | null>(null);
  const pendingClearCountRef = useRef<number | null>(null);
  const pendingDeleteRef = useRef<{ id: string; name: string } | null>(null);

  const flashFeedback = useCallback(
    (text: string, tone: "muted" | "ok" | "bad" = "muted") => {
      setFeedback({ text, tone });
      if (feedbackTimerRef.current != null) window.clearTimeout(feedbackTimerRef.current);
      feedbackTimerRef.current = window.setTimeout(() => {
        feedbackTimerRef.current = null;
        setFeedback(null);
      }, FEEDBACK_TIMEOUT_MS);
    },
    [],
  );

  useEffect(() => {
    return () => {
      if (feedbackTimerRef.current != null) window.clearTimeout(feedbackTimerRef.current);
      if (pendingTimerRef.current != null) window.clearTimeout(pendingTimerRef.current);
    };
  }, []);

  // Reset inline confirmation and stale pending feedback when drawer closes or empties.
  useEffect(() => {
    if (!open || records.length === 0) {
      setConfirmingClear(false);
    }
    if (!open) {
      pendingClearCountRef.current = null;
      pendingDeleteRef.current = null;
      if (pendingTimerRef.current != null) {
        window.clearTimeout(pendingTimerRef.current);
        pendingTimerRef.current = null;
      }
    }
  }, [open, records.length]);

  // Focus safe "取消" button when inline 2-step confirmation opens.
  useEffect(() => {
    if (!confirmingClear) return;
    const raf = window.requestAnimationFrame(() => {
      cancelClearBtnRef.current?.focus({ preventScroll: true });
    });
    return () => window.cancelAnimationFrame(raf);
  }, [confirmingClear]);

  // Confirm inline clear/delete feedback once parent state actually reflects the removal.
  useEffect(() => {
    if (pendingClearCountRef.current != null && records.length === 0) {
      const count = pendingClearCountRef.current;
      pendingClearCountRef.current = null;
      flashFeedback(`已清空 ${count} 条历史记录`, "ok");
    }
    const pendingDel = pendingDeleteRef.current;
    if (pendingDel && !records.some((rec) => rec.id === pendingDel.id)) {
      pendingDeleteRef.current = null;
      flashFeedback(`已删除：${pendingDel.name}`);
    }
  }, [records, flashFeedback]);

  // Allow Esc to cancel inline clear confirmation before Drawer closes.
  useEffect(() => {
    if (!open || !confirmingClear) return;
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) return;
      if (document.querySelector('[role="dialog"][aria-modal="true"]:not([data-drawer-panel])')) {
        return;
      }
      if (event.key === "Escape") {
        event.preventDefault();
        event.stopPropagation();
        if (!clearing) setConfirmingClear(false);
      }
    };
    window.addEventListener("keydown", onKeyDown, true);
    return () => window.removeEventListener("keydown", onKeyDown, true);
  }, [open, confirmingClear, clearing]);

  const counts = useMemo(() => {
    let success = 0;
    let issue = 0;
    let skipped = 0;
    for (const rec of records) {
      if (rec.status === "success") success += 1;
      else if (rec.status === "skipped") skipped += 1;
      else if (isIssueStatus(rec.status)) issue += 1;
    }
    return { all: records.length, success, issue, skipped };
  }, [records]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return records.filter((rec) => {
      if (filter === "success" && rec.status !== "success") return false;
      if (filter === "skipped" && rec.status !== "skipped") return false;
      if (filter === "issue" && !isIssueStatus(rec.status)) return false;
      if (!q) return true;
      return (
        rec.sourceName.toLowerCase().includes(q) ||
        rec.sourcePath.toLowerCase().includes(q) ||
        (rec.destPath ?? "").toLowerCase().includes(q) ||
        rec.outputs.some((p) => p.toLowerCase().includes(q)) ||
        (rec.reason ?? "").toLowerCase().includes(q)
      );
    });
  }, [records, query, filter]);

  const isFiltered = filter !== "all" || query.trim().length > 0;

  async function handleRefresh() {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await onRefresh();
      flashFeedback("已刷新历史记录");
    } catch (err) {
      flashFeedback("刷新失败：" + errText(err), "bad");
    } finally {
      setRefreshing(false);
    }
  }

  function schedulePendingReset() {
    if (pendingTimerRef.current != null) window.clearTimeout(pendingTimerRef.current);
    pendingTimerRef.current = window.setTimeout(() => {
      pendingTimerRef.current = null;
      pendingClearCountRef.current = null;
      pendingDeleteRef.current = null;
    }, 300);
  }

  async function handleConfirmClearAll() {
    if (clearing || records.length === 0) return;
    pendingClearCountRef.current = records.length;
    setClearing(true);
    try {
      await onClearAll();
      setConfirmingClear(false);
      schedulePendingReset();
    } catch (err) {
      pendingClearCountRef.current = null;
      flashFeedback("清空历史失败：" + errText(err), "bad");
    } finally {
      setClearing(false);
    }
  }

  async function handleReveal(rec: HistoryRecord, revealPath: string) {
    if (revealingId === rec.id) return;
    setRevealingId(rec.id);
    try {
      await onReveal(revealPath);
      flashFeedback(`已请求打开目录：${rec.sourceName}`);
    } catch (err) {
      flashFeedback("打开目录失败：" + errText(err), "bad");
    } finally {
      setRevealingId((cur) => (cur === rec.id ? null : cur));
    }
  }

  async function handleRemoveOne(rec: HistoryRecord) {
    if (removingIds.includes(rec.id)) return;
    pendingDeleteRef.current = { id: rec.id, name: rec.sourceName };
    setRemovingIds((prev) => prev.concat(rec.id));
    try {
      await onRemoveOne(rec.id);
      schedulePendingReset();
    } catch (err) {
      if (pendingDeleteRef.current?.id === rec.id) {
        pendingDeleteRef.current = null;
      }
      flashFeedback("删除失败：" + errText(err), "bad");
    } finally {
      setRemovingIds((prev) => prev.filter((id) => id !== rec.id));
    }
  }

  function handleReextract(rec: HistoryRecord) {
    flashFeedback(`已发起重新解压：${rec.sourceName}`, "ok");
    onReextract(rec.sourcePath);
  }

  function handleSearchKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
    if (event.key === "Escape" && query.length > 0) {
      event.preventDefault();
      event.stopPropagation();
      event.nativeEvent.stopPropagation();
      setQuery("");
    }
  }

  function clearFilters() {
    setQuery("");
    setFilter("all");
  }

  return (
    <Drawer
      open={open}
      title="解压历史"
      subtitle="仅记录结果与路径，绝不保存密码 · 独立于跳过记录"
      width={540}
      onClose={onClose}
      headerExtra={
        <div className="btn-group">
          <button
            type="button"
            className="icon-btn sm"
            onClick={() => void handleRefresh()}
            disabled={refreshing}
            title="刷新历史"
            aria-label="刷新历史"
          >
            <RefreshIcon size={14} className={refreshing ? "drawer-spin" : undefined} />
          </button>
          <button
            type="button"
            className={`btn-ghost sm danger${confirmingClear ? " is-confirming" : ""}`}
            disabled={records.length === 0 || clearing}
            aria-expanded={confirmingClear}
            onClick={() => setConfirmingClear((cur) => !cur)}
          >
            <TrashIcon size={13} />
            <span>{confirmingClear ? "取消清空" : "清空全部"}</span>
          </button>
        </div>
      }
      footer={
        <div className="drawer-foot-meta">
          <span
            className={`drawer-foot-status${feedback ? ` ${feedback.tone}` : ""}`}
            aria-live="polite"
          >
            {feedback ? feedback.text : "不影响 processed.json 跳过记录或已解压文件"}
          </span>
          <span className="drawer-foot-hint mono">
            {isFiltered ? `${filtered.length} / ${records.length}` : `${records.length}`} 条
          </span>
        </div>
      }
    >
      <div className="drawer-stack fill history-layout">
        <div className="history-toolbar">
          <div className="drawer-search-box">
            <span className="drawer-search-icon" aria-hidden="true">
              <SearchIcon size={13} />
            </span>
            <input
              ref={searchInputRef}
              type="search"
              className="drawer-search-input"
              placeholder="搜索文件名、路径或原因…"
              aria-label="搜索解压历史"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={handleSearchKeyDown}
            />
            {query ? (
              <button
                type="button"
                className="icon-btn drawer-search-clear"
                onClick={() => {
                  setQuery("");
                  searchInputRef.current?.focus({ preventScroll: true });
                }}
                aria-label="清除搜索"
                title="清除搜索"
              >
                <XIcon size={12} />
              </button>
            ) : null}
          </div>

          <div className="history-filters-row">
            <div className="history-filters" role="group" aria-label="状态筛选">
              {(
                [
                  ["all", "全部", counts.all],
                  ["success", "成功", counts.success],
                  ["issue", "异常", counts.issue],
                  ["skipped", "已跳过", counts.skipped],
                ] as Array<[HistoryFilter, string, number]>
              ).map(([id, label, count]) => (
                <button
                  key={id}
                  type="button"
                  className={`filter-pill${filter === id ? " active" : ""}${id === "issue" && count > 0 ? " issue" : ""}`}
                  aria-pressed={filter === id}
                  onClick={() => setFilter(id)}
                >
                  <span>{label}</span>
                  <span className="filter-count">{count}</span>
                </button>
              ))}
            </div>
            <span className="history-count-label">
              {isFiltered ? `显示 ${filtered.length} / ${records.length}` : `共 ${records.length} 条`}
            </span>
          </div>
        </div>

        {confirmingClear ? (
          <div
            className="history-confirm-bar"
            role="alertdialog"
            aria-label="确认清空全部历史"
          >
            <div className="history-confirm-text">
              <span className="history-confirm-icon" aria-hidden="true">
                <AlertTriangleIcon size={15} />
              </span>
              <span>
                确定清空全部 <strong>{records.length}</strong> 条历史记录？此操作不会影响跳过记录或已解压文件。
              </span>
            </div>
            <div className="history-confirm-actions">
              <button
                ref={cancelClearBtnRef}
                type="button"
                className="btn-ghost sm"
                disabled={clearing}
                onClick={() => setConfirmingClear(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="btn-danger-soft sm"
                disabled={clearing}
                onClick={() => void handleConfirmClearAll()}
              >
                {clearing ? "清空中…" : "确认清空"}
              </button>
            </div>
          </div>
        ) : null}

        {filtered.length === 0 ? (
          <div className="drawer-empty-state">
            <span className="drawer-empty-icon" aria-hidden="true">
              {records.length === 0 ? <HistoryIcon size={18} /> : <SearchIcon size={18} />}
            </span>
            <div className="drawer-empty-title">
              {records.length === 0 ? "暂无解压历史记录" : "没有符合当前筛选条件的记录"}
            </div>
            <div className="drawer-empty-sub">
              {records.length === 0
                ? "完成解压任务后，结果、耗时与输出路径会自动记录在这里。"
                : "可以清空搜索关键词或切回「全部」状态查看历史记录。"}
            </div>
            {isFiltered ? (
              <button
                type="button"
                className="btn-pill drawer-empty-action"
                onClick={clearFilters}
              >
                清除筛选
              </button>
            ) : null}
          </div>
        ) : (
          <div className="history-list" role="list" aria-label="解压历史列表">
            {filtered.map((rec) => {
              const tone = statusTone(rec.status);
              const revealPath =
                rec.outputs.length === 1
                  ? rec.outputs[0]
                  : rec.destPath || rec.outputs[0] || null;
              const displayPath = rec.destPath || rec.outputs[0] || null;
              const isRemoving = removingIds.includes(rec.id);
              const isRevealing = revealingId === rec.id;

              return (
                <article
                  key={rec.id}
                  role="listitem"
                  className={`history-card tone-${tone}${isRemoving ? " is-removing" : ""}`}
                >
                  <div className="history-card-head">
                    <div className="history-title-row">
                      <span className={`stat-chip ${tone}`}>{statusLabel(rec.status)}</span>
                      <span className="history-name" title={rec.sourcePath}>
                        {rec.sourceName}
                      </span>
                      {rec.relatedCount > 1 ? (
                        <span className="task-tag">分卷 {rec.relatedCount}</span>
                      ) : null}
                      {rec.sourceWindow === "quick" ? (
                        <span className="task-tag">小窗</span>
                      ) : null}
                    </div>
                    <span className="history-time mono" title={formatTimestamp(rec.timestampMs)}>
                      {formatTimestamp(rec.timestampMs)}
                    </span>
                  </div>

                  <div className="history-meta">
                    <span>{rec.files} 项</span>
                    {rec.skippedFiles > 0 ? (
                      <>
                        <span className="history-meta-sep" aria-hidden="true">
                          ·
                        </span>
                        <span>跳过 {rec.skippedFiles} 项</span>
                      </>
                    ) : null}
                    <span className="history-meta-sep" aria-hidden="true">
                      ·
                    </span>
                    <span>{humanBytes(rec.bytes)}</span>
                    <span className="history-meta-sep" aria-hidden="true">
                      ·
                    </span>
                    <span title={`${Math.round(rec.elapsedMs)} ms`}>
                      {formatDuration(rec.elapsedMs)}
                    </span>
                  </div>

                  {displayPath ? (
                    <div className="history-path-row">
                      <span className="history-path-label">输出</span>
                      <span className="history-path-value mono-ellipsis" title={displayPath}>
                        {displayPath}
                      </span>
                    </div>
                  ) : null}

                  {rec.reason ? (
                    <div
                      className={`history-reason${tone === "bad" ? " tone-bad" : ""}`}
                      title={rec.reason}
                    >
                      {rec.reason}
                    </div>
                  ) : null}

                  <div className="history-actions">
                    {revealPath ? (
                      <button
                        type="button"
                        className="btn-pill"
                        disabled={isRevealing || isRemoving}
                        title={`打开输出位置：${revealPath}`}
                        onClick={() => void handleReveal(rec, revealPath)}
                      >
                        <FolderIcon size={12} />
                        <span>打开目录</span>
                      </button>
                    ) : null}
                    <button
                      type="button"
                      className="btn-pill accent"
                      disabled={isRemoving}
                      title={`重新解压：${rec.sourcePath}`}
                      onClick={() => handleReextract(rec)}
                    >
                      <RefreshIcon size={12} />
                      <span>重新解压</span>
                    </button>
                    <button
                      type="button"
                      className="icon-btn sm danger"
                      disabled={isRemoving}
                      title="删除此条记录"
                      aria-label={`删除 ${rec.sourceName} 的历史记录`}
                      onClick={() => void handleRemoveOne(rec)}
                    >
                      <TrashIcon size={13} />
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </div>
    </Drawer>
  );
}
