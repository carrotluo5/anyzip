import { useMemo, useState } from "react";
import { confirm as confirmDialog } from "@tauri-apps/plugin-dialog";
import type { HistoryRecord } from "../types";
import { formatTimestamp, humanBytes, statusLabel } from "../utils";
import { Drawer } from "./Drawer";
import { FolderIcon, RefreshIcon, SearchIcon, TrashIcon, XIcon } from "./Icons";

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

function statusTone(status: HistoryRecord["status"]): string {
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

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return records.filter((rec) => {
      if (filter === "success" && rec.status !== "success") return false;
      if (filter === "skipped" && rec.status !== "skipped") return false;
      if (
        filter === "issue" &&
        rec.status !== "failed" &&
        rec.status !== "partial_success" &&
        rec.status !== "needs_password" &&
        rec.status !== "cancelled"
      ) {
        return false;
      }
      if (!q) return true;
      return (
        rec.sourceName.toLowerCase().includes(q) ||
        rec.sourcePath.toLowerCase().includes(q) ||
        (rec.destPath ?? "").toLowerCase().includes(q) ||
        (rec.reason ?? "").toLowerCase().includes(q)
      );
    });
  }, [records, query, filter]);

  async function handleClearAll() {
    if (records.length === 0) return;
    const ok = await confirmDialog(
      "清空全部本地解压历史？此操作不会影响 processed.json 跳过记录或已解压文件。",
      { title: "清空解压历史", kind: "warning" },
    );
    if (!ok) return;
    await onClearAll();
  }

  return (
    <Drawer
      open={open}
      title="解压历史"
      subtitle="仅记录结果与路径，绝不保存密码 · 独立于跳过记录"
      width={520}
      onClose={onClose}
      headerExtra={
        <div className="btn-group">
          <button
            type="button"
            className="icon-btn sm"
            onClick={() => void onRefresh()}
            title="刷新历史"
            aria-label="刷新历史"
          >
            <RefreshIcon size={14} />
          </button>
          <button
            type="button"
            className="btn-ghost sm danger"
            disabled={records.length === 0}
            onClick={() => void handleClearAll()}
          >
            <TrashIcon size={13} />
            <span>清空全部</span>
          </button>
        </div>
      }
    >
      <div className="history-toolbar">
        <div className="history-search">
          <SearchIcon size={13} className="muted" />
          <input
            type="text"
            className="input-clean sm history-search-input"
            placeholder="搜索文件名、路径或原因…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
          />
          {query ? (
            <button
              type="button"
              className="icon-btn tiny"
              onClick={() => setQuery("")}
              aria-label="清除搜索"
            >
              <XIcon size={12} />
            </button>
          ) : null}
        </div>

        <div className="filter-pills history-filters">
          {(
            [
              ["all", "全部"],
              ["success", "成功"],
              ["issue", "异常"],
              ["skipped", "已跳过"],
            ] as Array<[HistoryFilter, string]>
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              className={`filter-pill${filter === id ? " active" : ""}${id === "issue" ? " issue" : ""}`}
              onClick={() => setFilter(id)}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {filtered.length === 0 ? (
        <div className="history-empty muted">
          {records.length === 0 ? "暂无解压历史记录" : "没有符合当前筛选条件的记录"}
        </div>
      ) : (
        <div className="history-list">
          {filtered.map((rec) => {
            const revealPath =
              rec.outputs.length === 1
                ? rec.outputs[0]
                : rec.destPath || rec.outputs[0] || null;
            return (
              <div key={rec.id} className="history-card">
                <div className="history-card-head">
                  <div className="history-title-row">
                    <span className={`stat-chip ${statusTone(rec.status)}`}>
                      {statusLabel(rec.status)}
                    </span>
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
                  <span className="history-time muted mono">
                    {formatTimestamp(rec.timestampMs)}
                  </span>
                </div>

                <div className="history-meta muted">
                  <span>{rec.files} 项</span>
                  {rec.skippedFiles > 0 ? <span>· 跳过 {rec.skippedFiles} 项</span> : null}
                  <span>· {humanBytes(rec.bytes)}</span>
                  <span>· {(rec.elapsedMs / 1000).toFixed(2)}s</span>
                </div>

                {rec.destPath ? (
                  <div className="history-path mono-ellipsis" title={rec.destPath}>
                    输出：{rec.destPath}
                  </div>
                ) : null}

                {rec.reason ? (
                  <div className="history-reason" title={rec.reason}>
                    {rec.reason}
                  </div>
                ) : null}

                <div className="history-actions">
                  {revealPath ? (
                    <button
                      type="button"
                      className="btn-pill"
                      onClick={() => void onReveal(revealPath)}
                    >
                      <FolderIcon size={12} />
                      <span>打开输出</span>
                    </button>
                  ) : null}
                  <button
                    type="button"
                    className="btn-pill accent"
                    onClick={() => onReextract(rec.sourcePath)}
                  >
                    <RefreshIcon size={12} />
                    <span>重新解压</span>
                  </button>
                  <button
                    type="button"
                    className="icon-btn sm danger"
                    title="删除此条记录"
                    aria-label="删除"
                    onClick={() => void onRemoveOne(rec.id)}
                  >
                    <TrashIcon size={13} />
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      )}
    </Drawer>
  );
}
