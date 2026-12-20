import { useEffect, useState } from "react";
import type { ConflictPromptDto } from "../types";
import { basename, formatTimestamp, humanBytes } from "../utils";
import { AlertTriangleIcon } from "./Icons";

interface ConflictDialogProps {
  prompt: ConflictPromptDto | null;
  onResolve: (conflictId: number, action: "overwrite" | "skip" | "rename" | "cancel", applyToBatch: boolean) => void;
}

export function ConflictDialog({ prompt, onResolve }: ConflictDialogProps) {
  const [applyToBatch, setApplyToBatch] = useState(false);

  useEffect(() => {
    setApplyToBatch(false);
  }, [prompt?.id]);

  useEffect(() => {
    if (!prompt) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onResolve(prompt.id, "skip", false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [prompt, onResolve]);

  if (!prompt) return null;

  const isTypeConflict = prompt.kind !== "file_vs_file";
  const incomingNewer =
    prompt.incomingMtimeMs != null &&
    prompt.existingMtimeMs != null &&
    prompt.incomingMtimeMs > prompt.existingMtimeMs;
  const existingNewer =
    prompt.incomingMtimeMs != null &&
    prompt.existingMtimeMs != null &&
    prompt.existingMtimeMs > prompt.incomingMtimeMs;
  const incomingLarger = !isTypeConflict && prompt.incomingSize > prompt.existingSize;
  const existingLarger = !isTypeConflict && prompt.existingSize > prompt.incomingSize;

  return (
    <div className="modal-overlay conflict-overlay" role="presentation">
      <div
        className="modal-box conflict-box"
        role="dialog"
        aria-modal="true"
        aria-label="文件冲突处理"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <h4>发现{isTypeConflict ? "类型冲突" : "文件冲突"}</h4>
          <span className="task-tag">{basename(prompt.archivePath)}</span>
        </div>

        <div className="modal-body conflict-body">
          <div className="conflict-path" title={prompt.targetPath}>
            {prompt.targetPath}
          </div>

          {isTypeConflict ? (
            <div className="preview-alert bad">
              <AlertTriangleIcon size={14} />
              <span>
                {prompt.kind === "file_vs_dir"
                  ? "目标已存在同名目录或链接，为保护原有数据已禁止直接覆盖，请选择跳过或自动重命名。"
                  : "目标已存在同名普通文件，无法被目录覆盖，请选择跳过或自动重命名。"}
              </span>
            </div>
          ) : null}

          <div className="conflict-compare">
            <div className="conflict-card">
              <div className="conflict-card-title">目标已有</div>
              <div className="conflict-kv">
                <span className="muted">大小</span>
                <span className="mono">
                  {humanBytes(prompt.existingSize)}
                  {existingLarger ? <em className="conflict-chip ok">较大</em> : null}
                </span>
              </div>
              <div className="conflict-kv">
                <span className="muted">修改时间</span>
                <span className="mono">
                  {formatTimestamp(prompt.existingMtimeMs)}
                  {existingNewer ? <em className="conflict-chip ok">较新</em> : null}
                </span>
              </div>
            </div>

            <div className="conflict-card">
              <div className="conflict-card-title">待解压文件</div>
              <div className="conflict-kv">
                <span className="muted">大小</span>
                <span className="mono">
                  {humanBytes(prompt.incomingSize)}
                  {incomingLarger ? <em className="conflict-chip accent">较大</em> : null}
                </span>
              </div>
              <div className="conflict-kv">
                <span className="muted">修改时间</span>
                <span className="mono">
                  {formatTimestamp(prompt.incomingMtimeMs)}
                  {incomingNewer ? <em className="conflict-chip accent">较新</em> : null}
                </span>
              </div>
            </div>
          </div>

          <label className="pill-check conflict-apply-all">
            <input
              type="checkbox"
              checked={applyToBatch}
              onChange={(e) => setApplyToBatch(e.target.checked)}
            />
            <span>对本批次同类冲突应用相同选择</span>
          </label>
        </div>

        <div className="conflict-actions">
          <button
            type="button"
            className="btn-ghost sm"
            onClick={() => onResolve(prompt.id, "cancel", false)}
          >
            取消批次
          </button>
          <div className="btn-group">
            <button
              type="button"
              className="btn-soft sm"
              onClick={() => onResolve(prompt.id, "skip", applyToBatch)}
            >
              跳过（保留原文件）
            </button>
            <button
              type="button"
              className="btn-soft sm"
              onClick={() => onResolve(prompt.id, "rename", applyToBatch)}
            >
              自动重命名
            </button>
            <button
              type="button"
              className="btn-primary sm"
              disabled={isTypeConflict}
              onClick={() => onResolve(prompt.id, "overwrite", applyToBatch)}
            >
              覆盖
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
