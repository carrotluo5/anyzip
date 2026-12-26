import { memo, useEffect, useRef, useState } from "react";
import { Task } from "../types";
import { isPasswordEmpty, primaryRevealTarget } from "../task-logic";
import {
  CSS_MASK_SUPPORTED,
  humanBytes,
  isComposingKeyEvent,
  kindLabel,
  passwordStateLabel,
  stageLabel,
  statusLabel,
} from "../utils";
import {
  AlertCircleIcon,
  AlertTriangleIcon,
  ArchiveIcon,
  CheckCircleIcon,
  ChevronDownIcon,
  EyeIcon,
  FolderIcon,
  LayersIcon,
  ListTreeIcon,
  LoaderIcon,
  LockIcon,
  PlayIcon,
  RefreshIcon,
  SearchIcon,
  SkipIcon,
  XIcon,
} from "./Icons";

export interface InlinePwDraft {
  value: string;
  show: boolean;
  remember: boolean;
}

export interface TaskRowProps {
  task: Task;
  running: boolean;
  pwOpenControlled?: boolean;
  pwDraft?: InlinePwDraft;
  resumeDraft?: InlinePwDraft;
  onPwToggle?: (key: string, open: boolean) => void;
  onPwDraftChange?: (key: string, draft: InlinePwDraft | null) => void;
  onResumeDraftChange?: (key: string, draft: InlinePwDraft | null) => void;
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
}

function taskTone(
  task: Task,
): "queued" | "running" | "success" | "partial_success" | "needs_password" | "failed" | "muted" {
  if (task.phase === "queued") return "queued";
  if (task.phase === "running") return "running";
  switch (task.status) {
    case "success":
      return "success";
    case "partial_success":
      return "partial_success";
    case "needs_password":
      return "needs_password";
    case "failed":
      return "failed";
    default:
      return "muted";
  }
}

function renderStatusIcon(tone: ReturnType<typeof taskTone>) {
  switch (tone) {
    case "running":
      return <LoaderIcon size={16} className="spin" />;
    case "success":
      return <CheckCircleIcon size={16} />;
    case "partial_success":
      return <AlertTriangleIcon size={16} />;
    case "needs_password":
      return <LockIcon size={15} />;
    case "failed":
      return <AlertCircleIcon size={16} />;
    case "muted":
      return <SkipIcon size={15} />;
    default:
      return <ArchiveIcon size={16} />;
  }
}

export const TaskRow = memo(function TaskRow({
  task,
  running,
  pwOpenControlled,
  pwDraft,
  resumeDraft,
  onPwToggle,
  onPwDraftChange,
  onResumeDraftChange,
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
}: TaskRowProps) {
  const [pwOpenLocal, setPwOpenLocal] = useState(false);
  const [inlinePwLocal, setInlinePwLocal] = useState("");
  const [showPwLocal, setShowPwLocal] = useState(false);
  const [rememberPwLocal, setRememberPwLocal] = useState(false);
  const [resumePwLocal, setResumePwLocal] = useState("");
  const [resumeShowPwLocal, setResumeShowPwLocal] = useState(false);
  const [resumeRememberLocal, setResumeRememberLocal] = useState(false);
  const pwInputRef = useRef<HTMLInputElement | null>(null);

  const pwOpen = pwOpenControlled ?? pwOpenLocal;
  const inlinePw = pwDraft?.value ?? inlinePwLocal;
  const showPw = pwDraft?.show ?? showPwLocal;
  const rememberPw = pwDraft?.remember ?? rememberPwLocal;

  const resumePw = resumeDraft?.value ?? resumePwLocal;
  const resumeShowPw = resumeDraft?.show ?? resumeShowPwLocal;
  const resumeRemember = resumeDraft?.remember ?? resumeRememberLocal;

  const setResumePw = (val: string) => {
    if (onResumeDraftChange) {
      onResumeDraftChange(task.key, { value: val, show: resumeShowPw, remember: resumeRemember });
    } else {
      setResumePwLocal(val);
    }
  };
  const setResumeShowPw = (val: boolean) => {
    if (onResumeDraftChange) {
      onResumeDraftChange(task.key, { value: resumePw, show: val, remember: resumeRemember });
    } else {
      setResumeShowPwLocal(val);
    }
  };
  const setResumeRemember = (val: boolean) => {
    if (onResumeDraftChange) {
      onResumeDraftChange(task.key, { value: resumePw, show: resumeShowPw, remember: val });
    } else {
      setResumeRememberLocal(val);
    }
  };
  const clearResumeDraft = () => {
    if (onResumeDraftChange) {
      onResumeDraftChange(task.key, null);
    }
    setResumePwLocal("");
    setResumeShowPwLocal(false);
    setResumeRememberLocal(false);
  };

  const clearInlinePwDraft = () => {
    if (onPwDraftChange) {
      onPwDraftChange(task.key, null);
    }
    setInlinePwLocal("");
    setShowPwLocal(false);
    setRememberPwLocal(false);
  };

  const cancelInlinePw = () => {
    clearInlinePwDraft();
    setPwOpen(false);
  };

  const setPwOpen = (next: boolean) => {
    if (onPwToggle) onPwToggle(task.key, next);
    else setPwOpenLocal(next);
  };
  const setInlinePw = (val: string) => {
    if (onPwDraftChange) onPwDraftChange(task.key, { value: val, show: showPw, remember: rememberPw });
    else setInlinePwLocal(val);
  };
  const setShowPw = (val: boolean) => {
    if (onPwDraftChange) onPwDraftChange(task.key, { value: inlinePw, show: val, remember: rememberPw });
    else setShowPwLocal(val);
  };
  const setRememberPw = (val: boolean) => {
    if (onPwDraftChange) onPwDraftChange(task.key, { value: inlinePw, show: showPw, remember: val });
    else setRememberPwLocal(val);
  };

  const detection = task.detection ?? null;
  const size = task.size ?? detection?.size ?? null;
  const warnings = task.warnings ?? [];
  const warningsOpen = task.warningsOpen === true && warnings.length > 0;
  const splitGroup = task.splitGroup ?? null;
  const volumesOpen = task.volumesOpen === true && Boolean(splitGroup && splitGroup.volumes.length > 0);
  const nestedPending = task.phase === "done" ? (task.nestedPending ?? null) : null;
  const tone = taskTone(task);

  const isNeedsPassword = task.phase === "done" && task.status === "needs_password";
  const isRetryable = task.phase === "done" && (task.status === "failed" || task.status === "cancelled");
  const isReextract =
    task.phase === "done" &&
    (task.status === "success" ||
      task.status === "partial_success" ||
      task.status === "skipped");
  const revealTarget = task.phase === "done" ? primaryRevealTarget(task) : null;
  const showInlinePw = pwOpen && isNeedsPassword && !running;

  useEffect(() => {
    if (showInlinePw) {
      pwInputRef.current?.focus();
    }
  }, [showInlinePw]);

  const formatTag = detection
    ? detection.format && detection.kind === "archive"
      ? detection.format.toUpperCase()
      : `${kindLabel(detection.kind)}${detection.format ? ` · ${detection.format}` : ""}`
    : null;

  const metaParts: string[] = [];
  if (size != null) metaParts.push(humanBytes(size));

  if (task.phase === "queued") {
    metaParts.push(detection ? passwordStateLabel(detection.password_state) : "等待解压");
  } else if (task.phase === "running") {
    const stage = stageLabel(task.stage);
    metaParts.push(task.stageDetail ? `${stage} · ${task.stageDetail}` : stage);
    if (task.line) metaParts.push(task.line);
  } else {
    if (task.status === "success") {
      metaParts.push(`${task.files ?? 0} 项`);
      metaParts.push(`解出 ${humanBytes(task.bytes ?? 0)}`);
      metaParts.push(`${((task.elapsed_ms ?? 0) / 1000).toFixed(2)}s`);
      if (task.reason) metaParts.push(task.reason);
    } else if (task.status === "partial_success") {
      metaParts.push("部分成功");
      metaParts.push(`写入 ${task.files ?? 0} 项`);
      if ((task.skipped_files ?? 0) > 0) {
        metaParts.push(`跳过 ${task.skipped_files} 项`);
      }
      metaParts.push(`解出 ${humanBytes(task.bytes ?? 0)}`);
      if (task.reason) metaParts.push(task.reason);
    } else if (task.status === "skipped") {
      if ((task.skipped_files ?? 0) > 0) {
        metaParts.push(`跳过 ${task.skipped_files} 项`);
      }
      metaParts.push(task.reason ?? "已跳过");
    } else {
      metaParts.push(statusLabel(task.status));
      if (task.reason) metaParts.push(task.reason);
    }
  }

  function submitInlinePassword() {
    if (running || isPasswordEmpty(inlinePw)) return;
    onRetryWithPassword(task.path, inlinePw, rememberPw);
    setPwOpen(false);
    clearInlinePwDraft();
  }

  const rowStyle =
    task.phase === "running" && task.percent != null
      ? ({ "--row-progress": `${Math.max(0, Math.min(100, task.percent))}%` } as React.CSSProperties)
      : undefined;

  return (
    <div
      className={`task-item tone-${tone}${warningsOpen || showInlinePw || volumesOpen || Boolean(nestedPending) ? " expanded" : ""}`}
      onContextMenu={onContextMenu ? (e) => onContextMenu(e, task) : undefined}
    >
      <div className="task-row" style={rowStyle}>
        <div className={`task-icon tone-${tone}`}>{renderStatusIcon(tone)}</div>

        <div className="task-main">
          <div className="task-line1">
            <span className="task-name" title={task.path}>
              {task.name}
            </span>
            {formatTag ? (
              <span className="task-tag" title={detection?.notes.join("；") || undefined}>
                {formatTag}
              </span>
            ) : null}
            {splitGroup ? (
              <button
                type="button"
                className={`split-chip${splitGroup.missingHint ? " warn" : ""}${volumesOpen ? " open" : ""}`}
                aria-expanded={volumesOpen}
                onClick={() => onToggleVolumes(task.key)}
                title={splitGroup.missingHint ?? "点击展开/收起分卷列表"}
              >
                <LayersIcon size={11} />
                <span>
                  {splitGroup.missingHint
                    ? splitGroup.missingFirst
                      ? "缺首卷"
                      : splitGroup.expectedVolumes
                        ? `缺卷 ${splitGroup.volumes.length}/${splitGroup.expectedVolumes}`
                        : "缺卷"
                    : `分卷 · ${splitGroup.volumes.length} 卷`}
                </span>
                <ChevronDownIcon size={11} className={volumesOpen ? "rot180" : ""} />
              </button>
            ) : null}
            {task.phase === "queued" && detection?.password_state === "needs_password" ? (
              <span className="task-tag warn">需密码</span>
            ) : null}
          </div>

          <div className="task-line2">
            <span className="task-meta" title={metaParts.join(" · ")}>
              {metaParts.join(" · ")}
            </span>
            {splitGroup?.missingHint && !task.reason?.includes(splitGroup.missingHint) ? (
              <span className="split-missing-note" title={splitGroup.missingHint}>
                {splitGroup.missingHint}
              </span>
            ) : null}
            {warnings.length > 0 ? (
              <button
                type="button"
                className={`warn-chip${warningsOpen ? " open" : ""}`}
                aria-expanded={warningsOpen}
                onClick={() => onToggleWarnings(task.key)}
              >
                <AlertTriangleIcon size={12} />
                <span>警告 {warnings.length}</span>
                <ChevronDownIcon size={12} className={warningsOpen ? "rot180" : ""} />
              </button>
            ) : null}
          </div>
        </div>

        <div className="task-right">
          {task.phase === "running" ? (
            <div className="task-prog" title={task.percent != null ? `${task.percent}%` : "处理中"}>
              <div className="task-prog-track">
                <div
                  className={`task-prog-fill${task.percent == null ? " indeterminate" : ""}`}
                  style={task.percent != null ? { width: `${task.percent}%` } : undefined}
                />
              </div>
              <span className="task-prog-pct">{task.percent != null ? `${task.percent}%` : "—"}</span>
            </div>
          ) : null}

          <div className="task-actions">
            {isNeedsPassword ? (
              <button
                type="button"
                className="btn-pill warn"
                disabled={running}
                onClick={() => setPwOpen(!pwOpen)}
              >
                <LockIcon size={12} />
                <span>{showInlinePw ? "收起" : "输密码"}</span>
              </button>
            ) : null}

            {isRetryable ? (
              <button
                type="button"
                className="btn-pill accent"
                disabled={running}
                onClick={() => onRetry(task.path)}
              >
                <RefreshIcon size={12} />
                <span>重试</span>
              </button>
            ) : null}

            {revealTarget ? (
              <button
                type="button"
                className="btn-pill"
                onClick={() => onReveal(revealTarget)}
                title={revealTarget}
              >
                <FolderIcon size={12} />
                <span>定位</span>
              </button>
            ) : null}

            <div className="task-hover-actions">
              <button
                type="button"
                className="icon-btn sm"
                onClick={() => onPreview(task.path)}
                title="解压前预览内容"
                aria-label="预览内容"
              >
                <ListTreeIcon size={14} />
              </button>

              {task.phase === "queued" ? (
                <button
                  type="button"
                  className="icon-btn sm"
                  onClick={() => onInspect(task.path)}
                  title="探测格式与加密状态"
                  aria-label="探测格式与加密状态"
                >
                  <SearchIcon size={14} />
                </button>
              ) : null}

              {isReextract ? (
                <button
                  type="button"
                  className="icon-btn sm"
                  disabled={running}
                  onClick={() => onReextract(task.path)}
                  title="重新解压（忽略跳过记录）"
                  aria-label="重新解压"
                >
                  <RefreshIcon size={14} />
                </button>
              ) : null}

              {task.phase !== "running" ? (
                <button
                  type="button"
                  className="icon-btn sm danger"
                  disabled={running}
                  onClick={() => onRemove(task.key)}
                  title="从列表移除"
                  aria-label="移除"
                >
                  <XIcon size={14} />
                </button>
              ) : null}
            </div>
          </div>
        </div>
      </div>

      {showInlinePw ? (
        <div className="task-inline-pw">
          <div className="pw-field compact">
            <input
              ref={pwInputRef}
              className={"input-clean sm" + (!showPw && CSS_MASK_SUPPORTED ? " masked" : "")}
              type={showPw || CSS_MASK_SUPPORTED ? "text" : "password"}
              autoComplete="off"
              spellCheck={false}
              placeholder={`为 ${task.name} 输入密码…`}
              value={inlinePw}
              onChange={(e) => setInlinePw(e.target.value)}
              onKeyDown={(e) => {
                if (isComposingKeyEvent(e)) return;
                if (e.key === "Enter") {
                  e.stopPropagation();
                  submitInlinePassword();
                } else if (e.key === "Escape") {
                  e.stopPropagation();
                  cancelInlinePw();
                }
              }}
            />
            <button
              type="button"
              className="icon-btn sm"
              onClick={() => setShowPw(!showPw)}
              title={showPw ? "隐藏密码" : "显示密码"}
              aria-label={showPw ? "隐藏密码" : "显示密码"}
            >
              <EyeIcon off={showPw} size={13} />
            </button>
          </div>

          <label className="pill-check small">
            <input
              type="checkbox"
              checked={rememberPw}
              onChange={(e) => setRememberPw(e.target.checked)}
            />
            <span>存入密码库</span>
          </label>

          <button
            type="button"
            className="btn-primary sm"
            disabled={isPasswordEmpty(inlinePw)}
            onClick={submitInlinePassword}
          >
            重试解压
          </button>
          <button type="button" className="btn-ghost sm" onClick={cancelInlinePw}>
            取消
          </button>
        </div>
      ) : null}

      {volumesOpen && splitGroup ? (
        <div className="task-volumes">
          <div className="task-volumes-head">
            <span>
              分卷明细（共 {splitGroup.volumes.length} 卷 · {humanBytes(splitGroup.totalBytes)}）
            </span>
            {splitGroup.missingHint ? (
              <span className="warn">{splitGroup.missingHint}</span>
            ) : null}
          </div>
          <ul>
            {splitGroup.volumes.map((vol) => (
              <li key={vol.path}>
                <span className="vol-idx mono">#{vol.index}</span>
                <span className="mono-ellipsis" title={vol.path}>
                  {vol.name}
                </span>
                <span className="muted mono">{humanBytes(vol.size)}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      {nestedPending ? (
        <div className="task-nested-resume">
          <div className="nested-resume-head">
            <span className="task-tag warn">第 {nestedPending.depth} 层未完成</span>
            <span className="nested-resume-reason" title={nestedPending.reason}>
              {nestedPending.reason}
            </span>
          </div>
          {nestedPending.cause === "needs_password" ? (
            <div className="nested-resume-controls">
              <div className="pw-field compact">
                <input
                  className={"input-clean sm" + (!resumeShowPw && CSS_MASK_SUPPORTED ? " masked" : "")}
                  type={resumeShowPw || CSS_MASK_SUPPORTED ? "text" : "password"}
                  autoComplete="off"
                  spellCheck={false}
                  disabled={running}
                  placeholder="输入内层密码继续解压…"
                  value={resumePw}
                  onChange={(e) => setResumePw(e.target.value)}
                  onKeyDown={(e) => {
                    if (isComposingKeyEvent(e)) return;
                    if (!running && e.key === "Enter" && resumePw.length > 0) {
                      e.stopPropagation();
                      onResumeNested(task, resumePw, resumeRemember);
                      clearResumeDraft();
                    }
                  }}
                />
                <button
                  type="button"
                  className="icon-btn sm"
                  disabled={running}
                  onClick={() => setResumeShowPw(!resumeShowPw)}
                  aria-label={resumeShowPw ? "隐藏密码" : "显示密码"}
                >
                  <EyeIcon off={resumeShowPw} size={13} />
                </button>
              </div>
              <label className="pill-check small">
                <input
                  type="checkbox"
                  disabled={running}
                  checked={resumeRemember}
                  onChange={(e) => setResumeRemember(e.target.checked)}
                />
                <span>记住</span>
              </label>
              <button
                type="button"
                className="btn-primary sm"
                disabled={running || isPasswordEmpty(resumePw)}
                onClick={() => {
                  onResumeNested(task, resumePw, resumeRemember);
                  clearResumeDraft();
                }}
              >
                <PlayIcon size={11} />
                <span>继续解压内层</span>
              </button>
              <button
                type="button"
                className="btn-ghost sm"
                disabled={running}
                onClick={() => {
                  clearResumeDraft();
                  onReextract(task.path);
                }}
              >
                重新开始
              </button>
            </div>
          ) : (
            <div className="nested-resume-controls">
              {nestedPending.cause === "missing_volume" ? (
                <button
                  type="button"
                  className="btn-soft sm"
                  disabled={running}
                  onClick={() => onReveal(nestedPending.destDir)}
                >
                  <FolderIcon size={12} />
                  <span>打开中间目录补齐分卷</span>
                </button>
              ) : null}
              <button
                type="button"
                className="btn-primary sm"
                disabled={running}
                onClick={() => onResumeNested(task, null, false)}
              >
                <PlayIcon size={11} />
                <span>继续解压内层</span>
              </button>
              <button
                type="button"
                className="btn-ghost sm"
                disabled={running}
                onClick={() => {
                  clearResumeDraft();
                  onReextract(task.path);
                }}
              >
                重新开始
              </button>
            </div>
          )}
        </div>
      ) : null}

      {warningsOpen ? (
        <div className="task-warnings">
          <div className="task-warnings-title">警告详情（{warnings.length}）</div>
          <ul>
            {warnings.map((warning, index) => (
              <li key={index}>{warning}</li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
});
