import { useCallback, useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import type {
  LayoutMode,
  PreviewChildrenPage,
  PreviewConflictKind,
  PreviewErrorPayload,
  PreviewNodeDto,
  PreviewProgressPayload,
  PreviewSummaryDto,
} from "../types";
import { CSS_MASK_SUPPORTED, errText, humanBytes, isComposingKeyEvent, kindLabel } from "../utils";
import { Drawer } from "./Drawer";
import {
  AlertTriangleIcon,
  ChevronDownIcon,
  EyeIcon,
  FileIcon,
  FolderIcon,
  LoaderIcon,
  LockIcon,
} from "./Icons";

interface PreviewDrawerProps {
  open: boolean;
  path: string | null;
  layout: LayoutMode;
  outputRoot: string | null;
  running?: boolean;
  onClose: () => void;
  onExtractNow: (path: string, passwordOverride?: string | null) => void;
}

interface FolderCache {
  nodes: PreviewNodeDto[];
  total: number;
  hasMore: boolean;
  loading: boolean;
}

const PAGE_SIZE = 200;

function conflictBadgeLabel(conflict: PreviewConflictKind | null | undefined): string | null {
  switch (conflict) {
    case "type_conflict":
      return "类型冲突";
    case "file_exists":
      return "将冲突";
    case "dir_exists":
      return "同名目录";
    default:
      return null;
  }
}

export function PreviewDrawer({
  open,
  path,
  layout,
  outputRoot,
  running = false,
  onClose,
  onExtractNow,
}: PreviewDrawerProps) {
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState<{ scanned: number; totalBytes: number } | null>(null);
  const [summary, setSummary] = useState<PreviewSummaryDto | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());
  const [folderCache, setFolderCache] = useState<Map<string, FolderCache>>(() => new Map());
  const [showConflicts, setShowConflicts] = useState(false);
  const [pw, setPw] = useState("");
  const [showPw, setShowPw] = useState(false);

  const activeIdRef = useRef<number | null>(null);
  const requestSeqRef = useRef(0);
  const loadingRef = useRef(false);
  const pendingAttemptPwRef = useRef<string | null>(null);
  const unlockedPwRef = useRef<string | null>(null);

  useEffect(() => {
    loadingRef.current = loading;
  }, [loading]);

  const cleanupSession = useCallback(() => {
    requestSeqRef.current += 1;
    pendingAttemptPwRef.current = null;
    unlockedPwRef.current = null;
    const id = activeIdRef.current;
    const wasLoading = loadingRef.current;
    activeIdRef.current = null;
    if (id != null) {
      if (wasLoading) {
        void invoke("cancel_preview", { previewId: id }).catch(() => {});
      }
      void invoke("close_preview", { previewId: id }).catch(() => {});
    }
  }, []);

  const startPreview = useCallback(
    async (targetPath: string, passwordOverride?: string | null) => {
      cleanupSession();
      pendingAttemptPwRef.current =
        passwordOverride && passwordOverride.length > 0 ? passwordOverride : null;
      const seq = requestSeqRef.current;
      loadingRef.current = true;
      setLoading(true);
      setProgress({ scanned: 0, totalBytes: 0 });
      setSummary(null);
      setErrorMsg(null);
      setExpanded(new Set());
      setFolderCache(new Map());
      setShowConflicts(false);

      try {
        const previewId = await invoke<number>("start_preview", {
          path: targetPath,
          password: passwordOverride ?? null,
          layout,
          outputRoot,
        });
        if (seq !== requestSeqRef.current) {
          void invoke("cancel_preview", { previewId }).catch(() => {});
          void invoke("close_preview", { previewId }).catch(() => {});
          return;
        }
        activeIdRef.current = previewId;
      } catch (err) {
        if (seq !== requestSeqRef.current) return;
        loadingRef.current = false;
        setLoading(false);
        setProgress(null);
        setErrorMsg(errText(err));
      }
    },
    [cleanupSession, layout, outputRoot],
  );

  useEffect(() => {
    let disposed = false;
    const unsubs: Array<() => void> = [];
    (async () => {
      try {
        const uProg = await listen<PreviewProgressPayload>("anyzip://preview-progress", (ev) => {
          if (disposed || ev.payload.previewId !== activeIdRef.current) return;
          setProgress({ scanned: ev.payload.scanned, totalBytes: ev.payload.totalBytes });
        });
        if (disposed) uProg();
        else unsubs.push(uProg);

        const uReady = await listen<PreviewSummaryDto>("anyzip://preview-ready", (ev) => {
          if (disposed || ev.payload.previewId !== activeIdRef.current) return;
          const s = ev.payload;
          unlockedPwRef.current = s.needsPassword ? null : pendingAttemptPwRef.current;
          setSummary(s);
          setLoading(false);
          setProgress(null);
          setErrorMsg(null);
          const rootCache = new Map<string, FolderCache>();
          rootCache.set("", {
            nodes: s.rootChildren,
            total: s.rootTotal,
            hasMore: s.rootHasMore,
            loading: false,
          });
          setFolderCache(rootCache);
        });
        if (disposed) uReady();
        else unsubs.push(uReady);

        const uErr = await listen<PreviewErrorPayload>("anyzip://preview-error", (ev) => {
          if (disposed || ev.payload.previewId !== activeIdRef.current) return;
          pendingAttemptPwRef.current = null;
          unlockedPwRef.current = null;
          setLoading(false);
          setProgress(null);
          setErrorMsg(ev.payload.cancelled ? "已取消预览" : ev.payload.message);
        });
        if (disposed) uErr();
        else unsubs.push(uErr);
      } catch {
        /* outside tauri */
      }
    })();

    return () => {
      disposed = true;
      for (const fn of unsubs) fn();
    };
  }, []);

  useEffect(() => {
    if (open && path) {
      setPw("");
      setShowPw(false);
      void startPreview(path, null);
    } else if (!open) {
      cleanupSession();
      loadingRef.current = false;
      setSummary(null);
      setErrorMsg(null);
      setLoading(false);
      setProgress(null);
      setExpanded(new Set());
      setFolderCache(new Map());
      setShowConflicts(false);
      setPw("");
      setShowPw(false);
    }
  }, [open, path, startPreview, cleanupSession]);

  useEffect(() => {
    return () => {
      cleanupSession();
    };
  }, [cleanupSession]);

  const handleCancel = useCallback(() => {
    const id = activeIdRef.current;
    if (id != null) {
      void invoke("cancel_preview", { previewId: id }).catch(() => {});
    }
  }, []);

  const loadChildren = useCallback(
    async (parentPath: string, offset: number) => {
      const previewId = activeIdRef.current;
      if (previewId == null) return;
      setFolderCache((prev) => {
        const next = new Map(prev);
        const cur = next.get(parentPath) ?? {
          nodes: [],
          total: 0,
          hasMore: false,
          loading: false,
        };
        next.set(parentPath, { ...cur, loading: true });
        return next;
      });
      try {
        const page = await invoke<PreviewChildrenPage>("preview_list_children", {
          previewId,
          parentPath,
          offset,
          limit: PAGE_SIZE,
        });
        if (activeIdRef.current !== previewId) return;
        setFolderCache((prev) => {
          const next = new Map(prev);
          const cur = next.get(parentPath);
          const mergedNodes =
            offset > 0 && cur ? cur.nodes.concat(page.nodes) : page.nodes;
          next.set(parentPath, {
            nodes: mergedNodes,
            total: page.total,
            hasMore: page.hasMore,
            loading: false,
          });
          return next;
        });
      } catch (err) {
        if (activeIdRef.current !== previewId) return;
        setFolderCache((prev) => {
          const next = new Map(prev);
          const cur = next.get(parentPath);
          if (cur) next.set(parentPath, { ...cur, loading: false });
          return next;
        });
        setErrorMsg(errText(err));
      }
    },
    [],
  );

  const toggleFolder = useCallback(
    (nodePath: string) => {
      const willOpen = !expanded.has(nodePath);
      setExpanded((prev) => {
        const next = new Set(prev);
        if (next.has(nodePath)) next.delete(nodePath);
        else next.add(nodePath);
        return next;
      });
      if (willOpen && !folderCache.has(nodePath)) {
        void loadChildren(nodePath, 0);
      }
    },
    [expanded, folderCache, loadChildren],
  );

  function renderTreeRows(parentPath: string, depth: number): React.ReactNode {
    const bucket = folderCache.get(parentPath);
    if (!bucket) return null;
    return (
      <>
        {bucket.nodes.map((node) => {
          const isOpen = expanded.has(node.path);
          const badge = conflictBadgeLabel(node.conflict);
          return (
            <div key={node.path}>
              <div
                className={`preview-node${node.isDir ? " dir" : ""}${node.conflict === "type_conflict" ? " conflict-type" : node.conflict === "file_exists" ? " conflict-file" : ""}`}
                style={{ paddingLeft: `${10 + depth * 18}px` }}
                onClick={node.isDir ? () => toggleFolder(node.path) : undefined}
                onKeyDown={
                  node.isDir
                    ? (e) => {
                        if (e.key === "Enter" || e.key === " ") {
                          e.preventDefault();
                          toggleFolder(node.path);
                        }
                      }
                    : undefined
                }
                role={node.isDir ? "button" : undefined}
                tabIndex={node.isDir ? 0 : undefined}
                aria-expanded={node.isDir ? isOpen : undefined}
              >
                <span className="preview-node-lead">
                  {node.isDir ? (
                    <ChevronDownIcon
                      size={12}
                      className={`preview-chev${isOpen ? " open" : ""}`}
                    />
                  ) : (
                    <span className="preview-chev-spacer" />
                  )}
                  {node.isDir ? <FolderIcon size={13} /> : <FileIcon size={13} />}
                </span>
                <span className="preview-node-name" title={node.path}>
                  {node.name}
                </span>
                {node.encrypted ? (
                  <span className="preview-mini-icon" title="已加密">
                    <LockIcon size={11} />
                  </span>
                ) : null}
                {badge ? (
                  <span
                    className={`preview-badge${node.conflict === "type_conflict" ? " bad" : node.conflict === "file_exists" ? " warn" : " muted"}`}
                  >
                    {badge}
                  </span>
                ) : null}
                <span className="preview-node-size mono">
                  {node.isDir ? `${node.fileCount} 项 · ${humanBytes(node.size)}` : humanBytes(node.size)}
                </span>
              </div>
              {node.isDir && isOpen ? (
                <>
                  {renderTreeRows(node.path, depth + 1)}
                  {folderCache.get(node.path)?.loading ? (
                    <div
                      className="preview-loading-row muted"
                      style={{ paddingLeft: `${28 + depth * 18}px` }}
                    >
                      <LoaderIcon size={12} className="spin" />
                      <span>正在加载子目录…</span>
                    </div>
                  ) : null}
                </>
              ) : null}
            </div>
          );
        })}
        {bucket.hasMore ? (
          <button
            type="button"
            className="preview-more-btn"
            style={{ paddingLeft: `${28 + depth * 18}px` }}
            disabled={bucket.loading}
            onClick={() => void loadChildren(parentPath, bucket.nodes.length)}
          >
            {bucket.loading
              ? "加载中…"
              : `加载更多（已显示 ${bucket.nodes.length} / ${bucket.total}）`}
          </button>
        ) : null}
      </>
    );
  }

  return (
    <Drawer
      open={open}
      title="解压前预览"
      subtitle={path ?? ""}
      width={560}
      onClose={onClose}
      footer={
        <div className="preview-foot">
          <button type="button" className="btn-ghost sm" onClick={onClose}>
            关闭
          </button>
          {path ? (
            <button
              type="button"
              className="btn-primary sm"
              disabled={running}
              title={running ? "当前批次正在运行，请等待完成后再解压" : undefined}
              onClick={() => {
                if (running) return;
                const pwToPass =
                  unlockedPwRef.current ?? (summary?.needsPassword && pw.length > 0 ? pw : null);
                onClose();
                onExtractNow(path, pwToPass);
              }}
            >
              {running ? "当前批次进行中…" : "直接解压此项"}
            </button>
          ) : null}
        </div>
      }
    >
      {loading ? (
        <div className="preview-state-box">
          <LoaderIcon size={20} className="spin" />
          <div className="preview-state-title">正在读取压缩包目录…</div>
          <div className="muted small">
            已扫描 {progress?.scanned ?? 0} 项
            {(progress?.totalBytes ?? 0) > 0 ? ` · ${humanBytes(progress!.totalBytes)}` : ""}
          </div>
          <button type="button" className="btn-soft sm" onClick={handleCancel}>
            取消预览
          </button>
        </div>
      ) : errorMsg ? (
        <div className="preview-state-box error">
          <AlertTriangleIcon size={20} />
          <div className="preview-state-title">{errorMsg}</div>
          {path ? (
            <button type="button" className="btn-soft sm" onClick={() => void startPreview(path, null)}>
              重试预览
            </button>
          ) : null}
        </div>
      ) : summary ? (
        <div className="preview-content">
          <div className="preview-metrics">
            <div className="preview-metric">
              <span className="preview-metric-k">格式</span>
              <span className="preview-metric-v">
                {summary.format ? summary.format.toUpperCase() : kindLabel(summary.kind)}
                {summary.split ? ` · ${summary.split.volumes.length} 卷` : ""}
              </span>
            </div>
            <div className="preview-metric">
              <span className="preview-metric-k">条目数量</span>
              <span className="preview-metric-v mono">
                {summary.needsPassword ? "待解锁" : `${summary.totalFiles} 文件 / ${summary.totalDirs} 目录`}
              </span>
            </div>
            <div className="preview-metric">
              <span className="preview-metric-k">预计占用</span>
              <span className="preview-metric-v mono">
                {summary.needsPassword
                  ? "—"
                  : summary.sizeEstimateScope === "outer_only" || summary.hasNestedArchives
                    ? `${humanBytes(summary.totalUncompressed)}（仅外层，最终占用未知）`
                    : humanBytes(summary.totalUncompressed)}
              </span>
            </div>
            <div className="preview-metric">
              <span className="preview-metric-k">目标可用空间</span>
              <span className={`preview-metric-v mono${summary.spaceWarning ? " bad" : ""}`}>
                {summary.freeSpace != null ? humanBytes(summary.freeSpace) : "未知"}
              </span>
            </div>
          </div>

          <div className="preview-dest-line" title={summary.destRoot}>
            <span className="muted">目标位置：</span>
            <span className="mono-ellipsis">{summary.destRoot}</span>
            {summary.foldered ? <span className="task-tag">新建文件夹</span> : null}
          </div>

          {!summary.needsPassword &&
          (summary.sizeEstimateScope === "outer_only" || summary.hasNestedArchives) ? (
            <div className="preview-alert warn">
              <AlertTriangleIcon size={14} />
              <span>
                仅外层，最终占用未知：包内包含嵌套压缩包，实际解压体积需展开内层后才能确认。
              </span>
            </div>
          ) : null}

          {summary.spaceWarning ? (
            <div className="preview-alert bad">
              <AlertTriangleIcon size={14} />
              <span>
                目标磁盘可用空间可能不足（预计需要 {humanBytes(summary.requiredSpace)}，当前可用{" "}
                {summary.freeSpace != null ? humanBytes(summary.freeSpace) : "未知"}）
              </span>
            </div>
          ) : null}

          {summary.conflictCount > 0 ? (
            <div className="preview-alert warn">
              <AlertTriangleIcon size={14} />
              <span>
                检测到 {summary.conflictCount} 处潜在文件或类型冲突
                {summary.conflictsTruncated ? "（仅统计前 4,000 项）" : ""}
              </span>
              <button
                type="button"
                className="link-btn"
                onClick={() => setShowConflicts((v) => !v)}
              >
                {showConflicts ? "收起清单" : "查看冲突"}
              </button>
            </div>
          ) : null}

          {showConflicts && summary.conflictsSample.length > 0 ? (
            <div className="preview-conflicts-box">
              {summary.conflictsSample.map((c) => (
                <div key={c.path} className="preview-conflict-row">
                  <span
                    className={`preview-badge${c.conflict === "type_conflict" ? " bad" : " warn"}`}
                  >
                    {conflictBadgeLabel(c.conflict)}
                  </span>
                  <span className="mono-ellipsis" title={c.path}>
                    {c.path}
                  </span>
                  <span className="muted mono">
                    {humanBytes(c.size)} / 已有 {c.existingSize != null ? humanBytes(c.existingSize) : "目录"}
                  </span>
                </div>
              ))}
            </div>
          ) : null}

          {summary.needsPassword ? (
            <div className="preview-pw-card">
              <div className="preview-pw-title">
                <LockIcon size={15} />
                <span>{summary.passwordError ?? "此压缩包需要密码才能预览目录"}</span>
              </div>
              <div className="pw-field compact">
                <input
                  className={"input-clean sm" + (!showPw && CSS_MASK_SUPPORTED ? " masked" : "")}
                  type={showPw || CSS_MASK_SUPPORTED ? "text" : "password"}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="输入临时预览密码（不自动保存）"
                  value={pw}
                  onChange={(e) => setPw(e.target.value)}
                  onKeyDown={(e) => {
                    if (isComposingKeyEvent(e)) return;
                    if (e.key === "Enter" && path && pw.length > 0) {
                      void startPreview(path, pw);
                    }
                  }}
                />
                <button
                  type="button"
                  className="icon-btn sm"
                  onClick={() => setShowPw((v) => !v)}
                  aria-label={showPw ? "隐藏密码" : "显示密码"}
                >
                  <EyeIcon off={showPw} size={13} />
                </button>
              </div>
              <div className="preview-pw-actions">
                <button
                  type="button"
                  className="btn-primary sm"
                  disabled={!path || pw.length === 0}
                  onClick={() => path && void startPreview(path, pw)}
                >
                  解锁预览
                </button>
              </div>
            </div>
          ) : (
            <div className="preview-tree">
              {summary.rootChildren.length === 0 ? (
                <div className="preview-empty muted">压缩包内没有可显示的条目</div>
              ) : (
                renderTreeRows("", 0)
              )}
              {summary.treeTruncated ? (
                <div className="preview-truncated muted small">
                  条目过多，目录树仅展示前 100,000 项；文件总数与占用空间仍为精确统计。
                </div>
              ) : null}
            </div>
          )}

          {summary.notes.length > 0 ? (
            <div className="preview-notes">
              {summary.notes.slice(0, 4).map((note, idx) => (
                <div key={idx} className="muted small">
                  · {note}
                </div>
              ))}
            </div>
          ) : null}
        </div>
      ) : null}
    </Drawer>
  );
}
