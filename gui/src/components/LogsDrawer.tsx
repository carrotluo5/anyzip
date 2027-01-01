import { type KeyboardEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Drawer } from "./Drawer";
import {
  CheckCircleIcon,
  ChevronDownIcon,
  CopyIcon,
  FolderIcon,
  LogIcon,
  SearchIcon,
  TrashIcon,
  XIcon,
} from "./Icons";

type LogLevel = "all" | "bad" | "warn" | "ok";
type LineTone = "bad" | "warn" | "ok" | "normal";

interface LogsDrawerProps {
  open: boolean;
  logs: string[];
  canOpenDir: boolean;
  onClose: () => void;
  onCopy: () => void;
  onClear: () => void;
  onOpenDir: () => void;
}

interface ParsedLogLine {
  index: number;
  stamp: string | null;
  body: string;
  searchText: string;
  tone: LineTone;
}

const BOTTOM_STICK_THRESHOLD_PX = 28;
const FEEDBACK_TIMEOUT_MS = 2200;

function lineTone(line: string): LineTone {
  const lower = line.toLowerCase();
  if (
    line.includes("失败") ||
    line.includes("错误") ||
    line.includes("未找到") ||
    line.includes("异常") ||
    lower.includes("[error]")
  ) {
    return "bad";
  }
  if (
    line.includes("部分成功") ||
    line.includes("需密码") ||
    line.includes("警告") ||
    line.includes("跳过") ||
    line.includes("已取消") ||
    line.includes("缺失") ||
    lower.includes("[warn]")
  ) {
    return "warn";
  }
  if (
    line.includes("批次完成") ||
    line.includes("已保存") ||
    line.includes("成功") ||
    line.includes("已添加") ||
    line.includes("已恢复") ||
    line.includes("已开启") ||
    lower.includes("[ok]")
  ) {
    return "ok";
  }
  return "normal";
}

function splitStamp(line: string): { stamp: string | null; body: string } {
  if (line.startsWith("[")) {
    const end = line.indexOf("] ");
    if (end > 0 && end <= 21) {
      return { stamp: line.slice(0, end + 1), body: line.slice(end + 2) };
    }
  }
  return { stamp: null, body: line };
}

export function LogsDrawer({
  open,
  logs,
  canOpenDir,
  onClose,
  onCopy,
  onClear,
  onOpenDir,
}: LogsDrawerProps) {
  const [filter, setFilter] = useState("");
  const [level, setLevel] = useState<LogLevel>("all");
  const [wrapLines, setWrapLines] = useState(true);
  const [showJumpBottom, setShowJumpBottom] = useState(false);
  const [newLinesCount, setNewLinesCount] = useState(0);
  const [copiedFlag, setCopiedFlag] = useState(false);
  const [statusMsg, setStatusMsg] = useState<{ text: string; tone: "muted" | "ok" } | null>(null);

  const boxRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const pinnedRef = useRef(true);
  const prevLogLenRef = useRef(logs.length);
  const prevTailRef = useRef(logs[logs.length - 1] ?? "");
  const copyTimerRef = useRef<number | null>(null);
  const statusTimerRef = useRef<number | null>(null);

  const parsedLogs = useMemo<ParsedLogLine[]>(
    () =>
      logs.map((line, index) => {
        const { stamp, body } = splitStamp(line);
        return {
          index,
          stamp,
          body,
          searchText: line.toLowerCase(),
          tone: lineTone(body),
        };
      }),
    [logs],
  );

  const counts = useMemo(() => {
    let bad = 0;
    let warn = 0;
    let ok = 0;
    for (const entry of parsedLogs) {
      if (entry.tone === "bad") bad += 1;
      else if (entry.tone === "warn") warn += 1;
      else if (entry.tone === "ok") ok += 1;
    }
    return { all: parsedLogs.length, bad, warn, ok };
  }, [parsedLogs]);

  const visibleLogs = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return parsedLogs.filter((entry) => {
      if (level !== "all" && entry.tone !== level) return false;
      if (q && !entry.searchText.includes(q)) return false;
      return true;
    });
  }, [parsedLogs, filter, level]);

  const isFiltered = level !== "all" || filter.trim().length > 0;

  const flashStatus = useCallback((text: string, tone: "muted" | "ok" = "muted") => {
    setStatusMsg({ text, tone });
    if (statusTimerRef.current != null) window.clearTimeout(statusTimerRef.current);
    statusTimerRef.current = window.setTimeout(() => {
      statusTimerRef.current = null;
      setStatusMsg(null);
    }, FEEDBACK_TIMEOUT_MS);
  }, []);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current != null) window.clearTimeout(copyTimerRef.current);
      if (statusTimerRef.current != null) window.clearTimeout(statusTimerRef.current);
    };
  }, []);

  const scrollToBottom = useCallback(() => {
    const el = boxRef.current;
    if (!el) return;
    el.scrollTop = el.scrollHeight;
    pinnedRef.current = true;
    setShowJumpBottom(false);
    setNewLinesCount(0);
  }, []);

  // Always land on the latest entries when opening the drawer.
  useEffect(() => {
    if (!open) return;
    pinnedRef.current = true;
    setShowJumpBottom(false);
    setNewLinesCount(0);
    const raf = window.requestAnimationFrame(() => {
      scrollToBottom();
    });
    return () => window.cancelAnimationFrame(raf);
  }, [open, scrollToBottom]);

  // Smart auto-scroll when new logs arrive; pause if user scrolled up.
  useEffect(() => {
    const prevLen = prevLogLenRef.current;
    const prevTail = prevTailRef.current;
    const nextTail = logs[logs.length - 1] ?? "";
    prevLogLenRef.current = logs.length;
    prevTailRef.current = nextTail;

    if (!open) return;
    if (logs.length === 0) {
      pinnedRef.current = true;
      setShowJumpBottom(false);
      setNewLinesCount(0);
      return;
    }

    if (pinnedRef.current) {
      const raf = window.requestAnimationFrame(() => {
        if (boxRef.current && pinnedRef.current) {
          boxRef.current.scrollTop = boxRef.current.scrollHeight;
        }
      });
      return () => window.cancelAnimationFrame(raf);
    }

    const delta = logs.length > prevLen ? logs.length - prevLen : nextTail !== prevTail ? 1 : 0;
    if (delta > 0) {
      setNewLinesCount((c) => c + delta);
      setShowJumpBottom(true);
    }
  }, [open, logs, visibleLogs.length]);

  function handleScroll() {
    const el = boxRef.current;
    if (!el) return;
    const distanceToBottom = el.scrollHeight - el.scrollTop - el.clientHeight;
    const atBottom = distanceToBottom <= BOTTOM_STICK_THRESHOLD_PX;
    pinnedRef.current = atBottom;
    if (atBottom) {
      setShowJumpBottom(false);
      setNewLinesCount(0);
    } else if (el.scrollHeight > el.clientHeight + 8) {
      setShowJumpBottom(true);
    }
  }

  function handleCopy() {
    onCopy();
    setCopiedFlag(true);
    flashStatus(isFiltered ? "已复制全部日志" : "已复制日志", "ok");
    if (copyTimerRef.current != null) window.clearTimeout(copyTimerRef.current);
    copyTimerRef.current = window.setTimeout(() => {
      copyTimerRef.current = null;
      setCopiedFlag(false);
    }, 1800);
  }

  function handleOpenDir() {
    onOpenDir();
    flashStatus("已请求打开日志目录");
  }

  function handleClear() {
    onClear();
    pinnedRef.current = true;
    setShowJumpBottom(false);
    setNewLinesCount(0);
    flashStatus("已清空当前日志视图（本地文件保留）");
  }

  function handleSearchKeyDown(event: KeyboardEvent<HTMLInputElement>) {
    if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
    if (event.key === "Escape" && filter.length > 0) {
      event.preventDefault();
      event.stopPropagation();
      event.nativeEvent.stopPropagation();
      setFilter("");
    }
  }

  function clearFilters() {
    setFilter("");
    setLevel("all");
  }

  const subtitle = isFiltered
    ? `显示 ${visibleLogs.length} / ${logs.length} 条记录 · 同步写入本地日志`
    : `共 ${logs.length} 条记录 · 同步写入本地日志`;

  return (
    <Drawer
      open={open}
      title="运行日志"
      subtitle={subtitle}
      width={560}
      onClose={onClose}
      headerExtra={
        <div className="btn-group">
          <button
            type="button"
            className={`icon-btn${copiedFlag ? " is-done" : ""}`}
            onClick={handleCopy}
            disabled={logs.length === 0}
            title={isFiltered ? "复制全部日志" : "复制日志"}
            aria-label={isFiltered ? "复制全部日志" : "复制日志"}
          >
            {copiedFlag ? <CheckCircleIcon size={15} /> : <CopyIcon size={15} />}
          </button>
          <button
            type="button"
            className="icon-btn"
            onClick={handleOpenDir}
            disabled={!canOpenDir}
            title="打开日志目录"
            aria-label="打开日志目录"
          >
            <FolderIcon size={15} />
          </button>
          <span className="drawer-head-divider" aria-hidden="true" />
          <button
            type="button"
            className="icon-btn danger"
            onClick={handleClear}
            disabled={logs.length === 0}
            title="清空当前日志视图（不影响本地日志文件）"
            aria-label="清空当前日志视图"
          >
            <TrashIcon size={15} />
          </button>
        </div>
      }
      footer={
        <div className="drawer-foot-meta">
          <span
            className={`drawer-foot-status${statusMsg ? ` ${statusMsg.tone}` : ""}`}
            aria-live="polite"
          >
            {statusMsg
              ? statusMsg.text
              : showJumpBottom
                ? "已暂停自动滚动 · 点击「回到底部」恢复"
                : "视图保留最近 2000 条 · 完整记录见本地日志"}
          </span>
          <span className="drawer-foot-hint mono">{visibleLogs.length} 行</span>
        </div>
      }
    >
      <div className="drawer-stack fill logs-layout">
        <div className="logs-toolbar">
          <div className="drawer-search-box">
            <span className="drawer-search-icon" aria-hidden="true">
              <SearchIcon size={13} />
            </span>
            <input
              ref={searchInputRef}
              type="search"
              className="drawer-search-input"
              placeholder="搜索关键词或路径…"
              aria-label="搜索日志"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              onKeyDown={handleSearchKeyDown}
            />
            {filter ? (
              <button
                type="button"
                className="icon-btn drawer-search-clear"
                onClick={() => {
                  setFilter("");
                  searchInputRef.current?.focus({ preventScroll: true });
                }}
                aria-label="清除搜索关键词"
                title="清除搜索"
              >
                <XIcon size={12} />
              </button>
            ) : null}
          </div>

          <div className="logs-toolbar-row">
            <div className="logs-level-pills" role="group" aria-label="日志级别筛选">
              {(
                [
                  ["all", "全部", counts.all, ""],
                  ["bad", "错误", counts.bad, counts.bad > 0 ? " has-bad" : ""],
                  ["warn", "警告", counts.warn, counts.warn > 0 ? " has-warn" : ""],
                  ["ok", "完成", counts.ok, counts.ok > 0 ? " has-ok" : ""],
                ] as Array<[LogLevel, string, number, string]>
              ).map(([id, label, count, extraClass]) => (
                <button
                  key={id}
                  type="button"
                  className={`filter-pill${level === id ? " active" : ""}${extraClass}`}
                  aria-pressed={level === id}
                  onClick={() => setLevel(id)}
                >
                  <span>{label}</span>
                  <span className="filter-count">{count}</span>
                </button>
              ))}
            </div>

            <button
              type="button"
              className={`logs-wrap-btn${wrapLines ? " active" : ""}`}
              aria-pressed={wrapLines}
              onClick={() => setWrapLines((w) => !w)}
              title={wrapLines ? "当前自动换行，点击切换为横向滚动" : "当前横向滚动，点击切换为自动换行"}
            >
              自动换行
            </button>
          </div>
        </div>

        <div className="logs-viewer-wrap">
          <div
            className={`log-viewer${wrapLines ? "" : " nowrap"}${visibleLogs.length === 0 ? " is-empty" : ""}`}
            ref={boxRef}
            onScroll={handleScroll}
            role="log"
            aria-live="off"
            aria-label="日志输出"
          >
            {visibleLogs.length === 0 ? (
              <div className="drawer-empty-state">
                <span className="drawer-empty-icon" aria-hidden="true">
                  {logs.length === 0 ? <LogIcon size={18} /> : <SearchIcon size={18} />}
                </span>
                <div className="drawer-empty-title">
                  {logs.length === 0 ? "暂无运行日志" : "没有匹配的日志行"}
                </div>
                <div className="drawer-empty-sub">
                  {logs.length === 0
                    ? "开始解压或调整设置后，运行记录将实时显示在这里。"
                    : "尝试更换关键词，或切换回「全部」级别查看所有记录。"}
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
              visibleLogs.map((entry) => (
                <div className={`logs-row tone-${entry.tone}`} key={entry.index}>
                  <span className="logs-lineno" aria-hidden="true">
                    {entry.index + 1}
                  </span>
                  <span className="logs-text">
                    {entry.stamp ? <span className="log-stamp">{entry.stamp} </span> : null}
                    <span>{entry.body}</span>
                  </span>
                </div>
              ))
            )}
          </div>

          {showJumpBottom && visibleLogs.length > 0 ? (
            <button
              type="button"
              className="logs-jump-btn"
              onClick={scrollToBottom}
              aria-label="回到底部并恢复自动滚动"
            >
              <ChevronDownIcon size={13} />
              <span>回到底部</span>
              {newLinesCount > 0 ? (
                <span className="logs-jump-badge">+{newLinesCount}</span>
              ) : null}
            </button>
          ) : null}
        </div>
      </div>
    </Drawer>
  );
}
