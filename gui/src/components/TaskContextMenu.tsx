import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { Task } from "../types";
import { primaryRevealTarget } from "../task-logic";
import {
  FolderIcon,
  LayersIcon,
  ListTreeIcon,
  RefreshIcon,
  SearchIcon,
  TrashIcon,
} from "./Icons";

export interface ContextMenuState {
  x: number;
  y: number;
  task: Task;
}

interface TaskContextMenuProps {
  menu: ContextMenuState | null;
  running: boolean;
  onClose: () => void;
  onPreview: (path: string) => void;
  onInspect: (path: string) => void;
  onExtractOrReextract: (task: Task) => void;
  onReveal: (path: string) => void;
  onToggleVolumes: (key: string) => void;
  onRemove: (key: string) => void;
}

export function TaskContextMenu({
  menu,
  running,
  onClose,
  onPreview,
  onInspect,
  onExtractOrReextract,
  onReveal,
  onToggleVolumes,
  onRemove,
}: TaskContextMenuProps) {
  const ref = useRef<HTMLDivElement | null>(null);
  const [pos, setPos] = useState({ left: 0, top: 0 });

  useLayoutEffect(() => {
    if (!menu) return;
    const vw = window.innerWidth;
    const vh = window.innerHeight;
    const rect = ref.current?.getBoundingClientRect();
    const w = rect?.width ?? 188;
    const h = rect?.height ?? 210;
    const left = Math.min(Math.max(8, menu.x), Math.max(8, vw - w - 8));
    const top = Math.min(Math.max(8, menu.y), Math.max(8, vh - h - 8));
    setPos({ left, top });
  }, [menu]);

  useEffect(() => {
    if (!menu) return;
    const onDown = (event: MouseEvent) => {
      if (ref.current && !ref.current.contains(event.target as Node)) onClose();
    };
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        onClose();
      }
    };
    const onScroll = () => onClose();
    window.addEventListener("mousedown", onDown);
    window.addEventListener("keydown", onKey);
    window.addEventListener("scroll", onScroll, true);
    return () => {
      window.removeEventListener("mousedown", onDown);
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("scroll", onScroll, true);
    };
  }, [menu, onClose]);

  if (!menu) return null;
  const task = menu.task;
  const revealTarget = task.phase === "done" ? primaryRevealTarget(task) : null;
  const hasSplit = Boolean(task.splitGroup && task.splitGroup.volumes.length > 0);

  return (
    <div
      ref={ref}
      className="context-menu"
      style={{ left: `${pos.left}px`, top: `${pos.top}px` }}
      role="menu"
      onContextMenu={(e) => e.preventDefault()}
    >
      <button
        type="button"
        className="context-item"
        onClick={() => {
          onClose();
          onPreview(task.path);
        }}
      >
        <ListTreeIcon size={14} />
        <span>预览内容…</span>
      </button>

      <button
        type="button"
        className="context-item"
        onClick={() => {
          onClose();
          onInspect(task.path);
        }}
      >
        <SearchIcon size={14} />
        <span>探测格式与加密</span>
      </button>

      <button
        type="button"
        className="context-item"
        disabled={running}
        onClick={() => {
          onClose();
          onExtractOrReextract(task);
        }}
      >
        <RefreshIcon size={14} />
        <span>{task.phase === "done" ? "重新解压" : "立即解压此项"}</span>
      </button>

      {revealTarget ? (
        <button
          type="button"
          className="context-item"
          onClick={() => {
            onClose();
            onReveal(revealTarget);
          }}
        >
          <FolderIcon size={14} />
          <span>打开输出位置</span>
        </button>
      ) : null}

      {hasSplit ? (
        <button
          type="button"
          className="context-item"
          onClick={() => {
            onClose();
            onToggleVolumes(task.key);
          }}
        >
          <LayersIcon size={14} />
          <span>{task.volumesOpen ? "收起分卷列表" : "展开分卷列表"}</span>
        </button>
      ) : null}

      <div className="context-sep" />

      <button
        type="button"
        className="context-item danger"
        disabled={running || task.phase === "running"}
        onClick={() => {
          onClose();
          onRemove(task.key);
        }}
      >
        <TrashIcon size={14} />
        <span>从列表移除</span>
      </button>
    </div>
  );
}
