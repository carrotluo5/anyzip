import { useEffect, useState } from "react";
import { isPasswordEmpty } from "../task-logic";
import { CSS_MASK_SUPPORTED, maskPassword } from "../utils";
import { Drawer } from "./Drawer";
import { EyeIcon, KeyIcon, RefreshIcon, TrashIcon } from "./Icons";

interface PasswordsDrawerProps {
  open: boolean;
  passwords: string[];
  configPath: string;
  onClose: () => void;
  onRefresh: () => Promise<void>;
  onAdd: (value: string) => Promise<boolean>;
  onRemove: (index: number) => Promise<void>;
  onClear: () => Promise<void>;
}

export function PasswordsDrawer({
  open,
  passwords,
  configPath,
  onClose,
  onRefresh,
  onAdd,
  onRemove,
  onClear,
}: PasswordsDrawerProps) {
  const [input, setInput] = useState("");
  const [revealed, setRevealed] = useState<number[]>([]);
  const [refreshing, setRefreshing] = useState(false);
  const [adding, setAdding] = useState(false);

  // Re-mask revealed entries whenever the drawer closes.
  useEffect(() => {
    if (!open) setRevealed([]);
  }, [open]);

  async function handleRefresh() {
    if (refreshing) return;
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  }

  async function handleAdd() {
    if (adding || isPasswordEmpty(input)) return;
    setAdding(true);
    try {
      const ok = await onAdd(input);
      if (ok) setInput("");
    } finally {
      setAdding(false);
    }
  }

  function toggleReveal(index: number) {
    setRevealed((prev) =>
      prev.includes(index) ? prev.filter((v) => v !== index) : prev.concat(index),
    );
  }

  return (
    <Drawer
      open={open}
      title="密码库"
      subtitle="按顺序自动尝试每一层压缩包与容器"
      width={440}
      onClose={onClose}
      headerExtra={
        <div className="btn-group">
          <button
            type="button"
            className="icon-btn sm"
            disabled={refreshing}
            onClick={() => void handleRefresh()}
            title="刷新密码库"
            aria-label="刷新密码库"
          >
            <RefreshIcon size={14} className={refreshing ? "drawer-spin" : undefined} />
          </button>
          <button
            type="button"
            className="icon-btn sm danger"
            disabled={passwords.length === 0}
            onClick={() => void onClear()}
            title="清空全部密码"
            aria-label="清空全部密码"
          >
            <TrashIcon size={14} />
          </button>
        </div>
      }
      footer={
        <div className="drawer-foot-meta">
          <span className="pw-foot-path mono-ellipsis" title={configPath}>
            位置：{configPath || "—"}
          </span>
          <span className="drawer-foot-hint">
            共 {passwords.length} 条 · 仅本地明文保存 · 不联网
          </span>
        </div>
      }
    >
      <div className="drawer-stack fill pw-drawer-layout">
        <div className="pw-add-row">
          <input
            className={"input-clean" + (CSS_MASK_SUPPORTED ? " masked" : "")}
            type={CSS_MASK_SUPPORTED ? "text" : "password"}
            autoComplete="off"
            spellCheck={false}
            autoCorrect="off"
            autoCapitalize="off"
            aria-label="添加常用密码"
            placeholder="添加常用密码（支持中文直接键入）"
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => {
              if (
                e.key === "Enter" &&
                !e.nativeEvent.isComposing &&
                e.nativeEvent.keyCode !== 229
              ) {
                void handleAdd();
              }
            }}
          />
          <button
            type="button"
            className="btn-primary"
            onClick={() => void handleAdd()}
            disabled={adding || isPasswordEmpty(input)}
          >
            添加
          </button>
        </div>

        {passwords.length === 0 ? (
          <div className="drawer-empty-state">
            <span className="drawer-empty-icon" aria-hidden="true">
              <KeyIcon size={18} />
            </span>
            <div className="drawer-empty-title">密码库为空</div>
            <div className="drawer-empty-sub">
              添加常用密码后，解压加密压缩包与多层容器时将按顺序自动尝试。
            </div>
          </div>
        ) : (
          <div className="pw-list" role="list" aria-label="已保存密码列表">
            {passwords.map((value, index) => {
              const isShown = revealed.includes(index);
              return (
                <div className="pw-item" role="listitem" key={index}>
                  <span className="pw-idx">#{index + 1}</span>
                  <span className="pw-val">{isShown ? value : maskPassword(value)}</span>
                  <div className="btn-group">
                    <button
                      type="button"
                      className="icon-btn sm"
                      aria-pressed={isShown}
                      onClick={() => toggleReveal(index)}
                      title={isShown ? "隐藏明文" : "显示明文"}
                      aria-label={isShown ? `隐藏第 ${index + 1} 条密码明文` : `显示第 ${index + 1} 条密码明文`}
                    >
                      <EyeIcon off={isShown} size={14} />
                    </button>
                    <button
                      type="button"
                      className="icon-btn sm danger"
                      onClick={() => {
                        setRevealed((prev) =>
                          prev.filter((v) => v !== index).map((v) => (v > index ? v - 1 : v)),
                        );
                        void onRemove(index);
                      }}
                      title="删除密码"
                      aria-label={`删除第 ${index + 1} 条密码`}
                    >
                      <TrashIcon size={14} />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </Drawer>
  );
}
