import {
  type ConflictMode,
  DEFAULT_SETTINGS,
  type FileKind,
  type PasswordState,
  type Settings,
  type TaskStatus,
  type ThemeMode,
} from "./types.ts";

export const CSS_MASK_SUPPORTED = (() => {
  try {
    return (
      typeof CSS !== "undefined" &&
      typeof CSS.supports === "function" &&
      CSS.supports("-webkit-text-security", "disc")
    );
  } catch {
    return false;
  }
})();

export const BACKSLASH = String.fromCharCode(92);

export function basename(p: string): string {
  const idx = Math.max(p.lastIndexOf("/"), p.lastIndexOf(BACKSLASH));
  return idx >= 0 ? p.slice(idx + 1) : p;
}

export function humanBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  if (n < 1024) {
    const rounded = Math.round(n);
    return rounded >= 1024 ? "1.0 KB" : `${rounded} B`;
  }
  const units = ["KB", "MB", "GB", "TB", "PB"];
  let value = n / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return (value >= 100 ? value.toFixed(0) : value.toFixed(1)) + " " + units[i];
}

export function kindLabel(kind: FileKind): string {
  switch (kind) {
    case "archive":
      return "压缩包";
    case "masked_archive":
      return "伪装压缩包";
    case "ssefe_encrypted":
      return ".enc 容器";
    case "sfx_executable":
      return "自解压 EXE";
    case "not_archive":
      return "非压缩文件";
    default:
      return "未知";
  }
}

export function passwordStateLabel(state: PasswordState): string {
  switch (state) {
    case "no_password":
      return "无密码";
    case "needs_password":
      return "需密码";
    default:
      return "未知";
  }
}

export function statusLabel(status: TaskStatus | null | undefined): string {
  switch (status) {
    case "success":
      return "成功";
    case "partial_success":
      return "部分成功";
    case "skipped":
      return "已跳过";
    case "needs_password":
      return "需密码";
    case "failed":
      return "失败";
    case "cancelled":
      return "已取消";
    default:
      return "等待";
  }
}

export function stageLabel(stage: string | null | undefined): string {
  switch (stage) {
    case "detect":
      return "识别";
    case "decrypt":
      return "解封容器";
    case "extract":
      return "解压";
    case "nested":
      return "级联内层";
    case "land":
      return "写出";
    case "password":
      return "匹配密码";
    case "cleanup":
      return "清理";
    case "done":
      return "完成";
    case null:
    case undefined:
    case "":
      return "处理中";
    default:
      return stage;
  }
}

export function errText(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (typeof error === "string") return error;
  try {
    return JSON.stringify(error);
  } catch {
    return String(error);
  }
}

export function toPath(value: unknown): string | null {
  if (typeof value === "string") {
    const trimmed = value.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (value && typeof value === "object" && "path" in value) {
    const path = (value as { path?: unknown }).path;
    if (typeof path === "string") {
      const trimmed = path.trim();
      return trimmed.length > 0 ? trimmed : null;
    }
  }
  return null;
}

export function asPathList(value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    const path = toPath(item);
    if (path) out.push(path);
  }
  return out;
}

export function clampInt(value: number, min: number, max: number): number {
  if (!Number.isFinite(value)) return min;
  return Math.min(max, Math.max(min, Math.round(value)));
}

export function clampNum(value: number, min: number, max: number, fallback: number): number {
  if (!Number.isFinite(value)) return fallback;
  return Math.min(max, Math.max(min, value));
}

const THEME_CACHE_KEY = "anyzip.theme";
const LEGACY_THEME_CACHE_KEY = "upzip.theme";

function systemTheme(): "light" | "dark" {
  try {
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  } catch {
    return "dark";
  }
}

function cachedTheme(): "light" | "dark" | null {
  try {
    const value =
      window.localStorage.getItem(THEME_CACHE_KEY) ??
      window.localStorage.getItem(LEGACY_THEME_CACHE_KEY);
    return value === "light" || value === "dark" ? value : null;
  } catch {
    return null;
  }
}

export function applyTheme(theme: ThemeMode): "light" | "dark" {
  const resolved: "light" | "dark" = theme === "system" ? systemTheme() : theme;
  if (typeof document !== "undefined") {
    document.documentElement.dataset.theme = resolved;
  }
  try {
    window.localStorage.setItem(THEME_CACHE_KEY, resolved);
  } catch {
    /* ignore */
  }
  return resolved;
}

export function bootstrapTheme(): void {
  if (typeof document === "undefined") return;
  applyTheme(cachedTheme() ?? "system");
}

export function themeLabel(theme: ThemeMode): string {
  switch (theme) {
    case "light":
      return "浅色";
    case "dark":
      return "深色";
    default:
      return "跟随系统";
  }
}

const VALID_CONFLICT_MODES: readonly ConflictMode[] = [
  "rename",
  "skip",
  "overwrite",
  "overwrite_older",
  "keep_larger",
  "ask",
];

export function conflictLabel(mode: ConflictMode): string {
  switch (mode) {
    case "rename":
      return "自动重命名";
    case "skip":
      return "跳过已存在";
    case "overwrite":
      return "直接覆盖";
    case "overwrite_older":
      return "仅覆盖较旧文件";
    case "keep_larger":
      return "保留较大文件";
    case "ask":
      return "逐项询问";
    default:
      return "自动重命名";
  }
}

export function formatSpeed(bytesPerSec: number): string {
  if (!Number.isFinite(bytesPerSec) || bytesPerSec <= 0) return "计算中…";
  if (bytesPerSec < 1) return "小于 1 B/s";
  if (bytesPerSec < 1024) {
    const rounded = Math.round(bytesPerSec);
    return rounded >= 1024 ? `${humanBytes(1024)}/s` : `${rounded} B/s`;
  }
  return `${humanBytes(bytesPerSec)}/s`;
}

export function formatEta(seconds: number | null | undefined): string {
  if (seconds == null || !Number.isFinite(seconds) || seconds < 0) return "估算中…";
  const s = Math.max(0, Math.round(seconds));
  if (s < 1) return "即将完成";
  if (s < 60) return `剩余 ${s} 秒`;
  const m = Math.floor(s / 60);
  const rem = s % 60;
  if (m < 60) return rem > 0 ? `剩余 ${m} 分 ${rem} 秒` : `剩余 ${m} 分钟`;
  const h = Math.floor(m / 60);
  const rm = m % 60;
  return rm > 0 ? `剩余 ${h} 小时 ${rm} 分` : `剩余 ${h} 小时`;
}

export function formatTimestamp(ms: number | null | undefined): string {
  if (ms == null || !Number.isFinite(ms) || ms <= 0) return "未知时间";
  try {
    const d = new Date(ms);
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  } catch {
    return "未知时间";
  }
}

export function normalizeSettings(raw: Partial<Settings> | null | undefined): Settings {
  const merged: Settings = { ...DEFAULT_SETTINGS, ...(raw ?? {}) };
  const theme = merged.theme;
  const conflict = VALID_CONFLICT_MODES.includes(merged.conflict) ? merged.conflict : "rename";
  const rawMirror = typeof merged.updateMirror === "string" ? merged.updateMirror.trim() : "";
  return {
    ...merged,
    theme: theme === "light" || theme === "dark" || theme === "system" ? theme : "system",
    concurrencyMode: merged.concurrencyMode === "auto" ? "auto" : "manual",
    conflict,
    updateMirror: rawMirror.length > 0 ? rawMirror : "auto",
  };
}

export function maskPassword(value: string): string {
  const count = Math.min(Math.max(value.length, 4), 12);
  return "•".repeat(count);
}

/** True when a keyboard event target is a form control or content-editable region. */
export function isEditableTarget(target: EventTarget | null | undefined): boolean {
  if (!target || typeof target !== "object") return false;
  const candidate = target as { tagName?: unknown; isContentEditable?: unknown };
  if (candidate.isContentEditable === true) return true;
  if (typeof candidate.tagName !== "string") return false;
  const tag = candidate.tagName.toUpperCase();
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
}

/** True while an IME composition session is active (prevents swallowing Esc/Enter). */
export function isComposingKeyEvent(event: {
  isComposing?: boolean;
  keyCode?: number;
  nativeEvent?: { isComposing?: boolean; keyCode?: number };
}): boolean {
  const native = event.nativeEvent;
  return Boolean(
    event.isComposing ||
      event.keyCode === 229 ||
      native?.isComposing ||
      native?.keyCode === 229,
  );
}

/** Clamp (and flip when overflowing right/bottom) a floating menu inside viewport bounds. */
export function clampMenuPosition(
  x: number,
  y: number,
  menuWidth: number,
  menuHeight: number,
  viewportWidth: number,
  viewportHeight: number,
  margin = 8,
): { left: number; top: number } {
  const safeW = Math.max(0, menuWidth);
  const safeH = Math.max(0, menuHeight);
  const maxLeft = Math.max(margin, viewportWidth - safeW - margin);
  const maxTop = Math.max(margin, viewportHeight - safeH - margin);
  const preferredLeft = x + safeW + margin > viewportWidth ? x - safeW : x;
  const preferredTop = y + safeH + margin > viewportHeight ? y - safeH : y;
  return {
    left: Math.min(Math.max(margin, preferredLeft), maxLeft),
    top: Math.min(Math.max(margin, preferredTop), maxTop),
  };
}
