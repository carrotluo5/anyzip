import { type CSSProperties, type MouseEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { XIcon } from "./Icons";
import "../styles/drawers-refine.css";

interface DrawerProps {
  open: boolean;
  title: string;
  subtitle?: string;
  headerExtra?: ReactNode;
  footer?: ReactNode;
  width?: number;
  closeOnEscape?: boolean;
  onClose: () => void;
  children: ReactNode;
}

const EXIT_DURATION_MS = 230;

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled]):not([type='hidden'])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "[tabindex]:not([tabindex='-1'])",
].join(", ");

function isReducedMotion(): boolean {
  try {
    return (
      typeof window !== "undefined" &&
      typeof window.matchMedia === "function" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    );
  } catch {
    return false;
  }
}

/**
 * Returns true if a separate modal dialog (e.g. ConflictDialog) is currently open
 * outside this drawer panel, so Escape and focus trapping defer to the foreground modal.
 */
function hasExternalModalDialog(panel: HTMLElement | null): boolean {
  const dialogs = document.querySelectorAll<HTMLElement>('[role="dialog"][aria-modal="true"]');
  for (const dialog of dialogs) {
    if (dialog === panel) continue;
    if (panel && panel.contains(dialog)) return true;
    if (!dialog.hasAttribute("data-drawer-panel")) return true;
  }
  return false;
}

function getFocusableElements(container: HTMLElement): HTMLElement[] {
  return Array.from(container.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((el) => {
    if (el.getAttribute("aria-hidden") === "true") return false;
    if (el.closest("[inert]")) return false;
    return el.offsetParent !== null || el === document.activeElement;
  });
}

/**
 * Right-side slide-over drawer with smooth enter and exit transitions,
 * safe Escape handling (IME composition & nested modal aware),
 * drag-safe backdrop dismissal, focus placement, Tab cycling, and focus restoration.
 */
export function Drawer({
  open,
  title,
  subtitle,
  headerExtra,
  footer,
  width = 460,
  closeOnEscape = true,
  onClose,
  children,
}: DrawerProps) {
  const [mounted, setMounted] = useState(open);
  const [visible, setVisible] = useState(false);

  const panelRef = useRef<HTMLElement | null>(null);
  const onCloseRef = useRef(onClose);
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const wasOpenRef = useRef(false);
  const mountedRef = useRef(open);
  const scrimPointerDownRef = useRef(false);

  mountedRef.current = mounted;

  useEffect(() => {
    onCloseRef.current = onClose;
  }, [onClose]);

  useEffect(() => {
    if (open) {
      setMounted(true);
      if (isReducedMotion()) {
        setVisible(true);
        return;
      }
      let raf2 = 0;
      const raf1 = window.requestAnimationFrame(() => {
        raf2 = window.requestAnimationFrame(() => {
          setVisible(true);
        });
      });
      return () => {
        window.cancelAnimationFrame(raf1);
        window.cancelAnimationFrame(raf2);
      };
    }

    setVisible(false);
    if (!mountedRef.current) return;
    const delay = isReducedMotion() ? 1 : EXIT_DURATION_MS;
    const timer = window.setTimeout(() => {
      setMounted(false);
    }, delay);
    return () => window.clearTimeout(timer);
  }, [open]);

  // Initial focus capture/placement and focus restoration on close.
  useEffect(() => {
    if (open && mounted) {
      const panel = panelRef.current;
      if (!wasOpenRef.current) {
        wasOpenRef.current = true;
        const active = document.activeElement;
        if (
          active instanceof HTMLElement &&
          active !== document.body &&
          !panel?.contains(active) &&
          !active.closest("[data-drawer-panel]")
        ) {
          prevFocusRef.current = active;
        } else {
          prevFocusRef.current = null;
        }
      }

      if (panel && !panel.contains(document.activeElement) && !hasExternalModalDialog(panel)) {
        const autoTarget = panel.querySelector<HTMLElement>("[data-autofocus]");
        const target = autoTarget ?? panel;
        const raf = window.requestAnimationFrame(() => {
          if (panel.isConnected && !hasExternalModalDialog(panel)) {
            target.focus({ preventScroll: true });
          }
        });
        return () => window.cancelAnimationFrame(raf);
      }
      return;
    }

    if (!open && wasOpenRef.current) {
      wasOpenRef.current = false;
      const restoreTarget = prevFocusRef.current;
      prevFocusRef.current = null;
      const panel = panelRef.current;
      const active = document.activeElement;
      const shouldRestore =
        !active || active === document.body || (panel !== null && panel.contains(active));

      if (shouldRestore && restoreTarget) {
        window.requestAnimationFrame(() => {
          // Do not steal focus if another drawer or modal opened during close.
          if (document.querySelector('[data-drawer-open="true"]')) return;
          if (hasExternalModalDialog(null)) return;
          if (restoreTarget.isConnected) {
            restoreTarget.focus({ preventScroll: true });
          }
        });
      }
    }
  }, [open, mounted]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented) return;
      if (event.isComposing || event.keyCode === 229) return;

      const panel = panelRef.current;
      if (hasExternalModalDialog(panel)) return;

      if (event.key === "Escape") {
        if (!closeOnEscape) return;
        event.preventDefault();
        event.stopPropagation();
        onCloseRef.current();
        return;
      }

      if (event.key === "Tab" && panel) {
        const focusables = getFocusableElements(panel);
        if (focusables.length === 0) {
          event.preventDefault();
          panel.focus({ preventScroll: true });
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement;
        if (event.shiftKey) {
          if (active === first || active === panel || !panel.contains(active)) {
            event.preventDefault();
            last.focus({ preventScroll: true });
          }
        } else if (active === last || !panel.contains(active)) {
          event.preventDefault();
          first.focus({ preventScroll: true });
        }
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [open, closeOnEscape]);

  function handleScrimMouseDown(event: MouseEvent<HTMLDivElement>) {
    scrimPointerDownRef.current = event.target === event.currentTarget;
  }

  function handleScrimClick(event: MouseEvent<HTMLDivElement>) {
    const startedOnScrim = scrimPointerDownRef.current;
    scrimPointerDownRef.current = false;
    if (!open) return;
    if (event.target === event.currentTarget && startedOnScrim) {
      onCloseRef.current();
    }
  }

  if (!mounted) return null;

  const panelStyle = { "--drawer-width": `${width}px` } as CSSProperties;

  return (
    <div
      className={`drawer-scrim${visible ? " is-open" : ""}`}
      data-drawer-scrim=""
      role="presentation"
      onMouseDown={handleScrimMouseDown}
      onClick={handleScrimClick}
    >
      <aside
        ref={panelRef}
        className={`drawer-panel${visible ? " is-open" : ""}`}
        data-drawer-panel=""
        data-drawer-open={open ? "true" : "false"}
        style={panelStyle}
        role="dialog"
        aria-modal="true"
        aria-hidden={!open}
        aria-label={title}
        tabIndex={-1}
        inert={!open ? true : undefined}
        onClick={(e) => e.stopPropagation()}
      >
        <header className="drawer-head">
          <div className="drawer-title-group">
            <h2 className="drawer-title" title={title}>
              {title}
            </h2>
            {subtitle ? <p className="drawer-sub">{subtitle}</p> : null}
          </div>
          <div className="drawer-head-right">
            {headerExtra}
            {headerExtra ? <span className="drawer-head-divider" aria-hidden="true" /> : null}
            <button
              type="button"
              className="icon-btn"
              onClick={onClose}
              title="关闭 (Esc)"
              aria-label="关闭"
            >
              <XIcon size={16} />
            </button>
          </div>
        </header>

        <div className="drawer-body">{children}</div>

        {footer ? <footer className="drawer-foot">{footer}</footer> : null}
      </aside>
    </div>
  );
}
