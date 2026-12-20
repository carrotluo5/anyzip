import { useEffect, useRef, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import {
  AppInfo,
  ApplyUpdateResult,
  ConflictMode,
  Diagnostics,
  DownloadedUpdate,
  IntegrationStatus,
  LayoutMode,
  Settings,
  ThemeMode,
  UpdateCheckResult,
  UpdateConfig,
  UpdateProgressEvent,
} from "../types";
import { clampInt, clampNum, errText, humanBytes } from "../utils";
import { Drawer } from "./Drawer";
import { ChevronDownIcon, DownloadIcon, ExternalLinkIcon, RefreshIcon } from "./Icons";

interface SettingsDrawerProps {
  open: boolean;
  settings: Settings;
  autoStart: boolean;
  info: AppInfo | null;
  configPath: string;
  onClose: () => void;
  onSave: (next: Settings, silent?: boolean) => Promise<void>;
  onThemeChange: (theme: ThemeMode) => Promise<void>;
  onAutoStartChange: (enabled: boolean) => void;
  onPickOutputDir: () => Promise<string | null>;
  onCleanupStaging: (outputRoot: string | null) => Promise<void>;
  onForgetProcessed: () => Promise<void>;
  onOpenLogDir: () => Promise<void>;
  onRevealPath: (path: string) => Promise<void>;
  onUpdateAvailableChange: (available: boolean) => void;
  notify: (message: string) => void;
  pushLog: (line: string) => void;
}

interface ToggleRowProps {
  label: string;
  hint?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
}

type UpdateStatus =
  | "idle"
  | "checking"
  | "up-to-date"
  | "available"
  | "downloading"
  | "downloaded"
  | "applying"
  | "error";

function ToggleRow({ label, hint, checked, onChange }: ToggleRowProps) {
  return (
    <label className="toggle-row">
      <div className="toggle-text">
        <span className="toggle-label">{label}</span>
        {hint ? <span className="toggle-hint">{hint}</span> : null}
      </div>
      <span className={"switch" + (checked ? " on" : "")}>
        <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
        <span className="thumb" />
      </span>
    </label>
  );
}

export function SettingsDrawer({
  open,
  settings,
  autoStart,
  info,
  configPath,
  onClose,
  onSave,
  onThemeChange,
  onAutoStartChange,
  onPickOutputDir,
  onCleanupStaging,
  onForgetProcessed,
  onOpenLogDir,
  onRevealPath,
  onUpdateAvailableChange,
  notify,
  pushLog,
}: SettingsDrawerProps) {
  const [jobsDraft, setJobsDraft] = useState(String(settings.jobs));
  const [depthDraft, setDepthDraft] = useState(String(settings.maxDepth));
  const [ratioDraft, setRatioDraft] = useState(String(settings.minFreeRatio));
  const [outputDraft, setOutputDraft] = useState(settings.outputRoot ?? "");
  const [advancedOpen, setAdvancedOpen] = useState(false);

  const [licenseOpen, setLicenseOpen] = useState(false);
  const [licenseText, setLicenseText] = useState<string | null>(null);
  const [licenseLoading, setLicenseLoading] = useState(false);
  const [licenseError, setLicenseError] = useState<string | null>(null);
  const [diag, setDiag] = useState<Diagnostics | null>(null);

  const [updateConfig, setUpdateConfig] = useState<UpdateConfig | null>(null);
  const [updateStatus, setUpdateStatus] = useState<UpdateStatus>("idle");
  const [updateInfo, setUpdateInfo] = useState<UpdateCheckResult | null>(null);
  const [updateProgress, setUpdateProgress] = useState<UpdateProgressEvent | null>(null);
  const [downloadedUpdate, setDownloadedUpdate] = useState<DownloadedUpdate | null>(null);
  const [updateError, setUpdateError] = useState<string | null>(null);
  const [notesExpanded, setNotesExpanded] = useState(false);

  const [integ, setInteg] = useState<IntegrationStatus | null>(null);
  const [integBusy, setIntegBusy] = useState(false);

  const debounceRef = useRef<number | null>(null);

  useEffect(() => {
    setJobsDraft(String(settings.jobs));
    setDepthDraft(String(settings.maxDepth));
    setRatioDraft(String(settings.minFreeRatio));
    setOutputDraft(settings.outputRoot ?? "");
  }, [settings]);

  useEffect(() => {
    if (!open) return;
    let disposed = false;
    void (async () => {
      try {
        const data = await invoke<Diagnostics>("diagnostics");
        if (!disposed) setDiag(data ?? null);
      } catch {
        /* fallback to AppInfo */
      }
      try {
        const cfg = await invoke<UpdateConfig>("update_config");
        if (!disposed) setUpdateConfig(cfg ?? null);
      } catch {
        /* ignore outside tauri */
      }
      try {
        const st = await invoke<IntegrationStatus>("integration_status");
        if (!disposed) setInteg(st ?? null);
      } catch {
        /* ignore outside tauri */
      }
    })();
    return () => {
      disposed = true;
    };
  }, [open]);

  useEffect(() => {
    let disposed = false;
    let unlistenFn: null | (() => void) = null;
    (async () => {
      try {
        const unlisten = await listen<UpdateProgressEvent>("anyzip://update-progress", (event) => {
          if (!disposed) setUpdateProgress(event.payload);
        });
        if (disposed) unlisten();
        else unlistenFn = unlisten;
      } catch {
        /* outside tauri preview */
      }
    })();
    return () => {
      disposed = true;
      if (unlistenFn) unlistenFn();
    };
  }, []);

  useEffect(() => {
    if (!licenseOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setLicenseOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [licenseOpen]);

  useEffect(() => {
    return () => {
      if (debounceRef.current != null) window.clearTimeout(debounceRef.current);
    };
  }, []);

  function commitImmediate(patch: Partial<Settings>) {
    if (debounceRef.current != null) {
      window.clearTimeout(debounceRef.current);
      debounceRef.current = null;
    }
    void onSave({ ...settings, ...patch }, true);
  }

  function schedulePatch(patch: Partial<Settings>) {
    if (debounceRef.current != null) window.clearTimeout(debounceRef.current);
    debounceRef.current = window.setTimeout(() => {
      debounceRef.current = null;
      void onSave({ ...settings, ...patch }, true);
    }, 280);
  }

  async function pickOutputRoot() {
    const dir = await onPickOutputDir();
    if (dir) {
      setOutputDraft(dir);
      commitImmediate({ outputRoot: dir });
    }
  }

  function commitOutputText() {
    const trimmed = outputDraft.trim();
    const nextVal = trimmed.length > 0 ? trimmed : null;
    setOutputDraft(nextVal ?? "");
    if (nextVal !== settings.outputRoot) {
      commitImmediate({ outputRoot: nextVal });
    }
  }

  function commitJobs(blur = false) {
    const num = clampInt(Number(jobsDraft), 1, 8);
    if (blur) setJobsDraft(String(num));
    if (num !== settings.jobs) {
      if (blur) commitImmediate({ jobs: num });
      else schedulePatch({ jobs: num });
    }
  }

  function commitMaxDepth(blur = false) {
    const num = clampInt(Number(depthDraft), 1, 8);
    if (blur) setDepthDraft(String(num));
    if (num !== settings.maxDepth) {
      if (blur) commitImmediate({ maxDepth: num });
      else schedulePatch({ maxDepth: num });
    }
  }

  function commitMinFreeRatio(blur = false) {
    const num = clampNum(Number(ratioDraft), 1, 3, 1.1);
    if (blur) setRatioDraft(String(num));
    if (num !== settings.minFreeRatio) {
      if (blur) commitImmediate({ minFreeRatio: num });
      else schedulePatch({ minFreeRatio: num });
    }
  }

  async function openLicense() {
    setLicenseOpen(true);
    setLicenseLoading(true);
    setLicenseError(null);
    try {
      const text = await invoke<string>("seven_zip_license");
      setLicenseText(typeof text === "string" ? text : String(text));
    } catch (error) {
      const message = "读取 7-Zip 许可证失败: " + errText(error);
      setLicenseError(message);
      notify(message);
      pushLog(message);
    } finally {
      setLicenseLoading(false);
    }
  }

  async function copyDiagnostics() {
    let payload: Diagnostics | null = diag;
    try {
      payload = await invoke<Diagnostics>("diagnostics");
      setDiag(payload);
    } catch {
      payload = payload ?? {
        version: info?.version,
        configDir: info?.configDir,
        settingsPath: info?.settingsPath,
        sevenZip: info?.sevenZip ?? null,
        sevenZipVersion: info?.sevenZipVersion ?? null,
        logPath: info?.logPath ?? null,
        logDir: info?.logDir ?? null,
        stagingPrefix: info?.stagingPrefix,
        settingsJson: JSON.stringify(settings, null, 2),
      };
    }
    try {
      await navigator.clipboard.writeText(JSON.stringify(payload ?? {}, null, 2));
      notify("诊断信息已复制到剪贴板");
    } catch (error) {
      notify("复制诊断信息失败: " + errText(error));
    }
  }

  async function handleCheckUpdate() {
    setUpdateStatus("checking");
    setUpdateError(null);
    setDownloadedUpdate(null);
    try {
      const res = await invoke<UpdateCheckResult>("check_for_update");
      setUpdateInfo(res);
      onUpdateAvailableChange(res.hasUpdate);
      setUpdateStatus(res.hasUpdate ? "available" : "up-to-date");
      pushLog(
        `检查更新：当前 v${res.currentVersion}，最新 v${res.latestVersion}（${res.source}）`,
      );
      if (!res.hasUpdate) {
        notify(`已是最新版本 v${res.currentVersion}`);
      }
    } catch (error) {
      const msg = errText(error);
      setUpdateStatus("error");
      setUpdateError(msg);
      pushLog("检查更新失败: " + msg);
    }
  }

  async function handleDownloadUpdate() {
    if (!updateInfo?.assetUrl || !updateInfo.assetName) return;
    setUpdateStatus("downloading");
    setUpdateError(null);
    setUpdateProgress({ downloaded: 0, total: updateInfo.assetSize, percent: 0 });
    try {
      const res = await invoke<DownloadedUpdate>("download_update", {
        url: updateInfo.assetUrl,
        assetName: updateInfo.assetName,
        expectedSha256: updateInfo.assetSha256,
      });
      setDownloadedUpdate(res);
      setUpdateStatus("downloaded");
      notify(`更新包下载完成 (${humanBytes(res.size)})`);
    } catch (error) {
      const msg = errText(error);
      setUpdateStatus("error");
      setUpdateError(msg);
      pushLog("下载更新失败: " + msg);
      notify("下载更新失败: " + msg);
    }
  }

  async function handleApplyUpdate() {
    if (!downloadedUpdate) return;
    setUpdateStatus("applying");
    setUpdateError(null);
    try {
      const res = await invoke<ApplyUpdateResult>("apply_update", {
        packagePath: downloadedUpdate.path,
      });
      notify(res.message);
      if (res.mode === "manual_reveal") {
        setUpdateStatus("downloaded");
      }
    } catch (error) {
      const msg = errText(error);
      setUpdateStatus("error");
      setUpdateError(msg);
      notify("应用更新失败: " + msg);
    }
  }

  async function handleOpenReleasePage() {
    const url = updateInfo?.releaseUrl || updateConfig?.releasesUrl;
    if (!url) return;
    try {
      await invoke("open_release_page", { url });
    } catch (error) {
      notify("打开发布页失败: " + errText(error));
    }
  }

  async function handleToggleContextMenu(enable: boolean) {
    setIntegBusy(true);
    try {
      const next = await invoke<IntegrationStatus>("set_context_menu", { enable });
      setInteg(next);
      notify(enable ? "已注册右键菜单" : "已移除右键菜单");
      pushLog("系统集成：" + (enable ? "已开启右键菜单" : "已关闭右键菜单"));
    } catch (error) {
      const msg = errText(error);
      notify("更新右键菜单失败: " + msg);
      pushLog("更新右键菜单失败: " + msg);
    } finally {
      setIntegBusy(false);
    }
  }

  async function handleToggleFileAssoc(enable: boolean) {
    setIntegBusy(true);
    try {
      const next = await invoke<IntegrationStatus>("set_file_associations", { enable });
      setInteg(next);
      notify(enable ? "已关联常见压缩包格式" : "已取消压缩包文件关联");
      pushLog("系统集成：" + (enable ? "已关联压缩格式" : "已取消文件关联"));
    } catch (error) {
      const msg = errText(error);
      notify("更新文件关联失败: " + msg);
      pushLog("更新文件关联失败: " + msg);
    } finally {
      setIntegBusy(false);
    }
  }

  async function handleRefreshInteg() {
    setIntegBusy(true);
    try {
      const next = await invoke<IntegrationStatus>("refresh_integrations");
      setInteg(next);
      notify("已刷新系统集成路径");
      pushLog("系统集成：已重新注册当前路径");
    } catch (error) {
      notify("刷新系统集成失败: " + errText(error));
    } finally {
      setIntegBusy(false);
    }
  }

  async function handleEnableAllWinInteg() {
    setIntegBusy(true);
    try {
      await invoke<IntegrationStatus>("set_context_menu", { enable: true });
      const next = await invoke<IntegrationStatus>("set_file_associations", { enable: true });
      setInteg(next);
      notify("已启用右键菜单与压缩包文件关联");
      pushLog("系统集成：已一键启用右键菜单与文件关联");
    } catch (error) {
      notify("启用系统集成失败: " + errText(error));
    } finally {
      setIntegBusy(false);
    }
  }

  async function handleOpenDefaultApps() {
    try {
      await invoke("open_default_apps_settings");
    } catch (error) {
      notify("打开系统设置失败: " + errText(error));
    }
  }

  const currentVer = info?.version ?? updateConfig?.currentVersion ?? __APP_VERSION__;
  const busyUpdating = updateStatus === "checking" || updateStatus === "downloading" || updateStatus === "applying";
  const isMacUpdate = Boolean(
    updateConfig?.platform.startsWith("darwin-") || diag?.os === "macos" || integ?.platform === "macos",
  );

  return (
    <>
      <Drawer
        open={open}
        title="设置"
        subtitle="所有调整即时生效并自动保存"
        width={460}
        closeOnEscape={!licenseOpen}
        onClose={onClose}
        headerExtra={<span className="autosave-badge">自动保存</span>}
      >
        <div className="settings-stack">
          {/* 外观与交互 */}
          <section className="settings-group">
            <h3 className="group-title">外观与交互</h3>
            <div className="setting-card">
              <div className="setting-row">
                <div>
                  <div className="setting-label">界面主题</div>
                  <div className="toggle-hint">跟随系统或固定浅色 / 深色</div>
                </div>
                <div className="segmented">
                  {(["system", "light", "dark"] as ThemeMode[]).map((mode) => (
                    <button
                      key={mode}
                      type="button"
                      className={settings.theme === mode ? "active" : ""}
                      onClick={() => void onThemeChange(mode)}
                    >
                      {mode === "system" ? "跟随" : mode === "light" ? "浅色" : "深色"}
                    </button>
                  ))}
                </div>
              </div>
              <div className="setting-divider" />
              <ToggleRow
                label="拖入文件后自动开始"
                hint="拖入或选择压缩包后立即执行解压"
                checked={autoStart}
                onChange={onAutoStartChange}
              />
            </div>
          </section>

          {/* 系统集成（右键菜单 / 文件关联 / 打开方式） */}
          {integ ? (
            <section className="settings-group">
              <h3 className="group-title">系统集成</h3>
              <div className="setting-card">
                {integ.platform === "windows" ? (
                  <>
                    <div className="toggle-list">
                      <ToggleRow
                        label="资源管理器右键菜单"
                        hint="添加「Anyzip 解压」子菜单（Win11 在「显示更多选项」中）；支持单实例追加队列"
                        checked={integ.contextMenuEnabled}
                        onChange={(v) => {
                          if (!integBusy) void handleToggleContextMenu(v);
                        }}
                      />
                      <ToggleRow
                        label="压缩包文件关联"
                        hint={`注册为 zip / 7z / rar / tar.* / enc / 001 / z01 / r00 等 ${integ.extensions.length} 种格式打开方式`}
                        checked={integ.fileAssocEnabled}
                        onChange={(v) => {
                          if (!integBusy) void handleToggleFileAssoc(v);
                        }}
                      />
                    </div>

                    {integ.needsPathRefresh ? (
                      <div className="update-banner warn">
                        <span>检测到当前运行路径与已注册路径不一致，建议刷新注册</span>
                        <button
                          type="button"
                          className="link-btn"
                          disabled={integBusy}
                          onClick={() => void handleRefreshInteg()}
                        >
                          重新注册
                        </button>
                      </div>
                    ) : null}

                    <div className="setting-divider" />
                    <ToggleRow
                      label="双击压缩包自动智能解压"
                      hint="双击关联压缩包时弹出独立进度条小窗口立即解压；关闭后仅加入主窗口队列"
                      checked={settings.doubleClickAutoExtract}
                      onChange={(v) => commitImmediate({ doubleClickAutoExtract: v })}
                    />
                    {settings.doubleClickAutoExtract ? (
                      <div className="toggle-list">
                        <ToggleRow
                          label="弹窗解压后打开文件夹"
                          checked={settings.quickOpenFolder}
                          onChange={(v) => commitImmediate({ quickOpenFolder: v })}
                        />
                        <ToggleRow
                          label="弹窗解压后删除原压缩文件（移至回收站）"
                          hint="仅在完全解压成功后安全移入回收站（含分卷全部卷）"
                          checked={settings.quickDeleteArchive}
                          onChange={(v) => commitImmediate({ quickDeleteArchive: v })}
                        />
                        <ToggleRow
                          label="弹窗完成后自动关闭"
                          checked={settings.quickCloseOnDone}
                          onChange={(v) => commitImmediate({ quickCloseOnDone: v })}
                        />
                      </div>
                    ) : null}

                    <div className="btn-group wrap">
                      {!integ.contextMenuEnabled || !integ.fileAssocEnabled ? (
                        <button
                          type="button"
                          className="btn-soft sm"
                          disabled={integBusy}
                          onClick={() => void handleEnableAllWinInteg()}
                        >
                          一键全部启用
                        </button>
                      ) : null}
                      <button
                        type="button"
                        className="btn-soft sm"
                        disabled={integBusy}
                        onClick={() => void handleOpenDefaultApps()}
                      >
                        打开默认应用设置
                      </button>
                    </div>
                  </>
                ) : integ.platform === "macos" ? (
                  <>
                    <div className="setting-row">
                      <div>
                        <div className="setting-label">打开方式与文件关联</div>
                        <div className="toggle-hint">
                          已随 Anyzip.app 的 Info.plist 自动声明常见压缩包；在访达「显示简介 → 打开方式 → 全部更改」可设为默认
                        </div>
                      </div>
                      <span className="autosave-badge">随包注册</span>
                    </div>
                    <div className="setting-divider" />
                    <ToggleRow
                      label="访达右键「快速操作」"
                      hint="在 ~/Library/Services/ 安装「用 Anyzip 解压」，右键文件或文件夹即可直接解压"
                      checked={integ.contextMenuEnabled}
                      onChange={(v) => {
                        if (!integBusy) void handleToggleContextMenu(v);
                      }}
                    />
                    {integ.needsPathRefresh ? (
                      <div className="update-banner warn">
                        <span>快速操作指向的应用路径已变更，点击更新路径</span>
                        <button
                          type="button"
                          className="link-btn"
                          disabled={integBusy}
                          onClick={() => void handleRefreshInteg()}
                        >
                          更新路径
                        </button>
                      </div>
                    ) : null}
                    <div className="setting-divider" />
                    <ToggleRow
                      label="双击压缩包自动智能解压"
                      hint="双击关联压缩包时弹出独立进度条小窗口立即解压；关闭后仅加入主窗口队列"
                      checked={settings.doubleClickAutoExtract}
                      onChange={(v) => commitImmediate({ doubleClickAutoExtract: v })}
                    />
                    {settings.doubleClickAutoExtract ? (
                      <div className="toggle-list">
                        <ToggleRow
                          label="弹窗解压后打开文件夹"
                          checked={settings.quickOpenFolder}
                          onChange={(v) => commitImmediate({ quickOpenFolder: v })}
                        />
                        <ToggleRow
                          label="弹窗解压后删除原压缩文件（移至废纸篓）"
                          hint="仅在完全解压成功后移入废纸篓（含分卷全部卷）"
                          checked={settings.quickDeleteArchive}
                          onChange={(v) => commitImmediate({ quickDeleteArchive: v })}
                        />
                        <ToggleRow
                          label="弹窗完成后自动关闭"
                          checked={settings.quickCloseOnDone}
                          onChange={(v) => commitImmediate({ quickCloseOnDone: v })}
                        />
                      </div>
                    ) : null}
                  </>
                ) : (
                  <div className="toggle-hint">
                    当前平台暂不支持自动写入资源管理器右键菜单，可通过命令行传参或系统“打开方式”拉起。
                  </div>
                )}
              </div>
            </section>
          ) : null}

          {/* 软件更新（GitHub Releases） */}
          <section className="settings-group">
            <h3 className="group-title">软件更新</h3>
            <div className="setting-card update-card">
              <div className="setting-row">
                <div>
                  <div className="setting-label">
                    当前版本 <span className="mono">v{currentVer}</span>
                  </div>
                  <div className="toggle-hint">
                    来源：{updateConfig?.repo ?? "carrotluo5/upzip-desktop"} · GitHub Releases
                  </div>
                </div>
                <div className="btn-group">
                  <button
                    type="button"
                    className="btn-soft sm"
                    disabled={busyUpdating}
                    onClick={() => void handleCheckUpdate()}
                  >
                    <RefreshIcon size={13} className={updateStatus === "checking" ? "spin" : ""} />
                    <span>{updateStatus === "checking" ? "检查中…" : "检查更新"}</span>
                  </button>
                </div>
              </div>

              {updateStatus === "up-to-date" && updateInfo ? (
                <div className="update-banner ok">
                  <span>当前已是最新版本（GitHub 最新 v{updateInfo.latestVersion}）</span>
                  <button type="button" className="link-btn" onClick={() => void handleOpenReleasePage()}>
                    发布页
                  </button>
                </div>
              ) : null}

              {updateInfo && updateInfo.hasUpdate && updateStatus !== "up-to-date" ? (
                <div className="update-box">
                  <div className="update-box-head">
                    <div className="update-ver-row">
                      <span className="update-ver">发现新版本 v{updateInfo.latestVersion}</span>
                      {updateInfo.packageKind ? (
                        <span className="task-tag">
                          {updateInfo.packageKind === "update" ? "更新包" : "完整包"}
                        </span>
                      ) : null}
                      {updateInfo.assetSize != null ? (
                        <span className="muted">{humanBytes(updateInfo.assetSize)}</span>
                      ) : null}
                    </div>
                    <button
                      type="button"
                      className="link-btn inline-icon"
                      onClick={() => void handleOpenReleasePage()}
                    >
                      <span>GitHub</span>
                      <ExternalLinkIcon size={12} />
                    </button>
                  </div>

                  {updateInfo.notes ? (
                    <div className="update-notes-wrap">
                      <button
                        type="button"
                        className="link-btn"
                        onClick={() => setNotesExpanded((v) => !v)}
                      >
                        {notesExpanded ? "收起更新说明" : "查看更新说明"}
                      </button>
                      {notesExpanded ? <pre className="update-notes">{updateInfo.notes}</pre> : null}
                    </div>
                  ) : null}

                  {updateStatus === "downloading" ? (
                    <div className="update-prog">
                      <div className="batch-track">
                        <div
                          className={`batch-fill${updateProgress?.percent == null ? " indeterminate" : ""}`}
                          style={
                            updateProgress?.percent != null
                              ? { width: `${updateProgress.percent}%` }
                              : undefined
                          }
                        />
                      </div>
                      <div className="update-prog-meta">
                        <span>
                          正在下载 {updateInfo.assetName ?? "更新包"}…{" "}
                          {humanBytes(updateProgress?.downloaded ?? 0)}
                          {updateProgress?.total ? ` / ${humanBytes(updateProgress.total)}` : ""}
                        </span>
                        <span className="mono">
                          {updateProgress?.percent != null ? `${updateProgress.percent}%` : ""}
                        </span>
                      </div>
                    </div>
                  ) : null}

                  {updateStatus === "downloaded" && downloadedUpdate ? (
                    <div className="update-actions">
                      <button
                        type="button"
                        className="btn-primary sm"
                        onClick={() => void handleApplyUpdate()}
                      >
                        {isMacUpdate ? "在访达中打开更新包" : "立即重启并更新"}
                      </button>
                      {!isMacUpdate ? (
                        <button
                          type="button"
                          className="btn-soft sm"
                          onClick={() => void onRevealPath(downloadedUpdate.path)}
                        >
                          打开文件位置
                        </button>
                      ) : null}
                      <span className="muted small">
                        {downloadedUpdate.verified ? "SHA-256 已校验" : "已就绪"}
                      </span>
                    </div>
                  ) : updateStatus === "applying" ? (
                    <div className="update-banner ok">
                      {isMacUpdate ? "正在打开更新包所在位置…" : "正在替换新版并重启应用…"}
                    </div>
                  ) : updateStatus !== "downloading" ? (
                    <div className="update-actions">
                      {updateInfo.assetUrl && updateInfo.assetName ? (
                        <button
                          type="button"
                          className="btn-primary sm"
                          onClick={() => void handleDownloadUpdate()}
                        >
                          <DownloadIcon size={13} />
                          <span>下载更新</span>
                        </button>
                      ) : (
                        <button
                          type="button"
                          className="btn-primary sm"
                          onClick={() => void handleOpenReleasePage()}
                        >
                          前往 GitHub 下载
                        </button>
                      )}
                    </div>
                  ) : null}
                </div>
              ) : null}

              {updateStatus === "error" && updateError ? (
                <div className="update-banner bad">
                  <span>{updateError}</span>
                  <button type="button" className="link-btn" onClick={() => void handleOpenReleasePage()}>
                    打开 Releases
                  </button>
                </div>
              ) : null}
            </div>
          </section>

          {/* 输出与解压 */}
          <section className="settings-group">
            <h3 className="group-title">输出与解压</h3>
            <div className="setting-card">
              <div className="field-block">
                <label className="setting-label" htmlFor="output-root-input">
                  默认输出目录
                </label>
                <div className="field-inline">
                  <input
                    id="output-root-input"
                    type="text"
                    className="input-clean"
                    value={outputDraft}
                    placeholder="留空 = 解压到原压缩包所在目录"
                    onChange={(e) => {
                      const val = e.target.value;
                      setOutputDraft(val);
                      const trimmed = val.trim();
                      schedulePatch({ outputRoot: trimmed.length > 0 ? trimmed : null });
                    }}
                    onBlur={commitOutputText}
                  />
                  <button type="button" className="btn-soft" onClick={() => void pickOutputRoot()}>
                    浏览…
                  </button>
                  {outputDraft ? (
                    <button
                      type="button"
                      className="btn-ghost"
                      onClick={() => {
                        setOutputDraft("");
                        commitImmediate({ outputRoot: null });
                      }}
                    >
                      清除
                    </button>
                  ) : null}
                </div>
              </div>

              <div className="grid2">
                <div className="field-block">
                  <label className="setting-label" htmlFor="layout-select">
                    目录结构
                  </label>
                  <select
                    id="layout-select"
                    className="select-clean"
                    value={settings.layout}
                    onChange={(e) => commitImmediate({ layout: e.target.value as LayoutMode })}
                  >
                    <option value="smart">smart（智能单条目展开）</option>
                    <option value="folder">folder（总是新建文件夹）</option>
                    <option value="direct">direct（直接解到根目录）</option>
                  </select>
                </div>

                <div className="field-block">
                  <label className="setting-label" htmlFor="conflict-select">
                    文件冲突
                  </label>
                  <select
                    id="conflict-select"
                    className="select-clean"
                    value={settings.conflict}
                    onChange={(e) => commitImmediate({ conflict: e.target.value as ConflictMode })}
                  >
                    <option value="rename">rename（自动重命名）</option>
                    <option value="skip">skip（跳过已存在）</option>
                    <option value="overwrite">overwrite（直接覆盖）</option>
                    <option value="overwrite_older">overwrite_older（仅覆盖较旧文件）</option>
                    <option value="keep_larger">keep_larger（保留较大文件）</option>
                    <option value="ask">ask（逐项询问）</option>
                  </select>
                </div>

                <div className="field-block">
                  <div className="jobs-mode-head">
                    <label className="setting-label" htmlFor="jobs-input">
                      {settings.concurrencyMode === "auto"
                        ? "并发调度（自动 / 上限参考）"
                        : "并发任务数（1–8）"}
                    </label>
                    <div className="segmented compact">
                      <button
                        type="button"
                        className={settings.concurrencyMode === "manual" ? "active" : ""}
                        onClick={() => commitImmediate({ concurrencyMode: "manual" })}
                      >
                        固定
                      </button>
                      <button
                        type="button"
                        className={settings.concurrencyMode === "auto" ? "active" : ""}
                        onClick={() => commitImmediate({ concurrencyMode: "auto" })}
                      >
                        自动
                      </button>
                    </div>
                  </div>
                  <input
                    id="jobs-input"
                    type="number"
                    className="input-clean"
                    min={1}
                    max={8}
                    value={jobsDraft}
                    onChange={(e) => {
                      setJobsDraft(e.target.value);
                      if (e.target.value !== "") {
                        const v = Number(e.target.value);
                        if (Number.isFinite(v)) schedulePatch({ jobs: clampInt(v, 1, 8) });
                      }
                    }}
                    onBlur={() => commitJobs(true)}
                  />
                  {settings.concurrencyMode === "auto" ? (
                    <span className="toggle-hint">
                      自动识别 SSD/HDD 与吞吐动态调优；无法判断介质时回退此数值
                    </span>
                  ) : null}
                </div>

                <div className="field-block">
                  <label className="setting-label" htmlFor="depth-input">
                    最大嵌套层数（1–8）
                  </label>
                  <input
                    id="depth-input"
                    type="number"
                    className="input-clean"
                    min={1}
                    max={8}
                    value={depthDraft}
                    onChange={(e) => {
                      setDepthDraft(e.target.value);
                      if (e.target.value !== "") {
                        const v = Number(e.target.value);
                        if (Number.isFinite(v)) schedulePatch({ maxDepth: clampInt(v, 1, 8) });
                      }
                    }}
                    onBlur={() => commitMaxDepth(true)}
                  />
                </div>
              </div>

              <div className="setting-divider" />

              <div className="toggle-list">
                <ToggleRow
                  label="级联解压内层压缩包"
                  hint="自动递归展开嵌套在压缩包内部的归档文件"
                  checked={settings.nested}
                  onChange={(v) => commitImmediate({ nested: v })}
                />
                <ToggleRow
                  label="递归展开文件夹"
                  hint="拖入或选择文件夹时扫描其全部子目录"
                  checked={settings.recursive}
                  onChange={(v) => commitImmediate({ recursive: v })}
                />
                <ToggleRow
                  label="清理系统垃圾条目"
                  hint="自动移除 __MACOSX、.DS_Store、._*、Thumbs.db 等"
                  checked={settings.stripJunk}
                  onChange={(v) => commitImmediate({ stripJunk: v })}
                />
                <ToggleRow
                  label="跳过已成功处理的文件"
                  hint="按 processed.json 指纹跳过历史已解压文件"
                  checked={settings.skipProcessed}
                  onChange={(v) => commitImmediate({ skipProcessed: v })}
                />
                <ToggleRow
                  label="最后尝试空密码"
                  hint="候选密码均未命中时尝试空密码"
                  checked={settings.tryEmptyPassword}
                  onChange={(v) => commitImmediate({ tryEmptyPassword: v })}
                />
              </div>
            </div>
          </section>

          {/* 高级与诊断（默认折叠，流畅网格展开） */}
          <section className="settings-group">
            <button
              type="button"
              className="disclosure-btn"
              aria-expanded={advancedOpen}
              onClick={() => setAdvancedOpen((v) => !v)}
            >
              <span className="group-title">高级与诊断</span>
              <ChevronDownIcon size={15} className={advancedOpen ? "rot180" : ""} />
            </button>

            <div className={`disclosure-body${advancedOpen ? " is-open" : ""}`} aria-hidden={!advancedOpen}>
              <div className="disclosure-inner">
                <div className="setting-card">
                  <div className="toggle-list">
                    <ToggleRow
                      label="遇错立即停止整批"
                      hint="首个任务失败或缺密码后停止派发后续任务"
                      checked={settings.stopOnError}
                      onChange={(v) => commitImmediate({ stopOnError: v })}
                    />
                    <ToggleRow
                      label="展开 Office / JAR 文档容器"
                      hint="把 docx / xlsx / pptx / jar / apk 等当作压缩包解开"
                      checked={settings.forceDocuments}
                      onChange={(v) => commitImmediate({ forceDocuments: v })}
                    />
                    <ToggleRow
                      label="失败时保留临时目录"
                      hint="便于排查损坏压缩包的残留内容"
                      checked={settings.keepBroken}
                      onChange={(v) => commitImmediate({ keepBroken: v })}
                    />
                    <ToggleRow
                      label="允许执行 Windows 自解压 EXE"
                      hint="仅 Windows 有效；默认仅按数据解析，不运行可执行文件"
                      checked={settings.allowExecuteSfx}
                      onChange={(v) => commitImmediate({ allowExecuteSfx: v })}
                    />
                  </div>

                  <div className="field-block">
                    <label className="setting-label" htmlFor="ratio-input">
                      最小剩余空间倍率（1–3）
                    </label>
                    <input
                      id="ratio-input"
                      type="number"
                      className="input-clean"
                      min={1}
                      max={3}
                      step={0.05}
                      value={ratioDraft}
                      onChange={(e) => {
                        setRatioDraft(e.target.value);
                        if (e.target.value !== "") {
                          const v = Number(e.target.value);
                          if (Number.isFinite(v)) {
                            schedulePatch({ minFreeRatio: clampNum(v, 1, 3, 1.1) });
                          }
                        }
                      }}
                      onBlur={() => commitMinFreeRatio(true)}
                    />
                  </div>

                  <div className="setting-divider" />

                  <div className="btn-group wrap">
                    <button
                      type="button"
                      className="btn-soft sm"
                      onClick={() => void onCleanupStaging(settings.outputRoot ?? null)}
                    >
                      清理临时残留
                    </button>
                    <button
                      type="button"
                      className="btn-soft sm"
                      onClick={() => void onForgetProcessed()}
                    >
                      清除处理记录
                    </button>
                    <button type="button" className="btn-soft sm" onClick={() => void copyDiagnostics()}>
                      复制诊断 JSON
                    </button>
                    <button type="button" className="btn-soft sm" onClick={() => void onOpenLogDir()}>
                      打开日志目录
                    </button>
                    <button type="button" className="btn-soft sm" onClick={() => void openLicense()}>
                      7-Zip 许可证
                    </button>
                  </div>

                  <div className="kv-grid">
                    <div className="kv-item">
                      <span className="kv-k">版本 / 平台</span>
                      <span className="kv-v mono">
                        v{diag?.version ?? info?.version ?? "—"}
                        {diag && (diag.os || diag.arch) ? ` · ${diag.os ?? "?"}/${diag.arch ?? "?"}` : ""}
                      </span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-k">7-Zip 内核</span>
                      <span className="kv-v mono" title={diag?.sevenZip ?? info?.sevenZip ?? ""}>
                        {diag?.sevenZipVersion ?? info?.sevenZipVersion ?? "未找到"}
                      </span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-k">配置目录</span>
                      <span className="kv-v mono">{diag?.configDir ?? info?.configDir ?? "—"}</span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-k">配置文件</span>
                      <span className="kv-v mono">{configPath || info?.configPath || "—"}</span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-k">日志文件</span>
                      <span className="kv-v mono">{diag?.logPath ?? info?.logPath ?? "—"}</span>
                    </div>
                    <div className="kv-item">
                      <span className="kv-k">处理记录</span>
                      <span className="kv-v mono">
                        {diag?.processedCount != null ? `${diag.processedCount} 条` : "—"}
                      </span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </section>
        </div>
      </Drawer>

      {licenseOpen ? (
        <div className="modal-overlay" role="presentation" onClick={() => setLicenseOpen(false)}>
          <div
            className="modal-box"
            role="dialog"
            aria-modal="true"
            aria-label="7-Zip 许可证"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modal-head">
              <h4>7-Zip 许可证（GNU LGPL 2.1 + unRAR 限制）</h4>
              <button type="button" className="btn-ghost sm" onClick={() => setLicenseOpen(false)}>
                关闭
              </button>
            </div>
            <div className="modal-body">
              {licenseLoading ? (
                <div className="muted">正在读取许可证…</div>
              ) : licenseError ? (
                <div className="bad">{licenseError}</div>
              ) : (
                <pre className="licensepre">{licenseText ?? ""}</pre>
              )}
            </div>
          </div>
        </div>
      ) : null}
    </>
  );
}
