//! OS-level shell integration:
//! * Windows: per-user (`HKCU`, no UAC prompt) Explorer cascading context menu,
//!   archive file associations (`ProgID`, `OpenWithProgids`, `RegisteredApplications`),
//!   and silent installer/uninstaller maintenance CLI switches.
//! * macOS: declarative `Info.plist` associations managed by the `.app` bundle
//!   plus an optional user-installed Finder Quick Action (`~/Library/Services/`).

#[cfg(target_os = "macos")]
use std::path::PathBuf;

use serde::Serialize;

pub const ARCHIVE_EXTENSIONS: &[&str] = &[
    "zip", "7z", "rar", "tar", "gz", "tgz", "xz", "txz", "bz2", "tbz2", "zst", "tzst", "cab",
    "iso", "enc", "001", "z01", "r00",
];

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrationStatus {
    pub platform: String,
    pub context_menu_supported: bool,
    pub context_menu_enabled: bool,
    pub file_assoc_supported: bool,
    pub file_assoc_enabled: bool,
    pub file_assoc_managed_by_bundle: bool,
    pub needs_path_refresh: bool,
    pub registered_exe: Option<String>,
    pub current_exe: String,
    pub extensions: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaintenanceAction {
    InstallIntegration { from_installer: bool },
    UninstallIntegration,
    InstallShell,
    UninstallShell,
    InstallAssoc,
    UninstallAssoc,
}

/// Inspect raw CLI flags (without argv[0]) for silent installer / maintenance actions.
pub fn parse_maintenance_action(args: &[String]) -> Option<MaintenanceAction> {
    let has = |flag: &str| args.iter().any(|arg| arg == flag);
    if has("--install-integration") {
        return Some(MaintenanceAction::InstallIntegration {
            from_installer: has("--from-installer"),
        });
    }
    if has("--uninstall-integration") {
        return Some(MaintenanceAction::UninstallIntegration);
    }
    if has("--install-shell") {
        return Some(MaintenanceAction::InstallShell);
    }
    if has("--uninstall-shell") {
        return Some(MaintenanceAction::UninstallShell);
    }
    if has("--install-assoc") {
        return Some(MaintenanceAction::InstallAssoc);
    }
    if has("--uninstall-assoc") {
        return Some(MaintenanceAction::UninstallAssoc);
    }
    None
}

/// Run maintenance CLI switches before Tauri / single-instance initialization so
/// NSIS installer hooks never contend with or awaken a running GUI window.
pub fn handle_cli_maintenance_args(args: &[String]) -> Option<Result<(), String>> {
    let action = parse_maintenance_action(args)?;
    let res = match action {
        MaintenanceAction::InstallIntegration { from_installer } => {
            install_integration_from_cli(from_installer)
        }
        MaintenanceAction::UninstallIntegration => uninstall_integration_from_cli(),
        MaintenanceAction::InstallShell => set_context_menu_impl(true).map(|_| ()),
        MaintenanceAction::UninstallShell => set_context_menu_impl(false).map(|_| ()),
        MaintenanceAction::InstallAssoc => set_file_associations_impl(true).map(|_| ()),
        MaintenanceAction::UninstallAssoc => set_file_associations_impl(false).map(|_| ()),
    };
    Some(res)
}

fn current_exe_display() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法定位当前程序路径：{e}"))?;
    Ok(exe.to_string_lossy().into_owned())
}

/// Extract the executable path from a Windows `command` value like
/// `"C:\Program Files\Anyzip\Anyzip.exe" --extract "%1"`.
#[cfg(any(target_os = "windows", test))]
pub fn extract_exe_from_command(cmd: &str) -> Option<String> {
    let trimmed = cmd.trim();
    if let Some(after_open) = trimmed.strip_prefix('"') {
        let end = after_open.find('"')?;
        let exe = after_open[..end].trim();
        return (!exe.is_empty()).then(|| exe.to_string());
    }
    trimmed
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn extension_list() -> Vec<String> {
    ARCHIVE_EXTENSIONS.iter().map(|s| s.to_string()).collect()
}

// ========================================================================= Windows

#[cfg(target_os = "windows")]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::path::Path;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ, KEY_WRITE};
    use winreg::RegKey;

    const PROGID: &str = "Anyzip.Archive";
    const PROGID_PATH: &str = r"Software\Classes\Anyzip.Archive";
    const APP_REG_PATH: &str = r"Software\Anyzip";
    const CAPS_PATH: &str = r"Software\Anyzip\Capabilities";
    const BACKUP_PATH: &str = r"Software\Anyzip\BackupExt";
    const REGISTERED_APPS_PATH: &str = r"Software\RegisteredApplications";
    const CONTEXT_TARGETS: [&str; 2] = [
        r"Software\Classes\*\shell\Anyzip",
        r"Software\Classes\Directory\shell\Anyzip",
    ];
    const LEGACY_PROGID: &str = "Upzip.Archive";
    const LEGACY_PROGID_PATH: &str = r"Software\Classes\Upzip.Archive";
    const LEGACY_APP_REG_PATH: &str = r"Software\Upzip";
    const LEGACY_CAPS_PATH: &str = r"Software\Upzip\Capabilities";
    const LEGACY_BACKUP_PATH: &str = r"Software\Upzip\BackupExt";
    const LEGACY_CONTEXT_TARGETS: [&str; 2] = [
        r"Software\Classes\*\shell\Upzip",
        r"Software\Classes\Directory\shell\Upzip",
    ];

    const SHCNE_ASSOCCHANGED: i32 = 0x0800_0000;
    const SHCNF_IDLIST: u32 = 0x0000;

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    fn notify_shell() {
        // SAFETY: SHCNE_ASSOCCHANGED + SHCNF_IDLIST takes null item pointers.
        unsafe {
            SHChangeNotify(
                SHCNE_ASSOCCHANGED,
                SHCNF_IDLIST,
                std::ptr::null(),
                std::ptr::null(),
            );
        }
    }

    fn hkcu() -> RegKey {
        RegKey::predef(HKEY_CURRENT_USER)
    }

    fn delete_subkey_if_exists(root: &RegKey, subkey: &str) -> Result<(), String> {
        match root.delete_subkey_all(subkey) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("删除注册表项 {subkey} 失败：{e}")),
        }
    }

    fn delete_value_if_exists(key: &RegKey, name: &str) -> Result<(), String> {
        match key.delete_value(name) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("删除注册表值 {name} 失败：{e}")),
        }
    }

    fn reg_err(action: &str, path: &str, err: std::io::Error) -> String {
        format!("{action} {path} 失败：{err}")
    }

    fn set_menu_commands(exe: &str) -> [(&'static str, &'static str, String); 4] {
        [
            (
                "01_smart",
                "智能解压",
                format!("\"{exe}\" --extract \"%1\""),
            ),
            (
                "02_folder",
                "解压到同名文件夹",
                format!("\"{exe}\" --extract-folder \"%1\""),
            ),
            (
                "03_direct",
                "解压到当前文件夹",
                format!("\"{exe}\" --extract-direct \"%1\""),
            ),
            ("04_queue", "加入解压队列", format!("\"{exe}\" --queue \"%1\"")),
        ]
    }

    pub fn set_context_menu(enable: bool) -> Result<IntegrationStatus, String> {
        let root = hkcu();
        if enable {
            let exe = current_exe_display()?;
            let icon = format!("\"{exe}\",0");
            let items = set_menu_commands(&exe);
            for base in CONTEXT_TARGETS {
                let (key, _) = root
                    .create_subkey(base)
                    .map_err(|e| reg_err("创建注册表项", base, e))?;
                key.set_value("MUIVerb", &"Anyzip 解压")
                    .map_err(|e| reg_err("写入 MUIVerb", base, e))?;
                key.set_value("Icon", &icon)
                    .map_err(|e| reg_err("写入 Icon", base, e))?;
                key.set_value("SubCommands", &"")
                    .map_err(|e| reg_err("写入 SubCommands", base, e))?;

                let shell_path = format!("{base}\\shell");
                for (sub, label, cmd) in &items {
                    let item_path = format!("{shell_path}\\{sub}");
                    let (item_key, _) = root
                        .create_subkey(&item_path)
                        .map_err(|e| reg_err("创建子菜单", &item_path, e))?;
                    item_key
                        .set_value("MUIVerb", label)
                        .map_err(|e| reg_err("写入子菜单名称", &item_path, e))?;
                    item_key
                        .set_value("Icon", &icon)
                        .map_err(|e| reg_err("写入子菜单图标", &item_path, e))?;
                    let cmd_path = format!("{item_path}\\command");
                    let (cmd_key, _) = root
                        .create_subkey(&cmd_path)
                        .map_err(|e| reg_err("创建命令键", &cmd_path, e))?;
                    cmd_key
                        .set_value("", cmd)
                        .map_err(|e| reg_err("写入命令", &cmd_path, e))?;
                }
            }
            for legacy in LEGACY_CONTEXT_TARGETS {
                let _ = delete_subkey_if_exists(&root, legacy);
            }
        } else {
            for base in CONTEXT_TARGETS {
                delete_subkey_if_exists(&root, base)?;
            }
        }
        notify_shell();
        get_status()
    }

    fn application_names(exe: &str) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(name) = Path::new(exe).file_name().and_then(|n| n.to_str()) {
            if !name.is_empty() {
                names.push(name.to_string());
            }
        }
        if !names.iter().any(|n| n.eq_ignore_ascii_case("Anyzip.exe")) {
            names.push("Anyzip.exe".to_string());
        }
        names
    }

    pub fn set_file_associations(enable: bool) -> Result<IntegrationStatus, String> {
        let root = hkcu();
        if enable {
            let exe = current_exe_display()?;
            let icon = format!("\"{exe}\",0");
            let open_cmd = format!("\"{exe}\" --open \"%1\"");

            // 1. ProgID: HKCU\Software\Classes\Anyzip.Archive
            let (progid, _) = root
                .create_subkey(PROGID_PATH)
                .map_err(|e| reg_err("创建 ProgID", PROGID_PATH, e))?;
            progid
                .set_value("", &"Anyzip 压缩归档")
                .map_err(|e| reg_err("写入 ProgID 描述", PROGID_PATH, e))?;
            let (prog_icon, _) = progid
                .create_subkey("DefaultIcon")
                .map_err(|e| reg_err("创建 ProgID 图标", PROGID_PATH, e))?;
            prog_icon
                .set_value("", &icon)
                .map_err(|e| reg_err("写入 ProgID 图标", PROGID_PATH, e))?;
            let (prog_open, _) = progid
                .create_subkey(r"shell\open")
                .map_err(|e| reg_err("创建打开动词", PROGID_PATH, e))?;
            prog_open
                .set_value("", &"用 Anyzip 打开")
                .map_err(|e| reg_err("写入打开动词标签", PROGID_PATH, e))?;
            prog_open
                .set_value("Icon", &icon)
                .map_err(|e| reg_err("写入打开动词图标", PROGID_PATH, e))?;
            let (prog_cmd, _) = prog_open
                .create_subkey("command")
                .map_err(|e| reg_err("创建打开命令", PROGID_PATH, e))?;
            prog_cmd
                .set_value("", &open_cmd)
                .map_err(|e| reg_err("写入打开命令", PROGID_PATH, e))?;

            // 2. Applications registration ("Open With" dialog)
            for app_exe_name in application_names(&exe) {
                let app_path = format!(r"Software\Classes\Applications\{app_exe_name}");
                let (app_key, _) = root
                    .create_subkey(&app_path)
                    .map_err(|e| reg_err("创建应用注册", &app_path, e))?;
                app_key
                    .set_value("FriendlyAppName", &"Anyzip")
                    .map_err(|e| reg_err("写入 FriendlyAppName", &app_path, e))?;
                if let Ok((ico, _)) = app_key.create_subkey("DefaultIcon") {
                    let _ = ico.set_value("", &icon);
                }
                if let Ok((cmd, _)) = app_key.create_subkey(r"shell\open\command") {
                    let _ = cmd.set_value("", &open_cmd);
                }
                if let Ok((supp, _)) = app_key.create_subkey("SupportedTypes") {
                    for ext in ARCHIVE_EXTENSIONS {
                        let _ = supp.set_value(format!(".{ext}"), &"");
                    }
                }
            }

            // 3. Capabilities + RegisteredApplications (Windows Default Apps integration)
            let (caps, _) = root
                .create_subkey(CAPS_PATH)
                .map_err(|e| reg_err("创建 Capabilities", CAPS_PATH, e))?;
            caps.set_value("ApplicationName", &"Anyzip")
                .map_err(|e| reg_err("写入 ApplicationName", CAPS_PATH, e))?;
            caps.set_value("ApplicationDescription", &"Anyzip 智能批量解压工具")
                .map_err(|e| reg_err("写入 ApplicationDescription", CAPS_PATH, e))?;
            let (caps_assoc, _) = caps
                .create_subkey("FileAssociations")
                .map_err(|e| reg_err("创建 FileAssociations", CAPS_PATH, e))?;
            for ext in ARCHIVE_EXTENSIONS {
                caps_assoc
                    .set_value(format!(".{ext}"), &PROGID)
                    .map_err(|e| reg_err("写入扩展名能力", CAPS_PATH, e))?;
            }
            let (reg_apps, _) = root
                .create_subkey(REGISTERED_APPS_PATH)
                .map_err(|e| reg_err("打开 RegisteredApplications", REGISTERED_APPS_PATH, e))?;
            reg_apps
                .set_value("Anyzip", &CAPS_PATH)
                .map_err(|e| reg_err("注册默认应用", REGISTERED_APPS_PATH, e))?;

            // 4. Per-extension OpenWithProgids + HKCU default ProgID (preserving prior backup)
            let legacy_backup_root = root.open_subkey_with_flags(LEGACY_BACKUP_PATH, KEY_READ).ok();
            let (backup_root, _) = root
                .create_subkey(BACKUP_PATH)
                .map_err(|e| reg_err("创建备份键", BACKUP_PATH, e))?;
            for ext in ARCHIVE_EXTENSIONS {
                let ext_path = format!(r"Software\Classes\.{ext}");
                let (ext_key, _) = root
                    .create_subkey(&ext_path)
                    .map_err(|e| reg_err("创建扩展名键", &ext_path, e))?;
                let existing: String = ext_key.get_value("").unwrap_or_default();
                let backup_candidate: Option<String> = if existing == LEGACY_PROGID {
                    legacy_backup_root
                        .as_ref()
                        .and_then(|b| b.open_subkey_with_flags(format!(".{ext}"), KEY_READ).ok())
                        .and_then(|bk| bk.get_value::<String, _>("").ok())
                        .filter(|s| !s.is_empty() && s != PROGID && s != LEGACY_PROGID)
                } else if !existing.is_empty() && existing != PROGID {
                    Some(existing)
                } else {
                    None
                };
                if let Some(backup_val) = backup_candidate {
                    let backup_sub = format!(".{ext}");
                    let already_backed = backup_root
                        .open_subkey_with_flags(&backup_sub, KEY_READ)
                        .and_then(|k| k.get_value::<String, _>(""))
                        .map(|s| !s.is_empty())
                        .unwrap_or(false);
                    if !already_backed {
                        if let Ok((bk, _)) = backup_root.create_subkey(&backup_sub) {
                            let _ = bk.set_value("", &backup_val);
                        }
                    }
                }
                ext_key
                    .set_value("", &PROGID)
                    .map_err(|e| reg_err("设置扩展名关联", &ext_path, e))?;
                let (owp, _) = ext_key
                    .create_subkey("OpenWithProgids")
                    .map_err(|e| reg_err("写入 OpenWithProgids", &ext_path, e))?;
                owp.set_value(PROGID, &"")
                    .map_err(|e| reg_err("写入 OpenWithProgids 值", &ext_path, e))?;
                let _ = delete_value_if_exists(&owp, LEGACY_PROGID);
            }
            drop(legacy_backup_root);
            drop(backup_root);

            let _ = delete_subkey_if_exists(&root, LEGACY_PROGID_PATH);
            for legacy_app in [
                r"Software\Classes\Applications\Upzip.exe",
                r"Software\Classes\Applications\upzip.exe",
            ] {
                let _ = delete_subkey_if_exists(&root, legacy_app);
            }
            let _ = delete_subkey_if_exists(&root, LEGACY_CAPS_PATH);
            let _ = delete_subkey_if_exists(&root, LEGACY_BACKUP_PATH);
            if let Ok(reg_apps) = root.open_subkey_with_flags(REGISTERED_APPS_PATH, KEY_WRITE) {
                let _ = delete_value_if_exists(&reg_apps, "Upzip");
            }
            let _ = delete_subkey_if_exists(&root, LEGACY_APP_REG_PATH);
        } else {
            let exe = current_exe_display().unwrap_or_default();
            let backup_root = root.open_subkey_with_flags(BACKUP_PATH, KEY_READ).ok();
            for ext in ARCHIVE_EXTENSIONS {
                let owp_path = format!(r"Software\Classes\.{ext}\OpenWithProgids");
                if let Ok(owp) = root.open_subkey_with_flags(&owp_path, KEY_WRITE) {
                    let _ = delete_value_if_exists(&owp, PROGID);
                }
                let ext_path = format!(r"Software\Classes\.{ext}");
                if let Ok(ext_key) = root.open_subkey_with_flags(&ext_path, KEY_READ | KEY_WRITE) {
                    let current: String = ext_key.get_value("").unwrap_or_default();
                    if current == PROGID {
                        let restored = backup_root
                            .as_ref()
                            .and_then(|b| b.open_subkey_with_flags(format!(".{ext}"), KEY_READ).ok())
                            .and_then(|bk| bk.get_value::<String, _>("").ok())
                            .filter(|s| !s.is_empty() && s != PROGID && s != LEGACY_PROGID);
                        match restored {
                            Some(prev) => {
                                let _ = ext_key.set_value("", &prev);
                            }
                            None => {
                                let _ = delete_value_if_exists(&ext_key, "");
                            }
                        }
                    }
                }
            }
            drop(backup_root);

            delete_subkey_if_exists(&root, PROGID_PATH)?;
            for name in application_names(&exe) {
                delete_subkey_if_exists(&root, &format!(r"Software\Classes\Applications\{name}"))?;
            }
            delete_subkey_if_exists(&root, CAPS_PATH)?;
            delete_subkey_if_exists(&root, BACKUP_PATH)?;
            if let Ok(reg_apps) = root.open_subkey_with_flags(REGISTERED_APPS_PATH, KEY_WRITE) {
                let _ = delete_value_if_exists(&reg_apps, "Anyzip");
            }
        }
        notify_shell();
        get_status()
    }

    pub fn install_integration_from_cli(from_installer: bool) -> Result<(), String> {
        let root = hkcu();
        let initialized = root
            .open_subkey_with_flags(APP_REG_PATH, KEY_READ)
            .and_then(|k| k.get_value::<u32, _>("IntegrationInitialized"))
            .map(|v| v == 1)
            .unwrap_or(false);

        if !from_installer || !initialized {
            set_context_menu(true)?;
            set_file_associations(true)?;
            let (app_key, _) = root
                .create_subkey(APP_REG_PATH)
                .map_err(|e| reg_err("写入初始化标记", APP_REG_PATH, e))?;
            app_key
                .set_value("IntegrationInitialized", &1u32)
                .map_err(|e| reg_err("写入 IntegrationInitialized", APP_REG_PATH, e))?;
            return Ok(());
        }

        // Upgrade reinstall: refresh paths only for options that remain enabled.
        let status = get_status()?;
        if status.context_menu_enabled {
            set_context_menu(true)?;
        }
        if status.file_assoc_enabled {
            set_file_associations(true)?;
        }
        Ok(())
    }

    pub fn uninstall_integration_from_cli() -> Result<(), String> {
        if let Err(err) = set_context_menu(false) {
            eprintln!("[anyzip-gui] 卸载右键菜单失败：{err}");
        }
        if let Err(err) = set_file_associations(false) {
            eprintln!("[anyzip-gui] 卸载文件关联失败：{err}");
        }
        let root = hkcu();
        delete_subkey_if_exists(&root, APP_REG_PATH)?;
        notify_shell();
        Ok(())
    }

    pub fn get_status() -> Result<IntegrationStatus, String> {
        let root = hkcu();
        let current_exe = current_exe_display()?;

        let ctx_cmd: Option<String> = root
            .open_subkey_with_flags(
                r"Software\Classes\*\shell\Anyzip\shell\01_smart\command",
                KEY_READ,
            )
            .and_then(|k| k.get_value::<String, _>(""))
            .ok();
        let assoc_cmd: Option<String> = root
            .open_subkey_with_flags(r"Software\Classes\Anyzip.Archive\shell\open\command", KEY_READ)
            .and_then(|k| k.get_value::<String, _>(""))
            .ok();

        let ctx_exe = ctx_cmd.as_deref().and_then(extract_exe_from_command);
        let assoc_exe = assoc_cmd.as_deref().and_then(extract_exe_from_command);
        let context_menu_enabled = ctx_cmd.is_some();
        let file_assoc_enabled = assoc_cmd.is_some();

        let registered_exe = ctx_exe.clone().or_else(|| assoc_exe.clone());
        let current_norm = crate::normalize_windows_shell_path(&current_exe);
        let needs_path_refresh = [ctx_exe.as_deref(), assoc_exe.as_deref()]
            .into_iter()
            .flatten()
            .any(|path| {
                !crate::normalize_windows_shell_path(path).eq_ignore_ascii_case(&current_norm)
            });

        Ok(IntegrationStatus {
            platform: "windows".to_string(),
            context_menu_supported: true,
            context_menu_enabled,
            file_assoc_supported: true,
            file_assoc_enabled,
            file_assoc_managed_by_bundle: false,
            needs_path_refresh,
            registered_exe,
            current_exe,
            extensions: extension_list(),
        })
    }

    pub fn refresh_integrations() -> Result<IntegrationStatus, String> {
        let status = get_status()?;
        if status.context_menu_enabled {
            set_context_menu(true)?;
        }
        if status.file_assoc_enabled {
            set_file_associations(true)?;
        }
        get_status()
    }

    pub fn open_default_apps_settings() -> Result<(), String> {
        std::process::Command::new("explorer.exe")
            .arg("ms-settings:defaultapps")
            .spawn()
            .map_err(|e| format!("无法打开系统默认应用设置：{e}"))?;
        Ok(())
    }
}

// ========================================================================= macOS

#[cfg(target_os = "macos")]
mod mac {
    use super::*;
    use std::fs;
    use std::path::Path;

    const WORKFLOW_NAME: &str = "用 Anyzip 解压.workflow";
    const LEGACY_WORKFLOW_NAME: &str = "用 Upzip 解压.workflow";

    fn workflow_dir() -> Result<PathBuf, String> {
        let home = dirs::home_dir().ok_or_else(|| "无法定位用户主目录".to_string())?;
        Ok(home.join("Library").join("Services").join(WORKFLOW_NAME))
    }

    fn legacy_workflow_dir() -> Option<PathBuf> {
        dirs::home_dir().map(|home| {
            home.join("Library")
                .join("Services")
                .join(LEGACY_WORKFLOW_NAME)
        })
    }

    /// Resolve `.app` bundle path when running from `Anyzip.app/Contents/MacOS/anyzip`,
    /// or fall back to the executable path.
    fn resolve_launch_target(exe: &Path) -> PathBuf {
        if let Some(macos_dir) = exe.parent() {
            if macos_dir.file_name().and_then(|n| n.to_str()) == Some("MacOS") {
                if let Some(contents) = macos_dir.parent() {
                    if contents.file_name().and_then(|n| n.to_str()) == Some("Contents") {
                        if let Some(app_bundle) = contents.parent() {
                            if app_bundle.extension().and_then(|n| n.to_str()) == Some("app") {
                                return app_bundle.to_path_buf();
                            }
                        }
                    }
                }
            }
        }
        exe.to_path_buf()
    }

    fn refresh_services_daemon() {
        let pbs = Path::new("/System/Library/CoreServices/pbs");
        if pbs.is_file() {
            let _ = std::process::Command::new(pbs).arg("-update").status();
        }
    }

    pub fn build_workflow_info_plist() -> String {
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>NSServices</key>
	<array>
		<dict>
			<key>NSMenuItem</key>
			<dict>
				<key>default</key>
				<string>用 Anyzip 解压</string>
			</dict>
			<key>NSMessage</key>
			<string>runWorkflowAsService</string>
			<key>NSRequiredContext</key>
			<dict>
				<key>NSApplicationIdentifier</key>
				<string>com.apple.finder</string>
			</dict>
			<key>NSSendFileTypes</key>
			<array>
				<string>public.item</string>
			</array>
		</dict>
	</array>
</dict>
</plist>
"#
        .to_string()
    }

    pub fn build_workflow_document(target: &Path) -> String {
        let escaped_path = escape_xml(&target.to_string_lossy().replace('\'', "'\"'\"'"));
        let cmd = if target.extension().and_then(|e| e.to_str()) == Some("app") {
            format!("open -a '{escaped_path}' \"$@\"")
        } else {
            format!("'{escaped_path}' --extract \"$@\"")
        };
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AMApplicationBuild</key>
	<string>523</string>
	<key>AMApplicationVersion</key>
	<string>2.10</string>
	<key>AMDocumentVersion</key>
	<string>2</string>
	<key>actions</key>
	<array>
		<dict>
			<key>action</key>
			<dict>
				<key>AMAccepts</key>
				<dict>
					<key>Container</key>
					<string>List</string>
					<key>Optional</key>
					<true/>
					<key>Types</key>
					<array>
						<string>com.apple.cocoa.path</string>
					</array>
				</dict>
				<key>AMActionVersion</key>
				<string>2.0.3</string>
				<key>AMApplication</key>
				<array>
					<string>Automator</string>
				</array>
				<key>AMParameterProperties</key>
				<dict>
					<key>COMMAND_STRING</key>
					<dict/>
					<key>CheckedForUserDefaultShell</key>
					<dict/>
					<key>inputMethod</key>
					<dict/>
					<key>shell</key>
					<dict/>
					<key>source</key>
					<dict/>
				</dict>
				<key>AMProvides</key>
				<dict>
					<key>Container</key>
					<string>List</string>
					<key>Types</key>
					<array>
						<string>com.apple.cocoa.path</string>
					</array>
				</dict>
				<key>ActionBundlePath</key>
				<string>/System/Library/Automator/Run Shell Script.action</string>
				<key>ActionName</key>
				<string>Run Shell Script</string>
				<key>ActionParameters</key>
				<dict>
					<key>COMMAND_STRING</key>
					<string>{cmd}</string>
					<key>CheckedForUserDefaultShell</key>
					<true/>
					<key>inputMethod</key>
					<integer>1</integer>
					<key>shell</key>
					<string>/bin/zsh</string>
					<key>source</key>
					<string></string>
				</dict>
				<key>BundleIdentifier</key>
				<string>com.apple.RunShellScript</string>
				<key>CFBundleVersion</key>
				<string>2.0.3</string>
				<key>CanShowSelectedItemsWhenRun</key>
				<false/>
				<key>CanShowWhenRun</key>
				<true/>
				<key>Category</key>
				<array>
					<string>AMCategoryUtilities</string>
				</array>
				<key>Class Name</key>
				<string>RunShellScriptAction</string>
				<key>InputUUID</key>
				<string>D18D4C98-7C5A-4B61-A53E-66B1526C9F01</string>
				<key>Keywords</key>
				<array>
					<string>Shell</string>
				</array>
				<key>OutputUUID</key>
				<string>D18D4C98-7C5A-4B61-A53E-66B1526C9F02</string>
				<key>UUID</key>
				<string>D18D4C98-7C5A-4B61-A53E-66B1526C9F03</string>
				<key>UnlocalizedApplications</key>
				<array>
					<string>Automator</string>
				</array>
				<key>arguments</key>
				<dict/>
			</dict>
		</dict>
	</array>
	<key>connectors</key>
	<dict/>
	<key>workflowMetaData</key>
	<dict>
		<key>serviceApplicationBundleID</key>
		<string>com.apple.finder</string>
		<key>serviceApplicationPath</key>
		<string>/System/Library/CoreServices/Finder.app</string>
		<key>serviceInputTypeIdentifier</key>
		<string>com.apple.Automator.fileSystemObject</string>
		<key>serviceOutputTypeIdentifier</key>
		<string>com.apple.Automator.nothing</string>
		<key>serviceProcessesInput</key>
		<integer>0</integer>
		<key>systemImageName</key>
		<string>NSActionTemplate</string>
		<key>useAutomaticInputType</key>
		<integer>0</integer>
		<key>workflowTypeIdentifier</key>
		<string>com.apple.Automator.servicesMenu</string>
	</dict>
</dict>
</plist>
"#
        )
    }

    pub fn set_context_menu(enable: bool) -> Result<IntegrationStatus, String> {
        let dir = workflow_dir()?;
        if enable {
            let exe = std::env::current_exe().map_err(|e| format!("无法定位应用路径：{e}"))?;
            let target = resolve_launch_target(&exe);
            let contents = dir.join("Contents");
            fs::create_dir_all(&contents)
                .map_err(|e| format!("创建快速操作目录失败：{e}"))?;
            fs::write(contents.join("Info.plist"), build_workflow_info_plist())
                .map_err(|e| format!("写入快速操作 Info.plist 失败：{e}"))?;
            fs::write(contents.join("document.wflow"), build_workflow_document(&target))
                .map_err(|e| format!("写入快速操作工作流失败：{e}"))?;
            if let Some(old_dir) = legacy_workflow_dir() {
                if old_dir.exists() {
                    let _ = fs::remove_dir_all(&old_dir);
                }
            }
        } else if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| format!("移除快速操作失败：{e}"))?;
        }
        refresh_services_daemon();
        get_status()
    }

    pub fn get_status() -> Result<IntegrationStatus, String> {
        let current_exe = current_exe_display()?;
        let dir = workflow_dir()?;
        let doc = dir.join("Contents").join("document.wflow");
        let context_menu_enabled = doc.is_file();
        let target = resolve_launch_target(Path::new(&current_exe));
        let needs_path_refresh = if context_menu_enabled {
            let text = fs::read_to_string(&doc).unwrap_or_default();
            !text.contains(&escape_xml(&target.to_string_lossy().replace('\'', "'\"'\"'")))
        } else {
            false
        };
        Ok(IntegrationStatus {
            platform: "macos".to_string(),
            context_menu_supported: true,
            context_menu_enabled,
            file_assoc_supported: true,
            file_assoc_enabled: true,
            file_assoc_managed_by_bundle: true,
            needs_path_refresh,
            registered_exe: context_menu_enabled.then(|| dir.to_string_lossy().into_owned()),
            current_exe,
            extensions: extension_list(),
        })
    }

    pub fn open_default_apps_settings() -> Result<(), String> {
        std::process::Command::new("open")
            .arg("x-apple.systempreferences:com.apple.ExtensionsPreferences")
            .spawn()
            .map_err(|e| format!("无法打开系统扩展设置：{e}"))?;
        Ok(())
    }
}

#[allow(dead_code)]
pub fn escape_xml(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

// ========================================================================= cross-platform dispatch

fn install_integration_from_cli(_from_installer: bool) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        return win::install_integration_from_cli(_from_installer);
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(())
    }
}

fn uninstall_integration_from_cli() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        return win::uninstall_integration_from_cli();
    }
    #[cfg(not(target_os = "windows"))]
    {
        Ok(())
    }
}

pub fn get_status_impl() -> Result<IntegrationStatus, String> {
    #[cfg(target_os = "windows")]
    {
        return win::get_status();
    }
    #[cfg(target_os = "macos")]
    {
        return mac::get_status();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Ok(IntegrationStatus {
            platform: std::env::consts::OS.to_string(),
            context_menu_supported: false,
            context_menu_enabled: false,
            file_assoc_supported: false,
            file_assoc_enabled: false,
            file_assoc_managed_by_bundle: false,
            needs_path_refresh: false,
            registered_exe: None,
            current_exe: current_exe_display().unwrap_or_default(),
            extensions: extension_list(),
        })
    }
}

pub fn set_context_menu_impl(enable: bool) -> Result<IntegrationStatus, String> {
    #[cfg(target_os = "windows")]
    {
        return win::set_context_menu(enable);
    }
    #[cfg(target_os = "macos")]
    {
        return mac::set_context_menu(enable);
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = enable;
        Err("当前操作系统暂不支持自动写入右键菜单".into())
    }
}

pub fn set_file_associations_impl(enable: bool) -> Result<IntegrationStatus, String> {
    #[cfg(target_os = "windows")]
    {
        return win::set_file_associations(enable);
    }
    #[cfg(target_os = "macos")]
    {
        let _ = enable;
        return mac::get_status();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = enable;
        Err("当前操作系统暂不支持自动关联扩展名".into())
    }
}

#[tauri::command]
pub fn integration_status() -> Result<IntegrationStatus, String> {
    get_status_impl()
}

#[tauri::command]
pub fn set_context_menu(enable: bool) -> Result<IntegrationStatus, String> {
    let status = set_context_menu_impl(enable)?;
    crate::append_log_line(&format!("系统集成：右键菜单 enable={enable}"));
    Ok(status)
}

#[tauri::command]
pub fn set_file_associations(enable: bool) -> Result<IntegrationStatus, String> {
    let status = set_file_associations_impl(enable)?;
    crate::append_log_line(&format!("系统集成：文件关联 enable={enable}"));
    Ok(status)
}

#[tauri::command]
pub fn refresh_integrations() -> Result<IntegrationStatus, String> {
    #[cfg(target_os = "windows")]
    {
        let status = win::refresh_integrations()?;
        crate::append_log_line("系统集成：已刷新当前可执行路径注册");
        return Ok(status);
    }
    #[cfg(target_os = "macos")]
    {
        let cur = mac::get_status()?;
        if cur.context_menu_enabled {
            return mac::set_context_menu(true);
        }
        return Ok(cur);
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        get_status_impl()
    }
}

#[tauri::command]
pub fn open_default_apps_settings() -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        return win::open_default_apps_settings();
    }
    #[cfg(target_os = "macos")]
    {
        return mac::open_default_apps_settings();
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        Err("当前操作系统不支持打开默认应用设置".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_exe_handles_quoted_and_unquoted_commands() {
        assert_eq!(
            extract_exe_from_command(r#""C:\Program Files\Anyzip\Anyzip.exe" --extract "%1""#),
            Some(r"C:\Program Files\Anyzip\Anyzip.exe".to_string())
        );
        assert_eq!(
            extract_exe_from_command(r"D:\Tools\Anyzip.exe %1"),
            Some(r"D:\Tools\Anyzip.exe".to_string())
        );
        assert_eq!(extract_exe_from_command(""), None);
    }

    #[test]
    fn maintenance_args_match_installer_and_manual_flags() {
        assert_eq!(
            parse_maintenance_action(&[
                "--install-integration".into(),
                "--from-installer".into()
            ]),
            Some(MaintenanceAction::InstallIntegration {
                from_installer: true
            })
        );
        assert_eq!(
            parse_maintenance_action(&["--install-integration".into()]),
            Some(MaintenanceAction::InstallIntegration {
                from_installer: false
            })
        );
        assert_eq!(
            parse_maintenance_action(&["--uninstall-integration".into()]),
            Some(MaintenanceAction::UninstallIntegration)
        );
        assert_eq!(
            parse_maintenance_action(&["--extract".into(), r"C:\a.zip".into()]),
            None
        );
    }

    #[test]
    fn xml_escaping_quotes_reserved_characters() {
        assert_eq!(
            escape_xml(r#"A & B <test> "q" 's'"#),
            "A &amp; B &lt;test&gt; &quot;q&quot; &apos;s&apos;"
        );
    }
}
