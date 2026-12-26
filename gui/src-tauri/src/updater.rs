//! GitHub Releases self-updater for Anyzip.
//!
//! Update flow:
//! 1. `check_for_update` fetches `<repo>/releases/latest/download/latest.json`
//!    (no GitHub REST rate limits). If missing or unparseable (e.g. older
//!    releases), it falls back to `api.github.com/repos/<repo>/releases/latest`.
//! 2. `download_update` streams the selected platform asset (`*-update.zip`
//!    preferred, falling back to `*-setup.exe` / `*-portable.zip` / `.dmg` / `.app.zip`)
//!    into `<local_data_dir>/Anyzip/updates/` while computing SHA-256 and emitting
//!    `anyzip://update-progress`.
//! 3. `apply_update` performs in-place binary/bundle swap + auto-relaunch on both
//!    Windows (`.zip` update package or NSIS `.exe` installer) and macOS (`.app`
//!    bundle extracted via `ditto`, validated via `plutil` + Mach-O check,
//!    atomically swapped with rollback, and relaunched via `open`), falling
//!    back to Finder/Explorer reveal when running outside a writable bundle.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};

#[cfg(target_os = "windows")]
use std::io;
#[cfg(any(target_os = "windows", target_os = "macos", test))]
use std::io::Read;
#[cfg(any(target_os = "windows", target_os = "macos", test))]
use zip::ZipArchive;

pub const DEFAULT_REPO: &str = "carrotluo5/anyzip";
pub const EVENT_UPDATE_PROGRESS: &str = "anyzip://update-progress";

#[derive(Clone, Copy, Debug)]
pub struct BuiltinMirror {
    pub id: &'static str,
    pub label: &'static str,
    pub prefix: &'static str,
}

/// Verified GitHub release acceleration mirrors, ordered by live latency and
/// operator diversity. GitHub direct is always appended as the final fallback.
pub const BUILTIN_MIRRORS: &[BuiltinMirror] = &[
    BuiltinMirror {
        id: "edgeone-gh-proxy",
        label: "EdgeOne 加速 (gh-proxy.org)",
        prefix: "https://edgeone.gh-proxy.org/",
    },
    BuiltinMirror {
        id: "gh-proxy-org",
        label: "gh-proxy.org",
        prefix: "https://gh-proxy.org/",
    },
    BuiltinMirror {
        id: "gh-proxy-com",
        label: "gh-proxy.com",
        prefix: "https://gh-proxy.com/",
    },
    BuiltinMirror {
        id: "ghproxy-net",
        label: "ghproxy.net",
        prefix: "https://ghproxy.net/",
    },
    BuiltinMirror {
        id: "wget-la",
        label: "wget.la",
        prefix: "https://wget.la/",
    },
];

static LAST_GOOD_MIRROR: Mutex<Option<String>> = Mutex::new(None);

fn get_last_good_mirror() -> Option<String> {
    LAST_GOOD_MIRROR
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

fn set_last_good_mirror(id: Option<String>) {
    *LAST_GOOD_MIRROR.lock().unwrap_or_else(|p| p.into_inner()) = id;
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MirrorOption {
    pub id: String,
    pub label: String,
    pub prefix: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DownloadRoute {
    id: String,
    label: String,
    url: String,
    is_mirror: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateConfig {
    pub repo: String,
    pub current_version: String,
    pub platform: String,
    pub manifest_url: String,
    pub releases_url: String,
    pub mirrors: Vec<MirrorOption>,
    pub env_mirror_override: Option<String>,
    pub can_auto_apply: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub has_update: bool,
    pub release_url: String,
    pub published_at: Option<String>,
    pub notes: Option<String>,
    pub asset_name: Option<String>,
    pub asset_url: Option<String>,
    pub asset_size: Option<u64>,
    pub asset_sha256: Option<String>,
    pub package_kind: Option<String>,
    pub source: String,
    pub route_label: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateProgressEvent {
    pub downloaded: u64,
    pub total: Option<u64>,
    pub percent: Option<u8>,
    pub route_label: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadedUpdate {
    pub path: String,
    pub asset_name: String,
    pub size: u64,
    pub sha256: String,
    pub verified: bool,
    pub route_label: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyUpdateResult {
    pub mode: String,
    pub path: Option<String>,
    pub message: String,
}

#[derive(Debug, Deserialize)]
struct LatestManifest {
    version: String,
    #[serde(default)]
    pub_date: Option<String>,
    #[serde(default)]
    release_url: Option<String>,
    #[serde(default)]
    notes: Option<String>,
    #[serde(default)]
    platforms: HashMap<String, ManifestPlatform>,
}

#[derive(Debug, Deserialize)]
struct ManifestPlatform {
    #[serde(default)]
    update_asset: Option<String>,
    #[serde(default)]
    update_url: Option<String>,
    #[serde(default)]
    update_sha256: Option<String>,
    #[serde(default)]
    update_size: Option<u64>,
    #[serde(default)]
    full_asset: Option<String>,
    #[serde(default)]
    full_url: Option<String>,
    #[serde(default)]
    full_sha256: Option<String>,
    #[serde(default)]
    full_size: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

#[derive(Clone, Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

fn configured_repo() -> String {
    std::env::var("ANYZIP_UPDATE_REPO")
        .ok()
        .or_else(|| std::env::var("UPZIP_UPDATE_REPO").ok())
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| s.contains('/'))
        .unwrap_or_else(|| DEFAULT_REPO.to_string())
}

fn configured_manifest_override() -> Option<String> {
    std::env::var("ANYZIP_UPDATE_MANIFEST_URL")
        .ok()
        .or_else(|| std::env::var("UPZIP_UPDATE_MANIFEST_URL").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn configured_mirror_override() -> Option<String> {
    std::env::var("ANYZIP_UPDATE_MIRROR")
        .ok()
        .or_else(|| std::env::var("UPZIP_UPDATE_MIRROR").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn is_valid_custom_mirror_prefix(raw: &str) -> bool {
    matches!(url_host_and_path(raw.trim()), Some((host, _)) if !host.is_empty())
}

fn apply_mirror_prefix(prefix: &str, target_url: &str) -> String {
    format!("{}/{target_url}", prefix.trim().trim_end_matches('/'))
}

fn push_builtin_route(out: &mut Vec<DownloadRoute>, mirror: &BuiltinMirror, target_url: &str) {
    if out.iter().any(|r| r.id == mirror.id) {
        return;
    }
    out.push(DownloadRoute {
        id: mirror.id.to_string(),
        label: mirror.label.to_string(),
        url: apply_mirror_prefix(mirror.prefix, target_url),
        is_mirror: true,
    });
}

fn build_route_candidates(
    target_url: &str,
    mode: &str,
    env_override: Option<&str>,
    last_good_id: Option<&str>,
) -> Vec<DownloadRoute> {
    const GH_PREFIX: &str = "https://github.com/";
    let is_github_https = target_url
        .get(..GH_PREFIX.len())
        .map(|p| p.eq_ignore_ascii_case(GH_PREFIX))
        .unwrap_or(false);
    if !is_github_https {
        return vec![DownloadRoute {
            id: "direct".to_string(),
            label: "直连".to_string(),
            url: target_url.to_string(),
            is_mirror: false,
        }];
    }

    let raw_sel = env_override
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| mode.trim());
    if raw_sel.eq_ignore_ascii_case("direct")
        || raw_sel.eq_ignore_ascii_case("off")
        || raw_sel.eq_ignore_ascii_case("none")
    {
        return vec![DownloadRoute {
            id: "direct".to_string(),
            label: "GitHub 直连".to_string(),
            url: target_url.to_string(),
            is_mirror: false,
        }];
    }

    let mut out = Vec::with_capacity(BUILTIN_MIRRORS.len() + 2);
    if is_valid_custom_mirror_prefix(raw_sel) {
        if let Some((host, _)) = url_host_and_path(raw_sel) {
            out.push(DownloadRoute {
                id: "custom".to_string(),
                label: format!("自定义镜像 ({host})"),
                url: apply_mirror_prefix(raw_sel, target_url),
                is_mirror: true,
            });
        }
    } else if let Some(preferred) = BUILTIN_MIRRORS.iter().find(|m| m.id == raw_sel) {
        push_builtin_route(&mut out, preferred, target_url);
    } else if let Some(sticky_id) = last_good_id {
        if let Some(sticky) = BUILTIN_MIRRORS.iter().find(|m| m.id == sticky_id) {
            push_builtin_route(&mut out, sticky, target_url);
        }
    }

    for mirror in BUILTIN_MIRRORS {
        push_builtin_route(&mut out, mirror, target_url);
    }

    out.push(DownloadRoute {
        id: "direct".to_string(),
        label: "GitHub 直连".to_string(),
        url: target_url.to_string(),
        is_mirror: false,
    });
    out
}

fn detect_auto_apply_support() -> bool {
    #[cfg(target_os = "windows")]
    {
        true
    }
    #[cfg(target_os = "macos")]
    {
        std::env::current_exe()
            .ok()
            .and_then(|exe| resolve_macos_app_bundle(&exe))
            .map(|bundle| !is_app_translocated(&bundle))
            .unwrap_or(false)
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        false
    }
}

fn build_config() -> UpdateConfig {
    let repo = configured_repo();
    let manifest_url = configured_manifest_override()
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases/latest/download/latest.json"));
    let mirrors = BUILTIN_MIRRORS
        .iter()
        .map(|m| MirrorOption {
            id: m.id.to_string(),
            label: m.label.to_string(),
            prefix: m.prefix.to_string(),
        })
        .collect();
    UpdateConfig {
        current_version: env!("CARGO_PKG_VERSION").to_string(),
        platform: current_platform_key().to_string(),
        manifest_url,
        releases_url: format!("https://github.com/{repo}/releases"),
        repo,
        mirrors,
        env_mirror_override: configured_mirror_override(),
        can_auto_apply: detect_auto_apply_support(),
    }
}

pub fn current_platform_key() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => "windows-x86_64",
        ("windows", "aarch64") => "windows-aarch64",
        ("macos", "aarch64") => "darwin-aarch64",
        ("macos", "x86_64") => "darwin-x86_64",
        ("linux", "x86_64") => "linux-x86_64",
        ("linux", "aarch64") => "linux-aarch64",
        _ => "unknown",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParsedSemver {
    major: u64,
    minor: u64,
    patch: u64,
    pre: Option<String>,
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw.trim();
    let no_v = trimmed
        .strip_prefix('v')
        .or_else(|| trimmed.strip_prefix('V'))
        .unwrap_or(trimmed);
    let no_build = no_v.split('+').next()?.trim();
    let (core, pre) = match no_build.split_once('-') {
        Some((c, p)) => (c, Some(p.to_string())),
        None => (no_build, None),
    };
    let mut parts = core.split('.');
    let major: u64 = parts.next()?.parse().ok()?;
    let minor: u64 = parts.next().unwrap_or("0").parse().ok()?;
    let patch: u64 = parts.next().unwrap_or("0").parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some(ParsedSemver {
        major,
        minor,
        patch,
        pre,
    })
}

/// Compare two version strings (`current` vs `latest`).
/// Returns true only if `latest` is strictly newer than `current`.
pub fn is_newer_version(current: &str, latest: &str) -> bool {
    let Some(cur) = parse_semver(current) else {
        return false;
    };
    let Some(lat) = parse_semver(latest) else {
        return false;
    };
    let cur_tuple = (cur.major, cur.minor, cur.patch);
    let lat_tuple = (lat.major, lat.minor, lat.patch);
    if lat_tuple != cur_tuple {
        return lat_tuple > cur_tuple;
    }
    match (cur.pre, lat.pre) {
        (Some(_), None) => true,  // stable beats pre-release of same tuple
        (None, Some(_)) => false, // pre-release never beats stable of same tuple
        (None, None) => false,
        (Some(a), Some(b)) => compare_prerelease(&b, &a) == std::cmp::Ordering::Greater,
    }
}

fn compare_prerelease(a: &str, b: &str) -> std::cmp::Ordering {
    let mut ia = a.split('.');
    let mut ib = b.split('.');
    loop {
        match (ia.next(), ib.next()) {
            (None, None) => return std::cmp::Ordering::Equal,
            (None, Some(_)) => return std::cmp::Ordering::Less,
            (Some(_), None) => return std::cmp::Ordering::Greater,
            (Some(pa), Some(pb)) => {
                let ord = match (pa.parse::<u64>(), pb.parse::<u64>()) {
                    (Ok(na), Ok(nb)) => na.cmp(&nb),
                    (Ok(_), Err(_)) => std::cmp::Ordering::Less,
                    (Err(_), Ok(_)) => std::cmp::Ordering::Greater,
                    (Err(_), Err(_)) => pa.cmp(pb),
                };
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

fn url_host_and_path(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    if rest.is_empty() || rest.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    match rest.split_once('/') {
        Some((host, path)) => Some((host, path)),
        None => Some((rest, "")),
    }
}

fn has_repo_prefix(path: &str, repo: &str) -> bool {
    if path.eq_ignore_ascii_case(repo) {
        return true;
    }
    let Some(prefix) = path.get(..repo.len()) else {
        return false;
    };
    prefix.eq_ignore_ascii_case(repo) && path.as_bytes().get(repo.len()) == Some(&b'/')
}

/// Only allow HTTPS requests to our GitHub repo or GitHub's release asset CDN
/// (or an explicit `ANYZIP_UPDATE_MANIFEST_URL` / `UPZIP_UPDATE_MANIFEST_URL` origin when configured).
pub fn is_allowed_github_url(url: &str, repo: &str, extra_manifest_url: Option<&str>) -> bool {
    let Some((host, path)) = url_host_and_path(url) else {
        return false;
    };
    if host.eq_ignore_ascii_case("github.com") {
        return has_repo_prefix(path, repo);
    }
    if host.eq_ignore_ascii_case("objects.githubusercontent.com")
        || host.eq_ignore_ascii_case("release-assets.githubusercontent.com")
        || host.eq_ignore_ascii_case("github-releases.githubusercontent.com")
    {
        return !path.is_empty();
    }
    if let Some(extra) = extra_manifest_url {
        if let Some((extra_host, _)) = url_host_and_path(extra) {
            if host.eq_ignore_ascii_case(extra_host) {
                return true;
            }
        }
    }
    false
}

fn is_allowed_release_page_url(url: &str, repo: &str) -> bool {
    let Some((host, path)) = url_host_and_path(url) else {
        return false;
    };
    if !host.eq_ignore_ascii_case("github.com") {
        return false;
    }
    has_repo_prefix(path, repo)
}

fn unique_part_path(dir: &Path, safe_name: &str) -> PathBuf {
    static PART_SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = PART_SEQ.fetch_add(1, Ordering::Relaxed);
    dir.join(format!(".{safe_name}.{}.{seq}.part", std::process::id()))
}

fn sanitize_asset_name(name: &str) -> Result<String, String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains(':')
        || trimmed.chars().any(|c| c.is_control())
    {
        return Err("更新包文件名不合法".into());
    }
    Ok(trimmed.to_string())
}

fn http_client(
    connect_timeout: Duration,
    read_timeout: Duration,
    total_timeout: Duration,
) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(format!("Anyzip/{}", env!("CARGO_PKG_VERSION")))
        .connect_timeout(connect_timeout)
        .read_timeout(read_timeout)
        .timeout(total_timeout)
        .build()
        .map_err(|error| format!("初始化 HTTP 客户端失败：{error}"))
}

fn is_html_content_type(headers: &reqwest::header::HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.to_ascii_lowercase().contains("text/html"))
        .unwrap_or(false)
}

fn clean_version_tag(tag: &str) -> String {
    let t = tag.trim();
    t.strip_prefix('v')
        .or_else(|| t.strip_prefix('V'))
        .unwrap_or(t)
        .to_string()
}

fn select_manifest_package(
    platform: &ManifestPlatform,
) -> (Option<String>, Option<String>, Option<u64>, Option<String>, Option<String>) {
    if let Some(url) = platform.update_url.as_ref().filter(|s| !s.is_empty()) {
        return (
            platform.update_asset.clone(),
            Some(url.clone()),
            platform.update_size,
            platform.update_sha256.clone(),
            Some("update".to_string()),
        );
    }
    if let Some(url) = platform.full_url.as_ref().filter(|s| !s.is_empty()) {
        return (
            platform.full_asset.clone(),
            Some(url.clone()),
            platform.full_size,
            platform.full_sha256.clone(),
            Some("full".to_string()),
        );
    }
    (None, None, None, None, None)
}

fn parse_manifest_result(
    manifest: LatestManifest,
    repo: &str,
    current_version: &str,
    platform_key: &str,
    extra_manifest_url: Option<&str>,
    route_label: &str,
) -> Result<UpdateCheckResult, String> {
    if parse_semver(&manifest.version).is_none() {
        return Err("更新清单中的版本号无效".into());
    }
    let latest_version = clean_version_tag(&manifest.version);
    let has_update = is_newer_version(current_version, &latest_version);
    let release_url = manifest
        .release_url
        .filter(|u| is_allowed_release_page_url(u, repo))
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases/tag/v{latest_version}"));
    let (asset_name, asset_url, asset_size, asset_sha256, package_kind) = manifest
        .platforms
        .get(platform_key)
        .map(select_manifest_package)
        .unwrap_or((None, None, None, None, None));

    if let Some(ref url) = asset_url {
        if !is_allowed_github_url(url, repo, extra_manifest_url) {
            return Err("更新清单中的下载地址不在允许范围内".into());
        }
    }

    Ok(UpdateCheckResult {
        current_version: current_version.to_string(),
        latest_version,
        has_update,
        release_url,
        published_at: manifest.pub_date,
        notes: manifest.notes.filter(|s| !s.trim().is_empty()),
        asset_name,
        asset_url,
        asset_size,
        asset_sha256,
        package_kind,
        source: "manifest".to_string(),
        route_label: Some(route_label.to_string()),
    })
}

fn pick_github_asset<'a>(assets: &'a [GithubAsset], platform_key: &str) -> Option<(&'a GithubAsset, &'static str)> {
    let find = |pred: &dyn Fn(&str) -> bool| -> Option<&'a GithubAsset> {
        assets.iter().find(|a| pred(&a.name.to_ascii_lowercase()))
    };
    match platform_key {
        "windows-x86_64" => {
            if let Some(a) = find(&|n| n.contains("win") && n.contains("update") && n.ends_with(".zip")) {
                return Some((a, "update"));
            }
            if let Some(a) = find(&|n| {
                n.contains("win")
                    && (n.contains("setup") || n.contains("nsis"))
                    && n.ends_with(".exe")
            }) {
                return Some((a, "full"));
            }
            if let Some(a) = find(&|n| n.contains("win") && n.ends_with(".exe")) {
                return Some((a, "full"));
            }
            if let Some(a) = find(&|n| n.contains("win") && n.contains("portable") && n.ends_with(".zip")) {
                return Some((a, "full"));
            }
            if let Some(a) = find(&|n| n.contains("win") && n.ends_with(".zip")) {
                return Some((a, "full"));
            }
            None
        }
        "darwin-aarch64" | "darwin-x86_64" => {
            let arch_hint = if platform_key == "darwin-aarch64" { "arm64" } else { "x64" };
            if let Some(a) = find(&|n| {
                n.contains("macos") && n.contains(arch_hint) && n.contains("update") && n.ends_with(".zip")
            }) {
                return Some((a, "update"));
            }
            if let Some(a) = find(&|n| n.contains("macos") && n.contains("update") && n.ends_with(".zip")) {
                return Some((a, "update"));
            }
            if let Some(a) = find(&|n| n.contains("macos") && n.contains(arch_hint) && n.ends_with(".dmg")) {
                return Some((a, "full"));
            }
            if let Some(a) = find(&|n| n.contains("macos") && n.ends_with(".dmg")) {
                return Some((a, "full"));
            }
            if let Some(a) = find(&|n| n.contains("macos") && n.contains(arch_hint) && n.ends_with(".app.zip")) {
                return Some((a, "full"));
            }
            if let Some(a) = find(&|n| n.contains("macos") && n.ends_with(".app.zip")) {
                return Some((a, "full"));
            }
            None
        }
        _ => None,
    }
}

fn updates_dir() -> PathBuf {
    if let Some(local) = dirs::data_local_dir() {
        return local.join("Anyzip").join("updates");
    }
    if let Ok(cfg) = anyzip_core::config::config_dir() {
        return cfg.join("updates");
    }
    std::env::temp_dir().join("anyzip-updates")
}

// ---------------------------------------------------------------- commands

#[tauri::command]
pub fn update_config() -> UpdateConfig {
    build_config()
}

#[tauri::command]
pub async fn check_for_update(
    state: tauri::State<'_, crate::AppState>,
) -> Result<UpdateCheckResult, String> {
    let cfg = build_config();
    let mirror_mode = crate::lock(&state.settings).update_mirror.clone();
    let env_mirror = configured_mirror_override();
    let extra_manifest = configured_manifest_override();
    let mirror_client = http_client(
        Duration::from_secs(4),
        Duration::from_secs(6),
        Duration::from_secs(8),
    )?;
    let direct_client = http_client(
        Duration::from_secs(8),
        Duration::from_secs(12),
        Duration::from_secs(15),
    )?;

    // 1. Prefer direct latest.json manifest via acceleration mirrors, falling back to GitHub direct.
    let routes = build_route_candidates(
        &cfg.manifest_url,
        &mirror_mode,
        env_mirror.as_deref(),
        get_last_good_mirror().as_deref(),
    );
    for route in routes {
        let client = if route.is_mirror {
            &mirror_client
        } else {
            &direct_client
        };
        let attempt: Result<UpdateCheckResult, String> = async {
            let resp = client
                .get(&route.url)
                .send()
                .await
                .map_err(|e| e.to_string())?;
            if !resp.status().is_success() {
                return Err(format!("HTTP {}", resp.status()));
            }
            if is_html_content_type(resp.headers()) {
                return Err("返回了 HTML 页面而非 JSON 清单".into());
            }
            let manifest: LatestManifest = resp.json().await.map_err(|e| e.to_string())?;
            parse_manifest_result(
                manifest,
                &cfg.repo,
                &cfg.current_version,
                &cfg.platform,
                extra_manifest.as_deref(),
                &route.label,
            )
        }
        .await;

        match attempt {
            Ok(result) => {
                set_last_good_mirror(route.is_mirror.then(|| route.id.clone()));
                crate::append_log_line(&format!(
                    "检查更新成功：v{}（线路：{}）",
                    result.latest_version, route.label
                ));
                return Ok(result);
            }
            Err(err) => {
                crate::append_log_line(&format!(
                    "检查更新线路失败（{}）：{}，尝试下一线路",
                    route.label, err
                ));
            }
        }
    }

    // 2. Fallback to GitHub Releases REST API (handles older releases without latest.json).
    let api_url = format!("https://api.github.com/repos/{}/releases/latest", cfg.repo);
    let resp = direct_client
        .get(&api_url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|error| format!("连接 GitHub 检查更新失败：{error}"))?;

    let status = resp.status();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err("仓库尚未发布任何 Release".into());
    }
    if status == reqwest::StatusCode::FORBIDDEN || status == reqwest::StatusCode::TOO_MANY_REQUESTS {
        return Err("GitHub API 请求过于频繁，请稍后重试或前往 Releases 页面查看".into());
    }
    if !status.is_success() {
        return Err(format!("GitHub 返回异常状态码：{status}"));
    }

    let release: GithubRelease = resp
        .json()
        .await
        .map_err(|error| format!("解析 GitHub Release 数据失败：{error}"))?;

    let latest_version = clean_version_tag(&release.tag_name);
    let has_update = is_newer_version(&cfg.current_version, &latest_version);
    let picked = pick_github_asset(&release.assets, &cfg.platform);
    let (asset_name, asset_url, asset_size, package_kind) = match picked {
        Some((asset, kind)) => (
            Some(asset.name.clone()),
            Some(asset.browser_download_url.clone()),
            Some(asset.size),
            Some(kind.to_string()),
        ),
        None => (None, None, None, None),
    };

    Ok(UpdateCheckResult {
        current_version: cfg.current_version,
        latest_version,
        has_update,
        release_url: if is_allowed_release_page_url(&release.html_url, &cfg.repo) {
            release.html_url
        } else {
            cfg.releases_url
        },
        published_at: release.published_at,
        notes: release.body.filter(|s| !s.trim().is_empty()),
        asset_name,
        asset_url,
        asset_size,
        asset_sha256: None,
        package_kind,
        source: "github-api".to_string(),
        route_label: Some("GitHub API（直连兜底）".to_string()),
    })
}

#[tauri::command]
pub async fn download_update(
    app: AppHandle,
    state: tauri::State<'_, crate::AppState>,
    url: String,
    asset_name: String,
    expected_sha256: Option<String>,
) -> Result<DownloadedUpdate, String> {
    let repo = configured_repo();
    let extra_manifest = configured_manifest_override();
    if !is_allowed_github_url(&url, &repo, extra_manifest.as_deref()) {
        return Err("拒绝下载：更新包地址不在允许的 GitHub 域名范围内".into());
    }

    let safe_name = sanitize_asset_name(&asset_name)?;
    let dir = updates_dir();
    fs::create_dir_all(&dir).map_err(|error| format!("创建更新目录失败：{error}"))?;
    let final_path = dir.join(&safe_name);

    let mirror_mode = crate::lock(&state.settings).update_mirror.clone();
    let env_mirror = configured_mirror_override();
    let routes = build_route_candidates(
        &url,
        &mirror_mode,
        env_mirror.as_deref(),
        get_last_good_mirror().as_deref(),
    );
    let mirror_client = http_client(
        Duration::from_secs(8),
        Duration::from_secs(25),
        Duration::from_secs(600),
    )?;
    let direct_client = http_client(
        Duration::from_secs(12),
        Duration::from_secs(45),
        Duration::from_secs(600),
    )?;
    let expected_norm = expected_sha256
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let mut last_err = String::from("没有可用的更新线路");
    for route in routes {
        let client = if route.is_mirror {
            &mirror_client
        } else {
            &direct_client
        };
        let part_path = unique_part_path(&dir, &safe_name);
        let _ = app.emit(
            EVENT_UPDATE_PROGRESS,
            UpdateProgressEvent {
                downloaded: 0,
                total: None,
                percent: Some(0),
                route_label: Some(route.label.clone()),
            },
        );

        let attempt: Result<(u64, String, bool), String> = async {
            let mut resp = client
                .get(&route.url)
                .send()
                .await
                .map_err(|error| format!("下载更新失败：{error}"))?;
            if !resp.status().is_success() {
                return Err(format!("下载更新失败（HTTP {}）", resp.status()));
            }
            if is_html_content_type(resp.headers()) {
                return Err("镜像返回了 HTML 错误页而非更新包".into());
            }
            let total = resp.content_length();
            let file = File::create(&part_path).map_err(|e| format!("创建临时文件失败：{e}"))?;
            let mut writer = BufWriter::new(file);
            let mut hasher = Sha256::new();
            let mut downloaded: u64 = 0;
            let mut last_emit = Instant::now() - Duration::from_secs(1);
            let mut last_pct: Option<u8> = None;

            while let Some(chunk) = resp
                .chunk()
                .await
                .map_err(|error| format!("读取更新流失败：{error}"))?
            {
                writer
                    .write_all(&chunk)
                    .map_err(|e| format!("写入更新包失败：{e}"))?;
                hasher.update(&chunk);
                downloaded += chunk.len() as u64;

                let pct = total
                    .filter(|t| *t > 0)
                    .map(|t| ((downloaded.saturating_mul(100)) / t).min(100) as u8);
                if pct != last_pct || last_emit.elapsed() >= Duration::from_millis(120) {
                    last_pct = pct;
                    last_emit = Instant::now();
                    let _ = app.emit(
                        EVENT_UPDATE_PROGRESS,
                        UpdateProgressEvent {
                            downloaded,
                            total,
                            percent: pct,
                            route_label: Some(route.label.clone()),
                        },
                    );
                }
            }
            writer.flush().map_err(|e| format!("刷新文件失败：{e}"))?;
            let digest = hex::encode(hasher.finalize());

            if let Some(expected_len) = total {
                if downloaded != expected_len {
                    return Err(format!(
                        "更新包下载不完整（预期 {expected_len} 字节，实际 {downloaded} 字节）"
                    ));
                }
            }

            let verified = if let Some(ref exp) = expected_norm {
                if exp != &digest {
                    return Err(format!(
                        "更新包 SHA-256 校验失败（预期 {}，实际 {}）",
                        &exp[..exp.len().min(12)],
                        &digest[..digest.len().min(12)]
                    ));
                }
                true
            } else {
                false
            };

            Ok((downloaded, digest, verified))
        }
        .await;

        let (size, sha256, verified) = match attempt {
            Ok(v) => v,
            Err(err) => {
                let _ = fs::remove_file(&part_path);
                crate::append_log_line(&format!(
                    "下载更新线路失败（{}）：{}，尝试下一线路",
                    route.label, err
                ));
                last_err = err;
                continue;
            }
        };

        fs::rename(&part_path, &final_path).map_err(|error| {
            let _ = fs::remove_file(&part_path);
            format!("保存更新包失败：{error}")
        })?;

        set_last_good_mirror(route.is_mirror.then(|| route.id.clone()));

        let _ = app.emit(
            EVENT_UPDATE_PROGRESS,
            UpdateProgressEvent {
                downloaded: size,
                total: Some(size),
                percent: Some(100),
                route_label: Some(route.label.clone()),
            },
        );

        crate::append_log_line(&format!(
            "下载更新包完成：{}（{} B，sha256={}，verified={}，线路={}）",
            safe_name, size, sha256, verified, route.label
        ));

        return Ok(DownloadedUpdate {
            path: final_path.to_string_lossy().into_owned(),
            asset_name: safe_name,
            size,
            sha256,
            verified,
            route_label: Some(route.label),
        });
    }

    Err(format!("所有更新线路均下载失败，最后错误：{last_err}"))
}

#[cfg(any(target_os = "windows", target_os = "macos"))]
struct StagingCleanup(Option<PathBuf>);

#[cfg(any(target_os = "windows", target_os = "macos"))]
impl Drop for StagingCleanup {
    fn drop(&mut self) {
        if let Some(dir) = self.0.take() {
            let _ = fs::remove_dir_all(dir);
        }
    }
}

#[cfg(target_os = "macos")]
const MACOS_BUNDLE_ID: &str = "com.nanase.anyzip";

#[cfg(any(target_os = "macos", test))]
fn resolve_macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name().and_then(|n| n.to_str()) != Some("MacOS") {
        return None;
    }
    let contents = macos_dir.parent()?;
    if contents.file_name().and_then(|n| n.to_str()) != Some("Contents") {
        return None;
    }
    let bundle = contents.parent()?;
    if bundle.extension().and_then(|n| n.to_str()) != Some("app") {
        return None;
    }
    Some(bundle.to_path_buf())
}

#[cfg(any(target_os = "macos", test))]
fn is_app_translocated(app_bundle: &Path) -> bool {
    app_bundle.to_string_lossy().contains("/AppTranslocation/")
}

#[cfg(any(target_os = "macos", test))]
fn sh_quote(path: &Path) -> String {
    let s = path.to_string_lossy().replace('\'', "'\"'\"'");
    format!("'{s}'")
}

#[cfg(any(target_os = "macos", test))]
fn applescript_quote(input: &str) -> String {
    input.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(any(target_os = "macos", test))]
fn is_valid_macho_magic(magic: [u8; 4]) -> bool {
    matches!(
        magic,
        [0xCF, 0xFA, 0xED, 0xFE]
            | [0xCE, 0xFA, 0xED, 0xFE]
            | [0xFE, 0xED, 0xFA, 0xCF]
            | [0xFE, 0xED, 0xFA, 0xCE]
            | [0xCA, 0xFE, 0xBA, 0xBE]
            | [0xBE, 0xBA, 0xFE, 0xCA]
    )
}

#[cfg(any(target_os = "macos", test))]
fn verify_macho_magic(path: &Path) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("无法读取新程序：{e}"))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| "更新后的可执行文件已损坏或为空".to_string())?;
    if !is_valid_macho_magic(magic) {
        return Err("更新包内的可执行文件格式无效（非 Mach-O）".into());
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn verify_zip_entry_paths_safe(zip_path: &Path) -> Result<(), String> {
    let file = File::open(zip_path).map_err(|e| format!("打开更新包失败：{e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("解析更新 zip 失败：{e}"))?;
    if archive.is_empty() {
        return Err("更新包为空".into());
    }
    for idx in 0..archive.len() {
        let entry = archive
            .by_index_raw(idx)
            .map_err(|e| format!("读取更新包条目失败：{e}"))?;
        if entry.enclosed_name().is_none() {
            return Err("更新包包含不安全路径".into());
        }
    }
    Ok(())
}

#[cfg(any(target_os = "macos", test))]
fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir())
        .unwrap_or(false)
}

#[cfg(any(target_os = "macos", test))]
fn find_staged_macos_app(staging_dir: &Path) -> Option<PathBuf> {
    let preferred = staging_dir.join("Anyzip.app");
    if is_real_dir(&preferred) {
        return Some(preferred);
    }

    let entries: Vec<PathBuf> = fs::read_dir(staging_dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .collect();

    for path in &entries {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "__MACOSX" {
            continue;
        }
        if is_real_dir(path) && path.extension().and_then(|e| e.to_str()) == Some("app") {
            return Some(path.clone());
        }
    }

    for path in &entries {
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name == "__MACOSX" || !is_real_dir(path) {
            continue;
        }
        let nested_preferred = path.join("Anyzip.app");
        if is_real_dir(&nested_preferred) {
            return Some(nested_preferred);
        }
        if let Ok(sub_entries) = fs::read_dir(path) {
            for sub in sub_entries.flatten() {
                let sub_path = sub.path();
                if is_real_dir(&sub_path)
                    && sub_path.extension().and_then(|e| e.to_str()) == Some("app")
                {
                    return Some(sub_path);
                }
            }
        }
    }

    None
}

#[cfg(any(target_os = "macos", test))]
fn build_macos_apply_script(
    wait_pid: u32,
    target_app: &Path,
    staged_app: &Path,
    staging_dir: &Path,
    package_path: &Path,
    log_path: &Path,
    launch_uid: Option<u32>,
) -> String {
    let app_name = target_app
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("Anyzip.app");
    let target_parent = target_app.parent().unwrap_or_else(|| Path::new("/Applications"));
    let backup_app = target_parent.join(format!(".{app_name}.backup.{wait_pid}"));
    let new_temp = target_parent.join(format!(".{app_name}.new.{wait_pid}"));
    let launch_uid_val = launch_uid.map(|u| u.to_string()).unwrap_or_default();

    format!(
        "#!/bin/sh\n\
         set -u\n\
         SELF=\"$0\"\n\
         WAIT_PID={wait_pid}\n\
         TARGET_APP={target_q}\n\
         STAGED_APP={staged_q}\n\
         STAGING_DIR={staging_q}\n\
         PACKAGE_PATH={package_q}\n\
         BACKUP_APP={backup_q}\n\
         NEW_TEMP={new_temp_q}\n\
         LOG_PATH={log_q}\n\
         LAUNCH_UID={launch_uid_val}\n\
         cleanup_self() {{\n\
           rm -f \"$SELF\" >/dev/null 2>&1 || true\n\
         }}\n\
         trap cleanup_self EXIT\n\
         log() {{\n\
           mkdir -p \"$(dirname \"$LOG_PATH\")\" >/dev/null 2>&1 || true\n\
           printf '[%s] %s\\n' \"$(date '+%Y-%m-%d %H:%M:%S')\" \"$1\" >> \"$LOG_PATH\" 2>/dev/null || true\n\
         }}\n\
         log \"Starting macOS update for $TARGET_APP (wait pid=$WAIT_PID)\"\n\
         WAIT_COUNT=0\n\
         while kill -0 \"$WAIT_PID\" 2>/dev/null; do\n\
           WAIT_COUNT=$((WAIT_COUNT + 1))\n\
           if [ \"$WAIT_COUNT\" -ge 300 ]; then\n\
             log \"Timed out waiting for pid $WAIT_PID to exit\"\n\
             rm -rf \"$STAGING_DIR\" >/dev/null 2>&1 || true\n\
             exit 1\n\
           fi\n\
           sleep 0.1\n\
         done\n\
         sleep 0.4\n\
         rm -rf \"$NEW_TEMP\" \"$BACKUP_APP\" >/dev/null 2>&1 || true\n\
         if ! mv \"$STAGED_APP\" \"$NEW_TEMP\"; then\n\
           log \"Failed to stage new bundle into $NEW_TEMP\"\n\
           rm -rf \"$NEW_TEMP\" \"$STAGING_DIR\" >/dev/null 2>&1 || true\n\
           exit 1\n\
         fi\n\
         if [ -e \"$TARGET_APP\" ]; then\n\
           if ! mv \"$TARGET_APP\" \"$BACKUP_APP\"; then\n\
             log \"Failed to back up existing bundle to $BACKUP_APP\"\n\
             rm -rf \"$NEW_TEMP\" \"$STAGING_DIR\" >/dev/null 2>&1 || true\n\
             exit 1\n\
           fi\n\
         fi\n\
         if ! mv \"$NEW_TEMP\" \"$TARGET_APP\"; then\n\
           log \"Failed to move $NEW_TEMP to $TARGET_APP, attempting rollback\"\n\
           if [ -e \"$BACKUP_APP\" ] && [ ! -e \"$TARGET_APP\" ]; then\n\
             mv \"$BACKUP_APP\" \"$TARGET_APP\" >/dev/null 2>&1 || true\n\
           fi\n\
           rm -rf \"$NEW_TEMP\" \"$STAGING_DIR\" >/dev/null 2>&1 || true\n\
           exit 1\n\
         fi\n\
         touch \"$TARGET_APP\" >/dev/null 2>&1 || true\n\
         if [ \"$(id -u)\" -eq 0 ] && [ -n \"$LAUNCH_UID\" ] && [ \"$LAUNCH_UID\" -ne 0 ]; then\n\
           chown -R \"${{LAUNCH_UID}}:staff\" \"$TARGET_APP\" >/dev/null 2>&1 || true\n\
         fi\n\
         rm -rf \"$BACKUP_APP\" \"$STAGING_DIR\" \"$PACKAGE_PATH\" >/dev/null 2>&1 || true\n\
         log \"Update swapped successfully\"\n\
         if [ \"${{ANYZIP_UPDATE_SKIP_RELAUNCH:-0}}\" != \"1\" ]; then\n\
           if [ \"$(id -u)\" -eq 0 ] && [ -n \"$LAUNCH_UID\" ] && [ \"$LAUNCH_UID\" -ne 0 ]; then\n\
             /bin/launchctl asuser \"$LAUNCH_UID\" /usr/bin/open -n \"$TARGET_APP\" >/dev/null 2>&1 || /bin/launchctl asuser \"$LAUNCH_UID\" /usr/bin/open \"$TARGET_APP\" >/dev/null 2>&1 || true\n\
           else\n\
             /usr/bin/open -n \"$TARGET_APP\" >/dev/null 2>&1 || /usr/bin/open \"$TARGET_APP\" >/dev/null 2>&1 || true\n\
           fi\n\
         fi\n",
        target_q = sh_quote(target_app),
        staged_q = sh_quote(staged_app),
        staging_q = sh_quote(staging_dir),
        package_q = sh_quote(package_path),
        backup_q = sh_quote(&backup_app),
        new_temp_q = sh_quote(&new_temp),
        log_q = sh_quote(log_path),
    )
}

#[cfg(target_os = "macos")]
fn validate_macos_app_bundle(staged_app: &Path) -> Result<Option<String>, String> {
    if !is_real_dir(staged_app) {
        return Err("更新包内的 .app 不是有效目录".into());
    }
    let contents = staged_app.join("Contents");
    if !is_real_dir(&contents) {
        return Err("更新包缺少 Contents 目录".into());
    }
    let info_plist = contents.join("Info.plist");
    let plist_meta =
        fs::symlink_metadata(&info_plist).map_err(|_| "更新包缺少 Contents/Info.plist".to_string())?;
    if !plist_meta.file_type().is_file() {
        return Err("更新包内的 Info.plist 不是常规文件".into());
    }

    let output = std::process::Command::new("/usr/bin/plutil")
        .args(["-convert", "json", "-o", "-"])
        .arg(&info_plist)
        .output()
        .map_err(|e| format!("无法调用 plutil 校验更新包：{e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("解析更新包 Info.plist 失败：{}", stderr.trim()));
    }

    let plist: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|e| format!("读取更新包 Info.plist 数据失败：{e}"))?;
    let bundle_id = plist
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if bundle_id != MACOS_BUNDLE_ID {
        return Err(format!(
            "更新包 Bundle ID 不匹配（预期 {MACOS_BUNDLE_ID}，实际 {bundle_id}）"
        ));
    }

    let executable = plist
        .get("CFBundleExecutable")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    if executable.is_empty()
        || executable == "."
        || executable == ".."
        || executable.contains('/')
        || executable.contains('\\')
    {
        return Err("更新包 CFBundleExecutable 字段无效".into());
    }

    let exe_path = contents.join("MacOS").join(executable);
    let exe_meta =
        fs::symlink_metadata(&exe_path).map_err(|_| "更新包缺少主可执行文件".to_string())?;
    if !exe_meta.file_type().is_file() {
        return Err("更新包主可执行文件不是常规文件".into());
    }
    verify_macho_magic(&exe_path)?;

    let short_version = plist
        .get("CFBundleShortVersionString")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    Ok(short_version)
}

#[cfg(target_os = "macos")]
fn extract_and_validate_macos_update_zip(
    zip_path: &Path,
    staging_dir: &Path,
) -> Result<(PathBuf, Option<String>), String> {
    verify_zip_entry_paths_safe(zip_path)?;
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(staging_dir);
    }
    fs::create_dir_all(staging_dir).map_err(|e| format!("创建更新暂存目录失败：{e}"))?;

    let status = std::process::Command::new("/usr/bin/ditto")
        .args(["-x", "-k"])
        .arg(zip_path)
        .arg(staging_dir)
        .output()
        .map_err(|e| format!("调用 ditto 解压更新包失败：{e}"))?;
    if !status.status.success() {
        let stderr = String::from_utf8_lossy(&status.stderr);
        return Err(format!("解压更新包失败：{}", stderr.trim()));
    }

    let staged_app = find_staged_macos_app(staging_dir)
        .ok_or_else(|| "更新包中未找到 Anyzip.app".to_string())?;
    let version = validate_macos_app_bundle(&staged_app)?;
    Ok((staged_app, version))
}

#[cfg(target_os = "macos")]
enum MacosTargetAccess {
    DirectWritable,
    NeedsAdminElevation { uid: u32 },
    ReadOnlyVolume,
}

#[cfg(target_os = "macos")]
fn inspect_macos_target_access(
    target_app: &Path,
    staging_dir: &Path,
) -> Result<MacosTargetAccess, String> {
    use std::os::unix::fs::MetadataExt;

    let target_parent = target_app
        .parent()
        .ok_or_else(|| "无法定位当前应用所在目录".to_string())?;
    let my_uid = fs::metadata(staging_dir)
        .map_err(|e| format!("读取暂存目录权限失败：{e}"))?
        .uid();

    let probe_path = target_parent.join(format!(".anyzip-write-probe-{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe_path)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe_path);
        }
        Err(err) => {
            if err.raw_os_error() == Some(30) {
                return Ok(MacosTargetAccess::ReadOnlyVolume);
            }
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return Ok(MacosTargetAccess::NeedsAdminElevation { uid: my_uid });
            }
            return Err(format!("检查应用目录写入权限失败：{err}"));
        }
    }

    for check in [target_app.to_path_buf(), target_app.join("Contents")] {
        if let Ok(meta) = fs::symlink_metadata(&check) {
            if meta.uid() != my_uid {
                return Ok(MacosTargetAccess::NeedsAdminElevation { uid: my_uid });
            }
        }
    }

    Ok(MacosTargetAccess::DirectWritable)
}

#[cfg(target_os = "windows")]
fn ps_quote(path: &Path) -> String {
    let cleaned = crate::quick::strip_verbatim_prefix(&path.to_string_lossy());
    let s = cleaned.replace('\'', "''");
    format!("'{s}'")
}

#[cfg(any(target_os = "windows", test))]
fn encode_ps1_utf8_bom(script: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + script.len());
    out.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    out.extend_from_slice(script.as_bytes());
    out
}

#[cfg(target_os = "windows")]
fn extract_zip_for_update(zip_path: &Path, staging_dir: &Path) -> Result<(), String> {
    if staging_dir.exists() {
        let _ = fs::remove_dir_all(staging_dir);
    }
    fs::create_dir_all(staging_dir).map_err(|e| format!("创建更新暂存目录失败：{e}"))?;

    let file = File::open(zip_path).map_err(|e| format!("打开更新包失败：{e}"))?;
    let mut archive = ZipArchive::new(file).map_err(|e| format!("解析更新 zip 失败：{e}"))?;

    for idx in 0..archive.len() {
        let mut entry = archive
            .by_index(idx)
            .map_err(|e| format!("读取更新包条目失败：{e}"))?;
        let Some(rel) = entry.enclosed_name() else {
            return Err("更新包包含不安全路径".into());
        };
        if rel.as_os_str().is_empty() {
            continue;
        }
        let target = staging_dir.join(&rel);
        if entry.is_dir() {
            fs::create_dir_all(&target).map_err(|e| format!("创建目录失败：{e}"))?;
            continue;
        }
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("创建目录失败：{e}"))?;
        }
        let out = File::create(&target).map_err(|e| format!("解压更新文件失败：{e}"))?;
        let mut writer = BufWriter::new(out);
        io::copy(&mut entry, &mut writer).map_err(|e| format!("写出更新文件失败：{e}"))?;
        writer.flush().map_err(|e| format!("刷新文件失败：{e}"))?;
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn find_staged_exe(staging_dir: &Path, file_name: &str) -> Option<PathBuf> {
    let direct = staging_dir.join(file_name);
    if direct.is_file() {
        return Some(direct);
    }
    // Also support archives that wrap payloads inside one top-level folder.
    let entries = fs::read_dir(staging_dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let candidate = p.join(file_name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn verify_pe_magic(path: &Path) -> Result<(), String> {
    let mut file = File::open(path).map_err(|e| format!("无法读取新程序：{e}"))?;
    let mut magic = [0u8; 2];
    file.read_exact(&mut magic)
        .map_err(|_| "更新后的可执行文件已损坏或为空".to_string())?;
    if &magic != b"MZ" {
        return Err("更新包内的可执行文件格式无效（缺少 MZ 头）".into());
    }
    Ok(())
}

#[tauri::command]
pub async fn apply_update(app: AppHandle, package_path: String) -> Result<ApplyUpdateResult, String> {
    let pkg = PathBuf::from(&package_path);
    if !pkg.is_file() {
        return Err("更新包文件不存在，请重新下载".into());
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let is_exe_installer = pkg
            .extension()
            .and_then(|ext| ext.to_str())
            .map(|ext| ext.eq_ignore_ascii_case("exe"))
            .unwrap_or(false);
        if is_exe_installer {
            verify_pe_magic(&pkg)?;
            std::process::Command::new(&pkg)
                .spawn()
                .map_err(|e| format!("启动新版安装程序失败：{e}"))?;
            crate::append_log_line(&format!(
                "已启动新版安装程序并准备退出：{}",
                pkg.to_string_lossy()
            ));
            let app_exit = app.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(160)).await;
                app_exit.exit(0);
            });
            return Ok(ApplyUpdateResult {
                mode: "restarting".to_string(),
                path: Some(package_path),
                message: "已启动新版安装程序，正在关闭当前应用…".to_string(),
            });
        }

        let current_exe =
            std::env::current_exe().map_err(|e| format!("无法定位当前程序路径：{e}"))?;
        let target_dir = current_exe
            .parent()
            .ok_or_else(|| "无法定位当前程序所在目录".to_string())?
            .to_path_buf();

        let staging_dir = updates_dir().join(format!("staging-{}", std::process::id()));
        let pkg_for_extract = pkg.clone();
        let staging_for_extract = staging_dir.clone();
        let (staged_gui, staged_cli) = tokio::task::spawn_blocking(move || {
            let _cleanup = StagingCleanup(Some(staging_for_extract.clone()));
            extract_zip_for_update(&pkg_for_extract, &staging_for_extract)?;

            let staged_gui = find_staged_exe(&staging_for_extract, "Anyzip.exe")
                .or_else(|| find_staged_exe(&staging_for_extract, "anyzip.exe"))
                .or_else(|| find_staged_exe(&staging_for_extract, "Upzip.exe"))
                .or_else(|| find_staged_exe(&staging_for_extract, "upzip.exe"))
                .ok_or_else(|| "更新包中未找到 Anyzip.exe".to_string())?;
            verify_pe_magic(&staged_gui)?;

            let staged_cli = find_staged_exe(&staging_for_extract, "anyzip-cli.exe")
                .or_else(|| find_staged_exe(&staging_for_extract, "upzip-cli.exe"));
            if let Some(ref cli) = staged_cli {
                verify_pe_magic(cli)?;
            }
            // Disarm cleanup so the spawned updater script can copy staged binaries.
            let mut disarm = _cleanup;
            disarm.0 = None;
            Ok::<(PathBuf, Option<PathBuf>), String>((staged_gui, staged_cli))
        })
        .await
        .map_err(|e| format!("解压更新任务异常：{e}"))??;
        let mut post_extract_cleanup = StagingCleanup(Some(staging_dir.clone()));

        let target_cli = target_dir.join("anyzip-cli.exe");
        let pid = std::process::id();
        let script_path = std::env::temp_dir().join(format!("anyzip-apply-{pid}.ps1"));
        let backup_exe = current_exe.with_extension("exe.bak");

        let cli_block = match staged_cli {
            Some(ref cli) if target_cli.exists() => format!(
                "  $stagedCli = {cli_q}\n  $targetCli = {target_cli_q}\n  if (Test-Path $stagedCli) {{ Copy-Item -Force $stagedCli $targetCli }}\n",
                cli_q = ps_quote(cli),
                target_cli_q = ps_quote(&target_cli)
            ),
            _ => String::new(),
        };

        let script = format!(
            "$ErrorActionPreference = 'Stop'\n\
             $pidWait = {pid}\n\
             $target = {target_q}\n\
             $backup = {backup_q}\n\
             $staged = {staged_q}\n\
             $stagingDir = {staging_dir_q}\n\
             try {{\n\
               Wait-Process -Id $pidWait -Timeout 30 -ErrorAction SilentlyContinue\n\
             }} catch {{}}\n\
             Start-Sleep -Milliseconds 350\n\
             try {{\n\
               if (Test-Path $backup) {{ Remove-Item -Force $backup -ErrorAction SilentlyContinue }}\n\
               if (Test-Path $target) {{ Move-Item -Force $target $backup }}\n\
               Copy-Item -Force $staged $target\n\
             {cli_block}\
               Remove-Item -Force $backup -ErrorAction SilentlyContinue\n\
             }} catch {{\n\
               if ((Test-Path $backup) -and -not (Test-Path $target)) {{ Move-Item -Force $backup $target -ErrorAction SilentlyContinue }}\n\
               exit 1\n\
             }} finally {{\n\
               Remove-Item -Recurse -Force $stagingDir -ErrorAction SilentlyContinue\n\
             }}\n\
             Start-Process -FilePath $target\n\
             Remove-Item -Force $MyInvocation.MyCommand.Path -ErrorAction SilentlyContinue\n",
            target_q = ps_quote(&current_exe),
            backup_q = ps_quote(&backup_exe),
            staged_q = ps_quote(&staged_gui),
            staging_dir_q = ps_quote(&staging_dir),
        );

        fs::write(&script_path, encode_ps1_utf8_bom(&script))
            .map_err(|e| format!("写入更新脚本失败：{e}"))?;

        std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
                &script_path.to_string_lossy(),
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()
            .map_err(|e| format!("启动更新程序失败：{e}"))?;
        // PowerShell updater now owns cleanup of staging_dir.
        post_extract_cleanup.0 = None;

        crate::append_log_line(&format!(
            "已触发自动更新并准备重启：{}",
            pkg.to_string_lossy()
        ));

        let app_exit = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(160)).await;
            app_exit.exit(0);
        });

        Ok(ApplyUpdateResult {
            mode: "restarting".to_string(),
            path: None,
            message: "正在关闭并替换为新版本，随后自动重启…".to_string(),
        })
    }

    #[cfg(target_os = "macos")]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::process::Stdio;

        let ext = pkg
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if ext == "dmg" {
            std::process::Command::new("/usr/bin/open")
                .arg(&pkg)
                .spawn()
                .map_err(|e| format!("打开新版 DMG 安装镜像失败：{e}"))?;
            return Ok(ApplyUpdateResult {
                mode: "manual_reveal".to_string(),
                path: Some(package_path),
                message: "已打开新版 DMG 安装镜像，请将 Anyzip 拖入「应用程序」完成替换"
                    .to_string(),
            });
        }
        if ext != "zip" {
            crate::reveal_path_impl(&package_path)?;
            return Ok(ApplyUpdateResult {
                mode: "manual_reveal".to_string(),
                path: Some(package_path),
                message: "已打开更新包所在位置，请解压后替换应用".to_string(),
            });
        }

        let current_exe =
            std::env::current_exe().map_err(|e| format!("无法定位当前程序路径：{e}"))?;
        let Some(target_app) = resolve_macos_app_bundle(&current_exe) else {
            crate::reveal_path_impl(&package_path)?;
            return Ok(ApplyUpdateResult {
                mode: "manual_reveal".to_string(),
                path: Some(package_path),
                message: "当前未从 .app 应用包运行，已在访达中打开更新包".to_string(),
            });
        };
        if is_app_translocated(&target_app) {
            crate::reveal_path_impl(&package_path)?;
            return Ok(ApplyUpdateResult {
                mode: "manual_reveal".to_string(),
                path: Some(package_path),
                message: "当前应用运行在系统临时隔离目录中，无法原地替换；已在访达中打开更新包，请将新应用拖入「应用程序」文件夹".to_string(),
            });
        }

        let staging_dir = updates_dir().join(format!("staging-{}", std::process::id()));
        let pkg_for_extract = pkg.clone();
        let staging_for_extract = staging_dir.clone();
        let (staged_app, staged_version) = tokio::task::spawn_blocking(move || {
            let mut cleanup = StagingCleanup(Some(staging_for_extract.clone()));
            let result = extract_and_validate_macos_update_zip(&pkg_for_extract, &staging_for_extract)?;
            cleanup.0 = None;
            Ok::<(PathBuf, Option<String>), String>(result)
        })
        .await
        .map_err(|e| format!("解压更新任务异常：{e}"))??;
        let mut post_extract_cleanup = StagingCleanup(Some(staging_dir.clone()));

        let access = inspect_macos_target_access(&target_app, &staging_dir)?;
        let launch_uid = match access {
            MacosTargetAccess::ReadOnlyVolume => {
                crate::reveal_path_impl(&package_path)?;
                return Ok(ApplyUpdateResult {
                    mode: "manual_reveal".to_string(),
                    path: Some(package_path),
                    message: "当前应用位于只读磁盘镜像中，无法原地替换；已在访达中打开更新包，请拖入「应用程序」文件夹".to_string(),
                });
            }
            MacosTargetAccess::DirectWritable => None,
            MacosTargetAccess::NeedsAdminElevation { uid } => Some(uid),
        };

        let pid = std::process::id();
        let script_path = std::env::temp_dir().join(format!("anyzip-apply-{pid}.sh"));
        let log_path = updates_dir().join("last-apply.log");
        let script = build_macos_apply_script(
            pid,
            &target_app,
            &staged_app,
            &staging_dir,
            &pkg,
            &log_path,
            launch_uid,
        );
        fs::write(&script_path, script.as_bytes())
            .map_err(|e| format!("写入更新脚本失败：{e}"))?;
        if let Err(err) = fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)) {
            let _ = fs::remove_file(&script_path);
            return Err(format!("设置更新脚本权限失败：{err}"));
        }

        if launch_uid.is_some() {
            let shell_cmd = format!(
                "/usr/bin/nohup /bin/sh {} >/dev/null 2>&1 </dev/null &",
                sh_quote(&script_path)
            );
            let osa_expr = format!(
                "do shell script \"{}\" with administrator privileges",
                applescript_quote(&shell_cmd)
            );
            let script_for_err = script_path.clone();
            let osa_res = tokio::task::spawn_blocking(move || {
                std::process::Command::new("/usr/bin/osascript")
                    .args(["-e", &osa_expr])
                    .output()
            })
            .await
            .map_err(|e| {
                let _ = fs::remove_file(&script_for_err);
                format!("启动管理员授权异常：{e}")
            })?
            .map_err(|e| {
                let _ = fs::remove_file(&script_for_err);
                format!("调用管理员授权失败：{e}")
            })?;
            if !osa_res.status.success() {
                let _ = fs::remove_file(&script_path);
                let stderr = String::from_utf8_lossy(&osa_res.stderr);
                if stderr.contains("-128") || stderr.to_ascii_lowercase().contains("cancel") {
                    return Err("已取消管理员授权，未替换当前应用".into());
                }
                return Err(format!("管理员授权失败：{}", stderr.trim()));
            }
        } else {
            let spawn_res = std::process::Command::new("/usr/bin/nohup")
                .args(["/bin/sh"])
                .arg(&script_path)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
            if let Err(err) = spawn_res {
                let _ = fs::remove_file(&script_path);
                return Err(format!("启动更新脚本失败：{err}"));
            }
        }

        // Detached updater script now owns staging_dir cleanup.
        post_extract_cleanup.0 = None;
        crate::append_log_line(&format!(
            "已触发 macOS 自动更新并准备重启：{} -> {}（目标版本 {:?}，提权={}）",
            pkg.to_string_lossy(),
            target_app.to_string_lossy(),
            staged_version,
            launch_uid.is_some()
        ));

        let app_exit = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(Duration::from_millis(160)).await;
            app_exit.exit(0);
        });

        Ok(ApplyUpdateResult {
            mode: "restarting".to_string(),
            path: None,
            message: "正在关闭并替换为新版本，随后自动重启…".to_string(),
        })
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = app;
        crate::reveal_path_impl(&package_path)?;
        Ok(ApplyUpdateResult {
            mode: "manual_reveal".to_string(),
            path: Some(package_path),
            message: "已打开更新包所在位置，请解压后替换应用".to_string(),
        })
    }
}

#[tauri::command]
pub fn open_release_page(url: String) -> Result<(), String> {
    let repo = configured_repo();
    if !is_allowed_release_page_url(&url, &repo) {
        return Err("发布页链接不在允许的 GitHub 仓库域名内".into());
    }

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", &url])
            .spawn()
            .map_err(|e| format!("打开浏览器失败：{e}"))?;
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败：{e}"))?;
        return Ok(());
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        std::process::Command::new("xdg-open")
            .arg(&url)
            .spawn()
            .map_err(|e| format!("打开浏览器失败：{e}"))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ps1_encoding_prepends_utf8_bom_for_non_ascii_paths() {
        let script = "$target = 'E:\\Agent项目\\anyzip\\Anyzip.exe'\n";
        let bytes = encode_ps1_utf8_bom(script);
        assert_eq!(&bytes[..3], &[0xEF, 0xBB, 0xBF]);
        assert_eq!(std::str::from_utf8(&bytes[3..]).unwrap(), script);
    }

    #[test]
    fn semver_comparison_handles_v_prefix_and_prerelease() {
        assert!(is_newer_version("0.4.1", "0.4.2"));
        assert!(is_newer_version("0.4.1", "v0.5.0"));
        assert!(is_newer_version("0.4.1", "1.0.0"));
        assert!(is_newer_version("0.4.2-beta.1", "0.4.2"));
        assert!(!is_newer_version("0.4.2", "0.4.2-beta.1"));
        assert!(!is_newer_version("0.4.1", "v0.4.1"));
        assert!(!is_newer_version("0.5.0", "0.4.9"));
        assert!(is_newer_version("0.4.2-alpha.1", "0.4.2-beta.1"));
    }

    #[test]
    fn manifest_prefers_update_package_over_full_package() {
        let json = r#"{
          "version": "0.4.2",
          "pub_date": "2026-11-28T10:00:00Z",
          "release_url": "https://github.com/carrotluo5/anyzip/releases/tag/v0.4.2",
          "notes": "Bug fixes",
          "platforms": {
            "windows-x86_64": {
              "update_asset": "Anyzip-0.4.2-win-x64-update.zip",
              "update_url": "https://github.com/carrotluo5/anyzip/releases/download/v0.4.2/Anyzip-0.4.2-win-x64-update.zip",
              "update_sha256": "abc123",
              "update_size": 12345,
              "full_asset": "Anyzip-0.4.2-win-x64-portable.zip",
              "full_url": "https://github.com/carrotluo5/anyzip/releases/download/v0.4.2/Anyzip-0.4.2-win-x64-portable.zip",
              "full_sha256": "def456",
              "full_size": 99999
            }
          }
        }"#;
        let manifest: LatestManifest = serde_json::from_str(json).unwrap();
        let res = parse_manifest_result(
            manifest,
            DEFAULT_REPO,
            "0.4.1",
            "windows-x86_64",
            None,
            "EdgeOne 加速 (gh-proxy.org)",
        )
        .unwrap();
        assert!(res.has_update);
        assert_eq!(res.latest_version, "0.4.2");
        assert_eq!(res.asset_name.as_deref(), Some("Anyzip-0.4.2-win-x64-update.zip"));
        assert_eq!(res.package_kind.as_deref(), Some("update"));
        assert_eq!(res.asset_sha256.as_deref(), Some("abc123"));
        assert_eq!(res.asset_size, Some(12345));
        assert_eq!(res.route_label.as_deref(), Some("EdgeOne 加速 (gh-proxy.org)"));
    }

    #[test]
    fn github_asset_picker_prefers_update_zip_then_setup_exe_then_portable() {
        let setup_exe = GithubAsset {
            name: "Anyzip-0.5.2-win-x64-setup.exe".into(),
            browser_download_url: "https://github.com/carrotluo5/anyzip/releases/download/v0.5.2/Anyzip-0.5.2-win-x64-setup.exe".into(),
            size: 12000,
        };
        let portable_zip = GithubAsset {
            name: "Anyzip-0.5.2-win-x64-portable.zip".into(),
            browser_download_url: "https://github.com/carrotluo5/anyzip/releases/download/v0.5.2/Anyzip-0.5.2-win-x64-portable.zip".into(),
            size: 8000,
        };
        let update_zip = GithubAsset {
            name: "Anyzip-0.5.2-win-x64-update.zip".into(),
            browser_download_url: "https://github.com/carrotluo5/anyzip/releases/download/v0.5.2/Anyzip-0.5.2-win-x64-update.zip".into(),
            size: 5000,
        };
        let assets = vec![portable_zip.clone(), setup_exe.clone(), update_zip.clone()];
        let (picked, kind) = pick_github_asset(&assets, "windows-x86_64").unwrap();
        assert_eq!(picked.name, "Anyzip-0.5.2-win-x64-update.zip");
        assert_eq!(kind, "update");

        let only_setup_and_portable = vec![portable_zip.clone(), setup_exe];
        let (picked_setup, kind_setup) =
            pick_github_asset(&only_setup_and_portable, "windows-x86_64").unwrap();
        assert_eq!(picked_setup.name, "Anyzip-0.5.2-win-x64-setup.exe");
        assert_eq!(kind_setup, "full");

        let only_portable = vec![portable_zip];
        let (picked2, kind2) = pick_github_asset(&only_portable, "windows-x86_64").unwrap();
        assert_eq!(picked2.name, "Anyzip-0.5.2-win-x64-portable.zip");
        assert_eq!(kind2, "full");
    }

    #[test]
    fn github_asset_picker_macos_prefers_update_zip_then_arch_dmg_then_legacy_app_zip() {
        let arm_dmg = GithubAsset {
            name: "Anyzip-0.6.0-macos-arm64.dmg".into(),
            browser_download_url: "https://github.com/carrotluo5/anyzip/releases/download/v0.6.0/Anyzip-0.6.0-macos-arm64.dmg".into(),
            size: 6_500_000,
        };
        let x64_dmg = GithubAsset {
            name: "Anyzip-0.6.0-macos-x64.dmg".into(),
            browser_download_url: "https://github.com/carrotluo5/anyzip/releases/download/v0.6.0/Anyzip-0.6.0-macos-x64.dmg".into(),
            size: 6_600_000,
        };
        let legacy_app_zip = GithubAsset {
            name: "Anyzip-0.5.1-macos-arm64.app.zip".into(),
            browser_download_url: "https://github.com/carrotluo5/anyzip/releases/download/v0.5.1/Anyzip-0.5.1-macos-arm64.app.zip".into(),
            size: 6_200_000,
        };
        let update_zip = GithubAsset {
            name: "Anyzip-0.6.0-macos-arm64-update.zip".into(),
            browser_download_url: "https://github.com/carrotluo5/anyzip/releases/download/v0.6.0/Anyzip-0.6.0-macos-arm64-update.zip".into(),
            size: 6_100_000,
        };

        let all = vec![x64_dmg.clone(), legacy_app_zip.clone(), arm_dmg.clone(), update_zip];
        let (picked_upd, kind_upd) = pick_github_asset(&all, "darwin-aarch64").unwrap();
        assert_eq!(picked_upd.name, "Anyzip-0.6.0-macos-arm64-update.zip");
        assert_eq!(kind_upd, "update");

        let no_upd = vec![x64_dmg, legacy_app_zip.clone(), arm_dmg];
        let (picked_dmg, kind_dmg) = pick_github_asset(&no_upd, "darwin-aarch64").unwrap();
        assert_eq!(picked_dmg.name, "Anyzip-0.6.0-macos-arm64.dmg");
        assert_eq!(kind_dmg, "full");

        let only_legacy = vec![legacy_app_zip];
        let (picked_legacy, kind_legacy) =
            pick_github_asset(&only_legacy, "darwin-aarch64").unwrap();
        assert_eq!(picked_legacy.name, "Anyzip-0.5.1-macos-arm64.app.zip");
        assert_eq!(kind_legacy, "full");
    }

    #[test]
    fn allowed_url_check_blocks_untrusted_hosts_and_repos() {
        assert!(is_allowed_github_url(
            "https://github.com/carrotluo5/anyzip/releases/download/v0.4.2/Anyzip.zip",
            DEFAULT_REPO,
            None
        ));
        assert!(is_allowed_github_url(
            "https://objects.githubusercontent.com/github-production-release-asset-123/foo",
            DEFAULT_REPO,
            None
        ));
        assert!(!is_allowed_github_url(
            "http://github.com/carrotluo5/anyzip/releases/download/v0.4.2/Anyzip.zip",
            DEFAULT_REPO,
            None
        ));
        assert!(!is_allowed_github_url(
            "https://github.com/evil/other-repo/releases/download/v1/foo.zip",
            DEFAULT_REPO,
            None
        ));
        assert!(!is_allowed_github_url(
            "https://evil.com/github.com/carrotluo5/anyzip",
            DEFAULT_REPO,
            None
        ));
        assert!(is_allowed_github_url(
            "https://github.com/CarrotLuo5/Anyzip/releases/download/v0.7.1/Anyzip.zip",
            DEFAULT_REPO,
            None
        ));
        assert!(!is_allowed_github_url(
            "https://github.com/carrotluo5/anyzip-evil/releases/download/v1/foo.zip",
            DEFAULT_REPO,
            None
        ));
    }

    #[test]
    fn unique_part_path_isolates_concurrent_downloads() {
        let dir = PathBuf::from("updates");
        let a = unique_part_path(&dir, "Anyzip.zip");
        let b = unique_part_path(&dir, "Anyzip.zip");
        assert_ne!(a, b);
        assert!(a.to_string_lossy().ends_with(".part"));
        assert!(b.to_string_lossy().ends_with(".part"));
    }

    #[test]
    fn route_candidates_prefer_mirrors_then_github_fallback_in_auto_mode() {
        let target = "https://github.com/carrotluo5/anyzip/releases/latest/download/latest.json";
        let routes = build_route_candidates(target, "auto", None, None);
        assert_eq!(routes.len(), BUILTIN_MIRRORS.len() + 1);
        assert_eq!(routes[0].id, BUILTIN_MIRRORS[0].id);
        assert!(routes[0].is_mirror);
        assert_eq!(
            routes[0].url,
            format!("{}{}", BUILTIN_MIRRORS[0].prefix, target)
        );
        let last = routes.last().unwrap();
        assert_eq!(last.id, "direct");
        assert!(!last.is_mirror);
        assert_eq!(last.url, target);
    }

    #[test]
    fn route_candidates_promote_last_good_mirror_first() {
        let target = "https://github.com/carrotluo5/anyzip/releases/download/v0.7.2/Anyzip.dmg";
        let routes = build_route_candidates(target, "auto", None, Some("ghproxy-net"));
        assert_eq!(routes[0].id, "ghproxy-net");
        assert_eq!(routes.iter().filter(|r| r.id == "ghproxy-net").count(), 1);
        assert_eq!(routes.last().unwrap().id, "direct");
    }

    #[test]
    fn route_candidates_respect_selected_mirror_and_direct_mode() {
        let target = "https://github.com/carrotluo5/anyzip/releases/download/v0.7.2/Anyzip.dmg";
        let selected = build_route_candidates(target, "wget-la", None, Some("ghproxy-net"));
        assert_eq!(selected[0].id, "wget-la");
        assert_eq!(selected.last().unwrap().id, "direct");

        let direct = build_route_candidates(target, "direct", None, Some("ghproxy-net"));
        assert_eq!(direct.len(), 1);
        assert_eq!(direct[0].id, "direct");

        let env_direct = build_route_candidates(target, "auto", Some("off"), None);
        assert_eq!(env_direct.len(), 1);
        assert_eq!(env_direct[0].id, "direct");
    }

    #[test]
    fn route_candidates_support_custom_https_env_mirror_and_reject_http() {
        let target = "https://github.com/carrotluo5/anyzip/releases/latest/download/latest.json";
        let custom = build_route_candidates(
            target,
            "auto",
            Some("https://mirror.example.com/proxy"),
            None,
        );
        assert_eq!(custom[0].id, "custom");
        assert_eq!(custom[0].label, "自定义镜像 (mirror.example.com)");
        assert_eq!(
            custom[0].url,
            format!("https://mirror.example.com/proxy/{target}")
        );

        let insecure =
            build_route_candidates(target, "auto", Some("http://evil.example.com/"), None);
        assert_eq!(insecure[0].id, BUILTIN_MIRRORS[0].id);
        assert!(insecure.iter().all(|r| r.id != "custom"));
    }

    #[test]
    fn route_candidates_do_not_wrap_non_github_urls() {
        let target = "https://objects.githubusercontent.com/some/asset.zip";
        let routes = build_route_candidates(target, "auto", None, Some("gh-proxy-org"));
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].id, "direct");
        assert_eq!(routes[0].url, target);
    }

    #[test]
    fn parse_manifest_rejects_untrusted_asset_url_and_invalid_version() {
        let bad_url_json = r#"{
          "version": "0.9.0",
          "platforms": {
            "windows-x86_64": {
              "update_asset": "Anyzip.zip",
              "update_url": "https://evil.example.com/Anyzip.zip"
            }
          }
        }"#;
        let bad_url: LatestManifest = serde_json::from_str(bad_url_json).unwrap();
        assert!(
            parse_manifest_result(bad_url, DEFAULT_REPO, "0.7.2", "windows-x86_64", None, "m")
                .is_err()
        );

        let bad_ver_json = r#"{"version": "not-semver", "platforms": {}}"#;
        let bad_ver: LatestManifest = serde_json::from_str(bad_ver_json).unwrap();
        assert!(
            parse_manifest_result(bad_ver, DEFAULT_REPO, "0.7.2", "windows-x86_64", None, "m")
                .is_err()
        );
    }

    #[test]
    fn html_content_type_detection_rejects_proxy_error_pages() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("text/html; charset=utf-8"),
        );
        assert!(is_html_content_type(&headers));

        headers.insert(
            reqwest::header::CONTENT_TYPE,
            reqwest::header::HeaderValue::from_static("application/json"),
        );
        assert!(!is_html_content_type(&headers));
    }

    #[test]
    fn macos_app_bundle_resolution_and_translocation_detection() {
        assert_eq!(
            resolve_macos_app_bundle(Path::new("/Applications/Anyzip.app/Contents/MacOS/anyzip")),
            Some(PathBuf::from("/Applications/Anyzip.app"))
        );
        assert_eq!(
            resolve_macos_app_bundle(Path::new("/Users/me/My Apps/Anyzip.app/Contents/MacOS/anyzip")),
            Some(PathBuf::from("/Users/me/My Apps/Anyzip.app"))
        );
        assert_eq!(
            resolve_macos_app_bundle(Path::new("/usr/local/bin/anyzip")),
            None
        );
        assert!(is_app_translocated(Path::new(
            "/private/var/folders/xx/T/AppTranslocation/1234-ABCD/d/Anyzip.app"
        )));
        assert!(!is_app_translocated(Path::new("/Applications/Anyzip.app")));
    }

    #[test]
    fn macos_shell_and_applescript_quoting_handles_special_chars() {
        assert_eq!(
            sh_quote(Path::new("/Applications/Bob's Apps/Anyzip.app")),
            "'/Applications/Bob'\"'\"'s Apps/Anyzip.app'"
        );
        assert_eq!(
            applescript_quote("a\\b \"c\""),
            "a\\\\b \\\"c\\\""
        );
    }

    #[test]
    fn macos_macho_magic_validation() {
        assert!(is_valid_macho_magic([0xCF, 0xFA, 0xED, 0xFE]));
        assert!(is_valid_macho_magic([0xCE, 0xFA, 0xED, 0xFE]));
        assert!(is_valid_macho_magic([0xFE, 0xED, 0xFA, 0xCF]));
        assert!(is_valid_macho_magic([0xFE, 0xED, 0xFA, 0xCE]));
        assert!(is_valid_macho_magic([0xCA, 0xFE, 0xBA, 0xBE]));
        assert!(is_valid_macho_magic([0xBE, 0xBA, 0xFE, 0xCA]));
        assert!(!is_valid_macho_magic([0x4D, 0x5A, 0x90, 0x00]));
        assert!(!is_valid_macho_magic(*b"ELF\x02"));
        assert!(!is_valid_macho_magic(*b"<!DO"));

        let tmp_dir = std::env::temp_dir().join(format!("anyzip-macho-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();
        let good = tmp_dir.join("good");
        fs::write(&good, [0xCF, 0xFA, 0xED, 0xFE, 0x00, 0x00]).unwrap();
        assert!(verify_macho_magic(&good).is_ok());

        let bad = tmp_dir.join("bad");
        fs::write(&bad, b"not-macho").unwrap();
        assert!(verify_macho_magic(&bad).is_err());
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn macos_zip_entry_safety_rejects_traversal() {
        use std::io::Write as _;
        use zip::write::SimpleFileOptions;

        let tmp_dir = std::env::temp_dir().join(format!("anyzip-zip-safe-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        fs::create_dir_all(&tmp_dir).unwrap();

        let empty_zip = tmp_dir.join("empty.zip");
        {
            let f = File::create(&empty_zip).unwrap();
            let w = zip::ZipWriter::new(f);
            w.finish().unwrap();
        }
        assert!(verify_zip_entry_paths_safe(&empty_zip).is_err());

        let safe_zip = tmp_dir.join("safe.zip");
        {
            let f = File::create(&safe_zip).unwrap();
            let mut w = zip::ZipWriter::new(f);
            w.start_file("Anyzip.app/Contents/Info.plist", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"ok").unwrap();
            w.finish().unwrap();
        }
        assert!(verify_zip_entry_paths_safe(&safe_zip).is_ok());

        let evil_zip = tmp_dir.join("evil.zip");
        {
            let f = File::create(&evil_zip).unwrap();
            let mut w = zip::ZipWriter::new(f);
            w.start_file("../escape.txt", SimpleFileOptions::default())
                .unwrap();
            w.write_all(b"bad").unwrap();
            w.finish().unwrap();
        }
        assert!(verify_zip_entry_paths_safe(&evil_zip).is_err());

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn macos_staged_app_discovery_finds_root_and_nested_and_ignores_macosx() {
        let tmp_dir = std::env::temp_dir().join(format!("anyzip-find-app-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);

        let root_case = tmp_dir.join("root");
        fs::create_dir_all(root_case.join("__MACOSX/Anyzip.app")).unwrap();
        fs::create_dir_all(root_case.join("Anyzip.app/Contents")).unwrap();
        assert_eq!(find_staged_macos_app(&root_case), Some(root_case.join("Anyzip.app")));

        let nested_case = tmp_dir.join("nested");
        fs::create_dir_all(nested_case.join("__MACOSX/Fake.app")).unwrap();
        fs::create_dir_all(nested_case.join("release/Anyzip.app/Contents")).unwrap();
        assert_eq!(
            find_staged_macos_app(&nested_case),
            Some(nested_case.join("release/Anyzip.app"))
        );

        let empty_case = tmp_dir.join("empty");
        fs::create_dir_all(empty_case.join("__MACOSX/Ignored.app")).unwrap();
        assert_eq!(find_staged_macos_app(&empty_case), None);

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn macos_apply_script_includes_wait_atomic_swap_rollback_and_relaunch() {
        let script = build_macos_apply_script(
            4242,
            Path::new("/Applications/Anyzip.app"),
            Path::new("/tmp/staging/Anyzip.app"),
            Path::new("/tmp/staging"),
            Path::new("/tmp/Anyzip-0.7.4-macos-arm64-update.zip"),
            Path::new("/tmp/last-apply.log"),
            Some(501),
        );
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("kill -0 \"$WAIT_PID\""));
        assert!(script.contains("mv \"$STAGED_APP\" \"$NEW_TEMP\""));
        assert!(script.contains("mv \"$TARGET_APP\" \"$BACKUP_APP\""));
        assert!(script.contains("mv \"$NEW_TEMP\" \"$TARGET_APP\""));
        assert!(script.contains("mv \"$BACKUP_APP\" \"$TARGET_APP\""));
        assert!(script.contains("rm -rf \"$BACKUP_APP\" \"$STAGING_DIR\" \"$PACKAGE_PATH\""));
        assert!(script.contains("chown -R \"${LAUNCH_UID}:staff\" \"$TARGET_APP\""));
        assert!(script.contains("ANYZIP_UPDATE_SKIP_RELAUNCH"));
        assert!(script.contains("/bin/launchctl asuser \"$LAUNCH_UID\" /usr/bin/open"));
        assert!(!script.contains("xattr"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_extract_validate_and_apply_script_swaps_and_rolls_back() {
        use std::os::unix::fs::PermissionsExt;

        fn write_mock_bundle(bundle_dir: &Path, bundle_id: &str, version: &str, exe_bytes: &[u8]) {
            let macos = bundle_dir.join("Contents/MacOS");
            fs::create_dir_all(&macos).unwrap();
            let plist = format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
                 <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
                 <plist version=\"1.0\"><dict>\n\
                 <key>CFBundleIdentifier</key><string>{bundle_id}</string>\n\
                 <key>CFBundleExecutable</key><string>anyzip</string>\n\
                 <key>CFBundleShortVersionString</key><string>{version}</string>\n\
                 </dict></plist>\n"
            );
            fs::write(bundle_dir.join("Contents/Info.plist"), plist).unwrap();
            fs::write(macos.join("anyzip"), exe_bytes).unwrap();
        }

        let root = std::env::temp_dir().join(format!(
            "anyzip-macos-updater-it-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let macho_v1 = [0xCF, 0xFA, 0xED, 0xFE, 1, 0, 0, 0];
        let macho_v2 = [0xCF, 0xFA, 0xED, 0xFE, 2, 0, 0, 0];
        let target_app = root.join("Anyzip.app");
        write_mock_bundle(&target_app, MACOS_BUNDLE_ID, "0.7.2", &macho_v1);

        let src_v2 = root.join("src-v2/Anyzip.app");
        write_mock_bundle(&src_v2, MACOS_BUNDLE_ID, "0.7.3", &macho_v2);
        let zip_v2 = root.join("Anyzip-0.7.3-macos-arm64-update.zip");
        let ditto_ok = std::process::Command::new("/usr/bin/ditto")
            .args(["-c", "-k", "--sequesterRsrc", "--keepParent"])
            .arg(&src_v2)
            .arg(&zip_v2)
            .status()
            .unwrap();
        assert!(ditto_ok.success());

        // Reject tampered bundle ID
        let bad_id_app = root.join("bad-id/Anyzip.app");
        write_mock_bundle(&bad_id_app, "com.evil.fake", "0.7.3", &macho_v2);
        assert!(validate_macos_app_bundle(&bad_id_app).is_err());

        // Reject non-Mach-O binary
        let bad_bin_app = root.join("bad-bin/Anyzip.app");
        write_mock_bundle(&bad_bin_app, MACOS_BUNDLE_ID, "0.7.3", b"#!/bin/sh\necho hi");
        assert!(validate_macos_app_bundle(&bad_bin_app).is_err());

        // Extract and validate real ditto zip
        let staging_dir = root.join("staging");
        let (staged_app, ver) =
            extract_and_validate_macos_update_zip(&zip_v2, &staging_dir).unwrap();
        assert_eq!(ver.as_deref(), Some("0.7.3"));

        // Execute generated script against a real short-lived child PID (reaped on a
        // helper thread so it doesn't stay as a zombie while `kill -0` polls it).
        let mut sleeper = std::process::Command::new("/bin/sleep")
            .arg("0.2")
            .spawn()
            .unwrap();
        let wait_pid = sleeper.id();
        let reaper = std::thread::spawn(move || {
            let _ = sleeper.wait();
        });
        let log_path = root.join("last-apply.log");
        let script_path = root.join("apply.sh");
        let script = build_macos_apply_script(
            wait_pid,
            &target_app,
            &staged_app,
            &staging_dir,
            &zip_v2,
            &log_path,
            None,
        );
        fs::write(&script_path, script.as_bytes()).unwrap();
        fs::set_permissions(&script_path, fs::Permissions::from_mode(0o700)).unwrap();

        let status = std::process::Command::new("/bin/sh")
            .arg(&script_path)
            .env("ANYZIP_UPDATE_SKIP_RELAUNCH", "1")
            .status()
            .unwrap();
        reaper.join().unwrap();
        let apply_log = fs::read_to_string(&log_path).unwrap_or_default();
        assert!(status.success(), "apply script failed; log:\n{apply_log}");

        // Verify v1 was replaced by v2 and artifacts cleaned up
        let updated_plist = fs::read_to_string(target_app.join("Contents/Info.plist")).unwrap();
        assert!(updated_plist.contains("<string>0.7.3</string>"));
        assert!(!staging_dir.exists());
        assert!(!zip_v2.exists());
        assert!(!script_path.exists());
        assert!(!root.join(format!(".Anyzip.app.backup.{wait_pid}")).exists());
        assert!(!root.join(format!(".Anyzip.app.new.{wait_pid}")).exists());

        let _ = fs::remove_dir_all(&root);
    }
}
