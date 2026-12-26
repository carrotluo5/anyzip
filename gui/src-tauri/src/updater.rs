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
//! 3. `apply_update` handles both `.zip` update packages (in-place binary swap +
//!    auto-relaunch) and `.exe` NSIS installers (launches installer and exits)
//!    on Windows; on macOS it reveals the downloaded archive in Finder.

use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};

#[cfg(target_os = "windows")]
use std::io::{self, Read};
#[cfg(target_os = "windows")]
use std::path::Path;
#[cfg(target_os = "windows")]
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

fn unique_part_path(dir: &std::path::Path, safe_name: &str) -> PathBuf {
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
        struct StagingCleanup(Option<PathBuf>);
        impl Drop for StagingCleanup {
            fn drop(&mut self) {
                if let Some(dir) = self.0.take() {
                    let _ = fs::remove_dir_all(dir);
                }
            }
        }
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

    #[cfg(not(target_os = "windows"))]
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
}
