<#
.SYNOPSIS
  Anyzip — 在 Windows 主机上原生构建 NSIS 安装包（默认）或单 exe 便携包。

.DESCRIPTION
  流程: 环境检查 -> cargo test --workspace -> pnpm install -> 构建 -> 组装更新包体与校验 -> 可选同步到本地测试目录 (-OutDir)。
  需要: Rust (MSVC toolchain) + Visual Studio C++ Build Tools、Node.js >= 20、pnpm 11、
        WebView2 Runtime（Windows 11 自带；Windows 10 需安装 Evergreen Runtime）。

  说明:
    - 本仓库是单一 Cargo workspace，gui/src-tauri 是成员，产物在仓库根 target\release。
    - GUI 与 CLI 都已内嵌 7-Zip 25.01（include_bytes!），安装包与更新包均不依赖外部 sidecar。
    - 默认构建 NSIS 标准安装包（target\windows-installer\Anyzip-<ver>-win-x64-setup.exe）与
      增量更新包（Anyzip-<ver>-win-x64-update.zip）以及 latest.json。
    - 传入 -Portable 时改为生成便携版 zip（仅兼容/手工用途）。
    - 传入 -OutDir "e:\Agent项目\anyzip" 可把最新测试产物一键同步到本地测试目录。
#>
[CmdletBinding()]
param(
  [switch]$SkipTests,
  [switch]$Portable,
  [string]$OutDir = ""
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Get-Command cargo -ErrorAction SilentlyContinue) -and (Test-Path "$env:USERPROFILE\.cargo\bin\cargo.exe")) {
  $env:Path = "$env:USERPROFILE\.cargo\bin;$env:Path"
}
$pnpm = if (Get-Command pnpm.cmd -ErrorAction SilentlyContinue) { 'pnpm.cmd' } else { 'pnpm' }

function Step($msg) { Write-Host ""; Write-Host "==> $msg" -ForegroundColor Cyan }
function Fail($msg) { Write-Host "ERROR: $msg" -ForegroundColor Red; exit 1 }
function Sha256($path) { (Get-FileHash -Algorithm SHA256 -Path $path).Hash.ToLower() }

Step "检查构建环境"
foreach ($cmd in @('cargo', 'node', $pnpm)) {
  if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { Fail "未找到 $cmd（Rust: https://rustup.rs，Node.js >= 20，pnpm 11）" }
}
Write-Host "  cargo: $((cargo --version) -join ' ')"
Write-Host "  node : $(node --version)"
Write-Host "  pnpm : $(& $pnpm --version)"

if (-not (Test-Path "$Root\gui")) { Fail "找不到 gui\ 目录，请在仓库根目录运行本脚本" }
if (-not (Test-Path "$Root\binaries\win\7z.exe")) { Fail "缺少 binaries\win\7z.exe（见 binaries/README.md）" }
if (-not (Test-Path "$Root\binaries\win\7z.dll")) { Fail "缺少 binaries\win\7z.dll" }

if (-not $SkipTests) {
  Step "运行 Rust 测试（cargo test --workspace）"
  cargo test --workspace
  if ($LASTEXITCODE -ne 0) { Fail "cargo test 失败" }
}

Step "安装前端依赖（gui\）"
if (Test-Path "$Root\gui\pnpm-lock.yaml") {
  & $pnpm --dir "$Root\gui" install --frozen-lockfile
} else {
  Write-Host "WARN: 缺少 gui\pnpm-lock.yaml，使用非冻结安装" -ForegroundColor Yellow
  & $pnpm --dir "$Root\gui" install
}
if ($LASTEXITCODE -ne 0) { Fail "pnpm install 失败" }

Step "同步随附 7-Zip 资源（gui\src-tauri\binaries）"
& $pnpm --dir "$Root\gui" sync:binaries
if ($LASTEXITCODE -ne 0) { Fail "sync:binaries 失败（检查 binaries\ 下文件）" }

$ver = (Select-String -Path "$Root\Cargo.toml" -Pattern '^\s*version\s*=\s*"([^"]+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
if (-not $ver) { Fail "无法从 Cargo.toml 读取 workspace.package.version" }

$repoSlug = "carrotluo5/upzip-desktop"
$tagName = "v$ver"

if ($Portable) {
  Step "构建前端 dist"
  & $pnpm --dir "$Root\gui" build
  if ($LASTEXITCODE -ne 0) { Fail "pnpm build 失败" }

  Step "构建 GUI exe（cargo build --features custom-protocol）"
  cargo build --release -p anyzip --features custom-protocol
  if ($LASTEXITCODE -ne 0) { Fail "GUI 构建失败" }

  Step "构建 CLI exe（内嵌 7-Zip）"
  cargo build --release -p anyzip-cli
  if ($LASTEXITCODE -ne 0) { Fail "CLI 构建失败" }

  Step "组装单 exe 便携包（Anyzip-$ver-win-x64-portable）"
  $stageDir = "$Root\target\windows-portable"
  $pkgName = "Anyzip-$ver-win-x64-portable"
  $pkgDir = "$stageDir\$pkgName"
  $fullAsset = "$pkgName.zip"
  $fullPath = "$stageDir\$fullAsset"
  Remove-Item -Recurse -Force $pkgDir -ErrorAction SilentlyContinue
  New-Item -ItemType Directory -Force -Path $pkgDir | Out-Null
  Copy-Item "$Root\target\release\anyzip.exe" "$pkgDir\Anyzip.exe"
  Copy-Item "$Root\target\release\anyzip-cli.exe" "$pkgDir\anyzip-cli.exe"
  Copy-Item "$Root\binaries\7z-LICENSE.txt" "$pkgDir\7z-LICENSE.txt"
  @(
    "Anyzip（智能批量解压）$ver — Windows x64 便携版（单 exe）",
    "================================================",
    "",
    "用法：解压后直接运行 Anyzip.exe；两个 exe 均已内嵌前端与 7-Zip 25.01。",
    "首次运行会自动把内嵌 7-Zip 解压到 %LOCALAPPDATA%\Anyzip\embedded-7z\25.01-r1\，",
    "之后复用；可用环境变量 ANYZIP_7Z_CACHE_DIR 覆盖缓存根目录。无需安装外部 7-Zip。",
    "",
    "命令行：anyzip-cli.exe --help / doctor / run 文件.enc -p 口令 -o 输出目录",
    "",
    "要求：Windows 10/11 x64 + WebView2 Runtime（Win11 自带，Win10 需装 Evergreen）。",
    "未签 Authenticode，SmartScreen 可能提示未知发布者。"
  ) | Set-Content -Encoding UTF8 "$pkgDir\README.txt"
  $lines = foreach ($f in Get-ChildItem -Path $pkgDir -File | Where-Object { $_.Name -ne 'SHA256SUMS' } | Sort-Object Name) {
    "{0}  {1}" -f (Sha256 $f.FullName), $f.Name
  }
  ($lines -join "`n") + "`n" | Set-Content -NoNewline -Encoding ASCII "$pkgDir\SHA256SUMS"
  Remove-Item -Force $fullPath -ErrorAction SilentlyContinue
  Compress-Archive -Path "$pkgDir\*" -DestinationPath $fullPath
} else {
  Step "构建 GUI 安装包（tauri build --bundles nsis）"
  & $pnpm --dir "$Root\gui" tauri build --bundles nsis
  if ($LASTEXITCODE -ne 0) { Fail "tauri build 失败" }

  Step "构建 CLI exe（内嵌 7-Zip）"
  cargo build --release -p anyzip-cli
  if ($LASTEXITCODE -ne 0) { Fail "CLI 构建失败" }

  Step "组装 NSIS 安装包产物与本地清单"
  $nsisDir = "$Root\target\release\bundle\nsis"
  $setupItem = Get-ChildItem -Path $nsisDir -Filter "*-setup.exe" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
  if (-not $setupItem) { Fail "未在 $nsisDir 找到 NSIS 安装包 (*-setup.exe)" }

  $stageDir = "$Root\target\windows-installer"
  $pkgDir = $stageDir
  $fullAsset = "Anyzip-$ver-win-x64-setup.exe"
  $fullPath = "$stageDir\$fullAsset"
  New-Item -ItemType Directory -Force -Path $stageDir | Out-Null
  Copy-Item -Force $setupItem.FullName $fullPath
  Copy-Item -Force "$Root\target\release\anyzip.exe" "$stageDir\Anyzip.exe"
  Copy-Item -Force "$Root\target\release\anyzip-cli.exe" "$stageDir\anyzip-cli.exe"
  Copy-Item -Force "$Root\binaries\7z-LICENSE.txt" "$stageDir\7z-LICENSE.txt"
  @(
    "Anyzip（智能批量解压）$ver — Windows x64 安装包版",
    "=============================================",
    "",
    "标准安装：$fullAsset（安装时自动添加资源管理器右键菜单与常见压缩包格式关联，可在设置中随时开关）。",
    "直接调试：本目录同时保留了单 exe 本体 Anyzip.exe 与命令行工具 anyzip-cli.exe，均已内嵌 7-Zip 25.01。",
    "",
    "要求：Windows 10/11 x64 + WebView2 Runtime（Win11 自带，Win10 需装 Evergreen）。",
    "未签 Authenticode，SmartScreen 可能提示未知发布者。"
  ) | Set-Content -Encoding UTF8 "$stageDir\README.txt"
}

# 生成轻量更新包体（Anyzip-<ver>-win-x64-update.zip）与 latest.json
$updName = "Anyzip-$ver-win-x64-update"
$updDir = "$stageDir\$updName"
$updZip = "$stageDir\$updName.zip"
Remove-Item -Recurse -Force $updDir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $updDir | Out-Null
Copy-Item -Force "$Root\target\release\anyzip.exe" "$updDir\Anyzip.exe"
Copy-Item -Force "$Root\target\release\anyzip-cli.exe" "$updDir\anyzip-cli.exe"
$updManifest = [ordered]@{
  version  = $ver
  platform = "windows-x86_64"
  files    = [ordered]@{
    "Anyzip.exe"     = @{ sha256 = (Sha256 "$updDir\Anyzip.exe"); size = (Get-Item "$updDir\Anyzip.exe").Length }
    "anyzip-cli.exe" = @{ sha256 = (Sha256 "$updDir\anyzip-cli.exe"); size = (Get-Item "$updDir\anyzip-cli.exe").Length }
  }
} | ConvertTo-Json -Depth 4
$updManifest | Set-Content -Encoding UTF8 "$updDir\update-manifest.json"
Remove-Item -Force $updZip -ErrorAction SilentlyContinue
Compress-Archive -Path "$updDir\*" -DestinationPath $updZip

$latestJson = [ordered]@{
  version     = $ver
  tag         = $tagName
  pub_date    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  release_url = "https://github.com/$repoSlug/releases/tag/$tagName"
  notes       = "Anyzip $ver Windows x64 release"
  platforms   = [ordered]@{
    "windows-x86_64" = [ordered]@{
      update_asset  = "$updName.zip"
      update_url    = "https://github.com/$repoSlug/releases/download/$tagName/$updName.zip"
      update_sha256 = (Sha256 $updZip)
      update_size   = (Get-Item $updZip).Length
      full_asset    = $fullAsset
      full_url      = "https://github.com/$repoSlug/releases/download/$tagName/$fullAsset"
      full_sha256   = (Sha256 $fullPath)
      full_size     = (Get-Item $fullPath).Length
    }
  }
} | ConvertTo-Json -Depth 5
$latestJson | Set-Content -Encoding UTF8 "$stageDir\latest.json"

if (-not $Portable) {
  $sumTargets = @($fullAsset, "$updName.zip", "Anyzip.exe", "anyzip-cli.exe", "7z-LICENSE.txt", "README.txt")
  $lines = foreach ($name in ($sumTargets | Sort-Object)) {
    $fp = Join-Path $stageDir $name
    if (Test-Path $fp) { "{0}  {1}" -f (Sha256 $fp), $name }
  }
  ($lines -join "`n") + "`n" | Set-Content -NoNewline -Encoding ASCII "$stageDir\SHA256SUMS"
}

if ($OutDir -and $OutDir.Trim() -ne "") {
  Step "同步产物到本地目录：$OutDir"
  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  # 清理旧版本安装器或便携 zip，保持测试目录整洁
  Get-ChildItem -Path $OutDir -File -ErrorAction SilentlyContinue | Where-Object {
    $_.Name -like "Anyzip-*-win-x64-*.zip" -or $_.Name -like "Anyzip-*-win-x64-*.exe" -or
    $_.Name -like "Upzip-*-win-x64-*.zip" -or $_.Name -like "Upzip-*-win-x64-*.exe"
  } | Remove-Item -Force -ErrorAction SilentlyContinue

  foreach ($name in @($fullAsset, "$updName.zip", "latest.json", "SHA256SUMS", "Anyzip.exe", "anyzip-cli.exe", "7z-LICENSE.txt", "README.txt")) {
    $srcFile = Join-Path $pkgDir $name
    if (-not (Test-Path $srcFile)) { $srcFile = Join-Path $stageDir $name }
    if (Test-Path $srcFile) { Copy-Item -Force $srcFile (Join-Path $OutDir $name) }
  }
}

Step "构建完成，产物清单"
foreach ($p in @($fullPath, $updZip, "$stageDir\latest.json", "$Root\target\release\anyzip.exe", "$Root\target\release\anyzip-cli.exe")) {
  if (Test-Path $p) {
    $item = Get-Item $p
    Write-Host ("  {0,12:N0} B  {1}" -f $item.Length, $item.FullName.Substring($Root.Length + 1))
    Write-Host ("               sha256 {0}" -f (Sha256 $p))
  }
}

Write-Host ""
Write-Host "全部完成" -ForegroundColor Green
Write-Host "提示: 产物在 $stageDir；未签名 exe 首次运行可能触发 SmartScreen 提示。"
