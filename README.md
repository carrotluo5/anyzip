<div align="center">
  <img src="gui/public/icon.png" alt="Anyzip" width="76" />
  <h1>Anyzip</h1>
  <p><strong>什么都能解的现代极简桌面批量解压工具</strong></p>
  <p>自动识别压缩格式、分卷、伪装容器与 Paranoia v4 <code>.enc</code> 加密文件，并按本地密码库把多层嵌套压缩包一次解到底。</p>
  <p>
    <a href="#下载与安装">下载安装</a> ·
    <a href="#界面一览">界面一览</a> ·
    <a href="#核心特性">核心特性</a> ·
    <a href="#快速上手">快速上手</a> ·
    <a href="#从源码构建">从源码构建</a>
  </p>
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/gui-0.5.0-dark.png" />
    <img src="docs/screenshots/gui-0.5.0-light.png" alt="Anyzip 极简单画布界面" width="840" />
  </picture>
</p>

支持 **macOS 12+（Apple Silicon）** 与 **Windows 10/11（x64）**。基于 Rust 解包内核 + Tauri v2 桌面端，同时提供图形界面与命令行（`anyzip-cli`）。

## 界面一览

| 批量队列 · 实时进度与行内输密码 | 深色主题 · 抽屉式设置与 GitHub 更新 |
|---|---|
| ![Anyzip 批量队列界面](docs/screenshots/gui-0.5.0-queue.png) | ![Anyzip 设置与在线更新抽屉](docs/screenshots/gui-0.5.0-settings.png) |

## 核心特性

### 解压与解密引擎
- **常见格式全覆盖**：支持 `zip` / `7z` / `rar` / `tar` / `gz` / `xz` / `bz2` / `cab` / `iso` 等 7-Zip 支持的格式。
- **自动拼合分卷**：自动识别 `.7z.001`、`.zip.001`、`.part1.rar`、老式 `.r00` / `.z01` 与 `.enc` 分卷并归并到同一任务，并对 `.tar.gz` / `.tar.xz` / `.tar.bz2` / `.tar.zst` 双后缀压缩包自动去掉双层扩展名命名输出目录。
- **伪装包与自解压**：能从图片/音视频等伪装头后面剥离出真实压缩包；对自解压 EXE 默认仅安全解析，不运行可执行文件。
- **Paranoia v4（`.enc`）解密**：原生解密 Paranoia File Encryption v4（SSEFE）AES-256 容器，解出的内层压缩包会继续级联解包。
- **多层嵌套与智能试密码**：默认最多自动拆解 4 层嵌套，每层独立匹配密码（依次尝试 `-p` / 环境变量 / 本地密码库 / 注释提示）。
- **文档容器保护**：默认不再继续拆开 `.docx`、`.xlsx`、`.jar`、`.apk` 等以 ZIP 封装的成品文件，避免把文档拆成 XML（需要时可开启展开选项或 `--force-documents`）。
- **可靠性与数据保护**：文件/目录类型冲突保护与安全替换；内层续接采用提交时句柄对象身份核验，严防误删用户换入或补齐的分卷；7-Zip 大型压缩包清单改为流式解析；精确记录与定位重命名及嵌套后的真实输出产物，并在跳过已处理记录前校验实际产物仍存在。
- **高性能批处理与并发**：同目录分卷索引按批次复用，消除重复目录枚举；后台流式扫描支持进度与取消并采用有界队列；支持智能 SSD/HDD 自适应并发（无法可靠判断时自动回退固定并发）；日志改为后台异步分级队列批量写入，确保关键终态记录不丢失。

### 现代极简桌面体验
- **单画布拖放工作流**：打开即拖放，支持文件与文件夹混入；可在底部栏一键切换输出目录与「拖入自动开始」。
- **双击智能解压与独立进度小窗**：可在「设置」开启「双击直接开始智能解压」；通过双击关联文件或右键菜单触发解压时，可弹出 Bandizip 风格的紧凑独立进度条小窗，窗内支持实时开关「解压后打开文件夹」「完成后移至回收站」和「成功后自动关闭」。
- **系统集成与单实例队列**：Windows 标准安装包安装时自动注册资源管理器右键菜单（「Anyzip 解压」子菜单）与 18 种常见格式关联（卸载时自动清理，设置内可随时开关）；macOS `.app` 内声明常见格式关联并支持一键安装「访达 → 快速操作」右键菜单；多次双击/右键会自动追加到现有实例队列。
- **浅色 / 深色 / 跟随系统**：干净的浅色与深色配色系统，Windows 采用一体化单行无边框顶栏，macOS 保留原生交通灯。
- **抽屉式辅助面板**：密码库、本地解压历史、实时运行日志、即时保存设置均以右侧滑出抽屉呈现，不遮挡主画布与顶部控制区。
- **解压前预览与智能冲突处理**：任务行/右键支持按需加载解压前预览抽屉（目录树、大小、可用空间与潜在冲突）；冲突策略支持自动重命名、跳过、覆盖、仅覆盖较旧文件、保留较大文件与逐项询问，并发冲突支持勾选「对本批次同类冲突应用相同选择」。
- **内层续接、分卷统一与大列表体验**：外层成功但内层缺卷/需密时保留有效结果并支持就地补齐继续解压，多任务续解互不干扰；同一组分卷在主窗与小窗统一合并展示并可展开各卷明细；实时显示平滑速度、已处理/总量与预计剩余时间；队列支持动态行高虚拟滚动与高频进度合并，一次 `End`/`Home` 精确定位末行操作区。
- **行内即时输密码**：遇到密码库未命中的任务时，可在该条目下直接展开输入框重试并选择是否记住。
- **一键检查与自动更新（加速镜像优先 + GitHub 兜底）**：在设置面板手动检查新版，默认优先走内置主流 GitHub 加速镜像（EdgeOne / gh-proxy.org / gh-proxy.com / ghproxy.net / wget.la），失败自动回退 GitHub 直连与 REST API，也可在「设置 → 软件更新」切换线路或通过 `ANYZIP_UPDATE_MIRROR` 指定镜像 / `direct`；下载全程校验 `Content-Length` 与 SHA-256 哈希，macOS 与 Windows 均支持应用内一键更新（自动解压校验、原子替换并重启新版，无法原地替换时自动降级打开访达/资源管理器）。

> **边界与不做什么**：不提供加密或打包功能；不支持旧版 Paranoia v3 与 `PFTEREC1` 恢复容器；解压与试密全程完全离线，仅在设置中手动点击检查更新时访问 GitHub Releases。

## 下载与安装

前往 [GitHub Releases](https://github.com/carrotluo5/anyzip/releases) 下载对应平台产物（`v0.6.5` 起发布包命名为 `Anyzip-*`，更早历史版本为原名 `Upzip-*`）：

| 平台 | 文件 | 说明 |
|---|---|---|
| macOS 12+（Apple Silicon） | `Anyzip-<ver>-macos-arm64.dmg` | 桌面安装镜像（拖入「应用程序」即可） |
| macOS 更新包体 | `Anyzip-<ver>-macos-arm64-update.zip` | 供应用内一键更新下载并自动替换重启的更新包体 |
| Windows 10/11（x64） | `Anyzip-<ver>-win-x64-setup.exe` | 标准安装包（安装时自动添加右键菜单与格式关联，可在设置中随时开关） |
| Windows 更新包体 | `Anyzip-<ver>-win-x64-update.zip` | 供应用内检查更新自动替换的更新包体 |
| 更新清单与校验 | `latest.json` · `SHA256SUMS.txt` | 版本更新清单与全部产物的 SHA-256 校验和 |

**首次打开提示**：
- **macOS**：当前包仅做本地 ad-hoc 签名、未公证，首次打开若提示无法验证，请**右键应用 → 选择「打开」**（或在系统设置「隐私与安全性」中点击「仍要打开」）。可在应用「设置 → 系统集成」中一键安装访达快速操作。
- **Windows**：运行 `Anyzip-<ver>-win-x64-setup.exe` 完成当前用户安装，安装过程会自动写入资源管理器右键菜单与格式关联（后续可在「设置 → 系统集成」中随时调整）。未签 Authenticode，若弹出 SmartScreen 提示请选择「更多信息 → 仍要运行」；Windows 10 若缺少运行环境需安装 Microsoft WebView2 Runtime（Windows 11 通常自带）。首次启动会在 `%LOCALAPPDATA%\Anyzip` 自动释放并缓存内嵌的 7-Zip 25.01。

## 快速上手

### 桌面端 GUI

1. 将一个或多个压缩文件/文件夹直接**拖入窗口**（支持同时混入普通包、分卷与 `.enc`）。
2. 在底部栏填入本次临时密码或通过右上角**「密码库」**预设常用密码，点击开始（或在底部开启「拖入自动开始」）即会自动逐层试解。
3. 运行中支持随时暂停、取消，对需密码条目可直接在行内输入密码重试；右上角**「日志」**与**「设置」**抽屉可实时查看日志、切换主题、检查 GitHub 更新或复制诊断 JSON。

### 命令行（`anyzip-cli`）

Windows 更新包体内含 `anyzip-cli.exe`；各平台也可按需从源码编译（`cargo build --release -p anyzip-cli`）。

```bash
# 环境自检 / 识别格式 / 查看 .enc 头信息
anyzip-cli doctor
anyzip-cli detect 文件.enc
anyzip-cli inspect 文件.enc

# 解压单个或批量处理（支持分卷自动归并）
anyzip-cli run 文件.enc -p 密码 -o 输出目录
anyzip-cli run 待解压目录 -p 密码1 -p 密码2 -j 4 --json
anyzip-cli run 3138.7z.001.enc 3138.7z.002.enc

# 管理密码库 / 清理异常中断残留的 .anyzip-tmp-* 临时目录
anyzip-cli config --add-password 密码
anyzip-cli cleanup-staging --root ~/Downloads
```

<details>
<summary>常用参数、密码尝试顺序与退出码</summary>

- **常用 `run` 参数**：`-p/--password`（可重复传入）、`-o/--output-dir`、`-j/--jobs`（支持数字或 `auto` 智能并发）、`--conflict rename|skip|overwrite|overwrite_older|keep_larger`、`--layout smart|folder|direct`、`--skip-processed`（跳过已处理指纹）、`--try-empty-password`、`--force-documents`、`--no-recursive`、`--no-nested`、`--json`。
- **密码匹配顺序**：命令行 `-p` → 环境变量 `ANYZIP_PASSWORD`（兼容 `UPZIP_PASSWORD` / `UNPARANOIA_PASSWORD` / `PARANOIA_ENC_PASSWORD`）→ 本地密码库 → 压缩包注释猜测 → 空密码（需 `--try-empty-password` 或 GUI 开关）。
- **退出码**：`0` 全部成功/跳过；`1` 存在失败或缺少密码；`2` 参数/配置/环境错误；`130` Ctrl-C 中断。

</details>

## 配置、数据与安全说明

| 平台 | 默认配置目录 |
|---|---|
| macOS | `~/Library/Application Support/anyzip/` |
| Windows | `%APPDATA%\anyzip\` |

可通过环境变量 `ANYZIP_CONFIG_DIR` 自定义位置（兼容旧名 `UPZIP_CONFIG_DIR` / `UNPARANOIA_CONFIG_DIR`）。目录内主要包含：
- `config.json`：本地密码库（**明文保存**，Unix 上权限 `0600`）
- `settings.json`：界面与解压偏好设置
- `processed.json`：已成功处理的文件指纹（仅在开启「跳过已处理」/ `--skip-processed` 时跳过）
- `history.json`：本地解压历史记录（仅记录时间、路径与结果，不保存密码，独立于 `processed.json`）
- `logs/anyzip.log`：运行日志（超过 2 MiB 自动轮转为 `.1`）

**安全与局限提醒**：
- **密码明文存储**：密码库仅为方便日常批量试密，并非加密保险箱，**请勿在公共/共享电脑上存放重要密码**。
- **7-Zip 密码传递**：macOS/Linux 默认通过标准输入（`stdin`）向 7-Zip 子进程传密；Windows 默认通过命令行参数（`-p`）传递，同机其他进程理论上可能在进程列表中看到。
- **7-Zip 子进程安全**：软件绝不会执行解出的文件，但处理未知/不可信压缩包时仍存在 7-Zip 解析风险，请谨慎对待来源不明的文件。
- **验证边界**：macOS 与 Windows 的 CI 构建及工作区单测已验证；Windows NSIS 安装包构建、工作区单测与 CLI 自检（`anyzip-cli.exe doctor`）已验证，桌面端更新流程在无新版线上测试环境前未做真机端到端覆盖升级演示。
- **旧版迁移**：由原名 **Upzip** / **Unparanoia** 更名为 **Anyzip**，首次启动会自动导入旧配置目录与密码库，无需手动迁移。

## 从源码构建

需要 Rust >= 1.80、Node.js >= 20、pnpm 11.x（macOS 另需 Xcode Command Line Tools）：

```bash
./scripts/build.sh                    # macOS：运行测试 + 前端构建 + 打包 .app/.dmg + 构建 CLI
./scripts/build-windows-portable.sh   # 在 macOS 上交叉编译 Windows 便携版 zip
cargo build --release -p anyzip-cli   # 仅编译命令行工具
pnpm --dir gui tauri dev              # 启动前端 + Tauri 热重载开发模式
```

真 Windows 本机构建脚本见 `scripts/build-windows.ps1`（默认生成 NSIS 安装包、更新包体与 `latest.json`，传 `-Portable` 可切换便携包）。更多细节与开发文档：
- [docs/BUILD.md](docs/BUILD.md) / [docs/WINDOWS_BUILD.md](docs/WINDOWS_BUILD.md) — 构建与打包说明
- [docs/OUTPUT-LAYOUT.md](docs/OUTPUT-LAYOUT.md) — 输出目录、冲突策略与临时目录清理规则
- [docs/FORMAT.md](docs/FORMAT.md) — Paranoia v4 文件头格式与 KDF 参数
- [docs/CORE_API.md](docs/CORE_API.md) — Rust 核心库接口
- [docs/VERIFICATION.md](docs/VERIFICATION.md) — 测试与验证记录

## 许可证

项目代码采用 **MIT** 协议，详见 [LICENSE](LICENSE)。内嵌及随包分发的 **7-Zip 25.01** 遵循 **GNU LGPL 2.1+**（附带 unRAR 解压限制），详见 [NOTICE](NOTICE) 或运行 `anyzip-cli --licenses`。
