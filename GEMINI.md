# Coval v5.0 本地架构师与开发工作台规范（GEMINI.md）

本文件与 [AGENTS.md](AGENTS.md) 同源对齐，定义本地 Antigravity 在推进 Coval v5.0 各阶段实施、代码审计、真机联调与 CI 盯梢时的执行准则。

1. **沟通与终端规范**：全程中文沟通；在 Windows 环境下统一使用 `pwsh`（PowerShell 7）与固定工具路径（`D:\Program Files\Git\cmd\git.exe`、`D:\Program Files\GitHub CLI\gh.exe`、`D:\Program Files\Python\Python315\python.exe`）。
2. **最高架构事实源**：一切技术选型、协议帧头、安全边界与验收标准均以 [docs/architecture.md](docs/architecture.md)（v5.0 封板稿）、`spec/*` 与 [PROJECT_STATUS.md](PROJECT_STATUS.md) 为唯一依据，遵守 [AGENTS.md](AGENTS.md) 中的全部硬性红线。
3. **CI 主动盯梢闭环**：凡推送触发 GitHub Actions 工作流（`.github/workflows/ci.yml`），必须通过 `gh run list` / `gh run watch` 持续跟踪至运行结束；若出现任何编译、裁剪、`--ci-smoke-test`、NDK 链接或黄金测试向量失败，必须立即 `gh run view <id> --log-failed` 定位根因并闭环修复至全绿。
4. **维护 ADB 长连接与 Android 改动强制双机自动安装**：始终维护平板 `TB373FU` 与手机 `PLF110` 的无线 ADB 长连接（严禁调用 `adb kill-server`；操作前先用 `$env:ADB_MDNS_OPENSCREEN = "1"` 与 `adb devices -l` 检查在线状态，若有设备掉线则自动通过 `adb mdns services` 动态发现并 `adb connect` 恢复连接）。每次修改并编通 Android 端后，**必须自动**逐台 `install -r` 覆盖安装并拉起 `dev.coval.app/.MainActivity`，无需用户二次提醒。
5. **Windows 改动强制发回原目录并自动打开**：每次修改并编通 Windows 端后，**必须自动**停止旧 `Coval.App` 进程、发布回默认目录 `apps/windows/Coval.App/bin/x64/Release/net10.0-windows10.0.22621.0/win-x64/publish/Coval.App.exe`、跑通 `--ci-smoke-test`，并**使用 `IsDaemon: true` 配合 `Start-Process -FilePath "<exe>" -WorkingDirectory "<dir>" -Wait` 自动拉起新版桌面窗口**（WinExe 在普通命令退出时会被 Job Object 清理），且二次核验进程与主窗口存活。
6. **连续性维护**：每次推进阶段状态、契约或关键工程决策后，及时同步更新根目录 [PROJECT_STATUS.md](PROJECT_STATUS.md)，严禁擅自添加开源 `LICENSE` 或提交敏感凭证。
