# SysClean Mac

SysClean Mac 是原生 macOS 磁盘维护工具。它可以分析空间占用、查找重复文件、清理缓存，并从废纸篓恢复文件。扫描数据留在本机，无需额外账户或第三方运行时，也无需管理员权限。

**普通清理只将选中的项目移入废纸篓。** 永久删除需要单独核对清单并再次确认，完成后无法撤销。重要文件请先备份。

[下载预发布版本](https://github.com/ylkangpeter/sys-clean-mac/releases) · [查看构建和测试结果](https://github.com/ylkangpeter/sys-clean-mac/actions/workflows/macos.yml)

预发布包采用临时签名，尚未完成 Developer ID 签名和 Apple 公证。请保留系统安全设置。

## 构建与启动

在安装了 Xcode 或 Apple Command Line Tools 的 Mac 上，以普通用户身份从仓库根目录运行以下命令。

```bash
bash build.sh
open build/SysCleanMac.app
```

应用图标沿用 Windows 版 SysClean 的原图。替换 `Resources/AppIcon.png` 后重新构建，即可生成包含标准和 Retina 尺寸的 `AppIcon.icns`。

Universal 2 的部署目标为 Intel macOS 10.15+ 和 Apple Silicon macOS 11+。最低版本仍需真机验收。非标准家目录和外置启动盘可能限制扫描和清理，详见[兼容性与打包](docs/COMPATIBILITY.md)。

## 第一次使用

1. 打开「系统清理」，扫描默认范围或选择一个本地目录。
2. 核对路径和文件用途，勾选需要处理的项目，点击「预览并清理…」。
3. 确认清单后选择「移入废纸篓」。需要找回文件时，打开「废纸篓管理」。

如果提示有操作尚未核实，请从应用菜单进入「磁盘分析与诊断…」的历史页面，先检查原路径、目标位置和废纸篓，再确认记录。确认不会重试操作。

## 文档

| 想做什么 | 查看 |
| --- | --- |
| 分析空间、设置保护、管理应用和开发缓存 | [使用与安全指南](docs/GUIDE.md) |
| 恢复文件、处理未完成记录、永久删除 | [废纸篓与恢复](docs/TRASH.md) |
| 创建验证副本、迁移目录、回滚或回收备份 | [文件迁移](docs/MIGRATION.md) |
| 使用命令行、JSON、快捷指令和定时扫描 | [命令行参考](docs/CLI.md) |
| 了解代码结构、索引和本地数据 | [架构与存储](docs/ARCHITECTURE.md) |
| 运行测试、查看 CI 和待验收项目 | [测试与验收](docs/TESTING.md) |
| 打包、签名、公证和检查兼容性 | [兼容性与打包](docs/COMPATIBILITY.md) |
