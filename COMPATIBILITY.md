# 兼容性与发布验证

V2.2 目标：Intel x86_64 从 macOS 10.15 起，Apple silicon arm64 从 macOS 11 起，交付 Universal 2 应用。目标不等于已经交付或经过验证。查看 `build.sh` 的架构参数、deployment target、源码及链接框架，并用 `lipo -info`、`otool` 和实际启动检查产物；Info.plist 最低系统版本不能代替各架构测试。系统 API 和设置入口应按版本检查，缺少能力时禁用并解释。

至少在 Intel Catalina、Apple silicon Big Sur 和较新系统上测试安装、界面、扫描、取消、受限权限、废纸篓和恢复，以及休眠、卷拔出与多用户场景。验证中文路径、APFS 容量、iCloud 状态与外接卷；未覆盖的组合记录为未验证。CI、交叉编译和单元测试不能代替真实系统行为。正式分发另需签名、公证及升级验证；未签名本地构建不是正式发布包。

## 在 Mac 上打包

先执行 `bash build.sh` 和 `bash test.sh`。默认 `bash package.sh` 生成本地临时签名版本。脚本从同一份 Universal 2 程序提取两种架构，解压核对三个 ZIP 中的签名、可执行位和二进制内容，验证 DMG 并生成 SHA-256 清单。DMG 提供「应用程序」快捷方式。

只有显式选择 `--release` 才会向 Apple 提交三个应用压缩包和一个磁盘映像。需要已安装的 Developer ID Application 证书及事先保存在钥匙串中的 notarytool 配置。将下列示例名换成实际标识，勿把密码写入仓库。

```bash
SYSCLEAN_SIGN_IDENTITY='Developer ID Application: Example (TEAMID)' \
SYSCLEAN_NOTARY_PROFILE='sysclean-release' bash package.sh --release
```

发布模式启用强化运行时和时间戳，等待公证，附加并验证票据，使用 Gatekeeper 评估后生成校验清单。签名或公证失败时不替换已有发布包。成功产物位于 build 目录，原始构建目录内的 .app 仍使用本地签名。

打包后执行 `bash Scripts/verify-package.sh` 复验全部 ZIP 的签名、架构、deployment target、校验和，以及从解压的本机切片运行 CLI 自测；DMG 仅读挂载核对应用与快捷方式，随后卸载映像。开发包 ad-hoc 签名不等于 Developer ID 签名、公证或 Gatekeeper 发布验收。

## 环境限制与预期行为

- **非标准家目录**（用户家目录不在 `/Users/<用户名>` 下的路径）：依赖 `SCCurrentHome()` 的核心存储、保护配置、历史日志、扫描与检查会保守拒绝（fail-closed），不会猜测或越权访问自定义路径。
- **外置启动盘 / 非内置卷**（`NSURLVolumeIsInternalKey` 为否）：默认核心存储、应用检查及默认范围扫描会受限或无法通过内置卷校验。并非所有只读或自选能力必然完全不可用，但核心保护和默认清理入口会受阻。
