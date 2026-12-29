# 兼容性与发布验证

Universal 2 包含 Intel x86_64 和 Apple Silicon arm64 两个切片，最低部署目标分别为 macOS 10.15 和 11。构建参数见 [build.sh](../build.sh)，最低版本的实机验证见[验收清单](TESTING.md#仍需实机验收)。

## 在 Mac 上打包

先执行 `bash build.sh` 和 `bash test.sh`。默认 `bash package.sh` 生成本地临时签名版本。脚本从同一份 Universal 2 程序提取两种架构，解压核对三个 ZIP 中的签名、可执行位和二进制内容，验证 DMG 并生成 SHA-256 清单。DMG 提供「应用程序」快捷方式。

只有显式选择 `--release` 才会向 Apple 提交三个应用压缩包和一个磁盘映像。需要已安装的 Developer ID Application 证书及事先保存在钥匙串中的 notarytool 配置。将下列示例名换成实际标识，勿把密码写入仓库。

```bash
SYSCLEAN_SIGN_IDENTITY='Developer ID Application: Example (TEAMID)' \
SYSCLEAN_NOTARY_PROFILE='sysclean-release' bash package.sh --release
```

发布模式启用强化运行时和时间戳，等待公证，附加并验证票据，使用 Gatekeeper 评估后生成校验清单。签名或公证失败时不替换已有发布包。成功产物位于 build 目录，原始构建目录内的 .app 仍使用本地签名。

打包后执行 `bash Scripts/verify-package.sh` 复验全部 ZIP 的签名、架构、deployment target、校验和，以及从解压的本机切片运行 CLI 自测；DMG 仅读挂载核对应用与快捷方式，随后卸载映像。开发包 ad-hoc 签名不等于 Developer ID 签名、公证或 Gatekeeper 发布验收。

## 环境限制

- 家目录须位于 `/Users/<用户名>`。自定义家目录可能导致保护配置、历史记录和默认扫描不可用。
- 外置启动盘或家目录所在卷若未被系统识别为内置卷，核心存储和默认清理可能受阻。自选外接卷的只读分析和迁移另有独立检查。
