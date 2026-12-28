# 实现与验证记录

本次以 Windows `f32b8a0` 与 Mac `e4ef0f7` 为对照，按相同维护需求实现 macOS 对应能力，排除 WSL 及 Windows 专属机制。功能状态与限制见 [PARITY_MATRIX.md](PARITY_MATRIX.md)。

- `bash build.sh`：Intel x86_64、macOS 10.15 deployment target、系统接口和双语资源；应用和截图入口共享生产模块与框架配置。
- `bash test.sh`：本地化、核心、路径策略、文件遍历、清理、内容验证、系统检查、空间统计、容量数学、快照、迁移预检和隔离复制校验、普通用户应用/登录项判断、系统诊断、历史导出与配置备份、自定义规则的合成测试。
- `python3 Scripts/check-localizations.py`：核对全部模块资源键、引用和占位符。
- `bash Scripts/render-screenshots.sh`：原生 AppKit 中英双语合成数据截图，验证可见布局和导航，不扫描真实用户数据。
- 变更中的真实系统废纸篓分支须以用户交互确认和当前验证为前提；默认合成测试不会调用生产废纸篓；隔离托管 runner 的独立 native acceptance 仅移入一个该测试新建的合成文件，不证明生产执行器已实测，不能把源路径身份复核理解为原子条件移动保证。
- 原生编译、合成测试及截图以 GitHub Actions 实际结果为准。Catalina 真机、真实个人文件移动及签名公证均不能仅凭 CI 推定已通过。
- 额外 CI 验收：10 万合成文件的断网元数据 CLI 扫描（实际耗时/内存由日志报告），以及中英 900×560 深色窗口。
