# 架构

代码以 Objective-C、AppKit 与 Foundation 为主。主窗口和 CLI 调用扫描、检查和执行服务；路径策略与保护存储构成共同边界，持久化使用用户偏好、文件及恢复数据库。源码中存在的模块不自动代表已编入发布构建或已通过运行测试。

```mermaid
flowchart LR
 UI[AppKit 界面 / CLI] --> Scan[只读遍历与分析]
 UI --> Inspect[应用 / Apple / 系统检查]
 Scan --> Policy[路径与保护策略]
 Inspect --> Policy
 UI --> Plan[预览与操作计划]
 Plan --> Policy
 Plan --> Execute[废纸篓 / 迁移 / 恢复]
 Execute --> Store[保护 / 历史 / 恢复索引]
```

`Sources/FileSystem` 提供独立受限遍历实现；`Analysis` 包含扫描、索引、快照、开发工具和专项分析；`Inspection` 负责应用、系统及 Apple 信息；`Safety` 负责路径判断；`Execution` 包含计划、废纸篓、永久删除及迁移；`Storage` 保存设置、规则、历史与恢复元数据；`UI` 和 `App` 提供界面与 CLI。各操作仍需自身执行前重验，不能仅依赖界面过滤。错误、取消与不完整扫描需传递给界面，避免把缺失数据当作零。

## 生产主路径与独立已测模块边界

- **生产扫描 / 清理 / 废纸篓 / 迁移边界**：当前主路径由 `SCScanEngine`、`SCMetadataAnalyzer`、`SCStorage`、`SCTrashPlan`、`SCTrashDelete`、`SCTrashManager`、`SCMigration` 与 `SCMigrationCopy` 构成。
- **保留的独立已测基础模块**：`SCPathPolicy`、`SCReadOnlyWalker`，以及 `SCCore` 中的 `SCScanItem`、`SCScanProgress`、`SCScanResult` 强类型模型目前保留于仓库与测试套件中，作为安全边界参考及后续收敛基础，尚未直接接入生产扫描主路径。

操作跨越文件系统和系统 API，预览不是锁；路径、权限、挂载和运行状态可能变化。数据库记录只是恢复线索，不是文件备份。实际链接的源码及框架以 `build.sh` 为准，测试入口为 `test.sh`。
