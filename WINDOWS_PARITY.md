# Windows 与 Mac 功能核对

本次按两个工作区的源码和用户操作入口核对，未在两个操作系统上做运行对比。Windows 源码路径相对同级的 `sys-clean` 仓库。Mac 源码链接指向本仓库。

## 本轮已对齐的操作

- 默认扫描递归查找缓存、临时文件及历史日志。第三方软件无需预先登记。自选目录可按文件勾选和确认，支持中文文件名。
- 大文件和重复文件可以手动选择移入废纸篓。重复组必须保留至少一个未选中的独立文件，移动前再次核对。普通用户保护允许查看和分析，禁止清理。
- 实际范围仍有差异。Mac 普通文件清理限可核验本地卷上当前用户拥有、身份可核验的普通文件，选定普通目录整体回收需要完整身份清单、后代统计和保护复核，未知或不合格项阻止目录操作；不以此删除系统核心、受保护或无法验证对象。默认识别关联应用的能力取决于可见的运行信息和目录名称。Windows 的普通回收也支持目录；Mac 依赖系统路径式废纸篓 API，不能消除同 UID 竞态。

对应实现见 [扫描与分类](Sources/Analysis/SCScanEngine.m)、[预览与移动](Sources/Execution/SCTrashPlan.m) 和 [界面](Sources/UI/SCMainWindowController.m)。

## 本轮补齐的功能与平台差异

| 功能 | Windows 版 | Mac 版现状 | Windows 源码入口 |
| --- | --- | --- | --- |
| 空间变化 | 保存目录快照，可选历史基线，定位异常增长，矩形图和下钻 | [目录快照](Sources/Analysis/SCSnapshots.m)、历史基线、大小变化和矩形图下钻，每个范围保留 30 份 | `src/ui/visual_page.cpp` |
| 自定义清理 | 保存目录、包含和排除模式、年龄、大小及递归范围，支持扩展名保护 | [可保存的规则](Sources/Storage/SCRules.m)，包含和排除、年龄、大小、递归范围及扩展名保护 | `src/ui/settings.cpp` |
| 应用管理 | 多版本归组、卸载、旧版本清理 | [应用包卸载和旧版回收](Sources/Inspection/SCManagement.m)，限定本用户拥有、退出且签名通过的非 Apple 应用。保留关联数据 | `src/ui/tab_uninstaller.cpp` |
| 启动项 | 多种启动渠道，支持启停 | 可启用或禁用符合条件的用户 LaunchAgent，登录项交给系统设置，无法确认全部运行状态 | `src/ui/tab_startup.cpp` |
| 历史 | 专项筛选、CSV 导出、清空和按时间保留 | 筛选、CSV、清空，新记录保留 90 天并受 2 MiB 容量限制 | `src/ui/history_page.cpp` |
| 空间迁移 | 下载目录和部分开发工具缓存的迁移、校验和回滚 | [下载目录、npm、pip 及自选文件和目录迁移](Sources/Execution/SCMigration.m)，逐文件校验、保留备份和回滚 | `src/ui/migration_page.cpp` |
| 开发工具 | 专项缓存与占用分析，部分工具有独立操作 | 专项识别十类工具的缓存或构建目录，可选择普通文件清理。不会调用包管理器 | `src/ui/dev_page.cpp` |
| 系统检查 | 检查多类安全设置、代理和驻留项 | 系统、容量、代理类型和用户驻留项概览，无法核实的状态标为未知 | `src/ui/tab_security.cpp` |
| 语言与自动化 | 中英文切换、命令行和 JSON 输出 | 中英文切换、[命令行扫描和按文件清理](Sources/App/SCCLI.m)、JSON。参数按 Mac 功能设计 | `src/ui/i18n.cpp`、`src/main.cpp` |

Mac 对应入口见 [应用及启动项检查](Sources/Inspection/SCInspection.m)、[历史和保护存储](Sources/Storage/SCStorage.m)、[应用入口](Sources/App/main.m)。

## 平台区别

Windows 注册表、DISM、MSI、MSIX、WSL、VHDX 压缩和 Windows 服务管理没有可直接复用的 macOS 对象。本轮仅核对源码和交叉构建产物，尚未在 macOS 上运行界面、系统服务或废纸篓操作。

## V2.2 范围补充

V2.2 设计将 Apple 生态、iCloud 本地副本、系统工具、外接卷检查和废纸篓恢复及双确认永久删除纳入 Mac 专项。相关源码能力和限制见 [功能矩阵](FEATURE_MATRIX.md)、[Mac 专项](MAC_FEATURES.md) 与 [废纸篓](TRASH.md)。这些条目不宣称 Windows 存在相同功能，也不代表已经进行跨系统运行对比。Universal 2 和各最低系统版本是发布验收目标，实际产物和实机验证需单独确认。
