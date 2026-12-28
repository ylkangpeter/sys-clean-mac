# SysClean Windows → macOS 功能对照及验收矩阵

基线：Windows `f32b8a0`，Mac `e4ef0f7`。以下按实现代码而非功能名称核对，先列本轮实际增量，随后保留详细基线与差距。源码存在、README 声明、测试源码存在、编译成功和实机通过为不同证据。本项目不需要实现 WSL。其余功能以解决同一用户问题为目标，而非移植 Windows 专用机制、降低权限边界或照搬危险清理行为。

## 2026-12-28 恢复、精细分析及验收补齐（d094135 为基线）

本次增量以相应提交的真实 CI 为准。以下记录最新状态；旧矩阵作为差距历史保留。

| 功能 | 当前实现 | 平台差异或验收边界 |
|---|---|---|
| 磁盘概览及空间详情 | 所有本地挂载卷逐卷容量与可用空间、容量图；同扫描的分支文件类型/数量/占用和前100大文件；有界深层完整子级聚合快照，兼容旧 schema1，匹配范围/身份/覆盖后比较。 | APFS 共享空间不相加；显示/快照记录上限单独标注，缺失不作为零。 |
| 迁移恢复 | 目标目录私有 pending/完成凭据；退出后重新选择同一源和目标、明确读取授权、重新核验身份及逐文件 SHA-256 后恢复隔离权。npm 正确 _cacache 布局，npm/pip 单次配置覆盖建议。 | 不自动重放、不改写既有配置或删除原始文件、不执行外部工具；用户可独立检查、使用生成副本。 |
| 普通应用与登录项 | 固定安装收据的可信 ID/版本观察；普通用户登录项移除与恢复有本地记录、再次确认及匹配应用和当前政策、状态；应用正常 Trash 增加持久化操作前/后记录。 | 不恢复隐蔽、自保护或企业管理启动项，不启停任意服务、不启动应用、不调用未知卸载器。 |
| 操作恢复 | 文件或普通应用实际移动前 fsync pending，持有独占日志锁，后记已观察结果；中断/不确定提示，未审核阻止新清理，90 天历史保留不删除未核实事件。 | 审核不推断成功、不自动恢复或重试；坏历史不自动清空；系统 API 不是原子 inode 条件移动。 |
| 诊断 | 显式局部快捷方式/符号链接诊断、有限文件占用进程数、系统扩展和 launchd 覆盖项摘要。 | Finder 替身不跟随目标，未知标明；不显示敏感命令或 PID，不杀进程或修改系统/管理。 |
| 验收 | 默认合成单元/CLI 测试；专门的托管 Intel runner 真实 NSFileManager Trash API 测试（仅新建孤立合成文件）和断网 10 万文件性能测试，原生深色小窗口截图。 | 不等于真实个人文件/生产清理路径或 Catalina 真机验证；以实际运行结果为准。 |

## 2026-12-27 后续功能补齐（以上一版 5dacf206 为基线）

以下为本次源码增量；以本提交对应 Actions 实际结果为验收依据。下方旧矩阵保留作历史差距记录，不作为当前功能状态。

| 模块 | 用户入口与实际能力 | 仍与 Windows 不同 |
|---|---|---|
| 深层空间分析 | 同次元数据扫描生成有界目录树，矩形图可下钻、上级和面包屑导航；完整同一范围快照支持自动上一份、近 7/30 日基线与趋势。 | 有明确显示的树/行显示上限；比较不可跨覆盖或身份不明范围。 |
| CLI | 显式范围只读扫描、快照/差分、重复候选、系统/应用/自启检查、清理演练、JSON 及稳定退出码；见 CLI.md。 | 不支持静默清理/自动删除，未提供 WSL/Windows 特有命令。 |
| 应用与启动 | 应用页固定系统/用户 App、安装收据 ID、Homebrew/Cask 版本目录、已知 CLI 入口；普通自有用户应用原生 Trash，经独立确认和严格管理/运行/文件身份检查。启动项页对当前普通用户 Catalina 登录项采用系统接口确认移除并复查。 | 系统/共享/受管/运行状态不明不执行，官方卸载、包管理器配置与登录项恢复仍走原生/厂商指引。无任意 launchd 服务开关。 |
| 开发/应用缓存 | 清理页扩展已登记缓存布局；开发页独立盘点和旧缓存扫描，可选择后通过同一 Trash 审核执行路径。缓存至少 30 天，文件形态、所有权、保护与进程观察复查。 | 不清理项目、会话、浏览账户、模型、完整依赖树或系统更新缓存；可能需要重新下载，无法证明所有辅助进程已关闭。 |
| 迁移 | 现有预检及正常工具配置指导旁增加明确同意的复制校验面板，空目标内独占生成私有目录，逐文件 SHA-256、普通权限及修改时间检查。失败/取消保留原件与生成物；同次会话可经再次确认隔离仍未变化的生成目录。 | 不自动切换应用配置、不自动清理原件、不支持某些链接、ACL/扩展属性和业务数据；会话结束后只能手工恢复。 |
| 通用 | 保护加入快捷键、会话忽略、可选 90 天保留、本机 JSON 备份/合并恢复；普通保护与系统保护分离。 | 不覆盖已有规则，拒绝同名不同定义；默认不开启自动保留。 |
| 系统诊断 | SIP、Gatekeeper、FileVault 和 Time Machine 启动卷本地快照数量的独立只读报告；无法识别或访问则未知。 | Time Machine 快照数量不等于可回收容量，无自动快照或系统保护修改。 |
| 平台边界 | WSL 无需实现；采用 macOS 原生权限及正常可用接口，默认普通元数据扫描不读取内容，系统与普通个人目录可选择扫描。 | 不模拟注册表/MSI/DISM、绕过企业管理、关闭系统安全或永久删除。 |

## 本轮对齐结果（源代码核对；Mac 原生 CI / Catalina 实机验收待定）

| 对应功能 | 本轮实际实现与用户入口 | 状态／未达到 Windows 的部分 |
|---|---|---|
| 挂载卷容量及已扫描空间 | `SCVolumeUsage.m:SCMountedLocalVolumeUsage/SCVolumeUsageFromBlocks`、`SCVolumeUsageView`，以本地挂载文件系统块计数显示总量、已用、可用和不可用空闲；选卷变化只更新容量图，不自动扫描或授予权限。`SCMetadataAnalyzer.m:SCMetadataCoarseCategory`、`SCObservedUsageView` 另显示扫描所得逻辑字节分类。 | **已实现，原生 CI 待验证**。容量与扫描逻辑/分配大小不混算；APFS 共享容器、快照和 Data 分卷不得相加当作物理盘容量；权限不足显示部分结果。 |
| 广域空间、大小、元数据重复候选 | `SCMetadataAnalyze/SCMetadataAnalyzeFiles`、控制器目录/启动卷选择、结果过滤和表格。单次一个已明确选择的本地卷；普通扫描只读元数据。 | **已实现，原生 CI 待验证**。名称与大小等嫌疑不代表内容相等；同 inode 去重，受保护范围可元数据分析。 |
| 本地空间快照、矩形图和增减 | `SCVolumeSnapshots.m:SCVolumeSnapshotFromReport/SCSaveVolumeSnapshot/SCLoadVolumeSnapshots/SCVolumeTreemap/SCCompareVolumeSnapshots`、控制器保存/选择历史基线。明确同意后才保存范围和一级名称，已完成且同根/卷才能比较；增长标记采用 1 GiB 或 256 MiB 且 50% 阈值。 | **已实现有限层级，原生 CI 待验证**。不是 Windows 的全树快照：一级聚合、有限矩形图、手选基线；尚无完整下钻、独立 7/30 日自动基线和长期趋势图，或所有后代热点归因。省略/部分的结果不能视为完整。 |
| 精确重复校验及保留副本 | `SCMetadataAnalyzeVerifiedDuplicates` 仅经显式读取确认进入；`SCMetaDigest/SCMetaContentEqual` SHA-256 + 字节相等，8 GiB/文件、64 GiB/扫描的预算限制；`SCMetadataRowsAreVerifiedGroup/SCMetadataVerifyPair` 及 `SCTrashPlan` 对未选中的同组异 inode 保留副本再验证。 | **已实现，原生 CI 和安全复核待验证**。每次仅适用用户自有普通个人文件、受保护/系统/应用包/云占位等拒绝；默认只疑似候选不读内容、不给清理选项。并非任意全盘文件的内容索引。 |
| 固定缓存/旧日志、普通大文件手动回收 | `SCScanEngine.m:FixedTrashCandidate/SCScanRowCanTrash`、`SCMetadataRowCanReview`、`SCTrashPlan.m:SCNativeTrash`，真实 `NSFileManager trashItemAtURL` 生产路径，需选择、完整复核、单次计划及确认；确认目标身份和移动结果，失败/不确定停止。 | **已实现生产执行路径，安全和实机验证待定**。限定已登记用户缓存/历史日志和用户自有普通文件，非系统清理；不自动勾选，不永久删除或清空 Trash，不以 movedBytes 计真正腾出的空间。原生 pathname API 存在同 UID 最后检查至移动的竞态，并非原子按 inode 回收。没有 Windows 深层系统垃圾、全部浏览器缓存、完整开发缓存清理规则。 |
| 自定义清理规则、导入/导出规则配置 | `SCCustomRules.m:SCNormalizeCustomRule/SCCustomRulesImportJSON/SCCustomRulesExportJSON/SCPreviewCustomRule`，AppKit 自定义规则页增删改、显式重新选 root、独立预览、正常 Trash 计划；年龄、大小、basename glob 包含/排除、扩展名、递归、启用。 | **已实现，原生 CI 和执行安全复核待验证**。规则存本机、导入严格版本/字段/重复键检查，拒绝宽泛无筛选个人库根和应用/库包；无默认或后台执行。JSON 配置导入导出不是 Windows 注册表备份。 |
| 白名单和保护 | `SCStorage.m:SCValidProtection/SCProtectionMatchesExtension` 支持原路径、bundle:/rule: 加 `ext:pdf` 等小写 ASCII 单一扩展名，按最后文件名不区分大小写；扫描、回收和检查有独立实时策略边界。 | **已实现，原生 CI 待验证**。扩展保护只缩小可清理/读取范围，不能限制明确授权的磁盘元数据统计或拓展删除权限。持久化规则/保护不应改变已有计划；无 Windows 全套右键快捷保护/临时忽略体验。 |
| 应用库存及多版本 | `SCInspection.m:SCIApps/SCIApplications/SCIGroupAppVersions` 扫描 /Applications、~/Applications、Utilities 及 /System/Applications 的固定范围，bundle ID、架构、版本、逻辑大小、运行实例、最新/旧版/并列或未知；`SCInspectionRowCanGuideUninstall` 及 Finder／原生设置指导。 | **已实现有限盘点和指导，非自动卸载**。无真正 pkg 收据、Homebrew/Cask/npm/CLI 全渠道多版本卸载事务；不杀进程、不运行未知卸载脚本或强删系统/共享应用。残留证据仍只读，不能当成可清理。 |
| 自启与服务排查 | `SCIStartup/SCIReadLaunchJobs/SCIScheduleSummary/SCILoginItems`，当前用户、/Library 和 /System/Library 的 LaunchAgents、LaunchDaemons 配置、调度属性，Catalina 登录项兼容读取及正常系统设置指导。 | **已实现只读诊断，原生 CI 待验证**。配置不证明实时 launchd 状态；参数不披露，未知明确显示。没有任意服务启停、自动编辑启动项/cron 或权限自保护解除。 |
| 系统、安全、受管状态 | `SCIAppendSecurity` 的 PATH 重复/失效/未知计数、系统代理概要、本机 admin 组、浏览器强制偏好键、证书信任条目数；`SCInspectManagement` 的 MDM/profile、已知 launchd remote-service overrides、TCP 监听/连接计数、应用防火墙状态。固定本机只读工具/公开框架，有限输出及失败处理。 | **已实现有限只读证据，原生 CI 待验证**。不能证明管理来源、远控活跃、实际浏览器限制或恶意属性；SIP/TCC 实际状态仍未知/指导。不读取凭据/私钥、不列敏感远端地址、不绕过管理/停用安全功能；屏幕/热键/进程注入检查等 Windows 专项不能逐机制复刻。 |
| 开发环境 | `SCDeveloperInventory.m` 固定用户开发目录元数据汇总：npm、pip、Yarn、Gradle、Cargo、Go、Homebrew、Xcode、模拟器、编辑器、Codex/Claude/Gemini、Ollama 等。UI 独立开发页和手动指导。 | **已实现只读盘点，原生 CI 待验证**。未完成相当于 Windows 精确开发缓存/旧日志清理的独立执行模块；不读取会话/凭据/模型内容，不执行检测到的命令。 |
| 空间迁移 | `SCMigrationPlan.m` 明确选择已有源目录/目标目录，以元数据验证同/异卷、目标为空、容量及覆盖限制，`chooseMigrationSource/chooseMigrationDestination/showMigrationGuide` 提供检查结果及手动操作指导。 | **仅预检/指导，不是完整迁移**。不实现实际复制、哈希验证、npm/pip/下载目录配置切换、事务恢复、清理原始文件或回滚。明确保留原件。 |
| 历史筛选、CSV 及保留策略 | `SCStorage.m:SCFilterHistory/SCHistoryCSVData/SCExportHistoryCSV/SCClearHistory/SCPruneHistory90Days`，原生 UI 日期/关键字筛选、经确认的新本地 CSV、默认不含路径、CSV 公式转义、确认清空和手动保留最近 90 天。 | **已实现，原生 CI 待验证**。普通扫描仍仅记录摘要，未知旧日期不强制删除；清空仅 app 历史，不删快照/配置备份。无自动 90 天后台清理和 Windows .reg 备份恢复。 |
| CLI/自动化、Windows 特有工具 | Mac 生产入口仍以 AppKit 为主；Windows 原生 Registry/MSI/MSIX/COM/SCM/DACL/IFEO/WMI/DISM/WinSxS/休眠文件清理不是 macOS 功能。 | **CLI 未实现；平台差异**。不应模拟厂商自保护解除、企业管理绕过或危险系统删除。外部命令入口尚未与 Windows 的 JSON CLI 对齐；WSL 按需求不实现。 |

新增或扩展验收入口：`Tests/SCVolumeMathTests.c`、`SCVolumeUsageTests.m`、`SCVolumeSnapshotsTests.m`、`SCCustomRulesTests.m`、`SCMigrationPlanTests.m`、`SCDeveloperInventoryTests.m`、`SCStorageTests.m` 及扩展的 `SCMetadataAnalyzerTests`、`SCTrashPlanTests`、`SCInspectionTests`、`SCManagementInspectorTests`、`SCUIScreenshot`。以本轮最终 GitHub Actions 的真实记录确认编译与合成夹具；上述代码审查不宣称 Catalina 已实机运行。真实文件回收不得在用户数据上试验。

状态：**有** = 基线已有实际代码路径；**部分** = 有入口但实际覆盖、能力或输出不完整；**缺** = 基线未实现；**平台差异** = 不应模拟的 Windows 专有机制，须提供有意义的 Mac 对应检查、向导或明确不适用。

## 1. 空间、重复文件、保护与清理

| Windows 功能及实现证据 | Mac 基线证据与状态 | 对齐目标和验收 |
|---|---|---|
| 本地固定磁盘/目录空间分析、独立元数据扫描：`space_diff.cpp:CaptureSpaceSnapshot`、`dup_finder.cpp` | **有/部分**。`SCMetadataAnalyzer.m:SCMetadataRun/SCWalk`，`SCMainWindowController.m:chooseScope/chooseStartupVolume/startScan`；本地单卷、显式选目录，隐藏目录可见，跨卷或权限异常报告。逻辑/分配字节 distinct regular files，不代表物理空间。Catalina 的 / 与 Data 分卷覆盖不能相加当作完整物理磁盘。 | 保留用户授权范围、普通权限和系统保护；支持系统及个人目录的只读分析。测试合成目录、中文名、硬链接、符号链接、取消、边界及不完整结果。 |
| 空间快照、同位置差分/增长异常、基线选择：`space_diff.cpp:SaveSpaceSnapshot/LoadSpaceSnapshot/DiffSpaceSnapshots`，`visual.cpp:AnalyzeGrowth/SelectBaselineSnapshot/BuildTrendFromMetadata` | **缺**。现有历史仅摘要，`SCStorage.m:SCAppendHistory/SCReadHistory`，`SCMainWindowController.m:startScan` 不存目录树。 | 明确选择保存本地快照（目录名有隐私）；版本化格式、同卷或同可信范围比对、取消/覆盖差异标识。最近两份、7/30 日、自选基线，较完整对照仅在同 scope/覆盖证据可比较时。验证增删改与溢出、异常文件、不同范围、部分结果。 |
| 可下钻矩形图、面包屑、类型占用、大文件排行：`visual.cpp:BuildTreemapLayout/ComputeSubtreeFileStats`、`visual_page.cpp` | **部分**。`SCMetadataAnalyzer.m:SCComposeRows` 和 AppKit 表格展示目录统计、大文件；无 treemap、交互下钻或类型聚合历史视图。 | 原生 AppKit 图、按逻辑/分配字节清楚标注；目录下钻/返回、类型图及排行。不可把结果省略项当作零。合成布局面积/非重叠测试及真实窗口截图。 |
| 大文件、元数据同大小嫌疑组：`dup_finder.hpp`、`dup_finder.cpp` | **有**。`SCMetadataAnalyzer.m:SCMetadataFileCandidate/SCComposeRows`；默认无内容读取，疑似重复只是大小相同。 | 两模式分离、受保护个人文件仍可只读元数据分析；不把同大小误判内容相同；同 inode 硬链接去重；候选不进入清理。 |
| 显式内容校验、保护、确认后选中回收：`dup_finder.cpp`、`win_utils.cpp:RecycleDuplicateSelections` | **缺**。旧 `SCScanEngine.m:Digest/EqualFiles/Duplicates` 只在 `SC_SCAN_TESTING` 编译，不存在生产入口。 | 默认不变；每次明确同意读内容；通过保护、同设备、逐组件 nofollow 和身份复核，常规文件首尾/全量 SHA-256 或逐字节校验；不得读取受保护或云占位、无覆盖的内容。已验证仍不等于清理授权；各组选中默认空、保留一个真实不同 inode 的有效副本。测试同大小异内容、相同内容、被换名/修改、受保护、硬链接、权限错误、取消。 |
| 清理保护列表、按文件/目录/扩展名，执行时重查，右键临时忽略/长期保护：`policy.cpp:ProtectionPolicy`、`main_window.cpp` | **部分**。`SCStorage.m:SCValidProtection/SCSaveProtections/SCLoadProtections` 支持绝对/~/路径、bundle:/rule: token；`SCScanEngine.m:ProtectionSnapshotMatches/ProtectedRule/OpenObserved` 和 `SCPathPolicy`；未见通用扩展名或上下文临时忽略。 | 安全归一、父路径和后代相交拒绝；真实当前策略变化使预览失效，添加保护不扩大扫描或授权。扩展名只减少清理候选。对坏策略、别名、大小写、Unicode、保护交叉、重新扫描进行验证。 |
| 自定义清理规则（年龄、大小、匹配/排除、递归、独立预览）：`policy.cpp:ValidateRule` 与同文件扫描执行 | **缺**。`SCScanEngine.m:SCReviewedRules` 固定七项；外部配置不能注册路径；`SCPathPolicyRootConfiguration` 仅词法辅助不是授权。 | 独立用户明确选根、用户所有受限缓存/log 范围，参数严格校验、确认后逐文件预览，禁止系统/应用/个人文档库、宽泛根、路径逃逸及符号链接。通用规则不自动运行；未安全执行能力时明确扫描预览。 |
| 系统临时、图标/GPU/缩略图缓存：`scanners_system.cpp:ScanSystemTemp` | **部分**。`SCReviewedRules` 仅 Helpd、AppStore、SoftwareUpdate、Xcode、FontRegistry 缓存和 DiagnosticReports/Xcode 日志；`Collect` 只产生所登记根直接普通文件，年龄 7/14 日，运行 app 拒绝。 | Mac 对应当前用户临时缓存、沙盒/应用可重建缓存、旧诊断日志；不通配删除 /tmp、/private/var/folders、系统缓存或整个 Library。按 app 明确子目录、年龄和活跃/锁定状态标识。 |
| Win 深层空间（更新/传递优化、孤立 MSI、Windows.old、WinSxS、休眠）：`scanners_system.cpp:ScanWindowsDeep` | **平台差异/部分**。Mac 仅 SoftwareUpdate 用户缓存和诊断日志，`SCISystem` 容量，无系统清理。 | 本地 APFS/Time Machine 快照、软件更新安装包和旧 macOS 安装器、系统数据等只读解释/容量（若可可靠观察）；Catalina 系统卷/SIP/, private/var/vm、sleepimage、更新和 APFS 快照不自行删除，不模拟 DISM、MSI 或 powercfg。macOS 原生存储设置/Time Machine 引导。 |
| 应用浏览器纯缓存、软件和开发缓存：`scanners_apps_dev.cpp:ScanAppCaches/ScanDevCaches` | **缺/部分**。七项规则没有 Chromium/Firefox/VS Code/CLI/包管理缓存；Xcode 范围有限。 | 独立明确缓存子目录清单；不触碰 cookies、登录态、历史、聊天、凭据、扩展、模型/工程；依赖和构建输出只能统计。合成夹具验证允许子路径/拒绝正文和活动软件。 |
| 安装残留、孤立配置：`scanners_orphans.cpp:ScanInstallLeftovers` | **部分**。`SCInspection.m:SCIResidualCandidates` 仅 Xcode cache/log 无对应已观察安装时列为疑似，库存不完整有提示。 | 通过可信 bundle ID、已知缓存规则、安装收据/已观察安装来源形成疑似，不以无 inventory 或 30 天未改动推出可删除。保留 Application Support、Preferences、Containers 和用户文档，**只读**残留报告。 |
| 失效快捷方式：`scanners_shortcuts.cpp:ScanBrokenShortcuts` | **缺**。Mac 启动项只读目标判断，不是独立别名审计。 | 本地符号链接的目标状态、Finder alias 仅在不自动挂载卷/打开目标的前提下查看，网络/受限/离线目标为未知。避免递归跟随、自动解析外部 URL 或删除。 |
| 注册表残留与备份：`scanners_registry.cpp:ScanRegistryLeftovers/ExportRegistryBackup` | **平台差异**。无 Windows 注册表和 .reg 机制。 | Mac 对应偏好/配置与失效应用映射的只读证据；必要的独立配置编辑须有可靠识别、备份、回滚及显式确认，禁止无归属通配清理 plist/容器。 |
| 文件回收站、用户确认和执行前复核（含部分失败）：`engine.cpp`、`win_utils.cpp` | **缺/部分**。`SCTrashPlan.h`、`SCTrashPlan.m` 预览/条件复核有真实路径，生产不开启。`SCMainWindowController.m:updateControls/confirmPlan` trash 永远 disabled，movedBytes 固定 0。 | 用户明确选择、无默认勾选、完整预览、当前保护和精确身份复核；如真实废纸篓安全获验收，只使用正常系统废纸篓，不执行永久 unlink/递归删除、不清空废纸篓，不支持时定位 Finder 人工处理；取消/失败/不确定分别显示，回收字节不是已释放。合成适配器测试不等于真实移动。 |

## 2. 应用、启动、开发环境和迁移

| Windows 功能及实现证据 | Mac 基线证据与状态 | 对齐目标和验收 |
|---|---|---|
| 全渠道盘点、同产品多版本分组、最新/历史版：`app_uninstaller.cpp:ScanAllInstalledApps/DiscoverSiblingOrphanVersions/CollectNpmAndCodexCli/PlanBatchVersionsOnly` | **部分**。`SCInspection.m:SCIApps/SCIApplications` 仅 /Applications、~/Applications 的直接 .app；Info.plist、Mach-O 架构、最低版本、尺寸、系统观察的运行实例；同 bundle ID 多安装只提示，无排序旧版动作；不含收据、Homebrew、CLI。 | 增加系统 App、有限非递归子目录、pkg 收据、Homebrew/Cask、npm、已知 Codex/Claude/agy CLI 的**只读**归属/版本库存；不随意运行发现的程序，未知版本与并列最新安全保留。区分包、可执行和配置；合成多版本、Mach-O、同名异 bundle ID、缺版本、受保护 fixtures。 |
| 官方卸载、强制手工删除、残留、保留最新：`app_uninstaller.cpp:RunOfficialUninstall/PreflightForceUninstall/ForceManualUninstallApp/ScanPostUninstallResidue` | **缺**。目前 .app 行允许校验后的 Finder reveal，无卸载动作。 | 展示官方卸载/包管理文档或 Finder 安全定位；明确本人操作授权、系统/共享/管理/运行中的软件禁止强制操作。不得执行从包中发现的脚本、伪装卸载成功、强杀、重启删除或 sudo rm -rf。残留只读，旧版归属不明保留。 |
| Run/StartupApproved/计划任务/SCM 服务：`startup_mgr.cpp:ScanStartupItems/ScanScheduledTasks/ScanThirdPartyServices/SetStartupItemEnabled` | **部分**。`SCInspection.m:SCIStartup/SCIReadLaunchAgents/SCILoginItems` 当前用户 ~/Library/LaunchAgents 和 Catalina deprecated LSSharedFileList；只读配置，参数不显示；无 /Library、/System/Library LaunchAgents/Daemons、实际 launchd 状态、计划触发。 | macOS 原生 launchd 各作用域（系统默认 Apple 亦可标记、仅普通权限，状态未知不猜）；限定 login items，cron/周期配置谨慎只读（不展示秘密）。运行/启用及 plist 配置分开，Calendar/KeepAlive/Interval 等调度区分。受管/未知禁止 mutation；可提供系统原生登录项设置引导。 |
| 组件排障：右键菜单 DLL、失效 PATH、文件关联/防火墙：`startup_mgr.cpp:ScanRegistryDoctor/FixRegistryDoctorItems/ToggleContextMenuHandler/AnalyzePathString` | **缺/平台差异**。Mac 无对应注册表、COM handler。 | Finder 扩展/QuickLook/文件关联、PATH 本地路径/重复项、application firewall 的正常只读状态。禁止执行 shell profile 或修改系统关联、禁用防火墙、修改企业策略；修复指导须辨明用户/系统作用域。 |
| 文件占用进程、Restart Manager、安全结束；厂商服务 DACL：`startup_mgr.cpp:InspectServiceProtection/SetStartupItemEnabled` 与 Windows 锁诊断 | **部分/平台差异**。Mac AppKit 运行 app 快照并非文件使用证明，无 per-file 进程证据。 | 只读文件占用可使用受限本机 Darwin 公开接口或固定参数 `lsof`（取消、限制范围、拒绝敏感参数），无权限时未知。正常 Quit/Finder 引导；不能移除系统/厂商自保护、绕过 SIP/TCC/MDM、自动 kill。 |
| 开发工具专项：Codex/agy/Claude、IDE、包管理、旧日志、依赖/模型只读：`development.cpp:DevEnvironmentScanner::Scan/Clean`、`dev_page.cpp` | **缺/部分**。仅 Xcode 固定项和 App 架构；无工具分组及开发存储报告。 | Mac 的已知 CLI、编辑器、Homebrew、npm、pip、Cargo、Go、Xcode、容器/模型磁盘占用。区分可重建缓存、旧日志、项目/模型/会话及凭据，后者仅元数据报告。不得将 Windows/WSL 路径直接套用。 |
| 空间迁移：下载目录、npm/pip 缓存；预检/校验/切换/清理原址/回滚：`migration.cpp:DiscoverCandidates/BuildPlan/ExecuteMigration/ResumeVerification/CleanupOriginals/Rollback` | **缺**。Mac 无迁移入口、事务 journal 或安全复制校验。 | Mac 本地已授权目标卷和空目录的容量/归属/路径预检；支持迁移指导和已知工具合法配置路径。实际复制读取个人数据须另行显式同意、核验、保留原件、失败恢复；不迁移 home/应用/SIP/系统或未知配置，不使用通用软链绕过权限。只具备指导时不得标为完成迁移。 |

## 3. 安全与管理

| Windows 功能及实现证据 | Mac 基线证据与状态 | 对齐目标和验收 |
|---|---|---|
| AD/Entra/工作账号/MDM 观察和受管约束判断：`security_audit.cpp:DetectGovernanceStatus/RunSecurityAudit/RemediateSecurityFinding` | **部分**。`SCManagementInspector.m:SCMReadTool/SCMEnrollment/SCMProfiles/SCMPayload`，固定 `/usr/bin/profiles status -type enrollment` 和 `show -type configuration -output stdout-xml`，有界、无原始输出历史、只读。 | ADE/MDM/profile 分开观察；来源未知、工具错误、访问受限不推论未托管；不执行 profile remove、enroll、刷新、卸载或绕过限制。合成 plist/XML 和失败/取消解析测试。 |
| 浏览器“由贵组织管理”、系统策略、Defender 排除：`security_audit.cpp:AuditBrowserAndOsPolicies/ScanPolicyTree` | **部分**。管理 profile 负载中识别部分限制；无完整浏览器/安全状态检查。 | 检查公开可访问的受管理偏好/profile 来源，浏览器有效策略可引导浏览器自带页面。Mac Gatekeeper、SIP、FileVault、防火墙及 TCC 的观察与未知分开；不读取 TCC 数据库或私有保护数据，不尝试关闭。 |
| 键盘/热键、截图限制、进程 DLL 与剪贴板：`security_audit.cpp:AuditInjectedDlls/AuditGlobalHotkeysAndInput` | **缺/平台差异**。`SCISystem` 仅 SIP/TCC 未核实提示。 | Catalina 屏幕录制/辅助功能/输入监控权限的安全解释与系统设置入口；必要时检测当前进程权限，不请求屏幕录制/监听按键、不读剪贴板和注入其他进程。无公开可靠全局快捷键枚举时提示未知。 |
| 远控、外连、代理/PAC、Root CA、持久化、管理员：`security_audit.cpp:AuditRemoteTcpAndPersistence` | **缺/部分**。现有管理配置分析可能显示代理等配置证据，不等于系统生效；无全套独立检查。 | 公开本地 Remote Login/Screen Sharing/Remote Management 状态、只读网络连接与代理状态（不披露凭据、PAC 查询串、远端私有信息至日志）、钥匙串信任概要（不访问私钥）、launchd 持久化、账户组权限；未授权或输出无法解析标未知。仅描述证据，不能将连接/根证书直接标成恶意。 |
| IFEO/WMI/SCM/AD/注册表等专属对象 | **平台差异** | 不移植。Mac 对应 launchd、登录项、管理 profile、系统扩展的可观察证据，不提供解除企业管理机制。 |

## 4. 通用能力

| Windows 功能及实现证据 | Mac 基线证据与状态 | 对齐目标和验收 |
|---|---|---|
| 原生 UI、语言随系统/中英简体切换、搜索/选择、后台流式/取消：`main_window.cpp`、`ui/i18n.cpp` | **有/部分**。`SCMainWindowController.m`、`SCLocalization.m`，AppKit 表格搜索、选中、取消和持久化语言。语言切换清空临时结果，未见三态和完整多选组。 | 功能页中英文同步、稳定非翻译 ID 和参数占位符，系统对话框仍从系统语言；可取消、未知/部分状态清晰，数据路径不翻译。新功能需进入实际导航/API；不能只是文件中存在函数。 |
| 过滤、CSV、90 天保留、清空历史和备份：`history.cpp:OperationHistory::Filter/ExportCsv/PruneExpired/ClearHistory` | **部分**。Mac append/read 本地摘要，历史页搜索；未见 CSV、保留期、清空或导入回滚。 | 本地历史保留策略/筛选/导出/显式清空，独立隐私提示、CSV 转义与公式注入防护，拒绝外部任意路径覆盖；备份机制仅适用于确实存在且可安全验证的配置变更。普通扫描仍摘要默认。 |
| CLI 和 JSON：`src/main.cpp` --scan --snapshot --diff --duplicates --startup --security-audit --apps --self-test 等 | **缺**。`Sources/App/main.m:int main(void)` 只创建 NSApplication/运行窗口，构建脚本另有合成测试。 | 若目标为完整功能对齐，应支持显式 scope/read-only CLI 及稳定 JSON/退出码；不得把命令行变成默认全盘扫描或静默清理。WSL 命令不适用。 |

## 5. 安全验收与验证证据

- 不需要 WSL；其余不是逐条无条件复制。普通用户执行、保护默认开、系统/个人元数据分析与清理权限独立。Windows requireAdministrator 不是 Mac 应模仿的要求。
- 当前测试入口 `test.sh`：SCLocalizationTests、SCCoreTests、SCPathPolicyTests、SCReadOnlyWalkerTests、SCScanEngineTests、SCInspectionTests、SCMetadataAnalyzerTests、SCManagementInspectorTests、SCTrashPlanTests。测试源码存在不是通过证据。`.github/workflows/macos.yml` 在 macos-15-intel 上执行测试、构建和 UI 截图；macOS 10.15 SDK/部署目标兼容检查不等于 Catalina 真实设备验收。
- 每新增功能须有对应实现与可达 UI/CLI、资源与取消限制、合成夹具证据。权限错误、移动/读取/身份变化、符号链接、跨卷、策略损坏、失败与部分结果不得被当作成功。系统 API 能力未知时停止，而非降低保护。
- 不把真实用户目录、应用、登录凭据或管理员/网络配置作为测试样本。真实操作的安全性必须以明确、独立受控验证为准；模拟成功、路径复核或扫描快照不可成为删除授权。
- 上方本轮结果已依据当前源码更新；下方原始对照保留作为差异证据，不应用旧状态否定新功能。最终 CI 成绩以实际 Actions 记录补充，并保留平台限制、只读指导和未实现项。
