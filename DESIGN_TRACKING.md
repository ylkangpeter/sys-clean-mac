# V2.2 验证入口

当前双架构构建与验证范围见 [TESTING.md](TESTING.md)，功能及限制见 [FEATURE_MATRIX.md](FEATURE_MATRIX.md)。下方记录为先前阶段的历史，包含早期 Intel 单架构构建信息。

> 历史版本记录。当前设计见 [V2.2](DESIGN.md)，功能状态见 [实现对照](FEATURE_MATRIX.md)。

# 实现与验证记录

当前源码基于原有 SCCore、SCPathPolicy、SCReadOnlyWalker，修正静态审查发现的编译、错误处理与合成测试问题，并集成独立原生界面、分析、检查、保护、历史和清理条件复核。

- 构建：`bash build.sh`，目标 Intel x86_64 / macOS 10.15，明确列出源码、系统框架、最低目标及 API 可用性警告。
- 测试：`bash test.sh`，Core / 路径策略 / Walker / 分析与重复 / 应用检查 / 存储 / 规则 / 快照 / 迁移 / 命令行 / 计划复核，使用合成数据，持久化真实文件不参与测试。
- 运行：`open build/SysCleanMac.app`。
- 安全：不将扫描结果当做删除授权。生产版仅在用户明确确认后逐项复核并移入系统废纸篓。测试版不调用系统废纸篓。
- 验收状态：以仓库实际 CI 结果、当地 Apple SDK 构建以及 Catalina 目标机测试为准；未进行 Catalina 实机测试时不作此保证。
- 原始网页草稿（含私人上下文、重复代码和历史 ZIP）从当前工作树移除，Git 历史不做重写。

## 本轮变更

- 本轮补齐的功能和仍有的平台差异见 [Windows 与 Mac 功能核对](WINDOWS_PARITY.md)。应用管理和启动项需用户确认，迁移保留备份和恢复入口。

- 在 Linux 使用 Clang/LLD 18 和 macOS 11.3 SDK 交叉编译并链接应用及十一个测试程序，逐一核对 Mach-O x86_64 和最低版本 10.15。仅应用含系统废纸篓调用。已验证压缩包结构，未在 Linux 执行 macOS 程序。

- 用户保护保留查看和内容比对，默认扫描按文件类型和年龄筛选，手动模式覆盖本地内置卷所选目录。新增保护文件同目录、启动项关联、比较失败、预览取消、历史超限和配置完整性检查。
- 生产清理取消了软件名登记限制，增加递归缓存、临时目录、Unicode 文件名和清理时重复组保留检查。实际系统移动、Finder 恢复和图形界面仍需在 macOS 上验证。
- 以下为早期只读版本的历史记录，描述当时的范围与限制。

## 2026-12-27 交叉构建验证

- 使用 Linux 上的 LLVM Clang/LLD 19.1.7 和 10.15 SDK 的公开归档（SHA-256 校验为 `2408d07df7f324d3beea818585a6d990ba99587c218a3969f924dfcc4de93b62`）进行独立语义检查和 Mach-O 交叉编译、链接；SDK 来自第三方镜像而非目标 Mac 上的 Apple 工具链。
- 9 个生产源文件、6 个测试源文件及测试条件编译分支语义检查均无错误。修正了 UI 字面量/泛型及 CoreServices 符号冲突后，程序和六个测试可执行文件成功交叉编译、链接。
- 读取 Mach-O 加载命令确认七个可执行文件均为 x86_64、最低系统 10.15.0，依赖均为 macOS 系统库。应用主程序大小 352680 字节（未签名、未公证；不是完整安装包大小）。
- Linux 无法执行 Mach-O；上述是交叉编译/链接成功，不等于测试已通过或 Catalina GUI 运行已验收。实际合成测试仍由 Intel macOS CI 或目标机执行，真实用户文件移动保持禁用。

## Walker 审查事项对账

| 原审查事项 | 实现位置与测试 |
|---|---|
| 编译、语义、接口 | `Sources/FileSystem/SCReadOnlyWalker.h/.m` 保持公开初始化及 walk 接口，与 `Sources/Core/SCCore.h/.m`、`Sources/Safety/SCPathPolicy.h/.m` 对账；修复错误调用，保留 POSIX errno 与明确拒绝原因；独立语义检查及 SDK 交叉编译链接验证。 |
| 精确登记目录、路由祖先 | `entry:frame:path:direct:skip:` 区分登记目录与仅用于访问登记子目录的祖先；`visit:path:skip:` 仅将完整登记路径认作直接文件目录，未登记分支不进入。同一夹具验证仅登记父目录、仅登记叶目录、父子均登记，以及相似前缀不匹配。 |
| 保护注册与快照信任 | Walker 的 evidence 是可信调用方的声明，不证明其身份；`SCScanEngine` 在应用边界从本机保护存储重新读取、校验当前名单及一致性，固定编译内置规则，并通过实际用户身份、逐级打开和目录绑定验证取得能力；名单缺失、非法、已变化或调用者提交不一致的名单时拒绝。测试使用仅编译到测试翻译单元内的夹具与保护源，而非启动参数、环境变量或生产配置注入。 |
| 目录句柄、身份和路径 | 从已验证能力复制私有描述符并开启独立目录流，逐级 `O_NOFOLLOW`、`AT_SYMLINK_NOFOLLOW`、设备/文件系统身份及元数据复验；同一 Walker 只允许一次扫描。测试包含借用句柄独立偏移、路由链接、硬链接、文件/目录替换、中止和注入错误。 |
| 明确覆盖不足 | 当前 Walker 仍是严格 ASCII 组件集合，非 ASCII、控制字符及不支持形式以原始字节十六进制和原因报告后跳过；未登记子目录亦报告并跳过。未增加任意递归或 Unicode 文件候选支持。 |
| 测试夹具 | 测试仅在系统提供的当前账号私有临时目录中创建独立随机夹具，显式校验新目录能力及绑定；不执行自动 unlink/rmdir，也无递归回退。日志保留夹具目录名，相对父目录为 `getconf DARWIN_USER_TEMP_DIR`。有需要仅在隔离测试账号或 VM、确认无其他同 UID 进程操作夹具时人工处理；不提供自动清理脚本。测试阶段写入、改名等只限该夹具；测试产物和原有用户内容严格区分。 |

剩余限制：POSIX 目录句柄及各次复查不能消除同 UID 竞争，多个文件的历史观察也不是原子快照；可信调用方的保护声明不是安全证明。生产应用的注册表与实际本机保护名单及系统所有者检查为必要条件，但不能抵抗同 UID 恶意修改进程或系统配置。进一步递归或 Unicode 支持涉及大小写/规范化、组件到原始文件名映射和路径保护匹配，必须重新设计、审查及测试，不属于现有覆盖。原生运行测试和真实移动安全验证必须与交叉编译结果分别记录。

补充上述 Walker 审查测试与注册防护后，再次成功交叉编译链接应用及全部 6 个测试；均通过 x86_64 与最低 10.15.0 的 Mach-O 检查。

---

以下为合入的磁盘分析分支记录，描述该分支合并前的状态。当前发布目标见 [兼容性](COMPATIBILITY.md)。

# 实现与验证记录

本次以 Windows `f32b8a0` 与 Mac `e4ef0f7` 为对照，按相同维护需求实现 macOS 对应能力，排除 WSL 及 Windows 专属机制。功能状态与限制见 [PARITY_MATRIX.md](PARITY_MATRIX.md)。

- `bash build.sh`：Intel x86_64、macOS 10.15 deployment target、系统接口和双语资源；应用和截图入口共享生产模块与框架配置。
- `bash test.sh`：本地化、核心、路径策略、文件遍历、清理、内容验证、系统检查、空间统计、容量数学、快照、迁移预检和隔离复制校验、普通用户应用/登录项判断、系统诊断、历史导出与配置备份、自定义规则的合成测试。
- `python3 Scripts/check-localizations.py`：核对全部模块资源键、引用和占位符。
- `bash Scripts/render-screenshots.sh`：原生 AppKit 中英双语合成数据截图，验证可见布局和导航，不扫描真实用户数据。
- 变更中的真实系统废纸篓分支须以用户交互确认和当前验证为前提；默认合成测试不会调用生产废纸篓；隔离托管 runner 的独立 native acceptance 仅移入一个该测试新建的合成文件，不证明生产执行器已实测，不能把源路径身份复核理解为原子条件移动保证。
- 原生编译、合成测试及截图以 GitHub Actions 实际结果为准。Catalina 真机、真实个人文件移动及签名公证均不能仅凭 CI 推定已通过。
- 额外 CI 验收：10 万合成文件的断网元数据 CLI 扫描（实际耗时/内存由日志报告），以及中英 900×560 深色窗口。

## 2026-12-28 合并版终局清单实施与验收

以包含本地双架构版本及磁盘分析版本的合并提交 `254ba32` 为基础，对照 Windows 主分支 `f32b8a0`。所有旧任务记录保留；以下按用户的 [终局 TODO](TODO.md) 逐项对账。代码覆盖、合成验证、实际系统验收是不同证据，不能用编译结果代替实际设备行为。

| TODO | 实现、核验入口 | 仍需独立确认的证据 |
| --- | --- | --- |
| 两窗口及旧格式兼容 | 同一语言通知与忙碌检查、同一保护及当前计划复核；空间、规则与迁移入口提示旧/新版的语义和记录隔离。SCWindowTests、SCVolumeSnapshotsTests、SCRulesTests、SCStorageTests、SCMigrationCopyTests 及实际 CLI 输入夹具。 | 旧二进制真实降级、既有私有历史和设置的迁移需在用户备份后验证，不将旧记录当新格式授权。 |
| 目录整体回收 | SCScanEngine 的目录清单及 SCTrashPlan 审核：后代数量、逻辑大小、身份、保护、挂载、读权限，最多 50,000 项、128 层；冲突拒绝并保留文件级选择。SCScanEngineTests、SCTrashPlanTests、SCNativeFolderTrashAcceptance。 | 系统路径式 Trash 调用不能消除同 UID 竞争；用户真实文件未移动。 |
| 受保护/只读展示与自选 | 授权范围元数据、保护只读标记、筛选/定位、独立选择文件和目录；默认扫描不等于清理授权。SCPathPolicy、SCScanEngine、SCMetadataAnalyzer、SCInspection；保护在真实操作前重新确认。 | 权限弹窗、多用户、受管理设备和不同卷的实际覆盖取决于系统。 |
| Docker / 模拟器 / VM | SCDeveloperResources：固定本地 Engine socket，镜像、容器、卷、网络占用与引用；运行/共享/未知保持只读；可核验闲置单项经双确认和重新检查，非强制且无级联；Sim/VM 本地元数据与 VirtualBox 声明依赖。SCDeveloperResourcesTests。 | 真实 Docker Engine/不同版本、并发客户端、模拟器及 VM 实际设备未测试；卷/不透明链使用厂商管理入口。 |
| Apple 专项 | SCApple：备份设备/日期，照片、媒体和附件元数据，iCloud 可见进度/错误/冲突及请求状态、APFS/Time Machine 来源/未知；SCAppleTests。 | 未登录、实际云传输/冲突和账户权限不能由合成结构测试替代。 |
| 应用、旧版与启动项 | SCInspection、SCAppActions、SCManagement：版本、签名、关联证据、嵌入扩展、运行状态、用户登录项恢复；保护和管理状态参与操作复核。SCInspectionTests、SCAppActionsTests、SCManagementInspectorTests。 | 真正运行中的应用、真实登录项恢复、厂商卸载器、管理 profile 限制尚无实机操作证据。 |
| 文件迁移与跨卷恢复 | SCTransferMetadata、SCMigration、SCMigrationCopy、SCTrashManager：排他创建、内容 SHA-256/字节校验、权限/所有者/ACL/时间戳/xattrs、目标卷预检、持久收据 v1/v2、备份保留。SCMigrationTests、SCMigrationCopyTests、SCTrashManagerTests；单独 APFS 映像跨卷/ENOSPC 验收。 | 不同文件系统、磁盘真实强制拔出及应用配置切换、旧机与真实数据未验证；访问时间/ctime 和生成根的限制见 MIGRATION.md。 |
| Finder 回收、恢复及日志 | SCTrashPlan、SCTrashManager、SCStorage：同卷原位置/选定位置及批次恢复，跨卷复制保留原件；SQLite 记录、待处理/最终状态、失败/不确定和手工核实。SCStorageTests、SCTrashManagerTests、SCNativeTrashAcceptance、SCNativeFolderTrashAcceptance。 | 正式用户账户真实文件、系统 Finder UI、实际跨卷恢复 GUI 和并发替换不宣称完成。 |
| 四范围永久删除 | SCTrashDelete：冻结 selected/filter/volume/all，独立两次默认取消；新加入的对象不纳入，目录内容变化阻止；逐项持久中断日志。SCTrashDeleteTests；SCCLITests 和实际 CLI 非交互拒绝。 | 用户 UI 逐一手动触发四种范围与确认（仅隔离样本）未在 Catalina/Big Sur 实机验收；无自动清空。 |
| 大目录、增量索引 | SCIndex：FSEvents 同进程增量与完整遍历对照、硬链接/丢事件/权限/根及卷变化/休眠疑似回退；取消与范围报告。SCIndexTests、百万级 SQLite 工具及十万文件断网 CLI 测量。 | GUI 帧率/响应、真实休眠、真实拔盘和实际网络共享行为没有硬件实测，不将逻辑大小视为物理释放。 |
| 规则、历史、计划及升级 | 旧/新版规则分别保存、明确入口、历史脱敏导出、保留期及索引清除、快捷指令先确认、定时扫描仅经过有效本机用户计划的只读任务；SCRulesTests、SCStorageTests、SCAutomationTests。 | 真实系统重启、安装/关闭计划、旧二进制降级和个人记录的可恢复性需实机核验。 |
| 两架构原生及无障碍 | CI 矩阵 macOS 15 Intel/ARM，分别原生测试，双架构 Mach-O 最低版本核验，两个窗口中英文、浅深色和紧凑图像；应用有键盘和辅助标签。 | Intel Catalina 10.15 / Apple Silicon Big Sur 11 真正启动、VoiceOver 朗读、Quick Look 与真实授权弹窗未在本环境内执行。 |
| 发布包 | Universal/Intel/ARM ZIP 与 DMG、SHA-256、签名与包内容复核；本机兼容切片 CLI 烟测；`package.sh --release` 支持正式 Developer ID 与公证。 | 没有已授权 Developer ID 证书/notarytool 钥匙串，开发包为临时签名；不能声称正式公证或 Gatekeeper 发布通过。真实首次 GUI 安装、升级/卸载/回滚需对应设备。 |

实际构建提交、各架构 CI、截图、性能和原生夹具记录将在本轮验收通过后填写。仅成功执行且与具体提交匹配的项目才标记通过。
