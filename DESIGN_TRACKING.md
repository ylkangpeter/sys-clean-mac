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

### 本轮原生验收结果（代码提交 `81180540413f6f7bcc41e16fe07686775713bb02`）

[GitHub Actions 双架构原生完整工作流](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52242911225) 两个 job 均成功。构建及包的验证均针对上述代码提交；记录文档的后续提交不改变可执行源码和脚本。

| 证据 | 实际结果 |
| --- | --- |
| Intel 原生 | [job 161556277529](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52242911225/job/161556277529)，macOS 15.8.3 / 24H241、x86_64、Xcode 16.4；所有已启用步骤通过。 |
| Apple Silicon 原生 | [job 161556277044](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52242911225/job/161556277044)，macOS 15.8.3 / 24H241、arm64、Xcode 16.4；所有已启用步骤通过。 |
| 代码与测试 | 两平台均完成原生 build.sh、test.sh、SQLite 查询与恢复记录及模拟打包分支测试、实际 CLI 夹具。SCTrashPlanTests 各 115 通过、0 失败；所有合成测试执行完毕，SCDeveloperResourcesTests 零失败（不连接真实 Engine）。1203 组中英资源键匹配，991 个引用键，910 个内联双语对，299 个遗留字符串/路由键。 |
| 增量索引及性能 | Intel 与 ARM 的真实 FSEvents 新建夹具增量结果和完整遍历一致；Intel 10 万新建文件、400 目录，创建 30.92 秒，断网元数据扫描 63.77 秒，子进程峰值 RSS 28,237,824 B，SIGINT 到正常取消输出 0.128 秒，contentReadBytes 0。该数字不是任意磁盘、GUI 或真实用户目录性能保证。 |
| 系统废纸篓与恢复 | Intel 独立系统 API 样本：同一新建 inode 回收两次，原位及自选位置恢复通过，同名冲突拒绝。Intel 与 ARM 使用生产普通目录计划：新建文件夹含 2 个合成文件、10 逻辑字节，核对了源及目标 inode、后代清单、恢复记录。没有清空废纸篓或处理真实用户资料。SCTrashManagerTests 的原位/自选/冲突/保护/替换/取消夹具、SCStorageTests 损坏数据库、SCTrashDeleteTests 四范围与原生双确认默认取消、独立模拟永久删除和非交互拒绝均通过。 |
| 实际跨卷与 ENOSPC | Intel 独立新建 APFS 映像、实际不同卷 dev_t 的生产共用复制检查：字节与扩展元数据一致、不覆盖同名、真实目标空间用尽后源文件保留、取消和不可用目标拒绝。未模拟或强制拔出正繁忙的真实磁盘，不等于真实用户应用迁移或 GUI 批次跨卷恢复。 |
| 可复查截屏 | [主窗口 8 张](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52242911225/artifacts/18029910494)、[磁盘分析窗口 24 张](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52242911225/artifacts/18029830611)，均为实际 AppKit 合成数据界面，中英、深浅及紧凑尺寸。已抽查同一布局的 8 张主窗口及最终中英紧凑图内容；主窗口固定 198pt 侧栏，表格保留横向滚动。没有读取用户照片或采集用户桌面。辅助技术真实朗读、Quick Look 及授权弹窗尚未人工验收。 |
| 打包 | [Intel 主机产物](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52242911225/artifacts/18028118902)、[ARM 主机产物](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52242911225/artifacts/18028701672)。两架构均验证 Universal/Intel/ARM ZIP、DMG、SHA-256、解包签名及执行位、Mach-O 最低系统目标（x86_64 10.15 / arm64 11.0），在各原生架构从包中正常启动纯 CLI 自测。DMG 实际以只读方式挂载并检查包和 Applications 快捷方式。开发包临时签名，明确不宣称完成 Developer ID、公证或 Gatekeeper 发布验收。 |
| 独立产物复验 | 两个 ZIP 产物实际重新下载，外层 SHA-256 与 GitHub digest 一致，内层四份包与 checksums.txt 一致；Universal 二进制 3,889,600 B，Intel 2,064,208 B，ARM 1,808,832 B。两种产物内的 Mach-O 未发现已知个人邮箱及本地工作路径标记；最终截图 ZIP 的 SHA 与图片数量也核实一致。 |

原合并提交的双架构 lipo 校验、路径别名、旧应用类别保护、恢复 SQLite 锁、调度 plist 路径读写，以及透明和过宽导航布局问题均通过上述本机运行或可定位的回归验证修复。实际 Catalina 10.15、Big Sur 11、真实账户的 iCloud/容器/虚拟机、物理拔盘、真实登录项与操作系统升级回滚、Developer ID 签名公证仍无完整实测证据，因此原 TODO 保留对应未勾选项。最低系统版本证据采集可以使用 `Scripts/device-acceptance.sh`。

## 2026-12-28 下午 review 修复

| 发现 | 修复及回归范围 |
| --- | --- |
| 索引完整性与界面语言耦合 | SCIndexScanStatus 独立机器状态和提交代次。按策略排除或实际部分覆盖仍允许只读分页/检索；失败、取消、数据库错误或旧代次不展示旧记录。实际 205 文件基准、双语言窗口及 CLI 状态回归。 |
| 整目录模式位不足以判断扩展 ACL | 根与全部后代及直接父目录使用无跟随描述符读取 ACL，未知或其他主体修改类授权拒绝；冻结后代摘要并在复核、移入前后重查。真实隔离 ACL 及继承回归。单文件原有策略没有改动。 |
| 移动或重命名应用后旧定时计划无法更新 | 明确显示旧/新位置，经用户确认并核对本应用、旧 plist、运行服务与文件身份，重新绑定当前可验证应用；不重新启动旧位置。隔离旧/新目录及配置替换回归，不声称在真实账户执行 launchctl。 |
| Docker 本地 socket 路径 | 验证绝对路径组件、不把 Darwin /private 别名标准化当作可信路径；支持固定系统路径和精确官方兼容链接，保持无跟随及对端身份限制；原生合成 socket 测试，不连接真实 Docker Engine。 |
| 追加恢复验收 | 三个新建合成目录实际生产回收计划及批次恢复控制器，预览后产生同名碰撞，检查两项正常恢复、一项跳过及逐项恢复日志。托管 runner opt-in，不扫描真实废纸篓，不驱动真实确认对话框。 |

这些回归测试的**实际结果**以该代码提交的 CI 为准；Catalina、Big Sur、真实 Docker/launchd/iCloud 等服务环境及 Developer ID 公证仍待独立实机验收，未勾选 TODO 不因此改为已验收。
