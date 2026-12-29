# SysClean Mac 命令行

以下示例使用应用包中的可执行文件。输入路径需为绝对路径，带空格时使用引号。

```bash
app=build/SysCleanMac.app/Contents/MacOS/SysCleanMac
"$app" --help
"$app" scan --quick --json
"$app" scan --full --directory "$HOME/Downloads" --json
"$app" scan --category developer --directory "$HOME/Projects"
"$app" scan --category apple --json
"$app" scan --category system-data
"$app" --scan duplicates --directory "$HOME/Downloads" --json
"$app" clean cleanup --directory "$HOME/Downloads" --file "$HOME/Downloads/example.zip" --dry-run
"$app" scan --rule "旧安装包" --json
"$app" snapshot create --directory "$HOME/Downloads"
"$app" snapshot list --directory "$HOME/Downloads" --json
"$app" snapshot compare --directory "$HOME/Downloads" --days 7 --json
"$app" trash list --json
"$app" trash preview
```

## 范围与输出

| 分类参数 | 能力 |
|---|---|
| cleanup、space、large、duplicates | 默认范围或指定目录 |
| dev、developer | 常见开发缓存，或开发环境与自选项目估算 |
| apps、startup、system | 应用、启动项、系统检查 |
| mail、messages、photos、media | 邮件附件、信息附件、照片图库、媒体资源 |
| apple、icloud、external、permissions、tools | Apple 数据、云盘、外接磁盘、部分目录访问及系统工具 |
| downloads、installers、browser、crashes、updates、hidden、old、similar | 下载、安装包、浏览器缓存、诊断、更新、隐藏、90 天未修改及相似图片 |
| index、system-data | 本地磁盘索引、系统数据估算 |

新脚本可用 `scan --quick --json` 扫描默认范围，或用 `scan --category NAME` 指定分类。清理使用 `clean`，默认只预览。输出 JSON 含 `mode`、`items`、`issues` 和 `exitCode`。

旧命令 `--scan cleanup`、`--scan --directory /绝对路径` 和 `--clean cleanup --file /绝对路径` 仍支持。注意 `--scan --json` 会进入[只读接口](#只读接口)，需要 `--target` 或明确分类和 `--fixed-scope`。`--help` 显示文本帮助，`--help --json` 输出 JSON。

`index` 更新本地索引，命令行只返回前 200 项，完整分页见图形界面。

索引 JSON 另有语言无关的 `indexStatus`（`complete`、`limited`、`partial`、`failed`、`cancelled`）、`indexCommitted`、`indexBrowsable`、`excluded`、`unavailable` 和 `totalIndexed` 字段。`limited` 表示按范围排除，`partial` 表示有无法取得的元数据；两者退出码均保持 3，但成功提交的只读结果可在界面分页、搜索。失败、取消、索引已清除或已被其他范围重新索引时不会展示旧索引冒充当前结果。正常完整扫描退出码 0。

普通清理只允许 cleanup、large、duplicates 和 dev。旧式明确选择 duplicates 会读取符合资格的同大小候选字节；新版 --duplicates --target=... 默认仅元数据，需显式 --verify-content 才读取内容。重复传入 --file 可指定多个文件。默认仅预览，传入 --yes 才会移入废纸篓。运行前核对匹配路径。退出码（只读 JSON CLI 为 `0/1/2/130`；交互式/清理 CLI 为 `0/1/2/3/130`）：`0` 成功；`1` 只读检查不完整、操作失败或配置/输出错误；`2` 参数错误或非交互拒绝；`3` 仅交互式/清理 CLI：扫描受限、计划被拒或操作部分未完成；`130` 收到 `SIGINT`/`SIGTERM` 取消。存在普通跳过项时请查看 issues。

## 永久删除

trash preview 只显示当前可核验清单。trash delete --file 需要指定废纸篓内的顶层绝对路径，trash empty 针对全部已枚举项目。两者均要求真实交互终端，依次核对清单并输入 REVIEW 和 DELETE。不接受 --yes 或 --force；非交互 stdin/stdout 在枚举废纸篓前即拒绝。冻结清单不纳入后续新增文件。枚举出错或选中范围含不可核验项目时，命令行拒绝整批操作。已永久删除的文件无法使用软件恢复。

## 快照、规则与快捷指令

本节旧格式快照按目录区分，省略目录使用默认范围；该格式只含路径统计，不与[根和卷身份核验快照](#只读快照比较)混合比较。compare 比较最新两份已存记录，传入 --days N 时以最新快照为准查找至少 N 天前的基准。缺少基准返回 3。JSON 的 previousBytes 和 bytes 分别为之前和当前的大小。scan 或 clean 加 --rule 只预览唯一匹配的已保存规则，不能和 --yes、--file、--directory 或分类组合。

在快捷指令的“打开 URL”动作中使用 `sysclean://scan/quick`、`sysclean://scan/space`、`sysclean://scan/full` 或 `sysclean://scan/developer`，分别请求快速扫描、空间分析、全盘索引或开发环境检查。应用会先显示确认，取消不开始扫描。入口不接受额外参数，忙碌时忽略请求。定时扫描由应用菜单单独配置，后台命令只执行匹配当前完整本机用户计划及实际运行应用位置的只读扫描，不执行清理。移动或重命名应用须在新位置打开应用，确认界面展示的旧、新路径及时间后重新绑定；其他仍存在的安装、无法验证的配置或注册服务保持不变。

## 查询回收批次

普通清理执行后，已移动项目的 JSON 结果包括 batch 和 recoveryRecorded。可将 batch 的 UUID 传给下列命令，只列出仍在废纸篓且身份匹配的同批项目。

```bash
"$app" trash list --batch "$batch" --json
```

modifiedUnix 为修改时间，trashedAtUnix 为本工具记录的回收时间，未知时省略。批次参数只用于查询。某项已移动而 recoveryRecorded 为 false 时，后续移动停止，命令返回 3。可到 Finder 检查已经移动的项目。

## 只读接口

下列命令只做分析或预览。示例沿用页首的 `app` 变量。

所有 --target 必须明确指定本地绝对目录。请选择实际目录而非符号链接、别名或网络卷；例如 macOS 的 /tmp 通常是指向 /private/tmp 的符号链接。命令行不会替你解析或扩大范围。系统卷 / 和 Catalina Data 卷可能需要分别显式选择。

| 命令 | 作用 |
|---|---|
| --scan --target=/absolute/dir | 目录空间元数据统计，默认 --category=space |
| --scan --category=large-files --target=/absolute/dir --min-mib=100 | 大文件元数据排行，默认阈值 100 MiB |
| --scan --category=duplicates --target=/absolute/dir | 同名、同大小疑似重复项，仅元数据 |
| --scan --category=cleanup --fixed-scope | 默认缓存、历史日志和临时目录只读候选扫描 |
| --scan --category=development --fixed-scope | 已登记开发工具目录的只读占用盘点 |
| --scan --category=system --fixed-scope | 本机系统、管理与安全观察 |
| --clean --dry-run --category=cleanup --fixed-scope | 固定清理规则可能候选预览；不执行 |
| --clean --dry-run --category=large-files --target=/absolute/dir --min-mib=100 | 所选范围内可能可复核的大文件候选，仅预览 |
| --duplicates --target=/absolute/dir --min-mib=1 | 疑似重复，默认阈值 1 MiB |
| --duplicates --target=/absolute/dir --verify-content | 明确同意读取符合条件的普通用户文件，SHA-256 + 逐字节相等校验；不清理 |
| --snapshot --target=/absolute/dir | 生成有限根目录及完整深层目录观察的空间快照 JSON 至标准输出，不自动持久化 |
| --diff /absolute/old.json /absolute/new.json | 比较两份明确选定的本地 JSON 空间快照，只读历史观察 |
| --apps [--filter=TEXT] | 固定应用目录的有限库存；筛选仅应用于输出 |
| --startup | 固定 LaunchAgent、LaunchDaemon、登录项配置观察 |
| --security-audit | 本机安全、管理状态等有限只读检查 |
| --self-test | 纯 CLI 参数、输出投影测试；不检查真实用户目录 |
| --help --json | JSON 帮助和全部合法选项 |

固定扫描分类要求明确用 --fixed-scope，且拒绝同时传入 --target；避免误认为它只检查指定目录。每次仅允许一个命令。未知、重复、冲突选项、相对/穿越路径和遗漏作用域均报错，不执行默认扫描。选项值可采用 --target=/path 或 --target /path 形式。阈值 --min-mib 允许 0–102400 整数。**此接口的 `--clean` 只做预览**：不带 --dry-run 或未明确合法分类直接拒绝；候选逻辑字节并非已释放空间，不是清理授权。

精确校验是唯一针对普通个人文件内容的显式读取入口；搜索范围仍受真实账户、正常权限、现有保护、同卷、文件身份和 nofollow 检查约束（每文件至多 8 GiB、每扫描至多 64 GiB 的内容读取预算）。默认重复检测不哈希，元数据同名同大小不代表内容相同。应用/启动/安全检查只有本地公开所需的应用/配置元数据、受限工具结果及可观察证据；不执行发现的程序，不输出命令参数、凭据、原始管理输出。

### 只读 JSON 与退出码

默认输出缩进 JSON，--json 输出紧凑 JSON，二者数据结构相同。字段标识及机器状态不随界面语言变化；人类可读的诊断、状态和说明采用应用当前语言。stdout 只包含一个 JSON 对象，不写入历史、剪贴板、后台文件或外部服务。

    {
      "schemaVersion": 1,
      "command": "scan",
      "readOnly": true,
      "status": "complete",
      "partial": false,
      "cancelled": false,
      "result": {
        "scope": "/explicitly/selected/directory",
        "scopeKind": "selected-local-directory",
        "mode": "space",
        "metadataOnly": true,
        "logicalBytes": 0,
        "allocatedBytes": 0,
        "uniqueFiles": 0,
        "visited": 0,
        "skipped": 0,
        "omitted": 0,
        "cliOmittedRows": 0,
        "contentReadBytes": 0,
        "categoryLogicalBytes": {},
        "rows": []
      },
      "diagnosticCount": 0,
      "diagnostics": []
    }

上例为虚构的空目录结构示例，不是运行结果。不同命令的 result 子结构不同。固定检查的 scope 使用稳定范围标识；应用行显示路径/名称、分类、大小、状态和必要版本等。CLI 不导出内存授权对象、文件清理计划、逐项身份对象；快照保留比较所需的数值根身份/文件系统标识。CLI 输出行数和大小有上限，额外省略记录通过 cliOmittedRows 表示并返还部分结果。诊断保留总计、最多 300 条，每条显示长度有界。示例路径不指向任何实际用户目录。

| 退出码 | 机器结果 |
|---|---|
| 0 | 在该命令规定范围的完整结果，或 help/self-test 成功 |
| 1 | 部分结果、覆盖不足、拒绝访问、无法比较或操作失败；仍检查返回 JSON |
| 2 | 参数不合法或缺失；未开始扫描；含 error.code=invalid_arguments |
| 130 | 取消，status=cancelled；Ctrl+C/SIGTERM 请求取消，当前系统调用可能仍需结束 |

固定应用、启动、系统、安全和开发盘点为**非穷尽式有限观察**，没有可靠完整覆盖证明，因此使用 partial=true 和退出码 1，即使返回有用数据；这不是断言未观察到的配置不存在。路径错误、权限或跨卷/链接跳过、节点限制、记录省略类似处理。真正的错误结果有稳定 error.code 和已本地化 error.message。输出中的路径、名称、记录可包含隐私，请勿直接公开或自动共享。逻辑/分配大小不等于物理占用或释放空间。

### 只读快照比较

由用户自行决定文件保存位置，shell 重定向可能覆盖既有目标。以下示例开启 noclobber，使用两个**尚不存在**的文件名：

    set -o noclobber
    "$app" --snapshot --target=/absolute/selected/dir --json > first.json
    # 以后再次执行，得到第二份快照。
    "$app" --snapshot --target=/absolute/selected/dir --json > second.json
    "$app" --diff "$PWD/first.json" "$PWD/second.json" --json

--diff 接受 CLI 快照外层 JSON 或内部 result.snapshot 对象；仅允许自己拥有的本地普通 .json / .scsnap 文件、逐组件不跟随链接、有界读取（4 MiB），拒绝非普通文件、硬链接、身份改变等不安全输入。两份记录都必须可比较：相同 scope/根身份/文件系统、覆盖完整且没有取消/截断。快照比较是历史数据，不验证当下文件是否仍存在，不授予任何清理权限。Windows 的二进制 .scsnap 无法直接导入。深层比较单独返回 `deepRows` 和覆盖统计，只有两份快照均保留的完整、相同目录身份的子项列表才比较；旧 schema-1 快照仍可比较根目录。深层行与上级汇总重叠（`deepRowsMayOverlap`），不可相加；缺少深层记录不视为零，也不会使原本完整的根目录比较失效。快照可能含有深层名称，请勿分享未经检查的私有快照。
