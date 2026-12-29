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

另有[只读命令](CLI_READONLY.md)。`--help` 输出统一的人类可读帮助（不混入 JSON）；`--help --json` 输出 JSON 帮助信封。携带 `--target`、`--category`、`--min-mib`、`--fixed-scope`、`--verify-content`、`--snapshot`、`--diff`、`--duplicates`、`--apps`、`--startup`、`--security-audit` 或 `--self-test` 的只读标志命令由只读解析器处理，不会回落到可修改系统的清理流程。原有 `--scan <cleanup|space|large|duplicates|dev|apps|startup|system>`（或 `--scan --directory /绝对路径`、`--rule`）与 `--clean <分类> --file ...` 的用法仍由清理解析器处理；不带位置分类的 `--scan --json` 会进入只读解析器（需 `--target` 或 `--fixed-scope`）。新脚本建议使用 `scan [--quick|--full|--category NAME] [--json]` 和 `clean`。JSON 包含 mode、items、issues、exitCode。index 将更新本地索引，仅输出首批 200 项，完整分页在界面中查看。索引更新需要遍历元数据。相似图片仅供复核。
索引 JSON 另有语言无关的 `indexStatus`（`complete`、`limited`、`partial`、`failed`、`cancelled`）、`indexCommitted`、`indexBrowsable`、`excluded`、`unavailable` 和 `totalIndexed` 字段。`limited` 表示按范围排除，`partial` 表示有无法取得的元数据；两者退出码均保持 3，但成功提交的只读结果可在界面分页、搜索。失败、取消、索引已清除或已被其他范围重新索引时不会展示旧索引冒充当前结果。正常完整扫描退出码 0。

普通清理只允许 cleanup、large、duplicates 和 dev。旧式明确选择 duplicates 会读取符合资格的同大小候选字节；新版 --duplicates --target=... 默认仅元数据，需显式 --verify-content 才读取内容。重复传入 --file 可指定多个文件。默认仅预览，传入 --yes 才会移入废纸篓。运行前核对匹配路径。退出码（只读 JSON CLI 为 `0/1/2/130`；交互式/清理 CLI 为 `0/1/2/3/130`）：`0` 成功；`1` 只读检查不完整、操作失败或配置/输出错误；`2` 参数错误或非交互拒绝；`3` 仅交互式/清理 CLI：扫描受限、计划被拒或操作部分未完成；`130` 收到 `SIGINT`/`SIGTERM` 取消。存在普通跳过项时请查看 issues。

## 永久删除

trash preview 只显示当前可核验清单。trash delete --file 需要指定废纸篓内的顶层绝对路径，trash empty 针对全部已枚举项目。两者均要求真实交互终端，依次核对清单并输入 REVIEW 和 DELETE。不接受 --yes 或 --force；非交互 stdin/stdout 在枚举废纸篓前即拒绝。冻结清单不纳入后续新增文件。枚举出错或选中范围含不可核验项目时，命令行拒绝整批操作。已永久删除的文件无法使用软件恢复。

## 快照、规则与快捷指令

本节旧格式快照按目录区分，省略目录使用默认范围；该格式只含路径统计，不与[根和卷身份核验快照](CLI_READONLY.md)混合比较。compare 比较最新两份已存记录，传入 --days N 时以最新快照为准查找至少 N 天前的基准。缺少基准返回 3。JSON 的 previousBytes 和 bytes 分别为之前和当前的大小。scan 或 clean 加 --rule 只预览唯一匹配的已保存规则，不能和 --yes、--file、--directory 或分类组合。

在快捷指令的“打开 URL”动作中使用 `sysclean://scan/quick`、`sysclean://scan/space`、`sysclean://scan/full` 或 `sysclean://scan/developer`，分别请求快速扫描、空间分析、全盘索引或开发环境检查。应用会先显示确认，取消不开始扫描。入口不接受额外参数，忙碌时忽略请求。定时扫描由应用菜单单独配置，后台命令只执行匹配当前完整本机用户计划及实际运行应用位置的只读扫描，不执行清理。移动或重命名应用须在新位置打开应用，确认界面展示的旧、新路径及时间后重新绑定；其他仍存在的安装、无法验证的配置或注册服务保持不变。

## 查询回收批次

普通清理执行后，已移动项目的 JSON 结果包括 batch 和 recoveryRecorded。可将 batch 的 UUID 传给下列命令，只列出仍在废纸篓且身份匹配的同批项目。

```bash
"$app" trash list --batch "$batch" --json
```

modifiedUnix 为修改时间，trashedAtUnix 为本工具记录的回收时间，未知时省略。批次参数只用于查询。某项已移动而 recoveryRecorded 为 false 时，后续移动停止，命令返回 3。可到 Finder 检查已经移动的项目。
