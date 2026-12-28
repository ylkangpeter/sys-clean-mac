# SysClean Mac 命令行 / Command-line interface

与 GUI 共用 Intel macOS 10.15+ 原生可执行文件。无参数启动图形界面；传入命令行参数时不打开主窗口。**CLI 不执行清理或修改，不自动保存历史或快照、不运行 sudo、不绕过系统权限，不扫描默认全盘。**

    bash build.sh
    SC="$PWD/build/SysCleanMac.app/Contents/MacOS/SysCleanMac"
    "$SC" --help
    "$SC" --self-test --json

## 数据范围与命令 / Commands

所有 --target 必须明确指定本地绝对目录。请选择实际目录而非符号链接、别名或网络卷；例如 macOS 的 /tmp 通常是指向 /private/tmp 的符号链接。命令行不会替你解析或扩大范围。系统卷 / 和 Catalina Data 卷可能需要分别显式选择。

| 命令 | 作用 |
|---|---|
| --scan --target=/absolute/dir | 目录空间元数据统计，默认 --category=space |
| --scan --category=large-files --target=/absolute/dir --min-mib=100 | 大文件元数据排行，默认阈值 100 MiB |
| --scan --category=duplicates --target=/absolute/dir | 同名、同大小疑似重复项，仅元数据 |
| --scan --category=cleanup --fixed-scope | 已登记用户缓存/历史日志规则的只读候选扫描 |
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
| --help | 帮助和全部合法选项 |

固定扫描分类要求明确用 --fixed-scope，且拒绝同时传入 --target；避免误认为它只检查指定目录。每次仅允许一个命令。未知、重复、冲突选项、相对/穿越路径和遗漏作用域均报错，不执行默认扫描。选项值可采用 --target=/path 或 --target /path 形式。阈值 --min-mib 允许 0–102400 整数。**没有真正的 --clean 命令**：不带 --dry-run 或未明确合法分类直接拒绝；候选逻辑字节并非已释放空间，不是清理授权。

精确校验是唯一针对普通个人文件内容的显式读取入口；搜索范围仍受真实账户、正常权限、现有保护、同卷、文件身份和 nofollow 检查约束（每文件至多 8 GiB、每扫描至多 64 GiB 的内容读取预算）。默认重复检测不哈希，元数据同名同大小不代表内容相同。应用/启动/安全检查只有本地公开所需的应用/配置元数据、受限工具结果及可观察证据；不执行发现的程序，不输出命令参数、凭据、原始管理输出。

## JSON 与退出码 / Output and exit codes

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

## 保存和比较快照 / Snapshot example

由用户自行决定文件保存位置，shell 重定向可能覆盖既有目标。以下示例开启 noclobber，使用两个**尚不存在**的文件名：

    set -o noclobber
    "$SC" --snapshot --target=/absolute/selected/dir --json > first.json
    # 以后再次执行，得到第二份快照。
    "$SC" --snapshot --target=/absolute/selected/dir --json > second.json
    "$SC" --diff "$PWD/first.json" "$PWD/second.json" --json

--diff 接受 CLI 快照外层 JSON 或内部 result.snapshot 对象；仅允许自己拥有的本地普通 .json / .scsnap 文件、逐组件不跟随链接、有界读取（4 MiB），拒绝非普通文件、硬链接、身份改变等不安全输入。两份记录都必须可比较：相同 scope/根身份/文件系统、覆盖完整且没有取消/截断。快照比较是历史数据，不验证当下文件是否仍存在，不授予任何清理权限。Windows 的二进制 .scsnap 无法直接导入。深层比较单独返回 `deepRows` 和覆盖统计，只有两份快照均保留的完整、相同目录身份的子项列表才比较；旧 schema-1 快照仍可比较根目录。深层行与上级汇总重叠（`deepRowsMayOverlap`），不可相加；缺少深层记录不视为零，也不会使原本完整的根目录比较失效。快照可能含有深层名称，请勿分享未经检查的私有快照。

## 验证 / Verification

    python3 Scripts/check-localizations.py
    bash build.sh
    bash test.sh
    python3 Tests/test-cli.py --binary "$SC"

最后一步只使用该测试新建的私有临时合成夹具，测试真实 CLI 入口、参数错误、元数据统计、疑似重复和显式校验边界、快照比较、符号链接/非普通输入拒绝、演练不修改文件。没有调用真实用户应用、启动项、安全信息、缓存清理或废纸篓。运行完整 native test suite 和 Catalina 实机验收仍为独立证据。
