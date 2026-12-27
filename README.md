# SysClean Mac（早期只读原型）

这是 [sys-clean](https://github.com/ylkangpeter/sys-clean-mac) 的 Mac 方向基础项目，不是 Windows 版的功能等价移植。当前只有源码和构建脚本；没有生成或发布可执行文件。

## 设计目标与兼容性
原生 Objective-C + 系统自带 Cocoa/AppKit/Foundation，不依赖 .NET、Electron 或第三方库；运行不联网。体积尚未测量。
构建目标是 x86_64 和 macOS 10.12，意在覆盖可运行 Sierra 的蝴蝶键盘时代 Intel Mac；尚未在 Mac SDK 或实机编译和验证，不能当作兼容保证。10.12 以下不在当前目标内。
“Intel Core 2”与“蝴蝶键盘”可能是不同年代的描述，也可能指双核 Core i5。请在苹果菜单 → 关于本机核对机型年份、处理器和 macOS 版本；不要仅凭键盘判断。
## 当前功能与边界
点击扫描后后台只读枚举当前用户的 Library/Caches 和 Library/Logs，列出修改时间早于 30 天的普通文件的路径、分类、逻辑大小和时间，最多 10000 项。大小不是承诺可释放的物理空间。
跳过隐藏项、系统识别的包后代、符号链接、多个硬链接和不同设备的项；根目录被重定向时跳过。权限或遍历错误只显示数量，清单可能不完整。
选择一行可在 Finder 中定位；程序本身不删除、不移动文件、不清空废纸篓、不提权、不自动运行。候选项不等于安全垃圾，缓存也可能正被应用使用。路径可能在扫描后变化；在 Finder 中操作前请自行核实并先备份。
程序不读取文件内容，不上传扫描信息。权限限制或 TCC 可能使部分条目不可见。暂无自动清理、磁盘概览、大文件分析、完整错误详情、取消扫描、测试套件、签名或公证。不要把本原型当作成熟清理工具。
## 在 Mac 上构建
将目录复制到 Mac，使用已安装且支持目标版本的 Xcode 或 Command Line Tools 与 macOS SDK；脚本不会安装工具。在终端进入项目目录后执行：
    sh build.sh
        open build/SysCleanMac.app
## 验证计划
未在 Mac 上编译或运行。先在测试账户和自建测试文件上验证扫描、权限拒绝、符号链接、硬链接、包、修改时间和 10000 项上限，再检查老系统加载、界面、资源占用与程序体积；不要用真实文件作破坏性测试。
参考：Apple 存储管理 https://support.apple.com/en-us/102624 ；机型核对 https://support.apple.com/specs
Apple 的 2015 年 12 英寸 MacBook 示例使用双核 Intel Core M（并非 Core 2 Duo）：https://support.apple.com/en-us/112442 。该机蝴蝶键盘的发布资料：https://www.apple.com/newsroom/2015/03/09Apple-Unveils-All-New-MacBook/ 。这只是一个例子，不能据此判断你的具体机型。
本机仅做了 WSL sh -n 脚本语法检查、Unix 换行检查和 plist 解析；这些检查不能证明 Objective-C 可以编译或程序在 Mac 上可用。

## 设计与追踪
网页整体设计基线见 [DESIGN_WEB.md](DESIGN_WEB.md)，后续决策与实施状态见 [DESIGN_TRACKING.md](DESIGN_TRACKING.md)。设计不等于已实现或实机验证。
