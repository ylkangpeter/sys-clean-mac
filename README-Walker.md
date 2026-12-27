# sys-clean-mac v0.2 · SCReadOnlyWalker 1.0

这是增量包，按相对路径合入已有工程。需要先前的 Sources/Core/SCCore.h/.m 和 Sources/Safety/SCPathPolicy.h/.m，均为 1.0，接口不变。生产目标仅新增 Sources/FileSystem 下的两个文件。不要把 Tests 或 SC_WALKER_SYNTHETIC_TEST 加到应用目标。无需 AppKit、sudo、网络、外部程序、第三方库。未在 macOS 编译或运行。

## 集成约定

1. 可信注册表负责验证当前用户的 Library 父句柄、真实根句柄、根来源和卷、规则来源及版本。调用方应保证打开的父目录已经过独立核验，不能从 UI、配置路径、SCScanItem 或同名 Caches 推导根能力。构造器会再验证父子绑定，无法证明父目录以上的路径或传入句柄的历史。禁用生产清理。
2. 注册时必须分别对照内建保护基线以及成功加载的用户保护快照，核验版本、完整性、适用根和全部记录。缺失、解析失败、状态未知、过期、无法映射的保护、未处理的整根保护或其他保护维度均不创建能力。内建表必须非空。显式空用户表仅在独立核验成功后有效。两个 Verified 枚举是受信任进程内的声明，无法证明注册方可信。当前增量包不包含生产注册表或真实路径引导。规则变化需取消旧任务、废弃结果并重新注册。
3. rootID 仅接受 user.caches 或 user.logs。registeredDirectories 为完整相对组件向量列表。登记 App/Cache 和 App/Cache/Sub 需传两个数组。只有登记目录的直接普通文件会产生元数据。严格祖先只作为通道，未登记分支只读名称并报告，不进一步进入。对每个保护路径本身及其后代，连元数据也不查询。保护路径的祖先只有在显式的登记路线上才作为通道。候选文件仍须通过原 SCPathPolicy。大小写不匹配的登记路径会因未到达而失败。预筛拒绝的名称用 raw-hex 展示原始字节，标签不得反解为输入。调用方需要限制日志中的敏感文件名。
4. 构造器借用两个 FD，调用期间不得关闭、替换或并发修改参数。成功后持有自己的 F_DUPFD_CLOEXEC 副本。操作同步且一次性，放在后台串行队列。onSkip 在该线程同步调用，不可抛异常、重入或修改策略。完成、失败或取消后关闭持有的句柄。未消费实例在 dealloc 释放。目录流由单独的 openat(".") 创建，fdopendir 成功后由 closedir 关闭。子目录在递归期间持有，文件观察后立即关闭。
5. 非 nil 字典是历史观察，键为独立重建的相对组件数组。nil 表示任务整体失败，不能使用任何候选。跳过诊断已同步交付，不能丢弃。检测到不允许的条目时只排除该条目，登记路由不安全、查询失败、状态不一致、取消或资源超限则整批失败。上层应区分策略排除与覆盖缺失。不要直接将非 nil 转换为 Complete 或 Eligible。没有结果发布后的身份保证。
6. 只读模型不信任 Core 输入快照、子类或 copy 返回的身份对象。使用有界 UTF-16 值重建 ASCII 组件，从原始目录项和内核 stat 重新生成基类身份。精确验证取消令牌类。调用方仍必须可信，不防御同进程恶意 Objective-C 方法替换或同时修改容器。最多 32 层登记目录、每表 256 个路径、10 万目录项和 2 万文件。只支持当前 UID、无组或其他用户写权限位的目录，以及本地同卷。权限位不等价于 ACL 评审。文件系统非零标志保守排除。
7. fstatat(AT_SYMLINK_NOFOLLOW)、openat(O_NOFOLLOW)、fstat、fstatfs、目录链复核缩小竞态窗口。无法排除短暂替换后恢复、挂载变化、同 UID 写入、祖先移动、已离开目录或关闭文件后的变化。st_dev 与 fsid 的对比不能防止进入挂载点前的内核查找，MNT_LOCAL 不能证明一定是内置盘。注册方还须排除网络、外置、自动挂载、云同步及不确定根。O_EVTONLY 不读取文件内容，无法保证不会产生系统元数据副作用，也不能消除预检查和打开之间被换为特殊文件的窗口。目录或文件在打开前首次出现时没有历史基线。无删除、移动或恢复授权。

## Mac 编译

在项目根目录执行。测试程序只接受零个业务参数，通过 confstr(_CS_DARWIN_USER_TEMP_DIR) 获取临时目录，在其下排他创建随机私有子目录。仅清理固定名称，身份异常时停止，异常退出时可能留下测试目录。不要用 sudo。

```bash
(
  set -eu
  mkdir -p build/v02
  xcrun --sdk macosx clang -arch x86_64 -mmacosx-version-min=10.15 \
    -std=gnu11 -fobjc-arc -fblocks -Wall -Wextra -Werror=unguarded-availability \
    -I Sources/Core -I Sources/Safety -I Sources/FileSystem \
    -fsyntax-only Sources/FileSystem/SCReadOnlyWalker.m
  xcrun --sdk macosx clang -arch x86_64 -mmacosx-version-min=10.15 \
    -std=gnu11 -fobjc-arc -fblocks -Wall -Wextra -Werror=unguarded-availability \
    -DSC_WALKER_SYNTHETIC_TEST=1 -O0 -g \
    -I Sources/Core -I Sources/Safety -I Sources/FileSystem \
    Sources/Core/SCCore.m Sources/Safety/SCPathPolicy.m \
    Sources/FileSystem/SCReadOnlyWalker.m Tests/SCReadOnlyWalkerTests.m \
    -framework Foundation -o build/v02/SCReadOnlyWalkerTests
  ./build/v02/SCReadOnlyWalkerTests
)
```

真实临时夹具覆盖普通文件、硬链接、符号链接、非 ASCII、保护路径、取消、目录改名与中途修改。测试宏仅模拟卷号、文件 inode 变化及 FIFO 类型位，不代表实测跨卷、真实设备文件或无竞态。没有测试 TCC、ACL、生产根引导或 APFS 的全部行为。
