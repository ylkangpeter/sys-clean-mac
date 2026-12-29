# 测试与验收

所有命令从仓库根目录执行。每次构建的实际结果见 [macOS 工作流](https://github.com/ylkangpeter/sys-clean-mac/actions/workflows/macos.yml)。[提交 1424217 的双架构验收](https://github.com/ylkangpeter/sys-clean-mac/actions/runs/52460292143)已通过。此前的[构建、截图及验收记录](https://github.com/ylkangpeter/sys-clean-mac/blob/142421794f52326fefd3d9781100993162d0dea9/DESIGN_TRACKING.md)保存在 Git 历史中。

## 本地检查

在有 Python 3、Bash 和 SQLite 支持的开发环境中运行以下命令。

```bash
python3 Scripts/check-localizations.py
python3 Tests/index_sql.py
python3 Tests/recovery_sql.py
bash Tests/package_flow.sh
```

索引测试可加 `--rows 1000000`。SQL 测试在临时数据库中检查分页、去重、代次、批次关联、同名替换及回滚。打包流程测试使用工具替身，不会联系 Apple。它们无法验证实际文件系统权限、签名和公证。

## macOS 原生测试

在安装 Xcode 的 Mac 上，以普通用户登录图形会话后运行以下命令。

```bash
bash build.sh
bash test.sh
python3 Tests/test-cli.py --binary build/SysCleanMac.app/Contents/MacOS/SysCleanMac
bash package.sh
bash Scripts/verify-package.sh
```

- `test.sh` 使用临时夹具，覆盖扫描上限、重复文件保留、目录 ACL、取消、保护设置写入失败恢复、日志中断、迁移基准、索引和中英文窗口。永久删除测试只处理自身生成的文件。
- CLI 测试验证帮助、参数错误、读取范围、内容校验、快照以及非交互删除拒绝。
- [CI 配置](../.github/workflows/macos.yml)分别在 Intel 和 Apple Silicon 上构建、测试并检查 ZIP 和 DMG。真实废纸篓、批次恢复、APFS 跨卷传输和 10 万文件基准使用专门的临时 runner，按架构与触发事件选择步骤。不要在个人工作机执行这些一次性验收脚本。

## 仍需实机验收

对每个目标版本记录系统版本、架构、构建提交、操作结果及日志。可运行 `bash Scripts/device-acceptance.sh /path/to/SysCleanMac.app` 采集系统、签名、二进制摘要和 CLI 启动证据。下列项目需独立验收，不能凭 CI 通过推断。

- [ ] 在 Intel Catalina 10.15、Apple Silicon Big Sur 11 和近期系统上检查首次启动、授权与拒绝、休眠、外接卷断开和多用户环境。
- [ ] 核对中英文、浅深色、最小窗口、长路径、键盘、VoiceOver、快速查看、系统弹窗和大批量列表。
- [ ] 用可丢弃样本验证 Finder 回收、原位和指定位置恢复、跨卷及批次恢复。检查同名冲突、记录损坏、取消及四种永久删除范围的双确认。
- [ ] 验证迁移时空间用尽、卷断开、不支持的属性、重启续查、备份变化及回滚。确认唯一副本仍保留。
- [ ] 测量真实大目录的扫描时间、峰值内存和取消延迟。比对增量与完整索引，覆盖事件丢失、硬链接、网络共享、换盘和权限变化。
- [ ] 在真实 Docker、模拟器和虚拟机环境核对共享依赖、运行状态、缺失工具及不支持版本。验证应用归属、旧版本保留、登录项恢复和组织管理限制。
- [ ] 检查设备备份、图库与附件、APFS 和 Time Machine 快照。验证 iCloud 未登录、上传未完成、同步冲突及传输失败。
- [ ] 检查规则导入导出、保护设置、历史脱敏与保留期、快照、索引清除、快捷指令和定时扫描的启用、迁址及关闭。
- [ ] 按[发布说明](COMPATIBILITY.md)完成 Developer ID 签名、公证、票据与 Gatekeeper 验证。检查首次安装、升级、卸载和回滚后保护设置、恢复记录、迁移任务及定时任务状态。
