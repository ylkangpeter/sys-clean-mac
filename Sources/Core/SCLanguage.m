#import "SCLanguage.h"
#import "SCLocalization.h"
#import <AppKit/AppKit.h>
@protocol SCWindowLanguageGuard <NSObject>
- (BOOL)canChangeLanguage;
@end
BOOL SCLanguageCanChangeAcrossWindows(void){
    if(!NSThread.isMainThread)return NO;
    for(NSWindow *window in NSApp.windows){
        id<SCWindowLanguageGuard> controller=(id)window.windowController;
        if([controller respondsToSelector:@selector(canChangeLanguage)]&&![controller canChangeLanguage])return NO;
    }
    return YES;
}
BOOL SCEnglish(void){return [SCActiveLanguage() isEqual:SCLanguageEnglish];}
void SCSetLanguage(NSString *choice){
    SCSetLanguagePreference([choice isEqual:@"zh"]?SCLanguageChinese:choice);
}
NSString *SCBilingual(NSString *zh,NSString *en){return SCEnglish()?en:zh;}
NSString *SCText(NSString *value){
    if(!SCEnglish()||!value.length)return value;
    static NSDictionary *labels;
    static dispatch_once_t build;
    dispatch_once(&build,^{labels=@{
        @"邮件附件":@"Mail attachments",@"信息附件":@"Messages attachments",@"照片图库":@"Photos libraries",
        @"媒体资源":@"Media",@"定时扫描":@"Scheduled scan",@"图片":@"Images",@"文档":@"Documents",
        @"音频":@"Audio",@"视频":@"Video",@"归档":@"Archives",@"其他文件":@"Other files",
        @"智能清理":@"Smart cleanup",@"空间管理":@"Storage",@"启动与后台":@"Startup & background",
        @"Apple 生态":@"Apple ecosystem",@"系统工具":@"System tools",@"权限中心":@"Permissions",
        @"外接磁盘":@"External drives",@"开发环境":@"Developer inventory",@"废纸篓":@"Trash",
        @"全盘索引":@"Disk index",@"系统数据":@"System data",@"相似照片":@"Similar images",
        @"安装包":@"Installers",@"下载管理":@"Downloads",@"历史文件":@"Older files",
        @"浏览器缓存":@"Browser caches",@"崩溃报告":@"Crash reports",@"更新残留":@"Update files",
        @"隐藏文件":@"Hidden files",@"索引":@"Index",@"永久删除":@"Permanent deletion",
        @"概览":@"Overview",@"系统清理":@"Cleanup",@"空间分析":@"Disk usage",@"大文件":@"Large files",
        @"重复文件":@"Duplicates",@"应用管理":@"Applications",@"启动项":@"Startup",@"系统检查":@"System checks",
        @"历史记录":@"History",@"设置":@"Settings",@"开发工具":@"Developer tools",@"空间迁移":@"Migration",
        @"扫描":@"Scan",@"取消":@"Cancel",@"Finder 定位":@"Show in Finder",@"预览并清理…":@"Preview…",
        @"选择目录…":@"Folder…",@"添加保护":@"Protect…",@"删除保护":@"Unprotect",@"分析阈值":@"Thresholds…",
        @"选":@"Pick",@"名称":@"Name",@"类型":@"Type",@"逻辑大小":@"Size",@"分配估算":@"Allocated",@"修改时间":@"Modified",
        @"风险":@"Risk",@"状态":@"Status",@"路径":@"Path",@"已保护":@"Protected",@"保护":@"Protected",@"系统保护":@"System protected",
        @"缓存":@"Cache",@"临时文件":@"Temporary",@"日志":@"Log",@"个人文件":@"Personal file",@"仅查看":@"View only",
        @"高":@"High",@"需核对":@"Review",@"未知":@"Unknown",@"只读":@"Read only",@"手动选择":@"Manual selection",
        @"可勾选":@"Selectable",@"内容一致，可勾选":@"Verified duplicate",@"应用运行中":@"App running",
        @"近期或活跃文件":@"Recent or active",@"普通文件":@"File",@"默认目录":@"Default folder",@"自选目录":@"Custom folder",
        @"范围提示":@"Skipped",@"用户保护":@"User protection",@"清理结果":@"Cleanup results",@"扫描摘要":@"Scan summary",
        @"清理":@"Cleanup",@"应用":@"App",@"疑似残留":@"Possible leftovers",@"范围":@"Scope",@"登录项":@"Login item",
        @"卷总容量":@"Total space",@"卷可用空间":@"Available space",@"内置卷容量":@"Internal disk",
        @"容量":@"Capacity",@"统计":@"Statistics",@"已移入废纸篓":@"Moved to Trash",@"移动失败":@"Move failed",
        @"已取消":@"Cancelled",@"已跳过":@"Skipped",@"已拒绝":@"Denied",@"结果不确定":@"Unconfirmed",
        @"关闭":@"Close",@"保存":@"Save",@"添加":@"Add",@"确定":@"OK",@"已保护（只读）":@"Protected (read only)",
        @"配置（只读）":@"Configuration",@"部分信息（只读）":@"Partial information",@"可能重复安装（只读）":@"Multiple installations",
        @"应用检查范围":@"Application scope",@"启动项检查范围":@"Startup scope",@"登录项概览":@"Login items overview",
        @"快照与矩形图…":@"Snapshots…",@"自定义规则…":@"Rules…",@"历史工具…":@"History tools…",
        @"管理所选…":@"Manage…",@"迁移与回滚…":@"Migrate or restore…"
    };});
    if([value hasPrefix:@"重复组 "])return [value stringByReplacingCharactersInRange:NSMakeRange(0,4) withString:@"Group "];
    return labels[value]?:value;
}
