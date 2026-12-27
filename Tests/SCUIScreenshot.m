// Visual regression fixture. Real AppKit views with synthetic rows, not a live scan.
#import "../Sources/UI/SCMainWindowController.m"
static NSString *DemoText(NSString *en, NSString *zh) {
    return [SCActiveLanguage() isEqual:SCLanguageChinese] ? zh : en;
}
static NSDictionary *DemoRow(NSString *name,NSString *category,uint64_t bytes,NSString *path,NSString *detail,NSUInteger ident){
    return @{@"name":name,@"category":category,@"bytes":@(bytes),@"allocated":@(bytes),
      @"modified":[NSDate dateWithTimeIntervalSince1970:1797900000],@"risk":@"—",
      @"status":DemoText(@"Read-only (sample)",@"只读（示例）"),@"path":path,@"detail":detail,
      @"id":[NSString stringWithFormat:@"%lu",(unsigned long)ident],@"preview":@NO};
}
static BOOL Capture(SCMainWindowController *c,NSUInteger index,NSArray *rows,NSString *name) {
    c.page=Pages()[index]; c.heading.stringValue=SCPageLabel(c.page);
    [c.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:index] byExtendingSelection:NO];
    c.rows=rows; c.diagnostics=@[]; c.summary.stringValue=DemoText(@"Synthetic sample data · UI preview",@"合成示例数据 · 界面预览");
    c.selection=[NSMutableSet set]; c.issueCount=0;
    [c filter:nil];
    if(rows.count) [c.table selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
    NSView *view=c.window.contentView;
    [view setNeedsLayout:YES]; [view layoutSubtreeIfNeeded]; [c.window displayIfNeeded];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    NSRect rect=view.bounds;
    NSBitmapImageRep *bitmap=[view bitmapImageRepForCachingDisplayInRect:rect];
    if(!bitmap || c.sidebar.enclosingScrollView.frame.size.width>230 || c.sidebar.enclosingScrollView.frame.size.width<170) return NO;
    [view cacheDisplayInRect:rect toBitmapImageRep:bitmap];
    NSData *data=[bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    return data.length>1000 && [data writeToFile:[@"build/ui-screenshots" stringByAppendingPathComponent:name] atomically:YES];
}
int main(void){
 @autoreleasepool {
    NSApplication *app=NSApplication.sharedApplication;
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];[app finishLaunching];
    SCMainWindowController *c=[SCMainWindowController new];
    c.window.appearance=[NSAppearance appearanceNamed:NSAppearanceNameAqua];
    [c.window setContentSize:NSMakeSize(1440,800)];[c.window center];[c showWindow:nil];
    [c.window makeKeyAndOrderFront:nil];[app activateIgnoringOtherApps:YES];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.4]];
    for(NSString *lang in @[SCLanguageEnglish,SCLanguageChinese]) {
      if(![c changeLanguagePreference:lang]) return 1;
      c.broadRoot=[NSURL fileURLWithPath:@"/" isDirectory:YES]; // sample state, never scan
      NSArray *clean=@[
        DemoRow(@"cache.idx",SCCategoryCache,41287680,@"~/Library/Caches/Example/cache.idx",DemoText(@"Sample cache metadata. No file move authorized.",@"示例缓存元数据。不授予文件移动权限。"),1),
        DemoRow(@"render-cache.bin",SCCategoryCache,18790400,@"~/Library/Caches/Example/render-cache.bin",DemoText(@"Synthetic cache item.",@"合成缓存条目。"),2),
        DemoRow(@"archived.log",SCCategoryLog,3145728,@"~/Library/Logs/Example/archived.log",DemoText(@"Synthetic log item.",@"合成日志条目。"),3)];
      NSArray *space=@[
        DemoRow(@"Pictures",SCCategoryDirectory,38654705664ULL,@"~/Pictures",DemoText(@"Logical metadata estimate, not reclaimable size.",@"逻辑大小估计，不等于可释放空间。"),1),
        DemoRow(@"Movies",SCCategoryDirectory,18253611008ULL,@"~/Movies",DemoText(@"Metadata only; no content read.",@"只读元数据，未读取内容。"),2),
        DemoRow(@"Downloads",SCCategoryDirectory,9663676416ULL,@"~/Downloads",DemoText(@"Sample folder.",@"示例目录。"),3),
        DemoRow(@"System",SCCategoryDirectory,32212254720ULL,@"/System",DemoText(@"Analysis only. System protections remain unchanged.",@"仅分析；系统保护不变。"),4)];
      NSArray *management=@[
        DemoRow(DemoText(@"Management enrollment",@"设备管理注册"),SCCategorySystem,0,@"",DemoText(@"Synthetic example: management state confirmed only by detected evidence.",@"合成示例：只根据检测证据确认管理状态。"),1),
        DemoRow(DemoText(@"External storage policy",@"外置存储策略"),SCCategorySystem,0,@"",DemoText(@"Synthetic example: observed configuration; effects may be unknown.",@"合成示例：已观察配置；实际生效状态可能未知。"),2),
        DemoRow(DemoText(@"Possible management capabilities",@"可能的管理权限"),SCCategorySystem,0,@"",DemoText(@"Potential capability is not an observed enabled restriction.",@"潜在能力并非已检测到的启用限制。"),3)];
      if(!Capture(c,1,clean,[NSString stringWithFormat:@"%@-01-cleanup.png",lang])||
         !Capture(c,2,space,[NSString stringWithFormat:@"%@-02-space.png",lang])||
         !Capture(c,7,management,[NSString stringWithFormat:@"%@-03-management.png",lang])) return 1;
    }
    [c.window orderOut:nil];return 0;
 }
}
