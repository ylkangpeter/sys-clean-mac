// Visual regression fixture. Real AppKit views with synthetic rows, not a live scan.
#import "../Sources/UI/SCMainWindowController.m"
#include <math.h>
#include <stdio.h>
static NSString *DemoText(NSString *en, NSString *zh) {
    return [SCActiveLanguage() isEqual:SCLanguageChinese] ? zh : en;
}
static NSDictionary *DemoRow(NSString *name,NSString *category,uint64_t bytes,NSString *path,NSString *detail,NSUInteger ident){
    return @{@"name":name,@"category":category,@"bytes":@(bytes),@"allocated":@(bytes),
      @"modified":[NSDate dateWithTimeIntervalSince1970:1797900000],@"risk":@"—",
      @"status":DemoText(@"Read-only (sample)",@"只读（示例）"),@"path":path,@"detail":detail,
      @"id":[NSString stringWithFormat:@"%lu",(unsigned long)ident],@"preview":@NO};
}
static BOOL SidebarPixels(NSBitmapImageRep *bitmap,NSView *root,SCMainWindowController *c,BOOL flipped) {
    CGFloat sx=bitmap.pixelsWide/root.bounds.size.width,sy=bitmap.pixelsHigh/root.bounds.size.height;
    for(SCNavigationButton *button in c.navigationButtons){
        if(button.pageSelected)continue;
        NSRect r=[button convertRect:button.bounds toView:root];
        NSInteger x0=(NSInteger)ceil((NSMinX(r)+4)*sx),x1=(NSInteger)floor((NSMaxX(r)-4)*sx);
        CGFloat low=flipped?root.bounds.size.height-NSMaxY(r):NSMinY(r);
        CGFloat high=flipped?root.bounds.size.height-NSMinY(r):NSMaxY(r);
        NSInteger y0=(NSInteger)ceil((low+4)*sy),y1=(NSInteger)floor((high-4)*sy);
        NSUInteger dark=0,light=0;
        for(NSInteger y=y0;y<y1;y++)for(NSInteger x=x0;x<x1;x++){
            if(x<0||y<0||x>=bitmap.pixelsWide||y>=bitmap.pixelsHigh)continue;
            NSColor *color=[[bitmap colorAtX:x y:y] colorUsingColorSpace:NSColorSpace.genericRGBColorSpace];
            if(!color||color.alphaComponent<0.8)continue;
            CGFloat mean=(color.redComponent+color.greenComponent+color.blueComponent)/3;
            if(mean<0.45)dark++;
            if(mean>0.75)light++;
        }
        if(dark<12||light<60)return NO;
    }
    return YES;
}
static BOOL Capture(SCMainWindowController *c,NSUInteger index,NSArray *rows,NSString *name) {
    if(![c selectPageAtIndex:index])return NO;
    c.rows=rows; c.diagnostics=@[]; c.summary.stringValue=DemoText(@"Synthetic sample data · UI preview",@"合成示例数据 · 界面预览");
    c.selection=[NSMutableSet set]; c.issueCount=0;
    [c filter:nil];
    if(rows.count) [c.table selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
    NSView *view=c.window.contentView;
    [view setNeedsLayout:YES]; [view layoutSubtreeIfNeeded]; [c.window displayIfNeeded];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    NSRect rect=view.bounds;
    if(c.sidebar.frame.size.width>230||c.sidebar.frame.size.width<170||c.navigationButtons.count!=Pages().count)return NO;
    for(NSUInteger i=0;i<c.navigationButtons.count;i++){
        SCNavigationButton *button=c.navigationButtons[i];
        if(button.window!=c.window||button.hidden||NSIsEmptyRect(button.visibleRect)||
            button.frame.size.width<160||button.frame.size.height<25||
            !NSContainsRect(c.sidebar.bounds,button.frame)||![button.attributedTitle.string isEqual:SCPageLabel(Pages()[i])]||
            button.pageSelected!=(i==index))return NO;
    }
    NSString *prompt=SCL(@"ui.filter.by.name.path.type.status.or");
    NSSearchFieldCell *searchCell=(NSSearchFieldCell *)c.search.cell;
    if(![(searchCell.placeholderAttributedString.string?:searchCell.placeholderString) isEqual:prompt])return NO;
    if([c.page isEqual:SCPageSettings]){
        if(c.languagePopup.hidden||c.languagePopup.numberOfItems!=3||
            ![c.languagePopup.selectedItem.representedObject isEqual:SCLanguagePreference()]||
            ![c.languageLabel.stringValue isEqual:SCL(@"settings.language_label")])return NO;
    }
    NSBitmapImageRep *bitmap=[view bitmapImageRepForCachingDisplayInRect:rect];
    if(!bitmap)return NO;
    [view cacheDisplayInRect:rect toBitmapImageRep:bitmap];
    // Bitmap coordinate orientation differs across native implementations.
    // One consistent orientation must show dark label pixels against the light
    // surface in all nine unselected rows.
    if(!SidebarPixels(bitmap,view,c,NO)&&!SidebarPixels(bitmap,view,c,YES)){
        fprintf(stderr,"Sidebar text pixels missing in %s\n",name.UTF8String);return NO;
    }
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
      NSArray *settings=@[
        DemoRow(@"bundle:com.example.demo",SCCategoryProtection,0,@"",DemoText(@"Synthetic protection entry; not saved.",@"合成保护项示例，不保存。"),1),
        DemoRow(@"~/Documents/Example",SCCategoryProtection,0,@"~/Documents/Example",DemoText(@"Synthetic path protection.",@"合成路径保护示例。"),2)];
      if(!Capture(c,1,clean,[NSString stringWithFormat:@"%@-01-cleanup.png",lang])||
         !Capture(c,2,space,[NSString stringWithFormat:@"%@-02-space.png",lang])||
         !Capture(c,7,management,[NSString stringWithFormat:@"%@-03-management.png",lang])||
         !Capture(c,9,settings,[NSString stringWithFormat:@"%@-04-settings.png",lang])) return 1;
    }
    [c.window orderOut:nil];return 0;
 }
}
