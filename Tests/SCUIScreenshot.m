// Visual regression fixture. Real AppKit views with synthetic rows, not a live scan.
#import "../Sources/UI/SCMainWindowController.m"
#include <math.h>
#include <stdio.h>
#import <CoreGraphics/CoreGraphics.h>
static NSString *DemoText(NSString *en, NSString *zh) {
    return [SCActiveLanguage() isEqual:SCLanguageChinese] ? zh : en;
}
static NSDictionary *DemoRow(NSString *name,NSString *category,uint64_t bytes,NSString *path,NSString *detail,NSUInteger ident){
    return @{@"name":name,@"category":category,@"bytes":@(bytes),@"allocated":@(bytes),
      @"modified":[NSDate dateWithTimeIntervalSince1970:1797900000],@"risk":@"—",
      @"status":DemoText(@"Read-only (sample)",@"只读（示例）"),@"path":path,@"detail":detail,
      @"id":[NSString stringWithFormat:@"%lu",(unsigned long)ident],@"preview":@NO};
}
static BOOL WriteBitmap(NSBitmapImageRep *bitmap,NSString *folder,NSString *name) {
    if(!bitmap)return NO;
    NSData *data=[bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
    return data.length>0&&[data writeToFile:[folder stringByAppendingPathComponent:name] atomically:YES];
}
static NSBitmapImageRep *CacheView(NSView *view) {
    [view layoutSubtreeIfNeeded];[view displayIfNeeded];
    NSBitmapImageRep *bitmap=[view bitmapImageRepForCachingDisplayInRect:view.bounds];
    if(bitmap)[view cacheDisplayInRect:view.bounds toBitmapImageRep:bitmap];
    return bitmap;
}
static BOOL SidebarPixels(NSBitmapImageRep *bitmap,NSView *root,SCMainWindowController *c,BOOL flipped,BOOL verbose) {
    if(!bitmap||root.bounds.size.width<=0||root.bounds.size.height<=0)return NO;
    CGFloat sx=bitmap.pixelsWide/root.bounds.size.width,sy=bitmap.pixelsHigh/root.bounds.size.height;
    BOOL all=YES;
    if(verbose)fprintf(stderr,"Sidebar probe bitmap=%ldx%ld samples=%ld bps=%ld root=%s flipped=%d\n",
        (long)bitmap.pixelsWide,(long)bitmap.pixelsHigh,(long)bitmap.samplesPerPixel,(long)bitmap.bitsPerSample,
        NSStringFromRect(root.bounds).UTF8String,flipped);
    for(SCNavigationButton *button in c.navigationButtons){
        if(button.pageSelected)continue;
        NSRect r=[button convertRect:button.bounds toView:root];
        NSInteger x0=(NSInteger)ceil((NSMinX(r)+4)*sx),x1=(NSInteger)floor((NSMaxX(r)-4)*sx);
        CGFloat low=flipped?root.bounds.size.height-NSMaxY(r):NSMinY(r);
        CGFloat high=flipped?root.bounds.size.height-NSMinY(r):NSMaxY(r);
        NSInteger y0=(NSInteger)ceil((low+4)*sy),y1=(NSInteger)floor((high-4)*sy);
        NSUInteger dark=0,light=0,opaque=0,invalid=0;
        CGFloat lowMean=1,highMean=0;
        for(NSInteger y=y0;y<y1;y++)for(NSInteger x=x0;x<x1;x++){
            if(x<0||y<0||x>=bitmap.pixelsWide||y>=bitmap.pixelsHigh){invalid++;continue;}
            NSColor *color=[[bitmap colorAtX:x y:y] colorUsingColorSpace:NSColorSpace.genericRGBColorSpace];
            if(!color||color.alphaComponent<0.8){invalid++;continue;}
            opaque++;
            CGFloat mean=(color.redComponent+color.greenComponent+color.blueComponent)/3;
            lowMean=MIN(lowMean,mean);highMean=MAX(highMean,mean);
            if(mean<0.45)dark++;
            if(mean>0.75)light++;
        }
        if(verbose)fprintf(stderr,"nav %ld '%s' rect=%s pixel [%ld,%ld)x[%ld,%ld) dark=%lu light=%lu opaque=%lu invalid=%lu mean %.3f..%.3f (visible=%s enabled=%d)\n",
            (long)button.tag,button.title.UTF8String,NSStringFromRect(r).UTF8String,(long)x0,(long)x1,(long)y0,(long)y1,
            (unsigned long)dark,(unsigned long)light,(unsigned long)opaque,(unsigned long)invalid,
            lowMean,highMean,NSStringFromRect(button.visibleRect).UTF8String,button.enabled);
        if(dark<12||light<60)all=NO;
    }
    return all;
}
static BOOL HasSidebarText(NSBitmapImageRep *bitmap,NSView *root,SCMainWindowController *c){
    return SidebarPixels(bitmap,root,c,NO,NO)||SidebarPixels(bitmap,root,c,YES,NO);
}
static NSBitmapImageRep *CaptureOwnWindow(NSWindow *window,NSString *name) {
    // Capture only this app's own window, never the full display or another
    // application. On a headless runner the window server may deny capture.
    if(window.windowNumber<=0)return nil;
    [window displayIfNeeded];[[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.2]];
    CGImageRef image=CGWindowListCreateImage(CGRectNull,kCGWindowListOptionIncludingWindow,
        (CGWindowID)window.windowNumber,kCGWindowImageBoundsIgnoreFraming);
    if(!image)return nil;
    NSBitmapImageRep *raw=[[NSBitmapImageRep alloc]initWithCGImage:image];
    WriteBitmap(raw,@"build/ui-diagnostics",[name stringByAppendingString:@"-native-window.png"]);
    NSRect frame=window.frame,content=[window contentRectForFrameRect:frame];
    CGFloat sx=CGImageGetWidth(image)/frame.size.width,sy=CGImageGetHeight(image)/frame.size.height;
    CGRect crop=CGRectMake(round((NSMinX(content)-NSMinX(frame))*sx),
        round((NSMaxY(frame)-NSMaxY(content))*sy),round(content.size.width*sx),round(content.size.height*sy));
    NSBitmapImageRep *cropped=nil;
    if(sx>0.5&&sy>0.5&&CGRectContainsRect(CGRectMake(0,0,CGImageGetWidth(image),CGImageGetHeight(image)),crop)){
        CGImageRef part=CGImageCreateWithImageInRect(image,crop);
        if(part){cropped=[[NSBitmapImageRep alloc]initWithCGImage:part];CGImageRelease(part);}
    }
    CGImageRelease(image);
    WriteBitmap(cropped,@"build/ui-diagnostics",[name stringByAppendingString:@"-native-content.png"]);
    return cropped;
}
static void LogPane(NSView *pane,const char *label){
    CALayer *layer=pane.layer,*presentation=layer.presentationLayer;
    fprintf(stderr,"Pane %s class=%s frame=%s bounds=%s visible=%s mask=%lu backing=%d opaque=%d layer=%s layer.frame=%s layer.bounds=%s presentation.frame=%s clips=%d\n",
        label,NSStringFromClass(pane.class).UTF8String,NSStringFromRect(pane.frame).UTF8String,
        NSStringFromRect(pane.bounds).UTF8String,NSStringFromRect(pane.visibleRect).UTF8String,
        (unsigned long)pane.autoresizingMask,pane.wantsLayer,pane.opaque,
        NSStringFromClass(layer.class).UTF8String,NSStringFromRect(layer.frame).UTF8String,
        NSStringFromRect(layer.bounds).UTF8String,NSStringFromRect(presentation.frame).UTF8String,layer.masksToBounds);
}
static BOOL Capture(SCMainWindowController *c,NSUInteger index,NSArray *rows,NSString *name) {
    if(![c selectPageAtIndex:index])return NO;
    c.rows=rows; c.diagnostics=@[]; c.summary.stringValue=DemoText(@"Synthetic sample data · UI preview",@"合成示例数据 · 界面预览");
    c.selection=[NSMutableSet set]; c.issueCount=0;
    [c filter:nil];
    if(rows.count) [c.table selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
    NSView *view=c.window.contentView;
    [c.sidebar setNeedsDisplay:YES];for(NSView *button in c.navigationButtons)[button setNeedsDisplay:YES];
    [view setNeedsLayout:YES]; [view layoutSubtreeIfNeeded]; [c.window displayIfNeeded];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    NSRect rect=view.bounds;
    LogPane(view,"root");LogPane(c.sidebar,"navigation");LogPane(c.rightPane,"content");
    for(NSView *child in view.subviews)LogPane(child,"root child (back to front)");
    if(c.sidebar.superview!=view||c.rightPane.superview!=view||
       view.subviews.lastObject!=c.sidebar||NSIntersectsRect(c.sidebar.frame,c.rightPane.frame)||
       !NSContainsRect(rect,c.sidebar.frame)||!NSContainsRect(rect,c.rightPane.frame)||
       fabs(NSMaxX(c.sidebar.frame)-NSMinX(c.rightPane.frame))>0.5||
       fabs(NSMaxX(c.rightPane.frame)-NSMaxX(rect))>0.5||
       !c.rightPane.layer.masksToBounds){
        fprintf(stderr,"Pane geometry, clipping or stacking invalid: %s\n",name.UTF8String);return NO;
    }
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
    (void)rect;
    NSBitmapImageRep *bitmap=CacheView(view);
    // Always save the actual capture before any pixel gate, even on failure.
    if(!WriteBitmap(bitmap,@"build/ui-screenshots",name))return NO;
    BOOL rootOK=HasSidebarText(bitmap,view,c);
    NSBitmapImageRep *native=CaptureOwnWindow(c.window,name);
    BOOL nativeOK=native&&HasSidebarText(native,view,c);
    fprintf(stderr,"Actual root probe=%d, own-window probe=%d\n",rootOK,nativeOK);
    if(nativeOK)return WriteBitmap(native,@"build/ui-screenshots",name);
    if(rootOK&&!native)return YES;
    fprintf(stderr,"Root cache sidebar probe failed: %s\n",name.UTF8String);
    (void)SidebarPixels(bitmap,view,c,NO,YES);(void)SidebarPixels(bitmap,view,c,YES,YES);
    WriteBitmap(bitmap,@"build/ui-diagnostics",[name stringByAppendingString:@"-root-cache.png"]);
    NSBitmapImageRep *side=CacheView(c.sidebar);
    WriteBitmap(side,@"build/ui-diagnostics",[name stringByAppendingString:@"-sidebar-cache.png"]);
    fprintf(stderr,"Separate actual sidebar cache probe:\n");
    if(side){(void)SidebarPixels(side,c.sidebar,c,NO,YES);(void)SidebarPixels(side,c.sidebar,c,YES,YES);}
    if(native){fprintf(stderr,"Own-window capture sidebar probe:\n");(void)SidebarPixels(native,view,c,NO,YES);(void)SidebarPixels(native,view,c,YES,YES);}
    fprintf(stderr,"Sidebar text pixels missing in %s; inspect native diagnostic PNGs.\n",name.UTF8String);
    return NO;
}
int main(void){
 @autoreleasepool {
    NSApplication *app=NSApplication.sharedApplication;
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];[app finishLaunching];
    SCMainWindowController *c=[SCMainWindowController new];
    c.window.appearance=[NSAppearance appearanceNamed:NSAppearanceNameAqua];
    NSScreen *screen=NSScreen.mainScreen;
    NSRect visible=screen?screen.visibleFrame:NSMakeRect(0,0,1440,800);
    CGFloat chrome=MAX(0,c.window.frame.size.height-c.window.contentView.bounds.size.height);
    NSSize fitted=NSMakeSize(MAX(900,MIN(1440,visible.size.width-16)),
        MAX(560,MIN(800,visible.size.height-chrome-16)));
    [c.window setContentSize:fitted];
    NSRect frame=c.window.frame;
    // Keep the navigation side on-screen even if a headless runner provides
    // a smaller-than-minimum desktop; avoid center() placing the whole sidebar
    // outside the visible desktop, which breaks real window capture.
    frame.origin=NSMakePoint(NSMinX(visible)+MAX(0,(visible.size.width-frame.size.width)/2),
        NSMinY(visible)+MAX(0,(visible.size.height-frame.size.height)/2));
    [c.window setFrame:frame display:YES];
    fprintf(stderr,"Screenshot display visibleFrame=%s, fittedWindow=%s, fullyVisible=%d\n",
        NSStringFromRect(visible).UTF8String,NSStringFromRect(c.window.frame).UTF8String,
        NSContainsRect(visible,c.window.frame));
    [c showWindow:nil];
    [c.window makeKeyAndOrderFront:nil];[app activateIgnoringOtherApps:YES];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.4]];
    BOOL all=YES;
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
      if(!Capture(c,1,clean,[NSString stringWithFormat:@"%@-01-cleanup.png",lang]))all=NO;
      if(!Capture(c,2,space,[NSString stringWithFormat:@"%@-02-space.png",lang]))all=NO;
      if(!Capture(c,7,management,[NSString stringWithFormat:@"%@-03-management.png",lang]))all=NO;
      if(!Capture(c,9,settings,[NSString stringWithFormat:@"%@-04-settings.png",lang]))all=NO;
    }
    [c.window orderOut:nil];return all?0:1;
 }
}
