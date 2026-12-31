// Visual regression fixture. Real AppKit views with synthetic rows, not a live scan.
#import "../Sources/UI/SCStorageWindowController.m"
#include <math.h>
#import "SCVolumeUsage.h"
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
static void InvalidateTree(NSView *view){
    if(view.hidden)return;
    [view setNeedsDisplay:YES];
    for(NSView *child in view.subviews)InvalidateTree(child);
}
static NSBitmapImageRep *CacheView(NSView *view) {
    [view layoutSubtreeIfNeeded];InvalidateTree(view);[view displayIfNeeded];
    NSBitmapImageRep *bitmap=[view bitmapImageRepForCachingDisplayInRect:view.bounds];
    if(bitmap)[view cacheDisplayInRect:view.bounds toBitmapImageRep:bitmap];
    return bitmap;
}
static void LogWindowSize(SCStorageWindowController *c,const char *stage){
    NSWindow *w=c.window;
    fprintf(stderr,"Size %s frame=%s contentFrame=%s contentBounds=%s min=%s contentMin=%s rootFit=%s rightFit=%s tableFit=%s\n",
        stage,NSStringFromRect(w.frame).UTF8String,NSStringFromRect(w.contentView.frame).UTF8String,
        NSStringFromRect(w.contentView.bounds).UTF8String,NSStringFromSize(w.minSize).UTF8String,
        NSStringFromSize(w.contentMinSize).UTF8String,NSStringFromSize(w.contentView.fittingSize).UTF8String,
        NSStringFromSize(c.rightPane.fittingSize).UTF8String,NSStringFromSize(c.tableScroll.fittingSize).UTF8String);
}
static BOOL DarkAppearance(SCStorageWindowController *c) {
    return [[c.window.effectiveAppearance bestMatchFromAppearancesWithNames:@[NSAppearanceNameAqua,NSAppearanceNameDarkAqua]]
        isEqual:NSAppearanceNameDarkAqua];
}
static BOOL SidebarPixels(NSBitmapImageRep *bitmap,NSView *root,SCStorageWindowController *c,BOOL flipped,BOOL verbose) {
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
        // Require distinct text and background luminance in either
        // appearance; preserve the existing light-mode gate exactly.
        if(DarkAppearance(c)?(light<12||dark<60):(dark<12||light<60))all=NO;
    }
    return all;
}
static BOOL HasSidebarText(NSBitmapImageRep *bitmap,NSView *root,SCStorageWindowController *c){
    return SidebarPixels(bitmap,root,c,NO,NO)||SidebarPixels(bitmap,root,c,YES,NO);
}
// Some window-server captures return a nonnil image containing only
// transparent pixels (not a black UI). Test actual opacity separately, rather
// than incorrectly reporting missing sidebar/heading glyphs in an empty image.
static BOOL OpaqueCapture(NSBitmapImageRep *bitmap,BOOL verbose){
    if(!bitmap||bitmap.pixelsWide<100||bitmap.pixelsHigh<100)return NO;
    NSUInteger opaque=0;
    const NSUInteger nx=32,ny=24;
    for(NSUInteger j=0;j<ny;j++)for(NSUInteger i=0;i<nx;i++){
        NSInteger x=(NSInteger)((i+0.5)*bitmap.pixelsWide/nx);
        NSInteger y=(NSInteger)((j+0.5)*bitmap.pixelsHigh/ny);
        NSColor *color=[bitmap colorAtX:x y:y];
        if(color&&color.alphaComponent>=0.90)opaque++;
    }
    if(verbose)fprintf(stderr,"Capture opacity: %lu/%lu samples\n",(unsigned long)opaque,(unsigned long)(nx*ny));
    return opaque>=nx*ny*99/100;
}
static BOOL HeadingPixels(NSBitmapImageRep *bitmap,NSView *root,SCStorageWindowController *c){
    if(!bitmap)return NO;
    NSRect r=[c.heading convertRect:c.heading.bounds toView:root];
    CGFloat sx=bitmap.pixelsWide/root.bounds.size.width,sy=bitmap.pixelsHigh/root.bounds.size.height;
    for(NSUInteger flipped=0;flipped<2;flipped++){
        CGFloat low=flipped?root.bounds.size.height-NSMaxY(r):NSMinY(r);
        CGFloat high=flipped?root.bounds.size.height-NSMinY(r):NSMaxY(r);
        NSInteger y0=(NSInteger)ceil(low*sy),y1=(NSInteger)floor(high*sy);
        NSInteger x0=(NSInteger)ceil(NSMinX(r)*sx),x1=(NSInteger)floor(MIN(NSMinX(r)+350,NSMaxX(r))*sx);
        NSUInteger dark=0,light=0;
        for(NSInteger y=y0;y<y1;y++)for(NSInteger x=x0;x<x1;x++){
            if(x<0||y<0||x>=bitmap.pixelsWide||y>=bitmap.pixelsHigh)continue;
            NSColor *col=[[bitmap colorAtX:x y:y] colorUsingColorSpace:NSColorSpace.genericRGBColorSpace];
            if(!col||col.alphaComponent<0.8)continue;
            CGFloat mean=(col.redComponent+col.greenComponent+col.blueComponent)/3;
            if(mean<0.45)dark++;if(mean>0.75)light++;
        }
        if(DarkAppearance(c)?(light>30&&dark>100):(dark>30&&light>100))return YES;
    }
    fprintf(stderr,"Heading text pixels missing for %s\n",c.heading.stringValue.UTF8String);return NO;
}
static BOOL HasCapacityBar(NSBitmapImageRep *bitmap,NSView *root,SCStorageWindowController *c){
    if(![@[SCPageOverview,SCPageLarge] containsObject:c.page])return YES;
    if(!bitmap)return NO;
    NSView *bar=[c.volumeUsage valueForKey:@"bar"];
    NSRect r=[bar convertRect:bar.bounds toView:root];
    CGFloat sx=bitmap.pixelsWide/root.bounds.size.width,sy=bitmap.pixelsHigh/root.bounds.size.height;
    for(NSUInteger flipped=0;flipped<2;flipped++){
        CGFloat center=NSMidY(r);if(flipped)center=root.bounds.size.height-center;
        NSInteger y=(NSInteger)floor(center*sy);
        CGFloat ratios[]={0.2,0.61,0.85};
        BOOL pass=YES;
        for(NSUInteger i=0;i<3;i++){
            NSInteger x=(NSInteger)floor((NSMinX(r)+r.size.width*ratios[i])*sx);
            if(x<0||y<0||x>=bitmap.pixelsWide||y>=bitmap.pixelsHigh){pass=NO;break;}
            NSColor *color=[[bitmap colorAtX:x y:y] colorUsingColorSpace:NSColorSpace.genericRGBColorSpace];
            if(!color||color.alphaComponent<0.8){pass=NO;break;}
            CGFloat red=color.redComponent,green=color.greenComponent,blue=color.blueComponent;
            if(i==0&&blue-red<0.2)pass=NO;
            if(i==1&&red-blue<0.2)pass=NO;
            if(i==2&&MAX(MAX(red,green),blue)-MIN(MIN(red,green),blue)>0.20)pass=NO;
        }
        if(pass)return YES;
    }
    fprintf(stderr,"Capacity chart pixels failed; rect=%s\n",NSStringFromRect(r).UTF8String);return NO;
}
static BOOL ObservedGraphPixels(NSBitmapImageRep *bitmap,NSView *root,SCStorageWindowController *c){
    if(c.observedUsage.hidden)return YES;
    if(!bitmap)return NO;
    NSView *graph=[c.observedUsage valueForKey:@"graph"];
    NSRect rect=[graph convertRect:graph.bounds toView:root];
    CGFloat sx=bitmap.pixelsWide/root.bounds.size.width,sy=bitmap.pixelsHigh/root.bounds.size.height;
    for(NSUInteger flipped=0;flipped<2;flipped++){
        NSMutableSet *colors=[NSMutableSet set];NSUInteger colored=0;
        for(NSUInteger i=0;i<15;i++)for(NSUInteger j=0;j<5;j++){
            CGFloat px=NSMinX(rect)+(i+0.5)*rect.size.width/15;
            CGFloat py=NSMinY(rect)+(j+0.5)*rect.size.height/5;if(flipped)py=root.bounds.size.height-py;
            NSInteger x=(NSInteger)floor(px*sx),y=(NSInteger)floor(py*sy);
            if(x<0||y<0||x>=bitmap.pixelsWide||y>=bitmap.pixelsHigh)continue;
            NSColor *color=[[bitmap colorAtX:x y:y] colorUsingColorSpace:NSColorSpace.genericRGBColorSpace];
            if(!color||color.alphaComponent<0.8)continue;
            CGFloat red=color.redComponent,green=color.greenComponent,blue=color.blueComponent;
            if(MAX(MAX(red,green),blue)-MIN(MIN(red,green),blue)<0.20)continue;
            [colors addObject:@[@((NSUInteger)floor(red*4)),@((NSUInteger)floor(green*4)),@((NSUInteger)floor(blue*4))]];colored++;
        }
        if(colored>=10&&colors.count>=2)return YES;
    }
    fprintf(stderr,"Observed logical graph pixels missing: %s\n",NSStringFromRect(rect).UTF8String);return NO;
}
static BOOL VisualCapturePasses(NSBitmapImageRep *bitmap,NSView *root,SCStorageWindowController *c){
    return OpaqueCapture(bitmap,YES)&&HasSidebarText(bitmap,root,c)&&HeadingPixels(bitmap,root,c)&&
        HasCapacityBar(bitmap,root,c)&&ObservedGraphPixels(bitmap,root,c);
}
static NSBitmapImageRep *CaptureOwnWindowOnce(NSWindow *window,NSString *name) {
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
static NSBitmapImageRep *CaptureOwnWindow(NSWindow *window,NSString *name,SCStorageWindowController *c){
    NSBitmapImageRep *last=nil;
    for(NSUInteger attempt=0;attempt<3;attempt++){
        last=CaptureOwnWindowOnce(window,name);
        if(VisualCapturePasses(last,window.contentView,c))return last;
        fprintf(stderr,"Own-window capture not yet visually valid (attempt %lu): %s\n",
            (unsigned long)(attempt+1),name.UTF8String);
        // Actual window-server capture can lag behind a locale rebuild.
        // Request normal display again and wait for a presentation cycle;
        // never synthesize missing pixels.
        InvalidateTree(window.contentView);[window makeKeyAndOrderFront:nil];[window displayIfNeeded];
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.35]];
    }
    return last;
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
static BOOL Capture(SCStorageWindowController *c,NSUInteger index,NSArray *rows,NSString *name) {
    if(![c selectPageAtIndex:index])return NO;
    // Keep pending account-backed page loads from replacing synthetic rows.
    c.pageLoadGeneration++;
    if([@[SCPageOverview,SCPageLarge] containsObject:c.page]){
        NSMutableDictionary *startup=[SCVolumeUsageFromBlocks(1000000000,500,210,180) mutableCopy];
        startup[@"mountPath"]=@"/";startup[@"fileSystem"]=@"apfs";
        NSMutableDictionary *external=[SCVolumeUsageFromBlocks(1000000000,1000,700,700) mutableCopy];
        external[@"mountPath"]=@"/Volumes/Example SSD";external[@"fileSystem"]=@"exfat";
        [c.volumeUsage setVolumeRecords:@[startup,external] preferredPath:@"/" partial:NO];
        if([c.page isEqual:SCPageOverview]){
            [c setOverviewRecords:@[startup,external] partial:NO];
            if(c.rows.count!=2||![c.rows[0][@"bytes"] isEqual:@500000000000ULL]||![c.rows[1][@"allocated"] isEqual:@700000000000ULL])return NO;
            rows=c.rows;
        }else [c showObservedCategories:@{@"scope":@"/",@"logicalBytes":@120000000000ULL,@"partial":@YES,@"categoryLogicalBytes":@{@"images":@15000000000ULL,@"video":@50000000000ULL,@"audio":@5000000000ULL,@"documents":@23000000000ULL,@"apps":@13000000000ULL,@"archive":@10000000000ULL,@"other":@4000000000ULL}}];
    }
    if([c.page isEqual:SCPageSpace]){
        // Synthetic immutable, already-observed tree. Exercise the actual
        // controller's root -> child -> up -> breadcrumb path without opening
        // a real file or calling the scanner.
        NSMutableArray *rootRows=[NSMutableArray array];
        NSArray *names=@[@"Pictures",@"Movies",@"Downloads",@"Documents"];
        NSArray *sizes=@[@40000000000ULL,@32000000000ULL,@18000000000ULL,@10000000000ULL];
        NSArray *counts=@[@300,@20,@60,@120];
        for(NSUInteger i=0;i<names.count;i++){
            NSString *name=names[i];NSNumber *n=sizes[i];
            NSMutableDictionary *row=[DemoRow(name,SCCategoryDirectory,n.unsignedLongLongValue,
                [@"/" stringByAppendingPathComponent:name],DemoText(@"Synthetic observed folder.",@"合成观察目录。"),i+1) mutableCopy];
            row[@"relativeComponents"]=@[name];row[@"fileCount"]=counts[i];[rootRows addObject:[row copy]];
        }
        NSMutableArray *children=[NSMutableArray array];
        for(NSUInteger i=0;i<2;i++){
            NSString *name=i?@"2025":@"2024";uint64_t size=i?23000000000ULL:17000000000ULL;
            NSMutableDictionary *row=[DemoRow(name,SCCategoryDirectory,size,[NSString stringWithFormat:@"/Pictures/%@",name],
                DemoText(@"Synthetic child aggregate.",@"合成子目录汇总。"),i+10) mutableCopy];
            row[@"relativeComponents"]=@[@"Pictures",name];row[@"fileCount"]=@(150);[children addObject:[row copy]];
        }
        SCFileIdentity *identity=[[SCFileIdentity alloc]initWithDeviceID:1 inode:2 ownerUID:501 mode:040700 linkCount:1
            logicalBytes:0 allocatedBytes:@0 modificationTime:SCFileTimestampMake(1,1) changeTime:SCFileTimestampMake(1,1)
            birthTime:SCFileTimestampMake(1,1) hasBirthTime:YES fileFlags:0 fileKind:SCFileKindDirectory];
        fsid_t fsid={0};NSData *filesystem=[NSData dataWithBytes:&fsid length:sizeof fsid];
        NSDictionary *child=@{@"rows":[children copy],@"path":@"/Pictures",@"relativeComponents":@[@"Pictures"],
            @"logicalBytes":@40000000000ULL,@"allocatedBytes":@40000000000ULL,@"fileCount":@300,
            @"partial":@NO,@"omitted":@0,@"visited":@302,@"skipped":@0};
        c.broadSummary=@{@"mode":@(SCMetadataModeSpace),@"scope":@"/",@"rootIdentity":identity,@"rootFilesystemID":filesystem,
            @"rows":[rootRows copy],@"logicalBytes":@100000000000ULL,@"allocatedBytes":@100000000000ULL,@"uniqueFiles":@500,
            @"visited":@504,@"skipped":@0,@"omitted":@0,@"partial":@NO,@"cancelled":@NO,@"spaceTree":@{@[@"Pictures"]:child}};
        c.spaceSnapshot=SCVolumeSnapshotFromReport(c.broadSummary);
        if(!c.spaceSnapshot||![c displaySpaceBranch:@[]]||c.spaceBreadcrumb.numberOfItems!=1)return NO;
        if(![c.table isKindOfClass:NSOutlineView.class]||c.table.indentationPerLevel<18)return NO;
        id pictures=nil;
        for(NSInteger row=0;row<c.table.numberOfRows;row++){
            NSDictionary *item=[c storageResultAtRow:row];
            if([item[@"relativeComponents"] isEqual:@[@"Pictures"]]){pictures=[c.table itemAtRow:row];break;}
        }
        if(!pictures||![c.table isExpandable:pictures])return NO;
        [c.table expandItem:pictures];
        NSInteger parentRow=[c.table rowForItem:pictures];
        if(parentRow<0||parentRow+1>=c.table.numberOfRows||[c.table levelForRow:parentRow+1]<=0||
           ![[c storageResultAtRow:parentRow+1][@"relativeComponents"] isEqual:@[@"Pictures",@"2024"]])return NO;
        [c.table collapseItem:pictures];
        [c drillSpaceFolder:@[@"Pictures"]];
        if(![c.spaceParts isEqual:@[@"Pictures"]]||c.rows.count!=2||c.spaceBreadcrumb.numberOfItems!=2||!c.spaceUp.enabled)return NO;
        [c upSpaceFolder:nil];if(c.spaceParts.count||c.rows.count!=4)return NO;
        [c drillSpaceFolder:@[@"Pictures"]];
        [c.spaceBreadcrumb selectItemAtIndex:0];[c spaceBreadcrumbChanged:c.spaceBreadcrumb];
        if(c.spaceParts.count||c.rows.count!=4||!c.spaceTrend.enabled)return NO;
        if(c.spaceTabs.segmentCount!=3)return NO;
        c.spaceTabs.selectedSegment=0;[c spaceTabChanged:nil];
        if(c.tableScroll.hidden||!c.observedUsage.hidden)return NO;
        // Exercise the empty growth state without reading the account's saved snapshots.
        NSDictionary *snapshot=c.spaceSnapshot;c.spaceSnapshot=nil;
        c.spaceTabs.selectedSegment=2;[c spaceTabChanged:nil];
        if(c.growthPane.hidden||!c.tableScroll.hidden)return NO;
        c.spaceSnapshot=snapshot;
        c.spaceTabs.selectedSegment=1;[c spaceTabChanged:nil];
        if(c.observedUsage.hidden||!c.tableScroll.hidden||!c.growthPane.hidden)return NO;
        rows=c.rows;
    }
    c.rows=rows; c.diagnostics=@[]; c.summary.stringValue=DemoText(@"Synthetic sample data · UI preview",@"合成示例数据 · 界面预览");
    c.selection=[NSMutableSet set]; c.issueCount=0;
    [c filter:nil];
    if(rows.count) [c.table selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
    NSView *view=c.window.contentView;
    [c.sidebar setNeedsDisplay:YES];for(NSView *button in c.navigationButtons)[button setNeedsDisplay:YES];
    c.rightPane.needsDisplay=YES;c.heading.needsDisplay=YES;c.summary.needsDisplay=YES;
    [view setNeedsLayout:YES]; [view layoutSubtreeIfNeeded]; [c.window displayIfNeeded];
    [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
    NSRect rect=view.bounds;
    if([name containsString:@"-dark-small-"])LogWindowSize(c,"compact capture");
    if([name containsString:@"-dark-small-"]&&(!DarkAppearance(c)||
        fabs(rect.size.width-900)>1||fabs(rect.size.height-560)>1)){
        fprintf(stderr,"Minimum window expanded after page change: %s %s\n",name.UTF8String,NSStringFromRect(rect).UTF8String);return NO;
    }
    LogPane(view,"root");LogPane(c.sidebar,"navigation");LogPane(c.rightPane,"content");
    for(NSView *child in view.subviews)LogPane(child,"root child (back to front)");
    if([name containsString:@"-dark-small-"]&&rows.count){
        NSRect visibleRows=c.tableScroll.documentVisibleRect;
        if(visibleRows.size.height<c.table.rowHeight){
            fprintf(stderr,"Compact results do not fit even one complete table row: %s %s\n",
                name.UTF8String,NSStringFromRect(visibleRows).UTF8String);return NO;
        }
    }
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
    if([c.page isEqual:SCPageSpace]&&(c.spaceNavigationToolbar.hidden||
       !NSContainsRect(c.rightPane.bounds,[c.spaceNavigationToolbar convertRect:c.spaceNavigationToolbar.bounds toView:c.rightPane])||
       c.spaceBreadcrumb.numberOfItems!=1))return NO;
    if([@[SCPageLarge,SCPageSpace] containsObject:c.page]){
        if(c.observedUsage.hidden||!NSContainsRect(c.rightPane.bounds,c.observedUsage.frame)||c.observedUsage.frame.size.height<85){
            fprintf(stderr,"Observed chart geometry invalid: %s\n",name.UTF8String);return NO;
        }
    }else if(!c.observedUsage.hidden||c.observedUsage.frame.size.height>1)return NO;
    if([@[SCPageOverview,SCPageLarge] containsObject:c.page]){
        if(c.volumeUsage.hidden||!NSContainsRect(c.rightPane.bounds,c.volumeUsage.frame)||
           c.volumeUsage.frame.size.height<120||![c.volumeUsage.selectedVolume[@"total"] isEqual:@500000000000ULL]){
            fprintf(stderr,"Storage chart geometry or synthetic data invalid: %s\n",name.UTF8String);return NO;
        }
    }else if(!c.volumeUsage.hidden||c.volumeUsage.frame.size.height>1)return NO;
    NSString *prompt=SCL(@"ui.filter.by.name.path.type.status.or");
    NSSearchFieldCell *searchCell=(NSSearchFieldCell *)c.search.cell;
    if(![(searchCell.placeholderAttributedString.string?:searchCell.placeholderString) isEqual:prompt])return NO;
    if([c.page isEqual:SCPageSettings]){
        if(c.languagePopup.hidden||c.languagePopup.numberOfItems!=3||
            ![c.languagePopup.selectedItem.representedObject isEqual:SCLanguagePreference()]||
            ![c.languageLabel.stringValue isEqual:SCL(@"settings.language_label")])return NO;
    }
    if([c.page isEqual:SCPageMigration]&&
       (c.migrationSteps.hidden||c.migrationStepLabels.count!=4))return NO;
    (void)rect;
    NSBitmapImageRep *bitmap=CacheView(view);
    // Always save the actual capture before any pixel gate, even on failure.
    if(!WriteBitmap(bitmap,@"build/ui-screenshots",name))return NO;
    BOOL rootOK=VisualCapturePasses(bitmap,view,c);
    NSBitmapImageRep *native=CaptureOwnWindow(c.window,name,c);
    BOOL nativeOpaque=OpaqueCapture(native,NO);
    BOOL nativeOK=nativeOpaque&&VisualCapturePasses(native,view,c);
    // A locale rebuild or chart record change can leave a backing layer one
    // presentation cycle behind. Retry the full real content capture after
    // normal display, not just the transparency check.
    for(NSUInteger attempt=0;!rootOK&&!nativeOK&&attempt<3;attempt++){
        InvalidateTree(view);[c.window displayIfNeeded];
        [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.35]];
        bitmap=CacheView(view);
        if(!WriteBitmap(bitmap,@"build/ui-screenshots",name))return NO;
        rootOK=VisualCapturePasses(bitmap,view,c);
    }
    fprintf(stderr,"Actual root probe=%d, own-window probe=%d\n",rootOK,nativeOK);
    if(nativeOK)return WriteBitmap(native,@"build/ui-screenshots",name);
    if(rootOK&&!nativeOpaque){
        fprintf(stderr,"Own-window pixels unavailable; opaque AppKit content capture passed all visual checks: %s\n",name.UTF8String);
        return YES;
    }
    fprintf(stderr,"Full screenshot visual probe failed: %s\n",name.UTF8String);
    (void)SidebarPixels(bitmap,view,c,NO,YES);(void)SidebarPixels(bitmap,view,c,YES,YES);
    WriteBitmap(bitmap,@"build/ui-diagnostics",[name stringByAppendingString:@"-root-cache.png"]);
    NSBitmapImageRep *side=CacheView(c.sidebar);
    WriteBitmap(side,@"build/ui-diagnostics",[name stringByAppendingString:@"-sidebar-cache.png"]);
    fprintf(stderr,"Separate actual sidebar cache probe:\n");
    if(side){(void)SidebarPixels(side,c.sidebar,c,NO,YES);(void)SidebarPixels(side,c.sidebar,c,YES,YES);}
    if(native){fprintf(stderr,"Own-window capture sidebar probe:\n");(void)SidebarPixels(native,view,c,NO,YES);(void)SidebarPixels(native,view,c,YES,YES);}
    fprintf(stderr,"Visual capture criteria not met in %s; inspect native diagnostic PNGs.\n",name.UTF8String);
    return NO;
}
int main(void){
 @autoreleasepool {
    NSApplication *app=NSApplication.sharedApplication;
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];[app finishLaunching];
    SCStorageWindowController *c=[SCStorageWindowController new];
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
      [c.window makeKeyAndOrderFront:nil];[app activateIgnoringOtherApps:YES];
      [c.window displayIfNeeded];[[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.6]];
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
      NSArray *large=@[
        DemoRow(@"Holiday.mov",@"category.metadata_file",8640000000ULL,@"~/Movies/Holiday.mov",DemoText(@"Synthetic large file. No content read.",@"合成大文件。未读取内容。"),1),
        DemoRow(@"Archive.zip",@"category.metadata_file",5420000000ULL,@"~/Downloads/Archive.zip",DemoText(@"Synthetic archive metadata.",@"合成压缩文件元数据。"),2),
        DemoRow(@"Lesson.pdf",@"category.metadata_file",1200000000ULL,@"~/Documents/Lesson.pdf",DemoText(@"Synthetic document metadata.",@"合成文档元数据。"),3)];
      NSArray *overview=@[
        DemoRow(DemoText(@"Total capacity",@"总容量"),SCCategoryCapacity,500000000000ULL,@"",DemoText(@"Synthetic capacity data.",@"合成容量数据。"),1),
        DemoRow(DemoText(@"Available capacity",@"可用容量"),SCCategoryCapacity,180000000000ULL,@"",DemoText(@"Synthetic available space.",@"合成可用空间。"),2)];
      NSArray *apps=@[
        DemoRow(@"Example Editor",SCCategoryApplication,1200000000ULL,@"/Applications/Example Editor.app",DemoText(@"Synthetic application information.",@"合成应用信息。"),1),
        DemoRow(@"Example Viewer",SCCategoryApplication,460000000ULL,@"/Applications/Example Viewer.app",DemoText(@"Synthetic application information.",@"合成应用信息。"),2)];
      NSArray *developer=@[
        DemoRow(@"npm",SCCategoryDeveloper,2200000000ULL,@"~/Library/Caches/npm",DemoText(@"Synthetic tool cache metadata; no command executed.",@"合成开发工具缓存元数据；未运行命令。"),1),
        DemoRow(@"pip",SCCategoryDeveloper,960000000ULL,@"~/Library/Caches/pip",DemoText(@"Synthetic cache observation.",@"合成缓存观察。"),2)];
      NSArray *migration=@[
        DemoRow(DemoText(@"Source logical bytes",@"源逻辑大小"),SCCategoryMigration,42000000000ULL,@"~/Downloads",DemoText(@"Synthetic preflight; no copy or move.",@"合成预检；未复制或移动。"),1),
        DemoRow(DemoText(@"Destination available",@"目标可用容量"),SCCategoryMigration,600000000000ULL,@"/Volumes/Example SSD",DemoText(@"Synthetic destination status.",@"合成目标状态。"),2)];
      NSArray *custom=@[
        DemoRow(DemoText(@"Old archives",@"旧压缩文件"),SCCategoryCustomRule,0,@"~/Downloads/Example",DemoText(@"Synthetic rule. No scan started.",@"合成规则；未开始扫描。"),1),
        DemoRow(DemoText(@"Large old logs",@"较大的旧日志"),SCCategoryCustomRule,0,@"~/Documents/Example",DemoText(@"Synthetic rule.",@"合成规则。"),2)];
      NSArray *management=@[
        DemoRow(DemoText(@"Management enrollment",@"设备管理注册"),SCCategorySystem,0,@"",DemoText(@"Synthetic example: management state confirmed only by detected evidence.",@"合成示例：只根据检测证据确认管理状态。"),1),
        DemoRow(DemoText(@"External storage policy",@"外置存储策略"),SCCategorySystem,0,@"",DemoText(@"Synthetic example: observed configuration; effects may be unknown.",@"合成示例：已观察配置；实际生效状态可能未知。"),2),
        DemoRow(DemoText(@"Possible management capabilities",@"可能的管理权限"),SCCategorySystem,0,@"",DemoText(@"Potential capability is not an observed enabled restriction.",@"潜在能力并非已检测到的启用限制。"),3)];
      NSArray *settings=@[
        DemoRow(@"bundle:com.example.demo",SCCategoryProtection,0,@"",DemoText(@"Synthetic protection entry; not saved.",@"合成保护项示例，不保存。"),1),
        DemoRow(@"~/Documents/Example",SCCategoryProtection,0,@"~/Documents/Example",DemoText(@"Synthetic path protection.",@"合成路径保护示例。"),2)];
      if(!Capture(c,0,overview,[NSString stringWithFormat:@"%@-00-overview.png",lang]))all=NO;
      if(!Capture(c,1,clean,[NSString stringWithFormat:@"%@-01-cleanup.png",lang]))all=NO;
      if(!Capture(c,2,space,[NSString stringWithFormat:@"%@-02-space.png",lang]))all=NO;
      if(!Capture(c,3,large,[NSString stringWithFormat:@"%@-05-large-files.png",lang]))all=NO;
      if(!Capture(c,5,apps,[NSString stringWithFormat:@"%@-06-applications.png",lang]))all=NO;
      if(!Capture(c,7,management,[NSString stringWithFormat:@"%@-03-management.png",lang]))all=NO;
      if(!Capture(c,9,settings,[NSString stringWithFormat:@"%@-04-settings.png",lang]))all=NO;
      if(!Capture(c,10,developer,[NSString stringWithFormat:@"%@-07-developer.png",lang]))all=NO;
      if(!Capture(c,11,migration,[NSString stringWithFormat:@"%@-08-migration.png",lang]))all=NO;
      if(!Capture(c,12,custom,[NSString stringWithFormat:@"%@-09-custom-rules.png",lang]))all=NO;
    }
    // Additional minimum-window dark appearance samples in both languages.
    // They run the same geometry, chart, sidebar and heading capture gates.
    // Set a real small content size, not a scaled image of the large fixture.
    c.window.appearance=[NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    LogWindowSize(c,"before compact resize");
    [c.window setContentSize:NSMakeSize(900,560)];
    LogWindowSize(c,"after compact setContentSize");
    NSRect smallFrame=c.window.frame;
    smallFrame.origin=NSMakePoint(NSMinX(visible),NSMinY(visible));
    [c.window setFrame:smallFrame display:YES];
    LogWindowSize(c,"after compact setFrame");
    for(NSString *lang in @[SCLanguageEnglish,SCLanguageChinese]) {
        if(![c changeLanguagePreference:lang])return 1;
        LogWindowSize(c,"after compact locale rebuild");
        [c.window setContentSize:NSMakeSize(900,560)];
        LogWindowSize(c,"after compact locale resize");
        [c.window makeKeyAndOrderFront:nil];[app activateIgnoringOtherApps:YES];
        [c.window displayIfNeeded];[[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.6]];
        LogWindowSize(c,"after compact native display");
        NSSize actual=c.window.contentView.bounds.size;
        if(!DarkAppearance(c)||fabs(actual.width-900)>1||fabs(actual.height-560)>1){
            fprintf(stderr,"Dark minimum-window smoke did not attain expected appearance/size: %s.\n",NSStringFromSize(actual).UTF8String);
            return 1;
        }
        NSArray *overview=@[
            DemoRow(DemoText(@"Total capacity",@"总容量"),SCCategoryCapacity,500000000000ULL,@"",DemoText(@"Synthetic capacity data.",@"合成容量数据。"),1),
            DemoRow(DemoText(@"Available capacity",@"可用容量"),SCCategoryCapacity,180000000000ULL,@"",DemoText(@"Synthetic available space.",@"合成可用空间。"),2)];
        NSArray *large=@[
            DemoRow(@"Holiday.mov",@"category.metadata_file",8640000000ULL,@"~/Movies/Holiday.mov",DemoText(@"Synthetic large file. No content read.",@"合成大文件。未读取内容。"),1)];
        if(!Capture(c,0,overview,[NSString stringWithFormat:@"%@-dark-small-overview.png",lang]))all=NO;
        if(!Capture(c,3,large,[NSString stringWithFormat:@"%@-dark-small-large-files.png",lang]))all=NO;
    }
    [c.window orderOut:nil];return all?0:1;
 }
}
