// Exercise real AppKit layout and controller state without loading private records.
#import "SCStorage.h"
#import "SCStorageWindowController.h"
#import "SCIndex.h"
#import "SCLanguage.h"
#import "SCThresholdSettingsView.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
// Inject only a synthetic index generation at the real controller entry
// point. SCIndexTests independently exercise real SQLite/traversal status.
// Never open the test account's protection store or native history here.
static SCIndexScanStatus FixtureIndexStatus;
static BOOL FixtureIndexQueryFailed;
static NSDictionary *FixtureIndexQuery(SCIndexScanStatus expected,NSUInteger offset,NSString *query){
    if(FixtureIndexQueryFailed||!SCIndexStatusCanBrowse(expected))return nil;
    NSMutableArray *matches=[NSMutableArray array];
    for(NSUInteger i=0;i<205;i++){
        NSString *name=[NSString stringWithFormat:@"file%03lu",(unsigned long)i];
        if(query.length&&[name rangeOfString:query options:NSCaseInsensitiveSearch].location==NSNotFound)continue;
        [matches addObject:@{@"name":name,@"path":[@"/example/" stringByAppendingString:name],@"bytes":@1,@"preview":@NO}];
    }
    NSUInteger count=matches.count;
    NSArray *page=offset<count?[matches subarrayWithRange:NSMakeRange(offset,MIN((NSUInteger)200,count-offset))]:@[];
    return @{@"count":@(count),@"rows":page,@"summary":@{}};
}
static NSArray *FixtureIndexScan(NSURL *directory,SCCancellationToken *token,NSArray *protections,SCIndexScanStatus *status,void (^issue)(NSString *)){
    (void)directory;(void)token;(void)protections;
    *status=FixtureIndexStatus;
    // Deliberately vary human text independently of the typed status.
    if(status->completion!=SCIndexCompletionComplete)issue(SCBilingual(@"[覆盖受限] 测试文本",@"[Incomplete] Synthetic diagnostic"));
    return FixtureIndexQuery(*status,0,@"")[@"rows"]?:@[];
}
#define SCLoadSavedProtections() (@[@"name:*.backup"])
#define SCLoadProtections() (@[])
#define SCAppendHistory(entry,error) ((void)(entry),(void)(error),YES)
#define SCIndexScanWithStatus(dir,token,policy,status,issue) FixtureIndexScan(dir,token,policy,status,issue)
#define SCIndexQuery(status,offset,query) FixtureIndexQuery(status,offset,query)
#define SCReadHistory(error) ((void)(error), @[@{@"page":@"系统清理",@"count":@1}])
#import "../Sources/UI/SCMainWindowController.m"
#undef SCLoadSavedProtections
#undef SCLoadProtections
#undef SCAppendHistory
#undef SCIndexScanWithStatus
#undef SCIndexQuery
#undef SCReadHistory

static void TestThresholdValidation(void){
    SCThresholdSettingsView *view=[[SCThresholdSettingsView alloc]initWithFrame:NSMakeRect(0,0,500,150)];
    [view setLargeMiB:100 duplicateMiB:1];
    NSTextField *large=[view valueForKey:@"largeField"];
    NSTextField *duplicate=[view valueForKey:@"duplicateField"];
    __block BOOL saved=NO;
    view.valuesSaved=^(NSInteger largeMiB,NSInteger duplicateMiB){(void)largeMiB;(void)duplicateMiB;saved=YES;};
    large.stringValue=@"101";duplicate.stringValue=@"0";
    [view save:nil];assert(!saved);
    duplicate.stringValue=@"1.5";
    [view save:nil];assert(!saved);
}

static BOOL PrimaryVisible(NSBitmapImageRep *bm,NSView *root,NSTextField *heading,BOOL dark){
    if(!bm||bm.pixelsWide<900||bm.pixelsHigh<450)return NO;
    NSUInteger opaque=0;
    for(NSUInteger y=0;y<12;y++)for(NSUInteger x=0;x<16;x++){
        NSColor *color=[bm colorAtX:(NSInteger)((x+.5)*bm.pixelsWide/16) y:(NSInteger)((y+.5)*bm.pixelsHigh/12)];
        if(color&&color.alphaComponent>.9)opaque++;
    }
    if(opaque<180){fprintf(stderr,"Primary opacity %lu/192\n",(unsigned long)opaque);return NO;}
    NSRect r=[heading convertRect:heading.bounds toView:root];
    CGFloat sx=bm.pixelsWide/root.bounds.size.width,sy=bm.pixelsHigh/root.bounds.size.height;
    for(NSUInteger flip=0;flip<2;flip++){
        CGFloat lo=flip?root.bounds.size.height-NSMaxY(r):NSMinY(r);
        CGFloat hi=flip?root.bounds.size.height-NSMinY(r):NSMaxY(r);
        NSUInteger black=0,white=0;
        for(NSInteger y=floor(lo*sy);y<ceil(hi*sy);y++)for(NSInteger x=floor(NSMinX(r)*sx);x<ceil(MIN(NSMaxX(r),NSMinX(r)+280)*sx);x++){
            if(x<0||y<0||x>=bm.pixelsWide||y>=bm.pixelsHigh)continue;
            NSColor *c=[[bm colorAtX:x y:y] colorUsingColorSpace:NSColorSpace.genericRGBColorSpace];
            if(!c||c.alphaComponent<.8)continue;
            CGFloat v=(c.redComponent+c.greenComponent+c.blueComponent)/3;
            if(v<.45)black++;if(v>.75)white++;
        }
        if(dark?(white>30&&black>100):(black>30&&white>100))return YES;
    }
    fprintf(stderr,"Primary heading contrast missing\n");return NO;
}
static void InvalidatePrimary(NSView *v){if(v.hidden)return;v.needsDisplay=YES;for(NSView *child in v.subviews)InvalidatePrimary(child);}
static NSBitmapImageRep *CapturePrimaryOwnWindow(NSWindow *w){
    if(w.windowNumber<=0)return nil;
    CGImageRef image=CGWindowListCreateImage(CGRectNull,kCGWindowListOptionIncludingWindow,(CGWindowID)w.windowNumber,kCGWindowImageBoundsIgnoreFraming);
    if(!image)return nil;
    NSRect frame=w.frame,content=[w contentRectForFrameRect:frame];
    CGFloat sx=CGImageGetWidth(image)/frame.size.width,sy=CGImageGetHeight(image)/frame.size.height;
    CGRect crop=CGRectMake(round((NSMinX(content)-NSMinX(frame))*sx),round((NSMaxY(frame)-NSMaxY(content))*sy),round(content.size.width*sx),round(content.size.height*sy));
    NSBitmapImageRep *bm=nil;
    if(sx>.5&&sy>.5&&CGRectContainsRect(CGRectMake(0,0,CGImageGetWidth(image),CGImageGetHeight(image)),crop)){
        CGImageRef part=CGImageCreateWithImageInRect(image,crop);if(part){bm=[[NSBitmapImageRep alloc]initWithCGImage:part];CGImageRelease(part);}
    }
    CGImageRelease(image);return bm;
}
static void CapturePrimarySamples(SCMainWindowController *controller){
    if(!getenv("SYSCLEAN_CAPTURE_PRIMARY")||strcmp(getenv("SYSCLEAN_CAPTURE_PRIMARY"),"1"))return;
    NSWindow *window=controller.window;
    NSString *folder=@"build/ui-primary-screenshots";
    assert([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:NULL]);
    NSString *original=SCLanguagePreference();
    for(NSString *lang in @[SCLanguageEnglish,SCLanguageChinese]){
        assert(SCSetLanguagePreference(lang));
        [controller selectNavigationPage:@"系统清理"];
        controller.page=@"系统清理";[controller loadPage];
        controller.rows=@[
          @{@"name":@"sample-large.zip",@"path":@"/example/Downloads/sample-large.zip",@"category":@"个人文件",@"bytes":@237654321,@"allocated":@237654321,@"risk":@"需核对",@"status":@"手动选择",@"preview":@YES,@"id":@"sample-1"},
          @{@"name":@"资料-保留.backup",@"path":@"/example/Documents/资料-保留.backup",@"category":@"个人文件",@"bytes":@123456,@"protected":@YES,@"status":@"已保护",@"preview":@NO,@"id":@"sample-2"},
          @{@"name":@"example.log",@"path":@"/example/Logs/example.log",@"category":@"日志",@"bytes":@1234567,@"status":@"只读",@"preview":@NO,@"id":@"sample-3"}];
        [controller filter:nil];
        for(NSString *mode in @[@"light",@"dark"]){
            window.appearance=[NSAppearance appearanceNamed:[mode isEqual:@"dark"]?NSAppearanceNameDarkAqua:NSAppearanceNameAqua];
            for(NSValue *size in @[[NSValue valueWithSize:window.minSize],[NSValue valueWithSize:NSMakeSize(1240,780)]]){
                [window setFrame:(NSRect){window.frame.origin,size.sizeValue} display:YES];
                NSView *root=window.contentView;
                [root layoutSubtreeIfNeeded];InvalidatePrimary(root);[window makeKeyAndOrderFront:nil];[window displayIfNeeded];
                [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.2]];
                NSBitmapImageRep *bm=[root bitmapImageRepForCachingDisplayInRect:root.bounds];
                if(bm)[root cacheDisplayInRect:root.bounds toBitmapImageRep:bm];
                BOOL dark=[mode isEqual:@"dark"];
                if(!PrimaryVisible(bm,root,controller.heading,dark)){
                    for(NSUInteger attempt=0;attempt<3;attempt++){
                        InvalidatePrimary(root);[window displayIfNeeded];[[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.3]];
                        bm=CapturePrimaryOwnWindow(window);
                        if(PrimaryVisible(bm,root,controller.heading,dark))break;
                    }
                }
                assert(PrimaryVisible(bm,root,controller.heading,dark));
                NSData *png=[bm representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
                NSString *file=[NSString stringWithFormat:@"primary-%@-%@-%ld.png",lang,mode,(long)size.sizeValue.width];
                assert(png.length>1000&&[png writeToFile:[folder stringByAppendingPathComponent:file] atomically:YES]);
            }
        }
    }
    window.appearance=nil;
    assert(SCSetLanguagePreference(original));
}

static BOOL WaitForIndexUI(BOOL (^condition)(void)){
    NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:5];
    while(!condition()&&deadline.timeIntervalSinceNow>0)
        [NSRunLoop.currentRunLoop runUntilDate:[NSDate dateWithTimeIntervalSinceNow:.02]];
    return condition();
}
static void TestResultOutline(SCMainWindowController *controller){
    controller.page=@"重复文件";[controller loadPage];
    controller.rows=@[
        @{@"name":@"one",@"category":@"copies",@"duplicateGroup":@"group",@"id":@"one",@"bytes":@10,@"preview":@YES},
        @{@"name":@"two",@"category":@"copies",@"duplicateGroup":@"group",@"id":@"two",@"bytes":@10,@"preview":@YES},
        @{@"name":@"three",@"category":@"copies",@"duplicateGroup":@"group",@"id":@"three",@"bytes":@10,@"preview":@YES}];
    [controller filter:nil];
    assert([controller.table isKindOfClass:NSOutlineView.class]);
    assert(!controller.batchBar.hidden&&controller.batchSummary.stringValue.length);
    assert(controller.table.indentationPerLevel>=18&&controller.resultRoots.count==1);
    id group=controller.resultRoots.firstObject;
    assert([controller.table isItemExpanded:group]&&controller.table.numberOfRows==4);
    NSTableColumn *nameColumn=[controller.table tableColumnWithIdentifier:@"name"];
    NSString *groupTitle=[controller tableView:controller.table objectValueForTableColumn:nameColumn row:0];
    assert([groupTitle isEqual:@"group (3)"]);
    assert([controller.table levelForRow:1]>[controller.table levelForRow:0]);
    assert([[controller resultAtRow:1][@"id"] isEqual:@"one"]);
    [controller.table selectRowIndexes:[NSIndexSet indexSetWithIndex:1] byExtendingSelection:NO];
    controller.details.string=@"sentinel";
    [controller outlineViewSelectionDidChange:[NSNotification notificationWithName:NSOutlineViewSelectionDidChangeNotification object:controller.table]];
    assert([controller.details.string containsString:@"one"]);
    [controller.table collapseItem:group];assert(controller.table.numberOfRows==1);
    [controller.table expandItem:group];assert(controller.table.numberOfRows==4);
    NSInteger column=[controller.table columnWithIdentifier:@"pick"];
    NSTableCellView *cell=[controller.table viewAtColumn:column row:0 makeIfNecessary:YES];
    NSButton *button=(NSButton *)cell.subviews.firstObject;
    assert([button isKindOfClass:NSButton.class]);button.state=NSControlStateValueOn;
    [controller resultCheckboxChanged:button];assert(controller.selection.count==2);
    cell=[controller.table viewAtColumn:column row:0 makeIfNecessary:YES];
    button=(NSButton *)cell.subviews.firstObject;button.state=NSControlStateValueOff;
    [controller resultCheckboxChanged:button];assert(controller.selection.count==0);
}
static void TestIndexPaging(SCMainWindowController *controller){
    NSString *before=SCLanguagePreference();
    for(NSString *lang in @[SCLanguageEnglish,SCLanguageChinese]){
        assert(SCSetLanguagePreference(lang));
        for(NSNumber *completion in @[@(SCIndexCompletionLimited),@(SCIndexCompletionPartial)]){
            FixtureIndexStatus=(SCIndexScanStatus){.completion=completion.unsignedIntegerValue,.excluded=1,
                .unavailable=[completion unsignedIntegerValue]==SCIndexCompletionPartial?1:0,
                .totalIndexed=205,.totalKnown=YES,.committed=YES};
            FixtureIndexQueryFailed=NO;
            controller.page=@"全盘索引";[controller loadPage];
            [controller startScanDirectory:[NSURL fileURLWithPath:@"/example"]];
            assert(WaitForIndexUI(^BOOL{return !controller.busy&&controller.indexReady&&controller.indexCount==205;}));
            assert(controller.rows.count==200&&controller.next.enabled&&!controller.previous.enabled&&controller.preview.hidden);
            assert(controller.partial==([completion unsignedIntegerValue]==SCIndexCompletionPartial));
            [controller changeIndexPage:controller.next];
            assert(WaitForIndexUI(^BOOL{return controller.offset==200&&controller.rows.count==5;}));
            assert(controller.previous.enabled&&!controller.next.enabled);
            // Search after a partial scan uses all 205 indexed entries, not
            // only the 5 presently shown or the first 200.
            controller.search.stringValue=@"file204";
            [controller controlTextDidChange:[NSNotification notificationWithName:NSControlTextDidChangeNotification object:controller.search]];
            assert(WaitForIndexUI(^BOOL{return controller.indexCount==1&&controller.rows.count==1;}));
            assert([controller.rows.firstObject[@"name"] isEqual:@"file204"]);
            FixtureIndexQueryFailed=YES;
            [controller changeIndexPage:nil];
            assert(WaitForIndexUI(^BOOL{return !controller.indexReady;}));
            assert(!controller.rows.count&&!controller.next.enabled&&!controller.previous.enabled&&controller.partial);
        }
        for(NSNumber *completion in @[@(SCIndexCompletionFailed),@(SCIndexCompletionCancelled)]){
            FixtureIndexQueryFailed=NO;FixtureIndexStatus=(SCIndexScanStatus){.completion=completion.unsignedIntegerValue};
            controller.page=@"全盘索引";[controller loadPage];
            [controller startScanDirectory:[NSURL fileURLWithPath:@"/example"]];
            assert(WaitForIndexUI(^BOOL{return !controller.busy;}));
            assert(!controller.indexReady&&!controller.rows.count&&controller.partial&&!controller.next.enabled);
        }
    }
    assert(SCSetLanguagePreference(before));
}
int main(void){@autoreleasepool{
    [NSApplication sharedApplication];
    TestThresholdValidation();
    SCMainWindowController *controller=[SCMainWindowController new];
    NSWindow *window=controller.window;
    assert(window&&controller.table.accessibilityLabel.length&&controller.search.accessibilityLabel.length);
    assert(NavigationGroups().count==4);
    NSUInteger expandedCount=[controller navigationRows].count;
    assert(![controller tableView:controller.sidebar shouldSelectRow:0]);
    assert([controller navigationRows].count<expandedCount);
    assert(![controller tableView:controller.sidebar shouldSelectRow:0]);
    assert([controller navigationRows].count==expandedCount);
    BOOL collapsed=controller.sidebarCollapsed;
    [controller toggleSidebar:nil];
    assert(controller.sidebarCollapsed!=collapsed);
    assert(fabs(controller.sidebarBackground.frame.size.width-(controller.sidebarCollapsed?64:208))<1);
    if(controller.sidebarCollapsed){
        assert([[controller.language itemAtIndex:0].title isEqual:SCBilingual(@"自动",@"Auto")]);
        assert([[controller.language itemAtIndex:2].title isEqual:@"EN"]);
    }
    [controller toggleSidebar:nil];controller.sidebarManuallyToggled=NO;
    assert(controller.overviewMetrics.count==3);
    [controller showWindow:nil];TestResultOutline(controller);
    for(NSString *top in Pages())for(NSString *page in Sections(top))@autoreleasepool{
        controller.page=page;[controller loadPage];
        assert([controller.heading.stringValue isEqual:SCText(page)]);
        assert(controller.section.indexOfSelectedItem==(NSInteger)[Sections(page) indexOfObject:page]);
        assert(!controller.selection.count&&!controller.preview.enabled&&!controller.search.stringValue.length);
        assert(controller.next.hidden==![page isEqual:@"全盘索引"]);
        assert(!controller.language.hidden&&controller.language.superview==controller.sidebarBackground);
        if([page isEqual:@"概览"])assert(controller.search.hidden);
        if([page isEqual:@"设置"]||[page isEqual:@"历史记录"])
            assert(WaitForIndexUI(^BOOL{return controller.rows.count==1;}));
        for(NSValue *size in @[[NSValue valueWithSize:window.minSize],[NSValue valueWithSize:NSMakeSize(1320,840)]]){
            [window setFrame:(NSRect){NSZeroPoint,size.sizeValue} display:NO];
            [window.contentView layoutSubtreeIfNeeded];
            assert(controller.table.enclosingScrollView.frame.size.height>0);
            assert(controller.sidebar.enclosingScrollView.frame.size.width<=208);
            assert(controller.table.enclosingScrollView.frame.size.width>=window.contentView.bounds.size.width-250);
            if(!controller.search.hidden){
                assert(controller.search.frame.size.width>0);
                assert(!NSIntersectsRect(controller.search.frame,controller.table.enclosingScrollView.frame));
            }
            [(SCAdaptiveOutlineView *)controller.table sc_fitColumnsToViewport];
            CGFloat columnWidth=0;NSUInteger count=0;
            for(NSTableColumn *column in controller.table.tableColumns)if(!column.hidden){columnWidth+=column.width;count++;}
            CGFloat spacing=count>1?(count-1)*controller.table.intercellSpacing.width:0;
            assert(fabs(columnWidth+spacing-controller.table.enclosingScrollView.contentView.bounds.size.width)<3);
        }
    }
    controller.page=@"系统清理";[controller loadPage];
    controller.rows=@[@{@"name":@"sample.backup",@"path":@"/example/sample.backup",@"protected":@YES,@"preview":@NO}];
    [controller filter:nil];
    assert(controller.visible.count==1);
    assert(![controller tableView:controller.table shouldEditTableColumn:[controller.table tableColumnWithIdentifier:@"pick"] row:0]);
    controller.search.stringValue=@"unrelated";[controller filter:nil];assert(!controller.visible.count);
    controller.page=@"全盘索引";[controller loadPage];
    controller.rows=@[@{@"name":@"file",@"path":@"/example/file",@"preview":@NO}];
    [controller filter:nil];
    [controller.table selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
    [controller updateControls];assert(controller.preview.hidden&&!controller.tools.hidden&&controller.tools.enabled);
    TestIndexPaging(controller);
    controller.busy=YES;[controller updateControls];
    assert(!controller.tools.enabled&&!controller.scan.enabled&&!controller.locate.enabled);
    // The two live controllers share one language preference and refuse a
    // cross-window switch while either window is working.
    SCStorageWindowController *storage=[SCStorageWindowController new];
    [controller showWindow:nil];[storage showWindow:nil];
    NSString *beforeLanguage=SCLanguagePreference();
    NSString *nextLanguage=[beforeLanguage isEqual:SCLanguageChinese]?SCLanguageEnglish:SCLanguageChinese;
    assert(![storage changeLanguagePreference:nextLanguage]);
    assert([SCLanguagePreference() isEqual:beforeLanguage]);
    controller.busy=NO;[controller updateControls];
    assert([storage changeLanguagePreference:nextLanguage]);
    assert([SCLanguagePreference() isEqual:nextLanguage]);
    assert([controller.heading.stringValue isEqual:SCText(controller.page)]);
    assert(controller.language.indexOfSelectedItem==([nextLanguage isEqual:SCLanguageChinese]?1:2));
    assert([storage changeLanguagePreference:beforeLanguage]);
    // Cross-window settings event invalidates any stale selection. The test
    // sends only the notification, not writes to the account protection list.
    [controller.selection addObject:@"fixture-selected"];
    [NSNotificationCenter.defaultCenter postNotificationName:SCProtectionDidChangeNotification object:nil];
    assert(controller.selection.count==0);
    [storage.window orderOut:nil];
    CapturePrimarySamples(controller);
    [window orderOut:nil];
}return 0;}
