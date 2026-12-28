// Exercise real AppKit layout and controller state without loading private records.
#import "SCStorage.h"
#import "SCStorageWindowController.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#define SCLoadSavedProtections() (@[@"name:*.backup"])
#define SCReadHistory(error) ((void)(error), @[@{@"page":@"系统清理",@"count":@1}])
#import "../Sources/UI/SCMainWindowController.m"
#undef SCLoadSavedProtections
#undef SCReadHistory

static void CapturePrimarySamples(SCMainWindowController *controller){
    if(!getenv("SYSCLEAN_CAPTURE_PRIMARY")||strcmp(getenv("SYSCLEAN_CAPTURE_PRIMARY"),"1"))return;
    NSWindow *window=controller.window;
    NSString *folder=@"build/ui-primary-screenshots";
    assert([NSFileManager.defaultManager createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:nil error:NULL]);
    NSString *original=SCLanguagePreference();
    for(NSString *lang in @[SCLanguageEnglish,SCLanguageChinese]){
        assert(SCSetLanguagePreference(lang));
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
                [root layoutSubtreeIfNeeded];[root setNeedsDisplay:YES];[window displayIfNeeded];
                NSBitmapImageRep *bm=[root bitmapImageRepForCachingDisplayInRect:root.bounds];
                assert(bm&&bm.pixelsWide>=900&&bm.pixelsHigh>=450);
                [root cacheDisplayInRect:root.bounds toBitmapImageRep:bm];
                NSUInteger opaque=0;
                for(NSUInteger y=0;y<12;y++)for(NSUInteger x=0;x<16;x++){
                    NSColor *color=[bm colorAtX:(NSInteger)((x+.5)*bm.pixelsWide/16) y:(NSInteger)((y+.5)*bm.pixelsHigh/12)];
                    if(color&&color.alphaComponent>.9)opaque++;
                }
                assert(opaque>=180);
                NSData *png=[bm representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
                NSString *file=[NSString stringWithFormat:@"primary-%@-%@-%ld.png",lang,mode,(long)size.sizeValue.width];
                assert(png.length>1000&&[png writeToFile:[folder stringByAppendingPathComponent:file] atomically:YES]);
            }
        }
    }
    window.appearance=nil;
    assert(SCSetLanguagePreference(original));
}

int main(void){@autoreleasepool{
    [NSApplication sharedApplication];
    SCMainWindowController *controller=[SCMainWindowController new];
    NSWindow *window=controller.window;
    assert(window&&controller.table.accessibilityLabel.length&&controller.search.accessibilityLabel.length);
    for(NSString *top in Pages())for(NSString *page in Sections(top))@autoreleasepool{
        controller.page=page;[controller loadPage];
        assert([controller.heading.stringValue isEqual:SCText(page)]);
        assert(controller.section.indexOfSelectedItem==(NSInteger)[Sections(page) indexOfObject:page]);
        assert(!controller.selection.count&&!controller.preview.enabled&&!controller.search.stringValue.length);
        assert(controller.next.hidden==![page isEqual:@"全盘索引"]);
        assert(controller.language.hidden==![page isEqual:@"设置"]);
        if([page isEqual:@"设置"]||[page isEqual:@"历史记录"])assert(controller.rows.count==1);
        for(NSValue *size in @[[NSValue valueWithSize:window.minSize],[NSValue valueWithSize:NSMakeSize(1320,840)]]){
            [window setFrame:(NSRect){NSZeroPoint,size.sizeValue} display:NO];
            [window.contentView layoutSubtreeIfNeeded];
            assert(controller.table.enclosingScrollView.frame.size.height>0);
            assert(controller.search.frame.size.width>0);
            assert(!NSIntersectsRect(controller.search.frame,controller.table.enclosingScrollView.frame));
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
    CapturePrimarySamples(controller);
    [storage.window orderOut:nil];
    [window orderOut:nil];
}return 0;}
