// Exercise real AppKit layout and controller state without loading private records.
#import "SCStorage.h"
#include <assert.h>
#define SCLoadSavedProtections() (@[@"name:*.backup"])
#define SCReadHistory(error) ((void)(error), @[@{@"page":@"系统清理",@"count":@1}])
#import "../Sources/UI/SCMainWindowController.m"
#undef SCLoadSavedProtections
#undef SCReadHistory

void SCManageSelection(NSWindow *w, NSString *p, NSArray *rows, NSDictionary *item, void (^refresh)(void)){
    (void)w;(void)p;(void)rows;(void)item;(void)refresh;abort();
}
void SCShowMigration(NSWindow *w,void (^refresh)(void)){(void)w;(void)refresh;abort();}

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
    [window orderOut:nil];
}return 0;}
