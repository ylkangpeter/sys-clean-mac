#import <time.h>
#import <Cocoa/Cocoa.h>
#import <sys/stat.h>
#import <limits.h>
#import <stdlib.h>
#import <string.h>
@interface App : NSObject <NSApplicationDelegate, NSTableViewDataSource, NSTableViewDelegate>
@property(strong) NSWindow *window;
@property(strong) NSTableView *table;
@property(strong) NSTextField *status;
@property(strong) NSButton *scanButton;
@property(strong) NSButton *trashButton;
@property(strong) NSMutableArray *items;
@end
@implementation App
- (void)applicationDidFinishLaunching:(NSNotification *)note {
	self.items = [NSMutableArray array];
	self.window = [[NSWindow alloc] initWithContentRect:NSMakeRect(0,0,900,600) styleMask:(NSWindowStyleMaskTitled|NSWindowStyleMaskClosable|NSWindowStyleMaskMiniaturizable|NSWindowStyleMaskResizable) backing:NSBackingStoreBuffered defer:NO];
	self.window.title = @"SysClean Mac - 只读预览";
	[self.window center];
	NSView *view = self.window.contentView;
	self.scanButton = [[NSButton alloc] initWithFrame:NSMakeRect(20,20,120,32)];
	self.scanButton.title = @"扫描";
	self.scanButton.target = self; self.scanButton.action = @selector(scan:);
	[view addSubview:self.scanButton];
	self.trashButton = [[NSButton alloc] initWithFrame:NSMakeRect(150,20,160,32)];
	self.trashButton.title = @"在 Finder 中查看";
	self.trashButton.target = self; self.trashButton.action = @selector(reveal:);
	[view addSubview:self.trashButton];
	self.status = [[NSTextField alloc] initWithFrame:NSMakeRect(320,20,560,32)];
	self.status.editable = NO; self.status.bordered = NO; self.status.drawsBackground = NO;
	self.status.autoresizingMask = NSViewWidthSizable;
	self.status.stringValue = @"只读：扫描 30 天前的用户缓存和日志";
	[view addSubview:self.status];
	NSScrollView *scroll = [[NSScrollView alloc] initWithFrame:NSMakeRect(20,65,860,515)];
	scroll.autoresizingMask = NSViewWidthSizable|NSViewHeightSizable;
	scroll.hasVerticalScroller = YES; scroll.hasHorizontalScroller = YES;
	self.table = [[NSTableView alloc] initWithFrame:scroll.bounds];
	NSArray *ids = @[@"kind",@"path",@"size",@"date"];
	NSArray *labels = @[@"分类",@"路径",@"字节（逻辑大小）",@"修改时间"];
	CGFloat widths[] = {80,500,130,150};
	for (NSUInteger i=0; i<ids.count; i++) { NSTableColumn *c = [[NSTableColumn alloc] initWithIdentifier:ids[i]]; c.title = labels[i]; c.width = widths[i]; [self.table addTableColumn:c]; }
	self.table.dataSource = self; self.table.delegate = self;
	scroll.documentView = self.table; [view addSubview:scroll];
	[self.window makeKeyAndOrderFront:nil]; [NSApp activateIgnoringOtherApps:YES];
	}
	- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication *)sender { return YES; }
	- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView { return (NSInteger)self.items.count; }
	- (id)tableView:(NSTableView *)tableView objectValueForTableColumn:(NSTableColumn *)column row:(NSInteger)row { if (row<0 || (NSUInteger)row>=self.items.count) return @""; return self.items[(NSUInteger)row][column.identifier]; }
- (void)scan:(id)sender {
self.scanButton.enabled = NO; self.trashButton.enabled = NO;
self.status.stringValue = @"扫描中（只读）…";
dispatch_async(dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0), ^{ [self performScan]; });
}
- (void)performScan {
NSMutableArray *found = [NSMutableArray array];
__block NSUInteger errors = 0;
BOOL truncated = NO;
NSString *home = [NSHomeDirectory() stringByResolvingSymlinksInPath];
for (NSString *rel in @[@"Library/Caches", @"Library/Logs"]) {
NSString *root = [home stringByAppendingPathComponent:rel];
struct stat rs;
if (![[root stringByResolvingSymlinksInPath] isEqualToString:root] || lstat(root.fileSystemRepresentation, &rs) != 0 || !S_ISDIR(rs.st_mode)) { errors++; continue; }
NSURL *rootURL = [NSURL fileURLWithPath:root isDirectory:YES];
NSDirectoryEnumerator *e = [[NSFileManager defaultManager] enumeratorAtURL:rootURL includingPropertiesForKeys:nil options:(NSDirectoryEnumerationSkipsPackageDescendants|NSDirectoryEnumerationSkipsHiddenFiles) errorHandler:^BOOL(NSURL *url, NSError *error) { errors++; return YES; }];
if (!e) { errors++; continue; }
for (NSURL *url in e) {
struct stat st;
if (lstat(url.path.fileSystemRepresentation, &st) != 0) { errors++; continue; }
if (st.st_dev != rs.st_dev || S_ISLNK(st.st_mode)) { [e skipDescendants]; continue; }
if (!S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_mtime > time(NULL) - 30*24*60*60) continue;
if (![url.path hasPrefix:[root stringByAppendingString:@"/"]]) { errors++; continue; }
NSString *kind = [rel hasSuffix:@"Caches"] ? @"缓存" : @"日志";
NSString *size = [NSString stringWithFormat:@"%lld", (long long)st.st_size];
NSString *date = [[NSDate dateWithTimeIntervalSince1970:st.st_mtime] description];
[found addObject:@{@"kind":kind, @"path":url.path, @"size":size, @"date":date}];
if (found.count >= 10000) { truncated = YES; break; }
}
if (truncated) break;
}
dispatch_async(dispatch_get_main_queue(), ^{ self.items = found; [self.table reloadData]; self.status.stringValue = [NSString stringWithFormat:@"只读：%lu 项，%lu 个错误%@", (unsigned long)found.count, (unsigned long)errors, truncated ? @"；达到上限" : @""]; self.scanButton.enabled = YES; self.trashButton.enabled = YES; });
}
- (void)reveal:(id)sender { NSInteger row = self.table.selectedRow; if (row < 0 || (NSUInteger)row >= self.items.count) return; [[NSWorkspace sharedWorkspace] selectFile:self.items[(NSUInteger)row][@"path"] inFileViewerRootedAtPath:@""]; }
@end
int main(int argc, const char *argv[]) { @autoreleasepool { NSApplication *app = [NSApplication sharedApplication]; [app setActivationPolicy:NSApplicationActivationPolicyRegular]; static App *delegate; delegate = [[App alloc] init]; app.delegate = delegate; [app run]; } return 0; }
