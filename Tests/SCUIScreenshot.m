// UI capture only: reuse the unmodified controller and synthetic rows.
// No scan, file move, settings mutation or user data access.
#import "../Sources/UI/SCMainWindowController.m"
static NSDictionary *Row(NSString *name,NSString *type,uint64_t bytes,NSString *status,NSString *path,NSString *detail,NSUInteger ident){
  return @{@"name":name,@"category":type,@"bytes":@(bytes),@"allocated":@(bytes),@"modified":[NSDate dateWithTimeIntervalSince1970:1797900000],@"risk":@"—",@"status":status,@"path":path,@"detail":detail,@"id":[NSString stringWithFormat:@"%lu",(unsigned long)ident],@"preview":@NO};
}
static BOOL Capture(SCMainWindowController *c,NSUInteger index,NSArray *rows,NSString *subtitle,NSString *name){
  c.page=Pages()[index]; c.heading.stringValue=c.page;
  [c.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:index] byExtendingSelection:NO];
  c.rows=rows; c.diagnostics=@[]; c.summary.stringValue=subtitle; c.selection=[NSMutableSet set]; c.issueCount=0;
  [c filter:nil];
  if (rows.count) [c.table selectRowIndexes:[NSIndexSet indexSetWithIndex:0] byExtendingSelection:NO];
  NSView *view=c.window.contentView;
  [view setNeedsLayout:YES]; [view layoutSubtreeIfNeeded]; [c.window displayIfNeeded];
  [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.3]];
  NSRect rect=view.bounds;
  NSBitmapImageRep *bitmap=[view bitmapImageRepForCachingDisplayInRect:rect];
  if(!bitmap) return NO;
  [view cacheDisplayInRect:rect toBitmapImageRep:bitmap];
  NSData *data=[bitmap representationUsingType:NSBitmapImageFileTypePNG properties:@{}];
  NSString *path=[@"build/ui-screenshots" stringByAppendingPathComponent:name];
  if(data.length<1000) return NO;
  return [data writeToFile:path atomically:YES];
}
int main(void){
 @autoreleasepool {
  NSApplication *app=NSApplication.sharedApplication;
  [app setActivationPolicy:NSApplicationActivationPolicyRegular];[app finishLaunching];
  SCMainWindowController *c=[SCMainWindowController new];
  c.window.title=@"SysClean Mac – 示例数据"; c.window.appearance=[NSAppearance appearanceNamed:NSAppearanceNameAqua];
  [c.window setContentSize:NSMakeSize(1440,800)]; [c.window center]; [c showWindow:nil]; [c.window makeKeyAndOrderFront:nil];[app activateIgnoringOtherApps:YES];
  [[NSRunLoop currentRunLoop] runUntilDate:[NSDate dateWithTimeIntervalSinceNow:0.4]];
  BOOL ok=YES;
  ok &= Capture(c,0,@[
    Row(@"卷总容量",@"容量",512ULL*1024*1024*1024,@"只读",@"",@"示例容量，非用户真实数据。",1),
    Row(@"卷可用空间",@"容量",186ULL*1024*1024*1024,@"只读",@"",@"示例可用空间。",2)
  ],@"示例数据 · 当前账户内置卷容量（界面展示）",@"01-overview.png");
  NSMutableArray *clean=[NSMutableArray array];
  NSArray *items=@[@[@"cache.idx",@"缓存",@41287680,@"可预览（只读）"],@[@"render-cache.bin",@"缓存",@18790400,@"可预览（只读）"],@[@"update.log",@"日志",@983040,@"只读审查"],@[@"image-cache.dat",@"缓存",@10747904,@"可预览（只读）"],@[@"archived.log",@"日志",@3145728,@"只读审查"]];
  for(NSUInteger i=0;i<items.count;i++){NSArray *x=items[i];NSMutableDictionary *row=[Row(x[0],x[1],[x[2] unsignedLongLongValue],x[3],[@"~/Library/Caches/Example/" stringByAppendingString:x[0]],@"合成样本。仅登记目录内观察；实际清理禁用。",i+1) mutableCopy];row[@"preview"]=@YES;[clean addObject:row];}
  ok &= Capture(c,1,clean,@"示例数据 · 只读扫描展示",@"02-cleanup.png");
  ok &= Capture(c,2,@[
   Row(@"Example Cache",@"目录",285212672,@"已观察",@"~/Library/Caches/Example",@"仅展示已登记目录下合成文件的逻辑大小。",1),
   Row(@"Example Logs",@"目录",62914560,@"已观察",@"~/Library/Logs/Example",@"分配估计并不等于可释放空间。",2),
   Row(@"Update Cache",@"目录",33554432,@"已观察",@"~/Library/Caches/UpdateExample",@"合成示例。",3)
  ],@"示例数据 · 空间分析（只读）",@"03-space.png");
  ok &= Capture(c,5,@[
    Row(@"Example Browser",@"应用",285212672,@"应用只读",@"~/Applications/Example Browser.app",@"示例：Bundle ID com.example.browser；Intel；运行状态未知。",1),
    Row(@"Example Editor",@"应用",125829120,@"应用只读",@"/Applications/Example Editor.app",@"示例：Bundle ID com.example.editor；Universal。",2),
    Row(@"Example Utility",@"应用",25165824,@"应用只读",@"/Applications/Example Utility.app",@"示例：正常用户卸载流程，未执行操作。",3)
  ],@"示例数据 · 应用管理（只读）",@"04-applications.png");
  [c.window orderOut:nil];
  return ok?0:1;
 }
}