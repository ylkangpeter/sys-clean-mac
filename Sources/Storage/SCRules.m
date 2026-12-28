#import "SCRules.h"
#import "SCStorage.h"
#import "SCLanguage.h"
#include <fnmatch.h>
#include <math.h>

static NSString * const RulesKey=@"SCCustomRulesV1";
static BOOL ValidRule(id r) {
    if(![r isKindOfClass:NSDictionary.class])return NO;
    for(NSString *k in @[@"name",@"directory",@"include",@"exclude"])if(![r[k] isKindOfClass:NSString.class]||[r[k] length]>4096)return NO;
    NSString *dir=r[@"directory"];
    if(![r[@"name"] length]||![dir hasPrefix:@"/"]||![dir isEqual:dir.stringByStandardizingPath])return NO;
    if([r count]!=8)return NO;
    for(NSString *k in @[@"minAgeDays",@"minBytes",@"maxBytes",@"recursive"]){
        if(![r[k] isKindOfClass:NSNumber.class])return NO;
        double n=[r[k] doubleValue];if(!isfinite(n)||n<0||floor(n)!=n||n>9007199254740991.0)return NO;
    }
    if([r[@"recursive"] integerValue]>1)return NO;
    return [r[@"maxBytes"] unsignedLongLongValue]==0||[r[@"maxBytes"] unsignedLongLongValue]>=[r[@"minBytes"] unsignedLongLongValue];
}
BOOL SCValidateRules(id rules){
    if(![rules isKindOfClass:NSArray.class]||[rules count]>100)return NO;
    for(id rule in rules)if(!ValidRule(rule))return NO;
    return YES;
}
static BOOL GlobMatches(NSString *patterns,NSString *relative) {
    for(NSString *raw in [patterns componentsSeparatedByString:@","]){
        NSString *pattern=[raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if(!pattern.length)continue;
        NSString *target=[pattern containsString:@"/"]?relative:relative.lastPathComponent;
        if(fnmatch(pattern.fileSystemRepresentation,target.fileSystemRepresentation,FNM_PATHNAME)==0)return YES;
    }return NO;
}
BOOL SCRuleMatches(NSDictionary *rule,NSDictionary *file){
    if(!ValidRule(rule)||![file isKindOfClass:NSDictionary.class])return NO;
    NSString *path=file[@"path"],*root=rule[@"directory"];
    if(![path isKindOfClass:NSString.class]||![path isEqual:path.stringByStandardizingPath])return NO;
    NSString *prefix=[root isEqual:@"/"]?@"/": [root stringByAppendingString:@"/"];
    if(![path hasPrefix:prefix]||path.length<=prefix.length)return NO;
    NSString *relative=[path substringFromIndex:prefix.length];
    if(![rule[@"recursive"] boolValue]&&[relative containsString:@"/"])return NO;
    NSString *include=rule[@"include"],*exclude=rule[@"exclude"];
    if(include.length&&!GlobMatches(include,relative))return NO;
    if(exclude.length&&GlobMatches(exclude,relative))return NO;
    NSNumber *bytes=file[@"bytes"];if(![bytes isKindOfClass:NSNumber.class]||bytes.doubleValue<0)return NO;
    unsigned long long size=bytes.unsignedLongLongValue, min=[rule[@"minBytes"] unsignedLongLongValue],max=[rule[@"maxBytes"] unsignedLongLongValue];
    if(size<min||(max&&size>max))return NO;
    double days=[rule[@"minAgeDays"] doubleValue];
    if(days>0){NSDate *modified=file[@"modified"];if(![modified isKindOfClass:NSDate.class]||[modified timeIntervalSinceNow]>-days*86400.0)return NO;}
    return YES;
}
static NSTextField *Field(NSRect frame,NSString *value){NSTextField *f=[[NSTextField alloc]initWithFrame:frame];f.stringValue=value?:@"";return f;}
static void Label(NSView *view,NSString *text,CGFloat y){NSTextField *l=[NSTextField labelWithString:text];l.frame=NSMakeRect(0,y,160,24);[view addSubview:l];}
static void Error(NSString *message){NSAlert *a=[NSAlert new];a.messageText=message;[a runModal];}
static NSArray *LegacyRules(void){
    id rules=SCStoredPreferenceSection(@"legacyRules",RulesKey);
    if(!rules)return @[];
    return SCValidateRules(rules)?rules:nil;
}
NSArray *SCLoadRules(void){return LegacyRules()?:@[];}
static BOOL SaveRules(NSArray *rules){return LegacyRules()!=nil&&SCValidateRules(rules)&&SCSetPreferenceSection(@"legacyRules",rules);}
static NSDictionary *EditRule(NSDictionary *old){
    NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"编辑自定义规则",@"Edit custom rule");
    a.informativeText=SCBilingual(@"目录为绝对路径。多个 glob 用逗号分隔；空包含条件匹配所有文件。大小以字节为单位，最大值 0 表示不限。",@"Enter an absolute directory. Separate globs with commas; an empty include matches all files. Sizes are bytes; maximum 0 means unlimited.");
    NSView *v=[[NSView alloc]initWithFrame:NSMakeRect(0,0,530,265)];
    NSArray *keys=@[@"name",@"directory",@"include",@"exclude",@"minAgeDays",@"minBytes",@"maxBytes"];
    NSArray *labels=@[SCBilingual(@"名称",@"Name"),SCBilingual(@"目录",@"Directory"),SCBilingual(@"包含 glob",@"Include globs"),SCBilingual(@"排除 glob",@"Exclude globs"),SCBilingual(@"最小天数",@"Minimum age (days)"),SCBilingual(@"最小字节",@"Minimum bytes"),SCBilingual(@"最大字节",@"Maximum bytes")];
    NSMutableArray *fields=[NSMutableArray array];
    for(NSUInteger i=0;i<keys.count;i++){CGFloat y=235-i*29;Label(v,labels[i],y);id value=old[keys[i]];NSTextField *f=Field(NSMakeRect(165,y,365,24),value?[value description]:(i>=4?@"0":@""));[v addSubview:f];[fields addObject:f];}
    NSButton *recursive=[NSButton checkboxWithTitle:SCBilingual(@"递归子目录",@"Include subdirectories") target:nil action:nil];recursive.frame=NSMakeRect(165,0,300,24);recursive.state=(!old||[old[@"recursive"] boolValue])?NSControlStateValueOn:NSControlStateValueOff;[v addSubview:recursive];
    a.accessoryView=v;[a addButtonWithTitle:SCBilingual(@"保存",@"Save")];[a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    while([a runModal]==NSAlertFirstButtonReturn){
        NSMutableDictionary *r=[NSMutableDictionary dictionary];for(NSUInteger i=0;i<4;i++)r[keys[i]]=[fields[i] stringValue];
        BOOL numbers=YES;for(NSUInteger i=4;i<7;i++){NSString *s=[fields[i] stringValue];NSScanner *scanner=[NSScanner scannerWithString:s];unsigned long long n=0;long long signedN=0;if(!s.length||![scanner scanLongLong:&signedN]||!scanner.isAtEnd||signedN<0)numbers=NO;else n=(unsigned long long)signedN;r[keys[i]]=@(n);}
        r[@"recursive"]=@(recursive.state==NSControlStateValueOn);
        if(numbers&&ValidRule(r))return r;
        Error(SCBilingual(@"请填写有效名称、标准绝对路径和非负整数；最大值不能小于最小值。",@"Enter a name, standardized absolute path and nonnegative integers; maximum must be at least minimum."));
    }return nil;
}
void SCShowRules(NSWindow *parent,void (^run)(NSURL *,NSDictionary *)){
    (void)parent;NSMutableArray *rules=[LegacyRules() mutableCopy];
    if(!rules){Error(SCBilingual(@"旧格式规则存储损坏；没有进行修改。",@"Legacy rule storage is damaged; no changes were made."));return;}
    for(;;){NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"自定义清理规则（旧格式）",@"Custom cleaning rules (legacy format)");a.informativeText=SCBilingual(@"运行规则会扫描目录；清理仍需在结果中单独确认。旧格式和另一窗口的严格规则保留各自定义，不会自动转换筛选语义。",@"Run a rule to scan its directory; review and confirm cleaning in the results. Legacy rules and the other window’s stricter rules retain their own definitions; matching semantics are not automatically converted.");
        NSPopUpButton *popup=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(0,0,480,28) pullsDown:NO];for(NSDictionary *r in rules)[popup addItemWithTitle:[NSString stringWithFormat:@"%@ — %@",r[@"name"],r[@"directory"]]];if(!rules.count)[popup addItemWithTitle:SCBilingual(@"没有规则",@"No rules")];a.accessoryView=popup;
        [a addButtonWithTitle:SCBilingual(@"运行",@"Run")];[a addButtonWithTitle:SCBilingual(@"新建",@"New")];[a addButtonWithTitle:SCBilingual(@"编辑",@"Edit")];[a addButtonWithTitle:SCBilingual(@"删除",@"Delete")];[a addButtonWithTitle:SCBilingual(@"关闭",@"Close")];
        NSModalResponse result=[a runModal];NSInteger i=popup.indexOfSelectedItem;
        if(result==NSAlertFirstButtonReturn&&rules.count&&i>=0&&(NSUInteger)i<rules.count){NSDictionary *r=rules[(NSUInteger)i];run([NSURL fileURLWithPath:r[@"directory"] isDirectory:YES],r);return;}
        if(result==NSAlertSecondButtonReturn){NSDictionary *r=EditRule(nil);if(r&&rules.count<100){[rules addObject:r];if(!SaveRules(rules))Error(SCBilingual(@"无法保存规则。",@"Could not save rules."));}}
        else if(result==NSAlertThirdButtonReturn&&rules.count&&i>=0&&(NSUInteger)i<rules.count){NSDictionary *r=EditRule(rules[(NSUInteger)i]);if(r){rules[(NSUInteger)i]=r;if(!SaveRules(rules))Error(SCBilingual(@"无法保存规则。",@"Could not save rules."));}}
        else if(result==NSAlertThirdButtonReturn+1&&rules.count&&i>=0&&(NSUInteger)i<rules.count){[rules removeObjectAtIndex:(NSUInteger)i];if(!SaveRules(rules))Error(SCBilingual(@"无法保存规则。",@"Could not save rules."));}
        else if(result==NSAlertThirdButtonReturn+2||result==NSModalResponseCancel)return;
    }
}
static NSString *HistoryLine(NSDictionary *row){
    NSMutableArray *parts=[NSMutableArray array];
    for(NSString *key in @[@"timestamp",@"page",@"result",@"path",@"detail"]){
        NSString *value=row[key];
        if(![value isKindOfClass:NSString.class]||!value.length)continue;
        [parts addObject:[key isEqual:@"page"]?SCText(value):value];
    }
    if(row[@"count"])[parts addObject:[NSString stringWithFormat:SCBilingual(@"%@ 项，%@ 项跳过或出错",@"%@ items, %@ skipped or failed"),row[@"count"],row[@"issues"]?:@0]];
    return [parts componentsJoinedByString:@"  ·  "];
}
static NSArray *FilteredHistory(NSArray *rows,NSString *query){
    if(!query.length)return rows;NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *row in rows)if([HistoryLine(row) rangeOfString:query options:NSCaseInsensitiveSearch].location!=NSNotFound||[[row description] rangeOfString:query options:NSCaseInsensitiveSearch].location!=NSNotFound)[out addObject:row];return out;
}
static void ExportHistory(NSArray *rows){
    NSSavePanel *panel=[NSSavePanel savePanel];panel.nameFieldStringValue=@"SysClean-history-redacted.csv";panel.allowedFileTypes=@[@"csv"];if([panel runModal]!=NSModalResponseOK)return;
    // Redact *all* free text, not only the path field. Legacy detail, page,
    // result or nested values may carry private data.
    NSString *error=nil;
    if(!SCExportHistoryCSV(SCRedactedHistory(rows),NO,panel.URL,&error))
        Error(error?:SCBilingual(@"导出失败。请选择新的本地文件名。",@"Export failed. Choose a new local filename."));
}
void SCShowHistoryTools(NSWindow *parent,void (^refresh)(void)){
    (void)parent;NSString *query=@"";
    for(;;){NSString *error=nil;NSArray *rows=SCReadHistory(&error);NSArray *filtered=FilteredHistory(rows,query);
        NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"历史记录",@"History");a.informativeText=error?:[NSString stringWithFormat:SCBilingual(@"显示 %lu / %lu 条记录",@"Showing %lu of %lu records"),(unsigned long)filtered.count,(unsigned long)rows.count];
        NSView *v=[[NSView alloc]initWithFrame:NSMakeRect(0,0,600,310)];NSTextField *field=Field(NSMakeRect(0,280,600,24),query);field.placeholderString=SCBilingual(@"输入筛选文字并选择筛选",@"Enter text and choose Filter");[v addSubview:field];
        NSScrollView *scroll=[[NSScrollView alloc]initWithFrame:NSMakeRect(0,0,600,270)];scroll.hasVerticalScroller=YES;NSTextView *text=[[NSTextView alloc]initWithFrame:scroll.bounds];text.editable=NO;text.selectable=YES;text.font=[NSFont monospacedSystemFontOfSize:11 weight:NSFontWeightRegular];NSMutableString *content=[NSMutableString string];for(NSDictionary *r in filtered)[content appendFormat:@"%@\n\n",HistoryLine(r)];text.string=content;scroll.documentView=text;[v addSubview:scroll];a.accessoryView=v;
        [a addButtonWithTitle:SCBilingual(@"筛选",@"Filter")];[a addButtonWithTitle:SCBilingual(@"导出脱敏 CSV",@"Export redacted CSV")];[a addButtonWithTitle:SCBilingual(@"清除全部",@"Clear all")];[a addButtonWithTitle:SCBilingual(@"关闭",@"Close")];NSModalResponse action=[a runModal];query=field.stringValue;
        if(action==NSAlertFirstButtonReturn)continue;
        if(action==NSAlertSecondButtonReturn){ExportHistory(FilteredHistory(rows,query));continue;}
        if(action==NSAlertThirdButtonReturn){NSAlert *confirm=[NSAlert new];confirm.messageText=SCBilingual(@"清除全部历史记录？",@"Clear all history?");confirm.informativeText=SCBilingual(@"此操作无法撤销。",@"This cannot be undone.");[confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[confirm addButtonWithTitle:SCBilingual(@"清除",@"Clear")];if([confirm runModal]==NSAlertSecondButtonReturn){NSString *err=nil;if(!SCClearHistory(&err))Error(err?:SCBilingual(@"清除失败。",@"Clear failed."));else if(refresh)refresh();}continue;}
        return;
    }
}

static BOOL SCWriteJSON(id value, NSString *name){
    NSError *error=nil;NSData *data=[NSJSONSerialization dataWithJSONObject:value options:NSJSONWritingPrettyPrinted error:&error];
    if(!data){Error(error.localizedDescription?:SCBilingual(@"无法生成 JSON。",@"Could not create JSON."));return NO;}
    NSSavePanel *panel=[NSSavePanel savePanel];panel.nameFieldStringValue=name;panel.allowedFileTypes=@[@"json"];
    if([panel runModal]!=NSModalResponseOK)return NO;
    NSString *problem=nil;
    if(!SCExportPrivateJSON(data,panel.URL,&problem)){Error(problem?:SCBilingual(@"导出失败。",@"Export failed."));return NO;}return YES;
}
static void SCImportRules(void){
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.allowedFileTypes=@[@"json"];panel.canChooseDirectories=NO;panel.allowsMultipleSelection=NO;panel.resolvesAliases=NO;
    if([panel runModal]!=NSModalResponseOK)return;
    NSString *problem=nil;NSData *data=SCImportPrivateJSON(panel.URL,&problem);
    if(!data){Error(problem?:SCBilingual(@"文件不可读取或超过 1 MB。",@"File is unreadable or exceeds 1 MB."));return;}
    NSError *error=nil;
    id archive=data?[NSJSONSerialization JSONObjectWithData:data options:0 error:&error]:nil;
    if(![archive isKindOfClass:NSDictionary.class]||[archive count]!=2||![archive[@"version"] isEqual:@1]||!SCValidateRules(archive[@"rules"])){Error(SCBilingual(@"规则文件格式无效。",@"Invalid rule file."));return;}
    NSArray *current=LegacyRules();
    if(!current){Error(SCBilingual(@"旧格式规则存储损坏；未导入。",@"Legacy rule storage is damaged; import was not performed."));return;}
    NSMutableArray *merged=[current mutableCopy];
    for(NSDictionary *rule in archive[@"rules"]){
        BOOL same=NO;
        for(NSDictionary *old in merged)if([old[@"name"] isEqual:rule[@"name"]]){
            if(![old isEqual:rule]){Error(SCBilingual(@"导入规则名称冲突；未修改现有规则。",@"Conflicting rule names; existing rules were not changed."));return;}
            same=YES;break;
        }
        if(!same)[merged addObject:rule];
    }
    if(!SCValidateRules(merged)){Error(SCBilingual(@"合并后规则超出上限。",@"Merged rules exceed the limit."));return;}
    NSAlert *confirm=[NSAlert new];confirm.messageText=SCBilingual(@"合并自定义规则？",@"Merge custom rules?");
    confirm.informativeText=[NSString stringWithFormat:SCBilingual(@"将新增 %lu 条旧格式规则，保留原有规则。",@"Add %lu legacy-format rules, preserving existing rules."),(unsigned long)(merged.count-current.count)];
    [confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[confirm addButtonWithTitle:SCBilingual(@"合并",@"Merge")];
    if([confirm runModal]==NSAlertSecondButtonReturn&&(![LegacyRules() isEqual:current]||!SaveRules(merged)))Error(SCBilingual(@"规则已更改或无法保存；请重新导入。",@"Rules changed or could not be saved; import again."));
}
void SCApplyAppearance(void){
    NSString *theme=[NSUserDefaults.standardUserDefaults stringForKey:@"SCTheme"];
    NSAppearance *appearance=nil;
    if([theme isEqualToString:@"light"])appearance=[NSAppearance appearanceNamed:NSAppearanceNameAqua];
    else if([theme isEqualToString:@"dark"])appearance=[NSAppearance appearanceNamed:NSAppearanceNameDarkAqua];
    NSApplication.sharedApplication.appearance=appearance;
}
void SCShowPreferences(NSWindow *parent, void (^refresh)(void)){
    (void)parent;
    for(;;){
        NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"偏好设置",@"Preferences");
        a.informativeText=SCBilingual(@"启用自动保留后才按天数清理旧记录；容量上限用于写入维护。导出的历史 JSON 只包含时间戳与计数，不含路径或详情。",@"Age-based history pruning applies only when automatic retention is enabled; capacity applies during write maintenance. Exported history JSON contains only timestamps and counts, not paths or details.");
        NSView *v=[[NSView alloc]initWithFrame:NSMakeRect(0,0,420,100)];
        Label(v,SCBilingual(@"保留天数（1–3650）",@"Retention days (1–3650)"),72);
        NSTextField *days=Field(NSMakeRect(190,72,220,24),[NSString stringWithFormat:@"%lu",(unsigned long)SCHistoryDays()]);[v addSubview:days];
        Label(v,SCBilingual(@"容量 MiB（1–16）",@"Capacity MiB (1–16)"),42);
        NSTextField *capacity=Field(NSMakeRect(190,42,220,24),[NSString stringWithFormat:@"%lu",(unsigned long)(SCHistoryCapacity()/(1024*1024))]);[v addSubview:capacity];
        Label(v,SCBilingual(@"外观",@"Appearance"),12);NSPopUpButton *theme=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(190,12,220,24) pullsDown:NO];
        [theme addItemsWithTitles:@[SCBilingual(@"跟随系统",@"System"),SCBilingual(@"浅色",@"Light"),SCBilingual(@"深色",@"Dark")]];
        NSString *selected=[NSUserDefaults.standardUserDefaults stringForKey:@"SCTheme"];[theme selectItemAtIndex:[selected isEqual:@"light"]?1:([selected isEqual:@"dark"]?2:0)];[v addSubview:theme];a.accessoryView=v;
        [a addButtonWithTitle:SCBilingual(@"保存",@"Save")];[a addButtonWithTitle:SCBilingual(@"导入旧格式规则",@"Import legacy rules")];[a addButtonWithTitle:SCBilingual(@"导出旧格式规则",@"Export legacy rules")];[a addButtonWithTitle:SCBilingual(@"导出历史 JSON",@"Export history JSON")];[a addButtonWithTitle:SCBilingual(@"关闭",@"Close")];
        NSModalResponse action=[a runModal];
        if(action==NSAlertFirstButtonReturn){
            NSScanner *ds=[NSScanner scannerWithString:days.stringValue],*cs=[NSScanner scannerWithString:capacity.stringValue];long long d=0,c=0;
            if(![ds scanLongLong:&d]||!ds.isAtEnd||![cs scanLongLong:&c]||!cs.isAtEnd||d<1||d>3650||c<1||c>16||!SCSetHistoryLimits((NSUInteger)d,(NSUInteger)c*1024*1024)){Error(SCBilingual(@"请填写有效的保留天数和容量。",@"Enter valid retention and capacity values."));continue;}
            NSArray *themes=@[@"system",@"light",@"dark"];NSInteger index=theme.indexOfSelectedItem;if(index<0||index>2)index=0;
            [NSUserDefaults.standardUserDefaults setObject:themes[(NSUInteger)index] forKey:@"SCTheme"];SCApplyAppearance();if(refresh)refresh();return;
        }
        if(action==NSAlertSecondButtonReturn){SCImportRules();continue;}
        if(action==NSAlertThirdButtonReturn){
            NSArray *rules=LegacyRules();if(!rules){Error(SCBilingual(@"旧格式规则存储损坏；无法导出。",@"Legacy rule storage is damaged; could not export."));continue;}
            SCWriteJSON(@{@"version":@1,@"rules":rules},@"SysClean-legacy-rules.json");continue;
        }
        if(action==NSAlertThirdButtonReturn+1){NSString *error=nil;NSArray *history=SCReadHistory(&error);if(error){Error(error);continue;}SCWriteJSON(@{@"version":@1,@"history":SCRedactedHistory(history)},@"SysClean-history-redacted.json");continue;}
        return;
    }
}
