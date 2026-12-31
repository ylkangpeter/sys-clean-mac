- (NSDictionary *)resultAtRow:(NSInteger)row {
    if(row<0||row>=self.table.numberOfRows)return nil;
    SCMainResultNode *node=[self.table itemAtRow:row];
    return node.children.count?nil:node.row;
}
- (NSTableRowView *)outlineView:(NSOutlineView *)outline rowViewForItem:(id)item {
    SCOutlineRowView *view=[SCOutlineRowView new];
    view.hierarchyLevel=[outline levelForItem:item];view.hierarchyIndent=outline.indentationPerLevel;
    NSInteger column=[outline columnWithIdentifier:@"name"];
    view.hierarchyOrigin=column>=0?NSMinX([outline rectOfColumn:column]):0;
    return view;
}
- (NSInteger)outlineView:(NSOutlineView *)outline numberOfChildrenOfItem:(id)item {
    (void)outline;return (NSInteger)(item?[(SCMainResultNode *)item children].count:self.resultRoots.count);
}
- (id)outlineView:(NSOutlineView *)outline child:(NSInteger)index ofItem:(id)item {
    (void)outline;NSArray *items=item?[(SCMainResultNode *)item children]:self.resultRoots;
    return index>=0&&(NSUInteger)index<items.count?items[(NSUInteger)index]:nil;
}
- (BOOL)outlineView:(NSOutlineView *)outline isItemExpandable:(id)item {
    (void)outline;return [(SCMainResultNode *)item children].count>0;
}
- (BOOL)outlineView:(NSOutlineView *)outline shouldSelectItem:(id)item {
    (void)outline;return ![(SCMainResultNode *)item children].count;
}
- (NSView *)outlineView:(NSOutlineView *)outline viewForTableColumn:(NSTableColumn *)column item:(id)item {
    return [self tableView:outline viewForTableColumn:column row:[outline rowForItem:item]];
}
- (void)rebuildResultTree {
    NSMutableArray *roots=[NSMutableArray array];NSMutableDictionary *groups=[NSMutableDictionary dictionary];
    BOOL duplicates=[self.page isEqual:@"重复文件"]||[self.page isEqual:@"相似照片"];
    BOOL grouped=duplicates||[self.page isEqual:@"系统清理"]||SpecialCleanup(self.page)||[self.page isEqual:@"开发工具"]||[self.page isEqual:@"开发环境"];
    for(NSDictionary *row in self.visible){
        NSString *key=[self.page isEqual:@"相似照片"]?row[@"category"]:(duplicates?row[@"duplicateGroup"]:row[@"category"]);
        if(!grouped||![key isKindOfClass:NSString.class]||!key.length)key=nil;
        SCMainResultNode *leaf=[SCMainResultNode new];leaf.row=row;
        if(!key){[roots addObject:leaf];continue;}
        SCMainResultNode *group=groups[key];
        if(!group){group=[SCMainResultNode new];group.children=[NSMutableArray array];groups[key]=group;[roots addObject:group];}
        [group.children addObject:leaf];
    }
    for(SCMainResultNode *group in groups.allValues){
        uint64_t total=0;for(SCMainResultNode *child in group.children){uint64_t n=[child.row[@"bytes"] unsignedLongLongValue];total=UINT64_MAX-total<n?UINT64_MAX:total+n;}
        NSDictionary *first=group.children.firstObject.row;
        NSString *name=duplicates?(first[@"duplicateGroup"]?:first[@"category"]):first[@"category"];
        group.row=@{@"name":name?:@"—",@"bytes":@(total),@"count":@(group.children.count),@"scGroup":@YES};
    }
    self.resultRoots=roots;[self.table reloadData];
    for(SCMainResultNode *node in roots)if(node.children.count)[self.table expandItem:node];
}
- (BOOL)tableView:(NSTableView *)tv shouldSelectRow:(NSInteger)row {
    if(tv!=self.sidebar)return YES;
    NSArray *rows=[self navigationRows];if(row<0||(NSUInteger)row>=rows.count)return NO;
    NSDictionary *entry=rows[(NSUInteger)row];
    if(!entry[@"page"]){
        NSUInteger group=[entry[@"group"] unsignedIntegerValue];
        NSString *selectedPage=nil;NSInteger previous=self.sidebar.selectedRow;
        if(previous>=0&&(NSUInteger)previous<rows.count)selectedPage=rows[(NSUInteger)previous][@"page"];
        self.updatingNavigation=YES;
        if([self.collapsedGroups containsIndex:group])[self.collapsedGroups removeIndex:group];else [self.collapsedGroups addIndex:group];
        [self.sidebar deselectAll:nil];[self.sidebar reloadData];
        NSArray *updated=[self navigationRows];
        for(NSUInteger i=0;i<updated.count;i++)if(selectedPage&&[updated[i][@"page"] isEqual:selectedPage]){
            [self.sidebar selectRowIndexes:[NSIndexSet indexSetWithIndex:i] byExtendingSelection:NO];break;
        }
        self.updatingNavigation=NO;return NO;
    }
    return !self.busy&&(!self.embeddedPane||self.embeddedPane.hidden||[self.embeddedStorage canChangeLanguage]);
}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tv{return tv==self.sidebar?(NSInteger)[self navigationRows].count:(NSInteger)self.visible.count;}
- (id)tableView:(NSTableView *)tv objectValueForTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.sidebar){
        NSArray *rows=[self navigationRows];if(row<0||(NSUInteger)row>=rows.count)return @"";
        NSDictionary *entry=rows[(NSUInteger)row];NSString *key=entry[@"page"];
        if(!key)return [NSString stringWithFormat:@"%@ %@",[self.collapsedGroups containsIndex:[entry[@"group"] unsignedIntegerValue]]?@"▸":@"▾",self.sidebarCollapsed?@"":entry[@"title"]];
        NSString *label=[key isEqual:@"rules"]?SCBilingual(@"白名单与规则",@"Allowlist & Rules"):
            SCText(@{@"系统清理":SCBilingual(@"智能清理",@"Smart Cleanup"),@"空间分析":SCBilingual(@"空间管理",@"Space Management"),@"启动项":SCBilingual(@"启动与后台",@"Startup & Background")}[key]?:key);
        NSArray *icons=@[@"◉",@"✦",@"▣",@"◈",@"▤",@"▧",@"⇢",@"▣",@"▦",@"◷",@"⌘",@"☁",@"⚙",@"◇",@"▱",@"◷",@"⚙"];
        NSUInteger item=0;for(NSDictionary *group in NavigationGroups())for(NSString *page in group[@"items"]){if([page isEqual:key])goto foundIcon;item++;}
foundIcon:
        return self.sidebarCollapsed?icons[MIN(item,icons.count-1)]:[NSString stringWithFormat:@"    %@  %@",icons[MIN(item,icons.count-1)],label];
    }
    NSDictionary *r=[(SCMainResultNode *)[self.table itemAtRow:row] row];NSString *k=col.identifier;
    if([r[@"scGroup"] boolValue]&&[k isEqual:@"name"])return [NSString stringWithFormat:@"%@ (%@)",SCText(r[@"name"]),r[@"count"]];
    if([r[@"scGroup"] boolValue]&&[k isEqual:@"pick"]){
        SCMainResultNode *node=[self.table itemAtRow:row];NSUInteger eligible=0,selected=0;
        for(SCMainResultNode *child in node.children)if([child.row[@"preview"] boolValue]&&[child.row[@"id"] isKindOfClass:NSString.class]){eligible++;if([self.selection containsObject:child.row[@"id"]])selected++;}
        return @(eligible&&selected>0);
    }
    if([k isEqual:@"category"]&&[r[k] hasPrefix:@"category."])return SCRowCategoryLabel(r);
    if([k isEqual:@"pick"])return @([self.selection containsObject:r[@"id"]?:@""]);
    if([k isEqual:@"bytes"]||[k isEqual:@"allocated"])return SizeText(r[k]);
    if([k isEqual:@"modified"])return DateText(r[k]);
    if([k isEqual:@"path"]||([k isEqual:@"name"]&&[r[@"path"] length]&&![self.page isEqual:@"历史记录"]))return r[k]?:@"—";
    return SCText(r[k]?:@"—");
}
- (NSView *)tableView:(NSTableView *)tv viewForTableColumn:(NSTableColumn *)column row:(NSInteger)row {
    if(!column||row<0)return nil;
    BOOL sidebar=tv==self.sidebar;
    if(!sidebar&&(NSUInteger)row>=(NSUInteger)self.table.numberOfRows)return nil;
    NSString *identifier=[NSString stringWithFormat:@"%@.%@",sidebar?@"navigation":@"result",column.identifier];
    NSTableCellView *cell=[tv makeViewWithIdentifier:identifier owner:self];
    BOOL pick=!sidebar&&[column.identifier isEqual:@"pick"];
    BOOL badge=!sidebar&&([column.identifier isEqual:@"risk"]||[column.identifier isEqual:@"status"]);
    if(!cell){
        cell=[[NSTableCellView alloc]initWithFrame:NSMakeRect(0,0,column.width,tv.rowHeight)];cell.identifier=identifier;
        if(pick){
            NSButton *button=[NSButton checkboxWithTitle:@"" target:self action:@selector(resultCheckboxChanged:)];
            button.frame=NSMakeRect(10,3,22,tv.rowHeight-6);button.autoresizingMask=NSViewMaxXMargin;
            [cell addSubview:button];
        }else{
            if(badge){
                NSBox *box=[[NSBox alloc]initWithFrame:NSInsetRect(cell.bounds,2,4)];
                box.identifier=@"badge";box.boxType=NSBoxCustom;box.borderWidth=0;box.cornerRadius=9;
                box.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;[cell addSubview:box];
            }
            if(sidebar){
                NSImageView *icon=[[NSImageView alloc]initWithFrame:NSMakeRect(7,5,18,18)];
                icon.identifier=@"navigationIcon";icon.imageScaling=NSImageScaleProportionallyDown;[cell addSubview:icon];
            }
            NSTextField *label=[NSTextField labelWithString:@""];
            label.frame=NSInsetRect(cell.bounds,badge?8:4,4);label.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;
            label.lineBreakMode=NSLineBreakByTruncatingTail;label.maximumNumberOfLines=1;
            [cell addSubview:label];cell.textField=label;
        }
    }
    id value=[self tableView:tv objectValueForTableColumn:column row:row];
    if(pick){
        NSButton *button=(NSButton *)cell.subviews.firstObject;
        button.state=[value boolValue]?NSControlStateValueOn:NSControlStateValueOff;
        button.enabled=[self tableView:tv shouldEditTableColumn:column row:row];
    }else{
        cell.textField.stringValue=[value isKindOfClass:NSString.class]?value:@"";
        cell.textField.toolTip=cell.textField.stringValue;
        cell.textField.textColor=NSColor.labelColor;
        cell.textField.font=[NSFont systemFontOfSize:12];
        if(sidebar){
            NSArray *rows=[self navigationRows];
            NSDictionary *entry=(NSUInteger)row<rows.count?rows[(NSUInteger)row]:nil;
            NSString *page=entry[@"page"];
            NSImageView *icon=nil;
            for(NSView *subview in cell.subviews)if([subview.identifier isEqual:@"navigationIcon"]){icon=(NSImageView *)subview;break;}
            icon.hidden=YES;cell.textField.frame=NSInsetRect(cell.bounds,4,4);
            if(!page){
                cell.textField.textColor=NSColor.secondaryLabelColor;cell.textField.font=[NSFont systemFontOfSize:11 weight:NSFontWeightMedium];
            }else if(@available(macOS 11.0,*)){
                NSDictionary *symbols=@{@"概览":@"house",@"系统清理":@"sparkles",@"大文件":@"doc.zipper",@"重复文件":@"doc.on.doc",@"空间分析":@"chart.pie",@"全盘索引":@"magnifyingglass",@"空间迁移":@"externaldrive",@"应用管理":@"app",@"启动项":@"power",@"开发工具":@"hammer",@"Apple 生态":@"icloud",@"系统工具":@"gearshape",@"rules":@"shield",@"废纸篓":@"trash",@"历史记录":@"clock",@"设置":@"gear"};
                NSString *symbol=symbols[page]?:@"folder";
                NSString *label=[page isEqual:@"rules"]?SCBilingual(@"白名单与规则",@"Allowlist & Rules"):
                    SCText(@{@"系统清理":@"智能清理",@"空间分析":@"空间管理",@"启动项":@"启动与后台"}[page]?:page);
                icon.image=[NSImage imageWithSystemSymbolName:symbol accessibilityDescription:label];icon.hidden=icon.image==nil;
                if(!icon.hidden){
                    cell.textField.stringValue=self.sidebarCollapsed?@"":label;
                    cell.textField.frame=NSMakeRect(31,4,MAX(0,NSWidth(cell.bounds)-35),NSHeight(cell.bounds)-8);
                }
            }
        }else if(badge){
            NSString *text=cell.textField.stringValue.lowercaseString;
            NSColor *color=NSColor.secondaryLabelColor;
            if([text containsString:SCBilingual(@"高",@"high")]||[text containsString:SCBilingual(@"受保护",@"protected")]||[text containsString:SCBilingual(@"已保护",@"protected")])color=NSColor.systemRedColor;
            else if([text containsString:SCBilingual(@"中",@"medium")]||[text containsString:SCBilingual(@"核对",@"review")])color=NSColor.systemOrangeColor;
            else if([text containsString:SCBilingual(@"低",@"low")])color=NSColor.systemGreenColor;
            NSBox *box=(NSBox *)cell.subviews.firstObject;box.hidden=!text.length||[text isEqual:@"—"];
            box.fillColor=[color colorWithAlphaComponent:0.16];
            cell.textField.textColor=box.hidden?NSColor.secondaryLabelColor:color;
        }
    }
    return cell;
}
- (void)resultCheckboxChanged:(NSButton *)sender {
    NSInteger row=[self.table rowForView:sender];
    NSTableColumn *column=[self.table tableColumnWithIdentifier:@"pick"];
    if(row<0||(NSUInteger)row>=(NSUInteger)self.table.numberOfRows||!column)return;
    SCMainResultNode *node=[self.table itemAtRow:row];
    if(node.children.count){
        if(self.busy||self.partial||![self cleanupPage])return;
        BOOL select=sender.state==NSControlStateValueOn;
        for(SCMainResultNode *child in node.children){
            NSDictionary *candidate=child.row;NSString *identifier=candidate[@"id"];
            if(![identifier isKindOfClass:NSString.class]||!identifier.length||![candidate[@"preview"] boolValue])continue;
            if(!select){[self.selection removeObject:identifier];continue;}
            if([self.selection containsObject:identifier])continue;
            NSString *group=candidate[@"duplicateGroup"];
            if([group isKindOfClass:NSString.class]&&group.length){
                NSUInteger members=0,chosen=0;
                for(NSDictionary *other in self.rows)if([other[@"duplicateGroup"] isEqual:group]){members++;if([self.selection containsObject:other[@"id"]?:@""])chosen++;}
                if(members<2||chosen+1>=members)continue;
            }
            [self.selection addObject:identifier];
        }
        SCTrashInvalidatePreview();[self.table reloadData];[self updateControls];return;
    }
    [self tableView:self.table setObjectValue:@(sender.state==NSControlStateValueOn) forTableColumn:column row:row];
}
- (BOOL)cleanupPage{return SpecialCleanup(self.page)||[@[@"系统清理",@"大文件",@"重复文件",@"开发工具"] containsObject:self.page];}
- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.table&&[col.identifier isEqual:@"pick"]) [cell setEnabled:!self.busy&&[self cleanupPage]&&[[self resultAtRow:row][@"preview"] boolValue]&&!self.partial];
}
- (BOOL)tableView:(NSTableView *)tv shouldEditTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv!=self.table||![col.identifier isEqual:@"pick"]||self.busy||![self cleanupPage]||self.partial)return NO;
    SCMainResultNode *node=[self.table itemAtRow:row];
    if(node.children.count){for(SCMainResultNode *child in node.children)if([child.row[@"preview"] boolValue])return YES;return NO;}
    return [node.row[@"preview"] boolValue];
}
- (void)tableView:(NSTableView *)tv setObjectValue:(id)value forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(![self tableView:tv shouldEditTableColumn:col row:row])return;
    NSString *i=[self resultAtRow:row][@"id"];if(!i)return;
    NSDictionary *chosen=[self resultAtRow:row];
    NSString *group=chosen[@"duplicateGroup"];
    if([value boolValue]&&[group isKindOfClass:NSString.class]&&group.length){
        NSUInteger members=0,selected=0;
        for(NSDictionary *r in self.rows)if([r[@"duplicateGroup"] isEqual:group]){
            members++;if([self.selection containsObject:r[@"id"]?:@""])selected++;
        }
        if(members<2||selected+1>=members){
            [self.table reloadData];
            [self alert:SCBilingual(@"每组须保留一个文件",@"Keep one file in each group") info:SCBilingual(@"重复文件每组至少保留一个文件。请取消选择组内的其他文件后再选择此项。",@"Keep at least one file in each duplicate group. Deselect another file in this group before selecting this one.")];
            return;
        }
    }
    SCTrashInvalidatePreview();
    if([value boolValue])[self.selection addObject:i];else[self.selection removeObject:i];[self updateControls];
}
- (void)tableViewSelectionDidChange:(NSNotification *)n{
    if(n.object==self.sidebar){
        if(self.updatingNavigation)return;
        NSInteger selected=self.sidebar.selectedRow;NSArray *rows=[self navigationRows];
        if(selected>=0&&(NSUInteger)selected<rows.count&&!self.busy){
            NSString *page=rows[(NSUInteger)selected][@"page"];
            if(page)[self openNavigationPage:page];
        }
    }else [self updateDetails];
}
- (void)tableView:(NSTableView *)tv sortDescriptorsDidChange:(NSArray<NSSortDescriptor *> *)old{
    (void)old;if(tv==self.table)[self filter:nil];
}
- (void)outlineViewSelectionDidChange:(NSNotification *)n {
    if(n.object==self.table)[self updateDetails];
}
- (void)outlineView:(NSOutlineView *)outline sortDescriptorsDidChange:(NSArray<NSSortDescriptor *> *)old {
    (void)old;if(outline==self.table)[self filter:nil];
}
- (void)openShortcut:(NSString *)page{
    if(self.busy||self.window.attachedSheet){NSBeep();return;}
    NSUInteger index=[Pages() indexOfObject:Sections(page).firstObject];
    if(index==NSNotFound)return;
    NSAlert *alert=[NSAlert new];
    alert.messageText=SCBilingual(@"允许运行快捷扫描？",@"Allow shortcut to start a scan?");
    alert.informativeText=[NSString stringWithFormat:SCBilingual(@"外部快捷指令请求扫描 %@。仅执行本机只读分析，不清理文件。",@"An external shortcut requested a %@ scan. It will perform local read-only analysis, not cleanup."),SCText(page)];
    [alert addButtonWithTitle:SCText(@"取消")];
    [alert addButtonWithTitle:SCText(@"扫描")];
    if([alert runModal]!=NSAlertSecondButtonReturn)return;
    [self selectNavigationPage:Sections(page).firstObject];
    self.page=page;[self loadPage];[self startScan:nil];
}
- (void)changeSection:(id)sender{
    (void)sender;if(self.busy)return;
    self.page=Sections(self.page)[self.section.indexOfSelectedItem];[self loadPage];
}
- (void)changeIndexPage:(id)sender{
    if(self.busy||!self.indexReady)return;
    if(sender==self.next){if(self.offset+200>=self.indexCount)return;self.offset+=200;}
    else if(sender==self.previous)self.offset=self.offset>=200?self.offset-200:0;
    else self.offset=0;
    NSUInteger request=++self.request,offset=self.offset;
    NSString *query=self.search.stringValue;
    SCIndexScanStatus expected=self.indexStatus;
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        NSDictionary *view=SCIndexQuery(expected,offset,query);
        dispatch_async(dispatch_get_main_queue(),^{
            if(request!=self.request||self.busy||![self.page isEqual:@"全盘索引"])return;
            if(!view){
                self.indexReady=NO;self.partial=YES;SCIndexScanStatus failed=self.indexStatus;failed.completion=SCIndexCompletionFailed;self.indexStatus=failed;
                self.indexCount=self.offset=0;self.rows=@[];
                self.summary.stringValue=SCBilingual(@"索引查询失败、已清除或范围已改变；请重新扫描。",@"Index query failed, was cleared, or its scope changed. Scan again.");
                [self filter:nil];return;
            }
            NSUInteger count=[view[@"count"] unsignedIntegerValue];NSArray *page=view[@"rows"];NSDictionary *summary=view[@"summary"];
            self.indexCount=count;self.rows=page;
            self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"索引 %lu 项 · 第 %lu 页 · 只读 · 跳过/错误 %lu",@"%lu indexed · page %lu · read only · %lu skipped/errors"),(unsigned long)count,(unsigned long)(offset/200+1),(unsigned long)self.issueCount];
            if(self.indexStatus.excluded)self.summary.stringValue=[self.summary.stringValue stringByAppendingFormat:SCBilingual(@" · 范围排除 %lu",@" · %lu scope exclusions"),(unsigned long)self.indexStatus.excluded];
            if(self.indexStatus.unavailable)self.summary.stringValue=[self.summary.stringValue stringByAppendingFormat:SCBilingual(@" · 不完整：%lu 个不可读取",@" · Incomplete: %lu unavailable"),(unsigned long)self.indexStatus.unavailable];
            if(summary[@"uniqueFiles"])self.summary.stringValue=[self.summary.stringValue stringByAppendingFormat:SCBilingual(@" · 去重 %@ 项 · %@",@" · %@ unique · %@"),summary[@"uniqueFiles"],SizeText(summary[@"bytes"])];
            [self filter:nil];
        });
    });
}
- (void)controlTextDidChange:(NSNotification *)n{
    if(n.object!=self.search)return;
    NSUInteger generation=++self.searchGeneration;
    if([self.page isEqual:@"全盘索引"]&&self.indexReady&&!self.busy)self.request++;
    NSString *page=[self.page copy];
    __weak typeof(self) weakSelf=self;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.15*NSEC_PER_SEC)),dispatch_get_main_queue(),^{
        typeof(self) strongSelf=weakSelf;
        if(!strongSelf||generation!=strongSelf.searchGeneration||![strongSelf.page isEqual:page])return;
        if([strongSelf.page isEqual:@"全盘索引"]&&strongSelf.indexReady)[strongSelf changeIndexPage:nil];
        else [strongSelf filter:nil];
    });
}
- (void)filter:(id)sender{
    (void)sender; NSString *term=[self.page isEqual:@"全盘索引"]?@"":self.search.stringValue;
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in self.rows){
        if(!term.length){[out addObject:r];continue;}
        NSMutableArray *vals=[NSMutableArray array];
        for(NSString *key in @[@"name",@"category",@"status",@"risk",@"detail",@"path"])if([r[key] isKindOfClass:NSString.class]){[vals addObject:r[key]];if(![key isEqual:@"name"]&&![key isEqual:@"path"])[vals addObject:DisplayText(r[key])];}
        [vals addObject:SizeText(r[@"bytes"])];
        if([[vals componentsJoinedByString:@" "] localizedCaseInsensitiveContainsString:term])[out addObject:r];
    }
    NSArray<NSSortDescriptor *> *sort=self.table.sortDescriptors;
    if(sort.count){
        NSString *key=[sort.firstObject key];BOOL asc=sort.firstObject.ascending;
        [out sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
            id x=a[key],y=b[key];if(x==NSNull.null)x=nil;if(y==NSNull.null)y=nil;NSComparisonResult r=NSOrderedSame;
            if(!x&&y)r=NSOrderedAscending;else if(x&&!y)r=NSOrderedDescending;
            else if(x&&y&&[x respondsToSelector:@selector(compare:)])r=(NSComparisonResult)[x compare:y];
            if(!asc)r=(NSComparisonResult)-r;return r;
        }];
    }
    self.visible=[out copy];[self rebuildResultTree];[self.table deselectAll:nil];[self updateDetails];
    if([self.page isEqual:@"系统清理"]){
        NSArray *keys=@[@"images",@"video",@"audio",@"documents",@"apps",@"archive",@"other"];
        NSArray *extensions=@[@[@"jpg",@"jpeg",@"png",@"heic",@"gif"],@[@"mov",@"mp4",@"m4v"],@[@"mp3",@"m4a",@"wav"],@[@"pdf",@"doc",@"docx",@"txt"],@[@"app"],@[@"zip",@"dmg",@"pkg",@"tar",@"gz"]];
        NSMutableDictionary *sizes=[NSMutableDictionary dictionary];uint64_t total=0;
        for(NSDictionary *row in self.rows){
            NSString *ext=[row[@"path"] pathExtension].lowercaseString;NSUInteger category=6;
            for(NSUInteger i=0;i<extensions.count;i++)if([extensions[i] containsObject:ext?:@""]){category=i;break;}
            uint64_t bytes=[row[@"bytes"] unsignedLongLongValue],previous=[sizes[keys[category]] unsignedLongLongValue];
            sizes[keys[category]]=@(UINT64_MAX-previous<bytes?UINT64_MAX:previous+bytes);
            total=UINT64_MAX-total<bytes?UINT64_MAX:total+bytes;
        }
        [self.cleanupUsage showCategoryReport:@{@"categoryLogicalBytes":sizes,@"logicalBytes":@(total),@"scope":self.scope?:@"",@"partial":@(self.partial)}];
    }
}
- (void)clearResultSelection:(id)sender {
    (void)sender;if(self.busy)return;
    [self.selection removeAllObjects];SCTrashInvalidatePreview();[self.table reloadData];[self updateControls];
}
- (void)updateControls{
    BOOL cleanup=[self cleanupPage],settings=[self.page isEqual:@"设置"];
    BOOL showUsage=[self.page isEqual:@"系统清理"]&&self.rows.count>0;
    self.cleanupUsage.hidden=!showUsage;self.cleanupUsageHeight.constant=showUsage?100:0;
    self.batchBar.hidden=!cleanup;self.clearSelectionButton.enabled=!self.busy&&self.selection.count>0;
    uint64_t selectedBytes=0;
    for(NSDictionary *entry in self.rows)if([self.selection containsObject:entry[@"id"]?:@""]){
        uint64_t bytes=[entry[@"bytes"] unsignedLongLongValue];selectedBytes=UINT64_MAX-selectedBytes<bytes?UINT64_MAX:selectedBytes+bytes;
    }
    self.batchSummary.stringValue=[NSString stringWithFormat:SCBilingual(@"已选 %lu 项 · 预计释放 %@",@"%lu selected · Estimated release %@"),(unsigned long)self.selection.count,SizeText(@(selectedBytes))];
    BOOL migration=[self.page isEqual:@"空间迁移"];
    BOOL indexPage=[self.page isEqual:@"全盘索引"];
    self.section.enabled=!self.busy;
    self.next.hidden=self.previous.hidden=!indexPage;
    self.next.enabled=indexPage&&!self.busy&&self.indexReady&&self.offset+200<self.indexCount;
    self.previous.enabled=indexPage&&!self.busy&&self.indexReady&&self.offset>=200;
    self.scan.title=[self.page isEqual:@"概览"]?SCBilingual(@"快速扫描",@"Quick scan"):SCText(@"扫描");
    BOOL management=ApplePage(self.page)||[self.page isEqual:@"应用管理"]||[self.page isEqual:@"启动项"];
    NSString *tool=@{@"历史记录":@"历史工具…",@"空间分析":@"快照与矩形图…",@"系统清理":@"自定义规则…",
        @"应用管理":@"管理所选…",@"启动项":@"管理所选…",@"空间迁移":@"迁移与回滚…"}[self.page];
    if(ApplePage(self.page))tool=@"管理所选…";
    if([self.page isEqual:@"废纸篓"])tool=SCBilingual(@"恢复与清空…",@"Restore and empty…");
    if([self.page isEqual:@"概览"])tool=SCBilingual(@"全面扫描",@"Full scan");
    if([self.page isEqual:@"全盘索引"]&&self.table.selectedRow>=0)
        tool=SCBilingual(@"在系统清理中复核…",@"Review in Cleanup…");
    if(settings)tool=SCBilingual(@"偏好设置…",@"Preferences…");
    if([self.page isEqual:@"开发环境"]&&self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.table.numberOfRows)
        tool=[self resultAtRow:self.table.selectedRow][@"actionLabel"];
    if(ApplePage(self.page)&&(self.table.selectedRow<0||self.table.selectedRow>=(NSInteger)self.table.numberOfRows||![self resultAtRow:self.table.selectedRow][@"appleAction"]))tool=nil;
    self.tools.hidden=!tool;self.tools.title=SCText(tool?:@"");
    self.tools.enabled=!self.busy&&(!management||self.table.selectedRow>=0);
    self.language.hidden=NO;self.language.enabled=!self.busy;
    self.scan.hidden=settings||migration||[self.page isEqual:@"历史记录"];
    self.scan.enabled=!self.busy;self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||migration||[self.page isEqual:@"概览"]||[self.page isEqual:@"历史记录"];
    NSInteger index=self.table.selectedRow;
    NSDictionary *row=index>=0&&index<(NSInteger)self.table.numberOfRows?[self resultAtRow:index]:nil;
    if(management&&[row[@"readOnlyObservation"] boolValue])self.tools.enabled=NO;
    self.locate.enabled=!self.busy&&(row[@"identity"]||row[@"inspectionInode"]||(InventoryPage(self.page)&&[row[@"path"] length]));
    self.preview.hidden=!cleanup;self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;
    self.chooseDirectory.hidden=!([@[@"系统清理",@"空间分析",@"大文件",@"重复文件",@"全盘索引",@"开发环境"] containsObject:self.page]||[SCSpecialPages() containsObject:self.page]);self.chooseDirectory.enabled=!self.busy;
    self.chooseDirectory.title=[self.page isEqual:@"系统清理"]?SCBilingual(@"选择文件或目录…",@"Choose File or Folder…"):SCText(@"选择目录…");
    self.thresholdView.hidden=!settings;self.add.hidden=YES;self.remove.hidden=YES;self.options.hidden=YES;
    self.overviewPanel.hidden=![self.page isEqual:@"概览"];
    self.search.hidden=[self.page isEqual:@"概览"];
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&self.table.selectedRow>=0;
    self.options.enabled=!self.busy;[self.table tableColumnWithIdentifier:@"pick"].hidden=!cleanup;
    [(SCAdaptiveOutlineView *)self.table sc_fitColumnsToViewport];
    if(self.busy)self.summary.stringValue=SCBilingual(@"正在处理… 可取消；已完成的移动不会撤销。",@"Working… You can cancel; completed moves will not be undone.");
    else if(cleanup && self.rows.count)self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"观察 %lu 项 · 跳过/错误 %lu · 已选 %lu · %@",@"%lu items observed · %lu skipped/errors · %lu selected · %@"),(unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,self.partial?SCBilingual(@"结果不完整，请重新扫描",@"Incomplete results; scan again"):(self.limited?SCBilingual(@"覆盖受限，可缩小范围重扫",@"Limited coverage; scan a smaller scope"):SCBilingual(@"勾选可清理项目后预览",@"Select eligible items to preview"))];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.table.numberOfRows){
        NSDictionary *r=[self resultAtRow:idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
         ([r[@"path"] length]&&![self.page isEqual:@"历史记录"])?(r[@"name"]?:@""):DisplayText(r[@"name"]),r[@"path"]?:@"",DisplayText(r[@"detail"]),DisplayText(r[@"status"])];
    }else {
        NSString *base=SCBilingual(@"选择一行查看详情。仅可勾选支持清理的项目；统计、受保护及不支持的项目不能清理。",@"Select a row for details. Only eligible items can be selected for cleanup; statistics, protected and unsupported items cannot be cleaned.");
        if(self.diagnostics.count){NSMutableArray *notes=[NSMutableArray array];for(NSString *note in self.diagnostics)[notes addObject:DisplayText(note)];base=[NSString stringWithFormat:SCBilingual(@"%@\n跳过及错误（最多展示 300 条）：\n%@",@"%@\nSkipped items and errors (up to 300):\n%@"),base,[notes componentsJoinedByString:@"\n"]];}
        self.details.string=base;
    }
    [self updateControls];
}
