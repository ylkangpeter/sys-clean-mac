- (NSDictionary *)storageResultAtRow:(NSInteger)row {
    if(row<0||row>=self.table.numberOfRows)return nil;
    id item=[self.table itemAtRow:row];
    return [item isKindOfClass:NSDictionary.class]?item:nil;
}
- (NSArray *)storageChildren:(NSDictionary *)row {
    if(![self.page isEqual:SCPageSpace]||![row[@"category"] isEqual:SCCategoryDirectory])return @[];
    NSArray *parts=row[@"relativeComponents"];
    if(![parts isKindOfClass:NSArray.class])return @[];
    NSDictionary *branch=SCMetadataSpaceBranch(self.broadSummary,parts);
    return [branch[@"rows"] isKindOfClass:NSArray.class]?branch[@"rows"]:@[];
}
- (NSInteger)outlineView:(NSOutlineView *)outline numberOfChildrenOfItem:(id)item {
    (void)outline;return (NSInteger)(item?[self storageChildren:item].count:self.visible.count);
}
- (id)outlineView:(NSOutlineView *)outline child:(NSInteger)index ofItem:(id)item {
    (void)outline;NSArray *items=item?[self storageChildren:item]:self.visible;
    return index>=0&&(NSUInteger)index<items.count?items[(NSUInteger)index]:nil;
}
- (BOOL)outlineView:(NSOutlineView *)outline isItemExpandable:(id)item {
    (void)outline;return [self storageChildren:item].count>0;
}
- (NSView *)outlineView:(NSOutlineView *)outline viewForTableColumn:(NSTableColumn *)column item:(id)item {
    return [self tableView:outline viewForTableColumn:column row:[outline rowForItem:item]];
}
- (NSTableRowView *)outlineView:(NSOutlineView *)outline rowViewForItem:(id)item {
    SCOutlineRowView *view=[SCOutlineRowView new];
    view.hierarchyLevel=[outline levelForItem:item];view.hierarchyIndent=outline.indentationPerLevel;
    view.hierarchyOrigin=NSMinX([outline rectOfColumn:[outline columnWithIdentifier:@"name"]]);return view;
}
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tv{
    return tv==self.table?(NSInteger)self.visible.count:0;
}
- (id)tableView:(NSTableView *)tv objectValueForTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv!=self.table||row<0||row>=(NSInteger)self.table.numberOfRows)return nil;
    NSDictionary *r=[self storageResultAtRow:row];NSString *k=col.identifier;
    if([k isEqual:@"pick"])return @([self.selection containsObject:r[@"id"]?:@""]);
    if([k isEqual:@"bytes"]||[k isEqual:@"allocated"])return SizeText(r[k]);
    if([k isEqual:@"modified"])return DateText(r[k]);
    if([k isEqual:@"category"])return SCRowCategoryLabel(r);
    return r[k]?:@"—";
}
- (BOOL)canSelectRow:(NSDictionary *)row {
    if(self.busy||self.partial||!ReviewPage(self.page)||![row[@"preview"] boolValue]||
       ![row[@"id"] isKindOfClass:NSString.class]||![row[@"id"] length])return NO;
    if([self.page isEqual:SCPageDuplicates]&&(!self.verifiedScan||![row[@"duplicateVerified"] boolValue]))return NO;
    if([self.page isEqual:SCPageCustomRules]&&!self.customResults)return NO;
    if([self.page isEqual:SCPageDeveloper]&&!self.developerCacheMode)return NO;
    return YES;
}
- (NSView *)tableView:(NSTableView *)tv viewForTableColumn:(NSTableColumn *)column row:(NSInteger)row {
    if(tv!=self.table||!column||row<0||row>=self.table.numberOfRows)return nil;
    NSString *identifier=[@"storage." stringByAppendingString:column.identifier];
    NSTableCellView *view=[tv makeViewWithIdentifier:identifier owner:self];
    BOOL pick=[column.identifier isEqual:@"pick"];
    BOOL badge=[column.identifier isEqual:@"risk"]||[column.identifier isEqual:@"status"];
    if(!view){
        view=[[NSTableCellView alloc]initWithFrame:NSMakeRect(0,0,column.width,tv.rowHeight)];view.identifier=identifier;
        if(pick){NSButton *button=[NSButton checkboxWithTitle:@"" target:self action:@selector(storageCheckboxChanged:)];button.frame=NSMakeRect(8,2,24,tv.rowHeight-4);[view addSubview:button];}
        else {
            if(badge){NSBox *box=[[NSBox alloc]initWithFrame:NSInsetRect(view.bounds,2,4)];box.boxType=NSBoxCustom;box.borderWidth=0;box.cornerRadius=8;box.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;[view addSubview:box];}
            NSTextField *label=[NSTextField labelWithString:@""];label.frame=NSInsetRect(view.bounds,badge?8:4,4);label.autoresizingMask=NSViewWidthSizable|NSViewHeightSizable;label.lineBreakMode=NSLineBreakByTruncatingTail;[view addSubview:label];view.textField=label;
        }
    }
    id value=[self tableView:tv objectValueForTableColumn:column row:row];
    if(pick){NSButton *button=(NSButton *)view.subviews.firstObject;button.state=[value boolValue]?NSControlStateValueOn:NSControlStateValueOff;button.enabled=[self canSelectRow:[self storageResultAtRow:row]];}
    else {view.textField.stringValue=[value isKindOfClass:NSString.class]?value:([value description]?:@"");
        if(badge){NSBox *box=(NSBox *)view.subviews.firstObject;NSString *text=view.textField.stringValue.lowercaseString;
            NSColor *color=([text containsString:@"high"]||[text containsString:SCBilingual(@"高",@"high")])?NSColor.systemRedColor:
                (([text containsString:@"review"]||[text containsString:SCBilingual(@"核对",@"review")])?NSColor.systemOrangeColor:NSColor.systemBlueColor);
            box.hidden=!text.length||[text isEqual:@"—"];
            box.fillColor=[color colorWithAlphaComponent:0.14];view.textField.textColor=box.hidden?NSColor.secondaryLabelColor:color;}
    }
    return view;
}
- (void)storageCheckboxChanged:(NSButton *)sender {
    NSInteger row=[self.table rowForView:sender];
    [self tableView:self.table setObjectValue:@(sender.state==NSControlStateValueOn) forTableColumn:[self.table tableColumnWithIdentifier:@"pick"] row:row];
}
- (void)tableView:(NSTableView *)tv willDisplayCell:(id)cell forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(tv==self.table&&[col.identifier isEqual:@"pick"]&&row>=0&&row<(NSInteger)self.table.numberOfRows)
        [cell setEnabled:[self canSelectRow:[self storageResultAtRow:row]]];
}
- (BOOL)tableView:(NSTableView *)tv shouldEditTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    return tv==self.table&&[col.identifier isEqual:@"pick"]&&row>=0&&row<(NSInteger)self.table.numberOfRows&&
        [self canSelectRow:[self storageResultAtRow:row]];
}
- (void)tableView:(NSTableView *)tv setObjectValue:(id)value forTableColumn:(NSTableColumn *)col row:(NSInteger)row{
    if(![self tableView:tv shouldEditTableColumn:col row:row])return;
    NSString *i=[self storageResultAtRow:row][@"id"];if(!i)return;
    if([value boolValue]&&self.selection.count>=300&&![self.selection containsObject:i]){
        [self alert:SCL(@"parity.review_trash") info:SCL(@"parity.selection_limit")];[self.table reloadData];return;
    }
    SCTrashInvalidatePreview();
    if([value boolValue])[self.selection addObject:i];else[self.selection removeObject:i];[self updateControls];
}
- (void)tableViewSelectionDidChange:(NSNotification *)n{
    if(n.object==self.table)[self updateDetails];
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
- (void)controlTextDidChange:(NSNotification *)n{
    if(n.object!=self.search)return;
    NSUInteger request=++self.searchGeneration;NSUInteger page=self.pageLoadGeneration;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW,(int64_t)(0.15*NSEC_PER_SEC)),dispatch_get_main_queue(),^{
        if(self.searchGeneration==request&&self.pageLoadGeneration==page)[self filter:nil];
    });
}
- (void)filter:(id)sender{
    (void)sender; NSString *term=self.search.stringValue;
    if([self.page isEqual:SCPageHistory]){
        NSUInteger days=[self.historyPeriod.selectedItem.representedObject unsignedIntegerValue];
        NSDate *since=days?[NSDate dateWithTimeIntervalSinceNow:-(NSTimeInterval)days*86400]:nil;
        self.filteredHistory=SCFilterHistory(self.historyRecords?:@[],term?:@"",since);
        self.rows=[self historyDisplayRows:self.filteredHistory];term=@"";
    }
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in self.rows){
        NSMutableArray *vals=[NSMutableArray array];
        for(NSString *key in @[@"name",@"category",@"status",@"risk",@"detail",@"path"])if([r[key] isKindOfClass:NSString.class])[vals addObject:[key isEqual:@"category"]?SCRowCategoryLabel(r):r[key]];
        [vals addObject:SizeText(r[@"bytes"])];
        if(!term.length||[[vals componentsJoinedByString:@" "] localizedCaseInsensitiveContainsString:term])[out addObject:r];
    }
    NSArray<NSSortDescriptor *> *sort=self.table.sortDescriptors;
    if(sort.count){
        NSString *key=[sort.firstObject key];BOOL asc=sort.firstObject.ascending;
        [out sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
            id x=[key isEqual:@"category"]?SCRowCategoryLabel(a):a[key],y=[key isEqual:@"category"]?SCRowCategoryLabel(b):b[key];NSComparisonResult r=NSOrderedSame;
            if(!x&&y)r=NSOrderedAscending;else if(x&&!y)r=NSOrderedDescending;
            else if(x&&y&&[x respondsToSelector:@selector(compare:)])r=(NSComparisonResult)[x compare:y];
            if(!asc)r=(NSComparisonResult)-r;return r;
        }];
    }
    self.visible=[out copy];[self.table reloadData];[self.table deselectAll:nil];[self updateDetails];
}
- (void)updateControls{
    [self refreshNavigation];
    BOOL cleanup=[self.page isEqual:SCPageCleanup],settings=[self.page isEqual:SCPageSettings],broad=BroadPage(self.page);
    BOOL space=[self.page isEqual:SCPageSpace],dup=[self.page isEqual:SCPageDuplicates],history=[self.page isEqual:SCPageHistory];
    BOOL overview=[self.page isEqual:SCPageOverview],custom=[self.page isEqual:SCPageCustomRules],migration=[self.page isEqual:SCPageMigration];
    BOOL developer=[self.page isEqual:SCPageDeveloper];
    BOOL customList=custom&&!self.customResults,review=ReviewPage(self.page)&&!customList&&(!dup||self.verifiedScan)&&(!developer||self.developerCacheMode);
    BOOL app=[self.page isEqual:SCPageApplications],startup=[self.page isEqual:SCPageStartup],system=[self.page isEqual:SCPageSystem];
    BOOL selected=self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.table.numberOfRows;
    self.scan.hidden=settings||history||(custom&&self.customResults);
    self.scan.title=developer?SCL(@"cache.expanded.inventory"):(overview?SCL(@"ui.refresh"):(customList?SCL(@"parity.custom_preview"):SCL(@"ui.scan")));
    self.developerCacheScan.hidden=!developer;self.developerCacheScan.enabled=!self.busy;
    self.scan.enabled=!self.busy&&(!broad||self.broadRoot!=nil)&&
        (!migration||(self.migrationSource&&self.migrationDestination))&&
        (!customList||(self.customValid&&selected&&[[self storageResultAtRow:self.table.selectedRow][@"rule"][@"enabled"] boolValue]));
    self.cancel.hidden=!self.busy;self.cancel.enabled=self.busy;
    self.locate.hidden=settings||overview||history||migration||customList||[self.page isEqual:SCPageDeveloper];
    self.locate.enabled=!self.busy&&selected;
    self.preview.hidden=!review;self.preview.title=SCL(@"parity.review_trash");
    self.preview.enabled=!self.busy&&!self.partial&&self.selection.count>0;self.trash.hidden=YES;
    self.add.hidden=!settings;self.remove.hidden=!settings;self.options.hidden=YES;
    self.add.enabled=!self.busy;self.remove.enabled=!self.busy&&selected&&[self storageResultAtRow:self.table.selectedRow][@"protection"]!=nil;self.options.enabled=!self.busy;
    self.preferencesOperations.hidden=!settings;self.preferencesOperations.enabled=!self.busy;
    self.protectSelectedPath.hidden=!(broad||review||app||startup);
    self.protectSelectedPath.enabled=!self.busy&&selected&&[[self storageResultAtRow:self.table.selectedRow][@"path"] hasPrefix:@"/"];
    self.scopeButton.hidden=!(broad||cleanup);self.volumeButton.hidden=!broad;self.accessButton.hidden=!broad;
    self.scopeButton.title=cleanup?SCBilingual(@"选择文件或目录…",@"Choose File or Folder…"):SCL(@"ui.scope.choose");
    self.scopeButton.enabled=!self.busy;self.volumeButton.enabled=!self.busy;self.accessButton.enabled=!self.busy;
    self.verifyDuplicates.hidden=!dup;self.verifyDuplicates.enabled=!self.busy&&self.broadRoot!=nil;
    self.saveSnapshot.hidden=!space;self.compareSnapshot.hidden=!space;self.spaceTrend.hidden=!space;
    self.spaceDetails.hidden=!space;self.spaceDetails.enabled=!self.busy&&self.spaceBranch!=nil;
    BOOL completeSnapshot=self.spaceSnapshot!=nil&&![self.spaceSnapshot[@"partial"] boolValue]&&[self.spaceSnapshot[@"hasBirthTime"] boolValue];
    self.saveSnapshot.enabled=!self.busy&&self.spaceSnapshot!=nil;
    self.compareSnapshot.enabled=!self.busy&&completeSnapshot;self.spaceTrend.enabled=!self.busy&&completeSnapshot;
    self.spaceNavigationToolbar.hidden=!space||self.spaceBranch==nil;
    self.spaceBreadcrumb.enabled=!self.busy&&self.spaceBranch!=nil;
    self.spaceUp.enabled=!self.busy&&self.spaceParts.count>0;
    self.spaceOpen.enabled=!self.busy&&space&&self.spaceBranch&&selected&&[[self storageResultAtRow:self.table.selectedRow][@"category"] isEqual:SCCategoryDirectory];
    self.migrationSourceButton.hidden=!migration;self.migrationDestinationButton.hidden=!migration;self.migrationGuideButton.hidden=!migration;
    self.migrationSourceButton.enabled=!self.busy;self.migrationDestinationButton.enabled=!self.busy;self.migrationGuideButton.enabled=!self.busy&&self.migrationGuide.count>0;
    self.migrationCopyButton.hidden=!migration;self.migrationCopyButton.enabled=!self.busy&&self.migrationSource!=nil&&self.migrationDestination!=nil;
    BOOL resourceSelected=developer&&!self.developerCacheMode&&selected&&[[self storageResultAtRow:self.table.selectedRow][@"resourceKind"] length];
    self.osGuideButton.hidden=!(app||startup||system||resourceSelected);self.osGuideButton.enabled=!self.busy;
    self.osGuideButton.title=resourceSelected?([self storageResultAtRow:self.table.selectedRow][@"actionLabel"]?:SCL(@"parity.manage_in_macos")):SCL(@"parity.manage_in_macos");
    self.extraDiagnosticsButton.hidden=!system;self.extraDiagnosticsButton.enabled=!self.busy;
    self.languagePopup.hidden=!settings||self.embedded;self.languageLabel.hidden=!settings||self.embedded;self.languagePopup.enabled=!self.busy;
    self.customAdd.hidden=!customList;self.customEdit.hidden=!customList;self.customRemove.hidden=!customList;
    self.customImport.hidden=!customList;self.customExport.hidden=!customList;self.customBack.hidden=!(custom&&self.customResults);
    self.customAdd.enabled=!self.busy&&self.customValid;self.customEdit.enabled=!self.busy&&self.customValid&&selected;
    self.customRemove.enabled=!self.busy&&self.customValid&&selected;self.customImport.enabled=!self.busy&&self.customValid;
    self.customExport.enabled=!self.busy&&self.customValid&&self.customRules.count>0;self.customBack.enabled=!self.busy;
    self.historyPeriod.hidden=!history;self.historyExport.hidden=!history;self.historyPrune.hidden=!history;self.historyClear.hidden=!history;
    self.historyPeriod.enabled=self.historyValid;self.historyExport.enabled=self.historyValid&&self.filteredHistory.count>0;
    BOOL unresolved=NO;for(NSDictionary *r in self.historyRecords)if(SCTrashJournalNeedsReview(r)){unresolved=YES;break;}
    self.historyPrune.enabled=self.historyValid&&self.historyRecords.count>0;self.historyClear.enabled=self.historyValid&&self.historyRecords.count>0&&!unresolved;
    self.historyAcknowledge.hidden=!history;
    self.historyAcknowledge.enabled=!self.busy&&self.historyValid&&selected&&
        SCTrashJournalNeedsReview([self storageResultAtRow:self.table.selectedRow][@"journalRecord"]);
    self.scopeToolbar.hidden=!(broad||migration||settings||history);
    self.extraToolbar.hidden=!(space||customList||history||settings);
    for(SCToolbarScroll *clip in self.toolbarScrolls)[clip refreshRow];
    [self.table tableColumnWithIdentifier:@"pick"].hidden=!review;
    if(self.busy)self.summary.stringValue=SCL(@"ui.reading.in.the.background.cancel.at.any");
    else if(cleanup&&self.rows.count)self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.observed.lu.skips.errors.lu.selected.lu"),
        (unsigned long)self.rows.count,(unsigned long)self.issueCount,(unsigned long)self.selection.count,
        self.partial?SCL(@"parity.partial_readonly"):SCL(@"parity.preview_ready")];
    [self layoutRightPane];
}
- (void)updateDetails{
    NSInteger idx=self.table.selectedRow;
    if(idx>=0&&idx<(NSInteger)self.table.numberOfRows){
        NSDictionary *r=[self storageResultAtRow:idx];self.details.string=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",
         r[@"name"]?:@"",r[@"path"]?:@"",r[@"detail"]?:@"",r[@"status"]?:@""];
    }else {
        NSString *base=SCL(@"ui.read.only.tool.unknown.areas.are.not");
        if([self.page isEqual:SCPageDeveloper])base=SCL(self.developerCacheMode?@"cache.expanded.mode_note":@"parity.developer_note");
        else if([self.page isEqual:SCPageMigration]&&self.migrationGuide.count)base=[self.migrationGuide componentsJoinedByString:@"\n"];
        else if([self.page isEqual:SCPageCustomRules])base=self.customResults?SCL(@"parity.custom_results_note"):SCL(@"parity.custom_note");
        if(BroadPage(self.page)){
            NSMutableArray *lines=[NSMutableArray arrayWithObject:SCL(@"ui.scope.metadata_help")];
            if(self.broadRoot.path.length)[lines addObject:[NSString stringWithFormat:SCL(@"ui.scope.selected"),self.broadRoot.path]];
            if([self.page isEqual:SCPageDuplicates])[lines addObject:self.verifiedScan?SCL(@"parity.verified_ready"):SCL(@"ui.scope.suspected_help")];
            if([self.page isEqual:SCPageLarge])[lines addObject:SCL(@"parity.preview_ready")];
            [lines addObject:SCL(@"ui.scope.protected_note")];base=[lines componentsJoinedByString:@"\n"];
        }
        if(self.diagnostics.count)base=[NSString stringWithFormat:SCL(@"ui.skips.and.errors.up.to.300.shown"),base,[self.diagnostics componentsJoinedByString:@"\n"]];
        self.details.string=base;
    }
    [self updateControls];
}
