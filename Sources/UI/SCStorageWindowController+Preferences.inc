- (void)showPreferencesOperations:(id)sender{
    (void)sender;if(!self.busy&&[self.page isEqual:SCPageSettings])SCShowPreferencesOperations([self presentationWindow], ^{[self loadPage];});
}
- (void)protectSelectedPath:(id)sender{
    (void)sender;if(self.busy)return;NSInteger i=self.table.selectedRow;
    if(i<0||i>=(NSInteger)self.table.numberOfRows)return;
    NSString *path=[self storageResultAtRow:i][@"path"];
    if([path hasPrefix:@"/"])SCShowPathProtectionOperations([self presentationWindow],path,^{[self loadPage];});
}
- (void)browseProtection:(id)sender {
    (void)sender;if(self.busy)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseFiles=YES;panel.canChooseDirectories=YES;panel.allowsMultipleSelection=NO;
    [panel beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response==NSModalResponseOK&&panel.URL.isFileURL){self.protectionInput.stringValue=panel.URL.path;[self.protectionType selectItemAtIndex:0];}
    }];
}
- (void)addProtection:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageSettings])return;
    NSArray *current=SCLoadSavedProtections();
    if(!current){self.protectionFeedback.stringValue=SCL(@"ui.damaged.protection.settings.cannot.be.overwritten");return;}
    NSString *value=[self.protectionInput.stringValue stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(self.protectionType.indexOfSelectedItem==0&&[value hasPrefix:@"/"])value=value.stringByStandardizingPath;
    else if(self.protectionType.indexOfSelectedItem==1&&![value hasPrefix:@"bundle:"])value=[@"bundle:" stringByAppendingString:value];
    else if(self.protectionType.indexOfSelectedItem==2&&![value containsString:@":"])value=[@"ext:" stringByAppendingString:value.lowercaseString];
    if(!SCValidProtection(value)||current.count>=256){self.protectionFeedback.stringValue=SCL(@"ui.enter.a.valid.absolute.path.or.bundle");return;}
    if(![current isEqual:SCLoadSavedProtections()]||(![current containsObject:value]&&!SCSaveProtections([current arrayByAddingObject:value]))){self.protectionFeedback.stringValue=SCL(@"prefs.invalid");return;}
    self.protectionInput.stringValue=@"";self.protectionFeedback.stringValue=SCL(@"prefs.path_added");[self loadPage];
}
- (void)removeProtection:(id)sender{
    (void)sender;NSInteger idx=self.table.selectedRow;if(idx<0||idx>=(NSInteger)self.table.numberOfRows)return;
    NSString *value=[self storageResultAtRow:idx][@"protection"];NSArray *all=SCLoadSavedProtections();if(!value||!all)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.remove.protection");a.informativeText=SCL(@"prefs.remove_warning");
    [a addButtonWithTitle:SCL(@"ui.remove.protection")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSMutableArray *p=[all mutableCopy];[p removeObject:value];
        if(![all isEqual:SCLoadSavedProtections()]||!SCSaveProtections(p)){
            [self alert:SCL(@"ui.invalid.protection.entry") info:SCL(@"prefs.invalid")];return;
        }
        [self loadPage];
    }];
}
- (void)options:(id)sender {
    (void)sender;[self.thresholdSettings setLargeMiB:(NSInteger)self.largeMB duplicateMiB:(NSInteger)self.dupMB];
    [self layoutRightPane];
}
- (BOOL)canChangeLanguage {
    return !self.busy && [self presentationWindow].attachedSheet==nil;
}
- (BOOL)changeLanguagePreference:(NSString *)preference {
    if(![self canChangeLanguage]||!SCLanguageCanChangeAcrossWindows()||![SCLanguageChoices() containsObject:preference])return NO;
    if([preference isEqual:SCLanguagePreference()])return YES;
    return SCSetLanguagePreference(preference);
}
- (void)refreshProtections:(NSNotification *)notification {
    (void)notification;
    SCTrashInvalidatePreview();[self.selection removeAllObjects];
    if(self.busy){[self.token cancel];return;}
    [self loadPage];
}
- (void)refreshLanguage:(NSNotification *)notification {
    (void)notification;
    SCTrashInvalidatePreview();[self.selection removeAllObjects];
    self.heading.stringValue=SCPageLabel(self.page);
    NSArray *pages=Pages();
    for(SCNavigationButton *button in self.navigationButtons){
        if(button.tag>=0&&(NSUInteger)button.tag<pages.count){button.title=SCPageLabel(pages[(NSUInteger)button.tag]);button.accessibilityLabel=button.title;[button refreshTitleStyle];}
    }
    NSDictionary *titles=@{@"pick":SCL(@"ui.select"),@"name":SCL(@"ui.name"),@"category":SCL(@"ui.type"),@"bytes":SCL(@"ui.logical.size"),@"allocated":SCL(@"ui.allocated.size"),@"modified":SCL(@"ui.modified"),@"risk":SCL(@"ui.risk"),@"status":SCL(@"ui.status"),@"path":SCL(@"ui.path")};
    for(NSTableColumn *column in self.table.tableColumns)column.title=titles[column.identifier]?:column.title;
    self.cancel.title=SCL(@"ui.cancel");self.locate.title=SCL(@"ui.reveal.in.finder");
    self.add.title=SCL(@"ui.add.protection");self.remove.title=SCL(@"ui.remove.protection");self.options.title=SCL(@"ui.analysis.thresholds");
    self.scopeButton.title=SCL(@"ui.scope.choose");self.volumeButton.title=SCL(@"ui.scope.startup");self.accessButton.title=SCL(@"ui.scope.access_help");
    self.saveSnapshot.title=SCL(@"parity.save_snapshot");self.compareSnapshot.title=SCL(@"parity.compare_snapshot");self.spaceTrend.title=SCL(@"space.trend.action");
    self.spaceDetails.title=SCL(@"space.details.action");self.spaceOpen.title=SCL(@"space.tree.open");self.spaceUp.title=SCL(@"space.tree.up");
    self.migrationSourceButton.title=SCL(@"parity.choose_source");self.migrationDestinationButton.title=SCL(@"parity.choose_destination");
    self.migrationGuideButton.title=SCL(@"parity.show_guide");self.migrationCopyButton.title=SCL(@"migration.copy.panel_start");
    [self.thresholdSettings updateLanguage];
    self.protectionInput.placeholderString=SCL(@"history.parity.protection.ext_example");
    NSArray *ruleLabels=@[SCL(@"parity.custom_name"),SCL(@"parity.custom_includes"),SCL(@"parity.custom_excludes"),SCL(@"parity.custom_ext"),SCL(@"parity.custom_days"),SCL(@"parity.custom_bytes")];
    for(NSUInteger i=0;i<self.ruleFields.count&&i<ruleLabels.count;i++){
        self.ruleFields[i].placeholderString=ruleLabels[i];self.ruleFields[i].accessibilityLabel=ruleLabels[i];
    }
    self.ruleRecursive.title=SCL(@"parity.custom_recursive");self.ruleEnabled.title=SCL(@"parity.custom_enabled");
    if(self.previewedRule&&self.rulePreviewMatched&&self.rulePreviewReviewable)
        self.ruleFeedback.stringValue=[NSString stringWithFormat:SCBilingual(@"匹配 %@ 项，可复核 %@ 项。核对后保存。",@"%@ matches, %@ reviewable. Review before saving."),self.rulePreviewMatched,self.rulePreviewReviewable];
    [self updateRulePreviewDetails];
    NSArray<NSView *> *editorViews=self.ruleEditor.arrangedSubviews;
    if(editorViews.count>12){
        [(NSButton *)editorViews[1] setTitle:SCBilingual(@"选择目录…",@"Choose folder…")];
        [(NSButton *)editorViews[10] setTitle:SCBilingual(@"先预览匹配结果",@"Preview matches")];
        self.ruleSave.title=SCBilingual(@"核对后保存",@"Save after review");
        [(NSButton *)editorViews[12] setTitle:SCL(@"ui.cancel")];
    }
    if(!self.ruleRoot)self.ruleRootLabel.stringValue=SCL(@"parity.custom_choose");
    self.growthPercent.placeholderString=SCBilingual(@"增幅 %",@"Growth %");
    self.growthMinimum.placeholderString=SCBilingual(@"最小增量 MiB",@"Minimum increase MiB");
    self.growthPercent.toolTip=self.growthPercent.placeholderString;self.growthMinimum.toolTip=self.growthMinimum.placeholderString;
    NSArray *baselineLabels=@[SCL(@"space.compare.prior"),SCL(@"space.compare.days7"),SCL(@"space.compare.days30")];
    for(NSMenuItem *item in self.growthBaseline.itemArray){
        if(item.tag>=1&&item.tag<=3)item.title=baselineLabels[(NSUInteger)item.tag-1];
        else if([item.representedObject isKindOfClass:NSDictionary.class])item.title=[NSString stringWithFormat:SCL(@"space.compare.custom"),SCVolumeSnapshotDateLabel(item.representedObject[@"timestamp"])];
    }
    if([self.page isEqual:SCPageSpace]&&self.spaceBranch)self.summary.stringValue=[self spaceBranchSummary:self.spaceBranch];
    if([self.page isEqual:SCPageSpace]&&self.spaceTabs.selectedSegment==2)[self growthControlsChanged:nil];
    [self.protectionType itemAtIndex:0].title=SCBilingual(@"文件或目录",@"File or folder");
    [self.protectionType itemAtIndex:2].title=SCBilingual(@"扩展名或规则",@"Extension or rule");
    self.protectionBrowse.title=SCBilingual(@"浏览…",@"Browse…");
    [self updateMigrationStepLabels];
    [self.spaceTabs setLabel:SCBilingual(@"明细",@"Details") forSegment:0];
    [self.spaceTabs setLabel:SCBilingual(@"矩形图",@"Treemap") forSegment:1];
    [self.spaceTabs setLabel:SCBilingual(@"异常增长",@"Growth") forSegment:2];
    self.verifyDuplicates.title=SCL(@"parity.verify_duplicates");self.preferencesOperations.title=SCL(@"prefs.title");
    self.protectSelectedPath.title=SCL(@"prefs.protect_path");self.developerCacheScan.title=SCL(@"cache.expanded.scan");
    self.customAdd.title=SCL(@"parity.custom_add");self.customEdit.title=SCL(@"parity.custom_edit");self.customRemove.title=SCL(@"parity.custom_remove");
    self.customImport.title=SCL(@"parity.custom_import");self.customExport.title=SCL(@"parity.custom_export");self.customBack.title=SCL(@"parity.custom_back");
    self.historyExport.title=SCL(@"parity.export_history");self.historyPrune.title=SCL(@"parity.prune_history");self.historyClear.title=SCL(@"parity.clear_history");self.historyAcknowledge.title=SCL(@"journal.review_action");
    NSArray *periodTitles=@[SCL(@"parity.history_all"),SCL(@"parity.history_7"),SCL(@"parity.history_30"),SCL(@"parity.history_90")];
    for(NSUInteger i=0;i<periodTitles.count&&i<(NSUInteger)self.historyPeriod.numberOfItems;i++)[self.historyPeriod itemAtIndex:(NSInteger)i].title=periodTitles[i];
    self.languageLabel.stringValue=SCL(@"settings.language_label");
    for(NSMenuItem *item in self.languagePopup.itemArray){item.title=SCLanguageLabel(item.representedObject);if([item.representedObject isEqual:SCLanguagePreference()])[self.languagePopup selectItem:item];}
    [self updateSearchPrompt];[self.table reloadData];[self updateDetails];
}
- (void)languageChoice:(NSPopUpButton *)sender {
    NSString *choice=sender.selectedItem.representedObject;
    if([self changeLanguagePreference:choice])return;
    for(NSMenuItem *item in sender.itemArray)if([item.representedObject isEqual:SCLanguagePreference()])[sender selectItem:item];
    [self alert:SCL(@"common.language") info:SCL(@"language.unavailable")];
}
