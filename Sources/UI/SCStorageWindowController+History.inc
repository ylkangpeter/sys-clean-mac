- (NSArray<NSDictionary *> *)historyDisplayRows:(NSArray<NSDictionary *> *)entries{
    NSMutableArray *rows=[NSMutableArray array];
    for(NSDictionary *entry in entries){
        NSString *name=SCHistoryPageLabel(entry[@"page"]);
        NSString *time=SCHistoryDateLabel(entry[@"timestamp"]);
        NSString *detail=[NSString stringWithFormat:SCL(@"ui.count.skips.errors.canceled.result"),entry[@"count"]?:@0,entry[@"issues"]?:@0,
            [entry[@"cancelled"] boolValue]?SCL(@"common.yes"):SCL(@"common.no"),SCHistoryResultLabel(entry)];
        if([entry[@"metadataOnly"] boolValue])detail=[detail stringByAppendingFormat:@"\n%@",
            [NSString stringWithFormat:SCL(@"history.metadata_summary"),SizeText(entry[@"logicalBytes"]),SizeText(entry[@"allocatedBytes"])]];
        if([entry[@"page"] isEqual:@"page.trash_restore"]&&[entry[@"review"] isKindOfClass:NSDictionary.class]&&[entry[@"review"][@"destination"] isKindOfClass:NSString.class])
            detail=[detail stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"journal.restore_destination"),entry[@"review"][@"destination"]]];
        if([entry[@"page"] isEqual:@"page.trash_delete"]&&[entry[@"review"] isKindOfClass:NSDictionary.class]&&[entry[@"review"][@"plannedCount"] isKindOfClass:NSNumber.class])
            detail=[detail stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"journal.deletion_count"),entry[@"review"][@"plannedCount"]]];
        BOOL pending=SCTrashJournalNeedsReview(entry);
        if(pending)detail=[detail stringByAppendingFormat:@"\n%@",SCL(@"journal.review_note")];
        NSMutableDictionary *row=[@{@"name":name,@"category":SCCategoryHistory,
            @"status":pending?SCHistoryResultLabel(entry):time,
            @"path":[entry[@"path"] isKindOfClass:NSString.class]?entry[@"path"]:@"",
            @"detail":pending?[NSString stringWithFormat:@"%@ · %@",time,detail]:detail,
            @"bytes":entry[@"movedBytes"]?:@0} mutableCopy];
        if(pending)row[@"journalRecord"]=entry;
        [rows addObject:[row copy]];
    }return rows;
}
- (void)acknowledgeHistory:(id)sender{
    (void)sender;
    NSInteger selected=self.table.selectedRow;
    if(self.busy||![self.page isEqual:SCPageHistory]||!self.historyValid||selected<0||selected>=(NSInteger)self.table.numberOfRows)return;
    NSDictionary *record=[self storageResultAtRow:selected][@"journalRecord"];
    if(!SCTrashJournalNeedsReview(record))return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"journal.review_action");
    NSString *reviewPath=record[@"path"]?:@"";
    if([record[@"page"] isEqual:@"page.trash_restore"]&&[record[@"review"][@"destination"] isKindOfClass:NSString.class])
        reviewPath=[reviewPath stringByAppendingFormat:@"\n%@",[NSString stringWithFormat:SCL(@"journal.restore_destination"),record[@"review"][@"destination"]]];
    a.informativeText=[NSString stringWithFormat:SCL(@"journal.review_confirm"),reviewPath];
    [a addButtonWithTitle:SCL(@"journal.acknowledge")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *error=nil;
        BOOL ok=SCTrashJournalAcknowledge(record[@"journalID"],record[@"outcome"],&error);
        [self loadPage];[self alert:SCL(@"journal.review_action") info:ok?SCL(@"journal.reviewed"):(error?:SCL(@"journal.review_changed"))];
    }];
}
- (void)exportHistory:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageHistory]||!self.historyValid||!self.filteredHistory.count)return;
    NSArray *entries=[self.filteredHistory copy];
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.export_history_title");a.informativeText=SCL(@"parity.export_history_message");
    NSButton *include=[NSButton checkboxWithTitle:SCL(@"parity.include_paths") target:nil action:NULL];
    include.state=NSControlStateValueOff;include.frame=NSMakeRect(0,0,400,26);a.accessoryView=include;
    [a addButtonWithTitle:SCL(@"parity.export")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        BOOL includePaths=include.state==NSControlStateValueOn;
        NSSavePanel *panel=[NSSavePanel savePanel];panel.allowedFileTypes=@[@"csv"];panel.nameFieldStringValue=@"SysClean-History.csv";
        [panel beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse saved){
            if(saved!=NSModalResponseOK)return;
            NSString *error=nil;BOOL ok=SCExportHistoryCSV(entries,includePaths,panel.URL,&error);
            [self alert:SCL(@"parity.export_history") info:ok?SCL(@"parity.export_done"):(error?:SCL(@"parity.operation_failed"))];
        }];
    }];
}
- (void)historyMaintenance:(BOOL)clear{
    if(self.busy||![self.page isEqual:SCPageHistory]||!self.historyValid)return;
    NSAlert *a=[NSAlert new];a.messageText=clear?SCL(@"parity.clear_title"):SCL(@"parity.prune_title");
    a.informativeText=clear?SCL(@"parity.clear_message"):SCL(@"parity.prune_message");
    [a addButtonWithTitle:SCL(@"parity.delete_records")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSString *error=nil;NSUInteger removed=0;
        BOOL ok=clear?SCClearHistory(&error):SCPruneHistory90Days([NSDate date],&removed,&error);
        NSString *info=ok?(clear?SCL(@"parity.clear_done"):[NSString stringWithFormat:SCL(@"parity.prune_done"),(unsigned long)removed]):
            (error?:SCL(@"parity.operation_failed"));
        [self loadPage];[self alert:a.messageText info:info];
    }];
}
- (void)clearHistory:(id)sender{(void)sender;[self historyMaintenance:YES];}
- (void)pruneHistory:(id)sender{(void)sender;[self historyMaintenance:NO];}
