- (void)chooseScope:(id)sender {
    (void)sender;
    BOOL cleanup=[self.page isEqual:SCPageCleanup];if(self.busy||(!BroadPage(self.page)&&!cleanup))return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=cleanup;
    panel.allowsMultipleSelection=NO;panel.canCreateDirectories=NO;panel.resolvesAliases=NO;
    panel.showsHiddenFiles=YES;panel.title=cleanup?SCBilingual(@"选择文件或目录",@"Choose File or Folder"):SCL(@"ui.scope.select_title");
    panel.prompt=SCL(@"ui.scope.select_prompt");panel.message=cleanup?SCBilingual(@"选择本地普通文件或目录，不依赖缓存规则。",@"Choose an ordinary local file or folder, without a cache rule."):SCL(@"ui.scope.select_message");
    panel.directoryURL=self.broadRoot?:[NSURL fileURLWithPath:@"/" isDirectory:YES];
    [panel beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK)return;
        NSURL *url=panel.URL;
        if(!url.isFileURL||!url.path.length){[self alert:SCL(@"ui.scope.invalid") info:SCL(@"ui.scope.invalid_message")];return;}
        if(!cleanup){self.broadRoot=[url copy];[self loadPage];return;}
        NSNumber *isDirectory=nil;
        if(![url getResourceValue:&isDirectory forKey:NSURLIsDirectoryKey error:NULL]||!isDirectory.boolValue){
            [self startScanWithVerifiedDuplicates:NO manualItem:url wholeItem:YES];return;
        }
        NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"复核方式",@"Review scope");
        a.informativeText=SCBilingual(@"整目录需要复核每个后代，含受保护或不可读取内容即阻止移动。扫描目录内容则可独立选择普通文件。",@"Whole-folder review checks every descendant and blocks moving when contents are protected or unreadable. Scanning contents allows independent selection of ordinary files.");
        [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
        [a addButtonWithTitle:SCBilingual(@"扫描单个文件",@"Scan individual files")];
        [a addButtonWithTitle:SCBilingual(@"复核整目录",@"Review whole folder")];
        [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse answer){
            if(answer==NSAlertSecondButtonReturn)[self startScanWithVerifiedDuplicates:NO manualItem:url wholeItem:NO];
            if(answer==NSAlertThirdButtonReturn)[self startScanWithVerifiedDuplicates:NO manualItem:url wholeItem:YES];
        }];
    }];
}
- (void)chooseStartupVolume:(id)sender {
    (void)sender;if(self.busy||!BroadPage(self.page))return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.scope.startup_title");
    a.informativeText=SCL(@"ui.scope.startup_message");
    [a addButtonWithTitle:SCL(@"ui.scope.select_prompt")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn){self.broadRoot=[NSURL fileURLWithPath:@"/" isDirectory:YES];[self loadPage];}
    }];
}
- (void)accessHelp:(id)sender {
    (void)sender;if(self.busy)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"ui.scope.help_title");a.informativeText=SCL(@"ui.scope.help_message");
    [a addButtonWithTitle:SCL(@"ui.scope.open_settings")];[a addButtonWithTitle:SCL(@"ui.close")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSURL *url=[NSURL URLWithString:@"x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"];
        if(!url||![[NSWorkspace sharedWorkspace] openURL:url])
            [self alert:SCL(@"ui.scope.help_title") info:SCL(@"ui.scope.settings_unavailable")];
    }];
}
- (void)startScan:(id)sender{
    (void)sender;if(self.busy)return;
    if([self.page isEqual:SCPageCustomRules]&&!self.customResults){[self previewCustomRule:nil];return;}
    if([self.page isEqual:SCPageDeveloper])self.developerCacheMode=NO;
    [self startScanWithVerifiedDuplicates:NO];
}
- (void)scanDeveloperCaches:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageDeveloper])return;
    self.developerCacheMode=YES;[self startScanWithVerifiedDuplicates:NO];
}
- (void)verifyDuplicateContents:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageDuplicates]||!self.broadRoot)return;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.verify_title");a.informativeText=SCL(@"parity.verify_message");
    [a addButtonWithTitle:SCL(@"parity.verify_action")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response==NSAlertFirstButtonReturn)[self startScanWithVerifiedDuplicates:YES];
    }];
}
- (void)startScanWithVerifiedDuplicates:(BOOL)verify {
    [self startScanWithVerifiedDuplicates:verify manualItem:nil wholeItem:NO];
}
- (void)startScanWithVerifiedDuplicates:(BOOL)verify manualItem:(NSURL *)item wholeItem:(BOOL)wholeItem {
    if(self.busy||(![self.page isEqual:SCPageCleanup]&&item))return;
    if([self.page isEqual:SCPageOverview]){[self loadPage];return;}
    NSString *page=self.page;BOOL broad=BroadPage(page);
    BOOL migration=[page isEqual:SCPageMigration],developer=[page isEqual:SCPageDeveloper],custom=[page isEqual:SCPageCustomRules]&&self.customResults;
    BOOL developerCache=developer&&self.developerCacheMode;
    NSURL *migrationSource=self.migrationSource,*migrationDestination=self.migrationDestination;
    NSDictionary *rule=self.activeCustomRule;NSURL *customRoot=self.activeCustomRoot;
    if(migration&&(!migrationSource||!migrationDestination))return;
    if(custom&&(!rule||!customRoot))return;
    self.verifiedScan=verify&&[page isEqual:SCPageDuplicates];[self resetSpaceView];self.migrationGuide=nil;
    [self hideObservedUsage];
    BOOL verified=self.verifiedScan;
    NSURL *scope=[self.broadRoot copy];
    if(broad&&!scope){self.summary.stringValue=SCL(@"ui.scope.none");return;}
    // Broad metadata analysis is not constrained by cleanup protection entries;
    // any later individual cleanup review reloads current protections and revalidates.
    NSArray *p=broad?@[]:SCLoadProtections();
    if(!p){self.summary.stringValue=SCL(@"ui.could.not.read.the.protection.list.scanning");
        if(custom){self.customResults=NO;self.activeCustomRule=nil;self.activeCustomRoot=nil;[self loadCustomRuleRows];[self filter:nil];}
        return;}
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.broadSummary=nil;
    self.diagnostics=@[];self.issueCount=0;self.partial=NO;self.busy=YES;
    self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    self.taskID=NSUUID.UUID.UUIDString;NSString *taskID=self.taskID;
    NSUInteger large=self.largeMB,dup=self.dupMB;
    [self.spinner startAnimation:nil];[self filter:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSMutableArray *issues=[NSMutableArray array];__block NSUInteger issueCount=0;__block BOOL incomplete=NO;
            void (^issue)(NSString *)=^(NSString *s){++issueCount;if(SCIsIncompleteIssue(s))incomplete=YES;if(issues.count<300&&s)[issues addObject:SCDisplayIssue(s)];};
            NSArray *result=nil;NSDictionary *metadata=nil,*migrationPlan=nil,*rulePlan=nil;
            @try {
                if(broad){
                    SCMetadataMode mode=[page isEqual:SCPageSpace]?SCMetadataModeSpace:
                        ([page isEqual:SCPageLarge]?SCMetadataModeLargeFiles:SCMetadataModeSuspectedDuplicates);
                    NSUInteger minimum=mode==SCMetadataModeLargeFiles?large:(mode==SCMetadataModeSuspectedDuplicates?dup:0);
                    metadata=verified?SCMetadataAnalyzeVerifiedDuplicates(scope,token,minimum,YES,issue):SCMetadataAnalyze(scope,mode,token,minimum,issue);result=metadata[@"rows"];
                    if(!metadata||[metadata[@"partial"] boolValue])incomplete=YES;
                }else if(developer){result=developerCache?SCAnalyze(page,token,p,large,dup,issue):SCDeveloperInventory(token,issue);}
                else if(migration){migrationPlan=SCMigrationPlan(migrationSource,migrationDestination,token,issue);result=migrationPlan[@"rows"];}
                else if(custom){rulePlan=SCPreviewCustomRule(rule,customRoot,token,p,issue);result=rulePlan[@"rows"];
                    if(!rulePlan||[rulePlan[@"partial"] boolValue])incomplete=YES;}
                else if([@[SCPageApplications,SCPageStartup,SCPageSystem] containsObject:page]){
                    result=SCInspect(page,token,p,issue);
                    if([page isEqual:SCPageApplications]&&!token.isCancelled)
                        result=[(result?:@[]) arrayByAddingObjectsFromArray:SCInspectPackageInventory(token,p)];
                    if([page isEqual:SCPageSystem]&&!token.isCancelled)
                        result=[[(result?:@[]) arrayByAddingObjectsFromArray:SCInspectManagement(token)] arrayByAddingObjectsFromArray:SCSystemStorageDiagnostics(token)];
                }
                else if([page isEqual:SCPageCleanup])result=item?(wholeItem?SCAnalyzeItem(item,token,p,issue):
                    SCAnalyzeDirectory(item,page,token,p,large,dup,issue)):SCAnalyze(page,token,p,large,dup,issue);
            }@catch(NSException *e){(void)e;issue(SCIncompleteIssue(SCL(@"ui.internal.task.exception.results.were.not.published")));result=@[];}
            if(!result)result=@[];
            BOOL cancelled=token.isCancelled||[metadata[@"cancelled"] boolValue]||[rulePlan[@"cancelled"] boolValue];
            NSUInteger observed=broad?[metadata[@"uniqueFiles"] unsignedIntegerValue]:result.count;
            NSUInteger skips=broad?MAX(issueCount,[metadata[@"skipped"] unsignedIntegerValue]):
                (custom?MAX(issueCount,[rulePlan[@"skipped"] unsignedIntegerValue]):issueCount);
            // Store summary only. No absolute paths, metadata identities, content or secrets.
            NSMutableDictionary *history=[@{@"page":page,@"timestamp":SCHistoryTimestampNow(),@"count":@(observed),@"issues":@(skips),@"cancelled":@(cancelled),@"partial":@(incomplete)} mutableCopy];
            if(broad){history[@"metadataOnly"]=@(!verified);history[@"logicalBytes"]=metadata[@"logicalBytes"]?:@0;history[@"allocatedBytes"]=metadata[@"allocatedBytes"]?:@0;}
            NSString *historyError=nil;
            if(!SCAppendHistory(history,&historyError)&&historyError)issue(historyError);
            NSArray *finished=[result copy],*notes=[issues copy];NSUInteger count=MAX(skips,issueCount);
            dispatch_async(dispatch_get_main_queue(),^{
                if(![self.taskID isEqual:taskID])return;
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];
                BOOL stale=!broad&&!migration&&(!developer||developerCache)&&![SCLoadProtections() isEqual:p];
                self.partial=cancelled||token.isCancelled||stale||incomplete;
                self.rows=stale?@[]:finished;self.diagnostics=notes;self.issueCount=count;
                if(broad){
                    self.broadSummary=metadata;
                    if([page isEqual:SCPageSpace]){
                        self.spaceSnapshot=(!cancelled&&!token.isCancelled)?SCVolumeSnapshotFromReport(metadata?:@{}):nil;
                        // A cancellation or partial observation is still useful
                        // read-only; do not save/compare it as a complete baseline.
                        [self displaySpaceBranch:@[]];
                    }else if([page isEqual:SCPageLarge]&&[metadata[@"categoryLogicalBytes"] isKindOfClass:NSDictionary.class]){
                        [self showObservedCategories:metadata];
                    }
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.scope.summary"),
                        cancelled||token.isCancelled?SCL(@"ui.canceled.partial.results"):(self.partial?SCL(@"ui.scope.finish_partial"):SCL(@"ui.scope.finish_complete")),
                        scope.path?:@"",(unsigned long)observed,(unsigned long)[metadata[@"visited"] unsignedIntegerValue],
                        (unsigned long)count,SizeText(metadata[@"logicalBytes"]),SizeText(metadata[@"allocatedBytes"])];
                    if([page isEqual:SCPageSpace]&&self.spaceBranch){
                        self.summary.stringValue=[self spaceBranchSummary:self.spaceBranch];
                    }
                }else if(migration){
                    self.migrationGuide=[migrationPlan[@"guide"] isKindOfClass:NSArray.class]?migrationPlan[@"guide"]:@[];
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"parity.migration_report"),migrationPlan[@"reason"]?:SCL(@"parity.operation_failed"),SizeText(migrationPlan[@"sourceBytes"]),SizeText(migrationPlan[@"destinationFreeBytes"])];
                }else if(custom){
                    self.summary.stringValue=[NSString stringWithFormat:SCL(@"parity.custom_result"),rulePlan[@"matched"]?:@0,rulePlan[@"excludedNotReviewable"]?:@0,rulePlan[@"visited"]?:@0,
                        rulePlan[@"error"]?:(self.partial?SCL(@"parity.partial_readonly"):SCL(@"parity.custom_results_note"))];
                }else self.summary.stringValue=[NSString stringWithFormat:SCL(@"ui.lu.items.skips.errors.lu.registered.scope"),
                   stale?SCL(@"ui.protection.changed.results.discarded"):(cancelled||token.isCancelled?SCL(@"ui.canceled.partial.results"):(count?SCL(@"ui.finished.with.skips"):SCL(@"ui.finished"))),
                   (unsigned long)self.rows.count,(unsigned long)count];
                [self filter:nil];
            });
        }
    });
}
- (void)cancel:(id)sender{(void)sender;SCTrashInvalidatePreview();[self.token cancel];self.summary.stringValue=SCL(@"ui.canceling.the.current.system.call.may.still");}
- (void)reveal:(id)sender{
    (void)sender;if(self.busy)return;NSInteger row=self.table.selectedRow;
    if(row<0||row>=(NSInteger)self.table.numberOfRows)return;NSDictionary *r=[self storageResultAtRow:row];
    NSString *path=r[@"path"];
    if(BroadPage(self.page)||([self.page isEqual:SCPageCustomRules]&&self.customResults)){
        if(!path.length||!SCBroadRowCanReveal(r)){
            [self alert:SCL(@"ui.could.not.reveal.safely") info:SCL(@"ui.scope.no_reveal")];return;
        }
        [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];return;
    }
    NSArray *p=SCLoadProtections();
    if(!p||!path.length||
        !(SCScanRowCanReveal(r,p)||SCInspectionRowCanReveal(r,p))){
        [self alert:SCL(@"ui.could.not.reveal.safely") info:SCL(@"ui.the.path.may.have.changed.be.protected")];return;
    }
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)alert:(NSString *)title info:(NSString *)info{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info;[a addButtonWithTitle:SCL(@"ui.ok")];[a beginSheetModalForWindow:[self presentationWindow] completionHandler:nil];
}
- (void)preview:(id)sender{
    (void)sender;if(self.busy||self.partial||!self.selection.count||!ReviewPage(self.page)||([self.page isEqual:SCPageDeveloper]&&!self.developerCacheMode))return;
    if([self.page isEqual:SCPageCustomRules]&&![SCLoadCustomRules(NULL) isEqual:self.customRules]){
        SCTrashInvalidatePreview();[self loadPage];[self alert:SCL(@"parity.custom_preview") info:SCL(@"parity.rules_changed")];return;
    }
    NSArray *p=SCLoadProtections();if(!p){[self alert:SCL(@"ui.invalid.protection.list") info:SCL(@"ui.preview.stopped")];return;}
    NSArray *snapshot=[self.rows copy];NSSet *selected=[self.selection copy];
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            BOOL metadata=NO;
            for (NSDictionary *row in snapshot) if ([selected containsObject:row[@"id"]] &&
                [row[@"metadataOnly"] isEqual:@YES]) {metadata=YES;break;}
            NSArray *reviewRows=metadata?SCObserveMetadataSelection(snapshot,selected,p,token):snapshot;
            NSDictionary *plan=SCTrashPreviewWithToken(reviewRows?:@[],selected,p,NO,token);
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self updateControls];
                if(token.isCancelled||![SCLoadProtections() isEqual:p]){SCTrashInvalidatePreview();return;}
                [self presentPlan:plan];
            });
        }
    });
}
- (void)presentPlan:(NSDictionary *)plan{
    NSArray *valid=plan[@"targets"]?:@[],*skipped=plan[@"skipped"]?:@[];
    if(!valid.count&&!skipped.count){SCTrashInvalidatePreview();[self alert:SCL(@"ui.no.previewable.items") info:plan[@"detail"]?:SCL(@"ui.selected.items.may.have.changed.scan.again")];return;}
    uint64_t allocated=0;NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *r in valid){
        uint64_t m=[r[@"allocated"] unsignedLongLongValue];allocated=UINT64_MAX-allocated<m?UINT64_MAX:allocated+m;
        if(lines.count<300){
            NSString *path=r[@"path"]?:r[@"name"]?:@"";
            [lines addObject:[r[@"directory"] boolValue]?[NSString stringWithFormat:@"%@\n%@",path,r[@"detail"]?:@""]:path];
        }
    }
    for(NSDictionary *r in skipped)if(lines.count<300)[lines addObject:[NSString stringWithFormat:SCL(@"ui.skipped"),r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?:SCL(@"ui.safety.check.failed")]];
    if(valid.count+skipped.count>300)[lines addObject:SCL(@"ui.showing.up.to.300.items.all.others")];
    BOOL canMove=[plan[@"ready"] boolValue]&&[plan[@"canExecute"] boolValue]&&valid.count>0&&
        valid.count+skipped.count<=300&&[plan[@"selectedCount"] unsignedIntegerValue]<=300;
    NSAlert *a=[NSAlert new];a.messageText=SCL(canMove?@"parity.move_confirm":@"parity.review_blocked");
    a.informativeText=[NSString stringWithFormat:SCL(canMove?@"parity.move_confirm_message":@"ui.reviewed.lu.items.selected.logical.size.allocated"),
        (unsigned long)valid.count,plan[@"selectedCount"]?:@0,SizeText(plan[@"bytes"]),SizeText(@(allocated)),plan[@"detail"]?:@""];
    NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,180)];t.editable=NO;t.string=[lines componentsJoinedByString:@"\n"];
    NSScrollView *s=Scroll(t,YES);s.frame=NSMakeRect(0,0,600,180);a.accessoryView=s;
    [a addButtonWithTitle:SCL(@"ui.close")];if(canMove)[a addButtonWithTitle:SCL(@"parity.move_button")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(canMove&&response==NSAlertSecondButtonReturn)[self confirmPlan:plan];else SCTrashInvalidatePreview();
    }];
}
- (void)confirmPlan:(NSDictionary *)plan {
    if(self.busy||![plan[@"ready"] boolValue]||![plan[@"canExecute"] boolValue]||
       [plan[@"targets"] count]+[plan[@"skipped"] count]>300||[plan[@"selectedCount"] unsignedIntegerValue]>300)return;
    if([self.page isEqual:SCPageCustomRules]&&![SCLoadCustomRules(NULL) isEqual:self.customRules]){
        SCTrashInvalidatePreview();[self loadPage];[self alert:SCL(@"parity.custom_preview") info:SCL(@"parity.rules_changed")];return;
    }
    NSArray *protection=SCLoadProtections();
    if(!protection){SCTrashInvalidatePreview();[self alert:SCL(@"ui.invalid.protection.list") info:SCL(@"ui.execution.condition.review.stopped")];return;}
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSArray *outcomes=SCTrashPerformPreview(plan,protection,token);
            NSMutableArray *lines=[NSMutableArray array];BOOL recorded=YES,uncertain=NO;NSUInteger moved=0;uint64_t movedBytes=0;
            NSMutableSet *movedIDs=[NSMutableSet set];
            for(NSDictionary *r in outcomes){
                if([r[@"outcome"] isEqual:@"moved"]){
                    moved++;uint64_t bytes=[r[@"movedBytes"] unsignedLongLongValue];
                    movedBytes=UINT64_MAX-movedBytes<bytes?UINT64_MAX:movedBytes+bytes;
                    if([r[@"id"] isKindOfClass:NSString.class])[movedIDs addObject:r[@"id"]];
                }else if([r[@"outcome"] isEqual:@"uncertain"])uncertain=YES;
                if(lines.count<300)[lines addObject:[NSString stringWithFormat:@"%@：%@\n%@",r[@"status"]?:SCL(@"ui.unknown"),r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?:@""]];
                // Only explicit confirmed review outcomes are saved, never a file's contents.
                NSDictionary *entry=@{@"page":SCPageReview,@"timestamp":SCHistoryTimestampNow(),
                  @"planID":plan[@"planID"]?:@"",@"path":r[@"path"]?:@"",@"outcome":r[@"outcome"]?:@"unknown",
                  @"result":r[@"outcome"]?:@"unknown",@"movedBytes":r[@"movedBytes"]?:@0,@"count":@1,@"issues":@0,@"cancelled":@(token.isCancelled)};
                if([r[@"journalHandled"] boolValue]){
                    if(![r[@"journalPersisted"] boolValue])recorded=NO;
                }else if(recorded&&!SCAppendHistory(entry,NULL))recorded=NO;
            }
            if(outcomes.count>300)[lines addObject:SCL(@"ui.showing.up.to.100.results.see.local")];
            NSString *summary=[NSString stringWithFormat:SCL(@"parity.move_summary"),(unsigned long)moved,SizeText(@(movedBytes)),
                (unsigned long)(outcomes.count-moved),recorded?SCL(@"ui.results.were.recorded.in.local.history"):SCL(@"ui.history.could.not.be.saved.completely")];
            if(uncertain)summary=[summary stringByAppendingFormat:@"\n%@",SCL(@"parity.move_uncertain")];
            NSString *report=[lines componentsJoinedByString:@"\n"];
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self.selection removeAllObjects];
                // A moved or uncertain target invalidates this scan's cleanup authority.
                // Keep only informational remaining rows; a fresh scan is required.
                NSMutableArray *remaining=[NSMutableArray array];
                for(NSDictionary *row in self.rows)if(![movedIDs containsObject:row[@"id"]?:@""])[remaining addObject:row];
                self.rows=remaining;self.partial=YES;[self filter:nil];[self updateControls];
                NSAlert *reportAlert=[NSAlert new];reportAlert.messageText=SCL(@"parity.move_results");
                reportAlert.informativeText=summary;
                NSTextView *text=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,560,220)];text.editable=NO;text.string=report;
                NSScrollView *sc=Scroll(text,YES);sc.frame=NSMakeRect(0,0,560,220);reportAlert.accessoryView=sc;
                [reportAlert addButtonWithTitle:SCL(@"ui.close")];[reportAlert beginSheetModalForWindow:[self presentationWindow] completionHandler:nil];
            });
        }
    });
}
