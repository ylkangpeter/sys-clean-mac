- (void)startScan:(id)sender{(void)sender;[self startScanDirectory:nil];}
- (void)startScanDirectory:(NSURL *)directory{[self startScanDirectory:directory indexedFile:nil];}
- (void)startScanDirectory:(NSURL *)directory indexedFile:(NSDictionary *)snapshot{
    [self startScanDirectory:directory indexedFile:snapshot manualItem:nil];
}
- (void)startScanDirectory:(NSURL *)directory indexedFile:(NSDictionary *)snapshot manualItem:(NSURL *)item{
    if(self.busy)return;
    if([self.page isEqual:@"重复文件"]){
        NSAlert *consent=[NSAlert new];
        consent.messageText=SCBilingual(@"允许精确比对文件内容？",@"Allow exact file content comparison?");
        consent.informativeText=SCBilingual(@"仅对符合资格的同大小候选读取字节，计算 SHA-256 并核对内容。不显示或上传原文，不移动文件。",@"Only eligible same-size candidates are read to calculate SHA-256 and compare bytes. File contents are not displayed or uploaded, and files are not moved.");
        [consent addButtonWithTitle:SCText(@"取消")];
        [consent addButtonWithTitle:SCBilingual(@"允许比对",@"Allow comparison")];
        if([consent runModal]!=NSAlertSecondButtonReturn)return;
    }
    if([self.page isEqual:@"概览"]){
        [self selectNavigationPage:@"系统清理"];
        self.page=@"系统清理";[self loadPage];
    }
    self.request++;
    NSArray *p=SCLoadProtections();
    if(!p){
        SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.partial=YES;
        self.indexReady=NO;self.indexCount=self.offset=0;self.indexStatus=(SCIndexScanStatus){.completion=SCIndexCompletionFailed};
        self.summary.stringValue=SCBilingual(@"保护名单读取失败，扫描已停止。",@"Could not read the protection list; scanning stopped.");[self filter:nil];return;
    }
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.diagnostics=@[];self.issueCount=0;self.partial=NO;self.limited=NO;self.busy=YES;
    self.request++;self.indexReady=NO;self.indexCount=self.offset=0;
    self.indexStatus=(SCIndexScanStatus){.completion=SCIndexCompletionFailed};
    self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    self.taskID=NSUUID.UUID.UUIDString;NSString *taskID=self.taskID,*page=self.page;
    NSDictionary *rule=self.customRule;
    BOOL indexTask=[page isEqual:@"全盘索引"]&&!snapshot&&!item&&!rule;
    self.scope=snapshot[@"path"]?:item.path?:directory.path?:@"default";
    self.heading.stringValue=rule?[NSString stringWithFormat:@"%@ · %@",SCText(page),rule[@"name"]]:SCText(page);
    NSUInteger large=self.largeMB,dup=self.dupMB;
    [self.spinner startAnimation:nil];[self filter:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSMutableArray *issues=[NSMutableArray array];__block NSUInteger issueCount=0;__block BOOL incomplete=NO,limited=NO;
            void (^issue)(NSString *)=^(NSString *s){++issueCount;
                if(indexTask){if(issues.count<300&&s)[issues addObject:s];return;}
                if(SCIsIncompleteIssue(s))incomplete=YES;if([s hasPrefix:@"[覆盖受限]"]){
                    if(!limited)[issues insertObject:s atIndex:0];limited=YES;
                    if(issues.count>300)[issues removeLastObject];
                }else if(issues.count<300&&s)[issues addObject:s];};
            NSArray *result=nil;SCIndexScanStatus indexStatus={.completion=SCIndexCompletionFailed};
            @try {
                if(snapshot){
                    result=@[];
                    if(SCIndexRowCanReveal(snapshot)){
                        NSArray *observations=SCAnalyzeFile([NSURL fileURLWithPath:snapshot[@"path"]],token,p,issue);
                        for(NSDictionary *candidate in observations){
                            SCFileIdentity *identity=candidate[@"identity"];
                            if([candidate[@"path"] isEqual:snapshot[@"path"]]&&
                               (!identity||(identity.deviceID==[snapshot[@"indexDevice"] unsignedIntValue]&&
                                identity.inode==[snapshot[@"indexInode"] unsignedLongLongValue]))&&SCIndexRowCanReveal(snapshot)){
                                result=@[candidate];break;
                            }
                        }
                    }
                    if(!result.count&&!token.cancelled)issue(SCBilingual(@"[不完整] 文件已变化或不在可复核范围，请重新索引或在 Finder 中查看。",@"[不完整] File changed or unavailable for review. Reindex or inspect in Finder."));
                }else if(item){
                    result=SCAnalyzeItem(item,token,p,issue);
                }else if(rule){
                    NSArray *files=SCAnalyzeRule(directory,[rule[@"recursive"] boolValue],token,p,issue);
                    NSMutableArray *matched=[NSMutableArray array];
                    for(NSDictionary *file in files)@autoreleasepool{
                        if(token.isCancelled)break;
                        if(SCRuleMatches(rule,file))[matched addObject:file];
                    }
                    result=matched;
                }else if(indexTask)result=SCIndexScanWithStatus(directory?:[NSURL fileURLWithPath:@"/" isDirectory:YES],token,p,&indexStatus,issue);
                else if(ApplePage(page))result=SCAppleInspect(page,token,p,issue);
                else if([page isEqual:@"废纸篓"])result=SCTrashInventory(token,p,issue);
                else if([page isEqual:@"开发环境"])result=SCDeveloperInspect(directory,token,p,issue);
                else if([SCSpecialPages() containsObject:page])result=SCSpecialScan(page,directory,token,p,issue);
                else if(directory)result=SCAnalyzeDirectory(directory,page,token,p,large,dup,issue);
                else if([@[@"应用管理",@"启动项",@"系统检查"] containsObject:page])result=SCInspect(page,token,p,issue);
                else result=SCAnalyze(page,token,p,large,dup,issue);
            }@catch(NSException *e){(void)e;indexStatus.completion=SCIndexCompletionFailed;issue(SCBilingual(@"[不完整] 内部任务异常；本次结果未发布。",@"[不完整] An internal task failed; results were not published."));result=@[];}
            if(!result)result=@[];
            if(indexTask){
                incomplete=indexStatus.completion==SCIndexCompletionFailed||indexStatus.completion==SCIndexCompletionPartial;
                limited=indexStatus.completion==SCIndexCompletionLimited||indexStatus.excluded>0;
            }
            BOOL cancelled=token.isCancelled||(indexTask&&indexStatus.completion==SCIndexCompletionCancelled);
            BOOL committedIndex=indexTask&&SCIndexStatusCanBrowse(indexStatus);
            NSUInteger observedCount=committedIndex?indexStatus.totalIndexed:result.count;
            // Store summary only. No absolute paths, metadata identities, content or secrets.
            NSDictionary *history=@{@"page":page,@"timestamp":DateText(NSDate.date),@"count":@(observedCount),@"issues":@(issueCount),@"cancelled":@(cancelled),@"partial":@(cancelled||incomplete||limited)};
            NSString *historyError=nil;
            if(!SCAppendHistory(history,&historyError)&&historyError)issue(historyError);
            NSArray *finished=[result copy],*notes=[issues copy];NSUInteger count=issueCount;
            dispatch_async(dispatch_get_main_queue(),^{
                if(![self.taskID isEqual:taskID])return;
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];
                BOOL stale=![SCLoadProtections() isEqual:p];
                self.partial=cancelled||token.isCancelled||stale||incomplete;self.limited=limited;
                self.indexReady=committedIndex&&!stale&&!cancelled&&!token.isCancelled;
                if(indexTask)self.indexStatus=indexStatus;
                // User cancellation, invalid protections and stale tasks can never make a preview.
                self.rows=(stale||(indexTask&&!self.indexReady))?@[]:finished;self.diagnostics=notes;self.issueCount=count;
                NSString *stateLabel=nil;
                if(stale)stateLabel=SCBilingual(@"保护已变化，结果丢弃",@"Protections changed; results discarded");
                else if(cancelled||token.isCancelled)stateLabel=SCBilingual(@"已取消（部分结果）",@"Cancelled (partial results)");
                else if(indexTask&&indexStatus.completion==SCIndexCompletionFailed)stateLabel=SCBilingual(@"索引失败，本次结果未发布",@"Index failed; no new results published");
                else if(incomplete)stateLabel=SCBilingual(@"不完整（部分结果）",@"Incomplete (partial results)");
                else if(limited)stateLabel=SCBilingual(@"覆盖受限",@"Limited coverage");
                else stateLabel=count?SCBilingual(@"完成（含跳过）",@"Complete (some skipped)"):SCBilingual(@"完成",@"Complete");
                self.summary.stringValue=[NSString stringWithFormat:SCBilingual(@"%@ · %lu 项 · 跳过/错误 %lu · %@",@"%@ · %lu items · %lu skipped/errors · %@"),
                   stateLabel,(unsigned long)self.rows.count,(unsigned long)count,snapshot?snapshot[@"path"]:item?item.path:directory?directory.path:SCBilingual(@"默认范围",@"Default scope")];
                [self filter:nil];
                if(self.indexReady)[self changeIndexPage:nil];
            });
        }
    });
}
- (void)cancel:(id)sender{(void)sender;SCTrashInvalidatePreview();[self.token cancel];self.summary.stringValue=SCBilingual(@"正在取消… 当前系统调用可能尚未结束。",@"Cancelling… The current system call may still be running.");}
- (void)reveal:(id)sender{
    (void)sender;if(self.busy)return;NSInteger row=self.table.selectedRow;
    if(row<0||row>=(NSInteger)self.table.numberOfRows)return;NSDictionary *r=[self resultAtRow:row];
    NSString *path=r[@"path"];NSArray *p=SCLoadProtections();
    if(!p||!path.length||
        !([self.page isEqual:@"全盘索引"]?SCIndexRowCanReveal(r):(SCScanRowCanReveal(r[@"originalObservation"]?:r,p)||SCInspectionRowCanReveal(r,p)||(InventoryPage(self.page)&&path.isAbsolutePath&&[NSFileManager.defaultManager fileExistsAtPath:path])))){
        [self alert:SCBilingual(@"无法安全定位",@"Cannot safely reveal item") info:SCBilingual(@"路径可能已变化，或该行仅是统计/诊断。请重新扫描。",@"The path may have changed, or the row may contain only statistics or diagnostics. Scan again.")];return;
    }
    [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[[NSURL fileURLWithPath:path]]];
}
- (void)alert:(NSString *)title info:(NSString *)info{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info;[a addButtonWithTitle:SCBilingual(@"确定",@"OK")];[a beginSheetModalForWindow:self.window completionHandler:nil];
}
- (void)preview:(id)sender{
    (void)sender;if(self.busy||self.partial||!self.selection.count)return;
    NSArray *p=SCLoadProtections();if(!p){[self alert:SCBilingual(@"保护名单无效",@"Invalid protection list") info:SCBilingual(@"预览已停止。",@"Preview stopped.")];return;}
    NSSet *selected=[self.selection copy];
    NSArray *snapshot=[self.rows copy];
    BOOL partial=self.partial;
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSDictionary *plan=SCTrashPreviewWithToken(snapshot,selected,p,partial,token);
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self updateControls];
                if(token.isCancelled||![SCLoadProtections() isEqual:p]){SCTrashInvalidatePreview();self.rows=@[];self.partial=YES;[self.selection removeAllObjects];self.summary.stringValue=token.isCancelled?SCBilingual(@"预览已取消，请重新扫描。",@"Preview cancelled. Scan again."):SCBilingual(@"保护设置已变化，请重新扫描。",@"Protections changed. Scan again.");[self filter:nil];return;}
                [self presentPlan:plan];
            });
        }
    });
}
- (void)presentPlan:(NSDictionary *)plan{
    NSArray *valid=plan[@"targets"]?:@[],*skipped=plan[@"skipped"]?:@[];
    NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *r in valid)[lines addObject:[NSString stringWithFormat:SCBilingual(@"%@ — 风险：%@\n%@",@"%@ — Risk: %@\n%@"),r[@"path"]?:r[@"name"]?:@"",DisplayText(r[@"risk"]?:@"未知"),DisplayText(r[@"detail"])]];
    for(NSDictionary *r in skipped)[lines addObject:[NSString stringWithFormat:SCBilingual(@"跳过：%@ — %@",@"Skipped: %@ — %@"),r[@"path"]?:r[@"name"]?:@"",r[@"detail"]?DisplayText(r[@"detail"]):SCBilingual(@"安全检查未通过",@"Safety check failed")]];
    BOOL canExecute=[plan[@"canExecute"] boolValue];
    NSAlert *a=[NSAlert new];a.messageText=canExecute?SCBilingual(@"确认移入废纸篓",@"Confirm move to Trash"):SCBilingual(@"无法清理所选项目",@"Cannot clean selected items");
    a.informativeText=[NSString stringWithFormat:SCBilingual(@"所选 %@ 项，可移动 %lu 项，跳过 %lu 项；逻辑大小 %@。\n%@%@",@"%@ selected, %lu movable, %lu skipped; logical size %@.\n%@%@"),plan[@"selectedCount"]?:@0,(unsigned long)valid.count,(unsigned long)skipped.count,SizeText(plan[@"bytes"]),DisplayText(plan[@"detail"]),canExecute?SCBilingual(@"\n所选文件可能包含个人数据或仍在使用的文件；请逐项核对路径和风险。确认后将移入废纸篓，取消为默认选项。",@"\nSelected files may contain personal data or still be in use. Check each path and risk. Confirmation moves them to Trash; Cancel is the default."):SCBilingual(@"\n请查看跳过原因并重新扫描。",@"\nReview the reasons for skipped items and scan again.")];
    NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,180)];t.editable=NO;t.string=[lines componentsJoinedByString:@"\n"];
    NSScrollView *sc=Scroll(t,YES);sc.frame=NSMakeRect(0,0,600,180);a.accessoryView=sc;
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];if(canExecute)[a addButtonWithTitle:SCBilingual(@"移入废纸篓",@"Move to Trash")];
    [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(canExecute&&response==NSAlertSecondButtonReturn)[self confirmPlan:plan];else SCTrashInvalidatePreview();
    }];
}
- (void)confirmPlan:(NSDictionary *)plan {
    NSArray *protection=SCLoadProtections();
    if(!protection){SCTrashInvalidatePreview();[self alert:SCBilingual(@"保护名单无效",@"Invalid protection list") info:SCBilingual(@"清理已停止。",@"Cleanup stopped.")];return;}
    self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    [self.spinner startAnimation:nil];[self updateControls];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        @autoreleasepool{
            NSArray *outcomes=SCTrashPerformPreview(plan,protection,token);
            NSMutableArray *lines=[NSMutableArray array];BOOL recorded=YES;uint64_t movedBytes=0;NSUInteger moved=0;
            for(NSDictionary *r in outcomes){
                NSString *code=r[@"outcome"]?:@"unknown";
                if([code isEqual:@"moved"]){moved++;uint64_t n=[r[@"movedBytes"] unsignedLongLongValue];movedBytes=UINT64_MAX-movedBytes<n?UINT64_MAX:movedBytes+n;}
                [lines addObject:[NSString stringWithFormat:@"%@：%@\n%@",DisplayText(r[@"status"]?:code),r[@"path"]?:r[@"name"]?:@"",DisplayText(r[@"detail"])]];
                NSDictionary *entry=@{@"page":@"清理",@"timestamp":DateText(NSDate.date),@"planID":plan[@"planID"]?:@"",@"path":r[@"path"]?:@"",@"outcome":code,@"result":r[@"status"]?:code,@"detail":r[@"detail"]?:@"",@"movedBytes":r[@"movedBytes"]?:@0,@"count":@1,@"issues":@(![code isEqual:@"moved"]||![r[@"recoveryRecorded"] boolValue]),@"cancelled":@(token.isCancelled)};
                if([r[@"journalHandled"] boolValue]){
                    if(![r[@"journalPersisted"] boolValue])recorded=NO;
                }else if(!SCAppendHistory(entry,NULL))recorded=NO;
            }
            NSString *report=[NSString stringWithFormat:SCBilingual(@"已移入废纸篓 %lu 项，逻辑大小 %@。这不是已释放空间。%@%@\n%@",@"Moved %lu items to Trash, logical size %@. This is not freed space.%@%@\n%@"),(unsigned long)moved,SizeText(@(movedBytes)),token.isCancelled?SCBilingual(@" 已取消，已完成的移动不会撤销。",@" Cancelled; completed moves are not undone."):@"",recorded?SCBilingual(@" 逐项结果已保存到本机历史。",@" Individual results were saved to local history."):SCBilingual(@" 历史保存不完整。",@" History was not fully saved."),[lines componentsJoinedByString:@"\n"]];
            dispatch_async(dispatch_get_main_queue(),^{
                self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];[self.selection removeAllObjects];self.rows=@[];self.partial=YES;self.diagnostics=@[];self.summary.stringValue=SCBilingual(@"清理已结束，请重新扫描以获取当前结果。",@"Cleanup finished. Scan again for current results.");[self filter:nil];
                NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"清理结果",@"Cleanup results");a.informativeText=SCBilingual(@"已处理的项目及状态如下。",@"Processed items and their status are listed below.");
                NSTextView *t=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,600,220)];t.editable=NO;t.string=report;
                NSScrollView *sc=Scroll(t,YES);sc.frame=NSMakeRect(0,0,600,220);a.accessoryView=sc;[a addButtonWithTitle:SCBilingual(@"关闭",@"Close")];[a beginSheetModalForWindow:self.window completionHandler:nil];
            });
        }
    });
}
