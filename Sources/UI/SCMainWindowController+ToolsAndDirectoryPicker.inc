- (void)clearIndex:(id)sender{
    (void)sender;
    if(self.busy||self.window.attachedSheet){NSBeep();return;}
    NSAlert *alert=[NSAlert new];
    alert.messageText=SCBilingual(@"清除本地文件索引？",@"Clear the local file index?");
    alert.informativeText=SCBilingual(@"清除已保存的路径、大小和修改时间。原文件、空间快照及操作历史均保留。下次索引会重新遍历。",@"Remove indexed paths, sizes and modification dates. Files, snapshots and history are preserved. The next scan will rebuild the index.");
    [alert addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [alert addButtonWithTitle:SCBilingual(@"清除索引",@"Clear Index")];
    if([alert runModal]!=NSAlertSecondButtonReturn)return;
    self.request++;self.busy=YES;[self updateControls];self.cancel.hidden=YES;
    [self.spinner startAnimation:nil];
    self.summary.stringValue=SCBilingual(@"正在清除本地索引…",@"Clearing local index…");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
        BOOL ok=SCIndexClear();
        dispatch_async(dispatch_get_main_queue(),^{
            self.busy=NO;[self.spinner stopAnimation:nil];
            if(ok&&[self.page isEqual:@"全盘索引"])[self loadPage];
            [self updateControls];
            self.summary.stringValue=ok?SCBilingual(@"已清除本地文件索引。",@"Local file index cleared."):SCBilingual(@"清除失败，请检查存储权限。",@"Could not clear index. Check storage permissions.");
        });
    });
}
- (void)openTools:(id)sender {
    (void)sender;if(self.busy)return;
    if([self.page isEqual:@"概览"]){
        [self selectNavigationPage:@"全盘索引"];
        self.page=@"全盘索引";[self loadPage];[self startScan:nil];
    }else if([self.page isEqual:@"全盘索引"]){
        NSInteger i=self.table.selectedRow;
        if(i<0||i>=(NSInteger)self.table.numberOfRows)return;
        NSDictionary *snapshot=[self resultAtRow:i];
        [self selectNavigationPage:@"系统清理"];
        self.page=@"系统清理";[self loadPage];
        [self startScanDirectory:nil indexedFile:snapshot];
    }else if([self.page isEqual:@"设置"]){
        SCShowPreferences(self.window,^{[self loadPage];});
    }else if([self.page isEqual:@"废纸篓"]){
        SCShowTrashManager(self.window,^{if(!self.busy&&[self.page isEqual:@"废纸篓"])[self startScan:nil];});
    }else if([self.page isEqual:@"开发环境"]){
        NSInteger idx=self.table.selectedRow;
        if(idx>=0&&idx<(NSInteger)self.table.numberOfRows)SCDeveloperManage(self.window,[self resultAtRow:idx],^{[self startScan:nil];});
    }else if(ApplePage(self.page)){
        NSInteger idx=self.table.selectedRow;
        if(idx>=0&&idx<(NSInteger)self.table.numberOfRows)SCAppleManage(self.window,[self resultAtRow:idx],^{[self startScan:nil];});
    }else if([self.page isEqual:@"空间分析"]){
        [self openPageIdentifier:SCPageSpace];
    }else if([self.page isEqual:@"系统清理"]){
        [self openPageIdentifier:SCPageCustomRules];
    }else if([self.page isEqual:@"历史记录"]){
        SCShowHistoryTools(self.window,^{[self loadPage];});
    }else if([self.page isEqual:@"空间迁移"]){
        [self openPageIdentifier:SCPageMigration];
    }else if([self.page isEqual:@"应用管理"]||[self.page isEqual:@"启动项"]){
        NSInteger idx=self.table.selectedRow;
        if(idx<0||idx>=(NSInteger)self.table.numberOfRows)return;
        NSString *page=[self.page copy];NSDictionary *row=[self resultAtRow:idx];
        SCManageSelectionWithCurrent(self.window,page,self.rows,row,^BOOL{
            NSInteger current=self.table.selectedRow;
            return !self.busy&&[self.page isEqual:page]&&current>=0&&current<(NSInteger)self.table.numberOfRows&&[self resultAtRow:current]==row;
        },^{[self startScan:nil];});
    }
}
- (void)chooseDirectory:(id)sender{
    (void)sender;if(self.busy)return;
    BOOL cleanup=[self.page isEqual:@"系统清理"];
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=cleanup;panel.allowsMultipleSelection=NO;
    panel.resolvesAliases=NO;panel.canCreateDirectories=NO;
    panel.message=cleanup?SCBilingual(@"选择本地普通文件或目录。可复核整目录，也可扫描其中的单个文件。",@"Choose an ordinary local file or folder. Review the entire folder, or scan its individual files."):
        ([self.page isEqual:@"重复文件"]?SCBilingual(@"选择本地卷上的文件夹。重复文件分析会读取文件内容进行比较，每组须保留一个文件。",@"Choose a folder on a local volume. Duplicate analysis reads file contents for comparison; keep one file in each group."):SCBilingual(@"选择本地卷上的文件夹。系统清理将扫描其中的普通文件，请仔细检查后再选择。",@"Choose a folder on a local volume. Cleanup scans its ordinary files; review them carefully before selecting."));
    [panel beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL)return;
        NSURL *url=panel.URL;
        if(!cleanup){[self startScanDirectory:url];return;}
        NSNumber *isDirectory=nil;
        if(![url getResourceValue:&isDirectory forKey:NSURLIsDirectoryKey error:NULL]||!isDirectory.boolValue){
            [self startScanDirectory:nil indexedFile:nil manualItem:url];return;
        }
        NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"复核方式",@"Review scope");
        a.informativeText=SCBilingual(@"整目录需要复核每个后代，含受保护或不可读取内容即阻止移动。扫描目录内容则可独立选择普通文件。",@"Whole-folder review checks every descendant and blocks moving when contents are protected or unreadable. Scanning contents allows independent selection of ordinary files.");
        [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
        [a addButtonWithTitle:SCBilingual(@"扫描单个文件",@"Scan individual files")];
        [a addButtonWithTitle:SCBilingual(@"复核整目录",@"Review whole folder")];
        [a beginSheetModalForWindow:self.window completionHandler:^(NSModalResponse answer){
            if(answer==NSAlertSecondButtonReturn)[self startScanDirectory:url];
            if(answer==NSAlertThirdButtonReturn)[self startScanDirectory:nil indexedFile:nil manualItem:url];
        }];
    }];
}
