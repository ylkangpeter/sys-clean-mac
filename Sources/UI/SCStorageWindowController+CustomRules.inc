- (void)loadCustomRuleRows{
    NSString *error=nil;self.customRules=SCLoadCustomRules(&error);self.customValid=self.customRules!=nil&&!error;
    [self populateCustomRuleRowsWithError:error];
}
- (void)populateCustomRuleRowsWithError:(NSString *)error {
    NSMutableArray *rows=[NSMutableArray array];
    for(NSUInteger i=0;i<self.customRules.count;i++){
        NSDictionary *rule=self.customRules[i];
        NSString *detail=[NSString stringWithFormat:SCL(@"parity.custom_rule_details"),
            [rule[@"include"] componentsJoinedByString:@", "],[rule[@"exclude"] componentsJoinedByString:@", "],
            [rule[@"extensions"] componentsJoinedByString:@", "],rule[@"days"],rule[@"minBytes"],
            [rule[@"recursive"] boolValue]?SCL(@"common.yes"):SCL(@"common.no")];
        [rows addObject:@{@"name":rule[@"name"],@"path":rule[@"root"],@"category":SCCategoryCustomRule,
            @"status":[rule[@"enabled"] boolValue]?SCL(@"parity.custom_enabled"):SCL(@"parity.custom_disabled"),
            @"detail":detail,@"rule":rule,@"ruleIndex":@(i)}];
    }
    self.rows=rows;self.summary.stringValue=error?:SCL(@"parity.custom_note");
}
- (NSDictionary *)selectedCustomRuleRow{
    if(self.busy||self.customResults||![self.page isEqual:SCPageCustomRules]||!self.customValid)return nil;
    NSInteger selected=self.table.selectedRow;
    if(selected<0||selected>=(NSInteger)self.table.numberOfRows)return nil;
    NSDictionary *row=[self storageResultAtRow:selected];
    return [row[@"rule"] isKindOfClass:NSDictionary.class]?row:nil;
}
- (BOOL)persistCustomRules:(NSArray<NSDictionary *> *)rules{
    NSString *error=nil;
    if(!SCSaveCustomRules(rules,&error)){[self alert:SCL(@"page.custom_rules") info:error?:SCL(@"parity.operation_failed")];return NO;}
    SCTrashInvalidatePreview();[self loadPage];return YES;
}
- (NSArray<NSString *> *)commaValues:(NSString *)text{
    NSMutableArray *out=[NSMutableArray array];
    for(NSString *part in [text componentsSeparatedByString:@","]){
        NSString *value=[part stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if(value.length)[out addObject:value];
    }return out;
}
- (NSNumber *)unsignedValue:(NSString *)text{
    NSString *value=[text stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(!value.length)return nil;
    NSCharacterSet *nonDigit=[[NSCharacterSet characterSetWithCharactersInString:@"0123456789"] invertedSet];
    if([value rangeOfCharacterFromSet:nonDigit].location!=NSNotFound)return nil;
    uint64_t number=0;
    for(NSUInteger i=0;i<value.length;i++){
        uint64_t digit=[value characterAtIndex:i]-'0';
        if(number>(UINT64_MAX-digit)/10)return nil;
        number=number*10+digit;
    }return @(number);
}
- (void)startRuleEditor:(NSNumber *)index existing:(NSDictionary *)old {
    self.editingRule=YES;self.ruleEditIndex=index;self.ruleRoot=old[@"root"]?[NSURL fileURLWithPath:old[@"root"] isDirectory:YES]:nil;self.ruleRootInitial=self.ruleRoot;self.previewedRule=nil;self.rulePreviewDetails.string=@"";
    self.editorOriginalRules=[self.customRules copy];self.ruleSave.enabled=NO;
    NSArray *values=@[old[@"name"]?:@"",old?[old[@"include"] componentsJoinedByString:@", "]:@"*",
        old?[old[@"exclude"] componentsJoinedByString:@", "]:@"",old?[old[@"extensions"] componentsJoinedByString:@", "]:@"",
        old?[old[@"days"] stringValue]:@"30",old?[old[@"minBytes"] stringValue]:@"0"];
    for(NSUInteger i=0;i<values.count;i++)self.ruleFields[i].stringValue=values[i];
    self.ruleRootLabel.stringValue=old[@"root"]?:SCL(@"parity.custom_choose");
    self.ruleRecursive.state=!old||[old[@"recursive"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
    self.ruleEnabled.state=!old||[old[@"enabled"] boolValue]?NSControlStateValueOn:NSControlStateValueOff;
    self.ruleFeedback.stringValue=SCBilingual(@"请选择目录，然后预览匹配结果。",@"Choose a folder, then preview the matches.");
    [self layoutRightPane];
}
- (void)addCustomRule:(id)sender {
    (void)sender;if(self.busy||![self.page isEqual:SCPageCustomRules]||!self.customValid||self.customResults)return;
    [self startRuleEditor:nil existing:nil];
}
- (void)editCustomRule:(id)sender {
    (void)sender;NSDictionary *row=[self selectedCustomRuleRow];if(!row)return;
    [self startRuleEditor:row[@"ruleIndex"] existing:row[@"rule"]];
}
- (void)chooseRuleRoot:(id)sender {
    (void)sender;if(self.busy||!self.editingRule)return;
    [self chooseDirectory:SCL(@"parity.custom_choose") initial:self.ruleRoot?:self.ruleRootInitial completion:^(NSURL *root){
        self.ruleRoot=root;self.ruleRootLabel.stringValue=root.path;self.previewedRule=nil;self.ruleSave.enabled=NO;
    }];
}
- (NSDictionary *)ruleEditorValue {
    if(!self.ruleRoot)return nil;
    NSNumber *days=[self unsignedValue:self.ruleFields[4].stringValue],*bytes=[self unsignedValue:self.ruleFields[5].stringValue];
    if(!days||!bytes)return nil;
    NSDictionary *input=@{@"name":self.ruleFields[0].stringValue,@"root":self.ruleRoot.path,
        @"include":[self commaValues:self.ruleFields[1].stringValue],@"exclude":[self commaValues:self.ruleFields[2].stringValue],
        @"extensions":[self commaValues:self.ruleFields[3].stringValue],@"days":days,@"minBytes":bytes,
        @"recursive":@(self.ruleRecursive.state==NSControlStateValueOn),@"enabled":@(self.ruleEnabled.state==NSControlStateValueOn)};
    return SCNormalizeCustomRule(input,NULL);
}
- (void)previewRuleEditor:(id)sender {
    (void)sender;if(self.busy||!self.editingRule)return;
    self.previewedRule=nil;self.rulePreviewMatched=nil;self.rulePreviewReviewable=nil;self.rulePreviewRows=nil;self.ruleSave.enabled=NO;self.rulePreviewDetails.string=@"";
    NSDictionary *rule=[self ruleEditorValue];NSArray *protections=SCLoadProtections();
    if(!rule||!protections||![SCLoadCustomRules(NULL) isEqual:self.editorOriginalRules]){
        self.ruleFeedback.stringValue=SCL(@"parity.custom_form");return;
    }
    NSMutableDictionary *previewInput=[rule mutableCopy];previewInput[@"enabled"]=@YES;
    NSURL *root=self.ruleRoot;self.busy=YES;self.token=[SCCancellationToken new];SCCancellationToken *token=self.token;
    NSString *taskID=NSUUID.UUID.UUIDString;self.taskID=taskID;[self.spinner startAnimation:nil];[self updateControls];
    self.ruleFeedback.stringValue=SCL(@"ui.reading.in.the.background.cancel.at.any");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        __block BOOL incomplete=NO;NSDictionary *result=nil;
        @try {result=SCPreviewCustomRule(previewInput,root,token,protections,^(NSString *issue){if(SCIsIncompleteIssue(issue))incomplete=YES;});}
        @catch(NSException *exception){(void)exception;incomplete=YES;}
        dispatch_async(dispatch_get_main_queue(),^{
            if(![self.taskID isEqual:taskID])return;
            self.busy=NO;self.token=nil;[self.spinner stopAnimation:nil];
            BOOL valid=result&&!incomplete&&!token.isCancelled&&![result[@"partial"] boolValue]&&![result[@"cancelled"] boolValue]&&!result[@"error"]&&
                [(self.editingRule?[self ruleEditorValue]:nil) isEqual:rule]&&[SCLoadProtections() isEqual:protections]&&[SCLoadCustomRules(NULL) isEqual:self.editorOriginalRules];
            if(valid){self.previewedRule=rule;self.previewedProtections=protections;self.ruleSave.enabled=YES;
                self.rulePreviewRows=result[@"rows"];[self updateRulePreviewDetails];
                self.rulePreviewMatched=result[@"matched"]?:@0;self.rulePreviewReviewable=@([result[@"rows"] count]);
                self.ruleFeedback.stringValue=[NSString stringWithFormat:SCBilingual(@"匹配 %@ 项，可复核 %@ 项。核对后保存。",@"%@ matches, %@ reviewable. Review before saving."),self.rulePreviewMatched,self.rulePreviewReviewable];
            }else self.ruleFeedback.stringValue=result[@"error"]?:SCL(@"parity.partial_readonly");
            [self updateControls];
        });
    });
}
- (void)updateRulePreviewDetails {
    NSMutableArray *lines=[NSMutableArray array];
    for(NSDictionary *row in self.rulePreviewRows){
        if(lines.count>=100)break;
        NSString *status=row[@"status"]?:([row[@"preview"] boolValue]?SCBilingual(@"可复核",@"Reviewable"):SCBilingual(@"只读",@"Read-only"));
        [lines addObject:[NSString stringWithFormat:@"%@  ·  %@  ·  %@",row[@"path"]?:row[@"name"]?:@"",SizeText(row[@"bytes"]),status]];
    }
    self.rulePreviewDetails.string=[lines componentsJoinedByString:@"\n"];
}
- (void)saveRuleEditor:(id)sender {
    (void)sender;if(self.busy||!self.editingRule||!self.previewedRule)return;
    NSArray *current=SCLoadCustomRules(NULL);NSDictionary *rule=[self ruleEditorValue];
    if(![rule isEqual:self.previewedRule]||![current isEqual:self.editorOriginalRules]||![SCLoadProtections() isEqual:self.previewedProtections]){
        self.previewedRule=nil;self.ruleSave.enabled=NO;self.ruleFeedback.stringValue=SCL(@"parity.custom_form");return;
    }
    NSMutableArray *changed=[current mutableCopy];
    if(self.ruleEditIndex){NSUInteger index=self.ruleEditIndex.unsignedIntegerValue;if(index>=changed.count)return;changed[index]=rule;}
    else [changed addObject:rule];
    self.previewedRule=nil;self.ruleSave.enabled=NO;[self persistCustomRules:changed];
}
- (void)cancelRuleEditor:(id)sender {
    (void)sender;if(self.busy)return;self.editingRule=NO;self.previewedRule=nil;[self layoutRightPane];
}
- (void)removeCustomRule:(id)sender{
    (void)sender;NSDictionary *row=[self selectedCustomRuleRow];if(!row)return;
    NSArray *original=[self.customRules copy];NSUInteger index=[row[@"ruleIndex"] unsignedIntegerValue];
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.custom_remove_title");a.informativeText=SCL(@"parity.custom_remove_message");
    [a addButtonWithTitle:SCL(@"parity.remove_rule")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn)return;
        NSArray *current=SCLoadCustomRules(NULL);if(![current isEqual:original]||index>=current.count){[self loadPage];return;}
        NSMutableArray *changed=[current mutableCopy];[changed removeObjectAtIndex:index];[self persistCustomRules:changed];
    }];
}
- (void)previewCustomRule:(id)sender{
    (void)sender;NSDictionary *row=[self selectedCustomRuleRow],*rule=row[@"rule"];
    if(![rule[@"enabled"] boolValue])return;
    [self chooseDirectory:SCL(@"parity.custom_choose") initial:[NSURL fileURLWithPath:rule[@"root"] isDirectory:YES] completion:^(NSURL *root){
        if(![root.path isEqual:rule[@"root"]]){[self alert:SCL(@"parity.custom_preview") info:SCL(@"parity.custom_scope_error")];return;}
        if(![SCLoadCustomRules(NULL) isEqual:self.customRules]){[self loadPage];return;}
        self.customResults=YES;self.activeCustomRule=rule;self.activeCustomRoot=root;
        [self startScanWithVerifiedDuplicates:NO];
    }];
}
- (void)backToCustomRules:(id)sender{(void)sender;if(!self.busy)[self loadPage];}
- (void)importCustomRules:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageCustomRules]||self.customResults||!self.customValid)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseFiles=YES;panel.canChooseDirectories=NO;
    panel.allowedFileTypes=@[@"json"];panel.allowsMultipleSelection=NO;panel.resolvesAliases=NO;
    [panel beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL.isFileURL)return;
        NSString *error=nil;NSData *data=nil;
        // Explicitly chosen import only. Reject nonregular, symlink, remote
        // and oversized objects; bounded nonblocking reads avoid special-file
        // stalls and the parser still validates the actual bytes.
        int fd=open(panel.URL.path.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd>=0){
            struct stat st,after;struct statfs fs;
            if(fstat(fd,&st)==0&&S_ISREG(st.st_mode)&&st.st_size>=0&&st.st_size<=256*1024&&
                fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL)){
                NSMutableData *bytes=[NSMutableData data];uint8_t buffer[8192];BOOL complete=NO;
                while(bytes.length<=256*1024){
                    ssize_t n=read(fd,buffer,sizeof(buffer));
                    if(n<0&&errno==EINTR)continue;
                    if(n==0){complete=YES;break;}
                    if(n<0)break;[bytes appendBytes:buffer length:(NSUInteger)n];
                }
                if(complete&&bytes.length==(NSUInteger)st.st_size&&fstat(fd,&after)==0&&
                    after.st_dev==st.st_dev&&after.st_ino==st.st_ino&&after.st_size==st.st_size&&
                    after.st_mtimespec.tv_sec==st.st_mtimespec.tv_sec&&after.st_mtimespec.tv_nsec==st.st_mtimespec.tv_nsec)data=[bytes copy];
            }close(fd);
        }
        NSArray *rules=data?SCCustomRulesImportJSON(data,&error):nil;
        if(!rules){[self alert:SCL(@"parity.custom_import") info:error?:SCL(@"parity.custom_import_invalid")];return;}
        NSArray *original=[self.customRules copy];
        NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.custom_import_title");
        a.informativeText=[NSString stringWithFormat:SCL(@"parity.custom_import_message"),(unsigned long)rules.count];
        [a addButtonWithTitle:SCL(@"ui.save")];[a addButtonWithTitle:SCL(@"ui.cancel")];
        [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse confirmed){
            if(confirmed!=NSAlertFirstButtonReturn||![SCLoadCustomRules(NULL) isEqual:original])return;
            if([self persistCustomRules:rules])[self alert:SCL(@"parity.custom_import_title") info:SCL(@"parity.custom_import_done")];
        }];
    }];
}
- (void)exportCustomRules:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageCustomRules]||self.customResults||!self.customValid)return;
    NSString *error=nil;NSData *data=SCCustomRulesExportJSON(self.customRules,&error);
    if(!data){[self alert:SCL(@"parity.custom_export") info:error?:SCL(@"parity.operation_failed")];return;}
    NSSavePanel *panel=[NSSavePanel savePanel];panel.allowedFileTypes=@[@"json"];panel.nameFieldStringValue=@"SysClean-Rules.json";panel.message=SCL(@"parity.custom_export_warning");
    [panel beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSModalResponseOK||!panel.URL.isFileURL)return;
        BOOL ok=[data writeToURL:panel.URL options:NSDataWritingWithoutOverwriting error:NULL];
        [self alert:SCL(@"parity.custom_export") info:ok?SCL(@"parity.custom_export_done"):SCL(@"parity.operation_failed")];
    }];
}
