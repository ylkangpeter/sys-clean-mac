- (void)showTextSheet:(NSString *)title info:(NSString *)info text:(NSString *)text{
    NSAlert *a=[NSAlert new];a.messageText=title;a.informativeText=info?:@"";
    NSTextView *content=[[NSTextView alloc]initWithFrame:NSMakeRect(0,0,560,240)];
    content.editable=NO;content.string=text?:@"";content.font=[NSFont systemFontOfSize:12];
    NSScrollView *sc=Scroll(content,YES);sc.frame=NSMakeRect(0,0,560,240);a.accessoryView=sc;
    [a addButtonWithTitle:SCL(@"ui.close")];[a beginSheetModalForWindow:[self presentationWindow] completionHandler:nil];
}
- (void)chooseDirectory:(NSString *)message initial:(NSURL *)initial completion:(void (^)(NSURL *))completion{
    if(self.busy)return;
    NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=NO;
    panel.allowsMultipleSelection=NO;panel.canCreateDirectories=NO;panel.resolvesAliases=NO;
    panel.showsHiddenFiles=YES;panel.title=message;panel.message=message;
    panel.prompt=SCL(@"ui.scope.select_prompt");panel.directoryURL=initial;
    [panel beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response==NSModalResponseOK&&panel.URL.isFileURL&&panel.URL.path.length)completion([panel.URL copy]);
    }];
}
- (void)chooseMigrationSource:(id)sender{
    (void)sender;if(![self.page isEqual:SCPageMigration]||self.busy)return;
    [self chooseDirectory:SCL(@"parity.source_prompt") initial:self.migrationSource completion:^(NSURL *url){
        self.migrationSource=url;[self loadPage];
    }];
}
- (void)chooseMigrationDestination:(id)sender{
    (void)sender;if(![self.page isEqual:SCPageMigration]||self.busy)return;
    [self chooseDirectory:SCL(@"parity.destination_prompt") initial:self.migrationDestination completion:^(NSURL *url){
        self.migrationDestination=url;[self loadPage];
    }];
}
- (void)showMigrationCopy:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageMigration]||!self.migrationSource||!self.migrationDestination)return;
    SCShowMigrationCopyPanel([self presentationWindow],self.migrationSource,self.migrationDestination);
}
- (void)showMigrationGuide:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageMigration]||!self.migrationGuide.count)return;
    [self showTextSheet:SCL(@"parity.migration_guide") info:[NSString stringWithFormat:SCL(@"parity.migration_setup"),self.migrationSource.path?:SCL(@"parity.unknown_value"),self.migrationDestination.path?:SCL(@"parity.unknown_value")] text:[self.migrationGuide componentsJoinedByString:@"\n\n"]];
}
- (void)showExtraDiagnostics:(id)sender{
    (void)sender;if(!self.busy&&[self.page isEqual:SCPageSystem])SCShowExtraDiagnostics([self presentationWindow]);
}
- (void)showOSGuidance:(id)sender{
    (void)sender;if(self.busy)return;
    if(self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.table.numberOfRows){
        NSDictionary *selected=[self storageResultAtRow:self.table.selectedRow];NSString *page=[self.page copy];
        if([page isEqual:SCPageDeveloper]&&SCDeveloperResourceManage([self presentationWindow],selected,^{if(!self.busy&&[self.page isEqual:page])[self startScanWithVerifiedDuplicates:NO];}))return;
        if(SCShowUserAppAction([self presentationWindow],selected,page,^BOOL{
            NSInteger i=self.table.selectedRow;return !self.busy&&[self.page isEqual:page]&&i>=0&&i<(NSInteger)self.table.numberOfRows&&[self storageResultAtRow:i]==selected;
        },^{if(!self.busy&&[self.page isEqual:page])[self loadPage];}))return;
    }
    NSString *key=[self.page isEqual:SCPageApplications]?@"parity.apps_guidance":
       ([self.page isEqual:SCPageStartup]?@"parity.startup_guidance":@"parity.system_guidance");
    if([self.page isEqual:SCPageApplications]&&self.table.selectedRow>=0&&self.table.selectedRow<(NSInteger)self.table.numberOfRows){
        NSDictionary *row=[self storageResultAtRow:self.table.selectedRow];NSArray *protections=SCLoadProtections();
        if(protections&&SCInspectionRowCanGuideUninstall(row,protections)){
            NSAlert *a=[NSAlert new];a.messageText=SCL(@"inspection.parity.uninstall_guide");a.informativeText=SCL(@"inspection.parity.uninstall_detail");
            [a addButtonWithTitle:SCL(@"ui.reveal.in.finder")];[a addButtonWithTitle:SCL(@"ui.close")];
            [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
                if(response==NSAlertFirstButtonReturn){NSArray *fresh=SCLoadProtections();
                    if(fresh&&SCInspectionRowCanGuideUninstall(row,fresh)&&self.table.selectedRow>=0&&[self storageResultAtRow:self.table.selectedRow]==row)[self reveal:nil];}
            }];return;
        }
    }
    [self alert:SCL(@"parity.manage_in_macos") info:SCL(key)];
}
