- (void)loadPage{
    self.pageLoadGeneration++;
    SCTrashInvalidatePreview();[self.selection removeAllObjects];self.rows=@[];self.broadSummary=nil;self.diagnostics=@[];self.issueCount=0;self.partial=NO;
    self.verifiedScan=NO;[self resetSpaceView];self.developerCacheMode=NO;self.customResults=NO;self.activeCustomRule=nil;self.activeCustomRoot=nil;
    self.migrationGuide=nil;self.editingRule=NO;self.previewedRule=nil;self.ruleRoot=nil;
    self.heading.stringValue=SCPageLabel(self.page);self.search.stringValue=@"";[self updateSearchPrompt];
    BOOL overview=[self.page isEqual:SCPageOverview];
    BOOL showUsage=overview||[self.page isEqual:SCPageLarge];
    [self.table tableColumnWithIdentifier:@"bytes"].title=SCL(overview?@"volume.overview.total":@"ui.logical.size");
    [self.table tableColumnWithIdentifier:@"allocated"].title=SCL(overview?@"volume.overview.available":@"ui.allocated.size");
    self.volumeUsage.hidden=!showUsage;self.volumeUsageHeight=showUsage?126:0;
    self.volumeUsageGap=showUsage?8:0;
    [self hideObservedUsage];
#ifndef SC_I18N_TESTING
    if(showUsage&&!overview)[self.volumeUsage refreshForScopePath:self.broadRoot.path];
#endif
    self.summary.stringValue=SCL(@"ui.click.scan.to.inspect.the.permitted.scope");
    if([self.page isEqual:SCPageSettings]||[self.page isEqual:SCPageHistory]){
        self.historyValid=NO;[self loadSupplementaryPage:self.page generation:self.pageLoadGeneration];
    }else if([self.page isEqual:SCPageDeveloper]){
        self.summary.stringValue=SCL(@"parity.developer_note");
    }else if([self.page isEqual:SCPageMigration]){
        self.summary.stringValue=[NSString stringWithFormat:SCL(@"parity.migration_setup"),
            self.migrationSource.path?:SCL(@"parity.unknown_value"),self.migrationDestination.path?:SCL(@"parity.unknown_value")];
    }else if([self.page isEqual:SCPageCustomRules]){
        self.customValid=NO;self.customRules=nil;[self loadSupplementaryPage:self.page generation:self.pageLoadGeneration];
    }else if(BroadPage(self.page)){
        self.summary.stringValue=self.broadRoot.path.length?[NSString stringWithFormat:SCL(@"ui.scope.selected"),self.broadRoot.path]:SCL(@"ui.scope.none");
    }else if([self.page isEqual:SCPageOverview]){
        self.summary.stringValue=SCL(@"volume.overview.note");
        [self showOverview];
    }
    [self filter:nil];[self updateControls];
}
- (void)loadSupplementaryPage:(NSString *)page generation:(NSUInteger)generation {
    self.summary.stringValue=SCL(@"ui.reading.in.the.background.cancel.at.any");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSString *error=nil;NSArray *data=nil;NSArray *session=nil;
        if([page isEqual:SCPageSettings]){data=SCLoadSavedProtections();session=SCSessionIgnoredPaths();}
        else if([page isEqual:SCPageHistory])data=SCReadHistory(&error);
        else if([page isEqual:SCPageCustomRules])data=SCLoadCustomRules(&error);
        dispatch_async(dispatch_get_main_queue(),^{
            if(self.pageLoadGeneration!=generation||![self.page isEqual:page])return;
            if([page isEqual:SCPageSettings]){
                NSMutableArray *rows=[NSMutableArray array];
                for(NSString *value in data)[rows addObject:@{@"name":value,@"path":[value hasPrefix:@"/"]?value:@"",@"category":SCCategoryProtection,@"status":SCL(@"ui.protected"),@"detail":SCL(@"ui.protection.takes.precedence.protected.paths.and.intersecting"),@"protection":value}];
                for(NSString *value in session)[rows addObject:@{@"name":value,@"path":value,@"category":SCCategoryProtection,@"status":SCL(@"prefs.ignore_session"),@"detail":SCL(@"prefs.path_added")}];
                self.rows=rows;
                self.summary.stringValue=data?[NSString stringWithFormat:SCL(@"ui.user.protections.lu.large.files.lu.mib"),(unsigned long)data.count,(unsigned long)self.largeMB,(unsigned long)self.dupMB]:SCL(@"ui.protection.settings.are.damaged.scanning.stopped.restore");
            }else if([page isEqual:SCPageHistory]){
                self.historyRecords=data;self.historyValid=data!=nil&&!error;self.filteredHistory=data?:@[];
                NSUInteger unresolved=0;for(NSDictionary *record in data)if(SCTrashJournalNeedsReview(record))unresolved++;
                self.summary.stringValue=error?error:(unresolved?[NSString stringWithFormat:SCL(@"journal.overview_warning"),(unsigned long)unresolved]:SCL(@"ui.ordinary.scans.save.only.a.summary.confirmed"));
            }else{
                self.customRules=data;self.customValid=data!=nil&&!error;
                [self populateCustomRuleRowsWithError:error];
            }
            [self filter:nil];[self updateControls];
        });
    });
}
- (void)setOverviewRecords:(NSArray<NSDictionary *> *)records partial:(BOOL)partial{
    self.rows=SCVolumeOverviewRows(records);
    if(!self.rows.count)self.rows=@[@{@"name":SCL(@"volume.no_mounts"),@"status":SCL(@"ui.unknown"),@"detail":SCL(@"volume.no_capacity")}];
    self.summary.stringValue=partial?SCL(@"volume.overview.partial_note"):SCL(@"volume.overview.note");
#ifndef SC_I18N_TESTING
        NSUInteger generation=self.pageLoadGeneration;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
            NSString *error=nil;NSArray *unresolved=SCTrashJournalUnresolved(&error);
            dispatch_async(dispatch_get_main_queue(),^{
                if(self.pageLoadGeneration!=generation||![self.page isEqual:SCPageOverview])return;
                if(error||!unresolved)self.summary.stringValue=SCL(@"journal.overview_unknown");
                else if(unresolved.count)self.summary.stringValue=[NSString stringWithFormat:SCL(@"journal.overview_warning"),(unsigned long)unresolved.count];
            });
        });
#endif
    [self filter:nil];
}
- (void)showOverview{
#ifndef SC_I18N_TESTING
    [self.volumeUsage refreshForScopePath:@"/"];
#else
    // Screenshot/test fixture supplies explicit synthetic volume records.
    [self setOverviewRecords:@[] partial:YES];
#endif
}
