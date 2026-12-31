- (void)hideObservedUsage{
    self.observedUsage.hidden=YES;self.observedHeight=0;self.observedGap=0;[self layoutRightPane];
}
- (void)showObservedCategories:(NSDictionary *)report{
    [self.observedUsage showCategoryReport:report];self.observedUsage.hidden=NO;
    self.observedHeight=90;self.observedGap=6;[self layoutRightPane];
}
- (void)showSpaceUsage:(NSDictionary *)snapshot{
    [self.observedUsage showSpaceSnapshot:snapshot];self.observedUsage.hidden=NO;
    self.observedHeight=150;self.observedGap=6;[self layoutRightPane];
}
- (void)resetSpaceView{
    self.spaceSnapshot=nil;self.spaceBranch=nil;self.spaceParts=@[];
    [self.spaceBreadcrumb removeAllItems];
}
- (NSString *)spaceBranchSummary:(NSDictionary *)branch{
    NSString *summary=[NSString stringWithFormat:SCL(@"space.tree.summary"),branch[@"path"]?:@"",
        SizeText(branch[@"logicalBytes"]),SizeText(branch[@"allocatedBytes"]),branch[@"fileCount"]?:@0];
    summary=[summary stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"space.tree.coverage"),branch[@"visited"]?:@0,branch[@"skipped"]?:@0]];
    if([branch[@"partial"] boolValue])summary=[summary stringByAppendingFormat:@" · %@",SCL(@"space.tree.incomplete")];
    NSUInteger omitted=[branch[@"omitted"] unsignedIntegerValue];
    if(omitted)summary=[summary stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"space.tree.omitted"),(unsigned long)omitted]];
    if(![branch[@"relativeComponents"] count]&&
       ([self.broadSummary[@"treeOmittedRows"] unsignedIntegerValue]||[self.broadSummary[@"treeOmittedBranches"] unsignedIntegerValue]))
        summary=[summary stringByAppendingFormat:@" · %@",SCL(@"space.tree.display_limited")];
    return summary;
}
- (BOOL)displaySpaceBranch:(NSArray<NSString *> *)parts{
    if(self.busy||![self.page isEqual:SCPageSpace])return NO;
    NSDictionary *branch=SCMetadataSpaceBranch(self.broadSummary,parts);
    if(!branch)return NO;
    self.spaceBranch=branch;self.spaceParts=[parts copy];self.rows=branch[@"rows"]?:@[];
    self.search.stringValue=@"";
    [self.spaceBreadcrumb removeAllItems];
    NSString *base=self.broadSummary[@"scope"]?:@"";
    for(NSUInteger i=0;i<=parts.count;i++){
        NSArray *prefix=[parts subarrayWithRange:NSMakeRange(0,i)];
        NSString *path=base;
        for(NSString *piece in prefix)path=[path stringByAppendingPathComponent:piece];
        NSMenuItem *item=[[NSMenuItem alloc]initWithTitle:path action:NULL keyEquivalent:@""];
        item.representedObject=prefix;[self.spaceBreadcrumb.menu addItem:item];
    }
    [self.spaceBreadcrumb selectItemAtIndex:self.spaceBreadcrumb.numberOfItems-1];
    self.spaceBreadcrumb.toolTip=branch[@"path"];
    [self.observedUsage showSpaceBranch:branch];self.observedUsage.hidden=NO;
    self.observedHeight=150;self.observedGap=6;[self layoutRightPane];
    self.summary.stringValue=[self spaceBranchSummary:branch];
    [self filter:nil];
    if(self.spaceTabs.selectedSegment==2)[self populateGrowthBaselines];
    return YES;
}
- (void)drillSpaceFolder:(NSArray<NSString *> *)parts{
    if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceBranch)return;
    // Drill only into a displayed child directory from this immutable report.
    // No user-typed path, outside-scope traversal or new scan is involved.
    for(NSDictionary *row in self.spaceBranch[@"rows"]){
        if([row[@"category"] isEqual:SCCategoryDirectory]&&[row[@"relativeComponents"] isEqual:parts]){
            if(![self displaySpaceBranch:parts])[self alert:SCL(@"space.tree.open") info:SCL(@"space.tree.branch_unavailable")];
            return;
        }
    }
}
- (void)openSpaceFolder:(id)sender{
    (void)sender;NSInteger idx=self.table.selectedRow;
    if(idx<0||idx>=(NSInteger)self.table.numberOfRows)return;
    NSDictionary *row=[self storageResultAtRow:idx];
    if([row[@"category"] isEqual:SCCategoryDirectory])[self displaySpaceBranch:row[@"relativeComponents"]];
}
- (void)upSpaceFolder:(id)sender{
    (void)sender;if(self.busy||!self.spaceParts.count)return;
    [self displaySpaceBranch:[self.spaceParts subarrayWithRange:NSMakeRange(0,self.spaceParts.count-1)]];
}
- (void)spaceBreadcrumbChanged:(NSPopUpButton *)sender{
    if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceBranch)return;
    NSArray *parts=sender.selectedItem.representedObject;
    if(![parts isKindOfClass:NSArray.class]||parts.count>self.spaceParts.count)return;
    if(![parts isEqual:[self.spaceParts subarrayWithRange:NSMakeRange(0,parts.count)]])return;
    [self displaySpaceBranch:parts];
}
- (void)tableDoubleClicked:(id)sender{
    NSInteger idx=self.table.selectedRow;
    if([self.page isEqual:SCPageSpace]&&idx>=0&&idx<(NSInteger)self.table.numberOfRows&&
       [[self storageResultAtRow:idx][@"category"] isEqual:SCCategoryDirectory]){[self openSpaceFolder:sender];return;}
    [self reveal:sender];
}
