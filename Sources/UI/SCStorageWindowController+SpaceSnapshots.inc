- (void)saveSpaceSnapshot:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceSnapshot)return;
    NSDictionary *snapshot=self.spaceSnapshot;
    NSAlert *a=[NSAlert new];a.messageText=SCL(@"parity.save_snapshot_title");a.informativeText=SCL(@"parity.save_snapshot_message");
    [a addButtonWithTitle:SCL(@"ui.save")];[a addButtonWithTitle:SCL(@"ui.cancel")];
    [a beginSheetModalForWindow:[self presentationWindow] completionHandler:^(NSModalResponse response){
        if(response!=NSAlertFirstButtonReturn||self.spaceSnapshot!=snapshot)return;
        NSString *error=nil;BOOL saved=SCSaveVolumeSnapshot(snapshot,&error);
        [self alert:SCL(@"parity.save_snapshot") info:saved?SCL(@"parity.save_snapshot_done"):(error?:SCL(@"parity.operation_failed"))];
    }];
}
- (void)compareSpaceSnapshot:(id)sender {
    (void)sender;if(self.busy||![self.page isEqual:SCPageSpace])return;
    self.spaceTabs.selectedSegment=2;[self spaceTabChanged:nil];
}
- (void)showSpaceDetails:(id)sender{
    (void)sender;
    if(self.busy||![self.page isEqual:SCPageSpace]||!self.spaceBranch)return;
    [self showTextSheet:SCL(@"space.details.title") info:self.spaceBranch[@"path"] text:SCMetadataSpaceDetailsText(self.spaceBranch)];
}
- (void)showSpaceTrend:(id)sender{
    (void)sender;if(self.busy||![self.page isEqual:SCPageSpace])return;
    self.spaceTabs.selectedSegment=2;[self spaceTabChanged:nil];
}
