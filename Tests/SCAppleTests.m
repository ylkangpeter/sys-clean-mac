// Pure evidence plus a newly created, isolated metadata fixture. No host data or iCloud/system actions.
#import "../Sources/Inspection/SCApple.m"
#include <stdio.h>
#define SCA_FAIL(code) do {fprintf(stderr,"SCAppleTests FAIL case %d at line %d (errno %d)\n",(code),__LINE__,errno);return (code);} while(0)
int main(void) {
    @autoreleasepool {
        if(!SCAUnder(@"/Users/me/Documents/a",@"/Users/me/Documents"))SCA_FAIL(1);
        if(SCAUnder(@"/Users/me/Documents2",@"/Users/me/Documents"))SCA_FAIL(2);
        if(!SCAProtected(@"/Users/me/Documents",@[@"~/Documents/private"],@"/Users/me"))SCA_FAIL(3);
        if(SCAProtected(@"/Users/me/Music",@[@"~/Documents"],@"/Users/me"))SCA_FAIL(4);
        NSDictionary *r=SCARow(@"A",@"B",@"",@0,@"ready",@"detail",@"disk");
        if(![r[@"appleAction"] isEqual:@"disk"]||![SCATools()[@"disk"] hasPrefix:@"/"])SCA_FAIL(5);
        if(![SCACloudRoot(@"/Users/fixture") isEqualToString:@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs"])SCA_FAIL(6);
        if(SCACloudValid(@"/Users/fixture/outside",@"/Users/fixture",@[],NULL))SCA_FAIL(7);
        if(SCACloudValid(@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs/../escape",@"/Users/fixture",@[],NULL))SCA_FAIL(8);
        if(SCATools()[@"cloudEvict"]||SCATools()[@"arbitrary"])SCA_FAIL(9);
        if(!SCAProtected(@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs/a",@[@"~/Library/Mobile Documents"],@"/Users/fixture"))SCA_FAIL(10);
        uint8_t record[32]={0};
        attrreference_t ref={sizeof(attrreference_t),5};
        memcpy(record+4,&ref,sizeof(ref));memcpy(record+4+sizeof(ref),"test",5);
        if(![SCASnapshotName(record,sizeof(record)) isEqual:@"test"])SCA_FAIL(11);
        if(SCASnapshotName(record,10)||SCASnapshotName(record,15))SCA_FAIL(12);
        if(!SCAInventoryAllowed(@"/Users/fixture/Pictures/A.photoslibrary",@"/Users/fixture"))SCA_FAIL(13);
        if(!SCAInventoryAllowed(@"/Users/fixture/Library/Messages/Attachments",@"/Users/fixture"))SCA_FAIL(14);
        if(SCAInventoryAllowed(@"/Users/fixture/Pictures/../secret",@"/Users/fixture"))SCA_FAIL(15);
        if(SCAInventoryAllowed(@"/Users/fixture/Pictures2/a",@"/Users/fixture"))SCA_FAIL(16);
        if(![SCATools()[@"photos"] isEqual:@"/System/Applications/Photos.app"])SCA_FAIL(17);
        if(![SCASnapshotSource(@"com.apple.TimeMachine.2026-01-01-120000.local") isEqual:@"timeMachine"]||
           ![SCASnapshotSource(@"com.apple.os.update-test") isEqual:@"systemUpdate"]||
           ![SCASnapshotSource(@"custom") isEqual:@"unknown"])SCA_FAIL(18);
        NSDate *stamp=[NSDate dateWithTimeIntervalSince1970:1000];
        NSDictionary *backup=SCABackupProjection(@{@"Device Name":@"Test Phone",@"Product Version":@"17.3",@"Product Type":@"iPhone99,1",@"Last Backup Date":stamp,@"Serial Number":@"PRIVATE_FIXTURE"},@{@"IsEncrypted":@YES});
        if(![backup[@"device"] isEqual:@"Test Phone"]||![backup[@"model"] isEqual:@"iPhone99,1"]||![backup[@"date"] isEqual:stamp]||![backup[@"encrypted"] boolValue]||[backup.description containsString:@"PRIVATE_FIXTURE"])SCA_FAIL(19);
        if(SCABackupProjection(@{@"Device Name":@{},@"Last Backup Date":@"invalid"},@{@"IsEncrypted":@"invalid"}).count)SCA_FAIL(20);
        NSMutableDictionary *cloud=[@{@"downloadStatus":NSURLUbiquitousItemDownloadingStatusCurrent,@"uploaded":@YES,@"uploading":@NO,@"downloading":@NO,@"conflicted":@NO,@"requested":@NO,@"errorsKnown":@YES} mutableCopy];
        if(![SCACloudDisposition(cloud)[@"appleAction"] isEqual:@"cloudEvict"])SCA_FAIL(21);
        cloud[@"uploaded"]=@NO;if(SCACloudDisposition(cloud)[@"appleAction"])SCA_FAIL(22);
        cloud[@"uploaded"]=@YES;[cloud removeObjectForKey:@"conflicted"];if(SCACloudDisposition(cloud)[@"appleAction"])SCA_FAIL(23);
        cloud[@"conflicted"]=@YES;if(SCACloudDisposition(cloud)[@"appleAction"])SCA_FAIL(24);
        cloud[@"conflicted"]=@NO;cloud[@"uploadError"]=[NSError errorWithDomain:@"fixture" code:42 userInfo:nil];
        if(SCACloudDisposition(cloud)[@"appleAction"]||![SCACloudDisposition(cloud)[@"detail"] containsString:@"42"])SCA_FAIL(25);
        [cloud removeObjectForKey:@"uploadError"];cloud[@"downloading"]=@YES;cloud[@"downloadPercent"]=@47.5;
        if(SCACloudDisposition(cloud)[@"appleAction"]||![SCACloudDisposition(cloud)[@"detail"] containsString:@"47.5%"])SCA_FAIL(26);
        cloud[@"downloading"]=@NO;cloud[@"downloadStatus"]=NSURLUbiquitousItemDownloadingStatusNotDownloaded;
        if(![SCACloudDisposition(cloud)[@"appleAction"] isEqual:@"cloudDownload"])SCA_FAIL(27);
        cloud[@"requested"]=@YES;if(SCACloudDisposition(cloud)[@"appleAction"])SCA_FAIL(28);
        cloud[@"requested"]=@NO;cloud[@"errorsKnown"]=@NO;if(SCACloudDisposition(cloud)[@"appleAction"])SCA_FAIL(29);
        if(SCAPercent(@(-1))||SCAPercent(@101)||SCAPercent(@YES)||SCAPercent(@"50")||!SCAPercent(@0)||!SCAPercent(@100))SCA_FAIL(30);
        // mkdtemp creates a fresh isolated root. Do not recursively remove any
        // path after measurement; the disposable test runner owns the fixture.
        // Use a physical local path, not Foundation's /var alias.
        if(!SCAAbsoluteLexical(@"/private/tmp")||SCAAbsoluteLexical(@"/private/tmp/../other")||SCAAbsoluteLexical(@"/private//tmp"))SCA_FAIL(31);
        char fixture[]="/private/tmp/sysclean-apple-fixture.XXXXXX";
        if(!mkdtemp(fixture))SCA_FAIL(32);
        NSString *root=[NSString stringWithUTF8String:fixture];
        int fd=SCAOpenDirectory(root,NULL);if(fd<0)SCA_FAIL(33);
        int file=openat(fd,"sample.jpg",O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
        if(file<0||write(file,"abc",3)!=3)SCA_FAIL(34);close(file);
        if(linkat(fd,"sample.jpg",fd,"copy.jpg",0)||mkdirat(fd,"part",0700)||symlinkat("part",fd,"linked"))SCA_FAIL(35);
        int part=openat(fd,"part",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(part<0)SCA_FAIL(36);
        file=openat(part,"clip.mov",O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);if(file<0||write(file,"12345",5)!=5)SCA_FAIL(37);close(file);
        NSDictionary *info=@{@"Device Name":@"Fixture Phone",@"Last Backup Date":stamp};
        NSData *plist=[NSPropertyListSerialization dataWithPropertyList:info format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
        file=openat(part,"Info.plist",O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
        if(file<0||write(file,plist.bytes,plist.length)!=(ssize_t)plist.length)SCA_FAIL(38);close(file);
        if(![SCABackupAttributes(part,"Info.plist")[@"Device Name"] isEqual:@"Fixture Phone"])SCA_FAIL(39);
        if(symlinkat("Info.plist",part,"fake.plist")||SCABackupAttributes(part,"fake.plist"))SCA_FAIL(40);
        close(part);close(fd);
        SCCancellationToken *token=[SCCancellationToken new];NSDictionary *measure=SCAMeasure(root,token,NULL);
        if(!measure||[measure[@"files"] unsignedIntegerValue]!=3||[measure[@"logical"] unsignedLongLongValue]!=8+plist.length||[measure[@"partial"] boolValue]){fprintf(stderr,"fixture measured: %s expected logical: %lu\n",measure.description.UTF8String?:"nil",(unsigned long)(8+plist.length));SCA_FAIL(41);}
        if([measure[@"groups"][@"image"][@"files"] unsignedIntegerValue]!=1||[measure[@"groups"][@"video"][@"logical"] unsignedIntegerValue]!=5){fprintf(stderr,"fixture groups: %s\n",[measure[@"groups"] description].UTF8String?:"nil");SCA_FAIL(42);}
        if(SCAOpenDirectory([root stringByAppendingPathComponent:@"linked"],NULL)>=0)SCA_FAIL(43);
        [token cancel];measure=SCAMeasure(root,token,NULL);if(![measure[@"partial"] boolValue])SCA_FAIL(44);
        puts("SCApple metadata and pure evidence tests passed (isolated fixture retained).");
    }
    return 0;
}
