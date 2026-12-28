// Pure evidence plus a newly created, isolated metadata fixture. No host data or iCloud/system actions.
#import "../Sources/Inspection/SCApple.m"
#include <stdio.h>
int main(void) {
    @autoreleasepool {
        if(!SCAUnder(@"/Users/me/Documents/a",@"/Users/me/Documents"))return 1;
        if(SCAUnder(@"/Users/me/Documents2",@"/Users/me/Documents"))return 2;
        if(!SCAProtected(@"/Users/me/Documents",@[@"~/Documents/private"],@"/Users/me"))return 3;
        if(SCAProtected(@"/Users/me/Music",@[@"~/Documents"],@"/Users/me"))return 4;
        NSDictionary *r=SCARow(@"A",@"B",@"",@0,@"ready",@"detail",@"disk");
        if(![r[@"appleAction"] isEqual:@"disk"]||![SCATools()[@"disk"] hasPrefix:@"/"])return 5;
        if(![SCACloudRoot(@"/Users/fixture") isEqualToString:@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs"])return 6;
        if(SCACloudValid(@"/Users/fixture/outside",@"/Users/fixture",@[],NULL))return 7;
        if(SCACloudValid(@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs/../escape",@"/Users/fixture",@[],NULL))return 8;
        if(SCATools()[@"cloudEvict"]||SCATools()[@"arbitrary"])return 9;
        if(!SCAProtected(@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs/a",@[@"~/Library/Mobile Documents"],@"/Users/fixture"))return 10;
        uint8_t record[32]={0};
        attrreference_t ref={sizeof(attrreference_t),5};
        memcpy(record+4,&ref,sizeof(ref));memcpy(record+4+sizeof(ref),"test",5);
        if(![SCASnapshotName(record,sizeof(record)) isEqual:@"test"])return 11;
        if(SCASnapshotName(record,10)||SCASnapshotName(record,15))return 12;
        if(!SCAInventoryAllowed(@"/Users/fixture/Pictures/A.photoslibrary",@"/Users/fixture"))return 13;
        if(!SCAInventoryAllowed(@"/Users/fixture/Library/Messages/Attachments",@"/Users/fixture"))return 14;
        if(SCAInventoryAllowed(@"/Users/fixture/Pictures/../secret",@"/Users/fixture"))return 15;
        if(SCAInventoryAllowed(@"/Users/fixture/Pictures2/a",@"/Users/fixture"))return 16;
        if(![SCATools()[@"photos"] isEqual:@"/System/Applications/Photos.app"])return 17;
        if(![SCASnapshotSource(@"com.apple.TimeMachine.2026-01-01-120000.local") isEqual:@"timeMachine"]||
           ![SCASnapshotSource(@"com.apple.os.update-test") isEqual:@"systemUpdate"]||
           ![SCASnapshotSource(@"custom") isEqual:@"unknown"])return 18;
        NSDate *stamp=[NSDate dateWithTimeIntervalSince1970:1000];
        NSDictionary *backup=SCABackupProjection(@{@"Device Name":@"Test Phone",@"Product Version":@"17.3",@"Product Type":@"iPhone99,1",@"Last Backup Date":stamp,@"Serial Number":@"PRIVATE_FIXTURE"},@{@"IsEncrypted":@YES});
        if(![backup[@"device"] isEqual:@"Test Phone"]||![backup[@"model"] isEqual:@"iPhone99,1"]||![backup[@"date"] isEqual:stamp]||![backup[@"encrypted"] boolValue]||[backup.description containsString:@"PRIVATE_FIXTURE"])return 19;
        if(SCABackupProjection(@{@"Device Name":@{},@"Last Backup Date":@"invalid"},@{@"IsEncrypted":@"invalid"}).count)return 20;
        NSMutableDictionary *cloud=[@{@"downloadStatus":NSURLUbiquitousItemDownloadingStatusCurrent,@"uploaded":@YES,@"uploading":@NO,@"downloading":@NO,@"conflicted":@NO,@"requested":@NO,@"errorsKnown":@YES} mutableCopy];
        if(![SCACloudDisposition(cloud)[@"appleAction"] isEqual:@"cloudEvict"])return 21;
        cloud[@"uploaded"]=@NO;if(SCACloudDisposition(cloud)[@"appleAction"])return 22;
        cloud[@"uploaded"]=@YES;[cloud removeObjectForKey:@"conflicted"];if(SCACloudDisposition(cloud)[@"appleAction"])return 23;
        cloud[@"conflicted"]=@YES;if(SCACloudDisposition(cloud)[@"appleAction"])return 24;
        cloud[@"conflicted"]=@NO;cloud[@"uploadError"]=[NSError errorWithDomain:@"fixture" code:42 userInfo:nil];
        if(SCACloudDisposition(cloud)[@"appleAction"]||![SCACloudDisposition(cloud)[@"detail"] containsString:@"42"])return 25;
        [cloud removeObjectForKey:@"uploadError"];cloud[@"downloading"]=@YES;cloud[@"downloadPercent"]=@47.5;
        if(SCACloudDisposition(cloud)[@"appleAction"]||![SCACloudDisposition(cloud)[@"detail"] containsString:@"47.5%"])return 26;
        cloud[@"downloading"]=@NO;cloud[@"downloadStatus"]=NSURLUbiquitousItemDownloadingStatusNotDownloaded;
        if(![SCACloudDisposition(cloud)[@"appleAction"] isEqual:@"cloudDownload"])return 27;
        cloud[@"requested"]=@YES;if(SCACloudDisposition(cloud)[@"appleAction"])return 28;
        cloud[@"requested"]=@NO;cloud[@"errorsKnown"]=@NO;if(SCACloudDisposition(cloud)[@"appleAction"])return 29;
        if(SCAPercent(@(-1))||SCAPercent(@101)||SCAPercent(@YES)||SCAPercent(@"50")||!SCAPercent(@0)||!SCAPercent(@100))return 30;
        // mkdtemp creates a fresh isolated root. Do not recursively remove any
        // path after measurement; the disposable test runner owns the fixture.
        char base[PATH_MAX],fixture[PATH_MAX];
        if(!realpath(NSTemporaryDirectory().fileSystemRepresentation,base))return 31;
        int n=snprintf(fixture,sizeof(fixture),"%s/sysclean-apple-fixture.XXXXXX",base);
        if(n<0||(size_t)n>=sizeof(fixture)||!mkdtemp(fixture))return 32;
        NSString *root=[NSString stringWithUTF8String:fixture];
        int fd=SCAOpenDirectory(root,NULL);if(fd<0)return 33;
        int file=openat(fd,"sample.jpg",O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
        if(file<0||write(file,"abc",3)!=3)return 34;close(file);
        if(linkat(fd,"sample.jpg",fd,"copy.jpg",0)||mkdirat(fd,"part",0700)||symlinkat("part",fd,"linked"))return 35;
        int part=openat(fd,"part",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(part<0)return 36;
        file=openat(part,"clip.mov",O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);if(file<0||write(file,"12345",5)!=5)return 37;close(file);
        NSDictionary *info=@{@"Device Name":@"Fixture Phone",@"Last Backup Date":stamp};
        NSData *plist=[NSPropertyListSerialization dataWithPropertyList:info format:NSPropertyListBinaryFormat_v1_0 options:0 error:NULL];
        file=openat(part,"Info.plist",O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW|O_CLOEXEC,0600);
        if(file<0||write(file,plist.bytes,plist.length)!=(ssize_t)plist.length)return 38;close(file);
        if(![SCABackupAttributes(part,"Info.plist")[@"Device Name"] isEqual:@"Fixture Phone"])return 39;
        if(symlinkat("Info.plist",part,"fake.plist")||SCABackupAttributes(part,"fake.plist"))return 40;
        close(part);close(fd);
        SCCancellationToken *token=[SCCancellationToken new];NSDictionary *measure=SCAMeasure(root,token,NULL);
        if(!measure||[measure[@"files"] unsignedIntegerValue]!=3||[measure[@"logical"] unsignedLongLongValue]!=8+plist.length||[measure[@"partial"] boolValue])return 41;
        if([measure[@"groups"][@"image"][@"files"] unsignedIntegerValue]!=1||[measure[@"groups"][@"video"][@"logical"] unsignedIntegerValue]!=5)return 42;
        if(SCAOpenDirectory([root stringByAppendingPathComponent:@"linked"],NULL)>=0)return 43;
        [token cancel];measure=SCAMeasure(root,token,NULL);if(![measure[@"partial"] boolValue])return 44;
        puts("SCApple metadata and pure evidence tests passed (isolated fixture retained).");
    }
    return 0;
}
