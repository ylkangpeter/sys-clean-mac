#import "SCVolumeUsage.h"
#import "SCLocalization.h"
#include <stdio.h>
#include <stdint.h>
static int failures;
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
int main(void){
    @autoreleasepool{
        NSDictionary *counts=SCVolumeUsageFromBlocks(4096,10000,3500,3000);
        CHECK([counts[@"total"] unsignedLongLongValue]==40960000);
        CHECK([counts[@"used"] unsignedLongLongValue]==26624000);
        CHECK([counts[@"available"] unsignedLongLongValue]==12288000);
        CHECK([counts[@"unavailableFree"] unsignedLongLongValue]==2048000);
        CHECK(!SCVolumeUsageFromBlocks(4096,1,2,1));
        CHECK(!SCVolumeUsageFromBlocks(4096,1,1,2));
        CHECK(!SCVolumeUsageFromBlocks(0,100,100,100));
        CHECK(!SCVolumeUsageFromBlocks(1,0,0,0));
        CHECK(!SCVolumeUsageFromBlocks(2,UINT64_MAX,0,0));
        CHECK([SCVolumeUsageFromBlocks(1,UINT64_MAX,UINT64_MAX,0)[@"total"] unsignedLongLongValue]==UINT64_MAX);
        CHECK([SCVolumeUsageFromBlocks(1,40,0,0)[@"used"] unsignedLongLongValue]==40);
        CHECK([SCVolumeUsageFromBlocks(1,40,40,40)[@"available"] unsignedLongLongValue]==40);
        NSMutableDictionary *tableRecord=[counts mutableCopy];tableRecord[@"mountPath"]=@"/Volumes/Fixture";tableRecord[@"fileSystem"]=@"apfs";tableRecord[@"readOnly"]=@YES;
        NSArray *tableRows=SCVolumeOverviewRows(@[tableRecord]);
        CHECK(tableRows.count==1);
        CHECK([tableRows[0][@"bytes"] isEqual:counts[@"total"]]);
        CHECK([tableRows[0][@"allocated"] isEqual:counts[@"available"]]);
        CHECK([tableRows[0][@"status"] isEqual:SCL(@"volume.overview.readonly")]);
        tableRecord[@"available"]=@999999999;
        CHECK(!SCVolumeOverviewRows(@[tableRecord]).count);
        NSArray *volumes=@[@{@"mountPath":@"/"},@{@"mountPath":@"/Volumes/Disk"},
            @{@"mountPath":@"/Volumes/Disk1"},@{@"mountPath":@"/Volumes/Disk1/Nested"}];
        CHECK([SCVolumeUsageForPath(volumes,@"/Volumes/Disk1/file")[@"mountPath"] isEqual:@"/Volumes/Disk1"]);
        CHECK([SCVolumeUsageForPath(volumes,@"/Volumes/Disk1/Nested/file")[@"mountPath"] isEqual:@"/Volumes/Disk1/Nested"]);
        CHECK([SCVolumeUsageForPath(volumes,@"/Volumes/Disk2")[@"mountPath"] isEqual:@"/"]);
        CHECK([SCVolumeUsageForPath(volumes,@"/Volumes/Disk")[@"mountPath"] isEqual:@"/Volumes/Disk"]);
        CHECK(!SCVolumeUsageForPath(volumes,@"Volumes/Disk"));
        CHECK(!SCVolumeUsageForPath(@[],@"/"));
        CHECK(SCSetLanguagePreference(SCLanguageEnglish)&&[SCL(@"volume.title") isEqual:@"Storage Usage"]);
        CHECK(SCSetLanguagePreference(SCLanguageChinese)&&![SCL(@"volume.title") isEqual:@"Storage Usage"]&&![SCL(@"volume.title") isEqual:@"volume.title"]);
        printf("Volume usage synthetic tests: %d failure(s)\n",failures);
    }return failures?1:0;
}
