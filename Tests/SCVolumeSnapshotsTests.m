#import <Foundation/Foundation.h>
#import "SCVolumeSnapshots.h"
#import "SCMetadataAnalyzer.h"
#import "SCLocalization.h"
#include <sys/mount.h>
#include <stdio.h>
#include <math.h>
static int failures;
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
// Isolate storage seam: pure synthetic report fixture never accesses a real home.
NSString *SCCurrentHome(void){return nil;}
static NSDictionary *Report(NSUInteger first,NSUInteger second,BOOL partial,NSUInteger inode){
    SCFileIdentity *root=[[SCFileIdentity alloc]initWithDeviceID:42 inode:inode ownerUID:501 mode:040700 linkCount:2 logicalBytes:0 allocatedBytes:@0 modificationTime:SCFileTimestampMake(1700000000,1) changeTime:SCFileTimestampMake(1700000000,1) birthTime:SCFileTimestampMake(1600000000,1) hasBirthTime:YES fileFlags:0 fileKind:SCFileKindDirectory];
    fsid_t fs={0};NSData *data=[NSData dataWithBytes:&fs length:sizeof fs];
    return @{@"scope":@"/synthetic",@"mode":@(SCMetadataModeSpace),@"rootIdentity":root,@"rootFilesystemID":data,@"rows":@[@{@"name":@"one",@"relativeComponents":@[@"one"],@"category":SCCategoryDirectory,@"bytes":@(first),@"allocated":@(first),@"fileCount":@1},@{@"name":@"two",@"relativeComponents":@[@"two"],@"category":@"category.metadata_file",@"bytes":@(second),@"allocated":@(second),@"fileCount":@1}],@"logicalBytes":@(first+second),@"allocatedBytes":@(first+second),@"uniqueFiles":@2,@"visited":@3,@"skipped":@0,@"omitted":@0,@"partial":@(partial),@"cancelled":@NO};
}
int main(void){@autoreleasepool {
    NSDictionary *a=SCVolumeSnapshotFromReport(Report(100,200,NO,99));NSDictionary *b=SCVolumeSnapshotFromReport(Report(100,400,NO,99));
    CHECK(a&&b);CHECK([a[@"scope"] isEqual:@"/synthetic"]);CHECK([a[@"logicalBytes"] isEqual:@300]);CHECK(!a[@"rootIdentity"]);CHECK(!a[@"rows"][0][@"relativeComponents"]);
    NSArray *tiles=SCVolumeTreemap(a);double area=0;for(NSDictionary *t in tiles){double x=[t[@"x"] doubleValue],y=[t[@"y"] doubleValue],w=[t[@"width"] doubleValue],h=[t[@"height"] doubleValue];CHECK(x>=0&&y>=0&&w>0&&h>0&&x+w<=1.0000001&&y+h<=1.0000001);area+=w*h;CHECK(fabs(w*h-[t[@"logicalBytes"] doubleValue]/300.0)<1e-6);}CHECK(tiles.count==2&&fabs(area-1)<1e-6);
    NSDictionary *diff=SCCompareVolumeSnapshots(a,b);CHECK([diff[@"comparable"] boolValue]);CHECK([diff[@"deltaBytes"] isEqual:@200]);CHECK([diff[@"rows"][0][@"name"] isEqual:@"two"]);CHECK([diff[@"rows"][0][@"deltaBytes"] isEqual:@200]);
    CHECK(![SCCompareVolumeSnapshots(a,SCVolumeSnapshotFromReport(Report(100,400,YES,99)))[@"comparable"] boolValue]);
    CHECK(![SCCompareVolumeSnapshots(a,SCVolumeSnapshotFromReport(Report(100,400,NO,100)))[@"comparable"] boolValue]);
    NSMutableDictionary *invalid=[Report(1,2,NO,99) mutableCopy];invalid[@"cancelled"]=@YES;CHECK(!SCVolumeSnapshotFromReport(invalid));
    invalid=[Report(1,2,NO,99) mutableCopy];invalid[@"mode"]=@(SCMetadataModeLargeFiles);CHECK(!SCVolumeSnapshotFromReport(invalid));
    NSMutableDictionary *forged=[a mutableCopy];forged[@"logicalBytes"]=@1;CHECK(!SCVolumeTreemap(forged).count);
    // The synthetic missing-home seam must never create any persistent file.
    NSString *error=nil;CHECK(!SCSaveVolumeSnapshot(a,&error));CHECK(error!=nil);CHECK(!SCLoadVolumeSnapshots(&error).count);
    printf("SCVolumeSnapshotsTests: %d failures\n",failures);
}return failures?1:0;}
