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
static NSDictionary *Dated(NSUInteger first,NSUInteger second,BOOL partial,NSUInteger inode,NSString *date){
    NSMutableDictionary *s=[SCVolumeSnapshotFromReport(Report(first,second,partial,inode)) mutableCopy];
    s[@"timestamp"]=date;return [s copy];
}
static SCFileIdentity *DirectoryID(NSUInteger inode){
    return [[SCFileIdentity alloc]initWithDeviceID:42 inode:inode ownerUID:501 mode:040700 linkCount:2 logicalBytes:0 allocatedBytes:@0 modificationTime:SCFileTimestampMake(1700000000,1) changeTime:SCFileTimestampMake(1700000000,1) birthTime:SCFileTimestampMake(1600000000,1) hasBirthTime:YES fileFlags:0 fileKind:SCFileKindDirectory];
}
static NSDictionary *TreeRow(NSArray *parts,NSUInteger size,NSUInteger count,SCFileIdentity *identity){
    NSMutableDictionary *r=[@{@"name":parts.lastObject,@"relativeComponents":parts,@"category":identity?SCCategoryDirectory:@"category.metadata_file",@"bytes":@(size),@"allocated":@(size),@"fileCount":@(count)} mutableCopy];
    if(identity)r[@"identity"]=identity;return [r copy];
}
static NSDictionary *DeepDated(NSUInteger size,NSUInteger branchInode,BOOL nestedPartial,NSUInteger nestedOmitted,NSString *fileName,NSString *date){
    NSMutableDictionary *report=[Report(size+40,200,NO,99) mutableCopy];
    report[@"uniqueFiles"]=@3;
    NSDictionary *top=TreeRow(@[@"one"],size+40,2,DirectoryID(branchInode));
    report[@"rows"]=@[top,TreeRow(@[@"two"],200,1,nil)];
    report[@"treeOmittedBranches"]=@0;
    NSArray *one=@[@"one"],*deep=@[@"one",@"deep"];
    report[@"spaceTree"]=@{one:@{@"relativeComponents":one,@"partial":@NO,@"omitted":@0,
        @"logicalBytes":@(size+40),@"allocatedBytes":@(size+40),@"fileCount":@2,
        @"rows":@[TreeRow(deep,size,1,DirectoryID(101)),TreeRow(@[@"one",@"alpha.txt"],40,1,nil)]},
        deep:@{@"relativeComponents":deep,@"partial":@(nestedPartial),@"omitted":@(nestedOmitted),
        @"logicalBytes":@(size),@"allocatedBytes":@(size),@"fileCount":@1,
        @"rows":@[TreeRow([deep arrayByAddingObject:fileName],size,1,nil)]}};
    NSMutableDictionary *snapshot=[SCVolumeSnapshotFromReport(report) mutableCopy];snapshot[@"timestamp"]=date;return [snapshot copy];
}
int main(void){@autoreleasepool {
    NSDictionary *a=Dated(100,200,NO,99,@"2026-11-01T12:00:00Z");NSDictionary *b=Dated(100,400,NO,99,@"2026-12-01T12:00:00Z");
    CHECK(a&&b);CHECK([a[@"scope"] isEqual:@"/synthetic"]);CHECK([a[@"logicalBytes"] isEqual:@300]);CHECK(!a[@"rootIdentity"]);CHECK(!a[@"rows"][0][@"relativeComponents"]);
    NSArray *tiles=SCVolumeTreemap(a);double area=0;for(NSDictionary *t in tiles){double x=[t[@"x"] doubleValue],y=[t[@"y"] doubleValue],w=[t[@"width"] doubleValue],h=[t[@"height"] doubleValue];CHECK(x>=0&&y>=0&&w>0&&h>0&&x+w<=1.0000001&&y+h<=1.0000001);area+=w*h;CHECK(fabs(w*h-[t[@"logicalBytes"] doubleValue]/300.0)<1e-6);}CHECK(tiles.count==2&&fabs(area-1)<1e-6);
    NSDictionary *diff=SCCompareVolumeSnapshots(a,b);CHECK([diff[@"comparable"] boolValue]);CHECK([diff[@"deltaBytes"] isEqual:@200]);CHECK([diff[@"rows"][0][@"name"] isEqual:@"two"]);CHECK([diff[@"rows"][0][@"deltaBytes"] isEqual:@200]);
    CHECK(![SCCompareVolumeSnapshots(a,Dated(100,400,YES,99,@"2026-12-01T12:00:00Z"))[@"comparable"] boolValue]);
    CHECK(![SCCompareVolumeSnapshots(a,Dated(100,400,NO,100,@"2026-12-01T12:00:00Z"))[@"comparable"] boolValue]);
    CHECK(![SCCompareVolumeSnapshots(b,a)[@"comparable"] boolValue]);
    CHECK(![SCCompareVolumeSnapshots(b,b)[@"comparable"] boolValue]);
    NSDictionary *week=Dated(100,260,NO,99,@"2026-11-24T12:00:00Z"),
        *recent=Dated(100,300,NO,99,@"2026-11-30T12:00:00Z"),
        *future=Dated(100,500,NO,99,@"2026-12-02T12:00:00Z"),
        *partial=Dated(100,220,YES,99,@"2026-11-23T12:00:00Z"),
        *other=Dated(100,250,NO,100,@"2026-11-24T11:00:00Z"),
        *conflict1=Dated(100,180,NO,99,@"2026-11-15T12:00:00Z"),
        *conflict2=Dated(100,190,NO,99,@"2026-11-15T12:00:00Z");
    NSArray *saved=@[future,week,recent,partial,other,a,week,conflict1,conflict2,b];
    NSArray *eligible=SCVolumeEligibleBaselines(saved,b);
    CHECK(eligible.count==3);CHECK([eligible.firstObject[@"timestamp"] isEqual:recent[@"timestamp"]]);
    NSDictionary *d7=SCVolumeChooseBaseline(saved,b,7),*d30=SCVolumeChooseBaseline(saved,b,30),*prior=SCVolumeChooseBaseline(saved,b,0);
    CHECK([d7[@"baseline"][@"timestamp"] isEqual:week[@"timestamp"]]);
    CHECK([d30[@"baseline"][@"timestamp"] isEqual:a[@"timestamp"]]);
    CHECK([prior[@"baseline"][@"timestamp"] isEqual:recent[@"timestamp"]]);
    CHECK([d7[@"actualSpanSeconds"] doubleValue]==7*86400.0&&[d7[@"targetOffsetSeconds"] doubleValue]==0);
    CHECK(!SCVolumeChooseBaseline(saved,partial,7));
    CHECK(!SCVolumeChooseBaseline(saved,b,99));
    NSDictionary *trend=SCVolumeTrend(saved,b);
    CHECK([trend[@"available"] boolValue]&&[trend[@"points"] count]==4);
    CHECK([trend[@"minBytes"] isEqual:@300]&&[trend[@"maxBytes"] isEqual:@500]&&[trend[@"deltaBytes"] isEqual:@200]);
    CHECK([trend[@"spanSeconds"] doubleValue]==30*86400.0);
    CHECK(![SCVolumeTrend(@[],b)[@"available"] boolValue]);
    CHECK(![SCVolumeTrend(saved,partial)[@"available"] boolValue]);
    NSDictionary *branch=@{@"logicalBytes":@500,@"rows":@[@{@"name":@"Folder",@"category":SCCategoryDirectory,@"bytes":@300,@"relativeComponents":@[@"Folder"]},@{@"name":@"File",@"bytes":@100}]};
    NSArray *branchTiles=SCVolumeBranchTreemap(branch);double branchArea=0;BOOL hasDirectory=NO,hasOther=NO;
    for(NSDictionary *tile in branchTiles){branchArea+=[tile[@"width"] doubleValue]*[tile[@"height"] doubleValue];
        if([tile[@"relativeComponents"] isEqual:@[@"Folder"]])hasDirectory=YES;
        if([tile[@"other"] boolValue])hasOther=YES;}
    CHECK(branchTiles.count==3&&hasDirectory&&hasOther&&fabs(branchArea-1)<1e-6);
    CHECK(!SCVolumeBranchTreemap(@{@"logicalBytes":@10,@"rows":branch[@"rows"]}).count);
    NSMutableDictionary *invalid=[Report(1,2,NO,99) mutableCopy];invalid[@"cancelled"]=@YES;CHECK(!SCVolumeSnapshotFromReport(invalid));
    invalid=[Report(1,2,NO,99) mutableCopy];invalid[@"mode"]=@(SCMetadataModeLargeFiles);CHECK(!SCVolumeSnapshotFromReport(invalid));
    NSMutableDictionary *forged=[a mutableCopy];forged[@"logicalBytes"]=@1;CHECK(!SCVolumeTreemap(forged).count);
    NSDictionary *oldDeep=DeepDated(60,100,NO,0,@"data.bin",@"2026-11-01T12:00:00Z");
    NSDictionary *newDeep=DeepDated(160,100,NO,0,@"data.bin",@"2026-12-01T12:00:00Z");
    CHECK([oldDeep[@"schema"] isEqual:@1]&&[oldDeep[@"deepBranches"] count]==2);
    CHECK(!oldDeep[@"deepBranches"][0][@"identity"]&&!oldDeep[@"deepBranches"][0][@"rows"][0][@"identity"]);
    CHECK([NSJSONSerialization isValidJSONObject:oldDeep]);
    // Round-trip through JSON (same representation as file store and CLI).
    NSData *encoded=[NSJSONSerialization dataWithJSONObject:oldDeep options:0 error:NULL];
    NSDictionary *roundTrip=[NSJSONSerialization JSONObjectWithData:encoded options:0 error:NULL];
    NSDictionary *deepDiff=SCCompareVolumeSnapshots(roundTrip,newDeep);
    CHECK([deepDiff[@"comparable"] boolValue]&&[deepDiff[@"deltaBytes"] isEqual:@100]);
    CHECK([deepDiff[@"deepComparedBranches"] isEqual:@2]&&[deepDiff[@"deepRows"] count]==2);
    CHECK([deepDiff[@"deepRows"][0][@"name"] isEqual:@"one/deep"]&&[deepDiff[@"deepRows"][0][@"deltaBytes"] isEqual:@100]);
    CHECK([deepDiff[@"deepRows"][1][@"name"] isEqual:@"one/deep/data.bin"]);
    NSDictionary *legacyDiff=SCCompareVolumeSnapshots(a,newDeep);
    CHECK([legacyDiff[@"comparable"] boolValue]&&![legacyDiff[@"deepBothRecorded"] boolValue]&&![legacyDiff[@"deepRows"] count]);
    NSDictionary *partialNested=DeepDated(160,100,YES,0,@"data.bin",@"2026-12-01T12:00:00Z");
    CHECK([partialNested[@"deepBranches"] count]==1&&[partialNested[@"deepOmittedBranches"] isEqual:@1]);
    NSDictionary *nestedDiff=SCCompareVolumeSnapshots(oldDeep,partialNested);
    CHECK([nestedDiff[@"deepComparedBranches"] isEqual:@1]&&[nestedDiff[@"deepUnmatchedBranches"] isEqual:@1]);
    CHECK([nestedDiff[@"deepRows"] count]==1); // no inferred zero for missing nested record
    NSDictionary *omittedNested=DeepDated(160,100,NO,1,@"data.bin",@"2026-12-01T12:00:00Z");
    CHECK([omittedNested[@"deepBranches"] count]==1);
    NSDictionary *replaced=DeepDated(160,123,NO,0,@"data.bin",@"2026-12-01T12:00:00Z");
    NSDictionary *replacedDiff=SCCompareVolumeSnapshots(oldDeep,replaced);
    CHECK([replacedDiff[@"comparable"] boolValue]&&[replacedDiff[@"deepComparedBranches"] isEqual:@0]);
    CHECK([replacedDiff[@"deepUnmatchedBranches"] isEqual:@2]&&![replacedDiff[@"deepRows"] count]);
    NSDictionary *renamed=DeepDated(60,100,NO,0,@"renamed.bin",@"2026-12-01T12:00:00Z");
    NSDictionary *renameDiff=SCCompareVolumeSnapshots(oldDeep,renamed);
    CHECK([renameDiff[@"deepRows"] count]==2);
    CHECK([renameDiff[@"deepRows"][0][@"deltaBytes"] isEqual:@60]&&[renameDiff[@"deepRows"][1][@"deltaBytes"] isEqual:@-60]);
    NSMutableDictionary *broken=[newDeep mutableCopy];NSMutableArray *brokenBranches=[broken[@"deepBranches"] mutableCopy];
    NSMutableDictionary *badBranch=[brokenBranches[0] mutableCopy];badBranch[@"logicalBytes"]=@1;
    brokenBranches[0]=badBranch;broken[@"deepBranches"]=brokenBranches;
    CHECK(![SCCompareVolumeSnapshots(oldDeep,broken)[@"comparable"] boolValue]);
    // The synthetic missing-home seam must never create any persistent file.
    NSString *error=nil;CHECK(!SCSaveVolumeSnapshot(a,&error));CHECK(error!=nil);CHECK(!SCLoadVolumeSnapshots(&error).count);
    printf("SCVolumeSnapshotsTests: %d failures\n",failures);
}return failures?1:0;}
