#import "SCVolumeUsage.h"
#include "SCVolumeUsageMath.h"
#include <sys/mount.h>
#include <stdlib.h>
#include <string.h>

NSDictionary *SCVolumeUsageFromBlocks(uint64_t blockSize,uint64_t blocks,uint64_t freeBlocks,uint64_t availableBlocks) {
    SCVolumeByteCounts counts;
    if(!SCComputeVolumeByteCounts(blockSize,blocks,freeBlocks,availableBlocks,&counts))return nil;
    return @{@"total":@(counts.total),@"used":@(counts.used),@"available":@(counts.available),
        @"unavailableFree":@(counts.unavailableFree)};
}
static NSString *FixedString(const char *data,size_t capacity){
    size_t n=strnlen(data,capacity);
    if(n==capacity||n==0)return nil;
    return [[NSString alloc]initWithBytes:data length:n encoding:NSUTF8StringEncoding];
}
NSArray<NSDictionary *> *SCMountedLocalVolumeUsage(BOOL *partial){
    if(partial)*partial=NO;
    // MNT_NOWAIT reuses the kernel's cached filesystem counters. Do not issue
    // per-mount I/O (including filesystem-specific URL resource lookups).
    const int cap=2048;
    int needed=getfsstat(NULL,0,MNT_NOWAIT);
    if(needed<=0){if(partial)*partial=YES;return @[];}
    int slots=needed<=cap-16?needed+16:cap;
    struct statfs *values=calloc((size_t)slots,sizeof(*values));
    if(!values){if(partial)*partial=YES;return @[];}
    int count=getfsstat(values,(int)(slots*sizeof(*values)),MNT_NOWAIT);
    if(count<0){free(values);if(partial)*partial=YES;return @[];}
    if(count>=slots){if(partial)*partial=YES;count=slots;}
    NSMutableArray *out=[NSMutableArray array];
    NSMutableSet *seen=[NSMutableSet set];
    for(int i=0;i<count;i++){
        struct statfs *s=&values[i];
        if(!(s->f_flags&MNT_LOCAL))continue;
        NSString *kind=FixedString(s->f_fstypename,sizeof(s->f_fstypename));
        if([@[@"devfs",@"autofs",@"fdesc",@"procfs",@"volfs"] containsObject:kind?:@""])continue;
        NSString *mount=FixedString(s->f_mntonname,sizeof(s->f_mntonname));
        if(!kind.length||![mount hasPrefix:@"/"]){if(partial)*partial=YES;continue;}
        NSDictionary *usage=SCVolumeUsageFromBlocks(s->f_bsize,s->f_blocks,s->f_bfree,s->f_bavail);
        if(!usage){if(partial)*partial=YES;continue;}
        if([seen containsObject:mount]){if(partial)*partial=YES;continue;}
        [seen addObject:mount];
        NSMutableDictionary *row=[usage mutableCopy];
        row[@"mountPath"]=mount;row[@"fileSystem"]=kind;
        row[@"readOnly"]=@((s->f_flags&MNT_RDONLY)!=0);
        [out addObject:[row copy]];
    }
    free(values);
    [out sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
        NSString *x=a[@"mountPath"],*y=b[@"mountPath"];
        if([x isEqual:@"/"])return [y isEqual:@"/"]?NSOrderedSame:NSOrderedAscending;
        if([y isEqual:@"/"])return NSOrderedDescending;
        return [x localizedStandardCompare:y];
    }];
    return [out copy];
}
NSDictionary *SCVolumeUsageForPath(NSArray<NSDictionary *> *records,NSString *path){
    NSDictionary *best=nil;
    if([path hasPrefix:@"/"]){
        NSString *p=path.stringByStandardizingPath;
        NSUInteger length=0;
        for(NSDictionary *record in records){
            NSString *mount=record[@"mountPath"];
            if(![mount isKindOfClass:NSString.class]||![mount hasPrefix:@"/"])continue;
            if([mount isEqual:@"/"]||[p isEqual:mount]||
                [p hasPrefix:[mount stringByAppendingString:@"/"]]){
                if(mount.length>length){best=record;length=mount.length;}
            }
        }
    }
    return best;
}
