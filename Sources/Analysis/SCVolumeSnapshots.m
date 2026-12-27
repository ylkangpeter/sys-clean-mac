#import "SCVolumeSnapshots.h"
#import "SCMetadataAnalyzer.h"
#import "SCLocalization.h"
#import "SCScanEngine.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/file.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <float.h>

static const NSUInteger SCVSRowLimit=512,SCVSTileLimit=64,SCVSFileLimit=8*1024*1024,SCVSRecordLimit=512*1024;
static NSDate *SCVSDate(NSString *text){
    if(![text isKindOfClass:NSString.class]||text.length>64)return nil;
    NSISO8601DateFormatter *formatter=[NSISO8601DateFormatter new];
    NSDate *date=[formatter dateFromString:text];
    if(!date){formatter.formatOptions=NSISO8601DateFormatWithInternetDateTime|NSISO8601DateFormatWithFractionalSeconds;
        date=[formatter dateFromString:text];}
    return date;
}
static BOOL SCVSNumber(id v) {
    if(![v isKindOfClass:NSNumber.class])return NO;
    double d=[v doubleValue];return d>=0 && d<9223372036854775808.0 && [v unsignedLongLongValue]<=(uint64_t)INT64_MAX && d==(double)[v unsignedLongLongValue];
}
static BOOL SCVSName(id v) {
    return [v isKindOfClass:NSString.class]&&[v length]>0&&[v length]<=1024&&![v containsString:@"/"]&&![v isEqual:@"."]&&![v isEqual:@".."]&&[v rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}
static BOOL SCVSPath(id v) {
    if(![v isKindOfClass:NSString.class]||![v hasPrefix:@"/"]||[v length]>4096||[v rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return NO;
    if([v isEqual:@"/"])return YES;
    NSArray *parts=[v componentsSeparatedByString:@"/"];
    for(NSUInteger i=1;i<parts.count;i++)if(!SCVSName(parts[i]))return NO;
    return YES;
}
static NSString *SCVSDatetime(void){
    NSISO8601DateFormatter *f=[NSISO8601DateFormatter new];
    f.formatOptions=NSISO8601DateFormatWithInternetDateTime|NSISO8601DateFormatWithFractionalSeconds;
    return [f stringFromDate:NSDate.date];
}
NSString *SCVolumeSnapshotDateLabel(NSString *timestamp){
    NSDate *date=SCVSDate(timestamp);return date?SCFormatDate(date):SCL(@"common.unknown");
}
static BOOL SCVSSafeAdd(uint64_t *sum,uint64_t value){if(value>(uint64_t)INT64_MAX-*sum)return NO;*sum+=value;return YES;}
// Return a strict, whitelisted copy, never persist arbitrary keys/identity objects.
static NSDictionary *SCVSSanitize(id s){
    if(![s isKindOfClass:NSDictionary.class]||![s[@"schema"] isEqual:@1]||!SCVSPath(s[@"scope"])||
       !SCVSNumber(s[@"logicalBytes"])||!SCVSNumber(s[@"allocatedBytes"])||!SCVSNumber(s[@"uniqueFiles"])||
       !SCVSNumber(s[@"visited"])||!SCVSNumber(s[@"skipped"])||!SCVSNumber(s[@"omitted"])||
       !SCVSNumber(s[@"rootDevice"])||!SCVSNumber(s[@"rootInode"])||![s[@"rootInode"] unsignedLongLongValue]||
       !SCVSNumber(s[@"birthSeconds"])||!SCVSNumber(s[@"birthNanoseconds"])||[s[@"birthNanoseconds"] unsignedLongLongValue]>=1000000000ULL||
       ![s[@"hasBirthTime"] isKindOfClass:NSNumber.class]||![s[@"partial"] isKindOfClass:NSNumber.class]||
       ![s[@"filesystemID"] isKindOfClass:NSString.class]||[s[@"filesystemID"] length]>64||
       ![s[@"timestamp"] isKindOfClass:NSString.class]||[s[@"timestamp"] length]>64||
       ![s[@"rows"] isKindOfClass:NSArray.class]||[s[@"rows"] count]>SCVSRowLimit)return nil;
    NSData *fsid=[[NSData alloc]initWithBase64EncodedString:s[@"filesystemID"] options:0];if(fsid.length!=sizeof(fsid_t))return nil;
    if(!SCVSDate(s[@"timestamp"]))return nil;
    NSMutableArray *rows=[NSMutableArray array];NSMutableSet *seen=[NSMutableSet set];uint64_t logical=0,allocated=0,count=0;
    for(id r in s[@"rows"]){
        if(![r isKindOfClass:NSDictionary.class]||!SCVSName(r[@"name"])||[seen containsObject:r[@"name"]]||
           !SCVSNumber(r[@"logicalBytes"])||!SCVSNumber(r[@"allocatedBytes"])||!SCVSNumber(r[@"fileCount"])||
           ![r[@"directory"] isKindOfClass:NSNumber.class]||
           !SCVSSafeAdd(&logical,[r[@"logicalBytes"] unsignedLongLongValue])||!SCVSSafeAdd(&allocated,[r[@"allocatedBytes"] unsignedLongLongValue])||
           !SCVSSafeAdd(&count,[r[@"fileCount"] unsignedLongLongValue]))return nil;
        [seen addObject:r[@"name"]];[rows addObject:@{@"name":[r[@"name"] copy],@"logicalBytes":r[@"logicalBytes"],@"allocatedBytes":r[@"allocatedBytes"],@"fileCount":r[@"fileCount"],@"directory":@([r[@"directory"] boolValue])}];
    }
    if(logical>[s[@"logicalBytes"] unsignedLongLongValue]||allocated>[s[@"allocatedBytes"] unsignedLongLongValue]||count>[s[@"uniqueFiles"] unsignedLongLongValue])return nil;
    BOOL missing=logical!=[s[@"logicalBytes"] unsignedLongLongValue]||allocated!=[s[@"allocatedBytes"] unsignedLongLongValue]||count!=[s[@"uniqueFiles"] unsignedLongLongValue]||[s[@"omitted"] unsignedLongLongValue]!=0;
    return @{@"schema":@1,@"scope":[s[@"scope"] copy],@"timestamp":[s[@"timestamp"] copy],@"rootDevice":s[@"rootDevice"],@"rootInode":s[@"rootInode"],@"birthSeconds":s[@"birthSeconds"],@"birthNanoseconds":s[@"birthNanoseconds"],@"hasBirthTime":@([s[@"hasBirthTime"] boolValue]),@"filesystemID":[s[@"filesystemID"] copy],@"logicalBytes":s[@"logicalBytes"],@"allocatedBytes":s[@"allocatedBytes"],@"uniqueFiles":s[@"uniqueFiles"],@"visited":s[@"visited"],@"skipped":s[@"skipped"],@"omitted":s[@"omitted"],@"partial":@([s[@"partial"] boolValue]||missing),@"rows":[rows copy]};
}
NSDictionary *SCVolumeSnapshotFromReport(NSDictionary *report){
    if(![report isKindOfClass:NSDictionary.class]||![report[@"mode"] isEqual:@(SCMetadataModeSpace)]||[report[@"cancelled"] boolValue])return nil;
    SCFileIdentity *root=report[@"rootIdentity"];NSData *fsid=report[@"rootFilesystemID"];
    if(![root isKindOfClass:SCFileIdentity.class]||root.fileKind!=SCFileKindDirectory||![fsid isKindOfClass:NSData.class]||fsid.length!=sizeof(fsid_t)||!SCVSPath(report[@"scope"]))return nil;
    NSArray *items=report[@"rows"];if(![items isKindOfClass:NSArray.class]||![report[@"partial"] isKindOfClass:NSNumber.class]||![report[@"cancelled"] isKindOfClass:NSNumber.class])return nil;
    for(NSString *key in @[@"logicalBytes",@"allocatedBytes",@"uniqueFiles",@"visited",@"skipped",@"omitted"])if(!SCVSNumber(report[key]))return nil;
    NSMutableArray *rows=[NSMutableArray array];NSUInteger capped=items.count>SCVSRowLimit?items.count-SCVSRowLimit:0;
    for(NSDictionary *r in items){
        if(rows.count>=SCVSRowLimit)break;
        if(![r isKindOfClass:NSDictionary.class]||![r[@"relativeComponents"] isKindOfClass:NSArray.class]||[r[@"relativeComponents"] count]!=1||![r[@"relativeComponents"][0] isEqual:r[@"name"]]||!SCVSName(r[@"name"])||!SCVSNumber(r[@"bytes"])||!SCVSNumber(r[@"allocated"])||!SCVSNumber(r[@"fileCount"]))return nil;
        [rows addObject:@{@"name":r[@"name"],@"logicalBytes":r[@"bytes"],@"allocatedBytes":r[@"allocated"],@"fileCount":r[@"fileCount"],@"directory":@([r[@"category"] isEqual:SCCategoryDirectory])}];
    }
    if(!SCVSNumber(report[@"omitted"]))return nil;uint64_t omitted=[report[@"omitted"] unsignedLongLongValue];if(!SCVSSafeAdd(&omitted,capped))return nil;
    return SCVSSanitize(@{@"schema":@1,@"scope":report[@"scope"],@"timestamp":SCVSDatetime(),@"rootDevice":@(root.deviceID),@"rootInode":@(root.inode),@"birthSeconds":@(root.hasBirthTime?root.birthTime.seconds:0),@"birthNanoseconds":@(root.hasBirthTime?root.birthTime.nanoseconds:0),@"hasBirthTime":@(root.hasBirthTime),@"filesystemID":[fsid base64EncodedStringWithOptions:0],@"logicalBytes":report[@"logicalBytes"]?:@0,@"allocatedBytes":report[@"allocatedBytes"]?:@0,@"uniqueFiles":report[@"uniqueFiles"]?:@0,@"visited":report[@"visited"]?:@0,@"skipped":report[@"skipped"]?:@0,@"omitted":@(omitted),@"partial":@([report[@"partial"] boolValue]||capped!=0),@"rows":rows});
}
static void SCVSTiles(NSArray *items,NSUInteger lo,NSUInteger hi,double x,double y,double w,double h,NSMutableArray *tiles){
    if(lo>=hi||w<=0||h<=0)return;
    if(hi-lo==1){NSMutableDictionary *tile=[items[lo] mutableCopy];[tile addEntriesFromDictionary:@{@"x":@(x),@"y":@(y),@"width":@(w),@"height":@(h)}];[tiles addObject:[tile copy]];return;}
    long double total=0,subtotal=0;for(NSUInteger i=lo;i<hi;i++)total+=[items[i][@"logicalBytes"] unsignedLongLongValue];
    NSUInteger split=lo+1;for(NSUInteger i=lo;i+1<hi;i++){subtotal+=[items[i][@"logicalBytes"] unsignedLongLongValue];split=i+1;if(subtotal>=total/2)break;}
    double fraction=(double)(subtotal/total);if(w>=h){double first=w*fraction;SCVSTiles(items,lo,split,x,y,first,h,tiles);SCVSTiles(items,split,hi,x+first,y,w-first,h,tiles);}else{double first=h*fraction;SCVSTiles(items,lo,split,x,y,w,first,tiles);SCVSTiles(items,split,hi,x,y+first,w,h-first,tiles);}
}
NSArray<NSDictionary *> *SCVolumeTreemap(NSDictionary *snapshot){
    NSDictionary *s=SCVSSanitize(snapshot);if(!s)return @[];uint64_t total=[s[@"logicalBytes"] unsignedLongLongValue];if(!total)return @[];
    NSArray *ordered=[s[@"rows"] sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){NSComparisonResult c=[b[@"logicalBytes"] compare:a[@"logicalBytes"]];return c==NSOrderedSame?[a[@"name"] compare:b[@"name"]]:c;}];
    NSMutableArray *chosen=[NSMutableArray array];uint64_t represented=0;
    for(NSDictionary *r in ordered){if(chosen.count>=SCVSTileLimit-1)break;uint64_t n=[r[@"logicalBytes"] unsignedLongLongValue];if(!n)continue;represented+=n;[chosen addObject:r];}
    if(total>represented)[chosen addObject:@{@"name":SCL(@"snapshot.other"),@"logicalBytes":@(total-represented),@"other":@YES}];
    NSMutableArray *tiles=[NSMutableArray array];SCVSTiles(chosen,0,chosen.count,0,0,1,1,tiles);return [tiles copy];
}
NSArray<NSDictionary *> *SCVolumeBranchTreemap(NSDictionary *branch){
    if(![branch isKindOfClass:NSDictionary.class]||!SCVSNumber(branch[@"logicalBytes"])||
       ![branch[@"rows"] isKindOfClass:NSArray.class]||[branch[@"rows"] count]>20000)return @[];
    uint64_t total=[branch[@"logicalBytes"] unsignedLongLongValue];if(!total)return @[];
    NSMutableArray *positive=[NSMutableArray array];uint64_t observed=0;
    for(NSDictionary *row in branch[@"rows"]){
        if(![row isKindOfClass:NSDictionary.class]||!SCVSName(row[@"name"])||!SCVSNumber(row[@"bytes"]))return @[];
        uint64_t n=[row[@"bytes"] unsignedLongLongValue];if(!SCVSSafeAdd(&observed,n)||observed>total)return @[];
        if(!n)continue;
        NSMutableDictionary *tile=[@{@"name":row[@"name"],@"logicalBytes":@(n)} mutableCopy];
        if([row[@"category"] isEqual:SCCategoryDirectory]&&[row[@"relativeComponents"] isKindOfClass:NSArray.class])
            tile[@"relativeComponents"]=row[@"relativeComponents"];
        [positive addObject:tile];
    }
    [positive sortUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
        NSComparisonResult c=[b[@"logicalBytes"] compare:a[@"logicalBytes"]];return c==NSOrderedSame?[a[@"name"] compare:b[@"name"]]:c;}];
    NSMutableArray *chosen=[NSMutableArray array];uint64_t represented=0;
    for(NSDictionary *tile in positive){if(chosen.count>=SCVSTileLimit-1)break;[chosen addObject:tile];represented+=[tile[@"logicalBytes"] unsignedLongLongValue];}
    if(total>represented)[chosen addObject:@{@"name":SCL(@"snapshot.other"),@"logicalBytes":@(total-represented),@"other":@YES}];
    NSMutableArray *tiles=[NSMutableArray array];SCVSTiles(chosen,0,chosen.count,0,0,1,1,tiles);return [tiles copy];
}
static BOOL SCVSSameScope(NSDictionary *a,NSDictionary *b){
    if(!a||!b||![a[@"hasBirthTime"] boolValue]||![b[@"hasBirthTime"] boolValue])return NO;
    for(NSString *key in @[@"scope",@"rootDevice",@"rootInode",@"filesystemID",@"birthSeconds",@"birthNanoseconds"])
        if(![a[key] isEqual:b[key]])return NO;
    return YES;
}
static NSArray<NSDictionary *> *SCVSEligible(NSArray *saved,NSDictionary *current){
    if(![saved isKindOfClass:NSArray.class]||saved.count>10000||!current||[current[@"partial"] boolValue]||![current[@"hasBirthTime"] boolValue])return @[];
    NSDate *date=SCVSDate(current[@"timestamp"]);if(!date)return @[];
    NSMutableDictionary<NSDate *,NSDictionary *> *byDate=[NSMutableDictionary dictionary];NSMutableSet *conflicts=[NSMutableSet set];
    for(id record in saved) @autoreleasepool {
        NSDictionary *item=SCVSSanitize(record);
        if(!SCVSSameScope(item,current)||[item[@"partial"] boolValue])continue;
        NSDate *when=SCVSDate(item[@"timestamp"]);
        if(!when||[when compare:date]!=NSOrderedAscending||[conflicts containsObject:when])continue;
        NSDictionary *old=byDate[when];
        if(old&&![old isEqual:item]){[byDate removeObjectForKey:when];[conflicts addObject:when];}
        else byDate[when]=item;
    }
    NSMutableArray *out=[NSMutableArray array];
    for(NSDate *when in [[byDate allKeys] sortedArrayUsingComparator:^NSComparisonResult(NSDate *a,NSDate *b){return [b compare:a];}])
        [out addObject:byDate[when]];
    return [out copy];
}
NSArray<NSDictionary *> *SCVolumeEligibleBaselines(NSArray<NSDictionary *> *saved,NSDictionary *current){
    return SCVSEligible(saved,SCVSSanitize(current));
}
NSDictionary *SCVolumeChooseBaseline(NSArray<NSDictionary *> *saved,NSDictionary *current,NSUInteger days){
    if(days!=0&&days!=7&&days!=30)return nil;
    NSDictionary *now=SCVSSanitize(current);NSArray *eligible=SCVSEligible(saved,now);
    if(!eligible.count)return nil;
    NSDate *end=SCVSDate(now[@"timestamp"]),*target=days?[end dateByAddingTimeInterval:-(NSTimeInterval)days*86400.0]:SCVSDate(eligible.firstObject[@"timestamp"]);
    NSDictionary *best=nil;NSTimeInterval bestDistance=DBL_MAX;
    for(NSDictionary *item in eligible){
        NSDate *when=SCVSDate(item[@"timestamp"]);NSTimeInterval distance=fabs([when timeIntervalSinceDate:target]);
        // Ties use the earlier observation, avoiding a silently shorter span.
        if(!best||distance<=bestDistance){best=item;bestDistance=distance;}
    }
    NSDate *start=SCVSDate(best[@"timestamp"]);
    return @{@"baseline":best,@"days":@(days),@"actualSpanSeconds":@([end timeIntervalSinceDate:start]),
        @"targetOffsetSeconds":@([start timeIntervalSinceDate:target])};
}
NSDictionary *SCVolumeTrend(NSArray<NSDictionary *> *saved,NSDictionary *current){
    NSDictionary *now=SCVSSanitize(current);
    if(!now||[now[@"partial"] boolValue]||![now[@"hasBirthTime"] boolValue])return @{@"available":@NO,@"points":@[]};
    NSArray *earlier=SCVSEligible(saved,now);NSMutableArray *ordered=[NSMutableArray array];
    for(NSDictionary *item in earlier.reverseObjectEnumerator)[ordered addObject:item];
    [ordered addObject:now];
    NSMutableArray *points=[NSMutableArray array];uint64_t min=UINT64_MAX,max=0;
    NSDate *first=nil,*last=nil;uint64_t firstBytes=0,lastBytes=0;
    for(NSDictionary *item in ordered){
        NSDate *when=SCVSDate(item[@"timestamp"]);uint64_t bytes=[item[@"logicalBytes"] unsignedLongLongValue];
        if(!first){first=when;firstBytes=bytes;}last=when;lastBytes=bytes;
        min=MIN(min,bytes);max=MAX(max,bytes);
        [points addObject:@{@"timestamp":item[@"timestamp"],@"seconds":@([when timeIntervalSince1970]),@"logicalBytes":@(bytes)}];
    }
    NSTimeInterval span=[last timeIntervalSinceDate:first];int64_t delta=(int64_t)lastBytes-(int64_t)firstBytes;
    long double raw=span>0?(long double)delta*86400.0L/span:0;
    int64_t average=raw>=INT64_MAX?INT64_MAX:(raw<=INT64_MIN?INT64_MIN:(int64_t)raw);
    return @{@"available":@(points.count>1&&span>0),@"points":[points copy],@"scope":now[@"scope"],
        @"minBytes":@(min),@"maxBytes":@(max),@"deltaBytes":@(delta),@"averageBytesPerDay":@(average),@"spanSeconds":@(span)};
}
static NSDictionary *SCVSCompareFailure(NSString *key){return @{@"comparable":@NO,@"partial":@YES,@"reason":SCL(key),@"rows":@[]};}
NSDictionary *SCCompareVolumeSnapshots(NSDictionary *baseline,NSDictionary *current){
    NSDictionary *a=SCVSSanitize(baseline),*b=SCVSSanitize(current);if(!a||!b)return SCVSCompareFailure(@"snapshot.compare.invalid");
    if(!SCVSSameScope(a,b))return SCVSCompareFailure(@"snapshot.compare.scope");
    if([a[@"partial"] boolValue]||[b[@"partial"] boolValue])return SCVSCompareFailure(@"snapshot.compare.partial");
    if([SCVSDate(a[@"timestamp"]) compare:SCVSDate(b[@"timestamp"])]!=NSOrderedAscending)return SCVSCompareFailure(@"space.compare.time_order");
    NSMutableDictionary *old=[NSMutableDictionary dictionary],*now=[NSMutableDictionary dictionary];for(NSDictionary *r in a[@"rows"])old[r[@"name"]]=r;for(NSDictionary *r in b[@"rows"])now[r[@"name"]]=r;
    NSMutableSet *names=[NSMutableSet setWithArray:old.allKeys];[names addObjectsFromArray:now.allKeys];NSMutableArray *out=[NSMutableArray array];
    for(NSString *name in names){uint64_t x=[old[name][@"logicalBytes"] unsignedLongLongValue],y=[now[name][@"logicalBytes"] unsignedLongLongValue];int64_t delta=(int64_t)y-(int64_t)x;NSString *key=!old[name]?@"snapshot.change.added":!now[name]?@"snapshot.change.removed":delta>0?@"snapshot.change.grew":delta<0?@"snapshot.change.shrank":@"snapshot.change.same";
        BOOL hotspot=delta>=(INT64_C(1024)*1024*1024)||(delta>=(INT64_C(256)*1024*1024)&&(!x||(long double)delta/x>=0.5L));
        [out addObject:@{@"name":name,@"path":[b[@"scope"] stringByAppendingPathComponent:name],@"category":@"category.directory",@"bytes":@(y),@"oldBytes":@(x),@"deltaBytes":@(delta),@"status":SCL(key),@"detail":[NSString stringWithFormat:SCL(@"snapshot.compare.detail"),SCFormatBytes(@(x)),SCFormatBytes(@(y))],@"risk":SCL(@"broad.risk.none"),@"hotspot":@(hotspot),@"metadataOnly":@YES,@"preview":@NO}];}
    [out sortUsingComparator:^NSComparisonResult(NSDictionary *x,NSDictionary *y){NSComparisonResult c=[y[@"deltaBytes"] compare:x[@"deltaBytes"]];return c==NSOrderedSame?[x[@"name"] compare:y[@"name"]]:c;}];
    return @{@"comparable":@YES,@"partial":@NO,@"scope":b[@"scope"],@"deltaBytes":@((int64_t)[b[@"logicalBytes"] unsignedLongLongValue]-(int64_t)[a[@"logicalBytes"] unsignedLongLongValue]),@"rows":[out copy],@"reason":SCL(@"snapshot.compare.observed")};
}

// Fixed current-account private storage, independent of the selected scan path.
static const int VSD=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
static BOOL VSDir(int fd,uid_t owner,BOOL privateDir){struct stat s;struct statfs v;return fd>=0&&fstat(fd,&s)==0&&S_ISDIR(s.st_mode)&&s.st_uid==owner&&!(s.st_mode&(privateDir?0077:0022))&&fstatfs(fd,&v)==0&&(v.f_flags&MNT_LOCAL);}
static BOOL VSBinding(int parent,const char *leaf,int fd){struct stat s,n;return fstat(fd,&s)==0&&fstatat(parent,leaf,&n,AT_SYMLINK_NOFOLLOW)==0&&s.st_dev==n.st_dev&&s.st_ino==n.st_ino&&s.st_mode==n.st_mode&&s.st_uid==n.st_uid;}
static BOOL VSSameFS(int a,int b){struct statfs x,y;return fstatfs(a,&x)==0&&fstatfs(b,&y)==0&&!memcmp(&x.f_fsid,&y.f_fsid,sizeof x.f_fsid);}
typedef struct{int root,users,home,lib,support,data,file;} VSStore;
static void VSClose(VSStore s){int f[]={s.file,s.data,s.support,s.lib,s.home,s.users,s.root};for(NSUInteger i=0;i<7;i++)if(f[i]>=0)close(f[i]);}
static BOOL VSChain(VSStore s,NSString *home){return home&&VSDir(s.root,0,NO)&&VSDir(s.users,0,NO)&&VSBinding(s.root,"Users",s.users)&&VSDir(s.home,getuid(),NO)&&VSBinding(s.users,home.lastPathComponent.fileSystemRepresentation,s.home)&&VSDir(s.lib,getuid(),NO)&&VSBinding(s.home,"Library",s.lib)&&VSSameFS(s.home,s.lib)&&VSDir(s.support,getuid(),NO)&&VSBinding(s.lib,"Application Support",s.support)&&VSSameFS(s.lib,s.support)&&VSDir(s.data,getuid(),YES)&&VSBinding(s.support,"SysClean",s.data)&&VSSameFS(s.support,s.data);}
static const char *VSFile="SpaceSnapshots.jsonl";
static BOOL VSFileOkay(VSStore s){struct stat st;return s.file>=0&&fstat(s.file,&st)==0&&S_ISREG(st.st_mode)&&st.st_uid==getuid()&&st.st_nlink==1&&!(st.st_mode&0077)&&VSBinding(s.data,VSFile,s.file)&&VSSameFS(s.data,s.file);}
static BOOL VSOpen(BOOL writeMode,VSStore *out,NSString **error){
    VSStore s={-1,-1,-1,-1,-1,-1,-1};NSString *home=SCCurrentHome();NSNumber *internal=nil;struct stat a;
    if(!home||getuid()==0||getuid()!=geteuid()||![[NSURL fileURLWithPath:home]getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]||!internal.boolValue)goto fail;
    s.root=open("/",VSD);if(!VSDir(s.root,0,NO))goto fail;
    s.users=openat(s.root,"Users",VSD);if(!VSDir(s.users,0,NO)||!VSBinding(s.root,"Users",s.users))goto fail;
    s.home=openat(s.users,home.lastPathComponent.fileSystemRepresentation,VSD);if(!VSDir(s.home,getuid(),NO)||!VSBinding(s.users,home.lastPathComponent.fileSystemRepresentation,s.home))goto fail;
    s.lib=openat(s.home,"Library",VSD);if(!VSDir(s.lib,getuid(),NO)||!VSBinding(s.home,"Library",s.lib)||!VSSameFS(s.home,s.lib))goto fail;
    s.support=openat(s.lib,"Application Support",VSD);if(!VSDir(s.support,getuid(),NO)||!VSBinding(s.lib,"Application Support",s.support)||!VSSameFS(s.lib,s.support))goto fail;
    s.data=openat(s.support,"SysClean",VSD);
    if(s.data<0&&errno==ENOENT&&writeMode){if(mkdirat(s.support,"SysClean",0700)!=0&&errno!=EEXIST)goto fail;s.data=openat(s.support,"SysClean",VSD);}
    if(s.data<0&&!writeMode&&errno==ENOENT){VSClose(s);return NO;}
    if(!VSChain(s,home))goto fail;
    if(fstatat(s.data,VSFile,&a,AT_SYMLINK_NOFOLLOW)==0){if(!S_ISREG(a.st_mode)||a.st_uid!=getuid()||a.st_nlink!=1||(a.st_mode&0077))goto fail;s.file=openat(s.data,VSFile,(writeMode?O_RDWR|O_APPEND:O_RDONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);}
    else if(errno==ENOENT&&writeMode)s.file=openat(s.data,VSFile,O_RDWR|O_APPEND|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    else if(errno==ENOENT&&!writeMode){VSClose(s);return NO;}
    if(!VSFileOkay(s)||!VSChain(s,home)||flock(s.file,(writeMode?LOCK_EX:LOCK_SH)|LOCK_NB)!=0||!VSFileOkay(s)||!VSChain(s,home))goto fail;
    *out=s;return YES;
fail: if(error)*error=SCL(@"snapshot.storage.unavailable");VSClose(s);return NO;
}
BOOL SCSaveVolumeSnapshot(NSDictionary *snapshot,NSString **error){
    if(error)*error=nil;NSDictionary *s=SCVSSanitize(snapshot);NSData *data=s?[NSJSONSerialization dataWithJSONObject:s options:0 error:NULL]:nil;
    if(!data||data.length>SCVSRecordLimit){if(error)*error=SCL(@"snapshot.storage.invalid");return NO;}
    NSMutableData *line=[data mutableCopy];[line appendBytes:"\n" length:1];VSStore f;if(!VSOpen(YES,&f,error))return NO;
    struct stat a;char last='\n';BOOL ok=VSFileOkay(f)&&VSChain(f,SCCurrentHome())&&fstat(f.file,&a)==0&&a.st_size>=0&&(uint64_t)a.st_size+line.length<=SCVSFileLimit;
    // Never append after a damaged/interrupted trailing record. Do not truncate or overwrite prior snapshots.
    if(ok&&a.st_size>0)ok=pread(f.file,&last,1,a.st_size-1)==1&&last=='\n';
    if(ok)ok=write(f.file,line.bytes,line.length)==(ssize_t)line.length&&fsync(f.file)==0&&VSFileOkay(f)&&VSChain(f,SCCurrentHome());
    VSClose(f);if(!ok&&error)*error=SCL(@"snapshot.storage.full_or_failed");return ok;
}
NSArray<NSDictionary *> *SCLoadVolumeSnapshots(NSString **error){
    if(error)*error=nil;VSStore f;if(!VSOpen(NO,&f,error))return @[];struct stat a;
    if(fstat(f.file,&a)!=0||a.st_size<0||(uint64_t)a.st_size>SCVSFileLimit){VSClose(f);if(error)*error=SCL(@"snapshot.storage.full_or_failed");return @[];}
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)a.st_size];NSUInteger done=0;
    while(done<data.length){ssize_t n=read(f.file,(unsigned char *)data.mutableBytes+done,data.length-done);if(n<0&&errno==EINTR)continue;if(n<=0)break;done+=(NSUInteger)n;}
    BOOL ok=done==data.length&&VSFileOkay(f)&&VSChain(f,SCCurrentHome());VSClose(f);if(!ok){if(error)*error=SCL(@"snapshot.storage.unavailable");return @[];}
    NSMutableArray *items=[NSMutableArray array];const unsigned char *raw=data.bytes;NSUInteger start=0;BOOL bad=NO;
    for(NSUInteger i=0;i<data.length;i++){if(raw[i]!='\n')continue;NSUInteger len=i-start;if(len>0&&len<=SCVSRecordLimit){NSData *line=[NSData dataWithBytes:raw+start length:len];NSDictionary *s=SCVSSanitize([NSJSONSerialization JSONObjectWithData:line options:0 error:NULL]);if(s)[items addObject:s];else bad=YES;}else bad=YES;start=i+1;}
    if(start!=data.length)bad=YES;if(bad&&error)*error=SCL(@"snapshot.storage.invalid_records");return [[items reverseObjectEnumerator]allObjects];
}
