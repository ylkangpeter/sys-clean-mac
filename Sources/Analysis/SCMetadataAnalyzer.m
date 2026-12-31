#import "SCMetadataAnalyzer.h"
#import "SCCloudMetadata.h"
#import "SCLocalization.h"
#import "SCStorage.h"
#import <CommonCrypto/CommonDigest.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

static const int SCDirectoryFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
static const NSUInteger SCMetaPathLimit=16384;
static const NSUInteger SCMetaRootDepthLimit=64;
static const NSUInteger SCMetaIssueLimit=300;
static const NSUInteger SCMetaEntryLimit=1000000;
static const NSUInteger SCMetaDepthLimit=64;
static const NSUInteger SCMetaRowLimit=20000;
static const NSUInteger SCMetaCandidateLimit=50000;
// The directory index is bounded independently of the existing root row heap.
// At most 4,096 directory branches, 12,000 deep child rows, 256 rows per
// branch, and 4 million UTF-16 path units (conservative duplicated-path cost).
static const NSUInteger SCMetaTreeBranchLimit=4096;
static const NSUInteger SCMetaTreeRowLimit=12000;
static const NSUInteger SCMetaTreeChildrenLimit=256;
static const NSUInteger SCMetaTreePathBudget=4000000;
// A rank accumulator exists only on the bounded recursion stack. The root
// always retains its top 100. Retained branch ranks have their own display
// budget, independent of scan totals and the tree's child-row budget.
static const NSUInteger SCMetaSpaceRankLimit=100;
static const NSUInteger SCMetaSpaceRankRowBudget=4000;
static const NSUInteger SCMetaSpaceRankPathBudget=2000000;

typedef struct { NSUInteger entries,depth,rows,candidates; } MetaLimits;
typedef struct { uint64_t logical,allocated,files; } MetaTotals;

@interface SCMetaFrame : NSObject
@property(nonatomic,readonly) int fd;
@property(nonatomic,copy,readonly) NSString *leaf;
@property(nonatomic,readonly) struct stat identity;
- (instancetype)initWithFD:(int)fd leaf:(NSString *)leaf identity:(struct stat)s;
@end
@implementation SCMetaFrame
- (instancetype)initWithFD:(int)fd leaf:(NSString *)leaf identity:(struct stat)s {
    if ((self=[super init])) {_fd=fd;_leaf=[leaf copy];_identity=s;}
    return self;
}
- (void)dealloc { if(_fd>=0)close(_fd); }
@end

@interface SCMetaScope : NSObject
@property(nonatomic,copy) NSString *path;
@property(nonatomic,strong) SCFileIdentity *identity;
@property(nonatomic,strong) NSData *fsid;
@property(nonatomic,strong) NSHashTable<NSDictionary *> *issued;
@property(nonatomic,strong) NSMapTable<NSDictionary *,SCFileIdentity *> *baseline;
@property(nonatomic,copy) NSString *home;
@property(nonatomic,copy) NSArray<NSString *> *protections;
@property(nonatomic) SCMetadataMode mode;
@property(nonatomic) BOOL verifiedReadConsent;
@property(nonatomic) BOOL complete;
@property(nonatomic) BOOL synthetic;
@end
@implementation SCMetaScope
@end

@interface SCMetaSpaceDetail : NSObject
@property(nonatomic,strong) NSMutableDictionary<NSString *,NSNumber *> *bytes;
@property(nonatomic,strong) NSMutableDictionary<NSString *,NSNumber *> *counts;
@property(nonatomic,strong) NSMutableArray<NSDictionary *> *largest;
@end
@implementation SCMetaSpaceDetail
- (instancetype)init {
    if((self=[super init])){
        _bytes=[NSMutableDictionary dictionary];
        _counts=[NSMutableDictionary dictionary];
        _largest=[NSMutableArray array];
    }
    return self;
}
@end

@interface SCMetaTreeBranch : NSObject
@property(nonatomic,strong) NSMutableArray<NSDictionary *> *heap;
@property(nonatomic) MetaTotals totals;
@property(nonatomic,copy) NSDictionary *spaceDetail;
@property(nonatomic) NSUInteger omitted;
@property(nonatomic) NSUInteger visited;
@property(nonatomic) NSUInteger skipped;
@property(nonatomic) BOOL partial;
@end
@implementation SCMetaTreeBranch
@end

@interface SCMetaState : NSObject
@property(nonatomic,strong) SCCancellationToken *token;
@property(nonatomic,copy) SCIssueSink issue;
@property(nonatomic) MetaLimits limits;
@property(nonatomic) SCMetadataMode mode;
@property(nonatomic) uint64_t minimumBytes;
@property(nonatomic,strong) SCMetaScope *scope;
@property(nonatomic) dev_t rootDevice;
@property(nonatomic) fsid_t rootFSID;
@property(nonatomic,strong) NSMutableSet<NSData *> *seenDirectories;
@property(nonatomic,strong) NSMutableSet<NSData *> *seenFiles;
@property(nonatomic,strong) NSMutableArray<NSDictionary *> *heap;
@property(nonatomic,strong) NSMutableDictionary<NSArray *,NSMutableArray<NSDictionary *> *> *groups;
@property(nonatomic) NSUInteger candidates;
@property(nonatomic) NSUInteger visited;
@property(nonatomic) NSUInteger skipped;
@property(nonatomic) NSUInteger issues;
@property(nonatomic) NSUInteger partialIssues;
@property(nonatomic) NSUInteger omitted;
@property(nonatomic) BOOL partial;
@property(nonatomic) BOOL stopped;
@property(nonatomic) BOOL unsafe;
@property(nonatomic) BOOL overflow;
@property(nonatomic) BOOL candidatesLimited;
@property(nonatomic) uint64_t readBytes;
@property(nonatomic) BOOL recursive;
@property(nonatomic,strong) NSMutableDictionary<NSString *,NSNumber *> *categoryLogicalBytes;
@property(nonatomic,strong) NSMutableDictionary<NSArray<NSString *> *,SCMetaTreeBranch *> *treeBranches;
@property(nonatomic) NSUInteger treeRowCount;
@property(nonatomic) NSUInteger treePathUnits;
@property(nonatomic) NSUInteger treeOmittedBranches;
@property(nonatomic) NSUInteger treeOmittedRows;
@property(nonatomic) NSUInteger spaceRankRows;
@property(nonatomic) NSUInteger spaceRankPathUnits;
@end
@implementation SCMetaState
@end

#include "SCMetadataAnalyzer+FileAccessAndVerification.inc"

static void SCReport(SCMetaState *s,NSString *key,NSString *path,int err,BOOL incomplete) {
    if(incomplete){s.partial=YES;s.partialIssues++;}
    s.skipped++;
    s.issues++;
    if(s.issues>SCMetaIssueLimit||!s.issue)return;
    NSString *m=SCL(key);
    NSString *display=path.length?[NSString stringWithFormat:@"%@: %@",m,path]:m;
    if(err)display=[NSString stringWithFormat:@"%@ (%@)",display,SCPOSIXErrorDescription(err)];
    s.issue(incomplete?SCIncompleteIssue(display):display);
}
static void SCUnsafe(SCMetaState *s,NSString *path) {
    if(!s.unsafe)SCReport(s,@"broad.issue.changed_scope",path,0,YES);
    s.stopped=YES;s.unsafe=YES;
}
static uint64_t SCAdd(SCMetaState *s,uint64_t a,uint64_t b) {
    if(UINT64_MAX-a>=b)return a+b;
    if(!s.overflow){SCReport(s,@"broad.issue.overflow",s.scope.path,0,YES);s.overflow=YES;}
    s.stopped=YES;return UINT64_MAX;
}
static void SCAddTotals(SCMetaState *s,MetaTotals *sum,MetaTotals add) {
    sum->logical=SCAdd(s,sum->logical,add.logical);
    sum->allocated=SCAdd(s,sum->allocated,add.allocated);
    sum->files=SCAdd(s,sum->files,add.files);
}

static NSComparisonResult SCRowSizeCompare(NSDictionary *a,NSDictionary *b) {
    NSComparisonResult c=[a[@"bytes"] compare:b[@"bytes"]];
    if(c!=NSOrderedSame)return c;
    return [b[@"path"] compare:a[@"path"]];
}
static void SCSwap(NSMutableArray *a,NSUInteger x,NSUInteger y) {
    id v=a[x];a[x]=a[y];a[y]=v;
}
// Bounded min-heap retains largest rows, instead of truncating arbitrarily
// at whichever directory happened to enumerate first.
static void SCIPushLargest(SCMetaState *s,NSDictionary *row) {
    NSMutableArray *heap=s.heap;
    if(heap.count<s.limits.rows) {
        NSUInteger i=heap.count;[heap addObject:row];
        while(i){NSUInteger p=(i-1)/2;if(SCRowSizeCompare(heap[i],heap[p])!=NSOrderedAscending)break;SCSwap(heap,p,i);i=p;}
        return;
    }
    s.omitted++;
    s.partial=YES;
    if(!heap.count||SCRowSizeCompare(row,heap[0])!=NSOrderedDescending)return;
    heap[0]=row;NSUInteger i=0;
    for(;;){NSUInteger a=i*2+1;if(a>=heap.count)break;NSUInteger b=a+1;
        if(b<heap.count&&SCRowSizeCompare(heap[b],heap[a])==NSOrderedAscending)a=b;
        if(SCRowSizeCompare(heap[a],heap[i])!=NSOrderedAscending)break;
        SCSwap(heap,a,i);i=a;}
}

// Use the same deterministic size/lexical-path ordering as the main heap,
// but keep reporting records separate from rows that can authorize reveal or
// Trash. No identity, metadataScope, or preview flag is emitted here.
static void SCDetailPush(SCMetaSpaceDetail *detail,NSDictionary *row){
    NSMutableArray *heap=detail.largest;
    if(heap.count<SCMetaSpaceRankLimit){
        NSUInteger i=heap.count;[heap addObject:row];
        while(i){NSUInteger p=(i-1)/2;if(SCRowSizeCompare(heap[i],heap[p])!=NSOrderedAscending)break;SCSwap(heap,p,i);i=p;}
        return;
    }
    if(SCRowSizeCompare(row,heap[0])!=NSOrderedDescending)return;
    heap[0]=row;NSUInteger i=0;
    for(;;){NSUInteger a=i*2+1;if(a>=heap.count)break;NSUInteger b=a+1;
        if(b<heap.count&&SCRowSizeCompare(heap[b],heap[a])==NSOrderedAscending)a=b;
        if(SCRowSizeCompare(heap[a],heap[i])!=NSOrderedAscending)break;
        SCSwap(heap,a,i);i=a;}
}
static void SCDetailFile(SCMetaState *state,SCMetaSpaceDetail *detail,NSString *category,
    NSString *path,MetaTotals item){
    if(!detail)return;
    detail.bytes[category]=@(SCAdd(state,[detail.bytes[category] unsignedLongLongValue],item.logical));
    detail.counts[category]=@(SCAdd(state,[detail.counts[category] unsignedLongLongValue],1));
    // Avoid building a reporting dictionary for files outside the bounded rank.
    NSDictionary *smallest=detail.largest.firstObject;
    if(detail.largest.count>=SCMetaSpaceRankLimit){
        uint64_t size=[smallest[@"bytes"] unsignedLongLongValue];
        if(item.logical<size||(item.logical==size&&[path compare:smallest[@"path"]]!=NSOrderedAscending))return;
    }
    SCDetailPush(detail,@{@"path":path,@"bytes":@(item.logical),@"allocated":@(item.allocated),@"type":category});
}
static void SCDetailMerge(SCMetaState *state,SCMetaSpaceDetail *parent,SCMetaSpaceDetail *child){
    if(!parent||!child)return;
    for(NSString *key in child.counts){
        parent.bytes[key]=@(SCAdd(state,[parent.bytes[key] unsignedLongLongValue],[child.bytes[key] unsignedLongLongValue]));
        parent.counts[key]=@(SCAdd(state,[parent.counts[key] unsignedLongLongValue],[child.counts[key] unsignedLongLongValue]));
    }
    // A child's top N is sufficient to compute the exact top N of all
    // observed files at the parent, even if that child has no display branch.
    for(NSDictionary *row in child.largest)SCDetailPush(parent,row);
}
static NSDictionary *SCDetailPublish(SCMetaState *state,SCMetaSpaceDetail *detail,BOOL root){
    if(!detail)return @{};
    NSArray *ordered=[detail.largest sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return -SCRowSizeCompare(a,b);}];
    NSMutableArray *retained=[NSMutableArray array];
    for(NSDictionary *row in ordered){
        NSUInteger cost=64+2*[row[@"path"] length];
        if(!root&&(state.spaceRankRows>=SCMetaSpaceRankRowBudget||cost>SCMetaSpaceRankPathBudget-state.spaceRankPathUnits))break;
        if(!root){state.spaceRankRows++;state.spaceRankPathUnits+=cost;}
        [retained addObject:row];
    }
    return @{@"categoryLogicalBytes":[detail.bytes copy],@"categoryFileCounts":[detail.counts copy],
        @"largestFiles":[retained copy],@"rankAvailable":@(ordered.count),@"rankLimit":@(SCMetaSpaceRankLimit)};
}

static NSUInteger SCTreePathCost(NSString *path){
    // Estimate duplicate components, joined path, and dictionary keys. Bound
    // the total independently of row count and individual path-length limits.
    return MIN(SCMetaTreePathBudget,64+4*path.length);
}
static SCMetaTreeBranch *SCTreeBegin(SCMetaState *s,NSArray<NSString *> *parts,NSString *path){
    if(s.mode!=SCMetadataModeSpace)return nil;
    NSUInteger cost=SCTreePathCost(path);
    if(parts.count&&(!s.treeBranches[[parts subarrayWithRange:NSMakeRange(0,parts.count-1)]]||
       s.treeBranches.count>=MIN(SCMetaTreeBranchLimit,MAX((NSUInteger)1,s.limits.rows))||
       cost>SCMetaTreePathBudget-s.treePathUnits)){
        s.treeOmittedBranches++;return nil;
    }
    SCMetaTreeBranch *branch=[SCMetaTreeBranch new];branch.heap=[NSMutableArray array];
    s.treeBranches[[parts copy]]=branch;s.treePathUnits+=cost;
    return branch;
}
static void SCTreePush(SCMetaState *s,SCMetaTreeBranch *branch,NSDictionary *row){
    if(!branch)return;
    NSMutableArray *heap=branch.heap;NSUInteger cost=SCTreePathCost(row[@"path"]);
    NSUInteger countLimit=MIN(SCMetaTreeRowLimit,MAX((NSUInteger)1,s.limits.rows));
    NSUInteger branchLimit=MIN(SCMetaTreeChildrenLimit,MAX((NSUInteger)1,s.limits.rows));
    if(heap.count<branchLimit&&s.treeRowCount<countLimit&&cost<=SCMetaTreePathBudget-s.treePathUnits){
        s.treeRowCount++;s.treePathUnits+=cost;
        NSUInteger i=heap.count;[heap addObject:row];
        while(i){NSUInteger p=(i-1)/2;if(SCRowSizeCompare(heap[i],heap[p])!=NSOrderedAscending)break;SCSwap(heap,p,i);i=p;}
        return;
    }
    branch.omitted++;s.treeOmittedRows++;
    if(!heap.count||SCRowSizeCompare(row,heap[0])!=NSOrderedDescending)return;
    NSUInteger old=SCTreePathCost(heap[0][@"path"]);
    if(cost>SCMetaTreePathBudget-(s.treePathUnits-old))return;
    s.treePathUnits=s.treePathUnits-old+cost;
    heap[0]=row;NSUInteger i=0;
    for(;;){NSUInteger a=i*2+1;if(a>=heap.count)break;NSUInteger b=a+1;
        if(b<heap.count&&SCRowSizeCompare(heap[b],heap[a])==NSOrderedAscending)a=b;
        if(SCRowSizeCompare(heap[a],heap[i])!=NSOrderedAscending)break;
        SCSwap(heap,a,i);i=a;}
}
static void SCTreeRegisterRows(SCMetaScope *permit,NSArray<NSDictionary *> *rows){
    @synchronized(permit){
        for(NSDictionary *row in rows){[permit.issued addObject:row];
            SCFileIdentity *snapshot=SCMetaIdentityCopy(row[@"identity"]);
            if(snapshot)[permit.baseline setObject:snapshot forKey:row];
        }
    }
}
// Keep reachable branches only. A branch whose parent row fell below a top-N
// display cap is not offered via a hidden path. No second scan is involved.
static NSDictionary *SCTreePublish(SCMetaState *s,NSArray<NSDictionary *> *rootRows){
    if(s.mode!=SCMetadataModeSpace||s.unsafe||!s.scope)return @{};
    NSMutableDictionary *published=[NSMutableDictionary dictionary];NSMutableArray *queue=[rootRows mutableCopy];
    NSUInteger cursor=0;
    while(cursor<queue.count) @autoreleasepool {
        NSDictionary *row=queue[cursor++];
        if(![row[@"category"] isEqual:SCCategoryDirectory])continue;
        NSArray *parts=row[@"relativeComponents"];SCMetaTreeBranch *branch=s.treeBranches[parts];
        if(!branch||published[parts])continue;
        NSArray *children=[branch.heap sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return -SCRowSizeCompare(a,b);}];
        published[parts]=@{@"rows":[children copy],@"path":SCJoin(s.scope.path,parts),
            @"relativeComponents":parts,@"logicalBytes":@(branch.totals.logical),
            @"allocatedBytes":@(branch.totals.allocated),@"fileCount":@(branch.totals.files),
            @"partial":@(branch.partial),@"omitted":@(branch.omitted),@"visited":@(branch.visited),@"skipped":@(branch.skipped),
            @"spaceDetail":branch.spaceDetail?:@{}};
        SCTreeRegisterRows(s.scope,children);[queue addObjectsFromArray:children];
    }
    NSUInteger built=s.treeBranches.count?s.treeBranches.count-1:0;
    if(built>published.count)s.treeOmittedBranches+=built-published.count;
    return [published copy];
}

static NSDictionary *SCMetaRow(SCMetaState *s,SCFileIdentity *i,NSArray<NSString *> *parts,
    MetaTotals totals,BOOL directory,BOOL branchPartial) {
    NSString *path=SCJoin(s.scope.path,parts);
    NSString *category=directory?SCCategoryDirectory:@"category.metadata_file";
    NSString *status=SCL(branchPartial?@"broad.status.partial":@"broad.status.read_only");
    NSString *detail=directory?SCL(@"broad.detail.aggregate"):SCL(@"broad.detail.file");
    if(branchPartial)detail=[detail stringByAppendingFormat:@" %@",SCL(@"broad.detail.partial")];
    NSMutableDictionary *row=[@{@"name":parts.lastObject?:s.scope.path,@"path":path,
        @"category":category,@"status":status,@"detail":detail,
        @"risk":SCL(@"broad.risk.none"),@"bytes":@(totals.logical),@"allocated":@(totals.allocated),
        @"preview":@NO,@"metadataOnly":@YES,@"identity":i,@"metadataScope":s.scope,
        @"relativeComponents":[parts copy],@"fileCount":@(totals.files)} mutableCopy];
    NSDate *date=SCDateFromFileTimestamp(i.modificationTime);
    if(date)row[@"modified"]=date;
    if(!directory&&s.mode==SCMetadataModeLargeFiles&&SCOrdinaryPath(path,s.scope.home,i,s.scope.protections)){
        row[@"id"]=NSUUID.UUID.UUIDString;row[@"preview"]=@YES;
        row[@"status"]=SCL(@"parity.data.preview");row[@"detail"]=SCL(@"parity.data.preview.detail");
        row[@"risk"]=SCL(@"parity.trash.review.required");
    }
    return [row copy];
}
static void SCMetadataFileCandidate(SCMetaState *s,SCFileIdentity *identity,NSArray *parts,MetaTotals totals) {
    if(s.mode==SCMetadataModeLargeFiles&&totals.logical>=s.minimumBytes) {
        SCIPushLargest(s,SCMetaRow(s,identity,parts,totals,NO,NO));
    } else if((s.mode==SCMetadataModeSuspectedDuplicates||s.mode==SCMetadataModeVerifiedDuplicates)&&totals.logical>=s.minimumBytes) {
        if(s.mode==SCMetadataModeVerifiedDuplicates&&
            !SCOrdinaryPath(SCJoin(s.scope.path,parts),s.scope.home,identity,s.scope.protections))return;
        if(s.candidates>=s.limits.candidates){
            s.omitted++;s.partial=YES;
            if(!s.candidatesLimited){s.candidatesLimited=YES;SCReport(s,@"broad.issue.candidate_limit",s.scope.path,0,YES);}
            return;
        }
        s.candidates++;
        // A matching filename and size are suggestive, never proof of equal
        // content. Hard-link aliases were eliminated before reaching here.
        NSArray *key=@[s.mode==SCMetadataModeSuspectedDuplicates?parts.lastObject:@"",@(totals.logical)];
        NSMutableArray *g=s.groups[key];
        if(!g){g=[NSMutableArray array];s.groups[key]=g;}
        [g addObject:SCMetaRow(s,identity,parts,totals,NO,NO)];
    }
}


static NSString *SCMetadataCoarseCategory(NSArray<NSString *> *components) {
    for(NSString *part in components)if([part.lowercaseString.pathExtension isEqual:@"app"])return @"apps";
    NSString *ext=[components.lastObject lowercaseString].pathExtension;
    if([@[@"jpg",@"jpeg",@"png",@"heic",@"heif",@"gif",@"bmp",@"tiff",@"webp",@"raw",@"dng",@"svg",@"ico"] containsObject:ext])return @"images";
    if([@[@"mov",@"mp4",@"m4v",@"mkv",@"avi",@"webm",@"wmv",@"mpeg",@"mpg"] containsObject:ext])return @"video";
    if([@[@"mp3",@"m4a",@"aac",@"wav",@"flac",@"aiff",@"ogg",@"opus"] containsObject:ext])return @"audio";
    if([@[@"pdf",@"doc",@"docx",@"xls",@"xlsx",@"ppt",@"pptx",@"txt",@"rtf",@"md",@"csv",@"odt",@"ods",@"pages",@"numbers",@"key"] containsObject:ext])return @"documents";
    if([@[@"zip",@"7z",@"rar",@"tar",@"gz",@"bz2",@"xz",@"tgz",@"dmg",@"iso",@"pkg"] containsObject:ext])return @"archive";
    if([@[@"app",@"exe",@"apk",@"ipa",@"msi"] containsObject:ext])return @"apps";
    return @"other";
}

static MetaTotals SCWalk(SCMetaState *s,NSMutableArray<SCMetaFrame *> *chain,
    NSArray<NSString *> *parts,NSUInteger depth,SCMetaSpaceDetail *detail) {
    MetaTotals total={0,0,0};
    if(s.stopped||s.token.isCancelled)return total;
    NSString *directory=SCJoin(s.scope.path,parts);
    NSUInteger beforeBranchIssues=s.partialIssues,beforeVisited=s.visited,beforeSkipped=s.skipped;
    SCMetaTreeBranch *branch=SCTreeBegin(s,parts,directory);
    if(!SCChainStable(chain)){SCUnsafe(s,directory);branch.partial=YES;return total;}
    SCMetaFrame *parent=chain.lastObject;
    int streamFD=openat(parent.fd,".",SCDirectoryFlags);
    if(streamFD<0){SCReport(s,@"broad.issue.enumerate",directory,errno,YES);branch.partial=YES;return total;}
    struct stat streamStat;
    if(fstat(streamFD,&streamStat)!=0||!SCStatObjectSame(streamStat,parent.identity)){
        close(streamFD);SCUnsafe(s,directory);branch.partial=YES;return total;
    }
    DIR *stream=fdopendir(streamFD);
    if(!stream){int e=errno;close(streamFD);SCReport(s,@"broad.issue.enumerate",directory,e,YES);branch.partial=YES;return total;}
    while(!s.stopped&&!s.token.isCancelled) @autoreleasepool {
        if(!SCChainStable(chain)){SCUnsafe(s,directory);break;}
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){int e=errno;if(e)SCReport(s,@"broad.issue.enumerate",directory,e,YES);break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        if(s.visited>=s.limits.entries){
            SCReport(s,@"broad.issue.entry_limit",s.scope.path,0,YES);s.stopped=YES;break;
        }
        ++s.visited;
        NSString *name=[[NSString alloc]initWithBytes:entry->d_name length:entry->d_namlen encoding:NSUTF8StringEncoding];
        if(!SCSafeComponent(name)){SCReport(s,@"broad.issue.invalid_name",directory,0,YES);continue;}
        NSArray *childParts=[parts arrayByAddingObject:name];
        NSString *path=SCJoin(s.scope.path,childParts);
        if(path.length>SCMetaPathLimit){SCReport(s,@"broad.issue.path_limit",directory,0,YES);continue;}
        if(s.token.isCancelled)break;
        struct stat st;
        // This is the only observation of a regular file. Never open/read it.
        if(fstatat(parent.fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0){
            SCReport(s,@"broad.issue.metadata",path,errno,YES);continue;
        }
        if(!SCChainStable(chain)){SCUnsafe(s,directory);break;}
        if(S_ISLNK(st.st_mode)){SCReport(s,@"broad.issue.symlink",path,0,YES);continue;}
        if(st.st_dev!=s.rootDevice){SCReport(s,@"broad.issue.mount",path,0,YES);continue;}
        if(!S_ISREG(st.st_mode)&&!S_ISDIR(st.st_mode)){
            SCReport(s,@"broad.issue.special",path,0,YES);continue;
        }
        SCFileIdentity *identity=SCMetaIdentity(st);
        if(!identity){SCReport(s,@"broad.issue.metadata",path,0,YES);continue;}
        NSData *key=SCFileKey(st.st_dev,st.st_ino);
        MetaTotals item={0,0,0};
        NSUInteger beforeIssues=s.partialIssues;
        BOOL isDirectory=S_ISDIR(st.st_mode);
        if(isDirectory){
            if(!s.recursive)continue;
            if([s.seenDirectories containsObject:key]){SCReport(s,@"broad.issue.alias",path,0,NO);continue;}
            if(depth>=s.limits.depth){SCReport(s,@"broad.issue.depth_limit",path,0,YES);continue;}
            if(s.token.isCancelled)break;
            int child=openat(parent.fd,entry->d_name,SCDirectoryFlags);
            if(child<0){SCReport(s,@"broad.issue.directory",path,errno,YES);continue;}
            struct stat now;fsid_t actual;
            if(fstat(child,&now)!=0||!S_ISDIR(now.st_mode)||!SCStatObjectSame(st,now)){
                close(child);SCReport(s,@"broad.issue.changed",path,0,YES);continue;
            }
            if(now.st_dev!=s.rootDevice||!SCVolume(child,&actual)||!SCFSIDEqual(actual,s.rootFSID)){
                close(child);SCReport(s,@"broad.issue.mount",path,0,YES);continue;
            }
            SCMetaFrame *f=[[SCMetaFrame alloc]initWithFD:child leaf:name identity:now];
            [chain addObject:f];
            if(!SCChainStable(chain)){[chain removeLastObject];SCUnsafe(s,path);break;}
            [s.seenDirectories addObject:key];
            SCMetaSpaceDetail *childDetail=detail?[SCMetaSpaceDetail new]:nil;
            item=SCWalk(s,chain,childParts,depth+1,childDetail);
            BOOL stillBound=SCChainStable(chain);
            [chain removeLastObject];
            if(!stillBound){SCUnsafe(s,path);break;}
            if(s.unsafe)break;
            SCDetailMerge(s,detail,childDetail);
        }else{
            if([s.seenFiles containsObject:key]){SCReport(s,@"broad.issue.alias",path,0,NO);continue;}
            [s.seenFiles addObject:key];
            item=(MetaTotals){identity.logicalBytes,identity.allocatedBytes.unsignedLongLongValue,1};
            NSString *category=SCMetadataCoarseCategory(childParts);
            s.categoryLogicalBytes[category]=@(SCAdd(s,[s.categoryLogicalBytes[category] unsignedLongLongValue],item.logical));
            SCMetadataFileCandidate(s,identity,childParts,item);
            SCDetailFile(s,detail,category,path,item);
        }
        SCAddTotals(s,&total,item);
        // Space view partitions total by each immediate child subtree and
        // direct regular file. Hard links counted once across all partitions.
        if(s.mode==SCMetadataModeSpace&&(depth==0||branch)){
            NSDictionary *row=SCMetaRow(s,identity,childParts,item,isDirectory,
                beforeIssues!=s.partialIssues||s.stopped||s.token.isCancelled);
            if(depth==0)SCIPushLargest(s,row);
            else SCTreePush(s,branch,row);
        }
    }
    int closeResult=closedir(stream);if(closeResult!=0)SCReport(s,@"broad.issue.enumerate",directory,errno,YES);
    if(!SCChainStable(chain))SCUnsafe(s,directory);
    if(branch){
        branch.totals=total;branch.visited=s.visited-beforeVisited;branch.skipped=s.skipped-beforeSkipped;
        branch.partial=beforeBranchIssues!=s.partialIssues||s.unsafe||s.stopped||s.token.isCancelled;
        // Root is published independently after final identity checks.
        if(depth>0&&!s.unsafe)branch.spaceDetail=SCDetailPublish(s,detail,NO);
    }
    return total;
}


static NSArray<NSDictionary *> *SCComposeVerified(SCMetaState *s) {
    if(!s.scope.verifiedReadConsent||s.token.cancelled||s.unsafe)return @[];
    if(!s.scope.home||!s.scope.protections){SCReport(s,@"parity.duplicates.unverified",s.scope.path,0,YES);return @[];}
    NSMutableArray *rows=[NSMutableArray array];uint64_t budget=SCMetaReadLimit;NSUInteger groupNumber=0;
    NSArray *groups=[[s.groups allKeys] sortedArrayUsingComparator:^NSComparisonResult(NSArray *a,NSArray *b){return [b[1] compare:a[1]];}];
    for(NSArray *key in groups) {
        if(s.token.cancelled)break;
        NSArray *candidates=s.groups[key];if(candidates.count<2)continue;
        NSMutableDictionary<NSData *,NSMutableArray *> *digests=[NSMutableDictionary dictionary];
        for(NSDictionary *r in candidates) @autoreleasepool {
            if(s.token.cancelled)break;
            NSData *hash=SCMetaDigest(r,s.scope.protections,s.token,&budget,NO);
            if(!hash){SCReport(s,@"parity.duplicates.unverified",r[@"path"],0,YES);continue;}
            NSMutableArray *matches=digests[hash];if(!matches){matches=[NSMutableArray array];digests[hash]=matches;}
            [matches addObject:r];
        }
        for(NSArray *sameHash in digests.allValues) {
            if(s.token.cancelled)break;
            if(sameHash.count<2)continue;
            NSDictionary *first=sameHash.firstObject;NSMutableArray *exact=[NSMutableArray arrayWithObject:first];
            for(NSUInteger i=1;i<sameHash.count;i++){
                NSDictionary *other=sameHash[i];
                if(SCMetaContentEqual(first,other,s.scope.protections,s.token,&budget,NO))[exact addObject:other];
                else SCReport(s,@"parity.duplicates.unverified",other[@"path"],0,YES);
            }
            if(exact.count<2||s.token.cancelled)continue;
            if(exact.count>s.limits.rows-rows.count){s.omitted+=exact.count;s.partial=YES;continue;}
            ++groupNumber;
            for(NSDictionary *r in exact){
                NSMutableDictionary *copy=[r mutableCopy];copy[@"id"]=NSUUID.UUID.UUIDString;
                copy[@"category"]=SCCategoryDuplicate;copy[@"groupNumber"]=@(groupNumber);
                copy[@"duplicateVerified"]=@YES;copy[@"preview"]=@YES;
                copy[@"status"]=SCL(@"parity.duplicates.verified");
                copy[@"detail"]=SCL(@"parity.duplicates.verified.detail");
                copy[@"risk"]=SCL(@"parity.trash.review.required");
                [rows addObject:[copy copy]];
            }
        }
        if(!budget){SCReport(s,@"parity.duplicates.budget",s.scope.path,0,YES);break;}
    }
    s.readBytes=SCMetaReadLimit-budget;
    return [rows copy];
}

static NSArray<NSDictionary *> *SCComposeRows(SCMetaState *s) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    if(s.mode==SCMetadataModeVerifiedDuplicates)return SCComposeVerified(s);
    if(s.mode!=SCMetadataModeSuspectedDuplicates) {
        [rows addObjectsFromArray:[s.heap sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return -SCRowSizeCompare(a,b);}]];
        return [rows copy];
    }
    NSArray *keys=[[s.groups allKeys] sortedArrayUsingComparator:^NSComparisonResult(NSArray *a,NSArray *b){
        NSComparisonResult c=[b[1] compare:a[1]];return c==NSOrderedSame?[a[0] compare:b[0]]:c;
    }];
    NSUInteger groupNumber=0;
    for(NSArray *key in keys) {
        NSArray *group=s.groups[key];if(group.count<2)continue;
        if(group.count>s.limits.rows-rows.count){s.omitted+=group.count;s.partial=YES;continue;}
        groupNumber++;
        for(NSDictionary *r in [group sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){return [a[@"path"] compare:b[@"path"]];}]){
            NSMutableDictionary *copy=[r mutableCopy];
            copy[@"category"]=SCCategoryDuplicate;copy[@"groupNumber"]=@(groupNumber);
            copy[@"status"]=SCL(@"broad.status.suspected");
            copy[@"detail"]=SCL(@"broad.detail.suspected");
            [rows addObject:[copy copy]];
        }
    }
    return [rows copy];
}

static NSDictionary *SCMetadataRun(NSURL *rootURL,SCMetadataMode mode,SCCancellationToken *token,
    NSUInteger minimumMiB,SCIssueSink issue,MetaLimits limits,BOOL consent,NSString *testHome,BOOL recursive) {
    SCMetaState *s=[SCMetaState new];s.token=token;s.issue=issue;s.mode=mode;s.limits=limits;
    s.seenFiles=[NSMutableSet set];s.seenDirectories=[NSMutableSet set];
    s.heap=[NSMutableArray array];s.groups=[NSMutableDictionary dictionary];s.recursive=recursive;
    s.categoryLogicalBytes=[NSMutableDictionary dictionary];s.treeBranches=[NSMutableDictionary dictionary];
    MetaTotals totals={0,0,0};NSArray *rows=@[];
    SCMetaSpaceDetail *rootDetail=mode==SCMetadataModeSpace?[SCMetaSpaceDetail new]:nil;
    NSString *selected=[rootURL isKindOfClass:NSURL.class]&&rootURL.isFileURL?rootURL.path:nil;
    NSArray *parts=SCPathParts(selected);
    NSString *scope=parts?SCJoin(@"/",parts):@"";
    BOOL validToken=[token isMemberOfClass:SCCancellationToken.class];
    if(!validToken||!parts||
        (mode!=SCMetadataModeSpace&&mode!=SCMetadataModeLargeFiles&&mode!=SCMetadataModeSuspectedDuplicates&&mode!=SCMetadataModeVerifiedDuplicates)||
        (mode==SCMetadataModeVerifiedDuplicates&&!consent)||
        (mode!=SCMetadataModeSpace&&minimumMiB>UINT64_MAX/(1024*1024))){
        SCReport(s,@"broad.issue.invalid_request",scope,0,YES);
    }else if(getuid()!=geteuid()||geteuid()==0){
        SCReport(s,@"broad.issue.privilege",scope,0,YES);
    }else if(token.cancelled){s.partial=YES;}
    else{
        s.minimumBytes=(uint64_t)minimumMiB*1024*1024;
        fsid_t fsid;NSInteger rootError=0;
        NSMutableArray<SCMetaFrame *> *chain=SCOpenRoot(scope,&fsid,&rootError);
        if(!chain){SCReport(s,@"broad.issue.root",scope,(int)rootError,YES);}
        else{
            SCMetaFrame *root=chain.lastObject;
            SCFileIdentity *identity=SCMetaIdentity(root.identity);
            if(!identity){SCReport(s,@"broad.issue.root",scope,0,YES);}
            else{
                SCMetaScope *permit=[SCMetaScope new];permit.path=scope;permit.identity=identity;
                permit.fsid=[NSData dataWithBytes:&fsid length:sizeof(fsid)];
                permit.issued=[NSHashTable hashTableWithOptions:NSPointerFunctionsWeakMemory|NSPointerFunctionsObjectPointerPersonality];
                permit.baseline=[NSMapTable mapTableWithKeyOptions:NSPointerFunctionsWeakMemory|NSPointerFunctionsObjectPointerPersonality valueOptions:NSPointerFunctionsStrongMemory];
                permit.mode=mode;permit.verifiedReadConsent=mode==SCMetadataModeVerifiedDuplicates&&consent;

#ifdef SC_METADATA_TESTING
                permit.synthetic=YES;permit.home=testHome;permit.protections=@[];
#else
                permit.home=SCCurrentHome();permit.protections=[SCLoadProtections() copy];(void)testHome;
#endif
                s.scope=permit;s.rootDevice=root.identity.st_dev;s.rootFSID=fsid;
                [s.seenDirectories addObject:SCFileKey(root.identity.st_dev,root.identity.st_ino)];
                totals=SCWalk(s,chain,@[],0,rootDetail);
                if(s.unsafe){totals=(MetaTotals){0,0,0};}
                else{
                    rows=SCComposeRows(s);
                    if(!SCChainStable(chain)){SCUnsafe(s,scope);rows=@[];totals=(MetaTotals){0,0,0};}
                    SCTreeRegisterRows(permit,rows);
                }
            }
        }
    }
    BOOL cancelled=validToken&&token.isCancelled;
    if(cancelled)s.partial=YES;
    s.scope.complete=!s.partial&&!cancelled&&!s.unsafe;
    if(s.omitted&&issue)issue(SCIncompleteIssue([NSString stringWithFormat:SCL(@"broad.issue.omitted_format"),(unsigned long)s.omitted]));
    if(s.issues>SCMetaIssueLimit&&issue){NSString *note=[NSString stringWithFormat:SCL(@"broad.issue.hidden_format"),(unsigned long)(s.issues-SCMetaIssueLimit)];issue(s.partial?SCIncompleteIssue(note):note);}
    NSMutableDictionary *report=[@{@"rows":rows,@"mode":@(mode),@"contentReadBytes":@(s.readBytes),@"categoryLogicalBytes":s.unsafe?@{}:[s.categoryLogicalBytes copy],@"logicalBytes":@(totals.logical),@"allocatedBytes":@(totals.allocated),
        @"uniqueFiles":@(totals.files),@"visited":@(s.visited),@"skipped":@(s.skipped),
        @"partial":@(s.partial),@"cancelled":@(cancelled),@"omitted":@(s.omitted),@"scope":scope} mutableCopy];
    if(s.scope&&!s.unsafe){
        report[@"rootIdentity"]=s.scope.identity;report[@"rootFilesystemID"]=s.scope.fsid;
        if(mode==SCMetadataModeSpace){
            report[@"spaceTree"]=SCTreePublish(s,rows);
            report[@"spaceDetail"]=SCDetailPublish(s,rootDetail,YES);
            report[@"treeOmittedRows"]=@(s.treeOmittedRows);
            report[@"treeOmittedBranches"]=@(s.treeOmittedBranches);
        }
    }
    return [report copy];
}

NSDictionary *SCMetadataSpaceBranch(NSDictionary *report,NSArray<NSString *> *relativeComponents){
    if(![report isKindOfClass:NSDictionary.class]||![report[@"mode"] isEqual:@(SCMetadataModeSpace)]||
       ![report[@"rootIdentity"] isMemberOfClass:SCFileIdentity.class]||
       ![report[@"spaceTree"] isKindOfClass:NSDictionary.class]||
       ![relativeComponents isKindOfClass:NSArray.class]||relativeComponents.count>SCMetaDepthLimit)return nil;
    for(id part in relativeComponents)if(!SCSafeComponent(part))return nil;
    if(relativeComponents.count)return report[@"spaceTree"][relativeComponents];
    if(![report[@"rows"] isKindOfClass:NSArray.class])return nil;
    return @{@"rows":report[@"rows"],@"path":report[@"scope"]?:@"",@"relativeComponents":@[],
        @"logicalBytes":report[@"logicalBytes"]?:@0,@"allocatedBytes":report[@"allocatedBytes"]?:@0,
        @"fileCount":report[@"uniqueFiles"]?:@0,@"partial":report[@"partial"]?:@YES,@"omitted":report[@"omitted"]?:@0,@"visited":report[@"visited"]?:@0,@"skipped":report[@"skipped"]?:@0,
        @"spaceDetail":report[@"spaceDetail"]?:@{}};
}

NSString *SCMetadataSpaceDetailsText(NSDictionary *branch){
    NSDictionary *detail=[branch[@"spaceDetail"] isKindOfClass:NSDictionary.class]?branch[@"spaceDetail"]:nil;
    NSDictionary *bytes=detail[@"categoryLogicalBytes"],*counts=detail[@"categoryFileCounts"];
    NSArray *rank=detail[@"largestFiles"];
    if(![bytes isKindOfClass:NSDictionary.class]||![counts isKindOfClass:NSDictionary.class]||
       ![rank isKindOfClass:NSArray.class])return SCL(@"space.details.unavailable");
    uint64_t total=[branch[@"logicalBytes"] unsignedLongLongValue];
    NSArray *keys=@[@"images",@"video",@"audio",@"documents",@"apps",@"archive",@"other"];
    NSDictionary *names=@{@"images":SCL(@"volume.category.images"),@"video":SCL(@"volume.category.video"),
        @"audio":SCL(@"volume.category.audio"),@"documents":SCL(@"volume.category.documents"),
        @"apps":SCL(@"volume.category.apps"),@"archive":SCL(@"volume.category.archive"),@"other":SCL(@"volume.category.other")};
    keys=[keys sortedArrayUsingComparator:^NSComparisonResult(NSString *a,NSString *b){
        NSComparisonResult c=[(bytes[b]?:@0) compare:(bytes[a]?:@0)];
        return c==NSOrderedSame?[a compare:b]:c;
    }];
    NSMutableArray<NSString *> *lines=[NSMutableArray arrayWithObjects:SCL(@"space.details.types"),SCL(@"space.details.method"),
        [NSString stringWithFormat:SCL(@"space.details.totals"),SCFormatBytes(@(total)),branch[@"fileCount"]?:@0],nil];
    if([branch[@"partial"] boolValue])[lines addObject:SCL(@"space.details.partial")];
    [lines addObject:@""];
    for(NSString *key in keys){
        uint64_t size=[bytes[key] unsignedLongLongValue],count=[counts[key] unsignedLongLongValue];
        if(!count&&!size)continue;
        double share=total?100.0*(double)((long double)size/total):0;
        [lines addObject:[NSString stringWithFormat:SCL(@"space.details.type_line"),names[key],SCFormatBytes(@(size)),@(count),share]];
    }
    if(![branch[@"fileCount"] unsignedLongLongValue])[lines addObject:SCL(@"space.details.empty")];
    NSUInteger available=[detail[@"rankAvailable"] unsignedIntegerValue],limit=[detail[@"rankLimit"] unsignedIntegerValue];
    [lines addObjectsFromArray:@[@"",SCL(@"space.details.rank"),
        [NSString stringWithFormat:SCL(@"space.details.rank_note"),(unsigned long)rank.count,(unsigned long)available,(unsigned long)limit]]];
    if(rank.count<available)[lines addObject:SCL(@"space.details.rank_limited")];
    if(!available)[lines addObject:SCL(@"space.details.empty")];
    // Display full observed paths for clarity; these are not clickable or
    // executable and carry no in-process authorization.
    NSUInteger i=0;
    for(NSDictionary *file in rank){
        if(++i>SCMetaSpaceRankLimit)break;
        [lines addObject:[NSString stringWithFormat:SCL(@"space.details.rank_line"),(unsigned long)i,
            SCFormatBytes(file[@"bytes"]),names[file[@"type"]]?:names[@"other"],file[@"path"]?:@""]];
    }
    return [lines componentsJoinedByString:@"\n"];
}

NSDictionary *SCMetadataAnalyze(NSURL *rootURL,SCMetadataMode mode,SCCancellationToken *token,
    NSUInteger minimumMiB,SCIssueSink issue) {
    return SCMetadataRun(rootURL,mode,token,minimumMiB,issue,
        (MetaLimits){SCMetaEntryLimit,SCMetaDepthLimit,SCMetaRowLimit,SCMetaCandidateLimit},NO,nil,YES);
}
NSDictionary *SCMetadataAnalyzeFiles(NSURL *rootURL,SCCancellationToken *token,
    NSUInteger minimumMiB,BOOL recursive,SCIssueSink issue) {
    return SCMetadataRun(rootURL,SCMetadataModeLargeFiles,token,minimumMiB,issue,
        (MetaLimits){SCMetaEntryLimit,SCMetaDepthLimit,SCMetaRowLimit,SCMetaCandidateLimit},NO,nil,recursive);
}
NSDictionary *SCMetadataAnalyzeVerifiedDuplicates(NSURL *rootURL,SCCancellationToken *token,
    NSUInteger minimumMiB,BOOL explicitReadConsent,SCIssueSink issue) {
    return SCMetadataRun(rootURL,SCMetadataModeVerifiedDuplicates,token,minimumMiB,issue,
        (MetaLimits){SCMetaEntryLimit,SCMetaDepthLimit,SCMetaRowLimit,SCMetaCandidateLimit},explicitReadConsent,nil,YES);
}
NSArray<NSDictionary *> *SCBroadAnalyze(NSURL *rootURL,NSString *page,SCCancellationToken *token,
    NSUInteger largeMB,NSUInteger duplicateMB,SCIssueSink issue) {
    SCMetadataMode mode=(SCMetadataMode)-1;
    NSUInteger minimum=0;
    if([page isEqual:SCPageSpace])mode=SCMetadataModeSpace;
    else if([page isEqual:SCPageLarge]){mode=SCMetadataModeLargeFiles;minimum=largeMB;}
    else if([page isEqual:SCPageDuplicates]){mode=SCMetadataModeSuspectedDuplicates;minimum=duplicateMB;}
    return SCMetadataAnalyze(rootURL,mode,token,minimum,issue)[@"rows"];
}

BOOL SCMetadataRowCanReveal(NSDictionary *row) {
    if(getuid()!=geteuid()||geteuid()==0||!
        [row isKindOfClass:NSDictionary.class]||![row[@"metadataOnly"] isEqual:@YES])return NO;
    SCMetaScope *scope=row[@"metadataScope"];
    if(![scope isMemberOfClass:SCMetaScope.class])return NO;
    if(!SCMetaOriginalRow(row,scope))return NO;
    NSArray *parts=row[@"relativeComponents"];
    SCFileIdentity *old=row[@"identity"];
    if(![parts isKindOfClass:NSArray.class]||!parts.count||parts.count>SCMetaDepthLimit+1||
        ![old isMemberOfClass:SCFileIdentity.class])return NO;
    for(id c in parts)if(!SCSafeComponent(c))return NO;
    if(![row[@"path"] isEqual:SCJoin(scope.path,parts)])return NO;
    fsid_t fsid;
    NSMutableArray<SCMetaFrame *> *chain=SCOpenRoot(scope.path,&fsid,NULL);
    if(!chain||scope.fsid.length!=sizeof(fsid)||memcmp(scope.fsid.bytes,&fsid,sizeof(fsid)))return NO;
    SCMetaFrame *root=chain.lastObject;
    SCFileIdentity *now=SCMetaIdentity(root.identity);
    if(!now||![now isSameFileAsIdentity:scope.identity]||now.mode!=scope.identity.mode||
        now.ownerUID!=scope.identity.ownerUID)return NO;
    dev_t device=root.identity.st_dev;
    for(NSUInteger n=0;n<parts.count;n++){
        if(!SCChainStable(chain))return NO;
        NSString *leaf=parts[n];const char *name=leaf.fileSystemRepresentation;
        if(!name)return NO;
        struct stat st;
        if(fstatat(chain.lastObject.fd,name,&st,AT_SYMLINK_NOFOLLOW)!=0||
            st.st_dev!=device||S_ISLNK(st.st_mode))return NO;
        BOOL last=n+1==parts.count;
        if(last){
            SCFileIdentity *current=SCMetaIdentity(st);
            if(!current||![current matchesSnapshot:old])return NO;
            if(S_ISREG(st.st_mode))return SCChainStable(chain);
            // Directory targets additionally require the same local mounted FS.
            if(!S_ISDIR(st.st_mode))return NO;
        }else if(!S_ISDIR(st.st_mode))return NO;
        int fd=openat(chain.lastObject.fd,name,SCDirectoryFlags);
        if(fd<0)return NO;
        struct stat opened;fsid_t v;
        if(fstat(fd,&opened)!=0||!SCStatObjectSame(st,opened)||
            !S_ISDIR(opened.st_mode)||!SCVolume(fd,&v)||!SCFSIDEqual(v,fsid)){
            close(fd);return NO;
        }
        [chain addObject:[[SCMetaFrame alloc]initWithFD:fd leaf:leaf identity:opened]];
        if(last){
            SCFileIdentity *current=SCMetaIdentity(opened);
            return current&&[current matchesSnapshot:old]&&SCChainStable(chain);
        }
    }
    return NO;
}
BOOL SCBroadRowCanReveal(NSDictionary *row) {return SCMetadataRowCanReveal(row);}

#ifdef SC_METADATA_TESTING
NSDictionary *SCMetadataTestAnalyze(NSURL *rootURL,SCMetadataMode mode,SCCancellationToken *token,
    NSUInteger minimumMiB,SCIssueSink issue,NSUInteger entries,NSUInteger depth,
    NSUInteger rows,NSUInteger candidates){
    return SCMetadataRun(rootURL,mode,token,minimumMiB,issue,
        (MetaLimits){MIN(entries,SCMetaEntryLimit),MIN(depth,SCMetaDepthLimit),
            MIN(rows,SCMetaRowLimit),MIN(candidates,SCMetaCandidateLimit)},NO,nil,YES);
}
NSDictionary *SCMetadataTestVerifiedDuplicates(NSURL *rootURL,NSString *syntheticHome,
    SCCancellationToken *token,NSUInteger minimumMiB,BOOL explicitReadConsent,SCIssueSink issue) {
    return SCMetadataRun(rootURL,SCMetadataModeVerifiedDuplicates,token,minimumMiB,issue,
        (MetaLimits){SCMetaEntryLimit,SCMetaDepthLimit,SCMetaRowLimit,SCMetaCandidateLimit},explicitReadConsent,syntheticHome,YES);
}
#endif
