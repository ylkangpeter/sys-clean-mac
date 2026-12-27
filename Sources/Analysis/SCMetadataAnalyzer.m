#import "SCMetadataAnalyzer.h"
#import "SCLocalization.h"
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
@end
@implementation SCMetaScope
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
@end
@implementation SCMetaState
@end

static BOOL SCSafeComponent(NSString *s) {
    return [s isKindOfClass:NSString.class] && s.length>0 && s.length<=SCMetaPathLimit &&
        ![s isEqual:@"."] && ![s isEqual:@".."] && ![s containsString:@"/"] &&
        [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}

// Preserve the user's selected spelling. Never standardize a pathname using
// symlink resolution, realpath, Finder alias resolution, or NSFileManager walk.
static NSArray<NSString *> *SCPathParts(NSString *path) {
    if (![path isKindOfClass:NSString.class] || ![path hasPrefix:@"/"] ||
        path.length>SCMetaPathLimit || [path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)
        return nil;
    if ([path isEqual:@"/"]) return @[];
    NSArray *parts=[path componentsSeparatedByString:@"/"];
    NSMutableArray *safe=[NSMutableArray array];
    for (NSUInteger i=1;i<parts.count;i++) {
        NSString *part=parts[i];
        if (!part.length && i+1==parts.count) continue;
        if (!SCSafeComponent(part) || safe.count>=SCMetaRootDepthLimit) return nil;
        [safe addObject:[part copy]];
    }
    return [safe copy];
}
static NSString *SCJoin(NSString *root,NSArray<NSString *> *parts) {
    if(!parts.count)return root;
    if ([root isEqual:@"/"]) return [root stringByAppendingString:[parts componentsJoinedByString:@"/"]];
    return [NSString stringWithFormat:@"%@/%@",root,[parts componentsJoinedByString:@"/"]];
}
static NSData *SCFileKey(dev_t dev,ino_t ino) {
    uint64_t pair[2]={(uint64_t)(uint32_t)dev,(uint64_t)ino};
    return [NSData dataWithBytes:pair length:sizeof pair];
}

static BOOL SCStatObjectSame(struct stat a,struct stat b) {
    return a.st_dev==b.st_dev && a.st_ino==b.st_ino &&
        (a.st_mode&S_IFMT)==(b.st_mode&S_IFMT);
}
static BOOL SCVolume(int fd,fsid_t *out) {
    struct statfs v;
    if(fstatfs(fd,&v)!=0)return NO;
    if(!(v.f_flags&MNT_LOCAL)){errno=EXDEV;return NO;}
    if(out)*out=v.f_fsid;
    return YES;
}
static BOOL SCFSIDEqual(fsid_t a,fsid_t b) {return !memcmp(&a,&b,sizeof(a));}

// All open descriptors are pinned, but binding is rechecked component by
// component before and after observed metadata. This detects moved/replaced
// ancestors; POSIX stat is not an atomic immutable snapshot against races.
static BOOL SCChainStable(NSArray<SCMetaFrame *> *chain) {
    for(NSUInteger n=0;n<chain.count;n++) {
        SCMetaFrame *f=chain[n];struct stat live;
        if(fstat(f.fd,&live)!=0 || !SCStatObjectSame(live,f.identity) || !S_ISDIR(live.st_mode))return NO;
        struct stat named;
        int r=n?fstatat(chain[n-1].fd,f.leaf.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW):
            fstatat(AT_FDCWD,"/",&named,AT_SYMLINK_NOFOLLOW);
        if(r!=0 || !SCStatObjectSame(named,live) || !S_ISDIR(named.st_mode))return NO;
    }
    return YES;
}

static NSMutableArray<SCMetaFrame *> *SCOpenRoot(NSString *path,fsid_t *fsid,NSInteger *error) {
    NSArray<NSString *> *parts=SCPathParts(path);
    if (!parts){if(error)*error=EINVAL;return nil;}
    NSMutableArray<SCMetaFrame *> *chain=[NSMutableArray array];
    int base=open("/",SCDirectoryFlags);
    if(base<0){if(error)*error=errno;return nil;}
    struct stat b;
    if(fstat(base,&b)!=0 || !S_ISDIR(b.st_mode) || !SCVolume(base,NULL)){
        if(error)*error=errno?:EINVAL; close(base); return nil;
    }
    [chain addObject:[[SCMetaFrame alloc]initWithFD:base leaf:@"/" identity:b]];
    for(NSString *part in parts) {
        if(!SCChainStable(chain)){if(error)*error=ESTALE;return nil;}
        int parent=chain.lastObject.fd;
        const char *leaf=part.fileSystemRepresentation;
        if(!leaf){if(error)*error=EINVAL;return nil;}
        struct stat before,after;
        if(fstatat(parent,leaf,&before,AT_SYMLINK_NOFOLLOW)!=0){if(error)*error=errno;return nil;}
        if(!S_ISDIR(before.st_mode)){if(error)*error=S_ISLNK(before.st_mode)?ELOOP:ENOTDIR;return nil;}
        int fd=openat(parent,leaf,SCDirectoryFlags);
        if(fd<0){if(error)*error=errno;return nil;}
        if (fstat(fd,&after)!=0 || !S_ISDIR(after.st_mode)||
            !SCStatObjectSame(before,after)||!SCVolume(fd,NULL)){
            if(error)*error=errno?:ESTALE;close(fd);return nil;
        }
        // Explicitly selected root may live on a different *local* volume
        // from its path ancestors. Descendant scanning never crosses it.
        [chain addObject:[[SCMetaFrame alloc]initWithFD:fd leaf:part identity:after]];
    }
    if (!SCChainStable(chain) || !SCVolume(chain.lastObject.fd,fsid)){
        if(error)*error=errno?:ESTALE;return nil;
    }
    return chain;
}

static SCFileTimestamp SCMTime(struct timespec t){return SCFileTimestampMake(t.tv_sec,(int32_t)t.tv_nsec);}
static SCFileIdentity *SCMetaIdentity(struct stat s) {
    SCFileKind kind;
    if(S_ISREG(s.st_mode))kind=SCFileKindRegular;
    else if(S_ISDIR(s.st_mode))kind=SCFileKindDirectory;
    else return nil;
    if(!s.st_ino||!s.st_nlink||s.st_size<0||s.st_blocks<0||
        (uint64_t)s.st_blocks>UINT64_MAX/512)return nil;
    return [[SCFileIdentity alloc]initWithDeviceID:(uint64_t)(uint32_t)s.st_dev
         inode:s.st_ino ownerUID:s.st_uid mode:s.st_mode linkCount:s.st_nlink
         logicalBytes:s.st_size allocatedBytes:@((uint64_t)s.st_blocks*512)
         modificationTime:SCMTime(s.st_mtimespec) changeTime:SCMTime(s.st_ctimespec)
         birthTime:SCMTime(s.st_birthtimespec)
         hasBirthTime:(s.st_birthtimespec.tv_sec!=0||s.st_birthtimespec.tv_nsec!=0)
         fileFlags:s.st_flags fileKind:kind];
}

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
    return [row copy];
}
static void SCMetadataFileCandidate(SCMetaState *s,SCFileIdentity *identity,NSArray *parts,MetaTotals totals) {
    if(s.mode==SCMetadataModeLargeFiles&&totals.logical>=s.minimumBytes) {
        SCIPushLargest(s,SCMetaRow(s,identity,parts,totals,NO,NO));
    } else if(s.mode==SCMetadataModeSuspectedDuplicates&&totals.logical>=s.minimumBytes) {
        if(s.candidates>=s.limits.candidates){
            s.omitted++;s.partial=YES;
            if(!s.candidatesLimited){s.candidatesLimited=YES;SCReport(s,@"broad.issue.candidate_limit",s.scope.path,0,YES);}
            return;
        }
        s.candidates++;
        // A matching filename and size are suggestive, never proof of equal
        // content. Hard-link aliases were eliminated before reaching here.
        NSArray *key=@[parts.lastObject,@(totals.logical)];
        NSMutableArray *g=s.groups[key];
        if(!g){g=[NSMutableArray array];s.groups[key]=g;}
        [g addObject:SCMetaRow(s,identity,parts,totals,NO,NO)];
    }
}

static MetaTotals SCWalk(SCMetaState *s,NSMutableArray<SCMetaFrame *> *chain,
    NSArray<NSString *> *parts,NSUInteger depth) {
    MetaTotals total={0,0,0};
    if(s.stopped||s.token.isCancelled)return total;
    NSString *directory=SCJoin(s.scope.path,parts);
    if(!SCChainStable(chain)){SCUnsafe(s,directory);return total;}
    SCMetaFrame *parent=chain.lastObject;
    int streamFD=openat(parent.fd,".",SCDirectoryFlags);
    if(streamFD<0){SCReport(s,@"broad.issue.enumerate",directory,errno,YES);return total;}
    struct stat streamStat;
    if(fstat(streamFD,&streamStat)!=0||!SCStatObjectSame(streamStat,parent.identity)){
        close(streamFD);SCUnsafe(s,directory);return total;
    }
    DIR *stream=fdopendir(streamFD);
    if(!stream){int e=errno;close(streamFD);SCReport(s,@"broad.issue.enumerate",directory,e,YES);return total;}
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
            item=SCWalk(s,chain,childParts,depth+1);
            BOOL stillBound=SCChainStable(chain);
            [chain removeLastObject];
            if(!stillBound){SCUnsafe(s,path);break;}
            if(s.unsafe)break;
        }else{
            if([s.seenFiles containsObject:key]){SCReport(s,@"broad.issue.alias",path,0,NO);continue;}
            [s.seenFiles addObject:key];
            item=(MetaTotals){identity.logicalBytes,identity.allocatedBytes.unsignedLongLongValue,1};
            SCMetadataFileCandidate(s,identity,childParts,item);
        }
        SCAddTotals(s,&total,item);
        // Space view partitions total by each immediate child subtree and
        // direct regular file. Hard links counted once across all partitions.
        if(s.mode==SCMetadataModeSpace&&depth==0)
            SCIPushLargest(s,SCMetaRow(s,identity,childParts,item,isDirectory,
                beforeIssues!=s.partialIssues||s.stopped||s.token.isCancelled));
    }
    int closeResult=closedir(stream);if(closeResult!=0)SCReport(s,@"broad.issue.enumerate",directory,errno,YES);
    if(!SCChainStable(chain))SCUnsafe(s,directory);
    return total;
}

static NSArray<NSDictionary *> *SCComposeRows(SCMetaState *s) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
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
    NSUInteger minimumMiB,SCIssueSink issue,MetaLimits limits) {
    SCMetaState *s=[SCMetaState new];s.token=token;s.issue=issue;s.mode=mode;s.limits=limits;
    s.seenFiles=[NSMutableSet set];s.seenDirectories=[NSMutableSet set];
    s.heap=[NSMutableArray array];s.groups=[NSMutableDictionary dictionary];
    MetaTotals totals={0,0,0};NSArray *rows=@[];
    NSString *selected=[rootURL isKindOfClass:NSURL.class]&&rootURL.isFileURL?rootURL.path:nil;
    NSArray *parts=SCPathParts(selected);
    NSString *scope=parts?SCJoin(@"/",parts):@"";
    BOOL validToken=[token isMemberOfClass:SCCancellationToken.class];
    if(!validToken||!parts||
        (mode!=SCMetadataModeSpace&&mode!=SCMetadataModeLargeFiles&&mode!=SCMetadataModeSuspectedDuplicates)||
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
                s.scope=permit;s.rootDevice=root.identity.st_dev;s.rootFSID=fsid;
                [s.seenDirectories addObject:SCFileKey(root.identity.st_dev,root.identity.st_ino)];
                totals=SCWalk(s,chain,@[],0);
                if(s.unsafe){totals=(MetaTotals){0,0,0};}
                else{
                    rows=SCComposeRows(s);
                    @synchronized(permit){for(NSDictionary *row in rows)[permit.issued addObject:row];}
                }
            }
        }
    }
    BOOL cancelled=validToken&&token.isCancelled;
    if(cancelled)s.partial=YES;
    if(s.omitted&&issue)issue(SCIncompleteIssue([NSString stringWithFormat:SCL(@"broad.issue.omitted_format"),(unsigned long)s.omitted]));
    if(s.issues>SCMetaIssueLimit&&issue){NSString *note=[NSString stringWithFormat:SCL(@"broad.issue.hidden_format"),(unsigned long)(s.issues-SCMetaIssueLimit)];issue(s.partial?SCIncompleteIssue(note):note);}
    return @{@"rows":rows,@"logicalBytes":@(totals.logical),@"allocatedBytes":@(totals.allocated),
        @"uniqueFiles":@(totals.files),@"visited":@(s.visited),@"skipped":@(s.skipped),
        @"partial":@(s.partial),@"cancelled":@(cancelled),@"omitted":@(s.omitted),@"scope":scope};
}

NSDictionary *SCMetadataAnalyze(NSURL *rootURL,SCMetadataMode mode,SCCancellationToken *token,
    NSUInteger minimumMiB,SCIssueSink issue) {
    return SCMetadataRun(rootURL,mode,token,minimumMiB,issue,
        (MetaLimits){SCMetaEntryLimit,SCMetaDepthLimit,SCMetaRowLimit,SCMetaCandidateLimit});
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
    @synchronized(scope){if(![scope.issued containsObject:row])return NO;}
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
            MIN(rows,SCMetaRowLimit),MIN(candidates,SCMetaCandidateLimit)});
}
#endif
