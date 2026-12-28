// Hosted disposable runner only. Exercise the production move plan and
// post-confirmation batch restore controller for three newly-created fixture
// directories. No production Trash enumeration, permanent deletion, retry,
// other user data, or recursive fixture cleanup.
#import "../Sources/Execution/SCTrashManager.m"
#import "SCTrashPlan.h"
#import <CoreFoundation/CoreFoundation.h>
#include <stdlib.h>
#include <stdio.h>

@interface SCFixtureRestoreController : SCTrashManagerController
@property(nonatomic) BOOL didRefreshFixture;
@end
@implementation SCFixtureRestoreController
// The real restore executor calls reload at completion. Production reload
// enumerates all Trash contents; prohibit that here. Do not replace the
// actual executor, its native file operations or durable journal.
- (void)reload:(id)sender {(void)sender;self.didRefreshFixture=YES;}
- (NSWindow *)window {return nil;}
@end

static BOOL HostedBatchOptIn(void){
    NSDictionary *env=NSProcessInfo.processInfo.environment;
#if defined(__x86_64__)
    NSString *arch=@"X64";
#elif defined(__arm64__) || defined(__aarch64__)
    NSString *arch=@"ARM64";
#else
    NSString *arch=@"unsupported";
#endif
    return [env[@"SYSCLEAN_CI_NATIVE_TRASH"] isEqual:@"I_ACCEPT_DISPOSABLE_SYNTHETIC_TRASH"]&&
        [env[@"GITHUB_ACTIONS"] isEqual:@"true"]&&[env[@"RUNNER_ENVIRONMENT"] isEqual:@"github-hosted"]&&
        [env[@"RUNNER_OS"] isEqual:@"macOS"]&&[env[@"RUNNER_ARCH"] isEqual:arch]&&
        ![arch isEqual:@"unsupported"]&&getuid()!=0&&getuid()==geteuid();
}
static BOOL SameFixtureNode(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid&&a.st_mode==b.st_mode&&
        a.st_birthtimespec.tv_sec==b.st_birthtimespec.tv_sec&&a.st_birthtimespec.tv_nsec==b.st_birthtimespec.tv_nsec;
}
static const int FixtureDirFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
static BOOL BoundFixtureDir(int parent,const char *name,int fd,struct stat expected){
    struct stat held,named;
    return fd>=0&&!fstat(fd,&held)&&!fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)&&
        SameFixtureNode(expected,held)&&SameFixtureNode(held,named)&&S_ISDIR(held.st_mode)&&held.st_uid==getuid();
}
static BOOL Absent(int parent,const char *name){
    struct stat ignored;return fstatat(parent,name,&ignored,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
}
static BOOL CreateFixturePayload(int parent,struct stat *identity){
    const char payload[]="SysClean batch fixture";
    int fd=openat(parent,"payload.synthetic",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return NO;
    struct stat observed;
    BOOL ok=write(fd,payload,sizeof(payload)-1)==(ssize_t)(sizeof(payload)-1)&&!fsync(fd)&&!fstat(fd,identity)&&
        S_ISREG(identity->st_mode)&&identity->st_uid==getuid()&&identity->st_nlink==1&&identity->st_size==(off_t)(sizeof(payload)-1)&&
        !fstatat(parent,"payload.synthetic",&observed,AT_SYMLINK_NOFOLLOW)&&SameFixtureNode(*identity,observed);
    close(fd);return ok;
}
static int FailBatch(const char *step){fprintf(stderr,"Native batch restore failed at %s; no retry or automatic cleanup.\n",step);return 1;}

static int RunBatch(void){
    if(!HostedBatchOptIn())return FailBatch("disposable hosted opt-in");
    if(![NSBundle.mainBundle.bundleIdentifier isEqual:@"org.sysclean.mac"]||
       ![NSBundle.mainBundle.executableURL.lastPathComponent isEqual:@"SysCleanMac"])return FailBatch("ordinary app defaults identity");
    int rc=1,parent=-1,base=-1,trash=-1,collision=-1;
    int held[3]={-1,-1,-1};
    char path[]="/private/tmp/sysclean-native-batch-XXXXXX";
    struct stat baseIdentity,folderIDs[3],payloadIDs[3],trashIdentity,collisionIdentity,observed;
    const char *step="create private fixture";
    NSString *fixture=nil,*home=nil,*trashRoot=nil,*moveBatch=nil,*restoreBatch=nil;
    NSString *unique=NSUUID.UUID.UUIDString;
    NSMutableArray *names=[NSMutableArray array],*originals=[NSMutableArray array],*trashPaths=[NSMutableArray array];
    NSMutableArray *rows=[NSMutableArray array],*restorePlans=[NSMutableArray array];
    NSMutableSet *selected=[NSMutableSet set];
    NSArray *policy=nil,*moved=nil,*history=nil,*unresolved=nil;
    NSDictionary *review=nil;
    SCCancellationToken *token=[SCCancellationToken new];
    SCFixtureRestoreController *controller=nil;

    parent=SCOpenTrashDirectory(@"/private/tmp");
    if(parent<0||!mkdtemp(path))goto done;
    fixture=[NSString stringWithUTF8String:path];
    base=openat(parent,fixture.lastPathComponent.fileSystemRepresentation,FixtureDirFlags);
    if(base<0||fstat(base,&baseIdentity)||!BoundFixtureDir(parent,fixture.lastPathComponent.fileSystemRepresentation,base,baseIdentity)||
       (baseIdentity.st_mode&0777)!=0700)goto done;
    home=SCCurrentHome();if(!home)goto done;
    trashRoot=[home stringByAppendingPathComponent:@".Trash"];
    for(NSUInteger i=0;i<3;i++)@autoreleasepool{
        NSString *name=[NSString stringWithFormat:@"SysClean-CI-batch-%@-%lu",unique,(unsigned long)i];
        NSString *original=[fixture stringByAppendingPathComponent:name],*trashPath=[trashRoot stringByAppendingPathComponent:name];
        [names addObject:name];[originals addObject:original];[trashPaths addObject:trashPath];
        // Unique exact proposed Trash names must not already exist. This
        // checks just those known names, never enumerating the Trash root.
        if(lstat(trashPath.fileSystemRepresentation,&observed)==0||errno!=ENOENT||
           mkdirat(base,name.fileSystemRepresentation,0700))goto done;
        held[i]=openat(base,name.fileSystemRepresentation,FixtureDirFlags);
        if(held[i]<0||fstat(held[i],&folderIDs[i])||
           !BoundFixtureDir(base,name.fileSystemRepresentation,held[i],folderIDs[i])||
           (folderIDs[i].st_mode&0777)!=0700||!CreateFixturePayload(held[i],&payloadIDs[i]))goto done;
    }
    if(!BoundFixtureDir(parent,fixture.lastPathComponent.fileSystemRepresentation,base,baseIdentity))goto done;
    step="production policy and journal readiness";
    policy=SCLoadProtections();unresolved=SCTrashJournalUnresolved(NULL);
    if(!policy||!unresolved||unresolved.count)goto done;
    step="observe precisely three generated folders";
    for(NSUInteger i=0;i<3;i++)@autoreleasepool{
        NSArray *observedRows=SCAnalyzeItem([NSURL fileURLWithPath:originals[i] isDirectory:YES],token,policy,^(NSString *issue){
            (void)issue;fprintf(stderr,"Native batch synthetic observation returned an issue.\n");
        });
        NSDictionary *row=observedRows.firstObject;
        if(observedRows.count!=1||![row[@"path"] isEqual:originals[i]]||![row[@"preview"] isEqual:@YES]||
           ![row[@"directory"] isEqual:@YES]||![row[@"descendantFiles"] isEqual:@1]||
           ![row[@"bytes"] isEqual:@(payloadIDs[i].st_size)]||![row[@"id"] isKindOfClass:NSString.class])goto done;
        [rows addObject:row];[selected addObject:row[@"id"]];
    }
    step="single production move plan with exact fixture selection";
    review=SCTrashPreviewWithToken(rows,selected,policy,NO,token);
    if(![review[@"ready"] isEqual:@YES]||![review[@"canExecute"] isEqual:@YES]||
       [review[@"targets"] count]!=3||[review[@"skipped"] count]){
        fprintf(stderr,"Batch preview ready=%d execute=%d targets=%lu skipped=%lu; first skip=%s\n",
            [review[@"ready"] boolValue],[review[@"canExecute"] boolValue],(unsigned long)[review[@"targets"] count],
            (unsigned long)[review[@"skipped"] count],[[review[@"skipped"] firstObject][@"outcome"] UTF8String]?:"none");goto done;
    }
    for(NSUInteger i=0;i<3;i++)if(!BoundFixtureDir(base,[names[i] fileSystemRepresentation],held[i],folderIDs[i]))goto done;
    step="production move with durable original-location batch records";
    moveBatch=review[@"planID"];
    moved=SCTrashPerformPreview(review,policy,token);
    if(moved.count!=3)goto done;
    for(NSDictionary *result in moved)
        if(![result[@"outcome"] isEqual:@"moved"]||![result[@"recoveryRecorded"] isEqual:@YES]||
           ![result[@"journalPersisted"] isEqual:@YES]||![result[@"batch"] isEqual:moveBatch]){
            fprintf(stderr,"Batch move outcome=%s indexed=%d journal=%d shared batch=%d\n",
                [result[@"outcome"] UTF8String]?:"none",[result[@"recoveryRecorded"] boolValue],
                [result[@"journalPersisted"] boolValue],[result[@"batch"] isEqual:moveBatch]);goto done;
        }
    step="bind only the precise generated Trash entries";
    trash=SCOpenTrashDirectory(trashRoot);
    if(trash<0||!VerifiedTrashRoot(trashRoot,trash,&trashIdentity))goto done;
    for(NSUInteger i=0;i<3;i++)@autoreleasepool{
        if(!Absent(base,[names[i] fileSystemRepresentation])||
           !BoundFixtureDir(trash,[names[i] fileSystemRepresentation],held[i],folderIDs[i])||
           fstatat(trash,[names[i] fileSystemRepresentation],&observed,AT_SYMLINK_NOFOLLOW))goto done;
        NSDictionary *record=SCRecoveryLookup(trashPaths[i]);
        if(![record[@"originalPath"] isEqual:originals[i]]||![record[@"batch"] isEqual:moveBatch])goto done;
        // Reproduce the same exact row observation fields that inventory
        // would issue, without scanning ANY other Trash entries.
        NSDictionary *row=@{@"path":trashPaths[i],@"trashRoot":trashRoot,@"rootBinding":DirectoryBinding(trashIdentity),
            @"volumeKey":MountedVolumeKey(trash)?:@"",@"observedIdentity":RestoreIdentity(observed),
            @"recoverySnapshot":record,@"bytes":@(payloadIDs[i].st_size),@"protected":@NO};
        NSDictionary *plan=RestorePlanForRow(row,originals[i],policy,YES,token);
        if(!plan||[plan[@"across"] boolValue]){
            fprintf(stderr,"Batch restore plan %lu eligible=%d cross-volume=%d\n",(unsigned long)i,plan!=nil,[plan[@"across"] boolValue]);goto done;
        }
        [restorePlans addObject:plan];
    }
    step="introduce exact synthetic target collision AFTER frozen review";
    if(mkdirat(base,[names[2] fileSystemRepresentation],0700))goto done;
    collision=openat(base,[names[2] fileSystemRepresentation],FixtureDirFlags);
    if(collision<0||fstat(collision,&collisionIdentity)||
       !BoundFixtureDir(base,[names[2] fileSystemRepresentation],collision,collisionIdentity)||
       SameFixtureNode(collisionIdentity,folderIDs[2]))goto done;

    // Exercise the real post-confirmation controller loop, including
    // asynchronous orchestration, per-item journal and localized summary.
    // The explicit synthetic plans stand in for user-selected app rows; no
    // dialogs are clicked and the reload override avoids real inventories.
    step="execute three frozen production restore plans in one controller batch";
    [NSApplication sharedApplication];
    controller=[[SCFixtureRestoreController alloc] initWithWindow:nil];
    token=[SCCancellationToken new];controller.restoreToken=token;
    [controller executeRestore:[restorePlans copy] policy:policy token:token excluded:@[]];
    {
        NSDate *deadline=[NSDate dateWithTimeIntervalSinceNow:40];
        while(!controller.didRefreshFixture&&[NSDate.date compare:deadline]==NSOrderedAscending)
            if(CFRunLoopRunInMode(kCFRunLoopDefaultMode,0.05,true)==kCFRunLoopRunFinished)usleep(1000);
    }
    if(!controller.didRefreshFixture){[token cancel];goto done;}
    step="verify two restored originals and exact collision preserved";
    {
        NSString *summary=[NSString stringWithFormat:SCBilingual(@"已恢复 %lu，跨卷复制 %lu，跳过 %lu，失败 %lu，无法核验 %lu。",
            @"Restored %lu, copied across volumes %lu, skipped %lu, failed %lu, uncertain %lu."),
            2UL,0UL,1UL,0UL,0UL];
        if(![controller.restoreNotice isEqual:summary]){
            fprintf(stderr,"Native batch controller unexpected summary: %s\n",controller.restoreNotice.UTF8String?:"none");goto done;
        }
    }
    for(NSUInteger i=0;i<2;i++){
        if(!BoundFixtureDir(base,[names[i] fileSystemRepresentation],held[i],folderIDs[i])||
           !Absent(trash,[names[i] fileSystemRepresentation])||
           fstatat(held[i],"payload.synthetic",&observed,AT_SYMLINK_NOFOLLOW)||
           !SameFixtureNode(payloadIDs[i],observed)||payloadIDs[i].st_size!=observed.st_size)goto done;
    }
    if(!BoundFixtureDir(base,[names[2] fileSystemRepresentation],collision,collisionIdentity)||
       !BoundFixtureDir(trash,[names[2] fileSystemRepresentation],held[2],folderIDs[2])||
       fstatat(held[2],"payload.synthetic",&observed,AT_SYMLINK_NOFOLLOW)||
       !SameFixtureNode(payloadIDs[2],observed)||observed.st_size!=payloadIDs[2].st_size)goto done;
    step="verify durable per-item restoration journal";
    history=SCReadHistory(NULL);unresolved=SCTrashJournalUnresolved(NULL);
    if(!unresolved)goto done;
    for(NSDictionary *entry in unresolved)if([trashPaths containsObject:entry[@"path"]])goto done;
    for(NSUInteger i=0;i<3;i++)@autoreleasepool{
        NSArray *matches=[history filteredArrayUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(id evaluated,NSDictionary *bindings){
            (void)bindings;NSDictionary *entry=evaluated;return [entry[@"page"] isEqual:@"page.trash_restore"]&&[entry[@"path"] isEqual:trashPaths[i]];
        }]];
        NSDictionary *entry=matches.firstObject;
        // The controller reports skipped for stale targets; the durable
        // transaction currently closes as failed without claiming a move.
        NSString *expected=i<2?@"restored":@"failed";
        if(matches.count!=1||![entry[@"outcome"] isEqual:expected]||
           ![entry[@"review"] isKindOfClass:NSDictionary.class]||![entry[@"review"][@"destination"] isEqual:originals[i]]){
            fprintf(stderr,"Batch journal item %lu matches=%lu outcome=%s expected=%s\n",(unsigned long)i,
                (unsigned long)matches.count,[entry[@"outcome"] UTF8String]?:"none",expected.UTF8String);goto done;
        }
        if(!restoreBatch)restoreBatch=entry[@"planID"];
        if(!restoreBatch.length||![entry[@"planID"] isEqual:restoreBatch]||
           [entry[@"planID"] isEqual:moveBatch]||SCTrashJournalNeedsReview(entry))goto done;
    }
    printf("Native production batch restore passed: three generated folders moved under one recovery batch; controller restored two exact inodes, skipped a post-review target collision, preserved the collision and original in Trash, and verified durable per-item outcomes. No other Trash entries enumerated. No GUI dialogs clicked.\n");
    rc=0;
done:
    for(NSUInteger i=0;i<3;i++)if(held[i]>=0)close(held[i]);
    if(collision>=0)close(collision);
    if(trash>=0)close(trash);
    if(base>=0)close(base);
    if(parent>=0)close(parent);
    return rc?FailBatch(step):0;
}
int main(void){@autoreleasepool{return RunBatch();}}
