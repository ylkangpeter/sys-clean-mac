// Production folder-plan execution only on a disposable hosted runner.
// Create precisely one private fixture with one child directory and two files;
// do not enumerate or empty the Trash, restore real files, or retry a move.
// The recovery record and fixture parent remain until the hosted VM is removed.
#import <Foundation/Foundation.h>
#import "SCScanEngine.h"
#import "SCTrashPlan.h"
#import "SCStorage.h"
#import "SCRecovery.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const int DirFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
static BOOL HostedOptIn(void){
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
static BOOL Local(int fd){struct statfs fs;return fd>=0&&fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL);}
static BOOL SameNode(struct stat a,struct stat b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_mode==b.st_mode;}
static int BoundDirectory(int parent,const char *name,struct stat *result){
    struct stat named;int fd=openat(parent,name,DirFlags);
    if(fd<0||fstat(fd,result)!=0||!Local(fd)||fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)!=0||
       !SameNode(*result,named)||!S_ISDIR(named.st_mode)){if(fd>=0)close(fd);return -1;}
    return fd;
}
static int OpenLocalDirectory(NSString *path){
    if(!path.isAbsolutePath)return -1;
    int fd=open("/",DirFlags);if(fd<0||!Local(fd)){if(fd>=0)close(fd);return -1;}
    for(NSString *part in path.pathComponents){
        if([part isEqual:@"/"])continue;
        if([part isEqual:@"."]||[part isEqual:@".."]||[part containsString:@"/"]){close(fd);return -1;}
        struct stat st;int child=BoundDirectory(fd,part.fileSystemRepresentation,&st);
        close(fd);if(child<0)return -1;fd=child;
    }
    return fd;
}
static int Fail(const char *step){fprintf(stderr,"Production folder Trash acceptance failed at %s; no retry or cleanup.\n",step);return 1;}
static BOOL NewFile(int directory,const char *name,const char *data,struct stat *stored){
    int fd=openat(directory,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return NO;
    size_t n=strlen(data);struct stat named;
    BOOL ok=write(fd,data,n)==(ssize_t)n&&fsync(fd)==0&&fstat(fd,stored)==0&&
        S_ISREG(stored->st_mode)&&stored->st_uid==getuid()&&stored->st_nlink==1&&stored->st_size==(off_t)n&&
        fstatat(directory,name,&named,AT_SYMLINK_NOFOLLOW)==0&&SameNode(*stored,named);
    close(fd);return ok;
}
static int Run(void){
    if(!HostedOptIn())return Fail("hosted opt-in");
    char temporary[]="/private/tmp/sysclean-production-folder-ci-XXXXXX";
    struct stat baseIdentity,folderIdentity,subIdentity,one,two,now;
    int tmp=-1,base=-1,folder=-1,sub=-1,trash=-1,moved=-1,movedSub=-1;
    const char *step="create private synthetic fixture";
    int rc=1;
    NSString *basePath=nil,*name=nil,*path=nil,*home=nil,*destination=nil;
    NSArray *policy=nil,*rows=nil,*results=nil;
    NSDictionary *row=nil,*plan=nil,*recovery=nil;
    SCCancellationToken *token=[SCCancellationToken new];
    tmp=OpenLocalDirectory(@"/private/tmp");
    if(tmp<0||!mkdtemp(temporary))goto done;
    basePath=[NSString stringWithUTF8String:temporary];
    base=BoundDirectory(tmp,basePath.lastPathComponent.fileSystemRepresentation,&baseIdentity);
    if(base<0||baseIdentity.st_uid!=getuid()||(baseIdentity.st_mode&0777)!=0700)goto done;
    name=[@"SysClean-CI-folder-" stringByAppendingString:NSUUID.UUID.UUIDString];
    path=[basePath stringByAppendingPathComponent:name];
    if(mkdirat(base,name.fileSystemRepresentation,0700)!=0)goto done;
    folder=BoundDirectory(base,name.fileSystemRepresentation,&folderIdentity);
    if(folder<0||folderIdentity.st_uid!=getuid()||(folderIdentity.st_mode&0777)!=0700||
       mkdirat(folder,"sub",0700)!=0)goto done;
    sub=BoundDirectory(folder,"sub",&subIdentity);
    if(sub<0||subIdentity.st_uid!=getuid()||(subIdentity.st_mode&0777)!=0700||
       !NewFile(folder,"one.synthetic","one",&one)||!NewFile(sub,"two.synthetic","two-two",&two))goto done;
    step="verify bundled production defaults domain";
    if(![NSBundle.mainBundle.bundleIdentifier isEqual:@"org.sysclean.mac"]||
       ![NSBundle.mainBundle.executableURL.lastPathComponent isEqual:@"SysCleanMac"])goto done;
    step="verify current ordinary account";
    home=SCCurrentHome();if(!home)goto done;
    step="verify unique destination absence";
    destination=[[home stringByAppendingPathComponent:@".Trash"] stringByAppendingPathComponent:name];
    // No pre-existing entry permitted at the proposed unique name.
    if(lstat(destination.fileSystemRepresentation,&now)==0||errno!=ENOENT){
        fprintf(stderr,"Could not verify absent synthetic destination (errno=%d).\n",errno);goto done;
    }
    step="load current production protection state";
    policy=SCLoadProtections();if(!policy)goto done;
    step="observe exact synthetic folder";
    rows=SCAnalyzeItem([NSURL fileURLWithPath:path isDirectory:YES],token,policy,^(NSString *issue){
        fprintf(stderr,"Synthetic folder observation issue: %s\n",issue.UTF8String);
    });
    row=rows.firstObject;
    if(![row[@"preview"] isEqual:@YES]){
        // Diagnostic only on the exactly generated directory, never user data.
        NSURL *url=[NSURL fileURLWithPath:path isDirectory:YES];id cloud=nil;NSError *resourceError=nil;
        BOOL available=[url getResourceValue:&cloud forKey:NSURLIsUbiquitousItemKey error:&resourceError];
        fprintf(stderr,"Synthetic root ubiquity metadata: available=%d missing=%d numeric=%d positive=%d error=%d code=%ld secondNative=%d\n",
            available,cloud==nil,[cloud isKindOfClass:NSNumber.class],
            [cloud isKindOfClass:NSNumber.class]&&[cloud boolValue],resourceError!=nil,(long)resourceError.code,
            [NSFileManager.defaultManager isUbiquitousItemAtURL:url]);
    }
    if(rows.count!=1||![row[@"preview"] isEqual:@YES]||![row[@"directory"] isEqual:@YES]||
       ![row[@"descendantFiles"] isEqual:@2]||![row[@"descendantDirectories"] isEqual:@1]||
       ![row[@"bytes"] isEqual:@10]||![row[@"path"] isEqual:path]){
        fprintf(stderr,"Folder observation mismatch: rows=%lu preview=%d directory=%d files=%lu dirs=%lu bytes=%llu pathMatches=%d\n",
            (unsigned long)rows.count,[row[@"preview"] boolValue],[row[@"directory"] boolValue],
            (unsigned long)[row[@"descendantFiles"] unsignedIntegerValue],(unsigned long)[row[@"descendantDirectories"] unsignedIntegerValue],
            [row[@"bytes"] unsignedLongLongValue],[row[@"path"] isEqual:path]);goto done;
    }
    step="verify exact one-item production plan";
    plan=SCTrashPreviewWithToken(rows,[NSSet setWithObject:row[@"id"]],policy,NO,token);
    if(![plan[@"ready"] isEqual:@YES]||![plan[@"canExecute"] isEqual:@YES]||
       [plan[@"targets"] count]!=1||[plan[@"targets"] firstObject]!=row||![plan[@"bytes"] isEqual:@10]){
        fprintf(stderr,"Plan mismatch: ready=%d execute=%d targets=%lu skipped=%lu bytes=%llu; %s\n",
            [plan[@"ready"] boolValue],[plan[@"canExecute"] boolValue],(unsigned long)[plan[@"targets"] count],
            (unsigned long)[plan[@"skipped"] count],[plan[@"bytes"] unsignedLongLongValue],
            [[plan[@"skipped"] firstObject][@"detail"] UTF8String]?:"no skip reason");goto done;
    }
    if(fstatat(base,name.fileSystemRepresentation,&now,AT_SYMLINK_NOFOLLOW)!=0||!SameNode(now,folderIdentity))goto done;
    step="production move with journal";
    results=SCTrashPerformPreview(plan,policy,token);
    if(results.count!=1||![results.firstObject[@"outcome"] isEqual:@"moved"]||
       ![results.firstObject[@"movedBytes"] isEqual:@10]||![results.firstObject[@"recoveryRecorded"] isEqual:@YES]||
       ![results.firstObject[@"journalPersisted"] isEqual:@YES]){
        fprintf(stderr,"Production folder result: %s — %s\n",[results.firstObject[@"outcome"] UTF8String]?: "none",
            [results.firstObject[@"detail"] UTF8String]?: "no detail");goto done;
    }
    step="verify source absent and exact returned destination identity";
    if(fstatat(base,name.fileSystemRepresentation,&now,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT||
       fstat(folder,&now)!=0||!SameNode(now,folderIdentity))goto done;
    trash=OpenLocalDirectory(destination.stringByDeletingLastPathComponent);
    if(trash<0)goto done;
    moved=BoundDirectory(trash,name.fileSystemRepresentation,&now);
    if(moved<0||!SameNode(now,folderIdentity))goto done;
    movedSub=BoundDirectory(moved,"sub",&now);
    if(movedSub<0||!SameNode(now,subIdentity))goto done;
    if(fstatat(moved,"one.synthetic",&now,AT_SYMLINK_NOFOLLOW)!=0||!SameNode(now,one)||now.st_size!=one.st_size||
       fstatat(movedSub,"two.synthetic",&now,AT_SYMLINK_NOFOLLOW)!=0||!SameNode(now,two)||now.st_size!=two.st_size)goto done;
    step="verify durable original path and unique batch";
    recovery=SCRecoveryLookup(destination);
    if(![recovery[@"originalPath"] isEqual:path]||![recovery[@"batch"] isEqual:plan[@"planID"]])goto done;
    printf("Production folder Trash passed: one new synthetic folder, two files, 10 logical bytes; verified source, destination inode, descendant count/identities and recovery record. No real user data or Trash cleanup.\n");
    rc=0;
done:
    for(int fds[7]={movedSub,moved,trash,sub,folder,base,tmp},i=0;i<7;i++)if(fds[i]>=0)close(fds[i]);
    return rc?Fail(step):0;
}
int main(void){@autoreleasepool{return Run();}}
