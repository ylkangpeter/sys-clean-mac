// GitHub-hosted *disposable* runner only. Never invoke the production scanner
// or any cleanup plan. Create exactly one new file in a private synthetic
// directory and test NSFileManager's real Trash API plus exclusive restoration
// of that exact returned inode. Never enumerate or empty Trash, or operate on
// any other Trash entry. Failure leaves the synthetic fixture for inspection.
#import <Foundation/Foundation.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/types.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const int DirectoryFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
static BOOL SameNode(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid&&a.st_mode==b.st_mode;
}
static BOOL LocalFD(int fd){struct statfs fs;return fd>=0&&fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL);}
static BOOL Bound(int parent,const char *name,int fd,struct stat expected){
    struct stat current,named;
    return fd>=0&&fstat(fd,&current)==0&&fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)==0&&
        SameNode(expected,current)&&SameNode(current,named)&&LocalFD(fd);
}
// Fixed absolute path, no symlink traversal. We only ask for directory
// descriptors along a known path (no enumeration).
static int OpenDirectory(NSString *path){
    if(![path hasPrefix:@"/"])return -1;
    NSArray<NSString *> *parts=path.pathComponents;
    int fd=open("/",DirectoryFlags);
    if(fd<0||!LocalFD(fd)){if(fd>=0)close(fd);return -1;}
    for(NSUInteger i=1;i<parts.count;i++){
        NSString *leaf=parts[i];struct stat before,after;
        if(!leaf.length||[leaf isEqual:@"."]||[leaf isEqual:@".."]||[leaf containsString:@"/"]||
           fstatat(fd,leaf.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW)!=0||!S_ISDIR(before.st_mode)){
            close(fd);return -1;
        }
        int child=openat(fd,leaf.fileSystemRepresentation,DirectoryFlags);
        BOOL match=child>=0&&fstat(child,&after)==0&&SameNode(before,after)&&LocalFD(child);
        close(fd);
        if(!match){if(child>=0)close(child);return -1;}
        fd=child;
    }
    return fd;
}
static BOOL HostedOptIn(void){
#if defined(__x86_64__)
    NSDictionary<NSString *,NSString *> *env=NSProcessInfo.processInfo.environment;
    return [env[@"SYSCLEAN_CI_NATIVE_TRASH"] isEqual:@"I_ACCEPT_DISPOSABLE_SYNTHETIC_TRASH"]&&
        [env[@"GITHUB_ACTIONS"] isEqual:@"true"]&&
        [env[@"RUNNER_ENVIRONMENT"] isEqual:@"github-hosted"]&&
        [env[@"RUNNER_OS"] isEqual:@"macOS"]&&
        [env[@"RUNNER_ARCH"] isEqual:@"X64"]&&getuid()==geteuid()&&getuid()!=0;
#else
    return NO;
#endif
}
static int Fail(const char *step){fprintf(stderr,"Native synthetic Trash acceptance failed at %s; no retry or cleanup performed.\n",step);return 1;}
static int Run(void){
    if(!HostedOptIn())return Fail("disposable GitHub-hosted Intel runner opt-in");
    int tmp=OpenDirectory(@"/private/tmp"),fixture=-1,file=-1,destinationParent=-1,chosen=-1,collision=-1;
    char directory[]="/private/tmp/sysclean-native-trash-ci-XXXXXX";
    const char *step="open local temp directory";
    struct stat d,s,now,returned,chosenIdentity,collisionIdentity;int rc=1;
    NSString *generatedName=nil,*sourcePath=nil;
    NSString *base=nil,*returnedPath=nil;NSURL *source=nil,*result=nil;NSError *error=nil;
    if(tmp<0)goto done;
    step="create private unique fixture";if(!mkdtemp(directory))goto done;
    base=[[NSString stringWithUTF8String:directory] lastPathComponent];
    fixture=openat(tmp,base.fileSystemRepresentation,DirectoryFlags);
    if(fixture<0||fstat(fixture,&d)!=0||!S_ISDIR(d.st_mode)||d.st_uid!=getuid()||
       (d.st_mode&0777)!=0700||!Bound(tmp,base.fileSystemRepresentation,fixture,d))goto done;

    step="create exclusive synthetic file";
    generatedName=[NSString stringWithFormat:@"SysClean-CI-fixture-%@.bin",NSUUID.UUID.UUIDString];
    file=openat(fixture,generatedName.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(file<0)goto done;
    const char sample[]="Disposable SysClean native Trash API fixture.";
    if(write(file,sample,sizeof(sample)-1)!=(ssize_t)(sizeof(sample)-1)||fsync(file)!=0||
       fstat(file,&s)!=0||!S_ISREG(s.st_mode)||s.st_uid!=getuid()||s.st_nlink!=1||
       (s.st_mode&0777)!=0600||s.st_size!=(off_t)(sizeof(sample)-1))goto done;

    step="sync synthetic fixture directory";if(fsync(fixture)!=0)goto done;
    step="recheck source binding";
    if(!Bound(tmp,base.fileSystemRepresentation,fixture,d)||!Bound(fixture,generatedName.fileSystemRepresentation,file,s))goto done;
    sourcePath=[[NSString stringWithUTF8String:directory] stringByAppendingPathComponent:generatedName];
    // The OS API is path based: a same-UID adversary could replace the path
    // between the last check and the move. This standalone test is intentionally
    // limited to the newly-created private fixture on an isolated hosted VM.
    source=[NSURL fileURLWithPath:sourcePath isDirectory:NO];
    step="NSFileManager trashItemAtURL";
    if(![[NSFileManager defaultManager] trashItemAtURL:source resultingItemURL:&result error:&error]){
        fprintf(stderr,"Trash API returned %s/%ld\n",error.domain.UTF8String ?: "unknown",(long)error.code);
        goto done;
    }
    step="source removed and held inode intact";
    if(!Bound(tmp,base.fileSystemRepresentation,fixture,d)||
       fstatat(fixture,generatedName.fileSystemRepresentation,&now,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT||
       fstat(file,&now)!=0||!SameNode(s,now)||now.st_size!=s.st_size||now.st_nlink!=1)goto done;
    step="OS-returned destination identity";
    if(!result.isFileURL||!result.path.length||[result.path isEqual:sourcePath]||
       ![result.path hasPrefix:@"/"]||!result.path.lastPathComponent.length)goto done;
    destinationParent=OpenDirectory(result.path.stringByDeletingLastPathComponent);
    if(destinationParent<0||
       fstatat(destinationParent,result.path.lastPathComponent.fileSystemRepresentation,&returned,AT_SYMLINK_NOFOLLOW)!=0||
       !SameNode(s,returned)||returned.st_nlink!=1||returned.st_size!=s.st_size||!S_ISREG(returned.st_mode))goto done;
    returnedPath=result.path.lastPathComponent;
    // Exercise a collision using an exclusively created second synthetic
    // object in our fixture. Existing target must never be overwritten.
    step="create exclusive original-name collision";
    collision=openat(fixture,generatedName.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(collision<0||fstat(collision,&collisionIdentity)||!S_ISREG(collisionIdentity.st_mode))goto done;
    step="exclusive restore refuses same-name collision";
    if(!Bound(tmp,base.fileSystemRepresentation,fixture,d)||!Bound(destinationParent,returnedPath.fileSystemRepresentation,file,s)||
        !Bound(fixture,generatedName.fileSystemRepresentation,collision,collisionIdentity))goto done;
    if(renameatx_np(destinationParent,returnedPath.fileSystemRepresentation,fixture,generatedName.fileSystemRepresentation,RENAME_EXCL)==0||
       errno!=EEXIST||!Bound(destinationParent,returnedPath.fileSystemRepresentation,file,s)||
       !Bound(fixture,generatedName.fileSystemRepresentation,collision,collisionIdentity))goto done;
    step="preserve collision under a distinct synthetic name";
    if(renameatx_np(fixture,generatedName.fileSystemRepresentation,fixture,"fixture-collision",RENAME_EXCL)!=0||
       !Bound(fixture,"fixture-collision",collision,collisionIdentity))goto done;
    step="restore exact inode to original location";
    if(!Bound(destinationParent,returnedPath.fileSystemRepresentation,file,s)||!Bound(tmp,base.fileSystemRepresentation,fixture,d)||
       renameatx_np(destinationParent,returnedPath.fileSystemRepresentation,fixture,generatedName.fileSystemRepresentation,RENAME_EXCL)||
       !Bound(fixture,generatedName.fileSystemRepresentation,file,s))goto done;
    if(fstatat(destinationParent,returnedPath.fileSystemRepresentation,&now,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)goto done;
    close(destinationParent);destinationParent=-1;
    // Repeat the real system Trash move for the very same fixture inode,
    // then restore to a newly-created alternate destination directory.
    step="prepare alternate restore destination";
    if(mkdirat(fixture,"chosen",0700)!=0)goto done;
    chosen=openat(fixture,"chosen",DirectoryFlags);
    if(chosen<0||fstat(chosen,&chosenIdentity)||!Bound(fixture,"chosen",chosen,chosenIdentity))goto done;
    step="move the same synthetic inode again";
    result=nil;error=nil;
    if(!Bound(fixture,generatedName.fileSystemRepresentation,file,s)||
       ![NSFileManager.defaultManager trashItemAtURL:source resultingItemURL:&result error:&error]||
       !result.isFileURL||!result.path.isAbsolutePath||[result.path isEqual:sourcePath]||!result.path.lastPathComponent.length)goto done;
    destinationParent=OpenDirectory(result.path.stringByDeletingLastPathComponent);returnedPath=result.path.lastPathComponent;
    if(destinationParent<0||!Bound(destinationParent,returnedPath.fileSystemRepresentation,file,s)||
       fstatat(fixture,generatedName.fileSystemRepresentation,&now,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)goto done;
    step="restore exact inode to alternate location";
    if(!Bound(tmp,base.fileSystemRepresentation,fixture,d)||!Bound(fixture,"chosen",chosen,chosenIdentity)||
       !Bound(destinationParent,returnedPath.fileSystemRepresentation,file,s)||
       renameatx_np(destinationParent,returnedPath.fileSystemRepresentation,chosen,generatedName.fileSystemRepresentation,RENAME_EXCL)||
       !Bound(chosen,generatedName.fileSystemRepresentation,file,s)||
       fstatat(destinationParent,returnedPath.fileSystemRepresentation,&now,AT_SYMLINK_NOFOLLOW)==0||errno!=ENOENT)goto done;
    printf("Native NSFileManager Trash API passed: one newly-created synthetic inode moved twice, restored to original and chosen locations; same-name conflict refused. No production cleanup plan exercised, no other Trash entries touched.\n");
    rc=0;
done:
    if(collision>=0)close(collision);
    if(chosen>=0)close(chosen);
    if(destinationParent>=0)close(destinationParent);
    if(file>=0)close(file);
    if(fixture>=0)close(fixture);
    if(tmp>=0)close(tmp);
    return rc?Fail(step):0;
}
int main(void){@autoreleasepool{return Run();}}
