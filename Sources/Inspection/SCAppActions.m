#import "SCAppActions.h"
#import "SCInspection.h"
#import "SCStorage.h"
#import "SCManagementInspector.h"
#import "SCLocalization.h"
#import <AppKit/AppKit.h>
#import <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static NSDictionary *activePreview;
void SCAppTrashInvalidatePreview(void){@synchronized(NSFileManager.class){activePreview=nil;}}
BOOL SCAppTrashCandidate(NSDictionary *row){
    return [row[@"category"] isEqual:SCCategoryApplication]&&
        [row[@"inspectionOwner"] isKindOfClass:NSNumber.class]&&[row[@"inspectionOwner"] unsignedLongLongValue]==(uint64_t)geteuid()&&
        [row[@"path"] isKindOfClass:NSString.class]&&[row[@"path"] hasPrefix:@"/Users/"]&&[row[@"path"] hasSuffix:@".app"];
}
static BOOL SCAppNotObservedRunning(NSDictionary *row){
    __block BOOL safe=NO;
    void (^check)(void)=^{
        NSArray *apps=NSWorkspace.sharedWorkspace.runningApplications;
        if(!apps.count)return;
        safe=YES;
        for(NSRunningApplication *app in apps)if([app.bundleIdentifier isEqual:row[@"bundleID"]]||[app.bundleURL.path isEqual:row[@"path"]]){safe=NO;break;}
    };
    if(NSThread.isMainThread)check();else dispatch_sync(dispatch_get_main_queue(),check);
    return safe;
}
// Fixed lsof binary and flags, only the revalidated ordinary user app path.
// stdout and stderr combined: any output, error, timeout or unexpected status
// blocks action. No raw data kept or shown. Visible process state is advisory.
static BOOL SCAppNoOpenEvidence(NSString *path,SCCancellationToken *token){
    if(token.isCancelled||geteuid()==0||getuid()!=geteuid())return NO;
    int fds[2];if(pipe(fds)!=0)return NO;
    if(fds[0]<=2||fds[1]<=2||fcntl(fds[0],F_SETFL,O_NONBLOCK)<0||
       fcntl(fds[0],F_SETFD,FD_CLOEXEC)<0||fcntl(fds[1],F_SETFD,FD_CLOEXEC)<0){
        close(fds[0]);close(fds[1]);return NO;
    }
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions)!=0){close(fds[0]);close(fds[1]);return NO;}
    int err=posix_spawn_file_actions_adddup2(&actions,fds[1],STDOUT_FILENO);
    if(!err)err=posix_spawn_file_actions_adddup2(&actions,fds[1],STDERR_FILENO);
    if(!err)err=posix_spawn_file_actions_addclose(&actions,fds[0]);
    if(!err)err=posix_spawn_file_actions_addclose(&actions,fds[1]);
    if(!err)err=posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
    // lsof -nP avoids hostname and service lookup. A +D operand is a
    // verified absolute pathname, never a command or option supplied by UI.
    char *args[]={"lsof","-nP","+D",(char *)path.fileSystemRepresentation,NULL};
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C","LC_ALL=C",NULL};
    pid_t pid=0;if(!err)err=posix_spawn(&pid,"/usr/sbin/lsof",&actions,NULL,args,env);
    posix_spawn_file_actions_destroy(&actions);close(fds[1]);
    if(err){close(fds[0]);return NO;}
    BOOL eof=NO,reaped=NO,ok=YES;int status=0;
    NSTimeInterval until=NSProcessInfo.processInfo.systemUptime+5;
    while(!eof||!reaped){
        if(token.isCancelled||NSProcessInfo.processInfo.systemUptime>=until){ok=NO;break;}
        if(!reaped){
            pid_t r=waitpid(pid,&status,WNOHANG);
            if(r==pid)reaped=YES;
            else if(r<0&&errno!=EINTR){if(errno==ECHILD)reaped=YES;ok=NO;break;}
        }
        if(eof){if(!reaped)usleep(10000);continue;}
        struct pollfd p={fds[0],POLLIN,0};
        int r=poll(&p,1,50);
        if(r<0){if(errno==EINTR)continue;ok=NO;break;}
        if(!r)continue;
        if(p.revents&(POLLERR|POLLNVAL)){ok=NO;break;}
        if(p.revents&(POLLIN|POLLHUP)){
            unsigned char byte;ssize_t n=read(fds[0],&byte,1);
            if(n>0){ok=NO;break;}
            if(n==0)eof=YES;
            else if(errno!=EAGAIN&&errno!=EINTR){ok=NO;break;}
        }
    }
    close(fds[0]);
    if(!reaped){kill(pid,SIGKILL);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{int ignored;while(waitpid(pid,&ignored,0)<0&&errno==EINTR){}});}
    // lsof documents exit 1 when no requested files are listed; other
    // failures can share that code, hence require clean stderr/stdout as well.
    return ok&&eof&&reaped&&WIFEXITED(status)&&WEXITSTATUS(status)==1;
}
static NSDictionary *SCAppReview(NSDictionary *row,NSArray *protections,SCCancellationToken *token){
    if(token.isCancelled||!SCAppTrashCandidate(row)||!SCManagementAllowsOrdinaryMigration(token)||!SCInspectionVersionRemovalAllowed(row,protections,token))return nil;
    NSDictionary *first=SCInspectionUserAppFingerprint(row,protections,token);
    if(!first||!SCAppNotObservedRunning(row)||!SCAppNoOpenEvidence(row[@"path"],token))return nil;
    NSDictionary *second=SCInspectionUserAppFingerprint(row,protections,token);
    if(!second||![second isEqual:first]||!SCAppNotObservedRunning(row)||token.isCancelled)return nil;
    return second;
}
NSDictionary *SCAppTrashPrepare(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token){
    SCAppTrashInvalidatePreview();
    NSDictionary *review=SCAppReview(row,protections,token);
    if(!review)return nil;
    NSDictionary *preview=@{@"row":[row copy],@"fingerprint":review,@"protections":[protections copy],@"deadline":@(NSProcessInfo.processInfo.systemUptime+120)};
    @synchronized(NSFileManager.class){activePreview=preview;}
    return preview;
}
NSString *SCAppTrashPerformConfirmed(NSDictionary *preview,NSArray<NSString *> *protections,SCCancellationToken *token){
    @synchronized(NSFileManager.class){if(!preview||preview!=activePreview)return @"inspection.actions.refused";activePreview=nil;}
    if(token.isCancelled||![preview[@"protections"] isEqual:protections]||
       NSProcessInfo.processInfo.systemUptime>[preview[@"deadline"] doubleValue])return @"inspection.actions.refused";
    NSDictionary *row=preview[@"row"],*review=SCAppReview(row,protections,token);
    if(!review||![review isEqual:preview[@"fingerprint"]]||token.isCancelled)return @"inspection.actions.refused";
    if(![protections isEqual:SCLoadProtections()])return @"inspection.actions.refused";
    NSString *error=nil;
    SCTrashJournalTransaction *journal=SCTrashJournalBegin(NSUUID.UUID.UUIDString,row[@"path"],&error);
    if(!journal)return @"journal.pending_failed";
    // The app-specific native action performs its own fresh identity checks.
    // A durable pending event does not authorize it or permit retries.
    NSString *result=@"inspection.actions.refused";
    if(!token.isCancelled&&[protections isEqual:SCLoadProtections()]){
        @try{result=SCInspectionMoveConfirmedAppToTrash(row,protections,review,token);}
        @catch(NSException *exception){(void)exception;result=@"inspection.actions.uncertain";}
    }
    NSString *state=([result isEqual:@"inspection.actions.trashed"]||[result isEqual:@"inspection.actions.unindexed"])?@"moved":
        ([result isEqual:@"inspection.actions.refused"]?@"failed":@"uncertain");
    if(!SCTrashJournalFinish(journal,state,0,&error))return @"journal.finish_failed";
    return result;
}
