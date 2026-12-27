#import "SCSystemStorageDiagnostics.h"
#import "SCLocalization.h"
#import <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

// No user-supplied argv, shell, privilege elevation, remote access or writes.
// Never surface raw process output, timestamps, snapshot identifiers or paths.
static const NSUInteger SCSDLimit=256*1024;
typedef NS_ENUM(NSUInteger,SCSDTool){SCSDToolSIP,SCSDToolGatekeeper,SCSDToolVault,SCSDToolSnapshot};
static NSData *SCSDReadTool(SCSDTool tool,SCCancellationToken *token) {
    if(token.isCancelled||getuid()!=geteuid()||geteuid()==0)return nil;
    int descriptors[2];
    if(pipe(descriptors)!=0)return nil;
    // Do not rely on stdout/stderr being open in the parent.
    if(descriptors[0]<=2||descriptors[1]<=2||
       fcntl(descriptors[0],F_SETFL,O_NONBLOCK)==-1||
       fcntl(descriptors[0],F_SETFD,FD_CLOEXEC)==-1||
       fcntl(descriptors[1],F_SETFD,FD_CLOEXEC)==-1){
        close(descriptors[0]);close(descriptors[1]);return nil;
    }
    posix_spawn_file_actions_t actions;
    if(posix_spawn_file_actions_init(&actions)!=0){close(descriptors[0]);close(descriptors[1]);return nil;}
    int fail=posix_spawn_file_actions_adddup2(&actions,descriptors[1],STDOUT_FILENO);
    if(!fail)fail=posix_spawn_file_actions_addclose(&actions,descriptors[0]);
    if(!fail)fail=posix_spawn_file_actions_addclose(&actions,descriptors[1]);
    if(!fail)fail=posix_spawn_file_actions_addopen(&actions,STDERR_FILENO,"/dev/null",O_WRONLY,0);
    if(!fail)fail=posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
    char *sipArgs[]={"csrutil","status",NULL};
    char *gateArgs[]={"spctl","--status",NULL};
    char *vaultArgs[]={"fdesetup","status",NULL};
    char *snapshotArgs[]={"tmutil","listlocalsnapshots","/",NULL};
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C","LC_ALL=C",NULL};
    pid_t pid=0;
    const char *path=NULL;
    char **args=NULL;
    switch(tool){
        case SCSDToolSIP:path="/usr/bin/csrutil";args=sipArgs;break;
        case SCSDToolGatekeeper:path="/usr/sbin/spctl";args=gateArgs;break;
        case SCSDToolVault:path="/usr/bin/fdesetup";args=vaultArgs;break;
        case SCSDToolSnapshot:path="/usr/bin/tmutil";args=snapshotArgs;break;
    }
    if(!path||!args)fail=EINVAL;
    if(!fail)fail=posix_spawn(&pid,path,&actions,NULL,args,env);
    posix_spawn_file_actions_destroy(&actions);
    close(descriptors[1]);
    if(fail){close(descriptors[0]);return nil;}
    NSMutableData *output=[NSMutableData data];
    NSTimeInterval until=NSProcessInfo.processInfo.systemUptime+5;
    BOOL eof=NO,reaped=NO,ok=YES;
    int status=0;
    while(!eof||!reaped){
        if(token.isCancelled||NSProcessInfo.processInfo.systemUptime>=until){ok=NO;break;}
        if(!reaped){
            pid_t r=waitpid(pid,&status,WNOHANG);
            if(r==pid)reaped=YES;
            else if(r<0&&errno!=EINTR){if(errno==ECHILD)reaped=YES;ok=NO;break;}
        }
        if(eof){if(!reaped)usleep(10000);continue;}
        struct pollfd p={descriptors[0],POLLIN,0};
        int r=poll(&p,1,50);
        if(r<0){if(errno==EINTR)continue;ok=NO;break;}
        if(!r)continue;
        if(p.revents&(POLLERR|POLLNVAL)){ok=NO;break;}
        if(p.revents&(POLLIN|POLLHUP)){
            unsigned char buffer[8192];
            ssize_t bytes=read(descriptors[0],buffer,sizeof(buffer));
            if(bytes==0)eof=YES;
            else if(bytes<0){if(errno!=EAGAIN&&errno!=EINTR){ok=NO;break;}}
            else if((NSUInteger)bytes>SCSDLimit-output.length){ok=NO;break;}
            else [output appendBytes:buffer length:(NSUInteger)bytes];
        }
    }
    close(descriptors[0]);
    if(!reaped){
        // Kill only our unreaped child; WNOHANG loop above owns its PID.
        // Reap asynchronously so OS stalls cannot extend the UI deadline.
        kill(pid,SIGKILL);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{
            int ignored=0;while(waitpid(pid,&ignored,0)<0&&errno==EINTR){}
        });
    }
    return ok&&reaped&&eof&&WIFEXITED(status)&&WEXITSTATUS(status)==0&&!token.isCancelled?[output copy]:nil;
}

static NSString *SCSDString(NSData *data){
    if(!data.length||data.length>SCSDLimit)return nil;
    return [[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
}
static NSDictionary *SCSDRow(NSString *name, NSString *detail, BOOL observed, NSString *category){
    return @{@"name":SCL(name),@"path":@"",@"category":category,
             @"detail":detail?:SCL(@"sysdiag.unknown_detail"),
             @"status":SCL(observed?@"management.observed":@"management.unknown"),
             @"risk":SCL(@"management.readonly")};
}
static NSString *SCSDExact(NSData *data,NSString *yes,NSString *no){
    NSString *s=SCSDString(data);
    if([s isEqual:yes])return SCL(@"sysdiag.enabled");
    if([s isEqual:no])return SCL(@"sysdiag.disabled");
    return nil;
}
NSArray<NSDictionary *> *SCSystemStorageRowsFromEvidence(NSData *sip,NSData *gatekeeper,NSData *fileVault,NSData *snapshots){
    NSString *sipState=SCSDExact(sip,@"System Integrity Protection status: enabled.",@"System Integrity Protection status: disabled.");
    NSString *gateState=SCSDExact(gatekeeper,@"assessments enabled",@"assessments disabled");
    NSString *vaultState=SCSDExact(fileVault,@"FileVault is On.",@"FileVault is Off.");
    NSString *plain=SCSDString(snapshots);
    NSArray<NSString *> *lines=[plain componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet];
    BOOL complete=lines.count>0&&([lines.firstObject isEqual:@"Snapshots for volume group containing disk /:"]||
        [lines.firstObject isEqual:@"Snapshots for disk /:"]||[lines.firstObject isEqual:@"Snapshots for volume /:"]);
    NSRegularExpression *pattern=[NSRegularExpression regularExpressionWithPattern:
        @"^com\\.apple\\.TimeMachine\\.[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{6}(\\.local)?$" options:0 error:NULL];
    NSMutableSet<NSString *> *localSnapshots=[NSMutableSet set];
    if(complete){
        for(NSUInteger i=1;i<lines.count;i++){
            NSString *line=[lines[i] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            if(!line.length)continue;
            if(![pattern numberOfMatchesInString:line options:0 range:NSMakeRange(0,line.length)]||[localSnapshots containsObject:line]){complete=NO;break;}
            [localSnapshots addObject:line];
        }
    }
    NSString *snapshotDetail=complete?[NSString stringWithFormat:SCL(@"sysdiag.snapshot_count"),(unsigned long)localSnapshots.count]:SCL(@"sysdiag.snapshot_unknown");
    return @[
        SCSDRow(@"sysdiag.sip",sipState,sipState!=nil,SCCategorySystem),
        SCSDRow(@"sysdiag.gatekeeper",gateState,gateState!=nil,SCCategorySystem),
        SCSDRow(@"sysdiag.filevault",vaultState,vaultState!=nil,SCCategorySystem),
        SCSDRow(@"sysdiag.local_snapshots",snapshotDetail,complete,SCCategoryDisk)
    ];
}
NSArray<NSDictionary *> *SCSystemStorageDiagnostics(SCCancellationToken *token){
    if(![token isMemberOfClass:SCCancellationToken.class]||token.isCancelled)return @[];
    NSData *sip=SCSDReadTool(SCSDToolSIP,token);
    NSData *gate=SCSDReadTool(SCSDToolGatekeeper,token);
    NSData *vault=SCSDReadTool(SCSDToolVault,token);
    NSData *snapshots=SCSDReadTool(SCSDToolSnapshot,token);
    return token.isCancelled?@[]:SCSystemStorageRowsFromEvidence(sip,gate,vault,snapshots);
}
