#import "SCManagementInspector.h"
#import "SCLocalization.h"
#import <CoreFoundation/CoreFoundation.h>
#import <dispatch/dispatch.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/wait.h>
#include <unistd.h>

static const NSUInteger SCMLimit = 2 * 1024 * 1024;
static const NSUInteger SCMMaxProfiles = 256;
static const NSUInteger SCMMaxPayloads = 1024;
static NSDictionary *SCMRow(NSString *name, NSString *detail, NSString *status) {
    return @{@"name":name, @"path":@"", @"category":SCCategorySystem,
             @"detail":detail, @"status":status, @"risk":SCL(@"management.readonly")};
}
static NSArray *SCMArray(id obj) {return [obj isKindOfClass:NSArray.class] ? obj : nil;}
static NSDictionary *SCMDict(id obj) {return [obj isKindOfClass:NSDictionary.class] ? obj : nil;}
static NSString *SCMString(id obj) {return [obj isKindOfClass:NSString.class] ? obj : nil;}
// Organization labels only; never return identifiers, contact, URL path,
// username, certificate, profile description or any raw payload.
static NSString *SCMOrganization(id value) {
    NSString *s=SCMString(value);
    s=[s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    if(!s.length||s.length>96)return nil;
    NSMutableCharacterSet *allowed=[NSMutableCharacterSet letterCharacterSet];
    [allowed formUnionWithCharacterSet:NSCharacterSet.decimalDigitCharacterSet];
    [allowed addCharactersInString:@" .,&()'-"];
    if([s rangeOfCharacterFromSet:allowed.invertedSet].location!=NSNotFound)return nil;
    return s;
}
static NSString *SCMHost(NSString *input) {
    if(!input.length||input.length>2048)return nil;
    NSURLComponents *parts=[NSURLComponents componentsWithString:input];
    if(![parts.scheme.lowercaseString isEqual:@"https"]||parts.user||parts.password)return nil;
    NSString *host=parts.host;
    if(!host.length || host.length>253)return nil;
    NSCharacterSet *allowed=[NSCharacterSet characterSetWithCharactersInString:
        @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"];
    if([host rangeOfCharacterFromSet:allowed.invertedSet].location!=NSNotFound)return nil;
    return host;
}
static void SCMEnrollment(NSData *data, NSMutableArray *rows) {
    NSString *s=data.length<=SCMLimit?[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding]:nil;
    NSString *dep=nil,*mdm=nil,*host=nil;
    for(NSString *line in [s componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]){
        if([line isEqual:@"Enrolled via DEP: Yes"])dep=SCL(@"management.yes");
        if([line isEqual:@"Enrolled via DEP: No"])dep=SCL(@"management.no");
        if([line isEqual:@"MDM enrollment: Yes"])mdm=SCL(@"management.yes");
        if([line isEqual:@"MDM enrollment: Yes (User Approved)"])mdm=SCL(@"management.approved");
        if([line isEqual:@"MDM enrollment: No"])mdm=SCL(@"management.no");
        if([line hasPrefix:@"MDM server: "])host=SCMHost([line substringFromIndex:12]);
        if([line hasPrefix:@"MDM Server: "])host=SCMHost([line substringFromIndex:12]);
    }
    NSString *unknown=SCL(@"management.unknown"),*observed=SCL(@"management.observed");
    [rows addObject:SCMRow(SCL(@"management.dep"),dep?:unknown,dep?observed:unknown)];
    [rows addObject:SCMRow(SCL(@"management.mdm"),mdm?:unknown,mdm?observed:unknown)];
    if(host)[rows addObject:SCMRow(SCL(@"management.server"),host,observed)];
}
// Strict Boolean values only. A configured restriction is not proof of the
// effective result at runtime. Unknown keys are never displayed as raw data.
static BOOL SCMFalse(id value) {
    return [value isKindOfClass:NSNumber.class] &&
        CFGetTypeID((__bridge CFTypeRef)value)==CFBooleanGetTypeID() && ![value boolValue];
}
static void SCMPayload(NSDictionary *payload,NSString *source,NSMutableArray *rows) {
    NSString *type=SCMString(payload[@"PayloadType"]);
    // The CLI may label a profile item with the ProfileItem* field names.
    if(!type)type=SCMString(payload[@"ProfileItemType"]);
    if(!type.length)return;
    NSDictionary *content=SCMDict(payload[@"PayloadContent"])?:SCMDict(payload[@"ProfileItemContent"])?:payload;
    if([type isEqual:@"com.apple.applicationaccess"]){
        NSDictionary *keys=@{@"allowCamera":@"management.camera",
            @"allowScreenShot":@"management.screenshots",
            @"allowActivityContinuation":@"management.handoff",
            @"allowCloudPhotoLibrary":@"management.photos",
            @"allowCloudDocumentSync":@"management.cloudsync",
            @"allowAirDrop":@"management.airdrop"};
        for(NSString *key in [[keys allKeys] sortedArrayUsingSelector:@selector(compare:)])
            if(SCMFalse(content[key]))[rows addObject:SCMRow(SCL(keys[key]),source,SCL(@"management.configured_off"))];
    }
    if([type isEqual:@"com.apple.appstore"]){
        id v=content[@"restrict-store-require-admin-to-install"];
        if([v isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)v)==CFBooleanGetTypeID() && [v boolValue])
            [rows addObject:SCMRow(SCL(@"management.appstore_admin"),source,SCL(@"management.configured_area"))];
    }
    if([type isEqual:@"com.apple.systemuiserver"]){
        NSDictionary *mount=SCMDict(content[@"mount-controls"]);
        NSArray *external=SCMArray(mount[@"harddisk-external"]);
        for(NSString *flag in @[@"deny",@"read-only",@"authenticate",@"eject"]){
            if([external containsObject:flag])
                [rows addObject:SCMRow(SCL(@"management.external_storage"),source,SCL([@"management.media_" stringByAppendingString:flag]))];
        }
    }
    // These payload types are evidence of configured policy for the area,
    // not assertions that any particular policy value is effective.
    NSDictionary *types=@{@"com.apple.mdm":@"management.payload_mdm",
        @"com.apple.systemuiserver":@"management.payload_media",
        @"com.apple.systempreferences":@"management.payload_preferences",
        @"com.apple.security.firewall":@"management.payload_firewall",
        @"com.apple.TCC.configuration-profile-policy":@"management.payload_privacy",
        @"com.apple.applicationaccess.new":@"management.payload_apps",
        @"com.apple.MCX.FileVault2":@"management.payload_filevault",
        @"com.apple.wifi.managed":@"management.payload_wifi",
        @"com.apple.vpn.managed":@"management.payload_vpn"};
    if(types[type])[rows addObject:SCMRow(SCL(types[type]),source,SCL(@"management.configured_area"))];
}
static void SCMProfiles(NSData *data,NSMutableArray *rows,SCCancellationToken *token) {
    NSDictionary *root=nil;
    if(data.length&&data.length<=SCMLimit)
        root=SCMDict([NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL]);
    NSUInteger n=0,payloads=0;
    BOOL unsupported=NO,incomplete=NO;
    for(id scope in root){
        if(token.isCancelled)return;
        NSArray *profiles=SCMArray(root[scope]);
        if(!profiles){unsupported=YES;continue;}
        for(id raw in profiles){
            if(token.isCancelled)return;
            if(++n>SCMMaxProfiles){incomplete=YES;break;}
            NSDictionary *profile=SCMDict(raw);
            if(!profile){unsupported=YES;continue;}
            NSString *org=SCMOrganization(profile[@"ProfileOrganization"]?:profile[@"PayloadOrganization"]);
            NSString *level=[scope isEqual:@"_computerLevel"]?SCL(@"management.device_scope"):SCL(@"management.user_scope");
            NSString *source=[NSString stringWithFormat:SCL(@"management.source_format"),level,org?:SCL(@"management.org_unknown")];
            [rows addObject:SCMRow(SCL(@"management.profile"),source,SCL(@"management.observed"))];
            NSArray *items=SCMArray(profile[@"ProfileItems"]?:profile[@"PayloadContent"]);
            if(!items){unsupported=YES;continue;}
            for(id rawItem in items){
                if(token.isCancelled)return;
                if(++payloads>SCMMaxPayloads){incomplete=YES;break;}
                NSDictionary *item=SCMDict(rawItem);
                if(!item){unsupported=YES;continue;}
                SCMPayload(item,source,rows);
            }
            if(incomplete)break;
        }
        if(incomplete)break;
    }
    NSString *detail=!root||unsupported||incomplete?SCL(@"management.profiles_incomplete"):SCL(@"management.profiles_limited");
    [rows addObject:SCMRow(SCL(@"management.visibility"),detail,SCL(@"management.unknown"))];
    [rows addObject:SCMRow(SCL(@"management.effective"),SCL(@"management.effective_detail"),SCL(@"management.unknown"))];
}
NSArray<NSDictionary *> *SCManagementRowsFromEvidence(NSData *enrollment,NSData *configuration,SCCancellationToken *token) {
    if(![token isMemberOfClass:SCCancellationToken.class]||token.isCancelled)return @[];
    NSMutableArray *rows=[NSMutableArray array];
    SCMEnrollment(enrollment,rows);
    SCMProfiles(configuration,rows,token);
    [rows addObject:SCMRow(SCL(@"management.capabilities"),SCL(@"management.capabilities_detail"),SCL(@"management.possible"))];
    return token.isCancelled?@[]:[rows copy];
}
// Fixed argv only. Catalina SDK profiles(1), 2019-06-18 documents status
// enrollment and show configuration with stdout-xml. The latter is limited
// to profiles visible to the current unprivileged user. No shell, no -all,
// no other users, no install/remove/renew/sync/validate, no raw-output files.
typedef NS_ENUM(NSUInteger,SCMTool){SCMToolEnrollment,SCMToolConfiguration,SCMToolOverrides,SCMToolTCP,SCMToolFirewall,SCMToolPackageIDs};
static NSData *SCMReadTool(SCMTool tool,SCCancellationToken *token) {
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
    char *statusArgs[]={"profiles","status","-type","enrollment",NULL};
    char *configArgs[]={"profiles","show","-type","configuration","-output","stdout-xml",NULL};
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C","LC_ALL=C",NULL};
    pid_t pid=0;
    char *overrideArgs[]={"launchctl","print-disabled","system",NULL};
    char *tcpArgs[]={"netstat","-an","-p","tcp",NULL};
    char *firewallArgs[]={"socketfilterfw","--getglobalstate",NULL};
    char *pkgArgs[]={"pkgutil","--pkgs",NULL};
    const char *path=NULL;
    char **args=NULL;
    switch(tool){
        case SCMToolEnrollment:path="/usr/bin/profiles";args=statusArgs;break;
        case SCMToolConfiguration:path="/usr/bin/profiles";args=configArgs;break;
        case SCMToolOverrides:path="/bin/launchctl";args=overrideArgs;break;
        case SCMToolTCP:path="/usr/sbin/netstat";args=tcpArgs;break;
        case SCMToolFirewall:path="/usr/libexec/ApplicationFirewall/socketfilterfw";args=firewallArgs;break;
        case SCMToolPackageIDs:path="/usr/sbin/pkgutil";args=pkgArgs;break;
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
            else if((NSUInteger)bytes>SCMLimit-output.length){ok=NO;break;}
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
// The two additional fixed read-only commands inspect disabled overrides and
// numeric TCP table only. A launchctl override isn't live service status, and
// TCP endpoint addresses, ports, process identities and raw data aren't shown.
NSArray<NSDictionary *> *SCManagementNetworkRowsFromEvidence(NSData *launchOverrides,NSData *tcpTable,SCCancellationToken *token){
    if(![token isMemberOfClass:SCCancellationToken.class]||token.isCancelled)return @[];
    NSMutableArray *rows=[NSMutableArray array];
    NSString *raw=launchOverrides.length<=SCMLimit?[[NSString alloc]initWithData:launchOverrides encoding:NSUTF8StringEncoding]:nil;
    NSDictionary *services=@{@"com.openssh.sshd":@"inspection.parity.ssh",
        @"com.apple.screensharing":@"inspection.parity.screensharing",
        @"com.apple.RemoteDesktop.PrivilegeProxy":@"inspection.parity.ard"};
    for(NSString *label in [services.allKeys sortedArrayUsingSelector:@selector(compare:)]){
        NSString *prefix=[NSString stringWithFormat:@"\"%@\"",label];
        NSString *state=nil;
        for(NSString *line in [raw componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]){
            NSString *item=[line stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if(![item hasPrefix:prefix])continue;
            NSString *suffix=[[item substringFromIndex:prefix.length] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
            if([suffix isEqual:@"=> true"]||[suffix isEqual:@"=> disabled"])state=SCL(@"inspection.parity.override_disabled");
            else if([suffix isEqual:@"=> false"]||[suffix isEqual:@"=> enabled"])state=SCL(@"inspection.parity.override_enabled");
        }
        [rows addObject:SCMRow(SCL(services[label]),state?:SCL(@"inspection.parity.remote_unknown"),state?SCL(@"management.observed"):SCL(@"management.unknown"))];
    }
    raw=tcpTable.length<=SCMLimit?[[NSString alloc]initWithData:tcpTable encoding:NSUTF8StringEncoding]:nil;
    BOOL header=NO,malformed=NO;
    NSUInteger listening=0,connected=0;
    for(NSString *line in [raw componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]){
        if(token.isCancelled)return @[];
        if([line containsString:@"Proto"]&&[line containsString:@"Local Address"]&&[line containsString:@"Foreign Address"]){header=YES;continue;}
        NSArray *fields=[[line componentsSeparatedByCharactersInSet:NSCharacterSet.whitespaceCharacterSet] filteredArrayUsingPredicate:[NSPredicate predicateWithBlock:^BOOL(NSString *item,NSDictionary *bindings){(void)bindings;return item.length>0;}]];
        if(![@[@"tcp",@"tcp4",@"tcp6",@"tcp46"] containsObject:fields.firstObject?:@""])continue;
        if(fields.count<6){malformed=YES;continue;}
        NSString *state=fields[5];
        if([state isEqual:@"LISTEN"])listening++;
        else if([state isEqual:@"ESTABLISHED"])connected++;
        else if(![@[@"CLOSED",@"SYN_SENT",@"SYN_RECEIVED",@"FIN_WAIT_1",@"FIN_WAIT_2",@"CLOSE_WAIT",@"CLOSING",@"LAST_ACK",@"TIME_WAIT"] containsObject:state])malformed=YES;
    }
    BOOL valid=header&&!malformed;
    [rows addObject:SCMRow(SCL(@"inspection.parity.connections"),
        valid?[NSString stringWithFormat:SCL(@"inspection.parity.connection_counts"),(unsigned long)listening,(unsigned long)connected]:SCL(@"inspection.parity.connections_unknown"),
        valid?SCL(@"management.observed"):SCL(@"management.unknown"))];
    return token.isCancelled?@[]:[rows copy];
}
NSDictionary *SCManagementFirewallRowFromEvidence(NSData *data){
    NSString *raw=data.length<=SCMLimit?[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding]:nil;
    NSString *state=[raw stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *key=nil;
    if([state isEqual:@"Firewall is disabled. (State = 0)"])key=@"inspection.parity.firewall_disabled";
    else if([state isEqual:@"Firewall is enabled. (State = 1)"])key=@"inspection.parity.firewall_enabled";
    else if([state isEqual:@"Firewall is enabled. (State = 2)"]||[state isEqual:@"Firewall is set to block all incoming connections. (State = 2)"])key=@"inspection.parity.firewall_blockall";
    return SCMRow(SCL(@"inspection.parity.firewall"),SCL(key?:@"inspection.parity.firewall_unknown"),SCL(key?@"management.observed":@"management.unknown"));
}
BOOL SCManagementOrdinaryActionEvidence(NSData *enrollment,NSData *configuration){
    if(!enrollment.length||enrollment.length>SCMLimit||!configuration.length||configuration.length>SCMLimit)return NO;
    NSString *status=[[NSString alloc]initWithData:enrollment encoding:NSUTF8StringEncoding];
    NSUInteger dep=0,mdm=0;
    for(NSString *line in [status componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]){
        if([line isEqual:@"Enrolled via DEP: No"])dep++;
        else if([line isEqual:@"MDM enrollment: No"])mdm++;
        else if(line.length)return NO;
    }
    if(dep!=1||mdm!=1)return NO;
    NSDictionary *profiles=SCMDict([NSPropertyListSerialization propertyListWithData:configuration options:NSPropertyListImmutable format:NULL error:NULL]);
    if(!profiles)return NO;
    for(id key in profiles){NSArray *entries=SCMArray(profiles[key]);if(!entries||entries.count)return NO;}
    return YES;
}
BOOL SCManagementAllowsOrdinaryMigration(SCCancellationToken *token){
    if(![token isMemberOfClass:SCCancellationToken.class]||token.isCancelled)return NO;
    NSData *enrollment=SCMReadTool(SCMToolEnrollment,token),*configuration=SCMReadTool(SCMToolConfiguration,token);
    return !token.isCancelled&&SCManagementOrdinaryActionEvidence(enrollment,configuration);
}
NSArray<NSDictionary *> *SCInspectManagement(SCCancellationToken *token) {
    if(![token isMemberOfClass:SCCancellationToken.class]||token.isCancelled)return @[];
    NSData *enrollment=SCMReadTool(SCMToolEnrollment,token);
    NSData *configuration=SCMReadTool(SCMToolConfiguration,token);
    NSArray *management=SCManagementRowsFromEvidence(enrollment,configuration,token);
    NSData *overrides=SCMReadTool(SCMToolOverrides,token);
    NSData *tcp=SCMReadTool(SCMToolTCP,token);
    NSData *firewall=SCMReadTool(SCMToolFirewall,token);
    NSArray *network=SCManagementNetworkRowsFromEvidence(overrides,tcp,token);
    return token.isCancelled?@[]:[[management arrayByAddingObjectsFromArray:network] arrayByAddingObject:SCManagementFirewallRowFromEvidence(firewall)];
}

NSArray<NSDictionary *> *SCManagementReceiptRows(NSData *data) {
    NSString *text=data.length<=SCMLimit?[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding]:nil;
    NSMutableArray *rows=[NSMutableArray array];
    NSCharacterSet *safe=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
    NSUInteger omitted=0,seen=0;
    for(NSString *line in [text componentsSeparatedByCharactersInSet:NSCharacterSet.newlineCharacterSet]){
        if(!line.length)continue;
        if(++seen>4096||line.length>192||[line rangeOfCharacterFromSet:safe.invertedSet].location!=NSNotFound){omitted++;continue;}
        [rows addObject:@{@"name":line,@"path":@"",@"category":SCCategoryApplication,@"detail":SCL(@"inspection.actions.pkg_detail"),
            @"status":SCL(@"management.observed"),@"risk":SCL(@"management.readonly")}];
    }
    [rows addObject:@{@"name":SCL(@"inspection.actions.pkg_receipts"),@"path":@"",@"category":SCCategoryScope,
        @"detail":text?[NSString stringWithFormat:SCL(@"inspection.actions.pkg_scope"),(unsigned long)seen,(unsigned long)omitted]:SCL(@"inspection.actions.pkg_unknown"),
        @"status":SCL(text?@"management.observed":@"management.unknown"),@"risk":SCL(@"management.readonly")}];
    return rows;
}
NSArray<NSDictionary *> *SCInspectPackageReceipts(SCCancellationToken *token){
    return token.isCancelled?@[]:SCManagementReceiptRows(SCMReadTool(SCMToolPackageIDs,token));
}
