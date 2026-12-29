#import "SCDeveloperResources.h"
#import "SCMetadataAnalyzer.h"
#import "SCManagementInspector.h"
#import "SCStorage.h"
#import "SCLanguage.h"
#import "SCLocalization.h"
#include <errno.h>
#include <dirent.h>
#include <string.h>
#include <fcntl.h>
#include <math.h>
#include <limits.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/un.h>
#include <unistd.h>

typedef NSDictionary *D;
static NSDictionary *Dict(id x){return [x isKindOfClass:NSDictionary.class]?x:nil;}
static NSArray *Arr(id x){return [x isKindOfClass:NSArray.class]?x:nil;}
static NSString *Str(id x){return [x isKindOfClass:NSString.class]&&[x length]<=1024?x:nil;}
static NSString *Label(id x){NSString *s=Str(x);if(!s.length)return @"";return [[s componentsSeparatedByCharactersInSet:NSCharacterSet.controlCharacterSet] componentsJoinedByString:@" "];}
static NSNumber *Count(id x){if(![x isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)x)==CFBooleanGetTypeID()||[x doubleValue]<0||!isfinite([x doubleValue])||floor([x doubleValue])!=[x doubleValue]||[x doubleValue]>9.0e18)return nil;return x;}
static BOOL Bool(id x){return x&&CFGetTypeID((__bridge CFTypeRef)x)==CFBooleanGetTypeID();}
static BOOL Hex(NSString *s,BOOL image){
    if(image){if(![s hasPrefix:@"sha256:"])return NO;s=[s substringFromIndex:7];}
    if(s.length!=64)return NO;
    return [s rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location==NSNotFound;
}
static BOOL VolumeName(NSString *s){return s.length>0&&s.length<=255&&[s rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-"] invertedSet]].location==NSNotFound&&![s hasPrefix:@"."]&&![s hasPrefix:@"-"];}

// A validation-only lexical split. NSString's stringByStandardizingPath
// consults the filesystem and can strip a valid /private prefix. In
// particular, /private/var/run is quite distinct from opening the /var
// symlink. Reject malformed input; never normalize or resolve it.
static NSArray<NSString *> *BoundComponents(NSString *path){
    if(![path isKindOfClass:NSString.class]||![path hasPrefix:@"/"]||
       path.length<2||![path canBeConvertedToEncoding:NSUTF8StringEncoding]||
       [path lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>=PATH_MAX||
       [path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
    NSArray<NSString *> *parts=[path componentsSeparatedByString:@"/"];
    for(NSUInteger i=1;i<parts.count;i++){
        NSString *part=parts[i];
        if(!part.length||[part isEqual:@"."]||[part isEqual:@".."]||
           [part lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>NAME_MAX||!part.fileSystemRepresentation)return nil;
    }
    return parts;
}
// Each directory component must be an actual directory on the local filesystem.
// This is not an atomic authorization: a same-UID process can still race path
// inspection. Docker's own no-force conflict checks are required separately.
static int OpenBound(NSString *path,BOOL directory,struct stat *observed){
    NSArray<NSString *> *parts=BoundComponents(path);if(!parts)return -1;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    for(NSUInteger i=1;fd>=0&&i<parts.count;i++){
        NSString *part=parts[i];BOOL final=i+1==parts.count;
        int next=openat(fd,part.fileSystemRepresentation,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK|((!final||directory)?O_DIRECTORY:0));
        close(fd);fd=next;
        struct statfs fs;if(fd>=0&&(fstatfs(fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL))){close(fd);fd=-1;}
    }
    if(fd>=0){struct stat st;if(fstat(fd,&st)!=0||(directory?!S_ISDIR(st.st_mode):!S_ISREG(st.st_mode))){close(fd);return -1;}if(observed)*observed=st;}
    return fd;
}
static NSArray *Children(NSString *root){
    int fd=OpenBound(root,YES,NULL);if(fd<0)return nil;
    DIR *dir=fdopendir(fd);if(!dir){close(fd);return nil;}
    NSMutableArray *children=[NSMutableArray array];BOOL ok=YES;struct dirent *entry;
    for(;;){errno=0;entry=readdir(dir);if(!entry){if(errno)ok=NO;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        if(children.count>=4096){ok=NO;break;}
        NSString *name=[[NSString alloc] initWithBytes:entry->d_name length:(NSUInteger)entry->d_namlen encoding:NSUTF8StringEncoding];
        if(!name.length){ok=NO;break;}[children addObject:name];
    }
    closedir(dir);return ok?children.copy:nil;
}
static NSData *SmallMetadata(NSString *path){
    struct stat st;int fd=OpenBound(path,NO,&st);if(fd<0)return nil;
    if(st.st_size<1||st.st_size>1024*1024||st.st_nlink!=1){close(fd);return nil;}
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)st.st_size];
    NSUInteger done=0;while(done<data.length){ssize_t n=read(fd,(char *)data.mutableBytes+done,data.length-done);if(n<=0)break;done+=(NSUInteger)n;}
    struct stat after;BOOL same=fstat(fd,&after)==0&&after.st_size==st.st_size&&after.st_ino==st.st_ino&&after.st_dev==st.st_dev&&after.st_mtimespec.tv_sec==st.st_mtimespec.tv_sec&&after.st_mtimespec.tv_nsec==st.st_mtimespec.tv_nsec;
    close(fd);if(done!=data.length||!same)return nil;
    return data.copy;
}
static NSDictionary *SmallPlist(NSString *path){
    NSData *data=SmallMetadata(path);return data?Dict([NSPropertyListSerialization propertyListWithData:data options:NSPropertyListImmutable format:NULL error:NULL]):nil;
}
static NSString *LimitedNames(NSArray *names){
    if(!names.count)return @"—";
    return [[names subarrayWithRange:NSMakeRange(0,MIN(names.count,8))] componentsJoinedByString:@", "];
}
static NSDictionary *DiskRow(NSString *root,NSString *name,NSString *type,NSString *detail,NSString *bundle,SCCancellationToken *token){
    struct stat st;int fd=OpenBound(root,YES,&st);BOOL directory=fd>=0;
    if(fd<0)fd=OpenBound(root,NO,&st);if(fd<0)return nil;close(fd);
    NSMutableDictionary *r=[@{@"name":Label(name),@"path":root,@"category":SCL(type),@"status":SCL(@"devresource.readonly"),@"detail":detail,@"preview":@NO,@"resourceKind":@"vendor",@"managementBundle":bundle,@"actionLabel":SCL(@"devresource.open_vendor"),@"metadataOnly":@YES} mutableCopy];
    if(directory){
        NSDictionary *report=SCMetadataAnalyze([NSURL fileURLWithPath:root isDirectory:YES],SCMetadataModeSpace,token,0,^(__unused NSString *msg){});
        if(report[@"rootIdentity"]){r[@"bytes"]=report[@"logicalBytes"]?:@0;r[@"allocated"]=report[@"allocatedBytes"]?:@0;if([report[@"partial"] boolValue]||[report[@"cancelled"] boolValue])r[@"status"]=SCL(@"devresource.partial");}
        else r[@"status"]=SCL(@"devresource.partial");
    }else{r[@"bytes"]=@((uint64_t)MAX(st.st_size,0));r[@"allocated"]=@((uint64_t)MAX(st.st_blocks,0)*512);}
    return r.copy;
}
static void AddSim(NSMutableArray *rows,NSString *home,SCCancellationToken *token){
    NSString *deviceRoot=[home stringByAppendingPathComponent:@"Library/Developer/CoreSimulator/Devices"];
    NSMutableDictionary<NSString *,NSMutableArray<NSString *> *> *runtimeDevices=[NSMutableDictionary dictionary];
    for(NSString *device in Children(deviceRoot)){
        if(token.isCancelled)return;
        if(![[NSUUID alloc] initWithUUIDString:device])continue;
        NSString *path=[deviceRoot stringByAppendingPathComponent:device];
        NSDictionary *plist=SmallPlist([path stringByAppendingPathComponent:@"device.plist"]);
        NSString *runtime=Label(plist[@"runtime"]),*model=Label(plist[@"deviceType"]),*name=Str(plist[@"name"])?:device;
        if(runtime.length){NSMutableArray *ids=runtimeDevices[runtime];if(!ids){ids=[NSMutableArray array];runtimeDevices[runtime]=ids;}[ids addObject:device];}
        // Stored plist state is not a live process observation; never treat it
        // as permission to remove a device, runtime or its data.
        NSString *detail=[NSString stringWithFormat:SCL(@"devresource.sim_detail"),runtime.length?runtime:SCL(@"devresource.unknown"),model.length?model:SCL(@"devresource.unknown"),device];
        NSDictionary *r=DiskRow(path,name,@"devresource.sim_device",detail,@"com.apple.iphonesimulator",token);if(r)[rows addObject:r];
        NSString *data=[path stringByAppendingPathComponent:@"data"];
        r=DiskRow(data,name,@"devresource.sim_data",[NSString stringWithFormat:SCL(@"devresource.sim_data_detail"),device],@"com.apple.iphonesimulator",token);if(r)[rows addObject:r];
    }
    for(NSString *runtimeRoot in @[[home stringByAppendingPathComponent:@"Library/Developer/CoreSimulator/Profiles/Runtimes"],@"/Library/Developer/CoreSimulator/Profiles/Runtimes"]){
        for(NSString *name in Children(runtimeRoot)){
            if(token.isCancelled)return;
            if(![name.pathExtension.lowercaseString isEqual:@"simruntime"])continue;
            NSString *path=[runtimeRoot stringByAppendingPathComponent:name];
            NSDictionary *info=SmallPlist([path stringByAppendingPathComponent:@"Contents/Info.plist"]);
            NSString *identifier=Label(info[@"CFBundleIdentifier"]),*version=Label(info[@"CFBundleShortVersionString"]);
            NSArray *refs=[runtimeDevices[identifier] sortedArrayUsingSelector:@selector(compare:)]?:@[];
            NSString *detail=[NSString stringWithFormat:SCL(@"devresource.runtime_detail"),identifier.length?identifier:SCL(@"devresource.unknown"),version.length?version:SCL(@"devresource.unknown")];
            detail=[detail stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"devresource.runtime_refs"),(unsigned long)refs.count,LimitedNames(refs)]];
            NSDictionary *r=DiskRow(path,name,@"devresource.sim_runtime",detail,@"com.apple.dt.Xcode",token);if(r)[rows addObject:r];
        }
    }
}
static void AddVMDiskChildren(NSMutableArray *rows,NSString *root,NSString *vm,NSString *bundle,SCCancellationToken *token,NSUInteger depth,NSUInteger *budget){
    if(depth>4||!*budget||token.isCancelled)return;
    for(NSString *name in Children(root)){
        if(token.isCancelled||!*budget)return;
        (*budget)--;
        NSString *path=[root stringByAppendingPathComponent:name],*ext=name.pathExtension.lowercaseString;
        BOOL disk=[@[@"vmdk",@"vdi",@"hdd",@"qcow2",@"vhd",@"vhdx",@"img",@"raw"] containsObject:ext];
        BOOL snapshots=[name isEqual:@"Snapshots"]||[@[@"vmsn",@"vmsd",@"sav",@"pvs",@"snapshot"] containsObject:ext];
        if(disk||snapshots){
            NSString *detail=[NSString stringWithFormat:SCL(@"devresource.vm_dependency"),vm];
            NSDictionary *r=DiskRow(path,name,disk?@"devresource.vm_disk":@"devresource.vm_snapshot",detail,bundle,token);if(r)[rows addObject:r];
        }
        if(!disk)AddVMDiskChildren(rows,path,vm,bundle,token,depth+1,budget);
    }
}
// Interpret only the hierarchy of documented disk/snapshot/attachment
// elements in a bounded, local VirtualBox .vbox XML configuration. Do not
// follow any referenced paths or parse guest disks. No DTD/entity expansion.
// A configuration is evidence of declared dependencies, not live state.
static NSString *VBoxUUID(id value){
    NSString *s=Str(value);if(!s.length)return nil;if([s hasPrefix:@"{"]&&[s hasSuffix:@"}"]&&s.length==38)s=[s substringWithRange:NSMakeRange(1,36)];
    return [[NSUUID alloc] initWithUUIDString:s].UUIDString;
}
@interface SCVBoxDependencyParser : NSObject<NSXMLParserDelegate>
@property(nonatomic,strong) NSMutableArray<NSDictionary *> *observations;
@property(nonatomic,strong) NSMutableArray<NSString *> *disks,*snapshots;
@property(nonatomic) NSUInteger depth;
@property(nonatomic) BOOL invalid;
@end
@implementation SCVBoxDependencyParser
- (instancetype)init{if((self=[super init])){_observations=[NSMutableArray array];_disks=[NSMutableArray array];_snapshots=[NSMutableArray array];}return self;}
- (void)parser:(NSXMLParser *)parser didStartElement:(NSString *)element namespaceURI:(NSString *)namespaceURI qualifiedName:(NSString *)qualifiedName attributes:(NSDictionary<NSString *,NSString *> *)attributes{
    (void)namespaceURI;(void)qualifiedName;
    if(++self.depth>128||self.observations.count>=1024||(self.depth==1&&![element isEqual:@"VirtualBox"])){self.invalid=YES;[parser abortParsing];return;}
    if([element isEqual:@"HardDisk"]){
        NSString *uuid=VBoxUUID(attributes[@"uuid"]),*parent=self.disks.lastObject?:@"";
        if(!uuid){self.invalid=YES;[parser abortParsing];return;}
        NSString *loc=Str(attributes[@"location"])?:@"";
        // Only show the final name, and whether the path could leave the
        // package (never resolve or open a reference).
        BOOL external=!loc.length||[loc hasPrefix:@"/"]||[loc hasPrefix:@"~"]||[loc.pathComponents containsObject:@".."]||[loc rangeOfString:@":"].location!=NSNotFound||[loc rangeOfCharacterFromSet:[NSCharacterSet characterSetWithRange:NSMakeRange(92,1)]].location!=NSNotFound;
        [self.observations addObject:@{@"kind":@"disk",@"id":uuid,@"parent":parent,@"name":Label(loc.lastPathComponent),@"external":@(external)}];
        [self.disks addObject:uuid];
    }else if([element isEqual:@"Snapshot"]){
        NSString *uuid=VBoxUUID(attributes[@"uuid"]),*parent=self.snapshots.lastObject?:@"";
        if(!uuid){self.invalid=YES;[parser abortParsing];return;}
        [self.observations addObject:@{@"kind":@"snapshot",@"id":uuid,@"parent":parent,@"name":Label(attributes[@"name"])}];
        [self.snapshots addObject:uuid];
    }else if([element isEqual:@"Image"]){
        NSString *uuid=VBoxUUID(attributes[@"uuid"]);
        if(uuid)[self.observations addObject:@{@"kind":@"attachment",@"id":uuid,@"parent":self.snapshots.lastObject?:@"",@"name":@""}];
    }
}
- (void)parser:(__unused NSXMLParser *)parser didEndElement:(NSString *)element namespaceURI:(__unused NSString *)uri qualifiedName:(__unused NSString *)name{
    if(self.depth)self.depth--;
    if([element isEqual:@"HardDisk"]&&self.disks.count)[self.disks removeLastObject];
    if([element isEqual:@"Snapshot"]&&self.snapshots.count)[self.snapshots removeLastObject];
}
@end
static NSArray<NSDictionary *> *VBoxDependencies(NSData *data){
    if(!data.length||data.length>1024*1024)return nil;
    NSString *xml=[[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];if(!xml||[xml rangeOfCharacterFromSet:[NSCharacterSet characterSetWithRange:NSMakeRange(0,1)]].location!=NSNotFound||[xml rangeOfString:@"<!DOCTYPE" options:NSCaseInsensitiveSearch].location!=NSNotFound||[xml rangeOfString:@"<!ENTITY" options:NSCaseInsensitiveSearch].location!=NSNotFound)return nil;
    NSXMLParser *parser=[[NSXMLParser alloc] initWithData:data];parser.shouldResolveExternalEntities=NO;
    SCVBoxDependencyParser *delegate=[SCVBoxDependencyParser new];parser.delegate=delegate;
    return [parser parse]&&!delegate.invalid?delegate.observations.copy:nil;
}
static void AddVBoxDependencies(NSMutableArray *rows,NSString *root,NSString *vm,SCCancellationToken *token,NSUInteger *budget){
    for(NSString *name in Children(root)){
        if(token.isCancelled||!*budget)return;
        if(![name.pathExtension.lowercaseString isEqual:@"vbox"])continue;
        NSString *file=[root stringByAppendingPathComponent:name];NSArray *items=VBoxDependencies(SmallMetadata(file));
        for(NSDictionary *item in items){
            if(token.isCancelled||!*budget)return;(*budget)--;
            NSString *kind=item[@"kind"],*idValue=item[@"id"],*parent=item[@"parent"];
            NSString *detail=SCL(@"devresource.vbox_declared");
            if([kind isEqual:@"attachment"]){
                detail=[detail stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"devresource.vbox_attach"),idValue,parent.length?parent:SCL(@"devresource.vbox_current")]];
            }else{
                detail=[detail stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"devresource.vbox_parent"),idValue,parent.length?parent:SCL(@"devresource.vbox_root")]];
                if([item[@"external"] boolValue])detail=[detail stringByAppendingFormat:@" · %@",SCL(@"devresource.vbox_external")];
            }
            NSString *display=[item[@"name"] length]?item[@"name"]:idValue;
            [rows addObject:@{@"name":[NSString stringWithFormat:@"%@ · %@",Label(vm),display],@"category":SCL([kind isEqual:@"disk"]?@"devresource.vm_disk":[kind isEqual:@"snapshot"]?@"devresource.vm_snapshot":@"devresource.vm_attachment"),@"status":SCL(@"devresource.readonly"),@"detail":detail,@"preview":@NO,@"resourceKind":@"vendor",@"managementBundle":@"org.virtualbox.app.VirtualBox",@"actionLabel":SCL(@"devresource.open_vendor")}];
        }
    }
}
static void AddVM(NSMutableArray *rows,NSString *home,SCCancellationToken *token){
    NSArray *specs=@[
        @[@"Parallels",@"com.parallels.desktop.console"],
        @[@"Virtual Machines.localized",@"com.vmware.fusion"],
        @[@"Library/Containers/com.utmapp.UTM/Data/Documents",@"com.utmapp.UTM"],
        @[@"VirtualBox VMs",@"org.virtualbox.app.VirtualBox"]];
    NSUInteger budget=4096;
    for(NSArray *spec in specs){
        NSString *root=[home stringByAppendingPathComponent:spec[0]];
        for(NSString *vm in Children(root)){
            if(token.isCancelled||!budget)return;
            budget--;
            NSString *path=[root stringByAppendingPathComponent:vm];int fd=OpenBound(path,YES,NULL);if(fd<0)continue;close(fd);
            NSDictionary *r=DiskRow(path,vm,@"devresource.vm",SCL(@"devresource.vm_detail"),spec[1],token);if(r)[rows addObject:r];
            AddVMDiskChildren(rows,path,vm,spec[1],token,0,&budget);
            if([spec[1] isEqual:@"org.virtualbox.app.VirtualBox"])AddVBoxDependencies(rows,path,vm,token,&budget);
        }
    }
}

// The only production paths are Docker Desktop's per-user socket and
// /private/var/run/docker.sock, the physical spelling of /var/run/docker.sock.
// Docker documents a compatibility link from the latter to the former:
// https://docs.docker.com/desktop/setup/install/mac-permission-requirements/
// No use of environment, context settings, arbitrary paths, general realpath,
// or arbitrary symbolic links. Connect only to a nofollow-verified socket.
static int SocketParent(NSString *path,NSString **leaf){
    NSArray<NSString *> *parts=BoundComponents(path);
    if(parts.count<3)return -1;
    NSString *parent=[[parts subarrayWithRange:NSMakeRange(0,parts.count-1)] componentsJoinedByString:@"/"];
    int fd=OpenBound(parent,YES,NULL);if(fd>=0&&leaf)*leaf=parts.lastObject;
    return fd;
}
static BOOL SocketOwner(struct stat s){return s.st_uid==getuid()||s.st_uid==0;}
static BOOL SocketStat(NSString *path,struct stat *out){
    NSString *leaf=nil;int fd=SocketParent(path,&leaf);if(fd<0)return NO;
    struct stat s;BOOL ok=fstatat(fd,leaf.fileSystemRepresentation,&s,AT_SYMLINK_NOFOLLOW)==0&&S_ISSOCK(s.st_mode)&&SocketOwner(s);
    close(fd);if(ok&&out)*out=s;return ok;
}
static NSString *UserDockerSocket(NSString *home){
    return BoundComponents(home)?[home stringByAppendingString:@"/.docker/run/docker.sock"]:nil;
}
static NSString *ResolveDockerSocket(NSString *home,NSString *systemPhysical,NSString *systemAlias,NSString *requested,struct stat *out){
    NSString *user=UserDockerSocket(home);if(!user||!BoundComponents(requested))return nil;
    if([requested isEqual:user])return SocketStat(user,out)?user:nil;
    if(![requested isEqual:systemPhysical]&&![requested isEqual:systemAlias])return nil;
    // Map only the exact documented alias to the physical constant. The
    // alias path itself is never opened or resolved (no /var traversal).
    NSString *leaf=nil;int fd=SocketParent(systemPhysical,&leaf);if(fd<0)return nil;
    struct stat observed;BOOL found=fstatat(fd,leaf.fileSystemRepresentation,&observed,AT_SYMLINK_NOFOLLOW)==0&&SocketOwner(observed);
    if(found&&S_ISSOCK(observed.st_mode)){
        close(fd);if(out)*out=observed;return systemPhysical;
    }
    // Permit one compatibility link ONLY when its exact link bytes are the
    // allowlisted current user's physical socket path. No relative links,
    // path normalization, fallback chains, arbitrary aliases or traversal.
    const char *expected=user.fileSystemRepresentation;char target[PATH_MAX];struct stat after;BOOL matches=NO;
    if(found&&S_ISLNK(observed.st_mode)&&expected){
        ssize_t n=readlinkat(fd,leaf.fileSystemRepresentation,target,sizeof target);
        matches=n>=0&&(size_t)n<sizeof target&&(size_t)n==strlen(expected)&&memcmp(target,expected,(size_t)n)==0&&
            fstatat(fd,leaf.fileSystemRepresentation,&after,AT_SYMLINK_NOFOLLOW)==0&&
            S_ISLNK(after.st_mode)&&after.st_dev==observed.st_dev&&after.st_ino==observed.st_ino&&after.st_uid==observed.st_uid&&
            after.st_ctimespec.tv_sec==observed.st_ctimespec.tv_sec&&after.st_ctimespec.tv_nsec==observed.st_ctimespec.tv_nsec;
    }
    close(fd);
    // Return the verified user socket itself. No connection uses the link,
    // so later replacement of the compatibility link cannot retarget it.
    return matches&&SocketStat(user,out)?user:nil;
}
static NSString *SocketPath(NSString *home,struct stat *out){
    if(getuid()==0||getuid()!=geteuid()||![home isEqual:SCCurrentHome()])return nil;
    NSString *physical=@"/private/var/run/docker.sock",*alias=@"/var/run/docker.sock",*user=UserDockerSocket(home);
    if(!user)return nil;
    NSString *socket=ResolveDockerSocket(home,physical,alias,user,out);
    return socket?:ResolveDockerSocket(home,physical,alias,alias,out);
}
static NSDictionary *SocketIdentity(struct stat st){return @{@"device":@((uint64_t)st.st_dev),@"inode":@((uint64_t)st.st_ino),@"owner":@((uint64_t)st.st_uid)};}
static BOOL SocketMatches(NSString *path,NSDictionary *expected){struct stat current;return SocketStat(path,&current)&&[SocketIdentity(current) isEqual:expected];}
static BOOL WaitIO(int fd,short events,NSTimeInterval deadline,SCCancellationToken *token){
    while(!token.isCancelled&&NSProcessInfo.processInfo.systemUptime<deadline){
        struct pollfd p={fd,events,0};int rc=poll(&p,1,100);
        if(rc>0)return (p.revents&(events|POLLHUP))!=0&&!(p.revents&POLLNVAL);
        if(rc<0&&errno!=EINTR)return NO;
    }return NO;
}
static NSTimeInterval DockerRequestTimeout(NSString *method,NSString *endpoint){
    if([method isEqual:@"DELETE"])return 15.0;
    if([method isEqual:@"GET"]&&([endpoint isEqual:@"/system/df"]||
        [endpoint hasPrefix:@"/containers/json"]||[endpoint hasPrefix:@"/images/json"]))return 20.0;
    return 5.0;
}
// HTTP/1.0 and bounded Content-Length or connection close (reject chunked
// and unknown encodings rather than interpreting truncated results).
static NSDictionary *HTTP(NSString *path,D expected,NSString *method,NSString *endpoint,SCCancellationToken *token){
    if(token.isCancelled||!SocketMatches(path,expected)||path.length>=sizeof(((struct sockaddr_un*)0)->sun_path))return nil;
    int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0)return nil;
    int yes=1;setsockopt(fd,SOL_SOCKET,SO_NOSIGPIPE,&yes,sizeof yes);
    if(fcntl(fd,F_SETFL,O_NONBLOCK)!=0){close(fd);return nil;}
    struct sockaddr_un addr={0};addr.sun_family=AF_UNIX;const char *raw=path.fileSystemRepresentation;
    if(strlen(raw)>=sizeof addr.sun_path){close(fd);return nil;}strlcpy(addr.sun_path,raw,sizeof addr.sun_path);
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+DockerRequestTimeout(method,endpoint);
    int rc=connect(fd,(struct sockaddr *)&addr,sizeof addr);
    if(rc!=0&&errno!=EINPROGRESS&&errno!=EAGAIN){close(fd);return nil;}
    if(!WaitIO(fd,POLLOUT,deadline,token)){close(fd);return nil;}
    int socketError=0;socklen_t len=sizeof(socketError);
    uid_t peerUID;gid_t peerGID;
    if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&socketError,&len)!=0||socketError||getpeereid(fd,&peerUID,&peerGID)!=0||(peerUID!=getuid()&&peerUID!=0)||!SocketMatches(path,expected)){close(fd);return nil;}
    NSData *request=[[NSString stringWithFormat:@"%@ %@ HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",method,endpoint] dataUsingEncoding:NSUTF8StringEncoding];
    NSUInteger sent=0;
    while(sent<request.length&&WaitIO(fd,POLLOUT,deadline,token)){
        ssize_t n=send(fd,(const char *)request.bytes+sent,request.length-sent,0);if(n>0)sent+=(NSUInteger)n;else if(n<0&&errno!=EAGAIN&&errno!=EINTR)break;
    }
    if(sent!=request.length){close(fd);return nil;}
    NSMutableData *response=[NSMutableData data];BOOL ended=NO;char buf[8192];
    while(response.length<=16*1024*1024&&WaitIO(fd,POLLIN,deadline,token)){
        ssize_t n=recv(fd,buf,sizeof buf,0);if(n>0)[response appendBytes:buf length:(NSUInteger)n];else if(n==0){ended=YES;break;}else if(errno!=EAGAIN&&errno!=EINTR)break;
    }
    close(fd);if(!ended||token.isCancelled||response.length>16*1024*1024||!SocketMatches(path,expected))return nil;
    NSData *sep=[@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];NSRange range=[response rangeOfData:sep options:0 range:NSMakeRange(0,response.length)];
    if(range.location==NSNotFound||range.location>65536)return nil;
    NSString *head=[[NSString alloc] initWithData:[response subdataWithRange:NSMakeRange(0,range.location)] encoding:NSASCIIStringEncoding];
    NSArray *lines=[head componentsSeparatedByString:@"\r\n"];NSString *first=lines.firstObject;
    NSArray *parts=[first componentsSeparatedByString:@" "];if(parts.count<2||![@[@"HTTP/1.0",@"HTTP/1.1"] containsObject:parts[0]])return nil;
    NSString *statusString=parts[1];if(statusString.length!=3||[statusString rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location!=NSNotFound)return nil;
    NSInteger status=statusString.integerValue;if(status<100||status>599)return nil;
    NSData *body=[response subdataWithRange:NSMakeRange(NSMaxRange(range),response.length-NSMaxRange(range))];
    BOOL gotLength=NO;
    for(NSUInteger i=1;i<lines.count;i++){
        NSString *line=lines[i];NSRange colon=[line rangeOfString:@":"];if(colon.location==NSNotFound)return nil;
        NSString *key=[[line substringToIndex:colon.location] lowercaseString],*value=[[line substringFromIndex:NSMaxRange(colon)] stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceCharacterSet];
        if([key isEqual:@"transfer-encoding"]||[key isEqual:@"content-encoding"])return nil;
        if([key isEqual:@"content-length"]){if(gotLength||!value.length||value.length>9||[value rangeOfCharacterFromSet:NSCharacterSet.decimalDigitCharacterSet.invertedSet].location!=NSNotFound||value.longLongValue!=(long long)body.length)return nil;gotLength=YES;}
    }
    id object=body.length?[NSJSONSerialization JSONObjectWithData:body options:0 error:NULL]:nil;
    return @{@"status":@(status),@"object":object?:NSNull.null};
}
static id Get(NSString *path,D identity,NSString *endpoint,SCCancellationToken *token){
    NSDictionary *r=HTTP(path,identity,@"GET",endpoint,token);return [r[@"status"] isEqual:@200]?r[@"object"]:nil;
}

static void AddRef(NSMutableSet *refs,NSString *value){if(value.length)[refs addObject:value];}
static void Ref(NSMutableDictionary<NSString *,NSMutableSet *> *map,NSString *key,NSString *value){
    if(!key.length||!value.length)return;NSMutableSet *s=map[key];if(!s){s=[NSMutableSet set];map[key]=s;}AddRef(s,value);
}
static NSDictionary *DockerRow(NSString *kind,NSString *identifier,NSString *name,NSNumber *size,NSString *status,NSString *detail,BOOL candidate,NSDictionary *identity,NSString *engine,NSDictionary *fingerprint,NSArray *refs){
    NSMutableDictionary *r=[@{@"name":Label(name),@"category":SCL([@"devresource.docker_" stringByAppendingString:kind]),@"status":status,@"detail":detail,@"preview":@NO,
        @"resourceKind":@"docker",@"dockerKind":kind,@"dockerID":identifier,@"dockerCandidate":@(candidate),@"dockerEngine":engine?:@"",@"dockerSocketIdentity":identity?:@{},@"dockerFingerprint":fingerprint?:@{},@"dockerRefs":refs?:@[],
        @"actionLabel":SCL(candidate?@"devresource.review_remove":@"devresource.open_vendor"),@"managementBundle":@"com.docker.docker"} mutableCopy];
    if(size)r[@"bytes"]=size;return r.copy;
}
static NSArray *SortedRefs(NSSet *set){return [[set allObjects] sortedArrayUsingSelector:@selector(compare:)]?:@[];}
static NSString *ReferenceText(NSArray *refs){
    if(!refs.count)return @"—";
    NSArray *display=[refs subarrayWithRange:NSMakeRange(0,MIN(refs.count,8))];
    return [display componentsJoinedByString:@", "];
}
static NSString *WithRefs(NSString *detail,NSArray *refs){return [detail stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"devresource.refs"),ReferenceText(refs)]];}

static NSArray *DockerRows(D data){
    NSArray *containers=Arr(data[@"containers"]),*images=Arr(data[@"images"]),*volumes=Arr(Dict(data[@"volumes"])[@"Volumes"]),*networks=Arr(data[@"networks"]);
    NSDictionary *df=Dict(data[@"df"]),*identity=Dict(data[@"identity"]);NSString *engine=Str(data[@"engine"]);
    BOOL complete=containers&&images&&volumes&&networks&&df&&engine.length&&identity&&containers.count<=10000&&images.count<=10000&&volumes.count<=10000&&networks.count<=10000;
    NSMutableDictionary *imageRefs=[NSMutableDictionary dictionary],*volumeRefs=[NSMutableDictionary dictionary],*networkRefs=[NSMutableDictionary dictionary],*parentRefs=[NSMutableDictionary dictionary];
    if(containers.count>10000)containers=nil;
    if(images.count>10000)images=nil;if(volumes.count>10000)volumes=nil;if(networks.count>10000)networks=nil;
    NSMutableSet *ids=[NSMutableSet set];
    for(id item in containers){
        D c=Dict(item);NSString *cid=Str(c[@"Id"]),*iid=Str(c[@"ImageID"]);
        NSArray *mounts=Arr(c[@"Mounts"]);D ns=Dict(Dict(c[@"NetworkSettings"])[@"Networks"]);
        if(!Hex(cid,NO)||!Hex(iid,YES)||!mounts||!ns||!Str(c[@"State"])||[ids containsObject:cid]){complete=NO;continue;}
        [ids addObject:cid];Ref(imageRefs,iid,cid);
        for(id m in mounts){D mount=Dict(m);NSString *type=Str(mount[@"Type"]);if(!type){complete=NO;continue;}
            if([type isEqual:@"volume"]){NSString *name=Str(mount[@"Name"]);if(!VolumeName(name)){complete=NO;continue;}Ref(volumeRefs,name,cid);}}
        for(NSString *n in ns){NSString *nid=Str(Dict(ns[n])[@"NetworkID"]);if(!Hex(nid,NO)){complete=NO;continue;}Ref(networkRefs,nid,cid);}
    }
    [ids removeAllObjects];
    for(id item in images){D image=Dict(item);NSString *iid=Str(image[@"Id"]),*parent=Str(image[@"ParentId"]);if(!Hex(iid,YES)||[ids containsObject:iid]){complete=NO;continue;}[ids addObject:iid];if(parent.length){if(!Hex(parent,YES))complete=NO;else Ref(parentRefs,parent,iid);}}
    for(NSString *identifier in imageRefs)if(![ids containsObject:identifier])complete=NO;
    [ids removeAllObjects];
    for(id item in volumes){NSString *v=Str(Dict(item)[@"Name"]);if(!VolumeName(v)||[ids containsObject:v]){complete=NO;continue;}[ids addObject:v];}
    for(NSString *identifier in volumeRefs)if(![ids containsObject:identifier])complete=NO;
    [ids removeAllObjects];
    for(id item in networks){D n=Dict(item);NSString *nid=Str(n[@"Id"]),*name=Str(n[@"Name"]);if(!Hex(nid,NO)||!name.length||[ids containsObject:nid]){complete=NO;continue;}[ids addObject:nid];}
    for(NSString *identifier in networkRefs)if(![ids containsObject:identifier])complete=NO;
    NSMutableDictionary *volumeUsage=[NSMutableDictionary dictionary],*imageUsage=[NSMutableDictionary dictionary];
    for(id item in Arr(df[@"Volumes"])){D v=Dict(item);NSString *name=Str(v[@"Name"]);if(VolumeName(name)&&Dict(v[@"UsageData"]))volumeUsage[name]=v[@"UsageData"];}
    for(id item in Arr(df[@"Images"])){D i=Dict(item);NSString *iid=Str(i[@"Id"]);if(Hex(iid,YES))imageUsage[iid]=i;}
    NSMutableArray *rows=[NSMutableArray array];
    for(id item in containers){
        D c=Dict(item);NSString *cid=Str(c[@"Id"]),*iid=Str(c[@"ImageID"]),*state=Str(c[@"State"]);
        if(!Hex(cid,NO)||!Hex(iid,YES))continue;
        NSString *name=Str(Arr(c[@"Names"]).firstObject)?:cid;NSNumber *size=Count(c[@"SizeRw"]);
        BOOL stopped=[@[@"exited",@"created"] containsObject:state?:@""];
        NSArray *related=@[iid];
        // A stopped container may still be attached to networks. Removing it
        // detaches only its own endpoints, not the networks; no volumes/binds
        // allowed. Retain exact network IDs so any change invalidates review.
        NSDictionary *ns=Dict(Dict(c[@"NetworkSettings"])[@"Networks"]);
        NSMutableArray *mountNames=[NSMutableArray array],*networkIDs=[NSMutableArray array];
        for(id m in Arr(c[@"Mounts"])){NSString *v=Str(Dict(m)[@"Name"]);if(v.length)[mountNames addObject:v];}
        for(NSString *n in ns){NSString *nid=Str(Dict(ns[n])[@"NetworkID"]);if(nid.length)[networkIDs addObject:nid];}
        [mountNames sortUsingSelector:@selector(compare:)];[networkIDs sortUsingSelector:@selector(compare:)];
        BOOL candidate=complete&&stopped&&Arr(c[@"Mounts"]).count==0&&Count(c[@"Created"])!=nil;
        NSString *detail=[NSString stringWithFormat:SCL(@"devresource.cont_detail"),Label(state),iid,(unsigned long)Arr(c[@"Mounts"]).count,(unsigned long)ns.count];
        detail=[detail stringByAppendingFormat:@" · %@",[NSString stringWithFormat:SCL(@"devresource.mount_refs"),ReferenceText(mountNames),ReferenceText(networkIDs)]];
        [rows addObject:DockerRow(@"container",cid,name,size,SCL(candidate?@"devresource.unused":@"devresource.readonly"),detail,candidate,identity,engine,@{@"image":iid,@"state":state?:@"",@"created":Count(c[@"Created"])?:@0,@"networkIDs":networkIDs},related)];
    }
    for(id item in images){
        D i=Dict(item);NSString *iid=Str(i[@"Id"]);if(!Hex(iid,YES))continue;
        NSArray *tags=Arr(i[@"RepoTags"]),*digests=Arr(i[@"RepoDigests"]);NSArray *refs=SortedRefs(imageRefs[iid]),*children=SortedRefs(parentRefs[iid]);
        D usage=imageUsage[iid];NSNumber *size=Count(usage[@"Size"])?:Count(i[@"Size"]),*shared=Count(usage[@"SharedSize"]),*count=Count(usage[@"Containers"]);
        BOOL knownTags=tags||i[@"RepoTags"]==NSNull.null,knownDigests=digests||i[@"RepoDigests"]==NSNull.null;
        BOOL dangling=knownTags&&knownDigests&&(!tags.count||(tags.count==1&&[tags[0] isEqual:@"<none>:<none>"]))&&!digests.count;
        BOOL candidate=complete&&dangling&&!refs.count&&!children.count&&[count isEqual:@0]&&Count(i[@"Created"])!=nil;
        NSString *name=Str(tags.firstObject)?:iid,*detail=[NSString stringWithFormat:SCL(@"devresource.image_detail"),(unsigned long)refs.count,(unsigned long)children.count,shared?SCFormatBytes(shared):SCL(@"devresource.unknown")];
        [rows addObject:DockerRow(@"image",iid,name,size,SCL(candidate?@"devresource.unused":@"devresource.readonly"),WithRefs(detail,refs),candidate,identity,engine,@{@"created":Count(i[@"Created"])?:@0,@"tags":tags?:@[],@"digests":digests?:@[],@"children":children},refs)];
    }
    for(id item in volumes){
        D v=Dict(item);NSString *name=Str(v[@"Name"]);if(!VolumeName(name))continue;D usage=volumeUsage[name];NSArray *refs=SortedRefs(volumeRefs[name]);NSNumber *size=Count(usage[@"Size"]),*count=Count(usage[@"RefCount"]);
        NSString *detail=[NSString stringWithFormat:SCL(@"devresource.volume_detail"),Label(v[@"Driver"]),(unsigned long)refs.count,count?count.stringValue:SCL(@"devresource.unknown")];
        // Volume API has no stable object ID or conditional delete. A
        // same-name replacement cannot be excluded: use vendor management.
        [rows addObject:DockerRow(@"volume",name,name,size,SCL(@"devresource.readonly"),WithRefs(detail,refs),NO,identity,engine,@{},refs)];
    }
    for(id item in networks){
        D n=Dict(item);NSString *nid=Str(n[@"Id"]),*name=Str(n[@"Name"]);if(!Hex(nid,NO)||!name)continue;
        NSArray *refs=SortedRefs(networkRefs[nid]);NSString *driver=Str(n[@"Driver"]),*scope=Str(n[@"Scope"]);
        BOOL builtin=[@[@"bridge",@"host",@"none"] containsObject:name];
        // Network configuration chains are version-dependent; daemon inspect
        // must confirm no endpoints/config references. Restrict mutation to
        // ordinary non-system local bridge networks with complete flags.
        BOOL candidate=complete&&!builtin&&!refs.count&&[driver isEqual:@"bridge"]&&[scope isEqual:@"local"]&&Bool(n[@"Ingress"])&&![n[@"Ingress"] boolValue]&&Bool(n[@"ConfigOnly"])&&![n[@"ConfigOnly"] boolValue]&&Dict(n[@"ConfigFrom"])&&[Str(Dict(n[@"ConfigFrom"])[@"Network"]) isEqual:@""]&&Str(n[@"Created"]).length;
        for(id other in networks){D config=Dict(Dict(other)[@"ConfigFrom"]);NSString *from=Str(config[@"Network"]);if(!from||[from isEqual:name]||[from isEqual:nid])candidate=NO;}
        NSString *detail=[NSString stringWithFormat:SCL(@"devresource.network_detail"),Label(driver),Label(scope),(unsigned long)refs.count];
        [rows addObject:DockerRow(@"network",nid,name,nil,SCL(candidate?@"devresource.unused":@"devresource.readonly"),WithRefs(detail,refs),candidate,identity,engine,@{@"name":name,@"created":Str(n[@"Created"])?:@""},refs)];
    }
    if(!complete||!df)[rows addObject:@{@"name":@"Docker",@"category":SCL(@"devresource.docker_inventory"),@"status":SCL(@"devresource.partial"),@"detail":SCL(@"devresource.docker_incomplete"),@"preview":@NO}];
    return rows.copy;
}
static NSDictionary *DockerData(NSString *path,D identity,SCCancellationToken *token){
    NSMutableDictionary *data=[@{@"identity":identity} mutableCopy];
    D info=Dict(Get(path,identity,@"/info",token));
    NSString *engine=Str(info[@"ID"]);if(engine.length)data[@"engine"]=engine;
    NSArray *requests=@[@[@"containers",@"/containers/json?all=1&size=1"],@[@"images",@"/images/json?all=1"],@[@"volumes",@"/volumes"],@[@"networks",@"/networks"],@[@"df",@"/system/df"]];
    for(NSArray *spec in requests){if(token.isCancelled)break;id x=Get(path,identity,spec[1],token);if(x)data[spec[0]]=x;}
    // Docker Desktop may proxy a stable socket across engine restarts. The
    // engine identifier must still match after the multi-endpoint snapshot.
    NSString *endID=Str(Dict(Get(path,identity,@"/info",token))[@"ID"]);
    if(!endID.length||![endID isEqual:engine])[data removeObjectForKey:@"engine"];
    return data.copy;
}
static NSString *DeleteEndpoint(D r){
    if(![r[@"dockerCandidate"] isEqual:@YES])return nil;
    NSString *kind=Str(r[@"dockerKind"]),*identifier=Str(r[@"dockerID"]);
    if([kind isEqual:@"container"]&&Hex(identifier,NO))return [NSString stringWithFormat:@"/containers/%@?force=0&v=0&link=0",identifier];
    if([kind isEqual:@"image"]&&Hex(identifier,YES))return [NSString stringWithFormat:@"/images/%@?force=0&noprune=1",identifier];
    if([kind isEqual:@"network"]&&Hex(identifier,NO))return [NSString stringWithFormat:@"/networks/%@",identifier];
    return nil;
}
static BOOL SameCandidate(D a,D b){
    return b&&DeleteEndpoint(a)&&[DeleteEndpoint(a) isEqual:DeleteEndpoint(b)]&&[a[@"dockerEngine"] isEqual:b[@"dockerEngine"]]&&[a[@"dockerSocketIdentity"] isEqual:b[@"dockerSocketIdentity"]]&&[a[@"dockerFingerprint"] isEqual:b[@"dockerFingerprint"]]&&[a[@"dockerRefs"] isEqual:b[@"dockerRefs"]];
}
NSArray<NSDictionary *> *SCDeveloperResourceInventory(NSString *home,SCCancellationToken *token,SCIssueSink issue){
    NSMutableArray *rows=[NSMutableArray array];if(token.isCancelled)return rows;
    AddSim(rows,home,token);AddVM(rows,home,token);
    if(token.isCancelled)return rows;
    struct stat st;NSString *path=SocketPath(home,&st);
    if(!path){[rows addObject:@{@"name":@"Docker",@"category":SCL(@"devresource.docker_inventory"),@"status":SCL(@"devresource.readonly"),@"detail":SCL(@"devresource.docker_unavailable"),@"preview":@NO,@"resourceKind":@"vendor",@"managementBundle":@"com.docker.docker",@"actionLabel":SCL(@"devresource.open_vendor")}];}
    else{D data=DockerData(path,SocketIdentity(st),token);if(!token.isCancelled)[rows addObjectsFromArray:DockerRows(data)];}
    if(issue)issue(SCIncompleteIssue(SCL(@"devresource.inventory_limit")));
    return rows.copy;
}
static BOOL OpenVendor(D row){
    NSString *bundle=Str(row[@"managementBundle"]);
    NSSet *allowed=[NSSet setWithArray:@[@"com.apple.dt.Xcode",@"com.apple.iphonesimulator",@"com.docker.docker",@"com.parallels.desktop.console",@"com.vmware.fusion",@"com.utmapp.UTM",@"org.virtualbox.app.VirtualBox"]];
    NSURL *url=[allowed containsObject:bundle]?[NSWorkspace.sharedWorkspace URLForApplicationWithBundleIdentifier:bundle]:nil;
    return url&&[NSWorkspace.sharedWorkspace openURL:url];
}
static void Notice(NSWindow *parent,NSString *title,NSString *message,void (^refresh)(void)){
    NSAlert *alert=[NSAlert new];alert.messageText=title;alert.informativeText=message;[alert addButtonWithTitle:SCL(@"devresource.ok")];
    [alert beginSheetModalForWindow:parent completionHandler:^(__unused NSModalResponse res){if(refresh)refresh();}];
}
static BOOL ProtectedDocker(NSArray *p,NSString *home){
    if(!p)return YES;
    // No direct resource action if the Docker data envelope is protected.
    // File-level protections cannot map into a VM's opaque resource stores:
    // with any user policy present, defer to Docker's own management UI.
    return p.count>0||SCPathIsProtected([home stringByAppendingPathComponent:@"Library/Containers/com.docker.docker"],p);
}
static NSString *RemoveDocker(D row,SCCancellationToken *token){
    NSString *home=SCCurrentHome();NSArray *policy=SCLoadProtections();
    if(!home||!policy)return SCL(@"devresource.policy_blocked");
    if(policy.count>0)return SCBilingual(
        @"已启用用户保护规则，直接删除 Docker 资源已被禁用；请在 Docker Desktop 中管理资源。",
        @"Active user protection rules disable direct Docker resource removal. Manage these resources in Docker Desktop.");
    if(ProtectedDocker(policy,home)||!SCManagementAllowsOrdinaryMigration(token))return SCL(@"devresource.policy_blocked");
    struct stat st;NSString *path=SocketPath(home,&st);D identity=path?SocketIdentity(st):nil;NSString *endpoint=DeleteEndpoint(row);
    if(!path||!endpoint||![identity isEqual:row[@"dockerSocketIdentity"]])return SCL(@"devresource.changed");
    D snapshot=DockerData(path,identity,token);D fresh=nil;
    for(D r in DockerRows(snapshot))if([r[@"dockerID"] isEqual:row[@"dockerID"]]&&[r[@"dockerKind"] isEqual:row[@"dockerKind"]]){fresh=r;break;}
    if(!SameCandidate(row,fresh)||![SCLoadProtections() isEqual:policy]||token.isCancelled)return SCL(@"devresource.changed");
    if([row[@"dockerKind"] isEqual:@"network"]){
        D net=Dict(Get(path,identity,[NSString stringWithFormat:@"/networks/%@",row[@"dockerID"]],token));
        if(![net[@"Id"] isEqual:row[@"dockerID"]]||![net[@"Created"] isEqual:fresh[@"dockerFingerprint"][@"created"]]||!Dict(net[@"Containers"])||[Dict(net[@"Containers"]) count])return SCL(@"devresource.changed");
    }
    // One explicit ID, never prune/force/cascade. A daemon conflict remains
    // a rejection; lost response remains uncertain; no automatic retry.
    if(![SCLoadProtections() isEqual:policy]||!SCManagementAllowsOrdinaryMigration(token)||!SocketMatches(path,identity))return SCL(@"devresource.policy_blocked");
    if(![Str(Dict(Get(path,identity,@"/info",token))[@"ID"]) isEqual:row[@"dockerEngine"]])return SCL(@"devresource.changed");
    // Dedicated non-filesystem history records. Pending is persisted before
    // request. An interrupted pending record is for human review, not replay.
    NSString *attempt=NSUUID.UUID.UUIDString;
    NSDictionary *base=@{@"page":SCPageDeveloper,@"timestamp":SCHistoryTimestampNow(),@"count":@1,@"detail":[NSString stringWithFormat:@"Docker %@ %@ · %@",row[@"dockerKind"],row[@"dockerID"],attempt]};
    NSMutableDictionary *pending=[base mutableCopy];pending[@"outcome"]=@"pending";pending[@"result"]=SCL(@"devresource.history_pending");
    if(!SCAppendHistory(pending,NULL))return SCL(@"devresource.history_blocked");
    D response=HTTP(path,identity,@"DELETE",endpoint,token);
    NSNumber *status=response[@"status"];BOOL success=[status isEqual:@200]||[status isEqual:@204];
    NSString *message=!response?SCL(@"devresource.uncertain"):success?SCL(@"devresource.removed"):[NSString stringWithFormat:SCL(@"devresource.failed"),(long)status.integerValue];
    NSMutableDictionary *finish=[base mutableCopy];finish[@"timestamp"]=SCHistoryTimestampNow();finish[@"outcome"]=!response?@"uncertain":success?@"succeeded":@"failed";finish[@"result"]=message;
    if(!SCAppendHistory(finish,NULL))message=[message stringByAppendingFormat:@"\n%@",SCL(@"devresource.history_unconfirmed")];
    return message;
}
BOOL SCDeveloperResourceManage(NSWindow *parent,D row,void (^refresh)(void)){
    if(!Str(row[@"resourceKind"]))return NO;
    if(!parent)return YES;
    static BOOL removing=NO;
    if(removing){Notice(parent,SCL(@"devresource.review_title"),SCL(@"devresource.busy"),nil);return YES;}
    if(!DeleteEndpoint(row)){
        NSAlert *a=[NSAlert new];a.messageText=SCL(@"devresource.vendor_title");a.informativeText=[NSString stringWithFormat:@"%@\n\n%@\n%@",Label(row[@"name"]),Label(row[@"detail"]),SCL(@"devresource.vendor_note")];
        [a addButtonWithTitle:SCL(@"devresource.cancel")];[a addButtonWithTitle:SCL(@"devresource.open_vendor")];
        [a beginSheetModalForWindow:parent completionHandler:^(NSModalResponse res){if(res==NSAlertSecondButtonReturn&&!OpenVendor(row))Notice(parent,SCL(@"devresource.vendor_title"),SCL(@"devresource.vendor_missing"),nil);}];return YES;
    }
    NSString *identifier=Str(row[@"dockerID"]);NSAlert *review=[NSAlert new];review.messageText=SCL(@"devresource.review_title");
    review.informativeText=[NSString stringWithFormat:@"%@\n%@\n%@\n%@",Label(row[@"name"]),identifier,Label(row[@"detail"]),SCL(@"devresource.remove_warning")];
    [review addButtonWithTitle:SCL(@"devresource.cancel")];[review addButtonWithTitle:SCL(@"devresource.continue")];
    [review beginSheetModalForWindow:parent completionHandler:^(NSModalResponse res){
        if(res!=NSAlertSecondButtonReturn)return;
        NSAlert *confirm=[NSAlert new];confirm.messageText=SCL(@"devresource.confirm_title");
        confirm.informativeText=[NSString stringWithFormat:@"%@\n%@",identifier,SCL(@"devresource.confirm_note")];
        [confirm addButtonWithTitle:SCL(@"devresource.cancel")];[confirm addButtonWithTitle:SCL(@"devresource.remove")];
        [confirm beginSheetModalForWindow:parent completionHandler:^(NSModalResponse result){
            if(result!=NSAlertSecondButtonReturn||removing)return;
            removing=YES;
            // Modal progress prevents a concurrent selection or repeated
            // click while the one authorized ID is being revalidated.
            NSAlert *progress=[NSAlert new];progress.messageText=SCL(@"devresource.review_title");progress.informativeText=SCL(@"devresource.rechecking");
            NSButton *stop=[progress addButtonWithTitle:SCL(@"devresource.cancel")];stop.enabled=NO;SCCancellationToken *token=[SCCancellationToken new];
            [progress beginSheetModalForWindow:parent completionHandler:^(NSModalResponse r){if(r==NSAlertFirstButtonReturn)[token cancel];}];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                NSString *message=RemoveDocker(row,token);
                dispatch_async(dispatch_get_main_queue(),^{removing=NO;if(progress.window.sheetParent)[parent endSheet:progress.window returnCode:NSModalResponseStop];Notice(parent,SCL(@"devresource.result"),message,refresh);});
            });
        }];
    }];return YES;
}
#ifdef SC_DEVELOPER_RESOURCE_TESTING
NSArray *SCTestDockerRows(NSDictionary *data){return DockerRows(data);}
NSString *SCTestDockerDeleteEndpoint(NSDictionary *row){return DeleteEndpoint(row);}
BOOL SCTestDockerSameCandidate(NSDictionary *before,NSDictionary *after){return SameCandidate(before,after);}
NSArray<NSDictionary *> *SCTestVBoxDependencies(NSData *data){return VBoxDependencies(data);}
NSDictionary *SCTestDockerResolveSocket(NSString *home,NSString *physical,NSString *alias,NSString *requested){
    struct stat observed;NSString *path=ResolveDockerSocket(home,physical,alias,requested,&observed);
    return path?@{@"path":path,@"identity":SocketIdentity(observed)}:nil;
}
NSTimeInterval SCTestDockerRequestTimeout(NSString *method,NSString *endpoint);
NSTimeInterval SCTestDockerRequestTimeout(NSString *method,NSString *endpoint){return DockerRequestTimeout(method,endpoint);}
#endif
