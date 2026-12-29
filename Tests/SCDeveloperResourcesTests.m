#import "SCDeveloperResources.h"
FOUNDATION_EXPORT NSTimeInterval SCTestDockerRequestTimeout(NSString *method, NSString *endpoint);
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
static NSString *ID(char c){return [@"" stringByPaddingToLength:64 withString:[NSString stringWithFormat:@"%c",c] startingAtIndex:0];}
static NSDictionary *Row(NSArray *rows,NSString *identifier){for(NSDictionary *r in rows)if([r[@"dockerID"] isEqual:identifier])return r;return nil;}
// Actual local socket inodes in a newly-created private synthetic root;
// never connect to a real Docker daemon, listen, send data or invoke DELETE.
// Leave the fixture to the disposable CI runner rather than recursively
// deleting paths after validation (same-UID races are not eliminated).
static int FixtureSocket(NSString *path){
    struct sockaddr_un address={0};address.sun_family=AF_UNIX;address.sun_len=sizeof address;
    const char *raw=path.fileSystemRepresentation;
    if(!raw||strlen(raw)>=sizeof address.sun_path)return -1;
    strlcpy(address.sun_path,raw,sizeof address.sun_path);
    int fd=socket(AF_UNIX,SOCK_STREAM,0);if(fd<0)return -1;
    if(bind(fd,(struct sockaddr *)&address,sizeof address)!=0){close(fd);return -1;}
    return fd;
}
static BOOL FixtureDir(NSString *path){
    return [NSFileManager.defaultManager createDirectoryAtPath:path withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL];
}
static int SocketTests(void){
    int failures=0;
    char temp[]="/private/tmp/sc-docker-sock-XXXXXX";
    if(!mkdtemp(temp)){perror("mkdtemp fixture");return 1;}
    NSString *root=[NSString stringWithUTF8String:temp];
    for(NSString *scenario in @[@"direct",@"compat",@"unsafe",@"relative",@"chain",@"parent",@"file"]){
        NSString *base=[root stringByAppendingString:[@"/" stringByAppendingString:scenario]];
        NSString *home=[base stringByAppendingString:@"/home"];
        NSString *user=[home stringByAppendingString:@"/.docker/run/docker.sock"];
        NSString *physical=[base stringByAppendingString:@"/private/var/run/docker.sock"];
        NSString *alias=[base stringByAppendingString:@"/var/run/docker.sock"];
        if(!FixtureDir(physical.stringByDeletingLastPathComponent)||!FixtureDir(home)){fprintf(stderr,"Could not create fixture directories.\n");return failures+1;}
        if(![scenario isEqual:@"parent"]&&!FixtureDir(user.stringByDeletingLastPathComponent)){fprintf(stderr,"Could not create synthetic user socket directory.\n");return failures+1;}
        int userFD=-1,systemFD=-1,otherFD=-1;
        if([scenario isEqual:@"direct"]){
            // Real /private/tmp exists alongside the OS /tmp alias. The
            // original stringByStandardizingPath equality guard rejected it.
            userFD=FixtureSocket(user);systemFD=FixtureSocket(physical);
            NSString *trap=[base stringByAppendingString:@"/trap"];
            CHECK(FixtureDir([trap stringByAppendingString:@"/run"]));
            otherFD=FixtureSocket([trap stringByAppendingString:@"/run/docker.sock"]);
            // Even if a lexical alias points elsewhere, the resolver
            // never follows it: exact alias maps to canonical fixed path.
            CHECK(symlink(trap.fileSystemRepresentation,[base stringByAppendingString:@"/var"].fileSystemRepresentation)==0);
            CHECK(userFD>=0&&systemFD>=0&&otherFD>=0);
            NSDictionary *direct=SCTestDockerResolveSocket(home,physical,alias,physical);
            NSDictionary *viaAlias=SCTestDockerResolveSocket(home,physical,alias,alias);
            NSDictionary *perUser=SCTestDockerResolveSocket(home,physical,alias,user);
            CHECK([direct[@"path"] isEqual:physical]);CHECK([viaAlias isEqual:direct]);
            CHECK([perUser[@"path"] isEqual:user]);
            CHECK(perUser&&direct&&![perUser[@"identity"] isEqual:direct[@"identity"]]);
            // Reject lookalike and unnormalized spellings, relative paths,
            // non-allowlisted sockets, symlink path candidates and URLs.
            for(NSString *bad in @[[user stringByAppendingString:@"/"],[base stringByAppendingString:@"//private/var/run/docker.sock"],
               [base stringByAppendingString:@"/private/var/./run/docker.sock"],[base stringByAppendingString:@"/private/var/run/../run/docker.sock"],
               [trap stringByAppendingString:@"/run/docker.sock"],@"var/run/docker.sock",@"tcp://127.0.0.1:2375",@"/var/run/docker.sock"]){
                CHECK(!SCTestDockerResolveSocket(home,physical,alias,bad));
            }
        }else if([scenario isEqual:@"compat"]){
            userFD=FixtureSocket(user);CHECK(userFD>=0);
            CHECK(symlink(user.fileSystemRepresentation,physical.fileSystemRepresentation)==0);
            NSDictionary *direct=SCTestDockerResolveSocket(home,physical,alias,user);
            CHECK(direct&&[direct[@"path"] isEqual:user]);
            CHECK([SCTestDockerResolveSocket(home,physical,alias,alias) isEqual:direct]);
            CHECK([SCTestDockerResolveSocket(home,physical,alias,physical) isEqual:direct]);
        }else if([scenario isEqual:@"unsafe"]||[scenario isEqual:@"relative"]||[scenario isEqual:@"chain"]||[scenario isEqual:@"parent"]){
            NSString *other=[base stringByAppendingString:@"/other.sock"];
            if([scenario isEqual:@"relative"]){
                userFD=FixtureSocket(user);CHECK(userFD>=0);
                CHECK(symlink("../../../home/.docker/run/docker.sock",physical.fileSystemRepresentation)==0);
            }else if([scenario isEqual:@"parent"]){
                NSString *target=[base stringByAppendingString:@"/other-parent"];
                CHECK(FixtureDir([target stringByAppendingString:@"/run"]));
                otherFD=FixtureSocket([target stringByAppendingString:@"/run/docker.sock"]);CHECK(otherFD>=0);
                CHECK(symlink(target.fileSystemRepresentation,[home stringByAppendingString:@"/.docker"].fileSystemRepresentation)==0);
                CHECK(symlink(user.fileSystemRepresentation,physical.fileSystemRepresentation)==0);
                CHECK(!SCTestDockerResolveSocket(home,physical,alias,user));
            }else{
                otherFD=FixtureSocket(other);CHECK(otherFD>=0);
                if([scenario isEqual:@"chain"]){
                    CHECK(symlink(other.fileSystemRepresentation,user.fileSystemRepresentation)==0);
                    CHECK(symlink(user.fileSystemRepresentation,physical.fileSystemRepresentation)==0);
                    CHECK(!SCTestDockerResolveSocket(home,physical,alias,user));
                }else{
                    CHECK(symlink(other.fileSystemRepresentation,physical.fileSystemRepresentation)==0);
                }
            }
            CHECK(!SCTestDockerResolveSocket(home,physical,alias,physical));
            CHECK(!SCTestDockerResolveSocket(home,physical,alias,alias));
        }else{
            int regular=open(user.fileSystemRepresentation,O_CREAT|O_EXCL|O_WRONLY|O_NOFOLLOW,0600);
            CHECK(regular>=0);if(regular>=0)close(regular);
            CHECK(symlink(user.fileSystemRepresentation,physical.fileSystemRepresentation)==0);
            CHECK(!SCTestDockerResolveSocket(home,physical,alias,user));
            CHECK(!SCTestDockerResolveSocket(home,physical,alias,alias));
        }
        if(userFD>=0)close(userFD);if(systemFD>=0)close(systemFD);if(otherFD>=0)close(otherFD);
    }
    return failures;
}
int main(void){@autoreleasepool{
    int failures=0;NSString *cid=ID('a'),*iid=[@"sha256:" stringByAppendingString:ID('b')],*other=[@"sha256:" stringByAppendingString:ID('c')],*nid=ID('d');
    NSDictionary *network=@{@"Id":nid,@"Name":@"isolated-fixture",@"Scope":@"local",@"Driver":@"bridge",@"ConfigOnly":@NO,@"Ingress":@NO,@"ConfigFrom":@{@"Network":@""},@"Created":@"synthetic"};
    NSDictionary *container=@{@"Id":cid,@"ImageID":iid,@"State":@"exited",@"Created":@5,@"Names":@[@"/fixture"],@"SizeRw":@22,@"Mounts":@[],@"NetworkSettings":@{@"Networks":@{}}};
    NSDictionary *usedImage=@{@"Id":iid,@"ParentId":@"",@"Size":@100,@"RepoTags":@[@"example:fixture"],@"RepoDigests":@[],@"Created":@4};
    NSDictionary *freeImage=@{@"Id":other,@"ParentId":@"",@"Size":@200,@"RepoTags":NSNull.null,@"RepoDigests":NSNull.null,@"Created":@3};
    NSDictionary *volume=@{@"Name":@"fixture-volume",@"Driver":@"local"};
    NSMutableDictionary *snapshot=[@{@"engine":@"fixture-daemon",@"identity":@{@"inode":@1},@"containers":@[container],@"images":@[usedImage,freeImage],@"networks":@[network],@"volumes":@{@"Volumes":@[volume]},@"df":@{@"Images":@[@{@"Id":other,@"Size":@200,@"SharedSize":@30,@"Containers":@0},@{@"Id":iid,@"Size":@100,@"SharedSize":@30,@"Containers":@1}],@"Volumes":@[@{@"Name":@"fixture-volume",@"UsageData":@{@"Size":@18,@"RefCount":@0}}]}} mutableCopy];
    NSArray *rows=SCTestDockerRows(snapshot);CHECK(rows.count==5);
    NSDictionary *c=Row(rows,cid),*im=Row(rows,iid),*free=Row(rows,other),*v=Row(rows,@"fixture-volume"),*n=Row(rows,nid);
    CHECK([c[@"bytes"] isEqual:@22]);CHECK([v[@"bytes"] isEqual:@18]);CHECK(!n[@"bytes"]);CHECK(!SCTestDockerDeleteEndpoint(v));CHECK(!SCTestDockerDeleteEndpoint(im));CHECK([im[@"dockerRefs"] containsObject:cid]);
    CHECK(([SCTestDockerDeleteEndpoint(c) isEqual:[NSString stringWithFormat:@"/containers/%@?force=0&v=0&link=0",cid]]));
    CHECK(([SCTestDockerDeleteEndpoint(free) isEqual:[NSString stringWithFormat:@"/images/%@?force=0&noprune=1",other]]));
    CHECK(([SCTestDockerDeleteEndpoint(n) isEqual:[NSString stringWithFormat:@"/networks/%@",nid]]));
    CHECK(SCTestDockerSameCandidate(c,c));
    NSMutableDictionary *changed=[container mutableCopy];changed[@"State"]=@"running";snapshot[@"containers"]=@[changed];
    CHECK(!SCTestDockerDeleteEndpoint(Row(SCTestDockerRows(snapshot),cid)));CHECK(!SCTestDockerSameCandidate(c,Row(SCTestDockerRows(snapshot),cid)));
    changed[@"State"]=@"exited";changed[@"Mounts"]=@[@{@"Type":@"volume",@"Name":@"fixture-volume"}];changed[@"NetworkSettings"]=@{@"Networks":@{@"fixture":@{@"NetworkID":nid}}};
    snapshot[@"containers"]=@[changed];rows=SCTestDockerRows(snapshot);
    CHECK(!SCTestDockerDeleteEndpoint(Row(rows,cid)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,nid)));CHECK([Row(rows,@"fixture-volume")[@"dockerRefs"] containsObject:cid]);
    snapshot[@"containers"]=@[@{@"Id":@"not-an-id"}];rows=SCTestDockerRows(snapshot);CHECK(!SCTestDockerDeleteEndpoint(Row(rows,other)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,nid)));
    snapshot[@"containers"]=@[container];snapshot[@"engine"]=@"different-daemon";rows=SCTestDockerRows(snapshot);CHECK(!SCTestDockerSameCandidate(c,Row(rows,cid)));
    NSMutableDictionary *forged=[c mutableCopy];forged[@"dockerID"]=@"../volumes/anything";CHECK(!SCTestDockerDeleteEndpoint(forged));
    forged=[v mutableCopy];forged[@"dockerCandidate"]=@YES;CHECK(!SCTestDockerDeleteEndpoint(forged));
    [snapshot removeObjectForKey:@"volumes"];rows=SCTestDockerRows(snapshot);CHECK(!SCTestDockerDeleteEndpoint(Row(rows,cid)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,other)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,nid)));
    // Bounded declared VirtualBox chain; parser never opens a disk reference.
    NSString *parent=@"AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",*child=@"BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB",*snap=@"CCCCCCCC-CCCC-CCCC-CCCC-CCCCCCCCCCCC";
    NSString *xml=[NSString stringWithFormat:@"<VirtualBox><Machine><MediaRegistry><HardDisks><HardDisk uuid='%@' location='base.vdi'><HardDisk uuid='%@' location='../outside.vdi'/></HardDisk></HardDisks></MediaRegistry><Snapshot uuid='%@' name='fixture'><StorageControllers><Image uuid='%@'/></StorageControllers></Snapshot></Machine></VirtualBox>",parent,child,snap,child];
    NSArray *deps=SCTestVBoxDependencies([xml dataUsingEncoding:NSUTF8StringEncoding]);CHECK(deps.count==4);
    if(deps.count==4){CHECK([deps[1][@"parent"] isEqual:parent]);CHECK([deps[1][@"external"] boolValue]);CHECK([deps[3][@"parent"] isEqual:snap]);CHECK([deps[3][@"id"] isEqual:child]);}
    CHECK(!SCTestVBoxDependencies([@"<!DOCTYPE VirtualBox [<!ENTITY test SYSTEM 'file:///not-read'>]><VirtualBox>&test;</VirtualBox>" dataUsingEncoding:NSUTF8StringEncoding]));
    CHECK(!SCTestVBoxDependencies([@"<Other/>" dataUsingEncoding:NSUTF8StringEncoding]));
    CHECK(SCTestDockerRequestTimeout(@"GET",@"/system/df")==20.0);
    CHECK(SCTestDockerRequestTimeout(@"GET",@"/containers/json?all=1&size=1")==20.0);
    CHECK(SCTestDockerRequestTimeout(@"GET",@"/images/json?all=1")==20.0);
    CHECK(SCTestDockerRequestTimeout(@"DELETE",@"/containers/abc?force=0&v=0&link=0")==15.0);
    CHECK(SCTestDockerRequestTimeout(@"GET",@"/info")==5.0);
    CHECK(SCTestDockerRequestTimeout(@"GET",@"/volumes")==5.0);
    CHECK(SCTestDockerRequestTimeout(@"GET",@"/networks")==5.0);
    failures+=SocketTests();
    printf("SCDeveloperResourcesTests: %d failures. Local socket inodes only in a private synthetic fixture; no Docker Engine, network, external application or DELETE used.\n",failures);return failures?1:0;
}}
