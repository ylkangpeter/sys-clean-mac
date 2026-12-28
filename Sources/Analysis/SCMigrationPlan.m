#import "SCMigrationPlan.h"
#import "SCMetadataAnalyzer.h"
#import "SCLocalization.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>

@interface SCMigrationFrame : NSObject
@property(nonatomic,readonly) int fd;
@property(nonatomic,copy,readonly) NSString *leaf;
@property(nonatomic,readonly) struct stat st;
- (instancetype)initWithFD:(int)fd leaf:(NSString *)leaf state:(struct stat)st;
@end
@implementation SCMigrationFrame
- (instancetype)initWithFD:(int)fd leaf:(NSString *)leaf state:(struct stat)st {if((self=[super init])){_fd=fd;_leaf=[leaf copy];_st=st;}return self;}
- (void)dealloc{if(_fd>=0)close(_fd);}
@end
static const int MDir=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
static BOOL MSame(struct stat a,struct stat b){return S_ISDIR(a.st_mode)&&S_ISDIR(b.st_mode)&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_mode==b.st_mode;}
static BOOL MLocal(int fd){struct statfs f;return fstatfs(fd,&f)==0&&(f.f_flags&MNT_LOCAL);}
static BOOL MStable(NSArray<SCMigrationFrame *> *chain){for(NSUInteger i=0;i<chain.count;i++){SCMigrationFrame *f=chain[i];struct stat a,b;if(fstat(f.fd,&a)!=0||!MSame(a,f.st)||!MLocal(f.fd))return NO;int n=i?fstatat(chain[i-1].fd,f.leaf.fileSystemRepresentation,&b,AT_SYMLINK_NOFOLLOW):fstatat(AT_FDCWD,"/",&b,AT_SYMLINK_NOFOLLOW);if(n!=0||!MSame(a,b))return NO;}return YES;}
static NSArray<SCMigrationFrame *> *MOpen(NSURL *url){
    if(![url isKindOfClass:NSURL.class]||!url.isFileURL||getuid()==0||geteuid()!=getuid())return nil;
    NSString *path=url.path;if(![path hasPrefix:@"/"]||path.length>4096||[path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
    NSArray *parts=[path componentsSeparatedByString:@"/"];if(parts.count>130)return nil;
    int fd=open("/",MDir);struct stat st;if(fd<0)return nil;if(fstat(fd,&st)!=0||!S_ISDIR(st.st_mode)||!MLocal(fd)){close(fd);return nil;}
    NSMutableArray<SCMigrationFrame *> *chain=[NSMutableArray arrayWithObject:[[SCMigrationFrame alloc]initWithFD:fd leaf:@"/" state:st]];
    for(NSUInteger i=1;i<parts.count;i++){NSString *leaf=parts[i];if(!leaf.length&&i+1==parts.count)continue;if(!leaf.length||[leaf isEqual:@"."]||[leaf isEqual:@".."]||!MStable(chain))return nil;
        int parent=chain.lastObject.fd;struct stat before,after;const char *c=leaf.fileSystemRepresentation;if(!c||fstatat(parent,c,&before,AT_SYMLINK_NOFOLLOW)!=0||!S_ISDIR(before.st_mode))return nil;fd=openat(parent,c,MDir);if(fd<0)return nil;
        if(fstat(fd,&after)!=0||!MSame(before,after)||!MLocal(fd)){close(fd);return nil;}[chain addObject:[[SCMigrationFrame alloc]initWithFD:fd leaf:leaf state:after]];
    }return MStable(chain)?[chain copy]:nil;
}
static BOOL MIdentity(SCFileIdentity *i,struct stat s){return i&&i.fileKind==SCFileKindDirectory&&i.deviceID==(uint64_t)(uint32_t)s.st_dev&&i.inode==(uint64_t)s.st_ino&&i.ownerUID==s.st_uid&&i.mode==(uint32_t)s.st_mode;}
static BOOL MOverlap(NSArray<SCMigrationFrame *> *a,NSArray<SCMigrationFrame *> *b){for(SCMigrationFrame *f in a)if(MSame(f.st,b.lastObject.st))return YES;for(SCMigrationFrame *f in b)if(MSame(f.st,a.lastObject.st))return YES;return NO;}
static BOOL MEmpty(NSArray<SCMigrationFrame *> *chain,BOOL *empty){int fd=openat(chain.lastObject.fd,".",MDir);if(fd<0)return NO;struct stat s;if(fstat(fd,&s)!=0||!MSame(s,chain.lastObject.st)){close(fd);return NO;}DIR *dir=fdopendir(fd);if(!dir){close(fd);return NO;}BOOL ok=YES;*empty=YES;while(1){errno=0;struct dirent *e=readdir(dir);if(!e){if(errno)ok=NO;break;}if(strcmp(e->d_name,".")&&strcmp(e->d_name,"..")){*empty=NO;break;}}if(closedir(dir)!=0)ok=NO;return ok&&MStable(chain);}
static NSDictionary *MRow(NSString *name,NSString *path,NSNumber *bytes,NSString *status,NSString *detail){NSMutableDictionary *r=[@{@"name":name,@"path":path?:@"",@"category":@"category.directory",@"status":status,@"detail":detail,@"risk":SCL(@"broad.risk.none"),@"metadataOnly":@YES,@"preview":@NO} mutableCopy];if(bytes)r[@"bytes"]=bytes;return [r copy];}
static NSDictionary *MResult(NSString *status,NSString *reason,NSArray *rows,NSNumber *bytes,NSNumber *freeBytes,BOOL empty){return @{@"status":status,@"reason":SCL(reason),@"rows":rows?:@[],@"sourceBytes":bytes?:NSNull.null,@"destinationFreeBytes":freeBytes?:NSNull.null,@"destinationEmpty":@(empty),@"copyEnabled":@NO,@"deleteEnabled":@NO,@"metadataOnly":@YES,@"guide":@[SCL(@"migration.guide.prepare"),SCL(@"migration.guide.copy"),SCL(@"migration.guide.configure"),SCL(@"migration.guide.verify"),SCL(@"migration.guide.keep") ]};}
NSDictionary *SCMigrationPlan(NSURL *source,NSURL *destination,SCCancellationToken *token,SCIssueSink issue){
    if(token.isCancelled)return MResult(@"incomplete",@"migration.cancelled",nil,nil,nil,NO);
    NSArray<SCMigrationFrame *> *a=MOpen(source),*b=MOpen(destination);
    if(!a||!b)return MResult(@"not_ready",@"migration.invalid_roots",nil,nil,nil,NO);
    if(MOverlap(a,b))return MResult(@"not_ready",@"migration.overlap",nil,nil,nil,NO);
    BOOL empty=NO;if(!MEmpty(b,&empty))return MResult(@"incomplete",@"migration.destination_unknown",nil,nil,nil,NO);
    if(!empty)return MResult(@"not_ready",@"migration.destination_not_empty",@[MRow(SCL(@"migration.destination"),destination.path,nil,SCL(@"migration.destination_not_empty"),SCL(@"migration.guide.keep"))],nil,nil,NO);
    NSDictionary *report=SCMetadataAnalyze(source,SCMetadataModeSpace,token,1,issue);SCFileIdentity *root=report[@"rootIdentity"];
    if(![root isKindOfClass:SCFileIdentity.class]||!MIdentity(root,a.lastObject.st)||!MStable(a)||!MStable(b)||MOverlap(a,b)||!MEmpty(b,&empty)||!empty||token.isCancelled)return MResult(@"incomplete",@"migration.changed",nil,nil,nil,empty);
    struct statfs fs;if(fstatfs(b.lastObject.fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL)||fs.f_bsize==0||fs.f_bavail>UINT64_MAX/fs.f_bsize)return MResult(@"incomplete",@"migration.destination_unknown",nil,nil,nil,empty);
    uint64_t freeBytes=fs.f_bavail*(uint64_t)fs.f_bsize;NSNumber *size=report[@"logicalBytes"];
    NSArray *rows=@[MRow(SCL(@"migration.source"),source.path,size,SCL([report[@"partial"] boolValue]?@"broad.status.partial":@"broad.status.read_only"),SCL(@"migration.source_logical")),MRow(SCL(@"migration.destination"),destination.path,@(freeBytes),SCL(@"migration.empty_observed"),SCL(@"migration.capacity_observed"))];
    if([report[@"partial"] boolValue]||!size)return MResult(@"incomplete",@"migration.source_partial",rows,size,@(freeBytes),empty);
    if(size.unsignedLongLongValue>freeBytes)return MResult(@"not_ready",@"migration.insufficient_capacity",rows,size,@(freeBytes),empty);
    return MResult(@"ready",@"migration.plan_only",rows,size,@(freeBytes),empty);
}
