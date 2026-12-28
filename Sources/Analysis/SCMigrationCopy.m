#import "SCMigrationCopy.h"
#import "SCManagementInspector.h"
#import "SCStorage.h"
#import "SCLocalization.h"
#import "SCTransferMetadata.h"
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/xattr.h>
#include <sys/acl.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

static const int MC_DIR=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
static const NSUInteger MC_MAX_ITEMS=10000,MC_MAX_DEPTH=32;
static const uint64_t MC_MAX_BYTES=64ULL*1024*1024*1024;
@interface MCFrame : NSObject
@property(nonatomic,readonly) int fd;
@property(nonatomic,readonly) struct stat state;
@property(nonatomic,copy,readonly) NSString *name;
- (instancetype)initWithFD:(int)fd state:(struct stat)s name:(NSString *)name;
@end
@implementation MCFrame
- (instancetype)initWithFD:(int)fd state:(struct stat)s name:(NSString *)name{if((self=[super init])){_fd=fd;_state=s;_name=[name copy];}return self;}
- (void)dealloc{if(_fd>=0)close(_fd);}
@end
@interface MCCopySession : NSObject
@property(nonatomic,copy) NSString *destination;
@property(nonatomic,copy) NSString *kind;
@property(nonatomic) BOOL verified;
@property(nonatomic,copy) NSString *generatedName;
@property(nonatomic,copy) NSDictionary<NSString *,NSValue *> *manifest;
@property(nonatomic,strong) NSValue *destinationState;
@property(nonatomic,strong) NSValue *generatedState;
@property(nonatomic,copy) NSArray<NSString *> *protections;
@property(nonatomic) BOOL synthetic;
@property(nonatomic) BOOL canIsolate;
@property(nonatomic) BOOL consumed;
@end
@implementation MCCopySession
@end
static NSValue *MCBox(struct stat s){return [NSValue valueWithBytes:&s objCType:@encode(struct stat)];}
static struct stat MCUnbox(NSValue *v){struct stat s={0};if(v)[v getValue:&s size:sizeof s];return s;}
static BOOL MCObject(struct stat a,struct stat b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid&&a.st_mode==b.st_mode&&a.st_flags==b.st_flags;}
static BOOL MCState(struct stat a,struct stat b){return MCObject(a,b)&&a.st_nlink==b.st_nlink&&a.st_size==b.st_size&&a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec&&a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec&&a.st_birthtimespec.tv_sec==b.st_birthtimespec.tv_sec&&a.st_birthtimespec.tv_nsec==b.st_birthtimespec.tv_nsec;}
static BOOL MCLocal(int fd){struct statfs f;return fstatfs(fd,&f)==0&&(f.f_flags&MNT_LOCAL);}
static BOOL MCSameFS(int a,int b){struct statfs x,y;return fstatfs(a,&x)==0&&fstatfs(b,&y)==0&&!memcmp(&x.f_fsid,&y.f_fsid,sizeof x.f_fsid);}
static BOOL MCName(NSString *n){return [n isKindOfClass:NSString.class]&&n.length&&n.length<=1024&&![n containsString:@"/"]&&![n isEqual:@"."]&&![n isEqual:@".."]&&[n rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;}
static BOOL MCStable(NSArray<MCFrame *> *c){for(NSUInteger i=0;i<c.count;i++){MCFrame *f=c[i];struct stat a,b;if(fstat(f.fd,&a)!=0||!S_ISDIR(a.st_mode)||!MCObject(a,f.state)||!MCLocal(f.fd))return NO;int rc=i?fstatat(c[i-1].fd,f.name.fileSystemRepresentation,&b,AT_SYMLINK_NOFOLLOW):fstatat(AT_FDCWD,"/",&b,AT_SYMLINK_NOFOLLOW);if(rc||!MCObject(a,b))return NO;}return YES;}
static NSArray<MCFrame *> *MCOpen(NSString *path){if(![path hasPrefix:@"/"]||path.length>4096||getuid()==0||getuid()!=geteuid())return nil;NSArray *p=[path componentsSeparatedByString:@"/"];if(p.count>130)return nil;int fd=open("/",MC_DIR);struct stat s;if(fd<0)return nil;if(fstat(fd,&s)||!MCLocal(fd)){close(fd);return nil;}NSMutableArray<MCFrame *> *c=[NSMutableArray arrayWithObject:[[MCFrame alloc]initWithFD:fd state:s name:@"/"]];for(NSUInteger i=1;i<p.count;i++){NSString *leaf=p[i];if(!leaf.length&&i+1==p.count)continue;if(!MCName(leaf)||!MCStable(c))return nil;struct stat a,b;int parent=c.lastObject.fd;const char *n=leaf.fileSystemRepresentation;if(!n||fstatat(parent,n,&a,AT_SYMLINK_NOFOLLOW)||!S_ISDIR(a.st_mode))return nil;fd=openat(parent,n,MC_DIR);if(fd<0)return nil;if(fstat(fd,&b)||!MCObject(a,b)||!MCLocal(fd)){close(fd);return nil;}[c addObject:[[MCFrame alloc]initWithFD:fd state:b name:leaf]];}return MCStable(c)?[c copy]:nil;}
static BOOL MCContains(NSArray<MCFrame *> *c,struct stat target){for(MCFrame *f in c)if(MCObject(f.state,target))return YES;return NO;}
static BOOL MCOrdinary(int fd,struct stat *out){
    struct stat s;NSDictionary *attributes=SCTransferMetadata(fd,&s);
    if(!attributes||s.st_mode&07022||s.st_size<0)return NO;
    if(out)*out=s;return YES;
}
static BOOL MCPlain(int fd,struct stat *out){
    struct stat s;if(!MCOrdinary(fd,&s)||flistxattr(fd,NULL,0,0)!=0)return NO;
    NSData *acl=SCTransferACLDigest(fd);if(!acl||acl.length)return NO;
    if(out)*out=s;return YES;
}
static BOOL MCOverlap(NSArray<MCFrame *> *a,NSArray<MCFrame *> *b){return MCContains(a,b.lastObject.state)||MCContains(b,a.lastObject.state);}
static BOOL MCPrefix(NSString *base,NSString *path){if(!base.length||!path.length)return NO;NSString *a=base.lowercaseString,*b=path.lowercaseString;return [a isEqual:b]||[b hasPrefix:[a stringByAppendingString:@"/"]];}
static BOOL MCCredentialName(NSString *name){NSString *n=name.lowercaseString;if([n hasPrefix:@"."]&&![n isEqual:@".ds_store"])return YES;NSArray *tokens=@[@"credential",@"password",@"secret",@"token",@"keychain",@"privatekey",@"id_rsa",@"id_ed25519",@"login data",@"cookies"];
    for(NSString *part in tokens)if([n containsString:part])return YES;
    return [@[@"pem",@"key",@"p12",@"pfx",@"kdbx",@"mobileconfig",@"app",@"pkg",@"bundle",@"framework",@"sparsebundle",@"dmg",@"appdata"] containsObject:n.pathExtension];}
static BOOL MCAllowedPath(NSString *path,BOOL source,NSString *home,NSString *fixture){
    if(fixture)return MCPrefix(fixture,path)&&![fixture isEqual:path];
    if(source){if(!home)return NO;NSArray *ordinary=@[@"Documents",@"Desktop",@"Downloads",@"Pictures",@"Movies",@"Music",@".npm/_cacache",@"Library/Caches/pip"];for(NSString *rel in ordinary){NSString *root=[home stringByAppendingPathComponent:rel];if(MCPrefix(root,path)){if(path.length<root.length)return NO;NSString *tail=[path substringFromIndex:root.length];for(NSString *part in [tail componentsSeparatedByString:@"/"])if(part.length&&MCCredentialName(part))return NO;return YES;}}return NO;}
    if(home&&MCPrefix(home,path)){for(NSString *rel in @[@"Documents",@"Desktop",@"Downloads",@"Pictures",@"Movies",@"Music"]){NSString *root=[home stringByAppendingPathComponent:rel];if(MCPrefix(root,path)){if(path.length<root.length)return NO;NSString *tail=[path substringFromIndex:root.length];for(NSString *p in [tail componentsSeparatedByString:@"/"])if(p.length&&MCCredentialName(p))return NO;return YES;}}return NO;}
    NSArray *parts=path.pathComponents;if(parts.count<4||![parts[1] isEqual:@"Volumes"])return NO;for(NSUInteger i=3;i<parts.count;i++){NSString *part=[parts[i] lowercaseString];if(MCCredentialName(parts[i])||[@[@"system",@"library",@"applications",@"users",@"private",@"usr",@"bin",@"sbin",@"etc",@"var",@"volumes"] containsObject:part])return NO;}return YES;
}
static BOOL MCPolicy(NSArray *p,NSString *path){return p&& !SCPathIsProtected(path,p)&&!SCProtectionMatchesExtension(path,p);}
static BOOL MCReadNames(int fd,NSMutableArray<NSString *> *names,NSUInteger limit){int clone=openat(fd,".",MC_DIR);if(clone<0)return NO;struct stat a,b;if(fstat(fd,&a)||fstat(clone,&b)||!MCObject(a,b)){close(clone);return NO;}DIR *stream=fdopendir(clone);if(!stream){close(clone);return NO;}BOOL ok=YES;while(1){errno=0;struct dirent *e=readdir(stream);if(!e){if(errno)ok=NO;break;}if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;NSString *n=[[NSString alloc]initWithBytes:e->d_name length:e->d_namlen encoding:NSUTF8StringEncoding];if(!MCName(n)||names.count>=limit){ok=NO;break;}[names addObject:n];}if(closedir(stream))ok=NO;return ok;}
static BOOL MCEmpty(int fd){NSMutableArray *names=[NSMutableArray array];return MCReadNames(fd,names,1)&&!names.count;}
static BOOL MCBinding(int parent,NSString *leaf,int fd,BOOL unchanged){struct stat n,a;return fstat(fd,&a)==0&&fstatat(parent,leaf.fileSystemRepresentation,&n,AT_SYMLINK_NOFOLLOW)==0&&(unchanged?MCState(a,n):MCObject(a,n));}
static BOOL MCManifest(NSArray<MCFrame *> *root,NSArray<MCFrame *> *chain, NSString *relative, NSString *fullRoot,NSArray *protections, NSMutableDictionary *items,NSMutableArray *order,uint64_t *bytes,SCCancellationToken *token,BOOL source){
    if(token.isCancelled||chain.count-root.count>MC_MAX_DEPTH||!MCStable(root)||!MCStable(chain)||!MCSameFS(root.lastObject.fd,chain.lastObject.fd))return NO;
    struct stat start;if(!MCOrdinary(chain.lastObject.fd,&start))return NO;NSMutableArray *names=[NSMutableArray array];if(!MCReadNames(chain.lastObject.fd,names,MC_MAX_ITEMS))return NO;
    [names sortUsingSelector:@selector(compare:)];
    for(NSString *name in names){if(token.isCancelled||items.count>=MC_MAX_ITEMS||(source&&MCCredentialName(name)))return NO;NSString *rel=relative.length?[relative stringByAppendingPathComponent:name]:name;NSString *path=[fullRoot stringByAppendingPathComponent:rel];if(path.length>4096||!MCPolicy(protections,path))return NO;
        int parent=chain.lastObject.fd;struct stat expected,opened;if(fstatat(parent,name.fileSystemRepresentation,&expected,AT_SYMLINK_NOFOLLOW)||(!S_ISREG(expected.st_mode)&&!S_ISDIR(expected.st_mode)))return NO;BOOL isDir=S_ISDIR(expected.st_mode);int fd=openat(parent,name.fileSystemRepresentation,isDir?MC_DIR:(O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));if(fd<0)return NO;
        BOOL ok=MCOrdinary(fd,&opened)&&MCState(expected,opened)&&MCSameFS(root.lastObject.fd,fd)&&MCBinding(parent,name,fd,YES)&&MCStable(chain);
        if(!ok){close(fd);return NO;}if(!isDir){if((uint64_t)opened.st_size>MC_MAX_BYTES-*bytes){close(fd);return NO;}*bytes+=(uint64_t)opened.st_size;}
        items[rel]=MCBox(opened);[order addObject:rel];
        if(isDir){MCFrame *next=[[MCFrame alloc]initWithFD:fd state:opened name:name];NSArray *deeper=[chain arrayByAddingObject:next];if(!MCManifest(root,deeper,rel,fullRoot,protections,items,order,bytes,token,source))return NO;}else close(fd);
    }
    struct stat end;return fstat(chain.lastObject.fd,&end)==0&&MCState(start,end)&&MCStable(chain)&&MCStable(root);
}
static BOOL MCEqualManifest(NSDictionary *a,NSDictionary *b){if(a.count!=b.count)return NO;for(NSString *key in a)if(!b[key]||!MCState(MCUnbox(a[key]),MCUnbox(b[key])))return NO;return YES;}

// Narrow gate supplied by the read-only management inspector.
extern BOOL SCManagementAllowsOrdinaryMigration(SCCancellationToken *token);
static NSDictionary *MCResult(NSString *status,NSString *key,NSString *path,NSUInteger copied,NSUInteger verified,uint64_t written,MCCopySession *session){NSMutableDictionary *r=[@{@"status":status,@"reason":SCL(key),@"createdPath":path?:@"",@"copiedFiles":@(copied),@"verifiedFiles":@(verified),@"bytesWritten":@(written),@"sourcePreserved":@YES,@"recoveryAvailable":@(session.canIsolate),@"cacheKind":session.kind?:@"ordinary"} mutableCopy];if(session)r[@"copySession"]=session;return [r copy];}
static BOOL MCWriteAll(int fd,const unsigned char *buf,size_t count,uint64_t *written){size_t sent=0;while(sent<count){ssize_t n=write(fd,buf+sent,count-sent);if(n<0&&errno==EINTR)continue;if(n<=0)return NO;sent+=(size_t)n;*written+=(uint64_t)n;}return YES;}
// Persistent receipt records only path/scope, identity fingerprints and counts.
// It is an observation, not trusted authority. Reopening rereads and compares
// all file bytes against a separately selected unchanged source.
static NSString *MCHex(const unsigned char *digest){NSMutableString *s=[NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH*2];for(NSUInteger i=0;i<CC_SHA256_DIGEST_LENGTH;i++)[s appendFormat:@"%02x",(unsigned)digest[i]];return [s copy];}
static void MCTagUpdate(CC_SHA256_CTX *ctx,NSString *value){NSData *data=[value dataUsingEncoding:NSUTF8StringEncoding];uint64_t n=data.length;CC_SHA256_Update(ctx,&n,(CC_LONG)sizeof n);if(n)CC_SHA256_Update(ctx,data.bytes,(CC_LONG)n);}
static NSString *MCStatText(struct stat s){return [NSString stringWithFormat:@"%lld:%llu:%u:%u:%u:%u:%llu:%lld:%lld:%ld:%lld:%ld:%lld:%ld",(long long)s.st_dev,(unsigned long long)s.st_ino,(unsigned)s.st_uid,(unsigned)s.st_gid,(unsigned)s.st_mode,(unsigned)s.st_flags,(unsigned long long)s.st_nlink,(long long)s.st_size,(long long)s.st_mtimespec.tv_sec,s.st_mtimespec.tv_nsec,(long long)s.st_ctimespec.tv_sec,s.st_ctimespec.tv_nsec,(long long)s.st_birthtimespec.tv_sec,s.st_birthtimespec.tv_nsec];}
static NSString *MCFingerprint(struct stat root,NSDictionary<NSString *,NSValue *> *manifest){
    CC_SHA256_CTX h;CC_SHA256_Init(&h);MCTagUpdate(&h,@"sysclean-migration-manifest-1");MCTagUpdate(&h,MCStatText(root));
    for(NSString *name in [manifest.allKeys sortedArrayUsingSelector:@selector(compare:)]){MCTagUpdate(&h,name);MCTagUpdate(&h,MCStatText(MCUnbox(manifest[name])));}
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];CC_SHA256_Final(digest,&h);return MCHex(digest);
}
// Destination directory timestamps/size necessarily change when the copy and
// receipts are created. Bind only the stable object identity plus birth time.
static NSString *MCDestinationFingerprint(struct stat s){
    NSString *v=[NSString stringWithFormat:@"sysclean-destination-1:%lld:%llu:%u:%u:%u:%u:%lld:%ld",(long long)s.st_dev,(unsigned long long)s.st_ino,(unsigned)s.st_uid,(unsigned)s.st_gid,(unsigned)s.st_mode,(unsigned)s.st_flags,(long long)s.st_birthtimespec.tv_sec,s.st_birthtimespec.tv_nsec];
    CC_SHA256_CTX h;CC_SHA256_Init(&h);MCTagUpdate(&h,v);unsigned char digest[CC_SHA256_DIGEST_LENGTH];CC_SHA256_Final(digest,&h);return MCHex(digest);
}
static NSString *MCGeneratedID(NSString *name){
    NSString *prefix=@"SysClean-Copy-";if(![name isKindOfClass:NSString.class]||![name hasPrefix:prefix])return nil;
    NSString *value=[name substringFromIndex:prefix.length];NSUUID *uuid=[[NSUUID alloc]initWithUUIDString:value];return [uuid.UUIDString isEqual:value]?value:nil;
}
static NSString *MCReceiptName(NSString *generated,BOOL done){NSString *uuid=MCGeneratedID(generated);return uuid?[NSString stringWithFormat:@"SysClean-Migration-%@%@.json",uuid,done?@"":@".pending"]:nil;}
static NSString *MCCacheKind(NSString *source,NSString *home,NSString *fixture){
    (void)fixture;
    if([source isEqual:[home stringByAppendingPathComponent:@".npm/_cacache"]])return @"npm";
    if([source isEqual:[home stringByAppendingPathComponent:@"Library/Caches/pip"]])return @"pip";
    return @"ordinary";
}
static BOOL MCWriteReceipt(NSArray<MCFrame *> *dest,NSString *generated,NSDictionary *record,BOOL done) {
    NSString *name=MCReceiptName(generated,done);NSData *data=[NSJSONSerialization dataWithJSONObject:record options:NSJSONWritingSortedKeys error:NULL];
    if(!name||!data.length||data.length>32768||!MCStable(dest))return NO;
    int parent=dest.lastObject.fd;int fd=openat(parent,name.fileSystemRepresentation,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    if(fd<0)return NO;
    struct stat root;uint64_t written=0;BOOL ok=MCPlain(fd,&root)&&!(root.st_mode&0077)&&MCSameFS(parent,fd)&&MCBinding(parent,name,fd,YES)&&MCWriteAll(fd,data.bytes,data.length,&written)&&written==data.length&&fsync(fd)==0&&MCBinding(parent,name,fd,YES)&&MCStable(dest);
    if(close(fd))ok=NO;
    return ok&&fsync(parent)==0&&MCStable(dest);
}
static NSDictionary *MCReadReceipt(NSArray<MCFrame *> *dest,NSString **generated){
    NSMutableArray<NSString *> *names=[NSMutableArray array];if(!MCStable(dest)||!MCReadNames(dest.lastObject.fd,names,MC_MAX_ITEMS))return nil;
    // Exactly one completed receipt; pending markers are deliberately ignored.
    NSString *receipt=nil,*gen=nil;
    for(NSString *name in names){if(![name hasPrefix:@"SysClean-Migration-"]||![name hasSuffix:@".json"]||[name hasSuffix:@".pending.json"])continue;
        NSString *part=[name substringWithRange:NSMakeRange([@"SysClean-Migration-" length],name.length-[@"SysClean-Migration-" length]-5)];
        NSString *candidate=[@"SysClean-Copy-" stringByAppendingString:part];if(receipt||!MCGeneratedID(candidate)||![MCReceiptName(candidate,YES) isEqual:name])return nil;receipt=name;gen=candidate;
    }
    if(!receipt)return nil;
    int parent=dest.lastObject.fd;struct stat prior,after;
    if(fstatat(parent,receipt.fileSystemRepresentation,&prior,AT_SYMLINK_NOFOLLOW)||!S_ISREG(prior.st_mode)||prior.st_size<=0||prior.st_size>32768)return nil;
    int fd=openat(parent,receipt.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);if(fd<0)return nil;
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)prior.st_size];NSUInteger offset=0;
    BOOL ok=MCPlain(fd,&after)&&!(after.st_mode&0077)&&MCState(prior,after)&&MCSameFS(parent,fd)&&MCBinding(parent,receipt,fd,YES)&&MCStable(dest);
    while(ok&&offset<data.length){ssize_t n=pread(fd,(unsigned char *)data.mutableBytes+offset,data.length-offset,(off_t)offset);if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}offset+=(NSUInteger)n;}
    if(ok){unsigned char extra;ok=pread(fd,&extra,1,(off_t)offset)==0&&fstat(fd,&after)==0&&MCState(prior,after)&&MCBinding(parent,receipt,fd,YES)&&MCStable(dest);}
    close(fd);if(!ok||offset!=data.length)return nil;
    // Bounded receipt schema is flat; reject nested JSON before parsing.
    BOOL quoted=NO,escape=NO;NSUInteger depth=0;const unsigned char *bytes=data.bytes;
    for(NSUInteger i=0;i<data.length;i++){unsigned char c=bytes[i];if(quoted){if(escape)escape=NO;else if(c=='\\')escape=YES;else if(c=='"')quoted=NO;continue;}if(c=='"')quoted=YES;else if(c=='{'||c=='['){if(++depth>1)return nil;}else if(c=='}'||c==']'){if(!depth)return nil;depth--;}}
    if(quoted||depth)return nil;id record=[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if(![record isKindOfClass:NSDictionary.class]||(![record[@"version"] isEqual:@1]&&![record[@"version"] isEqual:@2])||![record[@"status"] isEqual:@"verified"]||![record[@"generated"] isEqual:gen])return nil;
    for(NSString *key in @[@"source",@"destination",@"generated",@"kind",@"sourceFingerprint",@"generatedFingerprint",@"destinationFingerprint"])if(![record[key] isKindOfClass:NSString.class])return nil;
    for(NSString *key in @[@"sourceFingerprint",@"generatedFingerprint",@"destinationFingerprint"])if([record[key] length]!=64||[record[key] rangeOfCharacterFromSet:[[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet]].location!=NSNotFound)return nil;
    *generated=gen;return record;
}
static BOOL MCMatchedCopyManifest(NSDictionary *data,NSDictionary *container,NSString *kind) {
    if(![kind isEqual:@"npm"])return MCEqualManifest(data,container);
    if(container.count!=data.count+1||!container[@"_cacache"]||!S_ISDIR(MCUnbox(container[@"_cacache"]).st_mode))return NO;
    for(NSString *rel in data){NSValue *v=container[[@"_cacache" stringByAppendingPathComponent:rel]];if(!v||!MCState(MCUnbox(v),MCUnbox(data[rel])))return NO;}
    return YES;
}
static BOOL MCHashCopy(int src,int dst,struct stat expected,SCCancellationToken *token,uint64_t *written){
    unsigned char *buf=malloc(128*1024);if(!buf)return NO;CC_SHA256_CTX from,to;CC_SHA256_Init(&from);CC_SHA256_Init(&to);unsigned char a[CC_SHA256_DIGEST_LENGTH],b[CC_SHA256_DIGEST_LENGTH];uint64_t size=(uint64_t)expected.st_size,done=0,check=0;BOOL ok=YES;
    while(done<size){if(token.isCancelled){ok=NO;break;}size_t ask=(size_t)MIN(UINT64_C(131072),size-done);ssize_t n=read(src,buf,ask);if(n<0&&errno==EINTR)continue;if(n<=0||!MCWriteAll(dst,buf,(size_t)n,written)){ok=NO;break;}CC_SHA256_Update(&from,buf,(CC_LONG)n);done+=(uint64_t)n;}
    if(ok){ssize_t n;do{n=read(src,buf,1);}while(n<0&&errno==EINTR);ok=n==0&&fsync(dst)==0&&lseek(dst,0,SEEK_SET)==0;}
    while(ok&&check<size){if(token.isCancelled){ok=NO;break;}size_t ask=(size_t)MIN(UINT64_C(131072),size-check);ssize_t n=read(dst,buf,ask);if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}CC_SHA256_Update(&to,buf,(CC_LONG)n);check+=(uint64_t)n;}
    if(ok){ssize_t n;do{n=read(dst,buf,1);}while(n<0&&errno==EINTR);CC_SHA256_Final(a,&from);CC_SHA256_Final(b,&to);ok=n==0&&done==size&&check==size&&!memcmp(a,b,sizeof a);}
    memset(buf,0,128*1024);free(buf);return ok;
}
static BOOL MCOrdinaryMatches(struct stat target,struct stat src){return target.st_uid==src.st_uid&&target.st_gid==src.st_gid&&(target.st_mode&0777)==(src.st_mode&0777)&&target.st_mtimespec.tv_sec==src.st_mtimespec.tv_sec&&target.st_mtimespec.tv_nsec==src.st_mtimespec.tv_nsec;}

static BOOL MCSourceParents(NSArray<MCFrame *> *chain,NSArray<MCFrame *> *root,NSString *relativeParent,NSDictionary *baseline){
    if(!MCContains(chain,root.lastObject.state)||!MCStable(root)||!MCStable(chain))return NO;
    if(!relativeParent.length||[relativeParent isEqual:@"."])return MCObject(chain.lastObject.state,root.lastObject.state);
    NSValue *known=baseline[relativeParent];return known&&MCState(MCUnbox(known),chain.lastObject.state)&&MCSameFS(root.lastObject.fd,chain.lastObject.fd);
}
static BOOL MCDestParents(NSArray<MCFrame *> *chain,NSArray<MCFrame *> *root,NSString *relativeParent,NSDictionary *created){
    if(!MCContains(chain,root.lastObject.state)||!MCStable(root)||!MCStable(chain))return NO;
    if(!relativeParent.length||[relativeParent isEqual:@"."])return MCObject(chain.lastObject.state,root.lastObject.state);
    NSValue *known=created[relativeParent];return known&&MCObject(MCUnbox(known),chain.lastObject.state)&&MCSameFS(root.lastObject.fd,chain.lastObject.fd);
}
static BOOL MCRecordedOnly(NSDictionary *created,NSDictionary *observed){if(created.count!=observed.count)return NO;for(NSString *k in created){if(!observed[k])return NO;struct stat a=MCUnbox(created[k]),b=MCUnbox(observed[k]);if(S_ISDIR(a.st_mode)?!MCObject(a,b):!MCState(a,b))return NO;}return YES;}
static NSDictionary *MCExecute(NSURL *source,NSURL *destination,NSString *fixture,BOOL consent,SCCancellationToken *token,SCIssueSink issue,NSUInteger failAfter){
    if(!consent||![token isMemberOfClass:SCCancellationToken.class]||token.isCancelled)return MCResult(@"rejected",@"migration.copy.consent_required",nil,0,0,0,nil);
    if(![source isKindOfClass:NSURL.class]||![destination isKindOfClass:NSURL.class]||!source.isFileURL||!destination.isFileURL)return MCResult(@"rejected",@"migration.copy.range_rejected",nil,0,0,0,nil);
    NSString *src=source.path,*dst=destination.path,*home=fixture?:SCCurrentHome();NSArray *protections=fixture?@[]:SCLoadProtections();
    if(!MCAllowedPath(src,YES,home,fixture)||!MCAllowedPath(dst,NO,home,fixture)||(!fixture&&(!MCPolicy(protections,src)||!MCPolicy(protections,dst))))return MCResult(@"rejected",@"migration.copy.range_rejected",nil,0,0,0,nil);
    if(!fixture&&!SCManagementAllowsOrdinaryMigration(token))return MCResult(@"rejected",@"migration.copy.management_unknown",nil,0,0,0,nil);
    NSArray<MCFrame *> *a=MCOpen(src),*b=MCOpen(dst);struct stat sa,sb;
    if(!a||!b||MCOverlap(a,b)||!MCPlain(a.lastObject.fd,&sa)||!MCPlain(b.lastObject.fd,&sb)||!MCEmpty(b.lastObject.fd))return MCResult(@"rejected",@"migration.copy.range_rejected",nil,0,0,0,nil);
    if(!SCTransferWritableFilesystem(b.lastObject.fd))return MCResult(@"rejected",@"migration.copy.filesystem_unsupported",nil,0,0,0,nil);
    NSMutableDictionary *baseline=[NSMutableDictionary dictionary];NSMutableArray *order=[NSMutableArray array];uint64_t total=0;
    if(!MCManifest(a,a,@"",src,protections,baseline,order,&total,token,YES))return MCResult(@"rejected",@"migration.copy.unsupported_source",nil,0,0,0,nil);
    struct stat sourceNow;struct statfs fs;if(fstat(a.lastObject.fd,&sourceNow)||!MCState(sa,sourceNow)||!MCStable(a)||!MCStable(b)||!MCEmpty(b.lastObject.fd)||fstatfs(b.lastObject.fd,&fs)||!fs.f_bsize||fs.f_bavail>UINT64_MAX/fs.f_bsize||total>fs.f_bavail*(uint64_t)fs.f_bsize||token.isCancelled)return MCResult(@"rejected",@"migration.copy.preflight_changed",nil,0,0,0,nil);
    if(!fixture&&(![protections isEqualToArray:SCLoadProtections()]||!MCPolicy(protections,src)||!MCPolicy(protections,dst)))return MCResult(@"rejected",@"migration.copy.preflight_changed",nil,0,0,0,nil);
    NSString *name=[@"SysClean-Copy-" stringByAppendingString:NSUUID.UUID.UUIDString];NSString *generated=[dst stringByAppendingPathComponent:name];NSString *kind=MCCacheKind(src,home,fixture);
    if(!MCStable(b)||!MCEmpty(b.lastObject.fd)||mkdirat(b.lastObject.fd,name.fileSystemRepresentation,0700)!=0)return MCResult(@"rejected",@"migration.copy.destination_create",nil,0,0,0,nil);
    NSArray<MCFrame *> *outer=MCOpen(generated);struct stat outerState;
    if(!outer||!MCContains(outer,sb)||!MCPlain(outer.lastObject.fd,&outerState)||!MCSameFS(b.lastObject.fd,outer.lastObject.fd)||!MCBinding(b.lastObject.fd,name,outer.lastObject.fd,YES)||!MCEmpty(outer.lastObject.fd))return MCResult(@"partial",@"migration.copy.partial",generated,0,0,0,nil);
    NSDictionary *pending=@{@"version":@2,@"status":@"pending",@"source":src,@"destination":dst,@"generated":name,@"kind":kind};
    if(!MCWriteReceipt(b,name,pending,NO))return MCResult(@"partial",@"migration.copy.receipt_failed",generated,0,0,0,nil);
    BOOL npm=[kind isEqual:@"npm"];NSString *output=npm?[generated stringByAppendingPathComponent:@"_cacache"]:generated;
    if(npm&&(!MCStable(outer)||mkdirat(outer.lastObject.fd,"_cacache",0700)))return MCResult(@"partial",@"migration.copy.partial",generated,0,0,0,nil);
    NSArray<MCFrame *> *out=npm?MCOpen(output):outer;struct stat createdRoot;
    if(!out||!MCContains(out,outerState)||!MCPlain(out.lastObject.fd,&createdRoot)||!MCSameFS(outer.lastObject.fd,out.lastObject.fd)||!MCEmpty(out.lastObject.fd)||(npm&&!MCBinding(outer.lastObject.fd,@"_cacache",out.lastObject.fd,YES)))return MCResult(@"partial",@"migration.copy.partial",generated,0,0,0,nil);
    NSMutableDictionary *created=[NSMutableDictionary dictionary];NSUInteger copied=0,verified=0;uint64_t written=0;BOOL ok=YES,recorded=YES;
    for(NSString *rel in order){@autoreleasepool{
        if(token.isCancelled||copied>=failAfter||(!fixture&&![protections isEqualToArray:SCLoadProtections()])){ok=NO;break;}
        NSString *parent=rel.stringByDeletingLastPathComponent,*leaf=rel.lastPathComponent,*sp=[src stringByAppendingPathComponent:parent],*dp=[output stringByAppendingPathComponent:parent];
        NSArray<MCFrame *> *sc=MCOpen(sp),*dc=MCOpen(dp);struct stat expected=MCUnbox(baseline[rel]),named;
        if(!sc||!dc||!MCSourceParents(sc,a,parent,baseline)||!MCDestParents(dc,out,parent,created)||fstatat(sc.lastObject.fd,leaf.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW)||!MCState(expected,named)){ok=NO;break;}
        if(S_ISDIR(expected.st_mode)){
            if(mkdirat(dc.lastObject.fd,leaf.fileSystemRepresentation,0700)){ok=NO;break;}int fd=openat(dc.lastObject.fd,leaf.fileSystemRepresentation,MC_DIR);struct stat made;
            if(fd<0){ok=NO;recorded=NO;break;}BOOL safe=MCPlain(fd,&made)&&MCBinding(dc.lastObject.fd,leaf,fd,YES)&&MCSameFS(out.lastObject.fd,fd)&&MCStable(dc);if(safe)created[rel]=MCBox(made);else recorded=NO;close(fd);if(!safe){ok=NO;break;}
        }else{
            int sf=openat(sc.lastObject.fd,leaf.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);struct stat live;
            if(sf<0){ok=NO;break;}BOOL safe=MCOrdinary(sf,&live)&&MCState(live,expected)&&MCSameFS(a.lastObject.fd,sf)&&MCBinding(sc.lastObject.fd,leaf,sf,YES)&&MCStable(sc)&&MCStable(dc);
            if(!safe){close(sf);ok=NO;break;}
            int df=openat(dc.lastObject.fd,leaf.fileSystemRepresentation,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);if(df<0){close(sf);ok=NO;break;}
            copied++;struct stat made,after,sourceAfter;BOOL bound=MCPlain(df,&made)&&MCBinding(dc.lastObject.fd,leaf,df,YES)&&MCSameFS(out.lastObject.fd,df)&&MCStable(dc);
            BOOL valid=bound&&MCHashCopy(sf,df,expected,token,&written)&&SCTransferApplyMetadata(sf,df,expected)&&fstat(sf,&sourceAfter)==0&&MCState(sourceAfter,expected)&&MCBinding(sc.lastObject.fd,leaf,sf,YES)&&MCStable(sc)&&MCStable(dc);
            BOOL known=fstat(df,&after)==0&&bound&&after.st_dev==made.st_dev&&after.st_ino==made.st_ino&&after.st_uid==made.st_uid&&MCBinding(dc.lastObject.fd,leaf,df,YES);
            close(df);close(sf);if(known)created[rel]=MCBox(after);else recorded=NO;
            if(!valid||!known||!MCOrdinaryMatches(after,expected)||after.st_size!=expected.st_size){ok=NO;break;}verified++;
        }
    }}
    // Restore ordinary directory permissions/timestamps only after the entire
    // content copy; generated root remains private even if source root was not.
    if(ok)for(NSString *rel in [order reverseObjectEnumerator]){struct stat expected=MCUnbox(baseline[rel]);if(!S_ISDIR(expected.st_mode))continue;
        if(token.isCancelled){ok=NO;break;}
        NSArray<MCFrame *> *sc=MCOpen([src stringByAppendingPathComponent:rel]),*dc=MCOpen([output stringByAppendingPathComponent:rel]);struct stat after;
        if(!sc||!dc||!MCSourceParents(sc,a,rel,baseline)||!MCDestParents(dc,out,rel,created)||
           !SCTransferApplyMetadata(sc.lastObject.fd,dc.lastObject.fd,expected)||
           fstat(dc.lastObject.fd,&after)||!MCOrdinaryMatches(after,expected)){
            ok=NO;recorded=NO;break;
        }created[rel]=MCBox(after);
    }
    NSMutableDictionary *sourceAfter=[NSMutableDictionary dictionary],*destinationAfter=[NSMutableDictionary dictionary];NSMutableArray *ignore=[NSMutableArray array];uint64_t observedBytes=0,sourceBytes=0;
    // A complete result requires the source and every generated object to still
    // match. A cancelled copy may still be safely isolated after fresh metadata
    // verification; this does not read additional file contents.
    SCCancellationToken *fresh=[SCCancellationToken new];
    BOOL trusted=recorded&&MCStable(b)&&MCStable(out)&&MCManifest(out,out,@"",output,protections,destinationAfter,ignore,&observedBytes,fresh,NO)&&MCRecordedOnly(created,destinationAfter)&&fstat(out.lastObject.fd,&createdRoot)==0;
    if(ok){[ignore removeAllObjects];ok=trusted&&!token.isCancelled&&MCManifest(a,a,@"",src,protections,sourceAfter,ignore,&sourceBytes,token,YES)&&MCEqualManifest(baseline,sourceAfter)&&fstat(a.lastObject.fd,&sourceNow)==0&&MCState(sa,sourceNow)&&verified==copied&&written==total&&sourceBytes==total;}
    NSMutableDictionary *containerAfter=[NSMutableDictionary dictionary];[ignore removeAllObjects];uint64_t containerBytes=0;
    trusted=trusted&&MCStable(outer)&&MCManifest(outer,outer,@"",generated,protections,containerAfter,ignore,&containerBytes,fresh,NO)&&MCMatchedCopyManifest(destinationAfter,containerAfter,kind)&&containerBytes==observedBytes&&fstat(outer.lastObject.fd,&outerState)==0&&MCBinding(b.lastObject.fd,name,outer.lastObject.fd,YES);
    ok=ok&&trusted;
    BOOL journal=NO;
    if(ok){
        NSMutableDictionary *record=[pending mutableCopy];record[@"status"]=@"verified";record[@"sourceFingerprint"]=MCFingerprint(sa,baseline);record[@"generatedFingerprint"]=MCFingerprint(outerState,containerAfter);record[@"destinationFingerprint"]=MCDestinationFingerprint(sb);
        journal=MCWriteReceipt(b,name,record,YES);
    }
    MCCopySession *session=nil;if(trusted){session=[MCCopySession new];session.destination=dst;session.generatedName=name;session.kind=kind;session.verified=ok;session.manifest=[containerAfter copy];session.destinationState=MCBox(sb);session.generatedState=MCBox(outerState);session.protections=[protections copy];session.synthetic=fixture!=nil;session.canIsolate=YES;}
    if(!ok&&issue)issue(SCIncompleteIssue(SCL(@"migration.copy.partial")));
    NSMutableDictionary *result=[MCResult(ok?@"verified":@"partial",ok?(journal?@"migration.copy.verified":@"migration.copy.verified_no_receipt"):@"migration.copy.partial",generated,copied,verified,written,session) mutableCopy];result[@"journalSaved"]=@(journal);result[@"metadataVerified"]=@(ok);return [result copy];
}
NSDictionary *SCMigrationExecuteCopy(NSURL *source,NSURL *destination,BOOL consent,SCCancellationToken *token,SCIssueSink issue){return MCExecute(source,destination,nil,consent,token,issue,NSUIntegerMax);}
// Reopen only after the caller explicitly selects the original source and
// destination, consents again, matches the durable receipt and compares bytes.
static BOOL MCHashPair(int a,int b,struct stat sa,struct stat sb,SCCancellationToken *token){
    if(sa.st_size!=sb.st_size||sa.st_size<0)return NO;
    unsigned char *x=malloc(131072),*y=malloc(131072);if(!x||!y){free(x);free(y);return NO;}
    uint64_t offset=0,length=(uint64_t)sa.st_size;BOOL ok=YES;CC_SHA256_CTX hx,hy;CC_SHA256_Init(&hx);CC_SHA256_Init(&hy);
    while(offset<length&&ok&&!token.isCancelled){
        size_t wanted=(size_t)MIN(UINT64_C(131072),length-offset),ox=0,oy=0;
        while(ox<wanted){ssize_t n=pread(a,x+ox,wanted-ox,(off_t)(offset+ox));if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}ox+=(size_t)n;}
        while(ok&&oy<wanted){ssize_t n=pread(b,y+oy,wanted-oy,(off_t)(offset+oy));if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}oy+=(size_t)n;}
        if(ok){CC_SHA256_Update(&hx,x,(CC_LONG)wanted);CC_SHA256_Update(&hy,y,(CC_LONG)wanted);offset+=wanted;}
    }
    unsigned char dx[CC_SHA256_DIGEST_LENGTH],dy[CC_SHA256_DIGEST_LENGTH];CC_SHA256_Final(dx,&hx);CC_SHA256_Final(dy,&hy);struct stat endA,endB;
    ok=ok&&!token.isCancelled&&offset==length&&!memcmp(dx,dy,sizeof dx)&&fstat(a,&endA)==0&&fstat(b,&endB)==0&&MCState(sa,endA)&&MCState(sb,endB);
    memset(x,0,131072);memset(y,0,131072);free(x);free(y);return ok;
}
static NSDictionary *MCResume(NSURL *source,NSURL *destination,NSString *fixture,BOOL consent,SCCancellationToken *token,SCIssueSink issue){
    if(!consent||![token isMemberOfClass:SCCancellationToken.class]||token.isCancelled)return MCResult(@"rejected",@"migration.copy.consent_required",nil,0,0,0,nil);
    if(!source.isFileURL||!destination.isFileURL)return MCResult(@"rejected",@"migration.copy.range_rejected",nil,0,0,0,nil);
    NSString *src=source.path,*dst=destination.path,*home=fixture?:SCCurrentHome();NSArray *p=fixture?@[]:SCLoadProtections();
    if(!MCAllowedPath(src,YES,home,fixture)||!MCAllowedPath(dst,NO,home,fixture)||!MCPolicy(p,src)||!MCPolicy(p,dst))return MCResult(@"rejected",@"migration.copy.range_rejected",nil,0,0,0,nil);
    if(!fixture&&!SCManagementAllowsOrdinaryMigration(token))return MCResult(@"rejected",@"migration.copy.management_unknown",nil,0,0,0,nil);
    NSArray<MCFrame *> *a=MCOpen(src),*b=MCOpen(dst);struct stat sa,sb;
    if(!a||!b||MCOverlap(a,b)||!MCPlain(a.lastObject.fd,&sa)||!MCPlain(b.lastObject.fd,&sb))return MCResult(@"rejected",@"migration.copy.resume_changed",nil,0,0,0,nil);
    NSString *name=nil;NSDictionary *receipt=MCReadReceipt(b,&name);NSString *kind=MCCacheKind(src,home,fixture);
    if(!receipt||![receipt[@"source"] isEqual:src]||![receipt[@"destination"] isEqual:dst]||![receipt[@"kind"] isEqual:kind]||![receipt[@"destinationFingerprint"] isEqual:MCDestinationFingerprint(sb)])return MCResult(@"rejected",@"migration.copy.resume_missing",nil,0,0,0,nil);
    BOOL legacy=[receipt[@"version"] isEqual:@1];
    NSString *generated=[dst stringByAppendingPathComponent:name],*dataPath=[kind isEqual:@"npm"]?[generated stringByAppendingPathComponent:@"_cacache"]:generated;
    NSArray<MCFrame *> *outer=MCOpen(generated),*out=MCOpen(dataPath);struct stat outerRoot,dataRoot;
    if(!MCPolicy(p,generated)||!outer||!out||MCOverlap(a,outer)||!MCPlain(outer.lastObject.fd,&outerRoot)||(outerRoot.st_mode&0077)||!MCPlain(out.lastObject.fd,&dataRoot)||!MCContains(outer,sb)||!MCContains(out,outerRoot)||!MCSameFS(b.lastObject.fd,outer.lastObject.fd)||!MCSameFS(outer.lastObject.fd,out.lastObject.fd)||!MCBinding(b.lastObject.fd,name,outer.lastObject.fd,YES))return MCResult(@"rejected",@"migration.copy.resume_changed",generated,0,0,0,nil);
    NSMutableDictionary *sourceManifest=[NSMutableDictionary dictionary],*copyManifest=[NSMutableDictionary dictionary],*dataManifest=[NSMutableDictionary dictionary];NSMutableArray *order=[NSMutableArray array],*unused=[NSMutableArray array];
    uint64_t sourceBytes=0,copyBytes=0,dataBytes=0;
    BOOL valid=MCManifest(a,a,@"",src,p,sourceManifest,order,&sourceBytes,token,YES)&&MCManifest(outer,outer,@"",generated,p,copyManifest,unused,&copyBytes,token,NO);
    [unused removeAllObjects];
    valid=valid&&MCManifest(out,out,@"",dataPath,p,dataManifest,unused,&dataBytes,token,NO)&&MCMatchedCopyManifest(dataManifest,copyManifest,kind)&&sourceBytes==dataBytes&&copyBytes==dataBytes&&sourceManifest.count==dataManifest.count&&[receipt[@"sourceFingerprint"] isEqual:MCFingerprint(sa,sourceManifest)]&&[receipt[@"generatedFingerprint"] isEqual:MCFingerprint(outerRoot,copyManifest)];
    NSUInteger verified=0;
    if(valid)for(NSString *rel in order){@autoreleasepool{
        if(token.isCancelled||(!fixture&&![p isEqualToArray:SCLoadProtections()])){valid=NO;break;}
        NSValue *v=dataManifest[rel];if(!v){valid=NO;break;}
        struct stat x=MCUnbox(sourceManifest[rel]),y=MCUnbox(v);
        if((S_ISDIR(x.st_mode)!=S_ISDIR(y.st_mode))||!MCOrdinaryMatches(y,x)){valid=NO;break;}
        if(S_ISDIR(x.st_mode)){
            NSArray<MCFrame *> *sd=MCOpen([src stringByAppendingPathComponent:rel]),*dd=MCOpen([dataPath stringByAppendingPathComponent:rel]);
            if(!sd||!dd||!MCSourceParents(sd,a,rel,sourceManifest)||!MCSourceParents(dd,out,rel,dataManifest)||
               !(legacy?(MCPlain(sd.lastObject.fd,NULL)&&MCPlain(dd.lastObject.fd,NULL)):SCTransferMetadataEqual(sd.lastObject.fd,dd.lastObject.fd))){valid=NO;break;}
            continue;
        }
        NSString *parent=rel.stringByDeletingLastPathComponent,*leaf=rel.lastPathComponent;
        NSArray<MCFrame *> *sp=MCOpen([src stringByAppendingPathComponent:parent]),*dp=MCOpen([dataPath stringByAppendingPathComponent:parent]);
        if(!sp||!dp||!MCSourceParents(sp,a,parent,sourceManifest)||!MCSourceParents(dp,out,parent,dataManifest)){valid=NO;break;}
        struct stat sx,sy;
        if(fstatat(sp.lastObject.fd,leaf.fileSystemRepresentation,&sx,AT_SYMLINK_NOFOLLOW)||fstatat(dp.lastObject.fd,leaf.fileSystemRepresentation,&sy,AT_SYMLINK_NOFOLLOW)||!MCState(x,sx)||!MCState(y,sy)){valid=NO;break;}
        int sf=openat(sp.lastObject.fd,leaf.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK),df=openat(dp.lastObject.fd,leaf.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
        valid=sf>=0&&df>=0&&(legacy?(MCPlain(sf,&sx)&&MCPlain(df,&sy)):(MCOrdinary(sf,&sx)&&MCOrdinary(df,&sy)))&&MCState(sx,x)&&MCState(sy,y)&&MCSameFS(a.lastObject.fd,sf)&&MCSameFS(out.lastObject.fd,df)&&MCBinding(sp.lastObject.fd,leaf,sf,YES)&&MCBinding(dp.lastObject.fd,leaf,df,YES)&&MCStable(sp)&&MCStable(dp)&&MCHashPair(sf,df,sx,sy,token)&&(legacy||SCTransferMetadataEqual(sf,df))&&MCBinding(sp.lastObject.fd,leaf,sf,YES)&&MCBinding(dp.lastObject.fd,leaf,df,YES)&&MCStable(sp)&&MCStable(dp);
        if(sf>=0)close(sf);if(df>=0)close(df);if(!valid)break;verified++;
    }}
    // Repeat complete metadata observations after reading all file bytes.
    NSMutableDictionary *freshA=[NSMutableDictionary dictionary],*freshB=[NSMutableDictionary dictionary];struct stat lastA,lastB;uint64_t freshAB=0,freshBB=0;
    [unused removeAllObjects];valid=valid&&MCManifest(a,a,@"",src,p,freshA,unused,&freshAB,token,YES);
    [unused removeAllObjects];valid=valid&&MCManifest(outer,outer,@"",generated,p,freshB,unused,&freshBB,token,NO)&&MCEqualManifest(sourceManifest,freshA)&&MCEqualManifest(copyManifest,freshB)&&fstat(a.lastObject.fd,&lastA)==0&&MCState(sa,lastA)&&fstat(outer.lastObject.fd,&lastB)==0&&MCState(outerRoot,lastB)&&MCStable(b)&&MCStable(outer)&&MCBinding(b.lastObject.fd,name,outer.lastObject.fd,YES)&&!token.isCancelled&&(fixture||[p isEqualToArray:SCLoadProtections()]);
    if(!valid){if(issue)issue(SCIncompleteIssue(SCL(@"migration.copy.resume_changed")));return MCResult(@"rejected",@"migration.copy.resume_changed",generated,0,verified,0,nil);}
    MCCopySession *session=[MCCopySession new];session.destination=dst;session.generatedName=name;session.kind=kind;session.verified=YES;session.manifest=[copyManifest copy];session.destinationState=MCBox(sb);session.generatedState=MCBox(outerRoot);session.protections=[p copy];session.synthetic=fixture!=nil;session.canIsolate=YES;
    NSMutableDictionary *r=[MCResult(@"verified",legacy?@"migration.copy.legacy_resumed":@"migration.copy.resumed",generated,verified,verified,dataBytes,session) mutableCopy];r[@"journalSaved"]=@YES;r[@"resumed"]=@YES;r[@"metadataVerified"]=@(!legacy);r[@"legacyReceipt"]=@(legacy);return [r copy];
}
NSDictionary *SCMigrationResumeCopy(NSURL *source,NSURL *destination,BOOL consent,SCCancellationToken *token,SCIssueSink issue){
    return MCResume(source,destination,nil,consent,token,issue);
}
static NSString *MCCacheCommand(NSString *kind,NSString *path){
    if(![path hasPrefix:@"/"]||[path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
    NSString *quoted=[NSString stringWithFormat:@"'%@'",[path stringByReplacingOccurrencesOfString:@"'" withString:@"'\\''"]];
    // Single-process overrides; no existing shell, npmrc, pip.conf, credential
    // or environment setting is read or changed by SysClean.
    if([kind isEqual:@"npm"])return [NSString stringWithFormat:@"env NPM_CONFIG_CACHE=%@ npm config get cache",quoted];
    if([kind isEqual:@"pip"])return [NSString stringWithFormat:@"env PIP_CACHE_DIR=%@ python3 -m pip cache dir",quoted];
    return nil;
}
NSString *SCMigrationCacheCommand(NSDictionary *result){
    id obj=result[@"copySession"];if(![result[@"status"] isEqual:@"verified"]||![result[@"metadataVerified"] boolValue]||![obj isMemberOfClass:MCCopySession.class])return nil;
    MCCopySession *s=obj;@synchronized(s){if(!s.verified||s.consumed||!s.canIsolate)return nil;return MCCacheCommand(s.kind,[s.destination stringByAppendingPathComponent:s.generatedName]);}
}
NSDictionary *SCMigrationIsolateCopy(NSDictionary *result,BOOL confirmed){
    id obj=result[@"copySession"];if(!confirmed||![obj isMemberOfClass:MCCopySession.class])return MCResult(@"rejected",@"migration.copy.recovery_rejected",nil,0,0,0,nil);
    MCCopySession *s=obj;@synchronized(s){
        if(!s.canIsolate||s.consumed)return MCResult(@"rejected",@"migration.copy.recovery_rejected",nil,0,0,0,nil);
        NSString *old=[s.destination stringByAppendingPathComponent:s.generatedName];NSArray<MCFrame *> *dest=MCOpen(s.destination),*copy=MCOpen(old);SCCancellationToken *token=[SCCancellationToken new];
        NSArray *current=s.synthetic?@[]:SCLoadProtections();struct stat root;
        if(!dest||!copy||!current||![current isEqualToArray:s.protections]||(!s.synthetic&&(!MCPolicy(current,old)||!SCManagementAllowsOrdinaryMigration(token)))||!MCObject(MCUnbox(s.destinationState),dest.lastObject.state)||!MCState(MCUnbox(s.generatedState),copy.lastObject.state)||!MCContains(copy,dest.lastObject.state)||!MCBinding(dest.lastObject.fd,s.generatedName,copy.lastObject.fd,YES))return MCResult(@"rejected",@"migration.copy.recovery_changed",old,0,0,0,nil);
        NSMutableDictionary *observed=[NSMutableDictionary dictionary];NSMutableArray *order=[NSMutableArray array];uint64_t bytes=0;
        if(!MCManifest(copy,copy,@"",old,current,observed,order,&bytes,token,NO)||!MCEqualManifest(s.manifest,observed)||fstat(copy.lastObject.fd,&root)||!MCState(root,MCUnbox(s.generatedState))||!MCStable(dest)||!MCStable(copy))return MCResult(@"rejected",@"migration.copy.recovery_changed",old,0,0,0,nil);
        NSString *name=[@"SysClean-Recovery-" stringByAppendingString:NSUUID.UUID.UUIDString];
        // Same-directory exclusive rename, no destination overwrite, no delete.
        // POSIX binding checks are not atomic against hostile same-user rename.
        if(renameatx_np(dest.lastObject.fd,s.generatedName.fileSystemRepresentation,dest.lastObject.fd,name.fileSystemRepresentation,RENAME_EXCL)!=0)return MCResult(@"rejected",@"migration.copy.recovery_changed",old,0,0,0,nil);
        s.consumed=YES;NSString *path=[s.destination stringByAppendingPathComponent:name];BOOL bound=MCBinding(dest.lastObject.fd,name,copy.lastObject.fd,NO)&&MCStable(dest);
        return MCResult(bound?@"isolated":@"partial",bound?@"migration.copy.isolated":@"migration.copy.recovery_uncertain",path,0,0,0,nil);
    }
}
#ifdef SC_MIGRATION_COPY_TESTING
NSDictionary *SCMigrationTestCopy(NSURL *source,NSURL *destination,NSURL *fixture,BOOL consent,SCCancellationToken *token,SCIssueSink issue,NSUInteger failAfter){
    NSArray<MCFrame *> *root=MCOpen(fixture.path);struct stat st;if(!fixture.isFileURL||!root||!MCPlain(root.lastObject.fd,&st)||(st.st_mode&0077))return MCResult(@"rejected",@"migration.copy.range_rejected",nil,0,0,0,nil);
    return MCExecute(source,destination,fixture.path,consent,token,issue,failAfter);
}
NSDictionary *SCMigrationTestResume(NSURL *source,NSURL *destination,NSURL *fixture,BOOL consent,SCCancellationToken *token){
    NSArray<MCFrame *> *root=MCOpen(fixture.path);struct stat st;if(!fixture.isFileURL||!root||!MCPlain(root.lastObject.fd,&st)||(st.st_mode&0077))return MCResult(@"rejected",@"migration.copy.range_rejected",nil,0,0,0,nil);
    return MCResume(source,destination,fixture.path,consent,token,nil);
}
NSString *SCMigrationTestCacheCommand(NSString *kind,NSString *path){return MCCacheCommand(kind,path);}
#endif
