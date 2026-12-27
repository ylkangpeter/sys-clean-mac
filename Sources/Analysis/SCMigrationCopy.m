#import "SCMigrationCopy.h"
#import "SCManagementInspector.h"
#import "SCStorage.h"
#import "SCLocalization.h"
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
static BOOL MCPlain(int fd,struct stat *out){struct stat s;if(fstat(fd,&s)||s.st_uid!=getuid()||s.st_flags||s.st_mode&07022||(!S_ISDIR(s.st_mode)&&(!S_ISREG(s.st_mode)||s.st_nlink!=1))||s.st_size<0||flistxattr(fd,NULL,0,0)!=0)return NO;errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);if(acl){acl_entry_t entry=NULL;errno=0;int r=acl_get_entry(acl,ACL_FIRST_ENTRY,&entry),e=errno;acl_free(acl);if(r==0||e!=EINVAL)return NO;}else if(errno!=ENOENT&&errno!=ENOATTR)return NO;if(out)*out=s;return YES;}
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
    struct stat start;if(!MCPlain(chain.lastObject.fd,&start))return NO;NSMutableArray *names=[NSMutableArray array];if(!MCReadNames(chain.lastObject.fd,names,MC_MAX_ITEMS))return NO;
    [names sortUsingSelector:@selector(compare:)];
    for(NSString *name in names){if(token.isCancelled||items.count>=MC_MAX_ITEMS||(source&&MCCredentialName(name)))return NO;NSString *rel=relative.length?[relative stringByAppendingPathComponent:name]:name;NSString *path=[fullRoot stringByAppendingPathComponent:rel];if(path.length>4096||(source&&!MCPolicy(protections,path)))return NO;
        int parent=chain.lastObject.fd;struct stat expected,opened;if(fstatat(parent,name.fileSystemRepresentation,&expected,AT_SYMLINK_NOFOLLOW)||(!S_ISREG(expected.st_mode)&&!S_ISDIR(expected.st_mode)))return NO;BOOL isDir=S_ISDIR(expected.st_mode);int fd=openat(parent,name.fileSystemRepresentation,isDir?MC_DIR:(O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK));if(fd<0)return NO;
        BOOL ok=MCPlain(fd,&opened)&&MCState(expected,opened)&&MCSameFS(root.lastObject.fd,fd)&&MCBinding(parent,name,fd,YES)&&MCStable(chain);
        if(!ok){close(fd);return NO;}if(!isDir){if((uint64_t)opened.st_size>MC_MAX_BYTES-*bytes){close(fd);return NO;}*bytes+=(uint64_t)opened.st_size;}
        items[rel]=MCBox(opened);[order addObject:rel];
        if(isDir){MCFrame *next=[[MCFrame alloc]initWithFD:fd state:opened name:name];NSArray *deeper=[chain arrayByAddingObject:next];if(!MCManifest(root,deeper,rel,fullRoot,protections,items,order,bytes,token,source))return NO;}else close(fd);
    }
    struct stat end;return fstat(chain.lastObject.fd,&end)==0&&MCState(start,end)&&MCStable(chain)&&MCStable(root);
}
static BOOL MCEqualManifest(NSDictionary *a,NSDictionary *b){if(a.count!=b.count)return NO;for(NSString *key in a)if(!b[key]||!MCState(MCUnbox(a[key]),MCUnbox(b[key])))return NO;return YES;}

// Narrow gate supplied by the read-only management inspector.
extern BOOL SCManagementAllowsOrdinaryMigration(SCCancellationToken *token);
static NSDictionary *MCResult(NSString *status,NSString *key,NSString *path,NSUInteger copied,NSUInteger verified,uint64_t written,MCCopySession *session){NSMutableDictionary *r=[@{@"status":status,@"reason":SCL(key),@"createdPath":path?:@"",@"copiedFiles":@(copied),@"verifiedFiles":@(verified),@"bytesWritten":@(written),@"sourcePreserved":@YES,@"recoveryAvailable":@(session.canIsolate)} mutableCopy];if(session)r[@"copySession"]=session;return [r copy];}
static BOOL MCWriteAll(int fd,const unsigned char *buf,size_t count,uint64_t *written){size_t sent=0;while(sent<count){ssize_t n=write(fd,buf+sent,count-sent);if(n<0&&errno==EINTR)continue;if(n<=0)return NO;sent+=(size_t)n;*written+=(uint64_t)n;}return YES;}
static BOOL MCHashCopy(int src,int dst,struct stat expected,SCCancellationToken *token,uint64_t *written){
    unsigned char *buf=malloc(128*1024);if(!buf)return NO;CC_SHA256_CTX from,to;CC_SHA256_Init(&from);CC_SHA256_Init(&to);unsigned char a[CC_SHA256_DIGEST_LENGTH],b[CC_SHA256_DIGEST_LENGTH];uint64_t size=(uint64_t)expected.st_size,done=0,check=0;BOOL ok=YES;
    while(done<size){if(token.isCancelled){ok=NO;break;}size_t ask=(size_t)MIN(UINT64_C(131072),size-done);ssize_t n=read(src,buf,ask);if(n<0&&errno==EINTR)continue;if(n<=0||!MCWriteAll(dst,buf,(size_t)n,written)){ok=NO;break;}CC_SHA256_Update(&from,buf,(CC_LONG)n);done+=(uint64_t)n;}
    if(ok){ssize_t n;do{n=read(src,buf,1);}while(n<0&&errno==EINTR);ok=n==0&&fsync(dst)==0&&lseek(dst,0,SEEK_SET)==0;}
    while(ok&&check<size){if(token.isCancelled){ok=NO;break;}size_t ask=(size_t)MIN(UINT64_C(131072),size-check);ssize_t n=read(dst,buf,ask);if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}CC_SHA256_Update(&to,buf,(CC_LONG)n);check+=(uint64_t)n;}
    if(ok){ssize_t n;do{n=read(dst,buf,1);}while(n<0&&errno==EINTR);CC_SHA256_Final(a,&from);CC_SHA256_Final(b,&to);ok=n==0&&done==size&&check==size&&!memcmp(a,b,sizeof a);}
    memset(buf,0,128*1024);free(buf);return ok;
}
static BOOL MCOrdinaryMatches(struct stat target,struct stat src){return target.st_uid==src.st_uid&&target.st_gid==src.st_gid&&(target.st_mode&0777)==(src.st_mode&0777)&&target.st_mtimespec.tv_sec==src.st_mtimespec.tv_sec&&target.st_mtimespec.tv_nsec==src.st_mtimespec.tv_nsec;}
static BOOL MCApplyOrdinaryMetadata(int fd,struct stat src){struct stat s;if(fstat(fd,&s)||s.st_gid!=src.st_gid)return NO;struct timespec times[2]={src.st_atimespec,src.st_mtimespec};return fchmod(fd,src.st_mode&0777)==0&&futimens(fd,times)==0;}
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
    NSMutableDictionary *baseline=[NSMutableDictionary dictionary];NSMutableArray *order=[NSMutableArray array];uint64_t total=0;
    if(!MCManifest(a,a,@"",src,protections,baseline,order,&total,token,YES))return MCResult(@"rejected",@"migration.copy.unsupported_source",nil,0,0,0,nil);
    struct stat sourceNow;struct statfs fs;if(fstat(a.lastObject.fd,&sourceNow)||!MCState(sa,sourceNow)||!MCStable(a)||!MCStable(b)||!MCEmpty(b.lastObject.fd)||fstatfs(b.lastObject.fd,&fs)||!fs.f_bsize||fs.f_bavail>UINT64_MAX/fs.f_bsize||total>fs.f_bavail*(uint64_t)fs.f_bsize||token.isCancelled)return MCResult(@"rejected",@"migration.copy.preflight_changed",nil,0,0,0,nil);
    if(!fixture&&(![protections isEqualToArray:SCLoadProtections()]||!MCPolicy(protections,src)||!MCPolicy(protections,dst)))return MCResult(@"rejected",@"migration.copy.preflight_changed",nil,0,0,0,nil);
    NSString *name=[@"SysClean-Copy-" stringByAppendingString:NSUUID.UUID.UUIDString];NSString *output=[dst stringByAppendingPathComponent:name];
    if(!MCStable(b)||!MCEmpty(b.lastObject.fd)||mkdirat(b.lastObject.fd,name.fileSystemRepresentation,0700)!=0)return MCResult(@"rejected",@"migration.copy.destination_create",nil,0,0,0,nil);
    NSArray<MCFrame *> *out=MCOpen(output);struct stat createdRoot;if(!out||!MCContains(out,sb)||!MCPlain(out.lastObject.fd,&createdRoot)||!MCSameFS(b.lastObject.fd,out.lastObject.fd)||!MCBinding(b.lastObject.fd,name,out.lastObject.fd,YES)||!MCEmpty(out.lastObject.fd))return MCResult(@"partial",@"migration.copy.partial",output,0,0,0,nil);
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
            if(sf<0){ok=NO;break;}BOOL safe=MCPlain(sf,&live)&&MCState(live,expected)&&MCSameFS(a.lastObject.fd,sf)&&MCBinding(sc.lastObject.fd,leaf,sf,YES)&&MCStable(sc)&&MCStable(dc);
            if(!safe){close(sf);ok=NO;break;}
            int df=openat(dc.lastObject.fd,leaf.fileSystemRepresentation,O_RDWR|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);if(df<0){close(sf);ok=NO;break;}
            copied++;struct stat made,after,sourceAfter;BOOL bound=MCPlain(df,&made)&&MCBinding(dc.lastObject.fd,leaf,df,YES)&&MCSameFS(out.lastObject.fd,df)&&MCStable(dc);
            BOOL valid=bound&&MCHashCopy(sf,df,expected,token,&written)&&MCApplyOrdinaryMetadata(df,expected)&&fsync(df)==0&&fstat(sf,&sourceAfter)==0&&MCState(sourceAfter,expected)&&MCBinding(sc.lastObject.fd,leaf,sf,YES)&&MCStable(sc)&&MCStable(dc);
            BOOL known=fstat(df,&after)==0&&bound&&after.st_dev==made.st_dev&&after.st_ino==made.st_ino&&after.st_uid==made.st_uid&&MCBinding(dc.lastObject.fd,leaf,df,YES);
            close(df);close(sf);if(known)created[rel]=MCBox(after);else recorded=NO;
            if(!valid||!known||!MCOrdinaryMatches(after,expected)||after.st_size!=expected.st_size){ok=NO;break;}verified++;
        }
    }}
    // Restore ordinary directory permissions/timestamps only after the entire
    // content copy; generated root remains private even if source root was not.
    if(ok)for(NSString *rel in [order reverseObjectEnumerator]){struct stat expected=MCUnbox(baseline[rel]);if(!S_ISDIR(expected.st_mode))continue;
        NSArray<MCFrame *> *dc=MCOpen([output stringByAppendingPathComponent:rel]);struct stat after;if(!dc||!MCDestParents(dc,out,rel,created)||!MCApplyOrdinaryMetadata(dc.lastObject.fd,expected)||fsync(dc.lastObject.fd)||fstat(dc.lastObject.fd,&after)||!MCOrdinaryMatches(after,expected)){ok=NO;recorded=NO;break;}created[rel]=MCBox(after);
    }
    NSMutableDictionary *sourceAfter=[NSMutableDictionary dictionary],*destinationAfter=[NSMutableDictionary dictionary];NSMutableArray *ignore=[NSMutableArray array];uint64_t observedBytes=0,sourceBytes=0;
    // A complete result requires the source and every generated object to still
    // match. A cancelled copy may still be safely isolated after fresh metadata
    // verification; this does not read additional file contents.
    SCCancellationToken *fresh=[SCCancellationToken new];
    BOOL trusted=recorded&&MCStable(b)&&MCStable(out)&&MCManifest(out,out,@"",output,protections,destinationAfter,ignore,&observedBytes,fresh,NO)&&MCRecordedOnly(created,destinationAfter)&&fstat(out.lastObject.fd,&createdRoot)==0;
    if(ok){[ignore removeAllObjects];ok=trusted&&!token.isCancelled&&MCManifest(a,a,@"",src,protections,sourceAfter,ignore,&sourceBytes,token,YES)&&MCEqualManifest(baseline,sourceAfter)&&fstat(a.lastObject.fd,&sourceNow)==0&&MCState(sa,sourceNow)&&verified==copied&&written==total&&sourceBytes==total;}
    MCCopySession *session=nil;if(trusted){session=[MCCopySession new];session.destination=dst;session.generatedName=name;session.manifest=[destinationAfter copy];session.destinationState=MCBox(sb);session.generatedState=MCBox(createdRoot);session.protections=[protections copy];session.synthetic=fixture!=nil;session.canIsolate=YES;}
    if(!ok&&issue)issue(SCIncompleteIssue(SCL(@"migration.copy.partial")));
    return MCResult(ok?@"verified":@"partial",ok?@"migration.copy.verified":@"migration.copy.partial",output,copied,verified,written,session);
}
NSDictionary *SCMigrationExecuteCopy(NSURL *source,NSURL *destination,BOOL consent,SCCancellationToken *token,SCIssueSink issue){return MCExecute(source,destination,nil,consent,token,issue,NSUIntegerMax);}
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
#endif
