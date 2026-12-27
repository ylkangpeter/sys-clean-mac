#import "SCLocalization.h"
#import "SCStorage.h"
#import "SCScanEngine.h"
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/file.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

static NSString * const ProtectionKey=@"SCProtectionListV1";
BOOL SCValidProtection(NSString *s) {
    if(![s isKindOfClass:NSString.class] || !s.length || s.length>4096 ||
        [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return NO;
    if([s hasPrefix:@"/"])return [s isEqual:s.stringByStandardizingPath];
    if([s hasPrefix:@"bundle:"] || [s hasPrefix:@"rule:"]){
        NSString *idPart=[s substringFromIndex:[s rangeOfString:@":"].location+1];
        NSCharacterSet *valid=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"];
        return idPart.length>0 && [idPart rangeOfCharacterFromSet:valid.invertedSet].location==NSNotFound;
    }
    return NO;
}
NSArray<NSString *> *SCLoadProtections(void){
    id list=[[NSUserDefaults standardUserDefaults] objectForKey:ProtectionKey];
    if(!list)return @[];
    if(![list isKindOfClass:NSArray.class] || [list count]>256)return nil;
    for(id entry in list)if(!SCValidProtection(entry))return nil;
    return [list copy];
}
BOOL SCSaveProtections(NSArray<NSString *> *entries){
    if(entries.count>256)return NO;
    for(id e in entries)if(!SCValidProtection(e))return NO;
    [[NSUserDefaults standardUserDefaults] setObject:[entries copy] forKey:ProtectionKey];
    return YES;
}
static const int flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK;
static BOOL DirOK(int fd,uid_t owner,BOOL isPrivate){
    struct stat s;struct statfs fs;
    return fd>=0 && fstat(fd,&s)==0 && S_ISDIR(s.st_mode) && s.st_uid==owner &&
        !(s.st_mode&(isPrivate?0077:0022)) && fstatfs(fd,&fs)==0 && (fs.f_flags&MNT_LOCAL);
}
static BOOL Same(int parent,const char *name,int child){
    struct stat a,b;return fstat(child,&a)==0&&fstatat(parent,name,&b,AT_SYMLINK_NOFOLLOW)==0&&a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&a.st_uid==b.st_uid;
}
static BOOL SameFS(int a,int b){
    struct statfs x,y;return fstatfs(a,&x)==0&&fstatfs(b,&y)==0&&memcmp(&x.f_fsid,&y.f_fsid,sizeof x.f_fsid)==0;
}
typedef struct {int root,users,home,lib,support,data,file;} Store;
static void Close(Store f){int a[]={f.file,f.data,f.support,f.lib,f.home,f.users,f.root};for(unsigned i=0;i<7;i++)if(a[i]>=0)close(a[i]);}
static BOOL FileOK(Store f){
    struct stat a;return f.file>=0&&fstat(f.file,&a)==0&&S_ISREG(a.st_mode)&&a.st_uid==getuid()&&a.st_nlink==1&&!(a.st_mode&0077)&&Same(f.data,"History.jsonl",f.file)&&SameFS(f.data,f.file);
}
static BOOL ChainOK(Store f,NSString *home){
    return DirOK(f.root,0,NO)&&DirOK(f.users,0,NO)&&Same(f.root,"Users",f.users)&&
      DirOK(f.home,getuid(),NO)&&Same(f.users,home.lastPathComponent.fileSystemRepresentation,f.home)&&
      DirOK(f.lib,getuid(),NO)&&Same(f.home,"Library",f.lib)&&SameFS(f.home,f.lib)&&
      DirOK(f.support,getuid(),NO)&&Same(f.lib,"Application Support",f.support)&&SameFS(f.lib,f.support)&&
      DirOK(f.data,getuid(),YES)&&Same(f.support,"SysClean",f.data)&&SameFS(f.support,f.data);
}
static BOOL OpenHistory(BOOL write,Store *out,NSString **error){
    Store f={-1,-1,-1,-1,-1,-1,-1};NSString *home=SCCurrentHome();NSNumber *internal=nil;struct stat st;
    if(!home||![[NSURL fileURLWithPath:home] getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]||!internal.boolValue)goto fail;
    f.root=open("/",flags);if(!DirOK(f.root,0,NO))goto fail;
    f.users=openat(f.root,"Users",flags);if(!DirOK(f.users,0,NO)||!Same(f.root,"Users",f.users))goto fail;
    f.home=openat(f.users,home.lastPathComponent.fileSystemRepresentation,flags);if(!DirOK(f.home,getuid(),NO)||!Same(f.users,home.lastPathComponent.fileSystemRepresentation,f.home))goto fail;
    f.lib=openat(f.home,"Library",flags);if(!DirOK(f.lib,getuid(),NO)||!Same(f.home,"Library",f.lib)||!SameFS(f.home,f.lib))goto fail;
    f.support=openat(f.lib,"Application Support",flags);if(!DirOK(f.support,getuid(),NO)||!Same(f.lib,"Application Support",f.support)||!SameFS(f.lib,f.support))goto fail;
    f.data=openat(f.support,"SysClean",flags);
    if(f.data<0 && errno==ENOENT && write){
        if(mkdirat(f.support,"SysClean",0700)!=0 && errno!=EEXIST)goto fail;
        f.data=openat(f.support,"SysClean",flags);
    }
    if(f.data<0&&!write&&errno==ENOENT){Close(f);return NO;}
    if(!ChainOK(f,home))goto fail;
    if(fstatat(f.data,"History.jsonl",&st,AT_SYMLINK_NOFOLLOW)==0){
        if(!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_nlink!=1||(st.st_mode&0077))goto fail;
        f.file=openat(f.data,"History.jsonl",(write?O_WRONLY|O_APPEND:O_RDONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    }else if(errno==ENOENT&&write)f.file=openat(f.data,"History.jsonl",O_WRONLY|O_APPEND|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    else if(errno==ENOENT&&!write){Close(f);return NO;}
    if(!FileOK(f)||!ChainOK(f,home)||flock(f.file,(write?LOCK_EX:LOCK_SH)|LOCK_NB)<0||!FileOK(f)||!ChainOK(f,home))goto fail;
    *out=f;return YES;
fail: if(error)*error=SCL(@"storage.history.file.path.permissions.identity.or.lock");Close(f);return NO;
}
BOOL SCAppendHistory(NSDictionary *entry,NSString **error){
    NSData *data=[NSJSONSerialization dataWithJSONObject:entry options:0 error:NULL];
    if(!data||data.length>4096){if(error)*error=SCL(@"storage.invalid.history.summary.format");return NO;}
    NSMutableData *line=[data mutableCopy];[line appendBytes:"\n" length:1];
    Store f; if(!OpenHistory(YES,&f,error))return NO;
    struct stat s;BOOL ok=FileOK(f)&&ChainOK(f,SCCurrentHome())&&fstat(f.file,&s)==0&&s.st_size>=0&&s.st_size<2*1024*1024 &&
        write(f.file,line.bytes,line.length)==(ssize_t)line.length && fsync(f.file)==0 && FileOK(f)&&ChainOK(f,SCCurrentHome());
    Close(f);if(!ok&&error)*error=SCL(@"storage.could.not.confirm.the.history.summary.was");return ok;
}
NSArray<NSDictionary *> *SCReadHistory(NSString **error){
    Store f;if(!OpenHistory(NO,&f,error))return @[];
    struct stat s;if(fstat(f.file,&s)!=0||s.st_size<0||s.st_size>2*1024*1024){Close(f);if(error)*error=SCL(@"storage.the.history.file.is.too.large.or");return @[];}
    NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)s.st_size]; NSUInteger count=0;
    while(count<data.length){ssize_t n=read(f.file,(unsigned char*)data.mutableBytes+count,data.length-count);
        if(n<0&&errno==EINTR)continue;if(n<=0)break;count+=(NSUInteger)n;}
    BOOL valid=count==data.length&&FileOK(f)&&ChainOK(f,SCCurrentHome());Close(f);
    if(!valid){if(error)*error=SCL(@"storage.the.history.file.could.not.be.read");return @[];}
    NSString *content=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];
    if(!content){if(error)*error=SCL(@"storage.invalid.history.record.encoding");return @[];}
    NSMutableArray *out=[NSMutableArray array];for(NSString *line in [content componentsSeparatedByString:@"\n"]){
        if(!line.length)continue;
        id r=[NSJSONSerialization JSONObjectWithData:[line dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
        if([r isKindOfClass:NSDictionary.class])[out addObject:r];
        else if(error)*error=SCL(@"storage.some.history.records.were.damaged.and.skipped");
    }return [[out reverseObjectEnumerator] allObjects];
}
