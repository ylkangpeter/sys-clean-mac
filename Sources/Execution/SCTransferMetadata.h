#ifndef SC_TRANSFER_METADATA_H
#define SC_TRANSFER_METADATA_H

// Shared descriptor-based metadata comparison for explicit local copies.
// Never interpret or log ACL / extended-attribute payloads. Unsupported or
// unreadable attributes fail closed, and no copy is authorized by this helper.
#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonDigest.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <sys/resource.h>
#include <sys/xattr.h>
#include <sys/acl.h>
#include <sys/attr.h>
#include <copyfile.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <stdint.h>

static inline BOOL SCTimeEqual(struct timespec a,struct timespec b){
    return a.tv_sec==b.tv_sec&&a.tv_nsec==b.tv_nsec;
}
static inline BOOL SCTransferStableStat(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid&&
        a.st_mode==b.st_mode&&a.st_nlink==b.st_nlink&&a.st_size==b.st_size&&a.st_flags==b.st_flags&&
        SCTimeEqual(a.st_mtimespec,b.st_mtimespec)&&SCTimeEqual(a.st_ctimespec,b.st_ctimespec)&&
        SCTimeEqual(a.st_birthtimespec,b.st_birthtimespec);
}
// Strict preservation capability is not presumed on FAT/exFAT, network
// filesystems, no-owners mounts or read-only volumes. APFS/HFS still require
// real copy verification; volume permissions and free space can change.
static inline BOOL SCTransferWritableFilesystem(int fd){
    struct statfs fs;
    return fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL)&&!(fs.f_flags&MNT_RDONLY)&&
#ifdef MNT_IGNORE_OWNERSHIP
        !(fs.f_flags&MNT_IGNORE_OWNERSHIP)&&
#endif
        (!strcmp(fs.f_fstypename,"apfs")||!strcmp(fs.f_fstypename,"hfs"));
}
static inline NSData *SCTransferDigest(const void *bytes,size_t n){
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(bytes,(CC_LONG)n,digest);
    return [NSData dataWithBytes:digest length:sizeof digest];
}
static inline NSData *SCTransferACLDigest(int fd){
    errno=0;acl_t acl=acl_get_fd_np(fd,ACL_TYPE_EXTENDED);
    if(!acl){if(errno==ENOENT||errno==ENOATTR)return [NSData data];return nil;}
    acl_entry_t entry=NULL;errno=0;
    if(acl_get_entry(acl,ACL_FIRST_ENTRY,&entry)!=0){
        int e=errno;acl_free(acl);return e==EINVAL?[NSData data]:nil;
    }
    ssize_t n=0;char *text=acl_to_text(acl,&n);acl_free(acl);
    if(!text)return nil;
    NSData *digest=n>=0&&n<=1024*1024?SCTransferDigest(text,(size_t)n):nil;
    acl_free(text);return digest;
}
// Bounded byte verification includes resource forks counted as xattrs. Values
// only exist in memory while hashing and are not emitted to history or the UI.
static inline NSDictionary<NSString *,NSData *> *SCTransferXattrDigests(int fd){
    const size_t maxList=64*1024,maxData=16*1024*1024;
    ssize_t listSize=flistxattr(fd,NULL,0,0);
    if(listSize<0||(size_t)listSize>maxList)return nil;
    if(!listSize)return @{};
    char *names=malloc((size_t)listSize);if(!names)return nil;
    BOOL ok=flistxattr(fd,names,(size_t)listSize,0)==listSize;
    size_t used=0,offset=0;
    NSMutableDictionary *result=[NSMutableDictionary dictionary];
    while(ok&&offset<(size_t)listSize){
        char *name=names+offset;char *end=memchr(name,0,(size_t)listSize-offset);
        if(!end||end==name){ok=NO;break;}
        offset+=(size_t)(end-name)+1;
        NSString *key=[[NSString alloc]initWithUTF8String:name];
        if(!key||result[key]||result.count>=256){ok=NO;break;}
        ssize_t n=fgetxattr(fd,name,NULL,0,0,0);
        if(n<0||(size_t)n>maxData-used){ok=NO;break;}
        unsigned char *value=malloc(MAX((size_t)n,1u));
        if(!value){ok=NO;break;}
        ok=fgetxattr(fd,name,value,(size_t)n,0,0)==n;
        if(ok){result[key]=SCTransferDigest(value,(size_t)n);used+=(size_t)n;}
        memset(value,0,MAX((size_t)n,1u));free(value);
    }
    free(names);return ok?[result copy]:nil;
}
static inline NSDictionary *SCTransferMetadata(int fd,struct stat *out){
    struct stat s,after;
    if(fstat(fd,&s)||s.st_uid!=getuid()||s.st_flags||(s.st_mode&07000)||
       (!S_ISDIR(s.st_mode)&&(!S_ISREG(s.st_mode)||s.st_nlink!=1)))return nil;
    NSData *acl=SCTransferACLDigest(fd);NSDictionary *attrs=SCTransferXattrDigests(fd);
    if(!acl||!attrs||fstat(fd,&after)||!SCTransferStableStat(s,after))return nil;
    if(out)*out=s;
    return @{@"uid":@(s.st_uid),@"gid":@(s.st_gid),@"mode":@(s.st_mode&0777),
        @"modifiedSec":@(s.st_mtimespec.tv_sec),@"modifiedNS":@(s.st_mtimespec.tv_nsec),
        @"createdSec":@(s.st_birthtimespec.tv_sec),@"createdNS":@(s.st_birthtimespec.tv_nsec),
        @"acl":acl,@"xattrs":attrs};
}
static inline BOOL SCTransferMetadataEqual(int source,int destination){
    NSDictionary *a=SCTransferMetadata(source,NULL),*b=SCTransferMetadata(destination,NULL);
    return a&&b&&[a isEqual:b];
}
// Copy only metadata after content verification, preserving source. Strictly
// verify owner/group, chmod permissions, mtime, birth time, ACL, and all bounded
// xattrs. atime is restored at this point but later reads by this or another
// process can update it, and ctime is system-managed (cannot be preserved).
static inline BOOL SCTransferApplyMetadata(int source,int destination,struct stat expected){
    struct stat actual,target,after;
    NSDictionary *before=SCTransferMetadata(source,&actual);
    if(!before||!SCTransferStableStat(expected,actual)||!SCTransferWritableFilesystem(destination)||
       fstat(destination,&target)||target.st_uid!=getuid()||target.st_flags||
       (target.st_dev==actual.st_dev&&target.st_ino==actual.st_ino))return NO;
    if(fcopyfile(source,destination,NULL,COPYFILE_METADATA)!=0)return NO;
    // Some implementations omit creation time from COPYFILE_STAT. Explicitly
    // attempt to preserve it and reject unsupported destinations if it differs.
    if(fstat(destination,&target))return NO;
    if(!SCTimeEqual(target.st_birthtimespec,expected.st_birthtimespec)){
        struct attrlist attrs={0};attrs.bitmapcount=ATTR_BIT_MAP_COUNT;attrs.commonattr=ATTR_CMN_CRTIME;
        struct timespec born=expected.st_birthtimespec;
        if(fsetattrlist(destination,&attrs,&born,sizeof born,0)!=0)return NO;
    }
    struct timespec times[2]={expected.st_atimespec,expected.st_mtimespec};
    if(futimens(destination,times)!=0||fstat(source,&after)||!SCTransferStableStat(expected,after))return NO;
    NSDictionary *copied=SCTransferMetadata(destination,NULL);
    return copied&&[copied isEqual:before]&&fsync(destination)==0;
}
// The legacy migration and the cross-volume Trash recovery both use the same
// exclusive-copy walker. It never deletes any output, even on failure. Output
// remains under its staging name until the caller rechecks and publishes it.
typedef BOOL (^SCTransferCancel)(void);
typedef BOOL (^SCTransferItemAllowed)(NSString *relative);
typedef struct {NSUInteger items;uint64_t bytes;} SCTransferBudget;
static inline BOOL SCTransferCancelRequested(SCTransferCancel stop){return stop&&stop();}
static inline BOOL SCTransferSameObject(struct stat a,struct stat b){return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid;}
static inline NSUInteger SCTransferDepthLimit(NSUInteger fdsPerLevel,NSUInteger hardCap){
    struct rlimit rl;
    if(getrlimit(RLIMIT_NOFILE,&rl)!=0)return MIN(hardCap,(NSUInteger)64);
    rlim_t avail=rl.rlim_cur>64?rl.rlim_cur-48:16;
    if(fdsPerLevel==0)fdsPerLevel=1;
    rlim_t dynamic=avail/fdsPerLevel;
    if(dynamic<1)dynamic=1;
    return dynamic<(rlim_t)hardCap?(NSUInteger)dynamic:hardCap;
}
static inline BOOL SCTransferCopyFileBytes(int source,int target,off_t size,SCTransferCancel stop){
    const size_t bufSize=131072;
    unsigned char *buf=malloc(bufSize);
    if(!buf)return NO;
    CC_SHA256_CTX srcCtx,dstCtx;
    CC_SHA256_Init(&srcCtx);
    CC_SHA256_Init(&dstCtx);
    off_t offset=0;BOOL ok=size>=0;
    while(ok&&offset<size&&!SCTransferCancelRequested(stop)){
        size_t ask=(size_t)MIN((off_t)bufSize,size-offset),x=0,y=0;
        while(x<ask){ssize_t n=pread(source,buf+x,ask-x,offset+(off_t)x);if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}x+=(size_t)n;}
        if(ok)CC_SHA256_Update(&srcCtx,buf,(CC_LONG)x);
        while(ok&&y<ask){ssize_t n=pwrite(target,buf+y,ask-y,offset+(off_t)y);if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}y+=(size_t)n;}
        offset+=(off_t)x;
    }
    unsigned char srcDigest[CC_SHA256_DIGEST_LENGTH],dstDigest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(srcDigest,&srcCtx);
    ok=ok&&offset==size&&!SCTransferCancelRequested(stop)&&fsync(target)==0;
    offset=0;
    while(ok&&offset<size&&!SCTransferCancelRequested(stop)){
        size_t ask=(size_t)MIN((off_t)bufSize,size-offset),y=0;
        while(y<ask){ssize_t n=pread(target,buf+y,ask-y,offset+(off_t)y);if(n<0&&errno==EINTR)continue;if(n<=0){ok=NO;break;}y+=(size_t)n;}
        if(ok)CC_SHA256_Update(&dstCtx,buf,(CC_LONG)y);
        offset+=(off_t)y;
    }
    CC_SHA256_Final(dstDigest,&dstCtx);
    unsigned char trailing=0;ssize_t extra=0;
    if(ok){do{extra=pread(target,&trailing,1,size);}while(extra<0&&errno==EINTR);}
    struct stat last;
    ok=ok&&offset==size&&extra==0&&!SCTransferCancelRequested(stop)&&
        fstat(target,&last)==0&&last.st_size==size&&
        memcmp(srcDigest,dstDigest,CC_SHA256_DIGEST_LENGTH)==0;
    memset(buf,0,bufSize);free(buf);
    memset(srcDigest,0,sizeof srcDigest);memset(dstDigest,0,sizeof dstDigest);
    return ok;
}
static inline BOOL SCTransferValidLeaf(const char *name){
    return name&&*name&&!strchr(name,'/')&&strcmp(name,".")&&strcmp(name,"..");
}
static inline BOOL SCTransferCopyAt(int source,const char *name,int target,const char *newName,
                                   struct stat expected,dev_t sourceDev,dev_t targetDev,
                                   NSUInteger depth,SCTransferBudget *budget,SCTransferCancel stop,NSString *relative,SCTransferItemAllowed allowed){
    if(!SCTransferValidLeaf(name)||!SCTransferValidLeaf(newName)||!budget||depth>SCTransferDepthLimit(2,128)||
       budget->items>=100000||SCTransferCancelRequested(stop)||(allowed&&!allowed(relative))||expected.st_dev!=sourceDev||
       expected.st_uid!=getuid()||expected.st_flags||expected.st_mode&07000||
       (!S_ISDIR(expected.st_mode)&&(!S_ISREG(expected.st_mode)||expected.st_nlink!=1)))return NO;
    BOOL directory=S_ISDIR(expected.st_mode);
    if(!directory&&(expected.st_size<0||(uint64_t)expected.st_size>(UINT64_C(64)<<30)-budget->bytes))return NO;
    budget->items++;if(!directory)budget->bytes+=(uint64_t)expected.st_size;
    int flags=O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    int in=openat(source,name,flags|(directory?O_DIRECTORY:0));if(in<0)return NO;
    int out=-1;struct stat old,created,now,staged;
    BOOL ok=SCTransferMetadata(in,&old)!=nil&&SCTransferStableStat(old,expected)&&
        fstatat(source,name,&now,AT_SYMLINK_NOFOLLOW)==0&&SCTransferStableStat(now,expected)&&
        SCTransferWritableFilesystem(target)&&fstat(target,&staged)==0&&staged.st_dev==targetDev;
    if(ok){
        if(directory){if(mkdirat(target,newName,0700)==0)out=openat(target,newName,flags|O_DIRECTORY);}
        else out=openat(target,newName,O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK,0600);
    }
    ok=ok&&out>=0&&fstat(out,&created)==0&&created.st_dev==targetDev&&created.st_uid==getuid()&&
        fstatat(target,newName,&staged,AT_SYMLINK_NOFOLLOW)==0&&SCTransferSameObject(created,staged);
    if(ok&&directory){
        int fresh=openat(in,".",flags|O_DIRECTORY);struct stat streamState;
        DIR *stream=NULL;
        if(fresh>=0&&fstat(fresh,&streamState)==0&&SCTransferSameObject(streamState,old))stream=fdopendir(fresh);
        if(!stream){if(fresh>=0)close(fresh);ok=NO;}
        NSMutableArray<NSString *> *childNames=stream?[NSMutableArray array]:nil;
        while(stream&&ok){
            if(SCTransferCancelRequested(stop)){ok=NO;break;}
            errno=0;struct dirent *e=readdir(stream);if(!e){if(errno)ok=NO;break;}
            if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
            NSString *leaf=[[NSString alloc]initWithUTF8String:e->d_name];
            if(!leaf||!leaf.length||!leaf.fileSystemRepresentation||strcmp(leaf.fileSystemRepresentation,e->d_name)!=0){ok=NO;break;}
            if(childNames.count>=100000||budget->items>100000-childNames.count){ok=NO;break;}
            [childNames addObject:leaf];
        }
        if(stream&&closedir(stream))ok=NO;
        if(ok){
            for(NSString *leaf in childNames){
                if(SCTransferCancelRequested(stop)){ok=NO;break;}
                const char *cname=leaf.fileSystemRepresentation;
                struct stat child;
                NSString *childRelative=relative.length?[relative stringByAppendingPathComponent:leaf]:leaf;
                if(!cname||!childRelative||fstatat(in,cname,&child,AT_SYMLINK_NOFOLLOW)||
                   !SCTransferCopyAt(in,cname,out,cname,child,sourceDev,targetDev,depth+1,budget,stop,childRelative,allowed)){ok=NO;break;}
            }
        }
    }else if(ok)ok=SCTransferCopyFileBytes(in,out,expected.st_size,stop);
    ok=ok&&!SCTransferCancelRequested(stop)&&(!allowed||allowed(relative))&&SCTransferApplyMetadata(in,out,expected)&&
        fstatat(source,name,&now,AT_SYMLINK_NOFOLLOW)==0&&SCTransferStableStat(now,expected)&&
        fstatat(target,newName,&staged,AT_SYMLINK_NOFOLLOW)==0&&SCTransferSameObject(staged,created);
    if(out>=0){if(close(out))ok=NO;}close(in);
    return ok&&fsync(target)==0;
}
#endif
