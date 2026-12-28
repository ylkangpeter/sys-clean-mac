#import <Foundation/Foundation.h>
#import "SCTransferMetadata.h"
#include <assert.h>
#include <membership.h>
#include <uuid/uuid.h>
// This standalone test writes exclusively named objects in the explicit
// synthetic roots created by native-transfer-acceptance.sh. Nothing is
// recursively cleaned; the script uses a disposable runner/disk image.
static int OpenPrivate(const char *path){
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);struct stat st;
    if(fd<0||fstat(fd,&st)||st.st_uid!=getuid()||(st.st_mode&0077)){if(fd>=0)close(fd);return -1;}return fd;
}
static int CreateFile(int parent,const char *name,off_t size){
    int fd=openat(parent,name,O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);if(fd<0)return -1;
    if(ftruncate(fd,size)||pwrite(fd,"X",1,0)!=1||fsync(fd)){close(fd);return -1;}return fd;
}
static BOOL Copy(int from,const char *name,int to,const char *newName,SCTransferCancel stop){
    struct stat x,y;if(fstatat(from,name,&x,AT_SYMLINK_NOFOLLOW)||fstat(to,&y))return NO;
    SCTransferBudget budget={0};return SCTransferCopyAt(from,name,to,newName,x,x.st_dev,y.st_dev,0,&budget,stop,@"",nil);
}
int main(int argc,const char **argv){@autoreleasepool{
    assert(argc==3&&getuid()!=0&&getuid()==geteuid());
    int source=OpenPrivate(argv[1]),target=OpenPrivate(argv[2]);assert(source>=0&&target>=0);
    struct stat a,b;assert(fstat(source,&a)==0&&fstat(target,&b)==0&&a.st_dev!=b.st_dev&&SCTransferWritableFilesystem(target));
    assert(mkdirat(source,"folder",0700)==0);
    int dir=openat(source,"folder",O_RDONLY|O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC);assert(dir>=0);
    int f=CreateFile(dir,"example",1024);assert(f>=0);
    assert(fsetxattr(f,"com.example.sysclean.synthetic","metadata",8,0,0)==0);
    assert(fsetxattr(dir,"com.example.sysclean.synthetic","folder",6,0,0)==0);
    uuid_t owner;assert(mbr_uid_to_uuid(getuid(),owner)==0);
    acl_t acl=acl_init(1);acl_entry_t entry=NULL;acl_permset_t perms=NULL;
    assert(acl&&acl_create_entry(&acl,&entry)==0&&acl_set_tag_type(entry,ACL_EXTENDED_ALLOW)==0&&
      acl_set_qualifier(entry,&owner)==0&&acl_get_permset(entry,&perms)==0&&acl_add_perm(perms,ACL_READ_DATA)==0&&acl_set_fd_np(f,acl,ACL_TYPE_EXTENDED)==0);
    acl_free(acl);
    struct timespec times[2]={{1735689600,125000000},{1735689600,125000000}};
    assert(futimens(f,times)==0&&fchmod(f,0640)==0);
    assert(Copy(source,"folder",target,"restored",nil));
    int restored=openat(target,"restored",O_RDONLY|O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC);assert(restored>=0&&SCTransferMetadataEqual(dir,restored));
    int rf=openat(restored,"example",O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    assert(rf>=0&&SCTransferMetadataEqual(f,rf));
    char x=0;assert(pread(f,&x,1,0)==1&&x=='X'&&pread(rf,&x,1,0)==1&&x=='X');
    // Existing destination conflict never changes either copy.
    assert(!Copy(source,"folder",target,"restored",nil)&&SCTransferMetadataEqual(f,rf));
    struct stat original;assert(fstat(f,&original)==0);
    close(rf);close(restored);close(f);close(dir);
    // Actual filesystem space exhaustion on small, isolated destination.
    struct statfs capacity;assert(fstatfs(target,&capacity)==0);
    uint64_t available=(uint64_t)capacity.f_bavail*capacity.f_bsize;
    assert(available>0&&available<UINT64_C(512)*1024*1024);
    off_t tooLarge=(off_t)(available+UINT64_C(16)*1024*1024);
    int big=CreateFile(source,"too-large",tooLarge);assert(big>=0);
    struct stat before,after;assert(fstat(big,&before)==0);
    assert(!Copy(source,"too-large",target,"partial-space",nil));
    assert(fstat(big,&after)==0&&SCTransferStableStat(before,after));
    assert(pread(big,&x,1,0)==1&&x=='X');close(big);
    // A cancelled or unavailable destination cannot mutate the source.
    assert(!Copy(source,"folder",target,"cancelled",^BOOL{return YES;}));
    close(target);assert(!Copy(source,"folder",-1,"unavailable",nil));
    close(source);
    puts("Native cross-volume copy: verified bytes and extended metadata; no overwrite; ENOSPC kept source; cancellation/unavailable destination denied.");
}return 0;}
