#import "../Sources/Execution/SCTrashDelete.m"
#include <assert.h>
static NSDictionary *Row(NSString *path){
    struct stat s;assert(!lstat(path.fileSystemRepresentation,&s));
    return @{@"path":path,@"device":@(s.st_dev),@"inode":@(s.st_ino),
             @"ctimeSec":@(s.st_ctimespec.tv_sec),@"ctimeNS":@(s.st_ctimespec.tv_nsec)};
}
int main(void){@autoreleasepool{
    NSFileManager *fm=NSFileManager.defaultManager;
    FixtureRoot=[NSTemporaryDirectory().stringByResolvingSymlinksInPath stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSString *folder=[FixtureRoot stringByAppendingPathComponent:@"folder"];
    assert([fm createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    assert(!chmod(FixtureRoot.fileSystemRepresentation,0700));
    NSString *file=[folder stringByAppendingPathComponent:@"item.txt"];
    assert([fm createFileAtPath:file contents:[NSData data] attributes:nil]);
    SCCancellationToken *token=[SCCancellationToken new];NSDictionary *row=Row(folder);
    assert(!ManifestForRow(row,@[@"ext:txt"],token));
    NSArray *items=ManifestForRow(row,@[],token);
    assert(items.count==2&&[items.firstObject[@"path"] isEqual:file]);
    NSMutableDictionary *map=[NSMutableDictionary dictionary];
    for(NSDictionary *item in items)map[item[@"path"]]=item;
    assert(!chmod(folder.fileSystemRepresentation,0777));
    assert(!RemoveOne(items.firstObject,map,FixtureRoot));
    assert(!RemoveOne(items.lastObject,map,FixtureRoot));
    assert([fm fileExistsAtPath:file]);
    assert(!chmod(folder.fileSystemRepresentation,0700));
    NSString *other=[folder stringByAppendingPathComponent:@"new"];
    assert([fm createFileAtPath:other contents:nil attributes:nil]);
    assert(![items isEqual:ManifestForRow(row,@[],token)]);
    assert(!ManifestForRow(Row(file),@[],token));
    assert(!symlink(other.fileSystemRepresentation,[folder stringByAppendingPathComponent:@"link"].fileSystemRepresentation));
    assert(!ManifestForRow(Row(folder),@[],token));
    [token cancel];assert(!ManifestForRow(Row(folder),@[],token));
    NSString *fresh=[FixtureRoot stringByAppendingPathComponent:@"test"];
    assert([fm createFileAtPath:fresh contents:nil attributes:nil]);
    NSDictionary *obs=Row(fresh);
    assert([fm moveItemAtPath:fresh toPath:[fresh stringByAppendingString:@".old"] error:NULL]);
    assert([fm createFileAtPath:fresh contents:nil attributes:nil]);
    assert(!RemoveOne(obs,@{},FixtureRoot));
    assert(RemoveOne(Row(fresh),@{},FixtureRoot));
    assert([fm fileExistsAtPath:other]);
    assert([fm removeItemAtPath:FixtureRoot error:NULL]);
}return 0;}
