#import "../Sources/Execution/SCTrashDelete.m"
#include <assert.h>
#include <stdlib.h>
#include <limits.h>
static NSDictionary *Row(NSString *path){
    struct stat s;assert(!lstat(path.fileSystemRepresentation,&s));
    return @{@"path":path,@"device":@(s.st_dev),@"inode":@(s.st_ino),
             @"ctimeSec":@(s.st_ctimespec.tv_sec),@"ctimeNS":@(s.st_ctimespec.tv_nsec)};
}
int main(void){@autoreleasepool{
    NSFileManager *fm=NSFileManager.defaultManager;
    char resolved[PATH_MAX];assert(realpath(NSTemporaryDirectory().fileSystemRepresentation,resolved));
    FixtureRoot=[[NSFileManager defaultManager] stringWithFileSystemRepresentation:resolved length:strlen(resolved)];
    FixtureRoot=[FixtureRoot stringByAppendingPathComponent:NSUUID.UUID.UUIDString];
    NSString *folder=[FixtureRoot stringByAppendingPathComponent:@"folder"];
    assert([fm createDirectoryAtPath:folder withIntermediateDirectories:YES attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    assert(!chmod(FixtureRoot.fileSystemRepresentation,0700));
    assert(!lstat(FixtureRoot.fileSystemRepresentation,&FixtureIdentity));
    NSString *file=[folder stringByAppendingPathComponent:@"item.txt"];
    assert([fm createFileAtPath:file contents:[NSData data] attributes:nil]);
    SCCancellationToken *token=[SCCancellationToken new];NSDictionary *row=Row(folder);
    assert(!ManifestForRow(row,@[@"ext:txt"],token));
    NSArray *items=ManifestForRow(row,@[],token);
    assert(items.count==2&&[items.firstObject[@"path"] isEqual:file]);
    NSMutableDictionary *map=[NSMutableDictionary dictionary];
    for(NSDictionary *item in items)map[item[@"path"]]=item;
    assert(!chmod(folder.fileSystemRepresentation,0777));
    assert(RemoveOne(items.firstObject,map,FixtureRoot,token)==SCDeleteNotAttempted);
    assert(RemoveOne(items.lastObject,map,FixtureRoot,token)==SCDeleteNotAttempted);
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
    NSDictionary *obs=ManifestForRow(Row(fresh),@[],[SCCancellationToken new]).firstObject;
    assert(obs);
    assert([fm moveItemAtPath:fresh toPath:[fresh stringByAppendingString:@".old"] error:NULL]);
    assert([fm createFileAtPath:fresh contents:nil attributes:nil]);
    SCCancellationToken *liveToken=[SCCancellationToken new];
    assert(RemoveOne(obs,@{},FixtureRoot,liveToken)==SCDeleteNotAttempted);
    NSArray *newManifest=ManifestForRow(Row(fresh),@[],[SCCancellationToken new]);assert(newManifest.count==1);
    // Real deletion limited to this one exclusively generated test file; the
    // same inode-bound manifest engine is used by production.
    // A valid entry must survive cancellation even after the caller validated it.
    assert(RemoveOne(newManifest.firstObject,@{},FixtureRoot,token)==SCDeleteNotAttempted);
    assert([fm fileExistsAtPath:fresh]);
    assert(RemoveOne(newManifest.firstObject,@{},FixtureRoot,liveToken)==SCDeleteRemoved);
    assert([fm fileExistsAtPath:other]);
    // Four scopes use frozen rows; same device does not imply same Trash root.
    NSDictionary *a=@{@"path":@"/fixture/trash-a/a",@"trashRoot":@"/fixture/trash-a",@"volumeKey":@"mount-a",@"volume":@1};
    NSDictionary *b=@{@"path":@"/fixture/trash-a/b",@"trashRoot":@"/fixture/trash-a",@"volumeKey":@"mount-a",@"volume":@1};
    NSDictionary *c=@{@"path":@"/fixture/trash-b/c",@"trashRoot":@"/fixture/trash-b",@"volumeKey":@"mount-b",@"volume":@1};
    NSMutableArray *all=[NSMutableArray arrayWithArray:@[a,b,c]],*filtered=[NSMutableArray arrayWithArray:@[b,c]];
    assert([SCTrashDeletionRows(SCTrashDeletionSelected,all,filtered,@[b],NO) isEqual:@[b]]);
    assert(([SCTrashDeletionRows(SCTrashDeletionFiltered,all,filtered,@[b],YES) isEqual:@[b,c]]));
    assert(([SCTrashDeletionRows(SCTrashDeletionVolume,all,filtered,@[b],YES) isEqual:@[a,b]]));
    assert(([SCTrashDeletionRows(SCTrashDeletionAll,all,filtered,@[b],YES) isEqual:@[a,b,c]]));
    assert((!SCTrashDeletionRows(SCTrashDeletionVolume,all,filtered,@[a,c],YES).count));
    assert(!SCTrashDeletionRows(SCTrashDeletionFiltered,all,filtered,@[b],NO).count);
    assert(!SCTrashDeletionRows(SCTrashDeletionVolume,all,filtered,@[b],NO).count);
    assert(!SCTrashDeletionRows(SCTrashDeletionAll,all,filtered,@[b],NO).count);
    NSArray *frozen=SCTrashDeletionRows(SCTrashDeletionAll,all,filtered,@[],YES);
    [all addObject:@{@"path":@"/fixture/trash-a/new",@"trashRoot":@"/fixture/trash-a"}];
    assert(frozen.count==3);
    // CLI cannot consume noninteractive input even if two textual tokens were
    // piped in. Use a real pipe, never production Trash inventory.
    int saved=dup(STDIN_FILENO),fds[2];assert(saved>=0&&!pipe(fds));
    assert(write(fds[1],"REVIEW\nDELETE\n",14)==14);close(fds[1]);assert(dup2(fds[0],STDIN_FILENO)>=0);close(fds[0]);
    assert(SCTrashInteractive(@[],@[],NO)==2);assert(dup2(saved,STDIN_FILENO)>=0);close(saved);
    // Cooperative cancellation must stop both interactive preview and execution
    // before deleting any fixture file.
    assert(SCTrashInteractiveWithToken(@[Row(other)],@[],YES,token)==130);
    NSString *cancelTarget=[FixtureRoot stringByAppendingPathComponent:@"cancel-keep.txt"];
    assert([fm createFileAtPath:cancelTarget contents:[@"keep" dataUsingEncoding:NSUTF8StringEncoding] attributes:nil]);
    NSDictionary *cancelRow=Row(cancelTarget);
    NSArray *cancelItems=ManifestForRow(cancelRow,@[],liveToken);
    assert(cancelItems.count==1);
    NSArray *cancelPlans=@[@{@"row":cancelRow,@"items":cancelItems}];
    SCCancellationToken *cancelled=[SCCancellationToken new];
    [cancelled cancel];
    BOOL cancelSuccess=YES;
    NSString *cancelResult=Execute(cancelPlans,@[],@[@1,@2],cancelled,&cancelSuccess);
    assert(cancelResult.length>0);
    assert(!cancelSuccess);
    assert([fm fileExistsAtPath:cancelTarget]);
    [NSApplication sharedApplication];
    for(NSUInteger scope=SCTrashDeletionSelected;scope<=SCTrashDeletionAll;scope++){
        NSAlert *review=ReviewAlert(@[],@[a],(SCTrashDeletionScope)scope),*final=FinalAlert((SCTrashDeletionScope)scope);
        assert(review.buttons.count==2&&final.buttons.count==2&&review!=final);
        assert([review.buttons.firstObject.keyEquivalent isEqual:@"\r"]&&!review.buttons.lastObject.keyEquivalent.length);
        assert([final.buttons.firstObject.keyEquivalent isEqual:@"\r"]&&!final.buttons.lastObject.keyEquivalent.length);
    }
    // Do not auto-remove fixture directory; it contains deliberately altered
    // entries. Hosted disposable tests may discard the entire VM.
    fprintf(stderr,"SCTrashDeleteTests passed (isolated fixture retained).\n");
}return 0;}
