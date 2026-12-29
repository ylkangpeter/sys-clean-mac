#import "SCTrashDelete.h"
#import "SCStorage.h"
#import "SCScanEngine.h"
#import "SCRecovery.h"
#import "SCLanguage.h"
#import <objc/runtime.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <dirent.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <limits.h>

static BOOL ExactAbsoluteTrashPath(NSString *path){
    if(![path isKindOfClass:NSString.class]||!path.isAbsolutePath||
        ![path isEqual:[NSString pathWithComponents:path.pathComponents]])return NO;
    for(NSString *part in path.pathComponents)if([part isEqual:@"."]||[part isEqual:@".."])return NO;
    return YES;
}
static int OpenFolder(NSString *path){
    if(!ExactAbsoluteTrashPath(path))return -1;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    for(NSString *part in path.pathComponents){
        if([part isEqual:@"/"])continue;
        if(fd<0)return -1;
        int child=([part isEqual:@"."]||[part isEqual:@".."])?-1:
            openat(fd,part.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);fd=child;
    }
    return fd;
}
#ifdef SC_TRASH_TESTING
static NSString *FixtureRoot;
static struct stat FixtureIdentity;
#endif
static BOOL TrashRoot(NSString *root,int fd){
    struct stat st;struct statfs fs;
    if(fd<0||!getuid()||geteuid()!=getuid()||fstat(fd,&st)||st.st_uid!=getuid()||st.st_flags||(st.st_mode&0022)||
       fstatfs(fd,&fs)||!(fs.f_flags&MNT_LOCAL)||(fs.f_flags&MNT_RDONLY))return NO;
#ifdef SC_TRASH_TESTING
    return FixtureRoot&&[root isEqual:FixtureRoot]&&st.st_dev==FixtureIdentity.st_dev&&st.st_ino==FixtureIdentity.st_ino;
#else
    if([root isEqual:[SCCurrentHome() stringByAppendingPathComponent:@".Trash"]])return YES;
    NSString *volume=[NSFileManager.defaultManager stringWithFileSystemRepresentation:fs.f_mntonname length:strlen(fs.f_mntonname)];
    return [root isEqual:[volume stringByAppendingPathComponent:[NSString stringWithFormat:@".Trashes/%u",getuid()]]];
#endif
}
static BOOL Identity(NSDictionary *row,struct stat st,BOOL timestamp){
    for(NSString *k in @[@"device",@"inode",@"ctimeSec",@"ctimeNS"])if(![row[k] isKindOfClass:NSNumber.class])return NO;
    return [row[@"device"] unsignedLongLongValue]==(uint64_t)st.st_dev&&[row[@"inode"] unsignedLongLongValue]==st.st_ino&&
      (!row[@"birthSec"]||([row[@"birthSec"] longLongValue]==st.st_birthtimespec.tv_sec&&[row[@"birthNS"] longLongValue]==st.st_birthtimespec.tv_nsec))&&
      (!timestamp||([row[@"ctimeSec"] longLongValue]==st.st_ctimespec.tv_sec&&[row[@"ctimeNS"] longLongValue]==st.st_ctimespec.tv_nsec));
}
static BOOL SameObservation(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_uid==b.st_uid&&a.st_mode==b.st_mode&&
        a.st_flags==b.st_flags&&a.st_nlink==b.st_nlink&&a.st_size==b.st_size&&
        a.st_birthtimespec.tv_sec==b.st_birthtimespec.tv_sec&&a.st_birthtimespec.tv_nsec==b.st_birthtimespec.tv_nsec&&
        a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec&&
        a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec;
}
static BOOL RootMatches(NSDictionary *entry,struct stat st){
    return [entry[@"rootDevice"] isKindOfClass:NSNumber.class]&&[entry[@"rootInode"] isKindOfClass:NSNumber.class]&&
        [entry[@"rootDevice"] unsignedLongLongValue]==(uint64_t)st.st_dev&&[entry[@"rootInode"] unsignedLongLongValue]==st.st_ino&&
        [entry[@"rootBirthSec"] longLongValue]==st.st_birthtimespec.tv_sec&&[entry[@"rootBirthNS"] longLongValue]==st.st_birthtimespec.tv_nsec;
}
static const NSUInteger ManifestLimit=100000;
static BOOL Collect(int parent,NSString *path,NSString *original,dev_t device,NSArray *policy,NSMutableArray *items,SCCancellationToken *token){
    NSString *name=path.lastPathComponent;
    struct stat st;
    if(path.pathComponents.count>256||items.count>=ManifestLimit||token.cancelled||!name.length||[name isEqual:@"."]||[name isEqual:@".."]||
       fstatat(parent,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)||st.st_dev!=device||st.st_uid!=getuid()||
       st.st_flags||SCPathIsProtected(path,policy)||(original&&SCOriginalIsProtected(original,policy)))return NO;
    BOOL directory=S_ISDIR(st.st_mode);
    if(!directory&&(!S_ISREG(st.st_mode)||st.st_nlink!=1))return NO;
    if(directory){
        int child=openat(parent,name.fileSystemRepresentation,O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
        struct stat check;
        if(child<0)return NO;
        if(fstat(child,&check)||!SameObservation(check,st)||(check.st_mode&0022)){close(child);return NO;}
        DIR *stream=fdopendir(child);if(!stream){close(child);return NO;}
        BOOL ok=YES;
        while(ok)@autoreleasepool{
            errno=0;struct dirent *entry=readdir(stream);
            if(!entry){ok=errno==0;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            NSString *part=[NSFileManager.defaultManager stringWithFileSystemRepresentation:entry->d_name length:entry->d_namlen];
            if(!part.length||strcmp(part.fileSystemRepresentation,entry->d_name)){ok=NO;break;}
            ok=Collect(child,[path stringByAppendingPathComponent:part],[original stringByAppendingPathComponent:part],device,policy,items,token);
        }
        if(ok)ok=!fstat(child,&check)&&SameObservation(check,st);
        if(closedir(stream)||!ok)return NO;
    }else{
        // Metadata verification only; ensure that an unreadable child is not
        // silently included in a whole-folder deletion.
        int child=openat(parent,name.fileSystemRepresentation,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
        struct stat check;
        BOOL ok=child>=0&&!fstat(child,&check)&&SameObservation(check,st);
        if(child>=0)close(child);
        if(!ok)return NO;
    }
    struct stat named;
    if(token.cancelled||fstatat(parent,name.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW)||
       !SameObservation(st,named)||items.count>=ManifestLimit)return NO;
    [items addObject:@{@"path":path,@"device":@((uint64_t)device),@"inode":@(st.st_ino),@"ctimeSec":@(st.st_ctimespec.tv_sec),
        @"ctimeNS":@(st.st_ctimespec.tv_nsec),@"birthSec":@(st.st_birthtimespec.tv_sec),@"birthNS":@(st.st_birthtimespec.tv_nsec),@"directory":@(directory),@"bytes":@(directory?0:st.st_size)}];
    return YES;
}
static NSArray *ManifestForRow(NSDictionary *row,NSArray *policy,SCCancellationToken *token){
    NSString *path=row[@"path"];
    if(![policy isKindOfClass:NSArray.class]||![path isKindOfClass:NSString.class]||!ExactAbsoluteTrashPath(path)||[path isEqual:@"/"]||[row[@"protected"] boolValue])return nil;
    for(id protection in policy)if(![protection isKindOfClass:NSString.class]||!SCValidProtection(protection))return nil;
    NSString *root=path.stringByDeletingLastPathComponent;
    int fd=OpenFolder(root);if(fd<0)return nil;
    struct stat base,st;
    NSMutableArray *items=[NSMutableArray array];
    NSString *original=nil;
#ifndef SC_TRASH_TESTING
    NSDictionary *record=SCRecoveryLookup(path);
    if(!record||![record isEqual:row[@"recoverySnapshot"]]){close(fd);return nil;}
    original=record[@"originalPath"];
#endif
    BOOL ok=TrashRoot(root,fd)&&!fstat(fd,&base)&&!fstatat(fd,path.lastPathComponent.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)&&
        Identity(row,st,YES)&&
        (![row objectForKey:@"rootInode"]||RootMatches(row,base))&&
        Collect(fd,path,original,base.st_dev,policy,items,token);
    close(fd);
    if(!ok||!Identity(items.lastObject,st,YES))return nil;
    for(NSUInteger i=0;i<items.count;i++){
        NSMutableDictionary *item=[items[i] mutableCopy];
        [item addEntriesFromDictionary:@{@"rootDevice":@((uint64_t)base.st_dev),@"rootInode":@(base.st_ino),
            @"rootBirthSec":@(base.st_birthtimespec.tv_sec),@"rootBirthNS":@(base.st_birthtimespec.tv_nsec)}];
        items[i]=[item copy];
    }
    for(NSString *entry in policy){
        if(!original&&([entry hasPrefix:@"/"]||[entry hasPrefix:@"volume:"]))return nil;
        if([entry hasPrefix:@"bundle:"]||[entry hasPrefix:@"rule:"]){
        if(!original||[[items.lastObject objectForKey:@"directory"] boolValue]||SCOriginalIsProtected(original,policy))return nil;
        }
    }
    return [items sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
        NSUInteger da=[a[@"path"] pathComponents].count,db=[b[@"path"] pathComponents].count;
        if(da!=db)return da>db?NSOrderedAscending:NSOrderedDescending;
        return [b[@"path"] compare:a[@"path"] options:NSLiteralSearch];
    }];
}
static NSArray *Plans(NSArray *rows,NSArray *policy,SCCancellationToken *token){
    NSMutableArray *out=[NSMutableArray array];NSMutableSet *seen=[NSMutableSet set];NSUInteger total=0;
    for(NSDictionary *row in rows)@autoreleasepool{
        if(token.cancelled)break;
        NSArray *items=ManifestForRow(row,policy,token);
        if(!items.count||[seen containsObject:row[@"path"]])continue;
        if(items.count>ManifestLimit-total)return @[]; // never silently trim a confirmed scope
        total+=items.count;
        [seen addObject:row[@"path"]];
        [out addObject:@{@"row":[row copy],@"items":items}];
    }
    return [out copy];
}
typedef NS_ENUM(NSUInteger,SCDeleteResult){SCDeleteNotAttempted,SCDeleteRemoved,SCDeleteUncertain,SCDeleteFailed};
static SCDeleteResult RemoveOne(NSDictionary *entry,NSDictionary *byPath,NSString *root,SCCancellationToken *token){
    NSString *path=entry[@"path"],*parent=path.stringByDeletingLastPathComponent;
    if(!ExactAbsoluteTrashPath(path)||![path hasPrefix:[root stringByAppendingString:@"/"]])return SCDeleteNotAttempted;
    int fd=OpenFolder(root);if(fd<0)return SCDeleteNotAttempted;
    struct stat base;BOOL ok=TrashRoot(root,fd)&&!fstat(fd,&base)&&RootMatches(entry,base);
    NSString *cursor=root;
    NSArray *parts=parent.pathComponents;
    for(NSUInteger i=root.pathComponents.count;ok&&i<parts.count;i++){
        NSString *part=parts[i];cursor=[cursor stringByAppendingPathComponent:part];
        int next=openat(fd,part.fileSystemRepresentation,O_DIRECTORY|O_NOFOLLOW|O_RDONLY|O_CLOEXEC);
        if(next<0){ok=NO;break;}
        close(fd);fd=next;struct stat ancestor;
        ok=!fstat(fd,&ancestor)&&Identity(byPath[cursor],ancestor,NO)&&ancestor.st_uid==getuid()&&
            !ancestor.st_flags&&!(ancestor.st_mode&0022);
    }
    struct stat st;const char *leaf=path.lastPathComponent.fileSystemRepresentation;
    BOOL dir=[entry[@"directory"] boolValue];
    ok=ok&&!fstatat(fd,leaf,&st,AT_SYMLINK_NOFOLLOW)&&Identity(entry,st,!dir)&&st.st_uid==getuid()&&!st.st_flags&&
        (dir?(S_ISDIR(st.st_mode)&&!(st.st_mode&0022)):(S_ISREG(st.st_mode)&&st.st_nlink==1));
    SCDeleteResult result=SCDeleteNotAttempted;
    if(ok&&token&&!token.cancelled){
        BOOL removed=unlinkat(fd,leaf,dir?AT_REMOVEDIR:0)==0;
        struct stat observed;int check=fstatat(fd,leaf,&observed,AT_SYMLINK_NOFOLLOW);
        if(removed)result=check<0&&errno==ENOENT?SCDeleteRemoved:SCDeleteUncertain;
        else result=check==0&&SameObservation(st,observed)?SCDeleteFailed:SCDeleteUncertain;
    }
    close(fd);return result;
}
static NSString *Execute(NSArray *plans,NSArray *policy,NSArray *times,SCCancellationToken *token,BOOL *success){
    NSUInteger done=0,total=0;uint64_t bytes=0;
    NSString *batch=NSUUID.UUID.UUIDString;
    NSMutableArray *outcomes=[NSMutableArray array];
    BOOL stopped=NO;
    for(NSDictionary *plan in plans)total+=[plan[@"items"] count];
    for(NSDictionary *plan in plans)@autoreleasepool{
        NSDictionary *row=plan[@"row"];NSArray *items=plan[@"items"];
        NSString *result=SCBilingual(@"跳过", @"Skipped");
        if(!stopped){
            BOOL ok=!token.cancelled&&[policy isEqual:SCLoadProtections()]&&[items isEqual:ManifestForRow(row,policy,token)];
            NSMutableDictionary *map=[NSMutableDictionary dictionary];
            for(NSDictionary *item in items)map[item[@"path"]]=item;
            SCTrashJournalTransaction *journal=ok?SCTrashJournalBeginOperation(batch,row[@"path"],@"page.trash_delete",@{@"confirmations":times,@"plannedCount":@(items.count)},NULL):nil;
            // No operation after a failed durable intent; recheck the whole
            // exact manifest once more after acquiring the history lock.
            if(ok&&!journal){stopped=YES;result=SCBilingual(@"日志写入失败，未尝试", @"Journal blocked; not attempted");}
            if(journal){
                ok=!token.cancelled&&[policy isEqual:SCLoadProtections()]&&[items isEqual:ManifestForRow(row,policy,token)];
                uint64_t groupBytes=0;NSUInteger count=0;SCDeleteResult last=SCDeleteNotAttempted;
                for(NSDictionary *item in items)@autoreleasepool{
                    if(!ok||token.cancelled){ok=NO;break;}
                    // Loading policy can block on another process's lock.
                    NSArray *current=SCLoadProtections();
                    if(token.cancelled||![policy isEqual:current]){ok=NO;break;}
                    last=RemoveOne(item,map,[row[@"path"] stringByDeletingLastPathComponent],token);
                    if(last!=SCDeleteRemoved){ok=NO;break;}
                    uint64_t v=[item[@"bytes"] unsignedLongLongValue];groupBytes=UINT64_MAX-groupBytes<v?UINT64_MAX:groupBytes+v;count++;
                }
                bytes=UINT64_MAX-bytes<groupBytes?UINT64_MAX:bytes+groupBytes;done+=count;
                BOOL uncertain=!ok&&(count||last==SCDeleteUncertain);
                NSString *state=ok?@"deleted":uncertain?@"uncertain":@"failed";
                BOOL saved=SCTrashJournalFinish(journal,state,ok?groupBytes:0,NULL);
                result=!saved?SCBilingual(@"结果无法保存，需核实", @"Could not persist outcome; verify manually"):
                    ok?SCBilingual(@"已永久删除", @"Permanently deleted"):
                    uncertain?SCBilingual(@"部分完成或无法核验", @"Partially completed or uncertain"):
                    last==SCDeleteFailed?SCBilingual(@"删除失败", @"Deletion failed"):SCBilingual(@"未尝试：变化或取消", @"Not attempted: changed or cancelled");
                stopped=!ok||!saved;
            }else if(!stopped)stopped=YES;
        }
        [outcomes addObject:[NSString stringWithFormat:@"%@ · %@",result,row[@"path"]]];
    }
    if(success)*success=done==total&&!stopped;
    NSString *summary=[NSString stringWithFormat:SCBilingual(@"已永久删除 %lu / %lu 个文件和目录，共 %@（逻辑大小）。未完成项请重新扫描。",@"Permanently deleted %lu of %lu files and folders, %@ logical size. Rescan remaining items."),
        (unsigned long)done,(unsigned long)total,[NSByteCountFormatter stringFromByteCount:bytes countStyle:NSByteCountFormatterCountStyleFile]];
    return [summary stringByAppendingFormat:@"\n\n%@",[outcomes componentsJoinedByString:@"\n"]];
}
static NSAlert *Dialog(NSString *message,NSString *detail){
    NSAlert *a=[NSAlert new];a.messageText=message;a.informativeText=detail;return a;
}
NSArray *SCTrashDeletionRows(SCTrashDeletionScope scope,NSArray *all,NSArray *filtered,NSArray *selected,BOOL complete){
    if(scope==SCTrashDeletionSelected)return [selected copy]?:@[];
    if(!complete)return @[];
    if(scope==SCTrashDeletionFiltered)return [filtered copy]?:@[];
    if(scope==SCTrashDeletionAll)return [all copy]?:@[];
    if(scope!=SCTrashDeletionVolume||!selected.count)return @[];
    NSString *volume=selected[0][@"volumeKey"];
    if(![volume isKindOfClass:NSString.class]||!volume.length)return @[];
    for(NSDictionary *row in selected)if(![row[@"volumeKey"] isEqual:volume])return @[];
    NSMutableArray *items=[NSMutableArray array];
    for(NSDictionary *row in all)if([row[@"volumeKey"] isEqual:volume])[items addObject:row];
    return [items copy];
}
static NSString *ScopeLabel(SCTrashDeletionScope scope){
    switch(scope){
        case SCTrashDeletionSelected:return SCBilingual(@"仅所选项目", @"Selected items only");
        case SCTrashDeletionFiltered:return SCBilingual(@"当前筛选结果", @"Current filtered results");
        case SCTrashDeletionVolume:return SCBilingual(@"所选废纸篓卷", @"Selected Trash volume");
        case SCTrashDeletionAll:return SCBilingual(@"当前全部废纸篓清单", @"Current full Trash inventory");
    }
    return @"";
}
static void AddCancelConfirm(NSAlert *a,NSString *confirm){
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")].keyEquivalent=@"\r";
    [a addButtonWithTitle:confirm].keyEquivalent=@"";
}
static void AttachList(NSAlert *alert,NSString *list){
    NSScrollView *scroll=[[NSScrollView alloc]initWithFrame:NSMakeRect(0,0,520,240)];scroll.hasVerticalScroller=YES;
    NSTextView *text=[[NSTextView alloc]initWithFrame:scroll.bounds];text.editable=NO;text.string=list?:@"";scroll.documentView=text;alert.accessoryView=scroll;
}
static const void *kSCTrashReviewDataSourceKey=&kSCTrashReviewDataSourceKey;
@interface SCTrashReviewTableDataSource : NSObject <NSTableViewDataSource>
@property(nonatomic,copy) NSArray<NSDictionary<NSString *,NSString *> *> *rows;
@end
@implementation SCTrashReviewTableDataSource
- (NSInteger)numberOfRowsInTableView:(NSTableView *)tableView {
    (void)tableView;
    return (NSInteger)self.rows.count;
}
- (id)tableView:(NSTableView *)tableView objectValueForTableColumn:(NSTableColumn *)tableColumn row:(NSInteger)row {
    (void)tableView;
    if(row<0||(NSUInteger)row>=self.rows.count)return @"";
    NSDictionary<NSString *,NSString *> *entry=self.rows[(NSUInteger)row];
    return entry[tableColumn.identifier]?:@"";
}
@end
static NSAlert *ReviewAlert(NSArray *plans,NSArray *selection,SCTrashDeletionScope scope){
    NSMutableArray<NSDictionary<NSString *,NSString *> *> *rows=[NSMutableArray array];
    NSMutableSet *included=[NSMutableSet set];uint64_t size=0;NSUInteger count=0;
    NSString *includedLabel=SCBilingual(@"纳入",@"Included");
    NSString *excludedLabel=SCBilingual(@"排除",@"Excluded");
    for(NSDictionary *p in plans){
        NSString *rootPath=p[@"row"][@"path"];
        if(rootPath)[included addObject:rootPath];
        for(NSDictionary *item in p[@"items"]){
            [rows addObject:@{@"status":includedLabel,@"path":item[@"path"]?:@""}];
            uint64_t bytes=[item[@"bytes"] unsignedLongLongValue];
            size=UINT64_MAX-size<bytes?UINT64_MAX:size+bytes;count++;
        }
    }
    NSUInteger excludedCount=0;
    for(NSDictionary *r in selection){
        NSString *path=r[@"path"]?:@"";
        if(![included containsObject:path]){
            NSString *reason=r[@"status"]?:SCBilingual(@"无法通过复核", @"Could not pass revalidation");
            [rows addObject:@{@"status":[NSString stringWithFormat:@"%@ · %@",excludedLabel,reason],@"path":path}];
            excludedCount++;
        }
    }
    NSAlert *a=Dialog(SCBilingual(@"核对永久删除范围",@"Review permanent deletion"),
        [NSString stringWithFormat:SCBilingual(@"%@：共 %lu 个文件和目录，%@。排除 %lu 个受保护或无法核验的项目。清单含排除路径；确认后新项目不纳入。",@"%@: %lu files and folders, %@. Excluded %lu protected or unverified items. The list includes exclusions; new entries after confirmation are not included."),ScopeLabel(scope),(unsigned long)count,[NSByteCountFormatter stringFromByteCount:size countStyle:NSByteCountFormatterCountStyleFile],(unsigned long)excludedCount]);
    NSScrollView *scroll=[[NSScrollView alloc]initWithFrame:NSMakeRect(0,0,560,260)];
    scroll.hasVerticalScroller=YES;scroll.hasHorizontalScroller=YES;
    NSTableView *table=[[NSTableView alloc]initWithFrame:scroll.bounds];
    table.usesAlternatingRowBackgroundColors=YES;
    table.columnAutoresizingStyle=NSTableViewLastColumnOnlyAutoresizingStyle;
    NSTableColumn *statusCol=[[NSTableColumn alloc]initWithIdentifier:@"status"];
    statusCol.title=SCBilingual(@"状态",@"Status");statusCol.width=160;statusCol.minWidth=100;statusCol.editable=NO;
    [table addTableColumn:statusCol];
    NSTableColumn *pathCol=[[NSTableColumn alloc]initWithIdentifier:@"path"];
    pathCol.title=SCBilingual(@"路径",@"Path");pathCol.width=380;pathCol.minWidth=200;pathCol.editable=NO;
    [table addTableColumn:pathCol];
    SCTrashReviewTableDataSource *ds=[SCTrashReviewTableDataSource new];
    ds.rows=rows;
    objc_setAssociatedObject(table,kSCTrashReviewDataSourceKey,ds,OBJC_ASSOCIATION_RETAIN_NONATOMIC);
    table.dataSource=ds;
    [table reloadData];
    scroll.documentView=table;a.accessoryView=scroll;
    AddCancelConfirm(a,SCBilingual(@"继续",@"Continue"));return a;
}
static NSAlert *FinalAlert(SCTrashDeletionScope scope){
    NSAlert *confirm=Dialog(SCBilingual(@"确定永久删除清单中的项目？",@"Permanently delete the reviewed items?"),
        [NSString stringWithFormat:SCBilingual(@"%@。删除后无法通过本软件或废纸篓恢复。",@"%@. You cannot restore these files through this app or Trash."),ScopeLabel(scope)]);
    confirm.alertStyle=NSAlertStyleCritical;
    AddCancelConfirm(confirm,SCBilingual(@"永久删除",@"Delete permanently"));return confirm;
}
void SCConfirmPermanentDeletion(NSWindow *parent,NSArray *rows,SCTrashDeletionScope scope,void (^refresh)(void)){
    if(!rows.count||!parent)return;
    NSArray *policy=SCLoadProtections();NSArray *selection=[rows copy];
    SCCancellationToken *token=[SCCancellationToken new];
    NSAlert *wait=Dialog(SCBilingual(@"核对废纸篓内容…",@"Checking Trash…"),@"");
    [wait addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    [wait beginSheetModalForWindow:parent completionHandler:^(NSModalResponse answer){if(answer==NSAlertFirstButtonReturn)[token cancel];}];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
        NSArray *plans=Plans(selection,policy,token);
        dispatch_async(dispatch_get_main_queue(),^{
            if(token.cancelled||!wait.window.sheetParent)return;
            [parent endSheet:wait.window returnCode:NSModalResponseStop];
            if(!plans.count){[Dialog(SCBilingual(@"没有可永久删除的项目",@"No eligible items"),SCBilingual(@"请检查保护规则、文件身份、归属和访问权限。",@"Check protections, file identity, ownership and permissions.")) runModal];return;}
            NSAlert *review=ReviewAlert(plans,selection,scope);if(!review||[review runModal]!=NSAlertSecondButtonReturn)return;
            NSNumber *first=@(NSDate.date.timeIntervalSince1970);
            NSAlert *confirm=FinalAlert(scope);
            if([confirm runModal]!=NSAlertSecondButtonReturn)return;
            NSArray *times=@[first,@(NSDate.date.timeIntervalSince1970)];
            NSAlert *progress=Dialog(SCBilingual(@"正在永久删除…",@"Deleting permanently…"),SCBilingual(@"取消将保留尚未处理的项目。",@"Cancel to keep remaining items."));
            [progress addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
            [progress beginSheetModalForWindow:parent completionHandler:^(NSModalResponse response){if(response==NSAlertFirstButtonReturn)[token cancel];}];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                NSString *result=Execute(plans,policy,times,token,NULL);
                dispatch_async(dispatch_get_main_queue(),^{
                    if(progress.window.sheetParent)[parent endSheet:progress.window returnCode:NSModalResponseStop];
                    if(refresh)refresh();
                    NSAlert *finished=Dialog(SCBilingual(@"永久删除结果",@"Permanent deletion result"),@"");
                    NSString *summary=[result stringByAppendingFormat:SCBilingual(@"\n\n核对时排除 %lu 项。",@"\n\n%lu items excluded during review."),(unsigned long)(selection.count-plans.count)];
                    AttachList(finished,summary);[finished runModal];
                });
            });
        });
    });
}

int SCTrashInteractiveWithToken(NSArray *rows,NSArray *policy,BOOL preview,SCCancellationToken *token){
    if(!preview&&(!isatty(STDIN_FILENO)||!isatty(STDOUT_FILENO)))return 2;
    SCCancellationToken *cancel=token?:[SCCancellationToken new];
    if(cancel.cancelled)return 130;
    NSArray *plans=Plans(rows,policy,cancel);
    if(cancel.cancelled)return 130;
    if(!plans.count||plans.count!=rows.count){
        fputs("No eligible items or an unverified item. Nothing deleted.\n",stderr);return 3;
    }
    NSMutableArray *paths=[NSMutableArray array];
    for(NSDictionary *plan in plans)for(NSDictionary *item in plan[@"items"])[paths addObject:item[@"path"]];
    NSData *data=[NSJSONSerialization dataWithJSONObject:paths options:NSJSONWritingPrettyPrinted error:NULL];
    if(!data||fwrite(data.bytes,1,data.length,stdout)!=data.length||putchar('\n')==EOF||fflush(stdout))return 1;
    if(cancel.cancelled)return 130;
    if(preview)return 0;
    if(!isatty(STDIN_FILENO)||!isatty(STDOUT_FILENO))return 2;
    char answer[32];
    if(cancel.cancelled)return 130;
    fprintf(stderr,"Review all %lu entries above. Type REVIEW to continue: ",(unsigned long)paths.count);
    char *line=fgets(answer,sizeof answer,stdin);
    if(cancel.cancelled)return 130;
    if(!line||strcmp(answer,"REVIEW\n"))return 3;
    if(cancel.cancelled)return 130;
    NSNumber *first=@(NSDate.date.timeIntervalSince1970);
    if(cancel.cancelled)return 130;
    fputs("This is permanent and cannot be undone. Type DELETE to confirm: ",stderr);
    line=fgets(answer,sizeof answer,stdin);
    if(cancel.cancelled)return 130;
    if(!line||strcmp(answer,"DELETE\n"))return 3;
    if(cancel.cancelled)return 130;
    BOOL success=NO;
    NSString *result=Execute(plans,policy,@[first,@(NSDate.date.timeIntervalSince1970)],cancel,&success);
    fprintf(stderr,"%s\n",result.UTF8String);
    if(cancel.cancelled)return 130;
    return success?0:3;
}
int SCTrashInteractive(NSArray *rows,NSArray *policy,BOOL preview){
    return SCTrashInteractiveWithToken(rows,policy,preview,[SCCancellationToken new]);
}
