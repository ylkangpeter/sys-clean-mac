#import "SCTrashDelete.h"
#import "SCStorage.h"
#import "SCScanEngine.h"
#import "SCRecovery.h"
#import "SCLanguage.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <dirent.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>

static int OpenFolder(NSString *path){
    if(!path.isAbsolutePath||![path isEqual:[NSString pathWithComponents:path.pathComponents]])return -1;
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
#endif
static BOOL TrashRoot(NSString *root,int fd){
    struct stat st;struct statfs fs;
    if(fd<0||!getuid()||geteuid()!=getuid()||fstat(fd,&st)||st.st_uid!=getuid()||(st.st_mode&0022)||
       fstatfs(fd,&fs)||!(fs.f_flags&MNT_LOCAL)||(fs.f_flags&MNT_RDONLY))return NO;
#ifdef SC_TRASH_TESTING
    return FixtureRoot&&[root isEqual:FixtureRoot];
#else
    if([root isEqual:[SCCurrentHome() stringByAppendingPathComponent:@".Trash"]])return YES;
    NSString *volume=[NSFileManager.defaultManager stringWithFileSystemRepresentation:fs.f_mntonname length:strlen(fs.f_mntonname)];
    return [root isEqual:[volume stringByAppendingPathComponent:[NSString stringWithFormat:@".Trashes/%u",getuid()]]];
#endif
}
static BOOL Identity(NSDictionary *row,struct stat st,BOOL timestamp){
    for(NSString *k in @[@"device",@"inode",@"ctimeSec",@"ctimeNS"])if(![row[k] isKindOfClass:NSNumber.class])return NO;
    return [row[@"device"] unsignedLongLongValue]==(uint64_t)st.st_dev&&[row[@"inode"] unsignedLongLongValue]==st.st_ino&&
      (!timestamp||([row[@"ctimeSec"] longLongValue]==st.st_ctimespec.tv_sec&&[row[@"ctimeNS"] longLongValue]==st.st_ctimespec.tv_nsec));
}
static BOOL Collect(int parent,NSString *path,NSString *original,dev_t device,NSArray *policy,NSMutableArray *items,SCCancellationToken *token){
    NSString *name=path.lastPathComponent;
    struct stat st;
    if(path.pathComponents.count>256||token.cancelled||!name.length||[name isEqual:@"."]||[name isEqual:@".."]||
       fstatat(parent,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)||st.st_dev!=device||st.st_uid!=getuid()||
       st.st_flags||SCPathIsProtected(path,policy)||(original&&SCPathIsProtected(original,policy)))return NO;
    BOOL directory=S_ISDIR(st.st_mode);
    if(!directory&&(!S_ISREG(st.st_mode)||st.st_nlink!=1))return NO;
    if(directory){
        int child=openat(parent,name.fileSystemRepresentation,O_RDONLY|O_CLOEXEC|O_DIRECTORY|O_NOFOLLOW);
        struct stat check;
        if(child<0)return NO;
        if(fstat(child,&check)||check.st_dev!=st.st_dev||check.st_ino!=st.st_ino||(check.st_mode&0022)){close(child);return NO;}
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
        if(closedir(stream)||!ok)return NO;
    }
    [items addObject:@{@"path":path,@"device":@((uint64_t)device),@"inode":@(st.st_ino),@"ctimeSec":@(st.st_ctimespec.tv_sec),
        @"ctimeNS":@(st.st_ctimespec.tv_nsec),@"directory":@(directory),@"bytes":@(directory?0:st.st_size)}];
    return YES;
}
static NSArray *ManifestForRow(NSDictionary *row,NSArray *policy,SCCancellationToken *token){
    NSString *path=row[@"path"];
    if(!policy||![path isKindOfClass:NSString.class]||!path.isAbsolutePath||[row[@"protected"] boolValue])return nil;
    NSString *root=path.stringByDeletingLastPathComponent;
    int fd=OpenFolder(root);if(fd<0)return nil;
    struct stat base,st;
    NSMutableArray *items=[NSMutableArray array];
    NSString *original=nil;
#ifndef SC_TRASH_TESTING
    NSDictionary *record=SCRecoveryLookup(path);
    if(![record isEqual:row[@"recoverySnapshot"]]){close(fd);return nil;}
    original=record[@"originalPath"];
#endif
    BOOL ok=TrashRoot(root,fd)&&!fstat(fd,&base)&&!fstatat(fd,path.lastPathComponent.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)&&
        Identity(row,st,YES)&&Collect(fd,path,original,base.st_dev,policy,items,token);
    close(fd);
    if(!ok||!Identity(items.lastObject,st,YES))return nil;
    for(NSString *entry in policy)if([entry hasPrefix:@"bundle:"]||[entry hasPrefix:@"rule:"]){
        if(!original||[[items.lastObject objectForKey:@"directory"] boolValue]||SCOriginalIsProtected(original,policy))return nil;
        break;
    }
    return [items sortedArrayUsingComparator:^NSComparisonResult(NSDictionary *a,NSDictionary *b){
        NSUInteger da=[a[@"path"] pathComponents].count,db=[b[@"path"] pathComponents].count;
        if(da!=db)return da>db?NSOrderedAscending:NSOrderedDescending;
        return [b[@"path"] compare:a[@"path"] options:NSLiteralSearch];
    }];
}
static NSArray *Plans(NSArray *rows,NSArray *policy,SCCancellationToken *token){
    NSMutableArray *out=[NSMutableArray array];NSMutableSet *seen=[NSMutableSet set];
    for(NSDictionary *row in rows)@autoreleasepool{
        if(token.cancelled)break;
        NSArray *items=ManifestForRow(row,policy,token);
        if(!items.count||[seen containsObject:row[@"path"]])continue;
        [seen addObject:row[@"path"]];
        [out addObject:@{@"row":[row copy],@"items":items}];
    }
    return [out copy];
}
static BOOL RemoveOne(NSDictionary *entry,NSDictionary *byPath,NSString *root){
    NSString *path=entry[@"path"],*parent=path.stringByDeletingLastPathComponent;
    int fd=OpenFolder(root);if(fd<0)return NO;
    BOOL ok=TrashRoot(root,fd);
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
    if(ok)ok=unlinkat(fd,leaf,dir?AT_REMOVEDIR:0)==0&&fstatat(fd,leaf,&st,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT;
    close(fd);return ok;
}
static NSString *Execute(NSArray *plans,NSArray *policy,NSArray *times,SCCancellationToken *token,BOOL *success){
    NSUInteger done=0,total=0;uint64_t bytes=0;
    NSString *batch=NSUUID.UUID.UUIDString;
    for(NSDictionary *plan in plans)total+=[plan[@"items"] count];
    for(NSDictionary *plan in plans)@autoreleasepool{
        NSDictionary *row=plan[@"row"];NSArray *items=plan[@"items"];
        BOOL ok=[policy isEqual:SCLoadProtections()]&&[items isEqual:ManifestForRow(row,policy,token)];
        NSMutableDictionary *map=[NSMutableDictionary dictionary];
        for(NSDictionary *item in items)map[item[@"path"]]=item;
        uint64_t groupBytes=0;NSUInteger count=0;
        for(NSDictionary *item in items)@autoreleasepool{
            if(!ok||token.cancelled||![policy isEqual:SCLoadProtections()]||
               !RemoveOne(item,map,[row[@"path"] stringByDeletingLastPathComponent])){ok=NO;break;}
            groupBytes+=[item[@"bytes"] unsignedLongLongValue];count++;
        }
        bytes+=groupBytes;done+=count;
        BOOL recorded=SCAppendHistory(@{@"page":@"永久删除",@"timestamp":NSDate.date.description,@"path":row[@"path"],
            @"planID":batch,@"confirmations":times,@"count":@(count),@"deletedBytes":@(groupBytes),@"recoverable":@NO,
            @"result":ok?@"deleted":@"stopped",@"issues":@(!ok)},NULL);
        if(!recorded)return SCBilingual(@"历史写入失败，已停止。请检查废纸篓。",@"History unavailable. Stopped. Check Trash.");
        if(!ok)break;
    }
    if(success)*success=done==total;
    return [NSString stringWithFormat:SCBilingual(@"已永久删除 %lu / %lu 个文件和目录，共 %@（逻辑大小）。未完成项请重新扫描。",@"Permanently deleted %lu of %lu files and folders, %@ logical size. Rescan remaining items."),
        (unsigned long)done,(unsigned long)total,[NSByteCountFormatter stringFromByteCount:bytes countStyle:NSByteCountFormatterCountStyleFile]];
}
static NSAlert *Dialog(NSString *message,NSString *detail){
    NSAlert *a=[NSAlert new];a.messageText=message;a.informativeText=detail;return a;
}
static BOOL Review(NSArray *plans,NSUInteger excluded){
    NSMutableArray *paths=[NSMutableArray array];unsigned long long size=0;NSUInteger count=0;
    for(NSDictionary *p in plans)for(NSDictionary *item in p[@"items"]){
        [paths addObject:item[@"path"]];size+=[item[@"bytes"] unsignedLongLongValue];count++;
    }
    NSData *data=[NSJSONSerialization dataWithJSONObject:paths options:NSJSONWritingPrettyPrinted error:NULL];
    NSString *list=data?[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding]:nil;
    if(!list)return NO;
    NSAlert *a=Dialog(SCBilingual(@"核对永久删除范围",@"Review permanent deletion"),
        [NSString stringWithFormat:SCBilingual(@"共 %lu 个文件和目录，%@。排除 %lu 个受保护或无法核验的项目。",@"%lu files and folders, %@. Excluded %lu protected or unverified items."),(unsigned long)count,[NSByteCountFormatter stringFromByteCount:size countStyle:NSByteCountFormatterCountStyleFile],(unsigned long)excluded]);
    NSScrollView *scroll=[[NSScrollView alloc]initWithFrame:NSMakeRect(0,0,520,240)];scroll.hasVerticalScroller=YES;
    NSTextView *text=[[NSTextView alloc]initWithFrame:scroll.bounds];text.editable=NO;text.string=list;scroll.documentView=text;a.accessoryView=scroll;
    [a addButtonWithTitle:SCBilingual(@"取消",@"Cancel")].keyEquivalent=@"\r";
    [a addButtonWithTitle:SCBilingual(@"继续",@"Continue")].keyEquivalent=@"";
    return [a runModal]==NSAlertSecondButtonReturn;
}
void SCConfirmPermanentDeletion(NSWindow *parent,NSArray *rows,void (^refresh)(void)){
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
            if(!Review(plans,selection.count-plans.count))return;
            NSNumber *first=@(NSDate.date.timeIntervalSince1970);
            NSAlert *confirm=Dialog(SCBilingual(@"确定永久删除清单中的项目？",@"Permanently delete the reviewed items?"),
                SCBilingual(@"删除后无法通过本软件或废纸篓恢复。",@"You cannot restore these files through this app or Trash."));
            confirm.alertStyle=NSAlertStyleCritical;
            [confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")].keyEquivalent=@"\r";
            [confirm addButtonWithTitle:SCBilingual(@"永久删除",@"Delete permanently")].keyEquivalent=@"";
            if([confirm runModal]!=NSAlertSecondButtonReturn)return;
            NSArray *times=@[first,@(NSDate.date.timeIntervalSince1970)];
            NSAlert *progress=Dialog(SCBilingual(@"正在永久删除…",@"Deleting permanently…"),SCBilingual(@"取消将保留尚未处理的项目。",@"Cancel to keep remaining items."));
            [progress addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
            [progress beginSheetModalForWindow:parent completionHandler:^(NSModalResponse response){if(response==NSAlertFirstButtonReturn)[token cancel];}];
            dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED,0),^{
                NSString *result=Execute(plans,policy,times,token,NULL);
                dispatch_async(dispatch_get_main_queue(),^{
                    if(progress.window.sheetParent)[parent endSheet:progress.window returnCode:NSModalResponseStop];
                    if(refresh)refresh();[Dialog(SCBilingual(@"永久删除结果",@"Permanent deletion result"),result) runModal];
                });
            });
        });
    });
}

int SCTrashInteractive(NSArray *rows,NSArray *policy,BOOL preview){
    SCCancellationToken *token=[SCCancellationToken new];
    NSArray *plans=Plans(rows,policy,token);
    if(!plans.count||plans.count!=rows.count){
        fputs("No eligible items or an unverified item. Nothing deleted.\n",stderr);return 3;
    }
    NSMutableArray *paths=[NSMutableArray array];
    for(NSDictionary *plan in plans)for(NSDictionary *item in plan[@"items"])[paths addObject:item[@"path"]];
    NSData *data=[NSJSONSerialization dataWithJSONObject:paths options:NSJSONWritingPrettyPrinted error:NULL];
    if(!data||fwrite(data.bytes,1,data.length,stdout)!=data.length||putchar('\n')==EOF||fflush(stdout))return 1;
    if(preview)return 0;
    if(!isatty(STDIN_FILENO)||!isatty(STDOUT_FILENO))return 2;
    char answer[32];
    fprintf(stderr,"Review all %lu entries above. Type REVIEW to continue: ",(unsigned long)paths.count);
    if(!fgets(answer,sizeof answer,stdin)||strcmp(answer,"REVIEW\n"))return 3;
    NSNumber *first=@(NSDate.date.timeIntervalSince1970);
    fputs("This is permanent and cannot be undone. Type DELETE to confirm: ",stderr);
    if(!fgets(answer,sizeof answer,stdin)||strcmp(answer,"DELETE\n"))return 3;
    BOOL success=NO;
    NSString *result=Execute(plans,policy,@[first,@(NSDate.date.timeIntervalSince1970)],token,&success);
    fprintf(stderr,"%s\n",result.UTF8String);return success?0:3;
}
