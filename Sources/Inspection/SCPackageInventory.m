#import "SCPackageInventory.h"
#import "SCManagementInspector.h"
#import "SCLocalization.h"
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>
static BOOL SCAllowedComponent(NSString *value){
    if(!value.length||value.length>128||[value isEqual:@"."]||[value isEqual:@".."])return NO;
    NSCharacterSet *safe=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._+-@"];
    return [value rangeOfCharacterFromSet:safe.invertedSet].location==NSNotFound;
}
static BOOL SCProtectsPath(NSString *path,NSArray<NSString *> *protections){
    NSArray *components=path.pathComponents;
    for(NSString *p in protections){
        if([p hasPrefix:@"ext:"]&&[path.lastPathComponent.lowercaseString hasSuffix:[@"." stringByAppendingString:[p substringFromIndex:4]]])return YES;
        if(![p hasPrefix:@"/"])continue;
        NSArray *b=p.pathComponents;if(b.count>components.count)continue;
        BOOL same=YES;for(NSUInteger i=0;i<b.count;i++)if([b[i] caseInsensitiveCompare:components[i]]!=NSOrderedSame){same=NO;break;}
        if(same)return YES;
    }
    return NO;
}
static int SCOpenLocalChild(int fd,NSString *name) {
    struct stat before,after;struct statfs fs;
    if(!SCAllowedComponent(name)||fstatat(fd,name.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW)!=0||
       !S_ISDIR(before.st_mode)||(before.st_mode&S_IWOTH)||
       (before.st_uid!=0&&before.st_uid!=geteuid()))return -1;
    int next=openat(fd,name.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(next<0)return -1;
    if(fstat(next,&after)!=0||after.st_dev!=before.st_dev||after.st_ino!=before.st_ino||
       fstatfs(next,&fs)!=0||!(fs.f_flags&MNT_LOCAL)){close(next);return -1;}
    return next;
}
static int SCOpenPackageRoot(NSString *root,NSArray *protections){
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return -1;
    NSString *path=@"/";
    for(NSString *part in [root.pathComponents subarrayWithRange:NSMakeRange(1,root.pathComponents.count-1)]){
        path=[path stringByAppendingPathComponent:part];
        if(SCProtectsPath(path,protections)){close(fd);return -1;}
        int next=SCOpenLocalChild(fd,part);close(fd);if(next<0)return -1;fd=next;
    }
    return fd;
}
static NSArray *SCNames(int fd,NSUInteger limit,BOOL *partial){
    int copy=openat(fd,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(copy<0){*partial=YES;return @[];}
    DIR *dir=fdopendir(copy);if(!dir){close(copy);*partial=YES;return @[];}
    NSMutableArray *names=[NSMutableArray array];
    NSUInteger visited=0;
    while(visited<limit){
        errno=0;struct dirent *e=readdir(dir);
        if(!e){if(errno)*partial=YES;break;}
        visited++;
        NSString *name=[[NSString alloc]initWithUTF8String:e->d_name];
        if([name isEqual:@"."]||[name isEqual:@".."])continue;
        if(SCAllowedComponent(name))[names addObject:name];else *partial=YES;
    }
    if(visited>=limit)*partial=YES;
    if(closedir(dir)!=0)*partial=YES;
    return [names sortedArrayUsingSelector:@selector(compare:)];
}
NSArray<NSDictionary *> *SCInspectPackageInventory(SCCancellationToken *token,NSArray<NSString *> *protections){
    NSMutableArray *rows=[NSMutableArray array];
    if(token.isCancelled)return @[];
    [rows addObjectsFromArray:SCInspectPackageReceipts(token,protections)];
    NSUInteger total=0;
    for(NSString *root in @[@"/usr/local/Cellar",@"/opt/homebrew/Cellar",@"/usr/local/Caskroom",@"/opt/homebrew/Caskroom"]){
        if(token.isCancelled)break;
        BOOL partial=NO;
        int fd=SCOpenPackageRoot(root,protections);
        if(fd<0){[rows addObject:@{@"name":root,@"path":@"",@"category":SCCategoryScope,@"detail":SCL(@"inspection.actions.brew_unknown"),@"status":SCL(@"management.unknown"),@"risk":SCL(@"management.readonly")}];continue;}
        for(NSString *name in SCNames(fd,2048,&partial)){
            if(token.isCancelled||total>=4096){partial=YES;break;}
            NSString *base=[root stringByAppendingPathComponent:name];if(SCProtectsPath(base,protections)){partial=YES;continue;}
            int pkg=SCOpenLocalChild(fd,name);if(pkg<0){partial=YES;continue;}
            for(NSString *version in SCNames(pkg,128,&partial)){
                if(token.isCancelled||total>=4096){partial=YES;break;}
                NSString *path=[base stringByAppendingPathComponent:version];if(SCProtectsPath(path,protections)){partial=YES;continue;}
                int child=SCOpenLocalChild(pkg,version);if(child<0){partial=YES;continue;}
                close(child);total++;
                [rows addObject:@{@"name":name,@"path":@"",@"version":version,@"category":SCCategoryApplication,
                    @"detail":[NSString stringWithFormat:SCL(@"inspection.actions.brew_detail"),root,version],
                    @"status":SCL(@"management.observed"),@"risk":SCL(@"management.readonly")}];
            }
            close(pkg);
        }
        close(fd);
        [rows addObject:@{@"name":root,@"path":@"",@"category":SCCategoryScope,@"detail":SCL(partial?@"inspection.actions.brew_partial":@"inspection.actions.brew_scope"),@"status":SCL(partial?@"management.unknown":@"management.observed"),@"risk":SCL(@"management.readonly")}];
    }
    // CLI names in fixed package-manager bin directories. A symlink is
    // reported as a link, but its target is never resolved or executed.
    for(NSString *root in @[@"/usr/local/bin",@"/opt/homebrew/bin"]){
        if(token.isCancelled)break;
        BOOL partial=NO;int fd=SCOpenPackageRoot(root,protections);
        if(fd<0)continue;
        for(NSString *name in SCNames(fd,2048,&partial)){
            if(token.isCancelled||total>=4096){partial=YES;break;}
            NSString *path=[root stringByAppendingPathComponent:name];if(SCProtectsPath(path,protections)){partial=YES;continue;}
            struct stat st;
            if(fstatat(fd,name.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)!=0){partial=YES;continue;}
            if(!S_ISLNK(st.st_mode)&&!(S_ISREG(st.st_mode)&&(st.st_mode&(S_IXUSR|S_IXGRP|S_IXOTH))))continue;
            total++;
            [rows addObject:@{@"name":name,@"path":@"",@"category":SCCategoryApplication,
                @"detail":[NSString stringWithFormat:SCL(@"inspection.actions.cli_detail"),root,SCL(S_ISLNK(st.st_mode)?@"inspection.actions.cli_link":@"inspection.actions.cli_executable")],
                @"status":SCL(@"management.observed"),@"risk":SCL(@"management.readonly")}];
        }
        close(fd);
        [rows addObject:@{@"name":root,@"path":@"",@"category":SCCategoryScope,@"detail":SCL(partial?@"inspection.actions.brew_partial":@"inspection.actions.cli_scope"),@"status":SCL(partial?@"management.unknown":@"management.observed"),@"risk":SCL(@"management.readonly")}];
    }
    return token.isCancelled?@[]:[rows copy];
}
