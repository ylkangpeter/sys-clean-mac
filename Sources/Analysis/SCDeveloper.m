#import "SCDeveloper.h"
#import "SCDeveloperResources.h"
#import "SCLanguage.h"
#include <sys/stat.h>
#include <sys/mount.h>
#include <limits.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>

static NSDictionary *KnownDeveloperPaths(void){
    NSString *home=NSHomeDirectory();
    NSMutableDictionary *known=[NSMutableDictionary dictionary];
    NSDictionary *extra=@{@"Parallels":@"Parallels",@"VMware Fusion":@"Virtual Machines.localized",@"UTM":@"Library/Containers/com.utmapp.UTM/Data/Documents",
        @"VirtualBox":@"VirtualBox VMs",@"VS Code":@"Library/Application Support/Code",@"Android AVD":@".android/avd",
        @"JDK":@"Library/Java/JavaVirtualMachines",@"Gradle":@".gradle",@"Maven":@".m2/repository",@"pnpm":@"Library/pnpm",
        @"Conda":@"miniconda3",@"Poetry":@"Library/Caches/pypoetry",@"Ruby":@".rbenv",@"PHP Composer":@".composer",
        @".NET NuGet":@".nuget/packages",@"Unreal Engine":@"Library/Application Support/Epic",@"Dart":@".pub-cache",
        @"Go":@"go/pkg/mod",@"CocoaPods":@".cocoapods",@"Cargo":@".cargo",@"SwiftPM":@"Library/org.swift.swiftpm"};
    for(NSString *name in extra)known[name]=[home stringByAppendingPathComponent:extra[name]];
    [known addEntriesFromDictionary:@{@"Xcode Archives":[home stringByAppendingPathComponent:@"Library/Developer/Xcode/Archives"],
             @"Xcode DeviceSupport":[home stringByAppendingPathComponent:@"Library/Developer/Xcode/iOS DeviceSupport"],
             @"CoreSimulator":[home stringByAppendingPathComponent:@"Library/Developer/CoreSimulator"],
             @"Homebrew Apple Silicon":@"/opt/homebrew", @"Homebrew Intel":@"/usr/local/Homebrew",
             @"Docker":[home stringByAppendingPathComponent:@"Library/Containers/com.docker.docker"],
             @"Node":[home stringByAppendingPathComponent:@".nvm"], @"Python":[home stringByAppendingPathComponent:@".pyenv"],
             @"Java":[home stringByAppendingPathComponent:@".sdkman/candidates/java"],
             @"Android":[home stringByAppendingPathComponent:@"Library/Android/sdk"],
             @"Git":[home stringByAppendingPathComponent:@".gitconfig"],
             @"JetBrains":[home stringByAppendingPathComponent:@"Library/Application Support/JetBrains"],
             @"Unity":[home stringByAppendingPathComponent:@"Library/Unity"],
             @"Rust":[home stringByAppendingPathComponent:@".rustup"],
             @"Flutter":[home stringByAppendingPathComponent:@"development/flutter"]}];return known;
}
static NSDictionary *Inspect(NSURL *url,NSString *name,SCCancellationToken *token,void (^issue)(NSString *)){
    struct stat root; struct statfs fs;
    if(lstat(url.path.fileSystemRepresentation,&root)!=0)return nil;
    if(statfs(url.path.fileSystemRepresentation,&fs)!=0||!(fs.f_flags&MNT_LOCAL)||S_ISLNK(root.st_mode))return nil;
    NSNumber *rootCloud=nil;
    if(![url getResourceValue:&rootCloud forKey:NSURLIsUbiquitousItemKey error:NULL]||rootCloud.boolValue)return nil;
    __block BOOL incomplete=NO; unsigned long long bytes=0;
    if(S_ISREG(root.st_mode))bytes=(unsigned long long)MAX(root.st_size,0);
    else if(S_ISDIR(root.st_mode)){
        NSDirectoryEnumerator *e=[NSFileManager.defaultManager enumeratorAtURL:url includingPropertiesForKeys:@[NSURLIsUbiquitousItemKey] options:0 errorHandler:^BOOL(NSURL *u,NSError *error){incomplete=YES;issue([NSString stringWithFormat:@"%@：%@",u.path,error.localizedDescription]);return YES;}];
        if(!e)incomplete=YES;
        for(NSURL *item in e)@autoreleasepool{
            if(token.isCancelled)return nil;
            struct stat st;if(lstat(item.path.fileSystemRepresentation,&st)!=0){incomplete=YES;continue;}
            if(st.st_dev!=root.st_dev){if(S_ISDIR(st.st_mode))[e skipDescendants];continue;}
            NSNumber *cloud=nil;
            if(![item getResourceValue:&cloud forKey:NSURLIsUbiquitousItemKey error:NULL]||cloud.boolValue){if(S_ISDIR(st.st_mode))[e skipDescendants];continue;}
            if(S_ISREG(st.st_mode)&&st.st_size>0){unsigned long long n=(unsigned long long)st.st_size;bytes=ULLONG_MAX-bytes<n?ULLONG_MAX:bytes+n;}
        }
    }else return nil;
    return @{@"name":name,@"path":url.path,@"category":SCBilingual(@"开发环境",@"Developer environment"),@"status":incomplete?SCBilingual(@"不完整",@"Incomplete"):SCBilingual(@"仅查看",@"View only"),@"detail":SCBilingual(@"只读估算；不会下载云文件。",@"Read-only estimate; cloud items are not downloaded."),@"bytes":@(bytes),@"preview":@NO};
}
// Component rows offer navigation to the owning application. They never execute a
// tool from a discovered installation or remove files on the user's behalf.
static void AddComponents(NSMutableArray *rows, NSString *path, NSString *category, NSString *bundle, SCCancellationToken *token, void (^issue)(NSString *)) {
    NSURL *root=[NSURL fileURLWithPath:path isDirectory:YES];
    NSArray<NSURL *> *children=[NSFileManager.defaultManager contentsOfDirectoryAtURL:root includingPropertiesForKeys:nil options:NSDirectoryEnumerationSkipsHiddenFiles error:NULL];
    for(NSURL *child in children){
        if(token.isCancelled)return;
        struct stat st;if(lstat(child.path.fileSystemRepresentation,&st)!=0 || S_ISLNK(st.st_mode))continue;
        NSDictionary *base=Inspect(child,child.lastPathComponent,token,issue);if(!base)continue;
        NSMutableDictionary *row=[base mutableCopy];row[@"category"]=category;
        if(bundle){row[@"managementBundle"]=bundle;row[@"actionLabel"]=SCBilingual(@"打开管理应用",@"Open management app");}
        [rows addObject:row];
    }
}

void SCDeveloperManage(NSWindow *parent,NSDictionary *row,void (^refresh)(void)){
    if(SCDeveloperResourceManage(parent,row,refresh))return;
    NSString *bundle=[row[@"managementBundle"] isKindOfClass:NSString.class]?row[@"managementBundle"]:nil;
    // Only fixed application identifiers emitted by the inventory are accepted.
    NSSet *allowed=[NSSet setWithArray:@[@"com.apple.dt.Xcode",@"com.apple.iphonesimulator",@"com.docker.docker",@"com.parallels.desktop.console",@"com.vmware.fusion",@"com.utmapp.UTM",@"org.virtualbox.app.VirtualBox"]];
    NSURL *url=[allowed containsObject:bundle]?[NSWorkspace.sharedWorkspace URLForApplicationWithBundleIdentifier:bundle]:nil;
    if(url && [NSWorkspace.sharedWorkspace openURL:url]){if(refresh)refresh();return;}
    if(parent){NSAlert *a=[NSAlert new];a.messageText=SCBilingual(@"无法打开管理应用",@"Could not open the management app");a.informativeText=SCBilingual(@"请安装或手动打开对应的应用，然后在其中管理资源。",@"Install or open the corresponding application and manage the resource there.");[a addButtonWithTitle:SCBilingual(@"好",@"OK")];[a beginSheetModalForWindow:parent completionHandler:nil];}
}
NSArray *SCDeveloperInspect(NSURL *directory,SCCancellationToken *token,NSArray *protections,void (^issue)(NSString *)){
    (void)protections;NSMutableArray *rows=[NSMutableArray array];
    if(directory){
        if(!directory.isFileURL){issue(SCBilingual(@"请选择本地目录。",@"Choose a local directory."));return @[];}
        struct stat root;struct statfs fs;if(lstat(directory.path.fileSystemRepresentation,&root)!=0||!S_ISDIR(root.st_mode)||statfs(directory.path.fileSystemRepresentation,&fs)!=0||!(fs.f_flags&MNT_LOCAL)){issue(SCBilingual(@"无法读取本地目录。",@"Cannot read the local directory."));return @[];}
        NSSet *names=[NSSet setWithArray:@[@"node_modules",@".venv",@"venv",@"target",@"build",@".gradle",@"Pods",@".dart_tool",@".git",@".next",@".nuxt",@".idea",@"CMakeFiles",@"__pycache__",@"vendor",@".vscode",@".build",@"DerivedDataCache"]];
        NSDirectoryEnumerator *e=[NSFileManager.defaultManager enumeratorAtURL:directory includingPropertiesForKeys:@[NSURLIsUbiquitousItemKey] options:0 errorHandler:^BOOL(NSURL *u,NSError *err){issue([NSString stringWithFormat:@"%@：%@",u.path,err.localizedDescription]);return YES;}];
        for(NSURL *u in e)@autoreleasepool{
            if(token.isCancelled)return @[];struct stat st;if(lstat(u.path.fileSystemRepresentation,&st)!=0)continue;
            if(S_ISLNK(st.st_mode))continue;if(st.st_dev!=root.st_dev){if(S_ISDIR(st.st_mode))[e skipDescendants];continue;}
            NSNumber *cloud=nil;if(![u getResourceValue:&cloud forKey:NSURLIsUbiquitousItemKey error:NULL]||cloud.boolValue){if(S_ISDIR(st.st_mode))[e skipDescendants];continue;}
            if(S_ISREG(st.st_mode)&&[@[@"package.json",@"Cargo.toml",@"Package.swift",@"pyproject.toml",@"pom.xml",@"build.gradle",@"go.mod",@"pubspec.yaml"] containsObject:u.lastPathComponent]){
                NSDictionary *metadata=Inspect(u,u.lastPathComponent,token,issue);
                if(metadata){NSMutableDictionary *row=[metadata mutableCopy];row[@"category"]=SCBilingual(@"项目元数据",@"Project metadata");[rows addObject:row];}
            }
            if(S_ISDIR(st.st_mode)&&[names containsObject:u.lastPathComponent]){NSDictionary *row=Inspect(u,u.lastPathComponent,token,issue);if(row)[rows addObject:row];[e skipDescendants];}
        }
    }else{
        NSDictionary *known=KnownDeveloperPaths();for(NSString *name in [known.allKeys sortedArrayUsingSelector:@selector(compare:)]){if(token.isCancelled)return @[];NSDictionary *row=Inspect([NSURL fileURLWithPath:known[name]],name,token,issue);if(row)[rows addObject:row];}
    }
    if(!directory && !token.isCancelled){
        NSString *home=NSHomeDirectory();
        NSArray *groups=@[
            @[@"Library/Developer/Xcode/Archives",@"Xcode archive",@"com.apple.dt.Xcode"],
            @[@".android/avd",@"Android virtual device",@""],
            @[@".nvm/versions/node",@"Node version",@""],
            @[@".pyenv/versions",@"Python version",@""],
            @[@".rustup/toolchains",@"Rust toolchain",@""],
            @[@".sdkman/candidates/java",@"Java version",@""]];
        for(NSArray *g in groups)AddComponents(rows,[home stringByAppendingPathComponent:g[0]],g[1],[g[2] length]?g[2]:nil,token,issue);
        for(NSString *prefix in @[@"/opt/homebrew",@"/usr/local"]){
            AddComponents(rows,[prefix stringByAppendingPathComponent:@"Cellar"],@"Homebrew formula",nil,token,issue);
            AddComponents(rows,[prefix stringByAppendingPathComponent:@"Caskroom"],@"Homebrew cask",nil,token,issue);
        }
        [rows addObjectsFromArray:SCDeveloperResourceInventory(home,token,issue)];
    }
    return rows;
}
