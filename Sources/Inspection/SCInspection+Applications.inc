typedef struct { NSUInteger entries; NSUInteger *global; uint64_t total; BOOL partial; } SCISize;
static void SCISizeTree(int fd, NSString *path,NSArray<NSString *> *protection,NSUInteger depth,SCISize *state,SCCancellationToken *token) {
    if(depth>=SCIMaxDepth||state->entries>=SCIMaxAppEntries||*state->global>=SCIMaxTotalAppEntries||token.isCancelled){state->partial=YES;return;}
    DIR *d=SCIStream(fd,path,nil);if(!d){state->partial=YES;return;}
    struct stat parent;if(fstat(fd,&parent)!=0){closedir(d);state->partial=YES;return;}
    int err=0;
    while(!token.isCancelled&&state->entries<SCIMaxAppEntries&&*state->global<SCIMaxTotalAppEntries){
        @autoreleasepool {
            errno=0;struct dirent *entry=readdir(d);
            if(!entry){err=errno;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            state->entries++;(*state->global)++;
            NSString *name=SCIName(entry);if(!name){state->partial=YES;continue;}
            NSString *child=[path stringByAppendingPathComponent:name];if(SCIProtected(child,protection)){state->partial=YES;continue;}
            struct stat b;if(fstatat(fd,name.fileSystemRepresentation,&b,AT_SYMLINK_NOFOLLOW)!=0||b.st_dev!=parent.st_dev){state->partial=YES;continue;}
            if(S_ISDIR(b.st_mode)){
                int sub=SCIOpenDirectoryChild(fd,name,child,protection,YES,nil,NO);
                if(sub<0){state->partial=YES;continue;}
                SCISizeTree(sub,child,protection,depth+1,state,token);
                if(!SCIBinding(fd,name,sub))state->partial=YES;
                if(close(sub)!=0)state->partial=YES;
            } else if(S_ISREG(b.st_mode)&&b.st_nlink==1&&b.st_size>=0){
                if(UINT64_MAX-state->total<(uint64_t)b.st_size){state->partial=YES;state->total=UINT64_MAX;}else state->total+=(uint64_t)b.st_size;
            }else state->partial=YES;
        }
    }
    if(err||token.isCancelled||state->entries>=SCIMaxAppEntries||*state->global>=SCIMaxTotalAppEntries)state->partial=YES;
    if(closedir(d)!=0)state->partial=YES;
}
static unsigned SCIAppArch(int contents,NSString *contentsPath,NSDictionary *info,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSString *executable=[info[@"CFBundleExecutable"] isKindOfClass:[NSString class]]?info[@"CFBundleExecutable"]:nil;
    if(!SCIComponent(executable)){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.the.startup.file.name.could.not.be"),contentsPath]);return 0;}
    NSString *mp=[contentsPath stringByAppendingPathComponent:@"MacOS"];
    int macOS=SCIOpenDirectoryChild(contents,@"MacOS",mp,protect,YES,issue,NO);if(macOS<0)return 0;
    struct stat st={0};NSString *ep=[mp stringByAppendingPathComponent:executable];
    NSData *data=SCIRead(macOS,executable,ep,protect,4096,YES,token,issue,&st);
    BOOL bound=SCIBinding(contents,@"MacOS",macOS);
    if(close(macOS)!=0)bound=NO;
    if(!bound){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.executable.directory.identity.changed"),mp]);return 0;}
    return data?SCIArchitecture(data,(uint64_t)st.st_size):0;
}
static NSArray<NSMutableDictionary *> *SCIApps(NSString *root,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue,NSUInteger *totalEntries,BOOL *complete) {
    NSMutableArray<NSMutableDictionary *> *rows=[NSMutableArray array];
    int rootFD=SCIOpenRoot(root,protect,issue,YES);
    if(rootFD<0){*complete=NO;return rows;}
    DIR *stream=SCIStream(rootFD,root,issue);
    if(!stream){close(rootFD);*complete=NO;return rows;}
    int err=0;NSUInteger count=0;
    // NSWorkspace's running-app list is advisory and not proof of app inactivity.
    __block NSArray<NSRunningApplication *> *running=nil;
    // The app UI uses an asynchronous worker, so get the AppKit snapshot on
    // the main thread and only use copies of the name/path there.
    __block NSArray<NSDictionary *> *runningMetadata=nil;
    void (^capture)(void)=^{
        running=NSWorkspace.sharedWorkspace.runningApplications;
        NSMutableArray *snapshot=[NSMutableArray array];
        for(NSRunningApplication *a in running)[snapshot addObject:@{@"path":a.bundleURL.path?:@"",@"bundle":a.bundleIdentifier?:@""}];
        runningMetadata=[snapshot copy];running=nil;
    };
    if(NSThread.isMainThread)capture();else dispatch_sync(dispatch_get_main_queue(),capture);
    while(!token.isCancelled&&count<SCIMaxEntries){
        @autoreleasepool {
            errno=0;struct dirent *entry=readdir(stream);if(!entry){err=errno;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            count++;
            NSString *name=SCIName(entry);
            if(!name){SCIReport(issue,[NSString stringWithFormat:SCL(@"inspection.could.not.interpret.directory.entry.name.skipped"),root]);*complete=NO;continue;}
            if(![name.pathExtension.lowercaseString isEqual:@"app"])continue;
            NSString *path=[root stringByAppendingPathComponent:name];
            if(!SCIRootStable(rootFD,root,protect,issue)){*complete=NO;[rows removeAllObjects];break;}
            int bundle=SCIOpenDirectoryChild(rootFD,name,path,protect,YES,issue,NO);
            if(bundle<0){*complete=NO;continue;}
            struct stat bundleStat;
            if(fstat(bundle,&bundleStat)!=0){close(bundle);*complete=NO;continue;}
            NSString *contentsPath=[path stringByAppendingPathComponent:@"Contents"];
            int contents=SCIOpenDirectoryChild(bundle,@"Contents",contentsPath,protect,YES,issue,NO);
            NSDictionary *info=nil;unsigned arch=0;BOOL bound=YES;
            if(contents>=0){
                NSString *infoPath=[contentsPath stringByAppendingPathComponent:@"Info.plist"];
                info=SCIPlist(contents,@"Info.plist",infoPath,protect,token,issue,NULL);
                NSString *bid=[info[@"CFBundleIdentifier"] isKindOfClass:[NSString class]]?info[@"CFBundleIdentifier"]:nil;
                if(SCITokenProtected(@"bundle",bid,protect)){
                    close(contents);close(bundle);*complete=NO;SCIReport(issue,SCL(@"inspection.skipped.a.protected.application"));continue;
                }
                if(info)arch=SCIAppArch(contents,contentsPath,info,protect,token,issue);
                bound=SCIBinding(bundle,@"Contents",contents);
                if(close(contents)!=0)bound=NO;
            }
            if(!info)*complete=NO;
            if(token.isCancelled){close(bundle);break;}
            if(!bound||!SCIBinding(rootFD,name,bundle)||!SCIRootStable(rootFD,root,protect,issue)){close(bundle);*complete=NO;SCIReport(issue,SCL(@"inspection.application.directory.identity.changed.observation.skipped"));continue;}
            SCISize size={.global=totalEntries};
            SCISizeTree(bundle,path,protect,0,&size,token);
            if(!SCIBinding(rootFD,name,bundle)||!SCIRootStable(rootFD,root,protect,issue)){close(bundle);*complete=NO;SCIReport(issue,SCL(@"inspection.application.directory.identity.changed.observation.skipped"));continue;}
            if(close(bundle)!=0){SCIReport(issue,SCL(@"inspection.could.not.close.application.directory"));*complete=NO;continue;}
            if(token.isCancelled)break;
            NSString *bid=SCIRawText(info[@"CFBundleIdentifier"])?:@"", *version=SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]);
            NSDictionary *archMinimum=[info[@"LSMinimumSystemVersionByArchitecture"] isKindOfClass:[NSDictionary class]]?info[@"LSMinimumSystemVersionByArchitecture"]:nil;
            NSString *minVersion=SCIText(info[@"LSMinimumSystemVersion"]);
            NSString *intelMinimum=SCIText(archMinimum[@"x86_64"]?:info[@"LSMinimumSystemVersion"]);
            NSString *armMinimum=SCIText(archMinimum[@"arm64"]?:info[@"LSMinimumSystemVersion"]);
            NSString *display=SCIText(info[@"CFBundleDisplayName"]?:info[@"CFBundleName"]?:name.stringByDeletingPathExtension);
            BOOL observedRunning=NO,sameBundleRunning=NO;
            for(NSDictionary *a in runningMetadata){
                if([a[@"path"] isEqualToString:path])observedRunning=YES;
                if(bid.length&&[a[@"bundle"] isEqual:bid])sameBundleRunning=YES;
            }
            NSString *runningText=observedRunning?SCL(@"inspection.running.instance.found.in.the.system.application"):SCL(@"inspection.no.running.instance.observed.background.state.unknown");
            NSString *detail=[NSString stringWithFormat:SCL(@"inspection.bundle.id.version.architecture.minimum.os"),SCIText(bid),version,SCIArchText(arch),minVersion,SCICompatibility(arch,SCINativeArchitecture()==SCIARM64?armMinimum:intelMinimum,SCINativeArchitecture(),NSProcessInfo.processInfo.operatingSystemVersion),runningText,size.partial?SCL(@"inspection.logical.size.includes.only.verified.regular.files"):SCL(@"inspection.logical.size.estimate.not.reclaimable.space")];
            NSMutableDictionary *row=SCIRow(display,path,SCCategoryApplication,detail,SCL(@"inspection.read.only"),SCL(@"inspection.unknown"));
            if(sameBundleRunning&&!observedRunning)row[@"detail"]=[row[@"detail"] stringByAppendingString:SCBilingual(@"；另一路径有同 Bundle ID 的运行实例。",@"; a matching Bundle ID is running at another path.")];
            row[@"appRunningExactPath"]=@(observedRunning);row[@"appRunningSameBundle"]=@(sameBundleRunning);
            row[@"bundleID"]=bid;row[@"version"]=version;row[@"architecture"]=SCIArchText(arch);row[@"bytes"]=@(size.total);NSDate *lastAccess=nil;[[NSURL fileURLWithPath:path] getResourceValue:&lastAccess forKey:NSURLContentAccessDateKey error:NULL]; if([lastAccess isKindOfClass:NSDate.class])row[@"lastAccess"]=lastAccess;SCIRecordIdentity(row,&bundleStat);[rows addObject:row];
        }
    }
    if(err){*complete=NO;SCIReport(issue,SCIError(root,SCL(@"inspection.enumeration.failed"),err));}
    if(count>=SCIMaxEntries){*complete=NO;SCIReport(issue,SCL(@"inspection.application.enumeration.reached.its.entry.limit"));}
    if(closedir(stream)!=0)*complete=NO;
    if(!SCIRootStable(rootFD,root,protect,issue)){*complete=NO;[rows removeAllObjects];}
    if(close(rootFD)!=0)*complete=NO;
    return rows;
}
typedef struct {const char *directory;const char *bundle;const char *rule;BOOL logs;} SCIResidualRule;
// Same finite rule declarations as the readonly cleanup scanner. No generic
// enumeration of Application Support, preferences, containers or documents.
static const SCIResidualRule SCIResiduals[]={
    {"com.apple.helpd","com.apple.helpd","cache.helpd",NO},
    {"com.apple.appstore","com.apple.AppStore","cache.appstore",NO},
    {"com.apple.SoftwareUpdate","com.apple.SoftwareUpdate","cache.softwareupdate",NO},
    {"com.apple.dt.Xcode","com.apple.dt.Xcode","cache.xcode",NO},
    {"com.apple.FontRegistry","com.apple.FontRegistry","cache.fonts",NO},
    {"Xcode","com.apple.dt.Xcode","logs.xcode",YES}
};
static NSArray<NSDictionary *> *SCIResidualCandidates(NSString *home,NSArray<NSString *> *protect,NSSet<NSString *> *installed,BOOL appsComplete,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray *rows=[NSMutableArray array];
    for(NSUInteger i=0;i<sizeof(SCIResiduals)/sizeof(SCIResiduals[0]);i++){
        if(token.isCancelled)break;
        SCIResidualRule r=SCIResiduals[i];
        NSString *bid=[NSString stringWithUTF8String:r.bundle],*rule=[NSString stringWithUTF8String:r.rule];
        // System services may be present outside the approved inventory.
        // Only Xcode is a third-party-inventory-comparable app here; the other
        // known Apple services are not represented as uninstalled candidates.
        if(![bid isEqual:@"com.apple.dt.Xcode"]||[installed containsObject:bid.lowercaseString]||SCITokenProtected(@"bundle",bid,protect)||SCITokenProtected(@"rule",rule,protect))continue;
        NSString *root=[home stringByAppendingPathComponent:r.logs?@"Library/Logs":@"Library/Caches"];
        int fd=SCIOpenRoot(root,protect,issue,YES);if(fd<0)continue;
        NSString *name=[NSString stringWithUTF8String:r.directory],*path=[root stringByAppendingPathComponent:name];
        int child=SCIOpenDirectoryChild(fd,name,path,protect,YES,issue,YES);
        if(child>=0){
            struct stat st;
            if(fstat(child,&st)==0&&SCIBinding(fd,name,child)&&SCIRootStable(fd,root,protect,issue)){
                NSString *detail=[NSString stringWithFormat:SCL(@"inspection.known.rule.was.not.found.in.the"),rule,bid,appsComplete?SCL(@"inspection.visible.directories.are.limited"):SCL(@"inspection.application.inventory.is.incomplete")];
                NSMutableDictionary *row=SCIRow(name,path,SCCategoryResidual,detail,SCL(@"inspection.possible.leftover.read.only"),SCL(@"inspection.unknown"));
                row[@"bundleID"]=bid;row[@"ruleID"]=rule;SCIRecordIdentity(row,&st);[rows addObject:row];
            }
            close(child);
        }
        close(fd);
    }return [rows copy];
}
// Only an exact Bundle ID directory in the user's Caches is associated.
// Names are evidence of a possible relationship, not proof of ownership.
static void SCIAssociateCaches(NSArray<NSMutableDictionary *> *apps,NSString *home,NSArray *protect,SCCancellationToken *token,NSUInteger *total) {
    NSString *root=[home stringByAppendingPathComponent:@"Library/Caches"];
    int parent=SCIOpenRoot(root,protect,nil,YES); if(parent<0)return;
    for(NSMutableDictionary *row in apps) {
        if(token.cancelled)break;
        NSString *bid=row[@"bundleID"];
        if(!SCIComponent(bid) || [bid isEqual:@"未知"] || SCITokenProtected(@"bundle",bid,protect) || SCITokenProtected(@"rule",@"cache",protect))continue;
        NSString *path=[root stringByAppendingPathComponent:bid];
        int fd=SCIOpenDirectoryChild(parent,bid,path,protect,YES,nil,YES); if(fd<0)continue;
        struct stat st; SCISize size={.global=total};
        if(fstat(fd,&st)==0 && st.st_uid==geteuid()) {
            SCISizeTree(fd,path,protect,0,&size,token);
            if(!token.cancelled && SCIBinding(parent,bid,fd) && SCIRootStable(parent,root,protect,nil)) {
                row[@"associatedCachePath"]=path; row[@"associatedCacheBytes"]=@(size.total);
                row[@"associatedCachePartial"]=@(size.partial);
                row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCBilingual(@"；同 Bundle ID 缓存：%llu 字节%@（名称匹配，仅供复核）",@"; exact Bundle ID cache: %llu bytes%@ (name match, review required)"),(unsigned long long)size.total,size.partial?SCBilingual(@"，不完整",@", incomplete"):@""];
            }
        }
        close(fd);
    }
    close(parent);
}
static BOOL SCIReverseDomain(NSString *name){
    NSArray *parts=[name componentsSeparatedByString:@"."];if(parts.count<3)return NO;
    NSCharacterSet *bad=[[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"] invertedSet];
    for(NSString *part in parts)if(!part.length||[part rangeOfCharacterFromSet:bad].location!=NSNotFound)return NO;
    return YES;
}
// Observe directory names and metadata only; a name match never proves ownership.
static NSDictionary *SCIAssociationIDs(NSArray *apps){
    NSMutableDictionary *ids=[NSMutableDictionary dictionary];
    for(NSDictionary *app in apps){
        NSString *bid=app[@"bundleID"];if(!SCIReverseDomain(bid))continue;
        if(!ids[bid])ids[bid]=[NSMutableArray array];
        [ids[bid] addObject:app];
    }
    return ids;
}
static NSArray *SCIAppAssociations(NSString *home,NSArray *apps,NSArray *protect,SCCancellationToken *token,SCIIssue issue){
    NSDictionary *ids=SCIAssociationIDs(apps);
    NSMutableArray *rows=[NSMutableArray array];NSUInteger count=0,total=0;
    for(NSString *relative in @[@"Library/Caches",@"Library/Application Support",@"Library/Containers",@"Library/Preferences",@"Library/Logs"]){
        if(token.cancelled)break;NSString *root=[home stringByAppendingPathComponent:relative];
        int fd=SCIOpenRoot(root,protect,issue,YES);if(fd<0)continue;
        DIR *dir=SCIStream(fd,root,issue);if(!dir){close(fd);continue;}
        struct dirent *entry;
        while(!token.cancelled&&(entry=readdir(dir))){
            if(++count>SCIMaxEntries)break;NSString *name=SCIName(entry);if(!name)continue;
            NSString *bid=[name.pathExtension.lowercaseString isEqual:@"plist"]?name.stringByDeletingPathExtension:name;
            if(!SCIReverseDomain(bid))continue;
            struct stat item;if(fstatat(fd,name.fileSystemRepresentation,&item,AT_SYMLINK_NOFOLLOW)||S_ISLNK(item.st_mode))continue;
            NSArray *matches=ids[bid];NSString *app=[matches.firstObject objectForKey:@"name"],*path=[root stringByAppendingPathComponent:name];
            if(SCIProtected(path,protect)||SCITokenProtected(@"bundle",bid,protect))continue;
            NSString *detail=matches.count==1?[NSString stringWithFormat:SCBilingual(@"与 %@ 的 Bundle ID 名称完全匹配；归属未验证。",@"Exact Bundle ID name match for %@; ownership unverified."),app?:bid]:
              (matches.count>1?[NSString stringWithFormat:SCBilingual(@"与 %@ 个可见安装的 Bundle ID 名称完全匹配；可能共享，不能自动移除。",@"Exact Bundle ID name match for %@ visible installations; may be shared, no automatic removal."),@(matches.count)]:SCBilingual(@"未在已检查的应用目录中匹配；可能来自其他位置或系统组件，归属未知。",@"No match in inspected app folders; may belong to an app elsewhere or a system component. Ownership unknown."));
            NSMutableDictionary *row=SCIRow(name,path,matches.count?SCBilingual(@"应用关联",@"App association"):SCBilingual(@"疑似残留",@"Possible leftover"),detail,SCBilingual(@"只读，归属未知",@"Read only; ownership unknown"),SCBilingual(@"未知",@"Unknown"));
            row[@"readOnlyObservation"]=@YES;row[@"bundleID"]=bid;row[@"associatedInstallations"]=@(matches.count);
            if(S_ISREG(item.st_mode)&&item.st_size>=0)row[@"bytes"]=@(item.st_size);
            else if(S_ISDIR(item.st_mode)&&total<SCIMaxTotalAppEntries){
                int child=SCIOpenDirectoryChild(fd,name,path,protect,YES,nil,YES);struct stat opened;
                if(child>=0&&fstat(child,&opened)==0&&opened.st_dev==item.st_dev&&opened.st_ino==item.st_ino){
                    SCISize size={.global=&total};SCISizeTree(child,path,protect,0,&size,token);
                    if(!token.cancelled&&SCIBinding(fd,name,child)&&SCIRootStable(fd,root,protect,nil)){
                        row[@"bytes"]=@(size.total);
                        row[@"detail"]=[detail stringByAppendingString:size.partial?SCBilingual(@"；部分逻辑大小，仅供复核。",@"; partial logical size, review only."):SCBilingual(@"；逻辑大小，仅供复核。",@"; logical size, review only.")];
                    }
                }
                if(child>=0)close(child);
                if(!row[@"bytes"])row[@"detail"]=[detail stringByAppendingString:SCBilingual(@" 大小未知。",@" Size unknown.")];
            }else row[@"detail"]=[detail stringByAppendingString:SCBilingual(@" 大小未知。",@" Size unknown.")];
            [rows addObject:row];
        }
        closedir(dir);close(fd);if(count>SCIMaxEntries){SCIReport(issue,SCBilingual(@"关联目录条目达到上限。",@"Association entry limit reached."));break;}
    }return rows;
}
// Strict dotted numeric versions only. Unknown/vendor prerelease versions
// cannot be ranked; ordering is among visible installations, not releases.
static NSArray<NSNumber *> *SCIVersionParts(id v){
    if(![v isKindOfClass:NSString.class]||![v length]||[v length]>40)return nil;
    NSArray *parts=[v componentsSeparatedByString:@"."];
    if(parts.count>4)return nil;
    NSMutableArray *result=[NSMutableArray array];
    NSCharacterSet *bad=[NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet;
    for(NSString *part in parts){
        if(!part.length||part.length>9||[part rangeOfCharacterFromSet:bad].location!=NSNotFound)return nil;
        [result addObject:@(part.integerValue)];
    }
    while(result.count<4)[result addObject:@0];
    return [result copy];
}
static NSComparisonResult SCIVersionCompare(NSArray<NSNumber *> *a,NSArray<NSNumber *> *b){
    for(NSUInteger i=0;i<4;i++){NSComparisonResult order=[a[i] compare:b[i]];if(order!=NSOrderedSame)return order;}
    return NSOrderedSame;
}
static void SCIGroupAppVersions(NSArray<NSMutableDictionary *> *tracked){
    NSMutableDictionary<NSString *,NSMutableArray *> *groups=[NSMutableDictionary dictionary];
    for(NSMutableDictionary *row in tracked){
        NSString *idstr=[row[@"bundleID"] lowercaseString];
        if(!idstr.length)continue;
        if(!groups[idstr])groups[idstr]=[NSMutableArray array];
        [groups[idstr] addObject:row];
    }
    for(NSArray *group in groups.allValues){
        if(group.count<2)continue;
        NSArray *latest=nil;
        BOOL allKnown=YES;
        for(NSDictionary *row in group){
            NSArray *version=SCIVersionParts(row[@"version"]);
            if(!version){allKnown=NO;break;}
            if(!latest||SCIVersionCompare(version,latest)==NSOrderedDescending)latest=version;
        }
        NSUInteger latestCount=0;
        if(allKnown)for(NSDictionary *row in group)if(SCIVersionCompare(SCIVersionParts(row[@"version"]),latest)==NSOrderedSame)latestCount++;
        for(NSMutableDictionary *row in group){
            NSString *key=@"inspection.parity.version_unknown";
            if(allKnown){
                NSComparisonResult order=SCIVersionCompare(SCIVersionParts(row[@"version"]),latest);
                if(order==NSOrderedAscending){
                    key=@"inspection.parity.version_older";
                    for(NSDictionary *peer in group)if(SCIVersionCompare(SCIVersionParts(peer[@"version"]),latest)==NSOrderedSame&&[peer[@"path"] isKindOfClass:NSString.class]){
                        row[@"newerPeerPath"]=peer[@"path"];break;
                    }
                }
                else if(latestCount>1)key=@"inspection.parity.version_parallel";
                else key=@"inspection.parity.version_latest";
            }
            row[@"versionGroupCount"]=@(group.count);
            row[@"versionGroupStatus"]=key;
            row[@"status"]=SCL(key);
            row[@"detail"]=[row[@"detail"] stringByAppendingFormat:@" %@",SCL(@"inspection.parity.version_group_caution")];
        }
    }
}
// A verified nested package provides containment evidence, not proof that the
// corresponding extension is installed, loaded, enabled, or safe to delete.
static NSString *SCIEmbeddedKind(NSString *area,NSString *ext){
    if([area isEqual:@"PlugIns"]&&[@[@"appex",@"plugin",@"bundle"] containsObject:ext])return @"plugin";
    if([area isEqual:@"Library/SystemExtensions"]&&[ext isEqual:@"systemextension"])return @"systemextension";
    if([area isEqual:@"Library/LoginItems"]&&[ext isEqual:@"app"])return @"loginhelper";
    if([area isEqual:@"XPCServices"]&&[ext isEqual:@"xpc"])return @"xpc";
    return nil;
}
static NSArray *SCIEmbeddedRows(NSArray *apps,NSArray *protect,SCCancellationToken *token,SCIIssue issue){
    NSMutableArray *rows=[NSMutableArray array];NSUInteger count=0;
    for(NSDictionary *app in apps){
        if(token.cancelled||count>=SCIMaxEntries)break;
        NSString *path=app[@"path"];if(![path isKindOfClass:NSString.class]||!path.length)continue;
        NSArray *readPolicy=SCIUnder(path,@"/System")?SCIFixedInventoryPolicy(protect,@"/System"):protect;
        int package=SCIOpenRoot(path,readPolicy,nil,NO);struct stat pkg;
        if(package<0||fstat(package,&pkg)||!SCIRowIdentity(app,&pkg)){if(package>=0)close(package);continue;}
        for(NSString *area in @[@"PlugIns",@"Library/SystemExtensions",@"Library/LoginItems",@"XPCServices"]){
            if(token.cancelled||count>=SCIMaxEntries)break;
            NSString *folder=[path stringByAppendingPathComponent:[@"Contents" stringByAppendingPathComponent:area]];
            int parent=SCIOpenRoot(folder,readPolicy,nil,YES);struct stat parentStat;
            if(parent<0)continue;
            if(fstat(parent,&parentStat)||parentStat.st_dev!=pkg.st_dev){close(parent);continue;}
            DIR *stream=SCIStream(parent,folder,nil);if(!stream){close(parent);continue;}
            struct dirent *entry;NSMutableArray *local=[NSMutableArray array];
            while(!token.cancelled&&count<SCIMaxEntries&&(entry=readdir(stream))){
                if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;count++;
                NSString *name=SCIName(entry);if(!name)continue;
                NSString *kind=SCIEmbeddedKind(area,name.pathExtension.lowercaseString);if(!kind)continue;
                NSString *childPath=[folder stringByAppendingPathComponent:name];int child=SCIOpenDirectoryChild(parent,name,childPath,readPolicy,YES,nil,NO);
                if(child<0)continue;
                NSString *contentsPath=[childPath stringByAppendingPathComponent:@"Contents"];
                int contents=SCIOpenDirectoryChild(child,@"Contents",contentsPath,readPolicy,YES,nil,YES);
                NSDictionary *info=contents>=0?SCIPlist(contents,@"Info.plist",[contentsPath stringByAppendingPathComponent:@"Info.plist"],readPolicy,token,nil,NULL):nil;
                BOOL stable=contents<0||SCIBinding(child,@"Contents",contents);if(contents>=0)close(contents);
                struct stat childStat;
                if(stable&&fstat(child,&childStat)==0&&SCIBinding(parent,name,child)){
                    NSString *bid=SCIRawText(info[@"CFBundleIdentifier"]),*version=SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]);
                    NSString *detail=[NSString stringWithFormat:SCBilingual(@"位于 %@ 的应用包中（父 Bundle ID %@）；子 Bundle ID %@，版本 %@。仅证实包内关系，不代表已注册、加载或运行。请使用应用自身设置、厂商卸载工具或系统设置。",@"Nested in %@ (parent Bundle ID %@); child Bundle ID %@, version %@. Containment only, not registration, loading or running evidence. Use app settings, vendor uninstaller or System Settings."),app[@"name"]?:app[@"path"],SCIText(app[@"bundleID"]),SCIText(bid),version];
                    NSMutableDictionary *r=SCIRow(name,childPath,SCBilingual(@"应用内嵌组件",@"Embedded app component"),detail,SCBilingual(@"运行状态未知（只读）",@"Running state unknown (read only)"),SCL(@"inspection.unknown"));
                    r[@"readOnlyObservation"]=@YES;r[@"embeddedKind"]=kind;r[@"targetBundle"]=app[@"bundleID"]?:@"";r[@"targetPath"]=path;if(bid)r[@"bundleID"]=bid;
                    SCIRecordIdentity(r,&childStat);[local addObject:r];
                }
                close(child);
            }
            closedir(stream);
            if(SCIRootStable(parent,folder,readPolicy,nil)&&SCIRootStable(package,path,readPolicy,nil)&&!token.cancelled)[rows addObjectsFromArray:local];
            close(parent);
        }
        close(package);
    }
    if(count>=SCIMaxEntries)SCIReport(issue,SCBilingual(@"内嵌组件明细达到上限。",@"Embedded component inventory limit reached."));
    return rows;
}
static NSArray<NSDictionary *> *SCIApplications(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSUInteger total=0;BOOL complete=YES;NSMutableArray<NSMutableDictionary *> *tracked=[NSMutableArray array];
    [tracked addObjectsFromArray:SCIApps(@"/Applications",protect,token,issue,&total,&complete)];
    if(!token.isCancelled)[tracked addObjectsFromArray:SCIApps([home stringByAppendingPathComponent:@"Applications"],protect,token,issue,&total,&complete)];
    NSArray *systemInventory=SCIFixedInventoryPolicy(protect,@"/System");
    for(NSString *root in @[@"/Applications/Utilities",@"/System/Applications",@"/System/Applications/Utilities"]){
        if(token.isCancelled)break;
        NSArray *policy=SCIUnder(root,@"/System")?systemInventory:protect;
        [tracked addObjectsFromArray:SCIApps(root,policy,token,issue,&total,&complete)];
    }
    if(!token.cancelled)SCIAssociateCaches(tracked,home,protect,token,&total);
    NSMutableSet *ids=[NSMutableSet set];
    for(NSDictionary *row in tracked){NSString *bid=[row[@"bundleID"] lowercaseString];if(bid.length)[ids addObject:bid];}
    SCIGroupAppVersions(tracked);
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    [rows addObject:SCIRow(SCL(@"inspection.application.inspection.scope"),@"",SCCategoryScope,SCL(@"inspection.parity.application_scope"),SCL(@"inspection.read.only"),SCL(@"inspection.unknown"))];
    for(NSDictionary *row in tracked)[rows addObject:[row copy]];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIEmbeddedRows(tracked,protect,token,issue)];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIResidualCandidates(home,protect,ids,complete,token,issue)];
    if(!token.isCancelled)[rows addObjectsFromArray:SCIAppAssociations(home,tracked,protect,token,issue)];
    if(!complete&&!token.isCancelled)SCIReport(issue,SCBilingual(@"[不完整] 未能完整检查所有应用目录。",@"[Incomplete] Could not fully inspect all application folders."));
    if(total>=SCIMaxTotalAppEntries)SCIReport(issue,SCL(@"inspection.the.application.size.enumeration.reached.its.safety"));
    return [rows copy];
}
