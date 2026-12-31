static BOOL SCIValidAbsolutePath(NSString *path) {
    if(![path isKindOfClass:[NSString class]]||![path hasPrefix:@"/"]||path.length>PATH_MAX) return NO;
    NSArray<NSString *> *raw=[path componentsSeparatedByString:@"/"];
    for(NSUInteger i=1;i<raw.count;i++)if(!SCIComponent(raw[i]))return NO;
    return raw.count>1;
}
static NSString *SCITargetStatus(NSString *target,NSString *home,NSArray<NSString *> *protect,
                                  SCCancellationToken *token, NSString **targetBundle) {
    if(!SCIValidAbsolutePath(target)||SCIProtected(target,protect))return SCBilingual(@"未知（相对、保护或不明确路径）",@"Unknown (relative, protected or ambiguous path)");
    NSString *root=nil;
    for(NSString *candidate in @[@"/Applications",[home stringByAppendingPathComponent:@"Applications"]]){
        if(SCIUnder(target,candidate)&&![target isEqualToString:candidate]){root=candidate;break;}
    }
    if(!root)return SCBilingual(@"未知（不检查允许应用目录以外的目标）",@"Unknown (outside the allowed application folders)");
    NSArray<NSString *> *parts=target.pathComponents;NSUInteger n=root.pathComponents.count;
    if(parts.count<=n||![parts[n].pathExtension.lowercaseString isEqual:@"app"])return SCBilingual(@"未知（目标非已批准应用包内路径）",@"Unknown (target is not inside an approved app)");
    // Restrict even the existence check to an app bundle executable in Contents/MacOS.
    if(parts.count!=n+4||![parts[n+1] isEqual:@"Contents"]||![parts[n+2] isEqual:@"MacOS"])return SCBilingual(@"未知（非应用主可执行目录）",@"Unknown (outside the app executable folder)");
    NSString *parent=target.stringByDeletingLastPathComponent;
    int fd=SCIOpenRoot(parent,protect,nil,NO);if(fd<0)return SCBilingual(@"未知（父目录不能验证或不存在）",@"Unknown (parent directory unavailable or unverified)");
    struct stat before,after;BOOL exists=fstatat(fd,target.lastPathComponent.fileSystemRepresentation,&before,AT_SYMLINK_NOFOLLOW)==0;
    int savedErr=errno;NSString *status=SCBilingual(@"未知",@"Unknown");
    if(!SCIRootStable(fd,parent,protect,nil))status=SCBilingual(@"未知（目录身份变化）",@"Unknown (directory identity changed)");
    else if(!exists&&savedErr==ENOENT)status=SCBilingual(@"未找到",@"Not found");
    else if(exists&&S_ISREG(before.st_mode)&&before.st_nlink==1&&fstat(fd,&after)==0&&before.st_dev==after.st_dev)status=SCBilingual(@"已观察到普通文件（未执行）",@"Regular file observed (not executed)");
    // The LaunchAgent label may differ from its application's bundle ID.
    NSString *contents=parent.stringByDeletingLastPathComponent;
    int app=SCIOpenRoot(contents,protect,nil,NO);
    if(app>=0){
        if(SCIBinding(app,@"MacOS",fd)){
            NSDictionary *info=SCIPlist(app,@"Info.plist",[contents stringByAppendingPathComponent:@"Info.plist"],protect,token,nil,NULL);
            id bid=info[@"CFBundleIdentifier"];
            if([bid isKindOfClass:NSString.class]&&SCIBinding(app,@"MacOS",fd)&&SCIRootStable(app,contents,protect,nil))*targetBundle=bid;
        }
        close(app);
    }
    close(fd);return status;
}
static NSString *SCIOption(id value) {
    if(!value)return SCBilingual(@"未设置",@"Not set");
    if([value isKindOfClass:[NSNumber class]])return [value boolValue]?SCBilingual(@"是",@"Yes"):SCBilingual(@"否",@"No");
    if([value isKindOfClass:[NSDictionary class]])return SCBilingual(@"按条件（仅显示配置）",@"Conditional (configuration only)");
    return SCBilingual(@"未知",@"Unknown");
}
static NSString *SCIScheduleSummary(NSDictionary *info){
    NSDictionary *keys=@{@"StartCalendarInterval":@"inspection.parity.schedule_calendar",
        @"WatchPaths":@"inspection.parity.schedule_watch",@"QueueDirectories":@"inspection.parity.schedule_queue",
        @"Sockets":@"inspection.parity.schedule_socket",@"MachServices":@"inspection.parity.schedule_mach",
        @"StartOnMount":@"inspection.parity.schedule_mount",@"LaunchEvents":@"inspection.parity.schedule_events"};
    NSMutableArray *types=[NSMutableArray array];
    for(NSString *key in [keys.allKeys sortedArrayUsingSelector:@selector(compare:)]){
        id v=info[key];
        if([v isKindOfClass:NSArray.class]||[v isKindOfClass:NSDictionary.class]||
           ([v isKindOfClass:NSNumber.class]&&[v boolValue]))[types addObject:SCL(keys[key])];
    }
    return types.count?[types componentsJoinedByString:@"; "]:SCL(@"inspection.not.set");
}
static BOOL SCIReadLaunchJobs(NSMutableArray<NSDictionary *> *rows,NSString *root,NSString *scope,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    int fd=SCIOpenRoot(root,protect,issue,YES);if(fd<0)return NO;
    DIR *d=SCIStream(fd,root,issue);if(!d){close(fd);return NO;}
    NSUInteger count=0;int err=0;BOOL complete=YES;
    NSMutableArray *local=[NSMutableArray array];
    while(!token.isCancelled&&count<SCIMaxEntries){
        @autoreleasepool{
            errno=0;struct dirent *entry=readdir(d);if(!entry){err=errno;break;}
            if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
            count++;
            NSString *name=SCIName(entry);if(!name){SCIReport(issue,SCL(@"inspection.startup.configuration.name.could.not.be.interpreted"));complete=NO;continue;}
            if(![name.pathExtension.lowercaseString isEqual:@"plist"])continue;
            NSString *path=[root stringByAppendingPathComponent:name];
            if(SCIProtected(path,protect)) {SCIReport(issue,SCL(@"inspection.skipped.protected.startup.configuration"));complete=NO;continue;}
            if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];break;}
            struct stat st={0};
            NSDictionary *info=SCIPlist(fd,name,path,protect,token,issue,&st);
            if(!info){complete=NO;continue;}
            NSString *label=[info[@"Label"] isKindOfClass:[NSString class]]?info[@"Label"]:nil;
            if(SCITokenProtected(@"bundle",label,protect)||SCITokenProtected(@"bundle",name.stringByDeletingPathExtension,protect)){SCIReport(issue,SCL(@"inspection.skipped.startup.configuration.for.a.protected.application"));complete=NO;continue;}
            NSArray *args=[info[@"ProgramArguments"] isKindOfClass:[NSArray class]]?info[@"ProgramArguments"]:nil;
            NSString *program=[info[@"Program"] isKindOfClass:[NSString class]]?info[@"Program"]:nil;
            if(!program&&args.count&&[args[0] isKindOfClass:[NSString class]])program=args[0];
            NSString *targetBundle=nil;
            NSString *target=SCITargetStatus(program,home,protect,token,&targetBundle);
            id interval=info[@"StartInterval"];
            NSString *intervalText=[interval isKindOfClass:[NSNumber class]]?[NSString stringWithFormat:SCL(@"inspection.seconds"),interval]:(interval?SCL(@"inspection.unknown"):SCL(@"inspection.not.set"));
            // Launch argument arrays can contain credentials. Return count only;
            // don't expose arbitrary strings or resolve commands from PATH.
            BOOL approvedProgram=SCIValidAbsolutePath(program)&&!SCIProtected(program,protect)&&
                (SCIUnder(program,@"/Applications")||SCIUnder(program,[home stringByAppendingPathComponent:@"Applications"]));
            NSString *programText=approvedProgram?SCIText(program):SCL(@"inspection.unknown.outside.scope.not.displayed");
            NSString *detail=[NSString stringWithFormat:SCL(@"inspection.label.program.programarguments.lu.entries.values.not"),SCIText(label),programText,(unsigned long)args.count,SCIOption(info[@"RunAtLoad"]),SCIOption(info[@"KeepAlive"]),intervalText,target];
            if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];break;}
            NSMutableDictionary *row=SCIRow(SCIText(label?:name),path,SCCategoryLaunchAgent,[NSString stringWithFormat:SCL(@"inspection.parity.startup_detail"),scope,detail],SCL(@"inspection.configuration.read.only"),SCL(@"inspection.unknown"));
            row[@"startupScope"]=scope;row[@"startupDaemon"]=@([root.lastPathComponent isEqual:@"LaunchDaemons"]);
            if(approvedProgram)row[@"targetPath"]=program;
            if(targetBundle.length){row[@"targetBundle"]=targetBundle;row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCBilingual(@"；目标应用 Bundle ID：%@",@"; target application Bundle ID: %@"),SCIText(targetBundle)];}
            row[@"detail"]=[row[@"detail"] stringByAppendingFormat:@" %@",[NSString stringWithFormat:SCL(@"inspection.parity.schedule_detail"),SCIScheduleSummary(info)]];
            row[@"bundleID"]=SCIRawText(label)?:@"";row[@"bytes"]=@((uint64_t)st.st_size);SCIRecordIdentity(row,&st);[local addObject:[row copy]];
        }
    }
    if(err){complete=NO;SCIReport(issue,SCIError(root,SCL(@"inspection.startup.configuration.enumeration.failed"),err));}
    if(count>=SCIMaxEntries){complete=NO;SCIReport(issue,SCL(@"inspection.startup.configurations.reached.the.entry.limit"));}
    if(closedir(d)!=0)complete=NO;
    if(!SCIRootStable(fd,root,protect,issue)){complete=NO;[local removeAllObjects];}
    if(close(fd)!=0)complete=NO;
    if(!token.isCancelled)[rows addObjectsFromArray:local];return complete;
}
static BOOL SCIReadLaunchAgents(NSMutableArray<NSDictionary *> *rows,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    return SCIReadLaunchJobs(rows,[home stringByAppendingPathComponent:@"Library/LaunchAgents"],SCL(@"inspection.parity.scope_user"),home,protect,token,issue);
}
static NSString *SCINormalizedName(NSString *s) {
    return s.precomposedStringWithCanonicalMapping.lowercaseString;
}
static NSSet<NSString *> *SCILoginApprovedNames(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token) {
    NSMutableSet *names=[NSMutableSet set];
    // A bundle-ID-only protection cannot be matched without reading each
    // plist. Do not try to disclose individual names in that case.
    for(NSString *p in protect)if([p.lowercaseString hasPrefix:@"bundle:"])return names;
    for(NSString *root in @[@"/Applications",[home stringByAppendingPathComponent:@"Applications"]]){
        if(token.isCancelled)break;
        int fd=SCIOpenRoot(root,protect,nil,YES);if(fd<0)continue;
        DIR *d=SCIStream(fd,root,nil);
        if(!d){close(fd);continue;}
        NSMutableSet *local=[NSMutableSet set];NSUInteger count=0;
        while(!token.isCancelled&&count++<SCIMaxEntries){
            @autoreleasepool {
                struct dirent *entry=readdir(d);if(!entry)break;
                NSString *name=SCIName(entry);
                if(![name.pathExtension.lowercaseString isEqual:@"app"])continue;
                NSString *path=[root stringByAppendingPathComponent:name];
                int child=SCIOpenDirectoryChild(fd,name,path,protect,YES,nil,NO);if(child<0)continue;
                if(SCIBinding(fd,name,child)){
                    [local addObject:SCINormalizedName(name)];[local addObject:SCINormalizedName(name.stringByDeletingPathExtension)];
                }close(child);
            }
        }
        if(closedir(d)==0&&SCIRootStable(fd,root,protect,nil))[names unionSet:local];
        close(fd);
    }return [names copy];
}
static NSDictionary *SCIUserAppRow(NSString *path,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token){
    NSString *root=[home stringByAppendingPathComponent:@"Applications"];
    if(!SCIValidAbsolutePath(path)||![path.stringByDeletingLastPathComponent isEqual:root]||
       ![path.pathExtension.lowercaseString isEqual:@"app"]||SCIProtected(path,protect))return nil;
    int fd=SCIOpenRoot(root,protect,nil,NO);if(fd<0)return nil;
    int app=SCIOpenDirectoryChild(fd,path.lastPathComponent,path,protect,YES,nil,NO);
    NSMutableDictionary *row=nil;
    if(app>=0){
        struct stat st={0};
        NSString *contentsPath=[path stringByAppendingPathComponent:@"Contents"];
        int contents=SCIOpenDirectoryChild(app,@"Contents",contentsPath,protect,YES,nil,NO);
        if(contents>=0){
            NSDictionary *info=SCIPlist(contents,@"Info.plist",[contentsPath stringByAppendingPathComponent:@"Info.plist"],protect,token,nil,NULL);
            NSString *bid=SCIRawText(info[@"CFBundleIdentifier"]);
            if(bid.length&&![bid.lowercaseString hasPrefix:@"com.apple."]&&[info[@"CFBundlePackageType"] isEqual:@"APPL"]&&
               (!info[@"LSBackgroundOnly"]||([info[@"LSBackgroundOnly"] isKindOfClass:NSNumber.class]&&![info[@"LSBackgroundOnly"] boolValue]))&& (!info[@"LSUIElement"]||([info[@"LSUIElement"] isKindOfClass:NSNumber.class]&&![info[@"LSUIElement"] boolValue]))&& !info[@"SMPrivilegedExecutables"]&&
               !SCITokenProtected(@"bundle",bid,protect)&&fstat(app,&st)==0&&st.st_uid==geteuid()&&
               SCIBinding(app,@"Contents",contents)&&SCIBinding(fd,path.lastPathComponent,app)&&SCIRootStable(fd,root,protect,nil)){
                row=SCIRow(SCIText(info[@"CFBundleDisplayName"]?:info[@"CFBundleName"]?:path.lastPathComponent),path,SCCategoryApplication,@"",SCL(@"inspection.read.only"),SCL(@"inspection.unknown"));
                row[@"bundleID"]=bid;row[@"version"]=SCIText(info[@"CFBundleShortVersionString"]?:info[@"CFBundleVersion"]);SCIRecordIdentity(row,&st);
            }
            close(contents);
        }
        close(app);
    }
    close(fd);
    return token.isCancelled?nil:[row copy];
}
static BOOL SCIOlderVersionEvidence(NSString *bundle,NSString *oldVersion,NSDictionary *peer){
    NSString *peerBundle=SCIRawText(peer[@"CFBundleIdentifier"]);
    NSArray *old=SCIVersionParts(oldVersion),*newer=SCIVersionParts(peer[@"CFBundleShortVersionString"]?:peer[@"CFBundleVersion"]);
    return bundle.length&&[bundle isEqual:peerBundle]&&old&&newer&&SCIVersionCompare(old,newer)==NSOrderedAscending;
}
BOOL SCInspectionVersionRemovalAllowed(NSDictionary *row,NSArray<NSString *> *protections,SCCancellationToken *token){
    if(![row isKindOfClass:NSDictionary.class]||token.cancelled||![row[@"category"] isEqual:SCCategoryApplication]||!SCIValidAbsolutePath(row[@"path"])||![row[@"bundleID"] isKindOfClass:NSString.class]||![row[@"bundleID"] length])return NO;
    id status=row[@"versionGroupStatus"];
    if(!status)return YES; // separately reviewed ordinary uninstall, not old-version cleanup
    if(![status isEqual:@"inspection.parity.version_older"])return NO;
    NSString *home=SCIHome(nil),*peer=row[@"newerPeerPath"],*path=row[@"path"];
    if(!home||!SCIValidAbsolutePath(peer)||[peer isEqual:path]||![peer.pathExtension.lowercaseString isEqual:@"app"])return NO;
    NSString *root=peer.stringByDeletingLastPathComponent;
    if(![@[@"/Applications",@"/Applications/Utilities",@"/System/Applications",@"/System/Applications/Utilities",[home stringByAppendingPathComponent:@"Applications"]] containsObject:root])return NO;
    NSArray *protect=SCIPolicy(protections,home,nil);if(!protect)return NO;
    NSDictionary *fresh=SCIUserAppRow(path,home,protect,token);
    if(!fresh||![fresh[@"bundleID"] isEqual:row[@"bundleID"]]||![fresh[@"version"] isEqual:row[@"version"]])return NO;
    NSArray *readPolicy=SCIUnder(root,@"/System")?SCIFixedInventoryPolicy(protect,@"/System"):protect;
    int parent=SCIOpenRoot(root,readPolicy,nil,YES);if(parent<0)return NO;
    int app=SCIOpenDirectoryChild(parent,peer.lastPathComponent,peer,readPolicy,YES,nil,NO);
    BOOL ok=NO;
    if(app>=0){
        NSString *contentsPath=[peer stringByAppendingPathComponent:@"Contents"];
        int contents=SCIOpenDirectoryChild(app,@"Contents",contentsPath,readPolicy,YES,nil,NO);
        if(contents>=0){
            NSDictionary *info=SCIPlist(contents,@"Info.plist",[contentsPath stringByAppendingPathComponent:@"Info.plist"],readPolicy,token,nil,NULL);
            ok=SCIOlderVersionEvidence(fresh[@"bundleID"],fresh[@"version"],info)&&SCIBinding(app,@"Contents",contents)&&
              SCIBinding(parent,peer.lastPathComponent,app)&&SCIRootStable(parent,root,readPolicy,nil);
            close(contents);
        }
        close(app);
    }
    close(parent);return ok&&!token.cancelled;
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static void SCILoginItems(NSMutableArray<NSDictionary *> *rows,NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    // Catalina public deprecated interface. Resolve only already visible app
    // name matches; flags forbid interaction and mounting. Non-app targets are
    // never shown. Snapshot alone does not authorize a mutation.
    if(token.isCancelled)return;
    LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
    if(!list){SCIReport(issue,SCL(@"inspection.the.system.did.not.provide.the.legacy"));[rows addObject:SCIRow(SCL(@"inspection.login.item"),@"",SCCategoryLogin,SCL(@"inspection.catalina.s.compatibility.interface.is.unavailable.check"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];return;}
    UInt32 seed=0;
    CFArrayRef snap=LSSharedFileListCopySnapshot(list,&seed);
    CFRelease(list);
    if(!snap){SCIReport(issue,SCL(@"inspection.the.system.login.items.snapshot.is.unavailable"));[rows addObject:SCIRow(SCL(@"inspection.login.item"),@"",SCCategoryLogin,SCL(@"inspection.could.not.obtain.the.list.do.not"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];return;}
    CFIndex count=CFArrayGetCount(snap);
    NSSet<NSString *> *approvedNames=SCILoginApprovedNames(home,protect,token);
    NSString *detail=[NSString stringWithFormat:SCL(@"inspection.legacy.system.interface.observed.ld.items.only"),(long)count];
    [rows addObject:SCIRow(SCL(@"inspection.login.items.overview"),@"",SCCategoryLogin,detail,SCL(@"inspection.partial.information.read.only"),SCL(@"inspection.unknown"))];
    for(CFIndex i=0;i<count&&i<(CFIndex)SCIMaxEntries&&!token.isCancelled;i++){
        LSSharedFileListItemRef item=(LSSharedFileListItemRef)CFArrayGetValueAtIndex(snap,i);
        CFStringRef display=item?LSSharedFileListItemCopyDisplayName(item):NULL;
        NSString *name=display?CFBridgingRelease(display):nil;
        BOOL matched=SCIComponent(name)&&[approvedNames containsObject:SCINormalizedName(name)];
        NSString *title=matched?SCIText(name):[NSString stringWithFormat:SCL(@"inspection.login.item.ld.target.not.verified"),(long)i+1];
        NSMutableDictionary *row=SCIRow(title,@"",SCCategoryLogin,matched?SCL(@"inspection.system.list.name.matches.a.visible.app"):SCL(@"inspection.the.name.or.target.scope.could.not"),SCL(@"inspection.partial.information.read.only"),SCL(@"inspection.unknown"));
        // Resolve only a name matching an already visible app, without user
        // interaction or volume mounts. Never return a document target.
        if(matched&&item&&seed){
            CFURLRef resolved=LSSharedFileListItemCopyResolvedURL(item,kLSSharedFileListNoUserInteraction|kLSSharedFileListDoNotMountVolumes,NULL);
            NSURL *url=resolved?CFBridgingRelease(resolved):nil;
            NSDictionary *candidate=url.isFileURL?SCIUserAppRow(url.path,home,protect,token):nil;
            UInt32 itemID=LSSharedFileListItemGetID(item);
            if(candidate&&itemID){
                row[@"loginItemID"]=@(itemID);row[@"loginSeed"]=@(seed);row[@"loginTarget"]=candidate;
                row[@"path"]=candidate[@"path"];row[@"detail"]=SCL(@"inspection.actions.login_candidate");
            }
        }
        [rows addObject:[row copy]];
    }
    CFRelease(snap);
    if(count>(CFIndex)SCIMaxEntries)SCIReport(issue,SCL(@"inspection.login.items.reached.the.entry.limit"));
}
#pragma clang diagnostic pop
static NSArray<NSDictionary *> *SCILoginRecoveryRows(NSString *home,NSArray *protect);
// 'launchctl list' observes the current process's bootstrap namespace.
// Do not infer system-domain jobs or ownership from matching names. The fixed
// command exposes only PID/status/label, not raw service environment/arguments.
static BOOL SCIDecimal(NSString *value,BOOL signedValue,long long *number){
    if(![value isKindOfClass:NSString.class]||!value.length||value.length>20)return NO;
    NSUInteger offset=signedValue&&[value hasPrefix:@"-"]?1:0;
    if(offset==value.length)return NO;
    NSString *digits=[value substringFromIndex:offset];
    if([digits rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@"0123456789"].invertedSet].location!=NSNotFound)return NO;
    NSScanner *scanner=[NSScanner scannerWithString:value];long long n=0;
    if(![scanner scanLongLong:&n]||!scanner.isAtEnd)return NO;
    if(number)*number=n;return YES;
}
static NSDictionary *SCILaunchListEvidence(NSData *data){
    if(!data.length||data.length>1024*1024)return nil;
    NSString *output=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];if(!output)return nil;
    NSArray *lines=[output componentsSeparatedByString:@"\n"];
    if(![lines.firstObject isEqual:@"PID\tStatus\tLabel"])return nil;
    NSMutableDictionary *labels=[NSMutableDictionary dictionary];
    for(NSUInteger i=1;i<lines.count;i++){
        NSString *line=lines[i];if(i==lines.count-1&&!line.length)continue;
        NSArray *parts=[line componentsSeparatedByString:@"\t"];
        if(parts.count!=3)return nil;
        NSString *pid=parts[0],*status=parts[1],*label=parts[2];long long n=0;
        BOOL running=![pid isEqual:@"-"];
        if((running&&(!SCIDecimal(pid,NO,&n)||n<=0||n>INT_MAX))||!SCIDecimal(status,YES,NULL)||
          !label.length||label.length>1024||labels[label]||[label rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
        labels[label]=@(running);
    }
    return labels;
}
static NSDictionary *SCIObserveLaunchList(SCCancellationToken *token){
    if(token.cancelled||geteuid()==0||getuid()!=geteuid())return nil;
    int pipeFD[2];if(pipe(pipeFD))return nil;
    if(pipeFD[0]<=2||pipeFD[1]<=2||fcntl(pipeFD[0],F_SETFL,O_NONBLOCK)<0||
      fcntl(pipeFD[0],F_SETFD,FD_CLOEXEC)<0||fcntl(pipeFD[1],F_SETFD,FD_CLOEXEC)<0){close(pipeFD[0]);close(pipeFD[1]);return nil;}
    posix_spawn_file_actions_t actions;if(posix_spawn_file_actions_init(&actions)){close(pipeFD[0]);close(pipeFD[1]);return nil;}
    int err=posix_spawn_file_actions_adddup2(&actions,pipeFD[1],STDOUT_FILENO);
    if(!err)err=posix_spawn_file_actions_adddup2(&actions,pipeFD[1],STDERR_FILENO);
    if(!err)err=posix_spawn_file_actions_addclose(&actions,pipeFD[0]);
    if(!err)err=posix_spawn_file_actions_addclose(&actions,pipeFD[1]);
    if(!err)err=posix_spawn_file_actions_addopen(&actions,STDIN_FILENO,"/dev/null",O_RDONLY,0);
    char *args[]={"launchctl","list",NULL};
    char *env[]={"PATH=/usr/bin:/bin:/usr/sbin:/sbin","LANG=C","LC_ALL=C",NULL};
    pid_t pid=0;if(!err)err=posix_spawn(&pid,"/bin/launchctl",&actions,NULL,args,env);
    posix_spawn_file_actions_destroy(&actions);close(pipeFD[1]);if(err){close(pipeFD[0]);return nil;}
    NSMutableData *data=[NSMutableData data];BOOL eof=NO,reaped=NO,ok=YES;int status=0;
    NSTimeInterval deadline=NSProcessInfo.processInfo.systemUptime+4;
    while(!eof||!reaped){
        if(token.cancelled||NSProcessInfo.processInfo.systemUptime>=deadline){ok=NO;break;}
        if(!reaped){
            pid_t p=waitpid(pid,&status,WNOHANG);
            if(p==pid)reaped=YES;
            else if(p<0&&errno!=EINTR){if(errno==ECHILD)reaped=YES;ok=NO;break;}
        }
        if(eof){if(!reaped)usleep(10000);continue;}
        struct pollfd p={pipeFD[0],POLLIN,0};int n=poll(&p,1,50);
        if(n<0){if(errno==EINTR)continue;ok=NO;break;}
        if(!n)continue;
        if(p.revents&(POLLERR|POLLNVAL)){ok=NO;break;}
        if(p.revents&(POLLIN|POLLHUP)){
            uint8_t buffer[8192];ssize_t bytes=read(pipeFD[0],buffer,sizeof(buffer));
            if(!bytes)eof=YES;
            else if(bytes<0){if(errno!=EAGAIN&&errno!=EINTR){ok=NO;break;}}
            else if((NSUInteger)bytes>1024*1024-data.length){ok=NO;break;}
            else [data appendBytes:buffer length:(NSUInteger)bytes];
        }
    }
    close(pipeFD[0]);
    if(!reaped){kill(pid,SIGKILL);dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{int ignored;while(waitpid(pid,&ignored,0)<0&&errno==EINTR){}});}
    return ok&&eof&&reaped&&WIFEXITED(status)&&WEXITSTATUS(status)==0&&!token.cancelled?SCILaunchListEvidence(data):nil;
}
static void SCIAnnotateLaunchStates(NSMutableArray *rows,NSDictionary *observed){
    for(NSUInteger i=0;i<rows.count;i++){
        NSDictionary *original=rows[i];if(![original[@"category"] isEqual:SCCategoryLaunchAgent])continue;
        NSMutableDictionary *row=[original mutableCopy];
        NSString *label=row[@"bundleID"];
        BOOL daemon=[row[@"startupDaemon"] boolValue];
        NSNumber *running=(!daemon&&[label isKindOfClass:NSString.class]&&label.length)?observed[label]:nil;
        NSString *status=running?(running.boolValue?SCBilingual(@"名称匹配：观察到运行 PID",@"Label match: running PID observed"):SCBilingual(@"名称匹配：未观察到 PID",@"Label match: no PID observed")):SCBilingual(@"运行状态未知",@"Running state unknown");
        row[@"detail"]=[row[@"detail"] stringByAppendingFormat:SCBilingual(@"；%@（当前启动命名空间，不能验证配置来源或其他命名空间）。",@"; %@ (current bootstrap namespace; config source and other namespaces not verified)."),status];
        if(running)row[@"launchLabelObservedRunning"]=running;
        row[@"status"]=status;rows[i]=row;
    }
}
static NSArray<NSDictionary *> *SCIStartup(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    [rows addObject:SCIRow(SCL(@"inspection.startup.inspection.scope"),@"",SCCategoryScope,SCL(@"inspection.parity.startup_scope"),SCL(@"inspection.read.only"),SCL(@"inspection.unknown"))];
    [rows addObject:SCIRow(SCL(@"inspection.parity.startup_settings"),@"",SCCategoryScope,SCL(@"inspection.parity.startup_settings_detail"),SCL(@"inspection.read.only"),SCL(@"inspection.unknown"))];
    SCILoginItems(rows,home,protect,token,issue);
    if(!token.isCancelled)[rows addObjectsFromArray:SCILoginRecoveryRows(home,protect)];
    BOOL complete=SCIReadLaunchAgents(rows,home,protect,token,issue);
    NSArray *localPolicy=SCIFixedInventoryPolicy(protect,@"/Library");
    NSArray *systemPolicy=SCIFixedInventoryPolicy(protect,@"/System");
    for(NSString *root in @[@"/Library/LaunchAgents",@"/Library/LaunchDaemons",@"/System/Library/LaunchAgents",@"/System/Library/LaunchDaemons"]){
        if(token.isCancelled)break;
        BOOL system=SCIUnder(root,@"/System");
        BOOL daemon=[root.lastPathComponent isEqual:@"LaunchDaemons"];
        NSString *scope=system?(daemon?SCL(@"inspection.parity.scope_system_daemon"):SCL(@"inspection.parity.scope_system_agent")):(daemon?SCL(@"inspection.parity.scope_local_daemon"):SCL(@"inspection.parity.scope_local_agent"));
        if(!SCIReadLaunchJobs(rows,root,scope,home,system?systemPolicy:localPolicy,token,issue))complete=NO;
    }
    if(!complete&&!token.isCancelled)[rows addObject:SCIRow(SCL(@"inspection.launchagent.coverage"),@"",SCCategoryScope,SCL(@"inspection.parity.startup_incomplete"),SCL(@"inspection.incomplete.unknown"),SCL(@"inspection.unknown"))];
    if(!token.cancelled)SCIAnnotateLaunchStates(rows,SCIObserveLaunchList(token));
    return [rows copy];
}
