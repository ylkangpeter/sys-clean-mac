static void Note(SCFileScan *scan,NSString *path,NSString *reason){
    scan.issue([NSString stringWithFormat:@"%@：%@",path,reason]);
    if(([scan.page isEqual:@"开发工具"]||[scan.page isEqual:@"系统清理"])&&scan.notes.count<5000)
        [scan.notes addObject:@{@"name":path.lastPathComponent,@"path":path,@"category":@"范围提示",
            @"status":@"仅查看",@"preview":@NO,@"detail":reason}];
}
// Mark with SCIncompleteIssue() so SCIsIncompleteIssue() reliably marks the scan partial.
static void IncompleteNote(SCFileScan *scan,NSString *path,NSString *reason){
    scan.issue(SCIncompleteIssue([NSString stringWithFormat:@"%@：%@",path,reason]));
    if(([scan.page isEqual:@"开发工具"]||[scan.page isEqual:@"系统清理"])&&scan.notes.count<5000)
        [scan.notes addObject:@{@"name":path.lastPathComponent,@"path":path,@"category":@"范围提示",
            @"status":@"仅查看",@"preview":@NO,@"detail":reason}];
}
static void Observe(SCFileScan *scan,NSString *path,struct stat st) {
    SCFileIdentity *identity=Snapshot(st);
    if(!identity){
        // Files without move authority still contribute visible metadata.
        NSString *reason=st.st_uid!=getuid()?SCBilingual(@"非当前用户所有",@"Not owned by the current user"):SCBilingual(@"多重硬链接或文件标记受限",@"Multiple hard links or restricted file flags");
        SCFileIdentity *readOnly=ObservedIdentity(st);
        if(!readOnly||(st.st_nlink>1&&![scan.page isEqual:@"系统清理"])){Note(scan,path,reason);return;}
        NSDictionary *classification=Classification(scan,path);
        BOOL protected=OriginalRuleProtected(scan,path,scan.protections)||SystemProtected(path,scan.home,scan.temp);
        NSMutableDictionary *row=[@{@"name":path.lastPathComponent,@"path":path,@"category":classification[@"category"],
            @"status":protected?@"已保护":@"仅查看",@"preview":@NO,@"detail":reason,@"personal":@(scan.manual),
            @"protected":@(protected),@"identity":readOnly,@"bytes":@(st.st_size),@"allocated":@(readOnly.allocatedBytes.unsignedLongLongValue)} mutableCopy];
        NSDate *date=SCDateFromFileTimestamp(readOnly.modificationTime);if(date)row[@"modified"]=date;
        [scan.files addObject:IssueRow(row,st)];
        return;
    }
    NSDictionary *rule=Classification(scan,path);
    NSString *bundle=rule[@"bundle"];
    BOOL protected=SCPathIsProtected(path,scan.protections)||ProtectedRule(rule,scan.protections)||ExpandedAliasesProtected(rule,scan.protections);
    // Keep generic protections in force when a tool gets a more specific rule.
    NSString *legacy=nil;
    if(scan.developer[rule[@"category"]]){
        legacy=Prefix(scan.cache,path)?@"rule:cache":@"rule:personal";
        for(NSString *entry in scan.protections)if([entry caseInsensitiveCompare:legacy]==NSOrderedSame){protected=YES;break;}
    }
    BOOL system=SystemProtected(path,scan.home,scan.temp);
    BOOL running=bundle.length&&[scan.running containsObject:bundle.lowercaseString];
    NSDate *date=SCDateFromFileTimestamp(identity.modificationTime);
    BOOL old=date&&-date.timeIntervalSinceNow>=[rule[@"age"] doubleValue]*86400;
    BOOL log=[rule[@"category"] isEqual:@"日志"];
    BOOL recommended=!scan.manual&&old&&(!log||LogArchive(path.lastPathComponent));
    if(rule[@"expanded"]&&!scan.manual){
        NSUInteger n=[rule[@"expandedRoot"] pathComponents].count;
        NSArray *parts=path.pathComponents;
        NSArray *tail=parts.count>=n?[parts subarrayWithRange:NSMakeRange(n,parts.count-n)]:@[];
        recommended=recommended&&CacheTail(rule[@"expanded"],tail,YES)&&ExpandedInactive(rule[@"expanded"],scan.running,scan.processes);
    }
    BOOL manual=scan.manual||[scan.page isEqual:@"大文件"]||[scan.page isEqual:@"重复文件"];
    BOOL preview=!system&&!protected&&!running&&(manual||recommended);
    NSString *status=@"可勾选",*detail=SCBilingual(@"按位置和时间筛选，请先确认关联应用不再需要此文件。",@"Selected by location and age; first confirm the associated app no longer needs this file.");
    if(protected){status=@"已保护";detail=SCBilingual(@"允许查看和分析，禁止清理。",@"Viewing and analysis are allowed; cleanup is prohibited.");}
    else if(system){status=@"系统保护";detail=SCBilingual(@"系统、应用数据或隐藏文件，仅供查看。",@"System, application data or hidden file; view only.");}
    else if(running){status=@"应用运行中";detail=SCBilingual(@"退出关联应用后重新扫描。",@"Quit the associated app and scan again.");}
    else if(manual){status=@"手动选择";detail=SCBilingual(@"所选项目可能包含个人文件或近期文件。请核对用途和路径，移入废纸篓会改变原位置。",@"Selected items may contain personal or recent files. Check their purpose and paths; moving to Trash changes their original location.");}
    else if(!recommended){status=@"近期或活跃文件";detail=SCBilingual(@"默认扫描保留近期文件和非归档日志。可选择目录进行手动检查。",@"The default scan keeps recent files and non-archived logs. Choose a directory for manual review.");}
    NSMutableDictionary *row=[@{@"id":NSUUID.UUID.UUIDString,@"name":path.lastPathComponent,@"path":path,
        @"category":rule[@"category"],@"rule":rule[@"id"],@"bundle":bundle,@"personal":@(scan.manual),
        @"protected":@(protected),@"preview":@(preview),@"bytes":@(identity.logicalBytes),@"identity":identity,
        @"status":status,@"detail":detail,@"risk":manual?@"高":@"需核对",
        @"compare":@(!system&&(scan.manual||!log))} mutableCopy];
    if(legacy)row[@"legacyRule"]=legacy;
    if(rule[@"expanded"]){row[@"baseRule"]=rule[@"baseID"];row[@"baseBundle"]=rule[@"baseBundle"];}
    if(identity.allocatedBytes)row[@"allocated"]=identity.allocatedBytes;
    if(date)row[@"modified"]=date;
    [scan.files addObject:IssueRow(row,st)];
}

static const NSUInteger SCScanMaxDepth=128,SCScanMaxVisited=500000,SCScanMaxFiles=200000;
static NSUInteger ScanWalkDepthLimit(void){
    struct rlimit rl;
    if(getrlimit(RLIMIT_NOFILE,&rl)!=0)return 64;
    rlim_t avail=rl.rlim_cur>64?rl.rlim_cur-48:16;
    if(avail<1)avail=1;
    return avail<(rlim_t)SCScanMaxDepth?(NSUInteger)avail:SCScanMaxDepth;
}
// Takes ownership of fd. Walk only verified children, never targets of links.
static void Walk(SCFileScan *scan,int fd,NSString *path,NSUInteger depth){
    NSUInteger maxDepth=scan.maxDepth?:ScanWalkDepthLimit();
    if(depth>maxDepth){
        close(fd);
        IncompleteNote(scan,path,SCBilingual(@"目录层级超过安全深度上限，未继续展开",@"Directory nesting exceeds the safe depth limit; not expanded further"));
        return;
    }
    DIR *stream=fdopendir(fd);
    if(!stream){
        int err=errno;close(fd);
        if(err==EMFILE||err==ENFILE)IncompleteNote(scan,path,SCBilingual(@"文件描述符已达系统上限，无法枚举目录",@"File descriptor limit reached; cannot enumerate directory"));
        else Note(scan,path,SCBilingual(@"无法枚举目录",@"Cannot enumerate directory"));
        return;
    }
    NSUInteger first=scan.files.count;
    struct stat parent;
    if(fstat(fd,&parent)!=0){closedir(stream);Note(scan,path,SCBilingual(@"无法读取目录身份",@"Cannot read directory identity"));return;}
    while(!scan.token.isCancelled)@autoreleasepool{
        if(scan.fileLimitHit||scan.visited>SCScanMaxVisited)break;
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){
            if(errno==EMFILE||errno==ENFILE)IncompleteNote(scan,path,SCBilingual(@"文件描述符已达系统上限，枚举中断",@"File descriptor limit reached; directory enumeration interrupted"));
            else if(errno)Note(scan,path,SCBilingual(@"枚举中断",@"Directory enumeration interrupted"));
            break;
        }
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        if(scan.visited>=SCScanMaxVisited){
            scan.visited=SCScanMaxVisited+1;
            IncompleteNote(scan,path,SCBilingual(@"扫描条目数超过上限，结果不完整",@"Scanned entry count exceeded the safety limit; results are incomplete"));
            break;
        }
        scan.visited++;
        NSString *name=[NSString stringWithUTF8String:entry->d_name];
        if(scan.onlyName&&![scan.onlyName isEqual:name])continue;
        if(!ValidComponent(name)){Note(scan,path,SCBilingual(@"跳过无法安全显示的名称",@"Skipped a name that cannot be displayed safely"));continue;}
        NSString *child=[path stringByAppendingPathComponent:name];
        struct stat st;
        if(fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0){
            Note(scan,child,SCBilingual(@"文件状态不可读取",@"Cannot read file status"));continue;
        }
        if(S_ISLNK(st.st_mode)){Note(scan,child,SCBilingual(@"不跟随符号链接",@"Symbolic link not followed"));continue;}
        NSNumber *ubiquitous=nil;
        if([[NSURL fileURLWithPath:child] getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:NULL] && ubiquitous.boolValue){
            Note(scan,child,SCBilingual(@"云项目未展开或读取",@"Cloud item not expanded or read"));continue;
        }
        if(S_ISDIR(st.st_mode)){
            if(!scan.recursive)continue;
            if(Prefix(@"/private/tmp",child)&&st.st_uid!=getuid()){
                Note(scan,child,SCBilingual(@"其他用户的临时目录，未展开",@"Another user’s temporary directory was not expanded"));continue;
            }
            if(!DirectoryAllowed(child,scan.home,scan.temp)){
                Note(scan,child,SCBilingual(@"应用包或受限目录，未展开",@"Application package or restricted directory was not expanded"));continue;
            }
            // The system volume can cross a firmlink into Data at the top level.
            if(st.st_dev!=parent.st_dev&&![path isEqual:@"/"]){Note(scan,child,SCBilingual(@"跳过挂载点",@"Mount point skipped"));continue;}
            if(depth>=maxDepth){
                IncompleteNote(scan,child,SCBilingual(@"目录层级超过安全深度上限，未继续展开",@"Directory nesting exceeds the safe depth limit; not expanded further"));continue;
            }
            errno=0;
            int sub=openat(fd,entry->d_name,dirFlags);
            if(sub<0&&(errno==EMFILE||errno==ENFILE)){
                IncompleteNote(scan,child,SCBilingual(@"文件描述符已达系统上限，目录未展开",@"File descriptor limit reached; directory was not expanded"));continue;
            }
            if(sub<0||!Bound(fd,entry->d_name,sub)||!Local(sub,NULL)||
               (st.st_dev!=parent.st_dev&&!Internal(child))){
                if(sub>=0)close(sub);
                Note(scan,child,SCBilingual(@"无权限或目录身份无法确认",@"Permission denied or directory identity could not be verified"));continue;
            }
            Walk(scan,sub,child,depth+1);
        }else if(st.st_dev==parent.st_dev&&S_ISREG(st.st_mode)){
            if(scan.files.count>=SCScanMaxFiles){
                if(!scan.fileLimitHit){
                    scan.fileLimitHit=YES;
                    IncompleteNote(scan,child,SCBilingual(@"已观察文件数超过上限，结果不完整",@"Observed file count exceeded the safety limit; results are incomplete"));
                }
                break;
            }
            Observe(scan,child,st);
        }else Note(scan,child,SCBilingual(@"不支持跨卷或特殊文件",@"Cross-volume or special file not supported"));
    }
    struct stat now;
    if(lstat(path.fileSystemRepresentation,&now)!=0||now.st_dev!=parent.st_dev||now.st_ino!=parent.st_ino){
        [scan.files removeObjectsInRange:NSMakeRange(first,scan.files.count-first)];
        Note(scan,path,SCBilingual(@"目录身份变化，已丢弃本目录观察",@"Directory identity changed; observations from this directory were discarded"));
    }
    closedir(stream);
}

static NSArray *AnalyzeRoots(NSURL *folder,NSString *onlyName,BOOL recursive,NSString *page,SCCancellationToken *token,NSArray *protections,
                             NSUInteger largeMB,NSUInteger dupMB,SCIssueSink issue){
    NSDictionary *pageAliases=@{SCPageSpace:@"空间分析",SCPageLarge:@"大文件",SCPageDuplicates:@"重复文件",SCPageCleanup:@"系统清理",SCPageDeveloper:@"开发工具"};
    page=pageAliases[page]?:page;
    if(![@[@"空间分析",@"大文件",@"重复文件",@"系统清理",@"开发工具"] containsObject:page]||
       !largeMB||!dupMB||largeMB>102400||dupMB>102400||!ProtectionSnapshotMatches(protections)){
        issue(SCBilingual(@"[不完整] 无效的分析参数或保护设置。",@"[不完整] Invalid analysis parameters or protection settings."));return @[];
    }
    SCFileScan *scan=[SCFileScan new];
    scan.home=SCCurrentHome();
    if(!scan.home){issue(SCBilingual(@"[不完整] 无法确认当前账户。",@"[不完整] Cannot verify the current account."));return @[];}
    scan.temp=UserTemporaryDirectory();
    scan.cache=[scan.home stringByAppendingPathComponent:@"Library/Caches"];
    scan.logs=[scan.home stringByAppendingPathComponent:@"Library/Logs"];
    scan.onlyName=onlyName;scan.recursive=recursive;scan.manual=folder!=nil;scan.token=token;scan.page=page;scan.protections=protections;
    scan.issue=issue;scan.running=ObservedRunningBundleIDs();scan.processes=ExpandedProcessNames();
    scan.files=[NSMutableArray array];scan.notes=[NSMutableArray array];
    scan.visited=0;scan.maxDepth=ScanWalkDepthLimit();scan.fileLimitHit=NO;
    scan.developer=SCDeveloperRoots(scan.home);
    NSMutableArray *roots=[NSMutableArray array];
    if(folder)[roots addObject:folder.path];
    else if([page isEqual:@"开发工具"]){
        for(NSString *tool in [scan.developer.allKeys sortedArrayUsingSelector:@selector(compare:)])
            [roots addObject:scan.developer[tool]];
    }else {
        [roots addObjectsFromArray:@[scan.logs,scan.cache]];
        if(scan.temp)[roots addObject:scan.temp];
#ifndef SC_SCAN_TESTING
        [roots addObjectsFromArray:@[@"/Library/Caches",@"/Library/Logs",@"/private/tmp"]];
#endif
    }
    if(!folder){
        for(NSDictionary *rule in ExpandedRules()){
            if([page isEqual:@"开发工具"]&&![rule[@"developer"] boolValue])continue;
            NSString *root=[scan.home stringByAppendingPathComponent:[NSString pathWithComponents:rule[@"relative"]]];
            BOOL covered=NO;for(NSString *existing in roots)if(Prefix(existing,root)){covered=YES;break;}
            if(!covered)[roots addObject:root];
        }
    }
    for(NSString *path in roots){
        if(token.isCancelled)return @[];
        if(scan.fileLimitHit||scan.visited>SCScanMaxVisited)break;
        errno=0;
        int fd=OpenDirectory(path);
        if(fd<0&&(errno==EMFILE||errno==ENFILE)){
            IncompleteNote(scan,path,SCBilingual(@"文件描述符已达系统上限，目录未扫描",@"File descriptor limit reached; directory was not scanned"));continue;
        }
        if(fd<0||(!folder&&!Internal(path))){
            if(fd>=0)close(fd);
            Note(scan,path,SCBilingual(@"目录不存在、受保护、非本地卷或没有访问权限",@"Directory is missing, protected, on a non-local volume, or inaccessible"));continue;
        }
        Walk(scan,fd,path,0);
    }
    if(token.isCancelled)return @[];
    if(scan.notes.count>=5000)issue(SCBilingual(@"范围提示最多显示 5000 条。",@"At most 5,000 scope notices are shown."));
    NSArray *result=scan.files;
    if([page isEqual:@"重复文件"])result=Duplicates(result,protections,dupMB,token,issue);
    else{
        if([page isEqual:@"空间分析"])result=SpaceRows(result);
        else if([page isEqual:@"大文件"]){
            NSPredicate *big=[NSPredicate predicateWithBlock:^BOOL(NSDictionary *row,NSDictionary *bindings){
                (void)bindings;return [row[@"bytes"] unsignedLongLongValue]>=(uint64_t)largeMB*1024*1024;
            }];
            result=[result filteredArrayUsingPredicate:big];
        }
        result=[result sortedArrayUsingDescriptors:@[[NSSortDescriptor sortDescriptorWithKey:@"bytes" ascending:NO]]];
    }
    if(!ProtectionSnapshotMatches(protections)){
        issue(SCBilingual(@"[不完整] 保护已发生变化，已丢弃本次扫描。",@"[不完整] Protection changed; scan results were discarded."));return @[];
    }
    if(token.isCancelled)return @[];
    return scan.notes.count?[result arrayByAddingObjectsFromArray:scan.notes]:result;
}
