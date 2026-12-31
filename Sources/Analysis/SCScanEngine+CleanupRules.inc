static BOOL LogArchive(NSString *name) {
    NSString *n=name.lowercaseString;
    return [n hasSuffix:@".gz"]||[n hasSuffix:@".old"]||[n hasSuffix:@".crash"]||[n hasSuffix:@".ips"]||[n hasSuffix:@".diag"]||[n hasSuffix:@".log.1"];
}
static NSSet<NSString *> *ObservedRunningBundleIDs(void) {
#ifdef SC_SCAN_TESTING
    if(SCTestBase) return [NSSet set];
#endif
    __block NSMutableSet *ids=[NSMutableSet set];
    void (^snapshot)(void)=^{
        for(NSRunningApplication *app in NSWorkspace.sharedWorkspace.runningApplications)
            if(app.bundleIdentifier.length&&!app.terminated) [ids addObject:app.bundleIdentifier.lowercaseString];
    };
    if(NSThread.isMainThread) snapshot(); else dispatch_sync(dispatch_get_main_queue(),snapshot);
    return [ids copy];
}
NSArray<NSDictionary *> *SCReviewedRules(void) {
    static NSArray *rules; static dispatch_once_t once;
    dispatch_once(&once,^{
        rules=@[
          @{@"id":@"cache.helpd", @"root":@"Caches", @"dir":@"com.apple.helpd", @"bundle":@"com.apple.helpd", @"age":@7},
          @{@"id":@"cache.appstore", @"root":@"Caches", @"dir":@"com.apple.appstore", @"bundle":@"com.apple.AppStore", @"age":@7},
          @{@"id":@"cache.softwareupdate", @"root":@"Caches", @"dir":@"com.apple.SoftwareUpdate", @"bundle":@"com.apple.SoftwareUpdate", @"age":@7},
          @{@"id":@"cache.xcode", @"root":@"Caches", @"dir":@"com.apple.dt.Xcode", @"bundle":@"com.apple.dt.Xcode", @"age":@7},
          @{@"id":@"cache.fonts", @"root":@"Caches", @"dir":@"com.apple.FontRegistry", @"bundle":@"com.apple.FontRegistry", @"age":@7},
          @{@"id":@"logs.diagnostic", @"root":@"Logs", @"dir":@"DiagnosticReports", @"bundle":@"", @"age":@14},
          @{@"id":@"logs.xcode", @"root":@"Logs", @"dir":@"Xcode", @"bundle":@"com.apple.dt.Xcode", @"age":@14}
        ];
    }); return rules;
}

// Expanded registry: exact current-account cache roots and recognized leaf
// layouts. No external paths, process arguments, file contents or delete calls.
// Even if a cache is rebuildable, removing it may require network/rebuild work.
static NSArray<NSDictionary *> *ExpandedRules(void) {
    static NSArray *rules;static dispatch_once_t once;
    dispatch_once(&once,^{
        NSMutableArray *r=[NSMutableArray array];
        void (^add)(NSString *,NSString *,NSString *,NSString *,NSArray *,BOOL)=
        ^(NSString *key,NSString *relative,NSString *shape,NSString *bundle,NSArray *processes,BOOL developer){
            [r addObject:@{@"id":[@"cache.expanded." stringByAppendingString:key],
                @"relative":[relative componentsSeparatedByString:@"/"],@"shape":shape,
                @"bundle":bundle,@"processes":processes,@"developer":@(developer),@"age":@30}];
        };
        add(@"npm",@".npm/_cacache/content-v2/sha512",@"npm",@"",@[@"node",@"npm",@"npx",@"yarn",@"pnpm",@"bun"],YES);
        add(@"pip", @"Library/Caches/pip/wheels",@"pip",@"",@[@"python",@"pip",@"uv",@"conda",@"pypy"],YES);
        add(@"yarn",@".yarn/berry/cache",@"zip",@"",@[@"node",@"npm",@"npx",@"yarn",@"pnpm",@"bun"],YES);
        add(@"gradle",@".gradle/caches/modules-2/files-2.1",@"gradle",@"",@[@"java",@"gradle",@"kotlin",@"studio",@"idea"],YES);
        add(@"go", @"Library/Caches/go-build",@"go",@"",@[@"go",@"compile",@"link",@"cgo",@"gopls"],YES);
        for(NSString *profile in @[@"Default",@"Profile 1",@"Profile 2",@"Profile 3",@"Profile 4",@"Profile 5"]){
            NSString *suffix=[profile stringByReplacingOccurrencesOfString:@" " withString:@"_"];
            for(NSString *scope in @[@"Cache/Cache_Data",@"Code Cache/js",@"Code Cache/wasm"]){
                NSString *kind=[scope stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
                kind=[kind stringByReplacingOccurrencesOfString:@" " withString:@"_"];
                add([NSString stringWithFormat:@"chrome.%@.%@",suffix,kind],
                    [NSString stringWithFormat:@"Library/Caches/Google/Chrome/%@/%@",profile,scope],
                    @"simple",@"com.google.Chrome",@[@"chrome",@"google chrome",@"chromium",@"crashpad"],NO);
                add([NSString stringWithFormat:@"edge.%@.%@",suffix,kind],
                    [NSString stringWithFormat:@"Library/Caches/Microsoft Edge/%@/%@",profile,scope],
                    @"simple",@"com.microsoft.edgemac",@[@"microsoft edge",@"msedge",@"edge",@"crashpad"],NO);
            }
        }
        // Electron's simple cache files only; do not enumerate extensions,
        // application workspace data, histories, storage or session databases.
        for(NSString *scope in @[@"Cache/Cache_Data",@"Code Cache/js",@"Code Cache/wasm"]){
            NSString *kind=[scope stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
            kind=[kind stringByReplacingOccurrencesOfString:@" " withString:@"_"];
            add([@"vscode." stringByAppendingString:kind],
                [@"Library/Application Support/Code/" stringByAppendingString:scope],
                @"simple",@"com.microsoft.VSCode",@[@"code",@"visual studio",@"electron",@"node",@"crashpad"],YES);
        }
        rules=[r copy];
    });return rules;
}
static NSDictionary *ExpandedRuleForRow(NSDictionary *row) {
    for(NSDictionary *r in ExpandedRules())if([r[@"id"] isEqual:row[@"rule"]])return r;
    return nil;
}
static BOOL CacheHex(NSString *s,NSUInteger n){
    if(s.length!=n)return NO;
    for(NSUInteger k=0;k<n;k++){
        unichar c=[s characterAtIndex:k];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))return NO;
    }return YES;
}
static BOOL CachePart(NSString *s){
    if(!s.length||s.length>255||[s hasPrefix:@"."]||[s hasSuffix:@"."])return NO;
    for(NSUInteger k=0;k<s.length;k++){
        unichar c=[s characterAtIndex:k];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='z')||(c>='A'&&c<='Z')||
            c=='.'||c=='_'||c=='-'||c=='+'||c=='@'))return NO;
    }return YES;
}
// Prefix test used before opening any descendant directory. Tail paths must
// have exactly the recognized depth and filename shape to become candidates.
static BOOL CacheTail(NSDictionary *rule,NSArray<NSString *> *tail,BOOL leaf){
    NSString *shape=rule[@"shape"];NSUInteger count=tail.count;
    NSUInteger depth=[shape isEqual:@"npm"]?2:[shape isEqual:@"pip"]?4:
        [shape isEqual:@"gradle"]?4:[shape isEqual:@"go"]?1:0;
    if(count>(leaf?depth+1:depth)||(leaf&&count!=depth+1))return NO;
    for(NSUInteger k=0;k<count;k++){
        NSString *s=tail[k];if(!CachePart(s))return NO;
        if(k<depth){
            if([shape isEqual:@"npm"]||[shape isEqual:@"go"]){if(!CacheHex(s,2))return NO;}
            if([shape isEqual:@"pip"]&& !CacheHex(s,k<3?2:56))return NO;
            if([shape isEqual:@"gradle"]&&k==3&&!CacheHex(s,40))return NO;
            // Do not traverse any dot-prefixed, private, unrecognized filename.
            continue;
        }
        if([shape isEqual:@"npm"])return CacheHex(s,124);
        if([shape isEqual:@"pip"])return [s hasSuffix:@".whl"];
        if([shape isEqual:@"zip"])return [s hasSuffix:@".zip"];
        if([shape isEqual:@"gradle"])return [@[@"jar",@"aar",@"pom",@"module",@"zip"] containsObject:s.pathExtension.lowercaseString];
        if([shape isEqual:@"go"])return s.length==66&&CacheHex([s substringToIndex:64],64)&&
            ([s hasSuffix:@"-a"]||[s hasSuffix:@"-d"]);
        if([shape isEqual:@"simple"])return s.length==18&&CacheHex([s substringToIndex:16],16)&&
            ([s hasSuffix:@"_0"]||[s hasSuffix:@"_1"]||[s hasSuffix:@"_s"]);
        return NO;
    }return !leaf;
}
#ifdef SC_SCAN_TESTING
// Default synthetic coverage has a known empty process view. Tests can inject
// an active process or unknown evidence; production has no override seam.
static BOOL SCTestExpandedProcessUnknown=NO;
static NSSet<NSString *> *SCTestExpandedProcesses;
#endif
// Use bounded process-name/UID metadata, not command-lines or process
// contents. This catches CLIs and helpers that NSWorkspace cannot observe.
static NSSet<NSString *> *ExpandedProcessNames(void){
#ifdef SC_SCAN_TESTING
    if(SCTestBase)return SCTestExpandedProcessUnknown?nil:SCTestExpandedProcesses?:[NSSet set];
#endif
    int mib[]={CTL_KERN,KERN_PROC,KERN_PROC_ALL,0};size_t cap=0;
    if(sysctl(mib,4,NULL,&cap,NULL,0)!=0||!cap||cap>32*1024*1024)return nil;
    // Process count may grow between the sizing and read calls.
    if(cap>32*1024*1024-65536)return nil;cap+=65536;
    struct kinfo_proc *list=malloc(cap);if(!list)return nil;
    size_t size=cap;NSMutableSet *names=[NSMutableSet set];
    if(sysctl(mib,4,list,&size,NULL,0)!=0||size>cap||size%sizeof(*list)||!size){free(list);return nil;}
    for(size_t k=0;k<size/sizeof(*list);k++){
        struct kinfo_proc *p=&list[k];
        if(p->kp_eproc.e_pcred.p_ruid!=getuid()&&p->kp_eproc.e_ucred.cr_uid!=getuid())continue;
        size_t n=strnlen(p->kp_proc.p_comm,sizeof p->kp_proc.p_comm);
        NSString *name=n?[[NSString alloc]initWithBytes:p->kp_proc.p_comm length:n encoding:NSUTF8StringEncoding]:nil;
        if(!name.length){free(list);return nil;}
        [names addObject:name.lowercaseString];
    }
    free(list);return [names copy];
}
static BOOL ExpandedInactive(NSDictionary *rule,NSSet *running,NSSet *processes){
    if(!running||!processes||([rule[@"bundle"] length]&&[running containsObject:[rule[@"bundle"] lowercaseString]]))return NO;
    for(NSString *name in processes)for(NSString *prefix in rule[@"processes"]){
        // Darwin can truncate p_comm. Treat short matching prefixes,
        // helper names and ambiguous matches conservatively.
        if([name isEqual:prefix]||[name hasPrefix:prefix]||
            (prefix.length>=4&&[name containsString:prefix])||([name length]>=4&&[prefix hasPrefix:name]))return NO;
    }
    return YES;
}
