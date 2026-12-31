static NSString *SCIBytes(uint64_t bytes) {
    return SCFormatBytes(@(bytes));
}
static BOOL SCIMultiply(uint64_t a,uint64_t b,uint64_t *out){if(b&&a>UINT64_MAX/b)return NO;*out=a*b;return YES;}
// Only enabled flags are examined; proxy addresses, PAC URLs and exceptions
// are deliberately never copied into a row or diagnostic.
static NSString *SCIProxySummary(NSDictionary *proxies) {
    if(![proxies isKindOfClass:NSDictionary.class])return nil;
    NSArray *keys=@[(__bridge NSString *)kSCPropNetProxiesHTTPEnable,
                    (__bridge NSString *)kSCPropNetProxiesHTTPSEnable,
                    (__bridge NSString *)kSCPropNetProxiesSOCKSEnable,
                    (__bridge NSString *)kSCPropNetProxiesFTPEnable,
                    (__bridge NSString *)kSCPropNetProxiesProxyAutoConfigEnable,
                    (__bridge NSString *)kSCPropNetProxiesProxyAutoDiscoveryEnable];
    NSArray *names=@[@"HTTP",@"HTTPS",@"SOCKS",@"FTP",@"PAC",@"WPAD"];
    NSMutableArray *enabled=[NSMutableArray array];
    for(NSUInteger i=0;i<keys.count;i++){
        id value=proxies[keys[i]];
        if(value&&![value isKindOfClass:NSNumber.class])return nil;
        if(value&&[value boolValue])[enabled addObject:names[i]];
    }
    if(!enabled.count)return SCBilingual(@"未观察到系统代理启用标志。实际网络路径可能受应用或 VPN 设置影响。",@"No system proxy enable flags observed. Applications or VPNs may use a different network path.");
    return [NSString stringWithFormat:SCBilingual(@"已启用类型：%@。不展示地址、端口、自动配置地址或例外列表。",@"Enabled types: %@. Addresses, ports, automatic configuration URLs and exceptions are hidden."),[enabled componentsJoinedByString:@", "]];
}
// Count direct regular plist entries only; no names or plist contents leave
// this routine. A failed or capped enumeration is never presented as complete.
static BOOL SCICountAgentPlists(int fd,SCCancellationToken *token,NSUInteger *count) {
    DIR *stream=SCIStream(fd,@"LaunchAgents",nil);if(!stream)return NO;
    NSUInteger seen=0,total=0;BOOL complete=YES;int err=0;
    while(!token.isCancelled&&seen<SCIMaxEntries){
        errno=0;struct dirent *entry=readdir(stream);
        if(!entry){err=errno;break;}
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        seen++;NSString *name=SCIName(entry);
        if(!name){complete=NO;continue;}
        if(![name.pathExtension.lowercaseString isEqual:@"plist"])continue;
        struct stat st;
        if(fstatat(fd,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)!=0){complete=NO;continue;}
        if(S_ISREG(st.st_mode)&&st.st_nlink==1)total++;
        else complete=NO;
    }
    int closeResult=closedir(stream);
    if(err||seen>=SCIMaxEntries||token.isCancelled||closeResult!=0)complete=NO;
    *count=total;return complete;
}
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
static NSNumber *SCILoginItemCount(void) {
    LSSharedFileListRef list=LSSharedFileListCreate(kCFAllocatorDefault,kLSSharedFileListSessionLoginItems,NULL);
    if(!list)return nil;
    CFArrayRef snapshot=LSSharedFileListCopySnapshot(list,NULL);CFRelease(list);
    if(!snapshot)return nil;
    NSNumber *count=@(CFArrayGetCount(snapshot));CFRelease(snapshot);return count;
}
#pragma clang diagnostic pop
static void SCISystemSummaries(NSMutableArray *rows,NSString *home,NSArray *protect,SCCancellationToken *token) {
    NSDictionary *proxies=CFBridgingRelease(SCDynamicStoreCopyProxies(NULL));
    NSString *summary=SCIProxySummary(proxies);
    [rows addObject:SCIRow(SCBilingual(@"系统代理概览",@"System proxy overview"),@"",@"系统检查",
        summary?:SCBilingual(@"代理状态不可用或无法解释。",@"Proxy state is unavailable or unrecognized."),summary?@"已观察":@"未知",@"未知")];
    if(token.isCancelled)return;
    NSNumber *login=SCILoginItemCount();
    NSString *root=[home stringByAppendingPathComponent:@"Library/LaunchAgents"];
    int fd=SCIOpenRoot(root,protect,nil,YES);NSUInteger count=0;BOOL complete=NO;
    if(fd>=0){complete=SCICountAgentPlists(fd,token,&count)&&SCIRootStable(fd,root,protect,nil);if(close(fd)!=0)complete=NO;}
    NSString *loginText=login?[NSString stringWithFormat:SCBilingual(@"旧版登录项快照：%@ 项",@"Legacy login item snapshot: %@"),login]:SCBilingual(@"旧版登录项快照不可用",@"Legacy login item snapshot unavailable");
    NSString *agentText=complete?[NSString stringWithFormat:SCBilingual(@"当前用户 LaunchAgent plist：%lu 项",@"Current-user LaunchAgent plists: %lu"),(unsigned long)count]:SCBilingual(@"当前用户 LaunchAgent 数量不可确认",@"Current-user LaunchAgent count unavailable");
    NSString *detail=[NSString stringWithFormat:SCBilingual(@"%@；%@。仅为配置数量，不代表当前加载、运行或启用状态；不展示名称或路径。",@"%@; %@. These are configuration counts, not loaded, running or enabled state; names and paths are hidden."),loginText,agentText];
    [rows addObject:SCIRow(SCBilingual(@"用户驻留项概览",@"User background items overview"),@"",@"系统检查",detail,(login&&complete)?@"已观察":@"未知",@"未知")];
}
static NSString *SCIBatterySummary(NSDictionary *battery){
    NSNumber *cycles=[battery[@"CycleCount"] isKindOfClass:NSNumber.class]?battery[@"CycleCount"]:nil;
    NSNumber *maximum=[battery[@"AppleRawMaxCapacity"] isKindOfClass:NSNumber.class]?battery[@"AppleRawMaxCapacity"]:nil;
    NSNumber *design=[battery[@"DesignCapacity"] isKindOfClass:NSNumber.class]?battery[@"DesignCapacity"]:nil;
    NSString *cycleText=cycles?[NSString stringWithFormat:SCBilingual(@"循环次数：%@",@"Cycle count: %@"),cycles]:SCBilingual(@"循环次数未知",@"Cycle count unknown");
    NSString *health=SCBilingual(@"容量健康度未知",@"Capacity health unknown");
    if(maximum.doubleValue>0 && design.doubleValue>0 && maximum.doubleValue/design.doubleValue<=1.5)
        health=[NSString stringWithFormat:SCBilingual(@"最大容量约为设计容量的 %.0f%%（估算，并非系统健康诊断）",@"Maximum capacity is approximately %.0f%% of design capacity (estimate, not a system health diagnosis)"),100.0*maximum.doubleValue/design.doubleValue];
    return [NSString stringWithFormat:@"%@；%@",cycleText,health];
}
static NSString *SCIMemoryPressureEvent(void){
    dispatch_source_t source=dispatch_source_create(DISPATCH_SOURCE_TYPE_MEMORYPRESSURE,0,DISPATCH_MEMORYPRESSURE_NORMAL|DISPATCH_MEMORYPRESSURE_WARN|DISPATCH_MEMORYPRESSURE_CRITICAL,dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT,0));
    if(!source)return nil;
    dispatch_semaphore_t ready=dispatch_semaphore_create(0);__block unsigned long flags=0;
    dispatch_source_set_event_handler(source,^{flags=dispatch_source_get_data(source);dispatch_semaphore_signal(ready);});
    dispatch_resume(source);
    BOOL received=dispatch_semaphore_wait(ready,dispatch_time(DISPATCH_TIME_NOW,200*NSEC_PER_MSEC))==0;
    dispatch_source_cancel(source);
    if(!received)return nil;
    if(flags&DISPATCH_MEMORYPRESSURE_CRITICAL)return SCBilingual(@"观察到严重内存压力事件",@"Critical memory pressure event observed");
    if(flags&DISPATCH_MEMORYPRESSURE_WARN)return SCBilingual(@"观察到内存压力警告事件",@"Memory pressure warning event observed");
    if(flags&DISPATCH_MEMORYPRESSURE_NORMAL)return SCBilingual(@"观察到正常内存压力事件",@"Normal memory pressure event observed");
    return nil;
}
static void SCIHardwareSummaries(NSMutableArray *rows){
    io_service_t service=IOServiceGetMatchingService(kIOMasterPortDefault,IOServiceMatching("AppleSmartBattery"));
    CFMutableDictionaryRef properties=NULL;
    if(service){IORegistryEntryCreateCFProperties(service,&properties,kCFAllocatorDefault,0);IOObjectRelease(service);}
    NSDictionary *battery=CFBridgingRelease(properties);
    [rows addObject:SCIRow(SCBilingual(@"电池",@"Battery"),@"",@"系统检查",battery?SCIBatterySummary(battery):SCBilingual(@"电池信息不可用或此设备没有内建电池。",@"Battery information is unavailable or this device has no internal battery."),battery?@"已观察":@"未知",@"未知")];
    struct xsw_usage swap={0};size_t size=sizeof(swap);
    BOOL haveSwap=sysctlbyname("vm.swapusage",&swap,&size,NULL,0)==0 && size==sizeof(swap);
    vm_statistics64_data_t vm={0};mach_msg_type_number_t count=HOST_VM_INFO64_COUNT;mach_port_t host=mach_host_self();
    BOOL haveVM=host_statistics64(host,HOST_VM_INFO64,(host_info64_t)&vm,&count)==KERN_SUCCESS;mach_port_deallocate(mach_task_self(),host);
    NSString *swapText=haveSwap?[NSString stringWithFormat:SCBilingual(@"交换空间已用 %@ / 总计 %@",@"Swap used %@ / total %@"),SCIBytes(swap.xsu_used),SCIBytes(swap.xsu_total)]:SCBilingual(@"交换空间未知",@"Swap usage unavailable");
    NSString *pressure=SCIMemoryPressureEvent()?:SCBilingual(@"未收到内存压力事件，当前等级未知",@"No memory pressure event received; current level unknown");
    NSString *memoryText=haveVM?[NSString stringWithFormat:SCBilingual(@"压缩页面：%u；%@",@"Compressed pages: %u; %@"),vm.compressor_page_count,pressure]:pressure;
    [rows addObject:SCIRow(SCBilingual(@"内存与交换空间",@"Memory and swap"),@"",@"系统检查",[NSString stringWithFormat:@"%@；%@",swapText,memoryText],(haveSwap||haveVM)?@"已观察":@"未知",@"未知")];
    SecCodeRef code=NULL;OSStatus status=SecCodeCopySelf(kSecCSDefaultFlags,&code);
    if(status==errSecSuccess && code){status=SecCodeCheckValidity(code,kSecCSDefaultFlags,NULL);CFRelease(code);}else if(status==errSecSuccess)status=errSecInternalComponent;
    NSString *signature=status==errSecSuccess?SCBilingual(@"当前应用的代码签名通过系统验证。",@"This application's code signature passed system validation."):SCBilingual(@"当前应用签名未通过验证或不可用。",@"This application's signature could not be validated.");
    [rows addObject:SCIRow(SCBilingual(@"当前应用签名",@"Current application signature"),@"",@"系统检查",[signature stringByAppendingString:SCBilingual(@" 此检查不代表 Gatekeeper、SIP 或其他应用的状态。",@" This does not establish the status of Gatekeeper, SIP, or other applications.")],status==errSecSuccess?@"已观察":@"未知",@"未知")];
}
// Security observations are deliberately separate from mutation or cleanup.
static NSDictionary *SCISecurityRow(NSString *name,NSString *detail,NSString *status) {
    return SCIRow(name,@"",SCCategorySystem,detail,status,SCL(@"inspection.parity.readonly_signal"));
}
static NSNumber *SCIProxyFlag(id v){
    if(![v isKindOfClass:NSNumber.class])return nil;
    if([v isEqual:@0])return @NO;
    if([v isEqual:@1])return @YES;
    return nil;
}
static NSArray *SCIProxyRows(NSDictionary *proxy) {
    NSMutableArray *rows=[NSMutableArray array];
    NSDictionary *keys=@{@"HTTPEnable":@"HTTP",@"HTTPSEnable":@"HTTPS",
        @"SOCKSEnable":@"SOCKS",@"FTPEnable":@"FTP",
        @"ProxyAutoConfigEnable":@"PAC",@"ProxyAutoDiscoveryEnable":@"WPAD"};
    for(NSString *key in [keys.allKeys sortedArrayUsingSelector:@selector(compare:)]){
        NSNumber *flag=SCIProxyFlag(proxy[key]);
        if(!flag)continue;
        [rows addObject:SCISecurityRow([NSString stringWithFormat:SCL(@"inspection.parity.proxy_format"),keys[key]],
            flag.boolValue?SCL(@"inspection.parity.enabled"):SCL(@"inspection.parity.disabled"),SCL(@"inspection.observed"))];
    }
    [rows addObject:SCISecurityRow(SCL(@"inspection.parity.proxy"),SCL(@"inspection.parity.proxy_scope"),
        rows.count?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
    return rows;
}
static NSString *SCISafeAccountName(id value){
    if(![value isKindOfClass:NSString.class]||![value length]||[value length]>64)return nil;
    NSCharacterSet *safe=[NSCharacterSet characterSetWithCharactersInString:@"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._"];
    return [value rangeOfCharacterFromSet:safe.invertedSet].location==NSNotFound?value:nil;
}
static NSArray *SCIAdminRows(NSArray *members,NSArray *nested){
    NSMutableArray *rows=[NSMutableArray array];
    NSUInteger count=0,hidden=0;
    for(id raw in members){
        if(count++>=256){hidden++;continue;}
        NSString *name=SCISafeAccountName(raw);
        if(name)[rows addObject:SCISecurityRow(SCL(@"inspection.parity.local_admin"),name,SCL(@"inspection.observed"))];
        else hidden++;
    }
    NSString *nestedCount=nested?[NSString stringWithFormat:@"%lu",(unsigned long)nested.count]:SCL(@"inspection.unknown");
    NSString *detail=members?[NSString stringWithFormat:SCL(@"inspection.parity.admin_scope"),(unsigned long)members.count,(unsigned long)hidden,nestedCount]:SCL(@"inspection.parity.admin_unknown");
    [rows addObject:SCISecurityRow(SCL(@"inspection.parity.admin_group"),detail,members?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
    return rows;
}
typedef NS_ENUM(NSUInteger,SCIPathState){SCIPathUnknown,SCIPathPresent,SCIPathMissing};
typedef SCIPathState (^SCIPathProbe)(NSString *);
static NSDictionary *SCIPathCounts(NSString *path,SCIPathProbe probe){
    NSUInteger duplicate=0,relative=0,missing=0,present=0,unknown=0,total=0;
    NSMutableSet *seen=[NSMutableSet set];
    if(path.length<=65536&&path!=nil){
        for(NSString *entry in [path componentsSeparatedByString:@":"]){
            if(++total>512){unknown++;break;}
            if([seen containsObject:entry]){duplicate++;continue;}
            [seen addObject:entry];
            if(![entry hasPrefix:@"/"]){relative++;continue;}
            SCIPathState state=probe?probe(entry):SCIPathUnknown;
            if(state==SCIPathPresent)present++;
            else if(state==SCIPathMissing)missing++;
            else unknown++;
        }
    }else unknown++;
    return @{@"duplicate":@(duplicate),@"relative":@(relative),@"missing":@(missing),@"present":@(present),@"unknown":@(unknown)};
}
static SCIPathState SCIFixedPathProbe(NSString *path){
    // Probe only common fixed PATH locations, not arbitrary user-controlled
    // paths. Each segment is nofollow and must remain on a local mount.
    if(![@[@"/usr/bin",@"/bin",@"/usr/sbin",@"/sbin",@"/usr/local/bin",@"/usr/local/sbin",@"/opt/homebrew/bin",@"/opt/homebrew/sbin"] containsObject:path])return SCIPathUnknown;
    int fd=open("/",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return SCIPathUnknown;
    SCIPathState result=SCIPathPresent;
    for(NSString *component in [path.pathComponents subarrayWithRange:NSMakeRange(1,path.pathComponents.count-1)]){
        struct statfs fs;struct stat st;
        if(fstatfs(fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL)){result=SCIPathUnknown;break;}
        if(fstatat(fd,component.fileSystemRepresentation,&st,AT_SYMLINK_NOFOLLOW)!=0){
            result=errno==ENOENT?SCIPathMissing:SCIPathUnknown;break;
        }
        if(!S_ISDIR(st.st_mode)){result=SCIPathUnknown;break;}
        int next=openat(fd,component.fileSystemRepresentation,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if(next<0){result=SCIPathUnknown;break;}
        struct stat after;
        if(fstat(next,&after)!=0||!SCISameIdentity(&st,&after)||fstatfs(next,&fs)!=0||!(fs.f_flags&MNT_LOCAL)){
            close(next);result=SCIPathUnknown;break;
        }
        close(fd);fd=next;
    }
    close(fd);return result;
}
static void SCIAppendSecurity(NSMutableArray *rows,SCCancellationToken *token){
    if(token.isCancelled)return;
    NSDictionary *pathCounts=SCIPathCounts(NSProcessInfo.processInfo.environment[@"PATH"],^SCIPathState(NSString *path){return token.isCancelled?SCIPathUnknown:SCIFixedPathProbe(path);});
    [rows addObject:SCISecurityRow(SCL(@"inspection.parity.path"),[NSString stringWithFormat:SCL(@"inspection.parity.path_counts"),
        [pathCounts[@"duplicate"] unsignedIntegerValue],[pathCounts[@"relative"] unsignedIntegerValue],
        [pathCounts[@"missing"] unsignedIntegerValue],[pathCounts[@"present"] unsignedIntegerValue],
        [pathCounts[@"unknown"] unsignedIntegerValue]],SCL(@"inspection.observed"))];
    if(token.isCancelled)return;
    CFDictionaryRef rawProxy=SCDynamicStoreCopyProxies(NULL);
    NSDictionary *proxy=rawProxy?CFBridgingRelease(rawProxy):nil;
    [rows addObjectsFromArray:SCIProxyRows(proxy)];

    // Query only the local directory node and two specific membership fields;
    // no user account attributes, credentials, directory server queries, or
    // inference that names are active accounts or effective authorization.
    if(token.isCancelled)return;
    ODNode *node=[ODNode nodeWithSession:[ODSession defaultSession] type:kODNodeTypeLocalNodes error:NULL];
    ODRecord *group=[node recordWithRecordType:kODRecordTypeGroups name:@"admin"
                     attributes:@[kODAttributeTypeGroupMembership,kODAttributeTypeNestedGroups] error:NULL];
    NSArray *members=[group valuesForAttribute:kODAttributeTypeGroupMembership error:NULL];
    NSArray *nested=[group valuesForAttribute:kODAttributeTypeNestedGroups error:NULL];
    [rows addObjectsFromArray:SCIAdminRows(members,nested)];

    // Read only a small allowlist of managed preference names. Never read or
    // expose arbitrary browser preferences or policy values (URLs, accounts,
    // credentials, browsing history, extension configuration, etc.).
    NSDictionary *domains=@{@"com.google.Chrome":@"Chrome",@"com.microsoft.edgemac":@"Edge",
        @"org.mozilla.firefox":@"Firefox",@"com.apple.Safari":@"Safari"};
    NSArray *chromium=@[@"ExtensionInstallBlocklist",@"ExtensionInstallBlacklist",
        @"ExtensionInstallForcelist",@"ProxyMode",@"URLBlocklist",@"URLBlacklist",
        @"BrowserSignin",@"DeveloperToolsAvailability",@"IncognitoModeAvailability"];
    for(NSString *domain in [domains.allKeys sortedArrayUsingSelector:@selector(compare:)]){
        if(token.isCancelled)return;
        NSArray *keys=[domain isEqual:@"com.apple.Safari"]?@[@"AutoFillPasswords",@"AutoOpenSafeDownloads",@"WebKitJavaScriptEnabled"]:
            ([domain isEqual:@"org.mozilla.firefox"]?@[@"EnterprisePoliciesEnabled",@"DisablePrivateBrowsing",@"BlockAboutConfig",@"ExtensionSettings",@"Proxy"]:chromium);
        NSUInteger detected=0;
        for(NSString *key in keys){
            if(CFPreferencesAppValueIsForced((__bridge CFStringRef)key,(__bridge CFStringRef)domain)){
                detected++;
                [rows addObject:SCISecurityRow([NSString stringWithFormat:@"%@ — %@",domains[domain],key],
                    SCL(@"inspection.parity.forced_preference"),SCL(@"inspection.observed"))];
            }
        }
        [rows addObject:SCISecurityRow([NSString stringWithFormat:SCL(@"inspection.parity.browser_format"),domains[domain]],
            SCL(@"inspection.parity.browser_scope"),detected?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
    }

    // Count trust setting entries only. A user/admin entry is not inherently
    // malicious or necessarily trusted. Do not export cert names or contents.
    for(NSUInteger i=0;i<2;i++){
        if(token.isCancelled)return;
        CFArrayRef certs=NULL;
        OSStatus status=SecTrustSettingsCopyCertificates(i?kSecTrustSettingsDomainAdmin:kSecTrustSettingsDomainUser,&certs);
        NSString *name=SCL(i?@"inspection.parity.trust_admin":@"inspection.parity.trust_user");
        BOOL known=(status==errSecSuccess&&certs)||status==errSecNoTrustSettings;
        long count=(status==errSecSuccess&&certs)?(long)CFArrayGetCount(certs):0;
        NSString *detail=known?[NSString stringWithFormat:SCL(@"inspection.parity.trust_count"),count]:SCL(@"inspection.parity.trust_unknown");
        [rows addObject:SCISecurityRow(name,detail,known?SCL(@"inspection.observed"):SCL(@"inspection.unknown"))];
        if(certs)CFRelease(certs);
    }
}
static NSArray<NSDictionary *> *SCISystem(NSString *home,NSArray<NSString *> *protect,SCCancellationToken *token,SCIIssue issue) {
    NSMutableArray<NSDictionary *> *rows=[NSMutableArray array];
    SCISystemSummaries(rows,home,protect,token);
    SCIHardwareSummaries(rows);
    NSProcessInfo *p=NSProcessInfo.processInfo;
    [rows addObject:SCIRow(SCL(@"inspection.system.version"),@"",SCCategorySystem,[NSString stringWithFormat:SCL(@"version.system"),(long)p.operatingSystemVersion.majorVersion,(long)p.operatingSystemVersion.minorVersion,(long)p.operatingSystemVersion.patchVersion],SCL(@"inspection.observed"),SCL(@"inspection.low"))];
    [rows addObject:SCIRow(SCL(@"inspection.runtime.environment"),@"",SCCategorySystem,[NSString stringWithFormat:SCL(@"inspection.logical.cpus.lu.active.cpus.lu.physical"),(unsigned long)p.processorCount,(unsigned long)p.activeProcessorCount,SCIBytes(p.physicalMemory)],SCL(@"inspection.observed"),SCL(@"inspection.low"))];
    int fd=SCIOpenRoot(home,protect,issue,NO);
    if(fd>=0){
        struct statfs fs;uint64_t total=0,available=0;
        if(SCIAllowedVolume(fd,&fs)&&SCIMultiply((uint64_t)fs.f_blocks,(uint64_t)fs.f_bsize,&total)&&SCIMultiply((uint64_t)fs.f_bavail,(uint64_t)fs.f_bsize,&available)&&SCIRootStable(fd,home,protect,issue)){
            [rows addObject:SCIRow(SCL(@"inspection.current.user.s.data.volume"),@"",SCCategoryDisk,[NSString stringWithFormat:SCL(@"inspection.total.capacity.currently.available.volume.capacity.differs"),SCIBytes(total),SCIBytes(available)],SCL(@"inspection.observed"),SCL(@"inspection.low"))];
        }else [rows addObject:SCIRow(SCL(@"inspection.current.user.s.data.volume"),@"",SCCategoryDisk,SCL(@"inspection.capacity.or.volume.identity.could.not.be"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
        close(fd);
    }else [rows addObject:SCIRow(SCL(@"inspection.current.user.s.data.volume"),@"",SCCategoryDisk,SCL(@"inspection.could.not.verify.the.home.directory.the"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
    [rows addObject:SCIRow(SCL(@"inspection.file.permissions"),@"",SCCategorySystem,SCL(@"inspection.access.is.limited.to.the.current.unprivileged"),SCL(@"inspection.limited.permissions.read.only"),SCL(@"inspection.unknown"))];
    [rows addObject:SCIRow(@"TCC",@"",SCCategorySystem,SCL(@"inspection.actions.tcc_unknown"),SCL(@"inspection.unknown"),SCL(@"inspection.unknown"))];
    SCIAppendSecurity(rows,token);
    return token.isCancelled?@[]:[rows copy];
}
