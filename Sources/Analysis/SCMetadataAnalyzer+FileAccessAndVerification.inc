static BOOL SCSafeComponent(NSString *s) {
    return [s isKindOfClass:NSString.class] && s.length>0 && s.length<=SCMetaPathLimit &&
        ![s isEqual:@"."] && ![s isEqual:@".."] && ![s containsString:@"/"] &&
        [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}

// Preserve the user's selected spelling. Never standardize a pathname using
// symlink resolution, realpath, Finder alias resolution, or NSFileManager walk.
static NSArray<NSString *> *SCPathParts(NSString *path) {
    if (![path isKindOfClass:NSString.class] || ![path hasPrefix:@"/"] ||
        path.length>SCMetaPathLimit || [path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)
        return nil;
    if ([path isEqual:@"/"]) return @[];
    NSArray *parts=[path componentsSeparatedByString:@"/"];
    NSMutableArray *safe=[NSMutableArray array];
    for (NSUInteger i=1;i<parts.count;i++) {
        NSString *part=parts[i];
        if (!part.length && i+1==parts.count) continue;
        if (!SCSafeComponent(part) || safe.count>=SCMetaRootDepthLimit) return nil;
        [safe addObject:[part copy]];
    }
    return [safe copy];
}
static NSString *SCJoin(NSString *root,NSArray<NSString *> *parts) {
    if(!parts.count)return root;
    if ([root isEqual:@"/"]) return [root stringByAppendingString:[parts componentsJoinedByString:@"/"]];
    return [NSString stringWithFormat:@"%@/%@",root,[parts componentsJoinedByString:@"/"]];
}
static NSData *SCFileKey(dev_t dev,ino_t ino) {
    uint64_t pair[2]={(uint64_t)(uint32_t)dev,(uint64_t)ino};
    return [NSData dataWithBytes:pair length:sizeof pair];
}

static BOOL SCStatObjectSame(struct stat a,struct stat b) {
    return a.st_dev==b.st_dev && a.st_ino==b.st_ino &&
        (a.st_mode&S_IFMT)==(b.st_mode&S_IFMT);
}
static BOOL SCVolume(int fd,fsid_t *out) {
    struct statfs v;
    if(fstatfs(fd,&v)!=0)return NO;
    if(!(v.f_flags&MNT_LOCAL)){errno=EXDEV;return NO;}
    if(out)*out=v.f_fsid;
    return YES;
}
static BOOL SCFSIDEqual(fsid_t a,fsid_t b) {return !memcmp(&a,&b,sizeof(a));}

// All open descriptors are pinned, but binding is rechecked component by
// component before and after observed metadata. This detects moved/replaced
// ancestors; POSIX stat is not an atomic immutable snapshot against races.
static BOOL SCChainStable(NSArray<SCMetaFrame *> *chain) {
    for(NSUInteger n=0;n<chain.count;n++) {
        SCMetaFrame *f=chain[n];struct stat live;
        if(fstat(f.fd,&live)!=0 || !SCStatObjectSame(live,f.identity) || !S_ISDIR(live.st_mode))return NO;
        struct stat named;
        int r=n?fstatat(chain[n-1].fd,f.leaf.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW):
            fstatat(AT_FDCWD,"/",&named,AT_SYMLINK_NOFOLLOW);
        if(r!=0 || !SCStatObjectSame(named,live) || !S_ISDIR(named.st_mode))return NO;
    }
    return YES;
}

static NSMutableArray<SCMetaFrame *> *SCOpenRoot(NSString *path,fsid_t *fsid,NSInteger *error) {
    NSArray<NSString *> *parts=SCPathParts(path);
    if (!parts){if(error)*error=EINVAL;return nil;}
    NSMutableArray<SCMetaFrame *> *chain=[NSMutableArray array];
    int base=open("/",SCDirectoryFlags);
    if(base<0){if(error)*error=errno;return nil;}
    struct stat b;
    if(fstat(base,&b)!=0 || !S_ISDIR(b.st_mode) || !SCVolume(base,NULL)){
        if(error)*error=errno?:EINVAL; close(base); return nil;
    }
    [chain addObject:[[SCMetaFrame alloc]initWithFD:base leaf:@"/" identity:b]];
    for(NSString *part in parts) {
        if(!SCChainStable(chain)){if(error)*error=ESTALE;return nil;}
        int parent=chain.lastObject.fd;
        const char *leaf=part.fileSystemRepresentation;
        if(!leaf){if(error)*error=EINVAL;return nil;}
        struct stat before,after;
        if(fstatat(parent,leaf,&before,AT_SYMLINK_NOFOLLOW)!=0){if(error)*error=errno;return nil;}
        if(!S_ISDIR(before.st_mode)){if(error)*error=S_ISLNK(before.st_mode)?ELOOP:ENOTDIR;return nil;}
        int fd=openat(parent,leaf,SCDirectoryFlags);
        if(fd<0){if(error)*error=errno;return nil;}
        if (fstat(fd,&after)!=0 || !S_ISDIR(after.st_mode)||
            !SCStatObjectSame(before,after)||!SCVolume(fd,NULL)){
            if(error)*error=errno?:ESTALE;close(fd);return nil;
        }
        // Explicitly selected root may live on a different *local* volume
        // from its path ancestors. Descendant scanning never crosses it.
        [chain addObject:[[SCMetaFrame alloc]initWithFD:fd leaf:part identity:after]];
    }
    if (!SCChainStable(chain) || !SCVolume(chain.lastObject.fd,fsid)){
        if(error)*error=errno?:ESTALE;return nil;
    }
    return chain;
}

static SCFileTimestamp SCMTime(struct timespec t){return SCFileTimestampMake(t.tv_sec,(int32_t)t.tv_nsec);}
static SCFileIdentity *SCMetaIdentity(struct stat s) {
    SCFileKind kind;
    if(S_ISREG(s.st_mode))kind=SCFileKindRegular;
    else if(S_ISDIR(s.st_mode))kind=SCFileKindDirectory;
    else return nil;
    if(!s.st_ino||!s.st_nlink||s.st_size<0||s.st_blocks<0||
        (uint64_t)s.st_blocks>UINT64_MAX/512)return nil;
    return [[SCFileIdentity alloc]initWithDeviceID:(uint64_t)(uint32_t)s.st_dev
         inode:s.st_ino ownerUID:s.st_uid mode:s.st_mode linkCount:s.st_nlink
         logicalBytes:s.st_size allocatedBytes:@((uint64_t)s.st_blocks*512)
         modificationTime:SCMTime(s.st_mtimespec) changeTime:SCMTime(s.st_ctimespec)
         birthTime:SCMTime(s.st_birthtimespec)
         hasBirthTime:(s.st_birthtimespec.tv_sec!=0||s.st_birthtimespec.tv_nsec!=0)
         fileFlags:s.st_flags fileKind:kind];
}


static const uint64_t SCMetaPerFileReadLimit=8ULL*1024*1024*1024;
static const uint64_t SCMetaReadLimit=64ULL*1024*1024*1024;

static SCFileIdentity *SCMetaIdentityCopy(SCFileIdentity *i) {
    if(![i isMemberOfClass:SCFileIdentity.class])return nil;
    return [[SCFileIdentity alloc]initWithDeviceID:i.deviceID inode:i.inode
        ownerUID:i.ownerUID mode:i.mode linkCount:i.linkCount logicalBytes:i.logicalBytes
        allocatedBytes:i.allocatedBytes modificationTime:i.modificationTime changeTime:i.changeTime
        birthTime:i.birthTime hasBirthTime:i.hasBirthTime fileFlags:i.fileFlags fileKind:i.fileKind];
}

static BOOL SCMetaPrefix(NSArray<NSString *> *a,NSArray<NSString *> *b) {
    if(!a||!b||a.count>b.count)return NO;
    for(NSUInteger n=0;n<a.count;n++)if(![a[n] isEqual:b[n]])return NO;
    return YES;
}
static BOOL SCOrdinaryPath(NSString *path,NSString *home,SCFileIdentity *identity,NSArray<NSString *> *protections) {
    if(!home.length||!protections||![identity isMemberOfClass:SCFileIdentity.class]||
        identity.fileKind!=SCFileKindRegular||identity.ownerUID!=getuid()||identity.linkCount!=1||
        identity.fileFlags!=0||!identity.inode||!S_ISREG(identity.mode)||(identity.mode&07133))return NO;
    NSArray *h=SCPathParts(home),*p=SCPathParts(path);
    if(!h||!p||p.count<h.count+2||!SCMetaPrefix(h,p))return NO;
    NSSet *allowed=[NSSet setWithArray:@[@"desktop",@"documents",@"downloads",@"pictures",@"music",@"movies"]];
    if(![allowed containsObject:[p[h.count] lowercaseString]])return NO;
    NSSet *packageExt=[NSSet setWithArray:@[@"app",@"bundle",@"framework",@"plugin",@"kext",@"appex",@"photoslibrary",
        @"photolibrary",@"aplibrary",@"musiclibrary",@"itlp",@"imovielibrary",@"fcpxlibrary",@"fcpbundle",
        @"sparsebundle",@"pkg",@"mpkg",@"vmwarevm",@"pvm",@"xcodeproj",@"xcworkspace",@"playground",
        @"pages",@"numbers",@"key",@"mobileconfig",@"provisionprofile",@"mobileprovision",@"keychain",
        @"keychain-db",@"p12",@"pfx",@"cer",@"crt",@"pem",@"ovpn"]];
    NSSet *managedNames=[NSSet setWithArray:@[@"library",@"system",@"applications",@"configurationprofiles",
        @"managed preferences",@"managed software",@"mobiledevice",@"keychains",@"private",@"profiles"]];
    for(NSUInteger n=h.count+1;n<p.count;n++){
        NSString *part=p[n],*fold=part.lowercaseString;
        if([part hasPrefix:@"."]||[managedNames containsObject:fold]||
            [packageExt containsObject:fold.pathExtension]||[fold hasPrefix:@"id_rsa"]||
            [fold hasPrefix:@"id_ed25519"])return NO;
    }
    return !SCPathIsProtected(path,protections)&&!SCProtectionMatchesExtension(path,protections);
}
static BOOL SCProtectionsCurrent(SCMetaScope *scope,NSArray<NSString *> *p) {
    if(![p isKindOfClass:NSArray.class]||p.count>256||!scope.protections||
        ![scope.protections isEqualToArray:p])return NO;
    for(id e in p)if(!SCValidProtection(e))return NO;
#ifdef SC_METADATA_TESTING
    if(scope.synthetic)return YES;
#endif
    NSArray *current=SCLoadProtections();
    return current&&[current isEqualToArray:p]&&[scope.home isEqual:SCCurrentHome()];
}
static BOOL SCMetaOriginalRow(NSDictionary *row,SCMetaScope *scope) {
    if(![scope isMemberOfClass:SCMetaScope.class])return NO;
    @synchronized(scope){
        SCFileIdentity *baseline=[scope.baseline objectForKey:row];
        return [scope.issued containsObject:row]&&baseline&&[baseline matchesSnapshot:row[@"identity"]];
    }
}

@interface SCMetaOpenedFile : NSObject
@property(nonatomic) int fd;
@property(nonatomic,strong) NSArray<SCMetaFrame *> *chain;
@property(nonatomic,copy) NSString *leaf;
@property(nonatomic,strong) SCFileIdentity *identity;
@property(nonatomic,strong) SCMetaScope *scope;
@property(nonatomic,copy) NSArray<NSString *> *protections;
@end
@implementation SCMetaOpenedFile
- (instancetype)init{if((self=[super init]))_fd=-1;return self;}
- (void)dealloc{if(_fd>=0)close(_fd);}
@end
static BOOL SCMetaOpenedStable(SCMetaOpenedFile *f) {
    if(!f||f.fd<0||!SCChainStable(f.chain)||!SCProtectionsCurrent(f.scope,f.protections))return NO;
    for(SCMetaFrame *d in f.chain){
        struct stat current;
        if(fstat(d.fd,&current)!=0||current.st_uid!=d.identity.st_uid||
            current.st_gid!=d.identity.st_gid||current.st_mode!=d.identity.st_mode)return NO;
    }
    struct stat fdStat,named;
    if(fstat(f.fd,&fdStat)!=0||fstatat(f.chain.lastObject.fd,f.leaf.fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW)!=0||
        !SCStatObjectSame(fdStat,named)||!S_ISREG(fdStat.st_mode))return NO;
    SCFileIdentity *opened=SCMetaIdentity(fdStat),*bound=SCMetaIdentity(named);
    return opened&&bound&&[opened matchesSnapshot:f.identity]&&[bound matchesSnapshot:f.identity];
}
static SCMetaOpenedFile *SCMetaOpenOrdinary(NSDictionary *row,NSArray<NSString *> *protections,BOOL content,BOOL issued) {
    if(getuid()!=geteuid()||geteuid()==0||![row isKindOfClass:NSDictionary.class])return nil;
    SCMetaScope *scope=row[@"metadataScope"];
    SCFileIdentity *expected=row[@"identity"];
    if(![scope isMemberOfClass:SCMetaScope.class]||(issued&&!SCMetaOriginalRow(row,scope))||
        !SCProtectionsCurrent(scope,protections)||!SCOrdinaryPath(row[@"path"],scope.home,expected,protections)||
        (content&&!scope.verifiedReadConsent))return nil;
    NSArray *parts=row[@"relativeComponents"];
    if(![parts isKindOfClass:NSArray.class]||!parts.count||parts.count>SCMetaDepthLimit+1)return nil;
    for(id c in parts)if(!SCSafeComponent(c))return nil;
    NSString *path=SCJoin(scope.path,parts);
    if(![path isEqual:row[@"path"]])return nil;
    fsid_t fsid;
    NSMutableArray<SCMetaFrame *> *chain=SCOpenRoot(scope.path,&fsid,NULL);
    if(!chain||scope.fsid.length!=sizeof(fsid)||memcmp(scope.fsid.bytes,&fsid,sizeof(fsid)))return nil;
    SCFileIdentity *rootIdentity=SCMetaIdentity(chain.lastObject.identity);
    if(!rootIdentity||![rootIdentity isSameFileAsIdentity:scope.identity]||
        rootIdentity.ownerUID!=scope.identity.ownerUID||rootIdentity.mode!=scope.identity.mode)return nil;
    NSUInteger ownDepth=SCPathParts(scope.home).count;
    // Trusted local ancestors from root through home: no writable foreign dirs.
    for(NSUInteger n=0;n<chain.count;n++){
        struct stat st=chain[n].identity;

#ifdef SC_METADATA_TESTING
        if(scope.synthetic&&n<ownDepth)continue;
#endif
        if(st.st_mode&0022||st.st_uid!=(n<ownDepth?0:getuid()))return nil;
    }
    dev_t device=chain.lastObject.identity.st_dev;
    for(NSUInteger n=0;n+1<parts.count;n++){
        if(!SCChainStable(chain))return nil;
        NSString *leaf=parts[n];const char *name=leaf.fileSystemRepresentation;
        struct stat before,after;fsid_t actual;
        if(!name||fstatat(chain.lastObject.fd,name,&before,AT_SYMLINK_NOFOLLOW)!=0||
            !S_ISDIR(before.st_mode)||before.st_dev!=device||before.st_uid!=(scope.synthetic?getuid():(chain.count<ownDepth?0:getuid()))||
            (before.st_mode&0022))return nil;
        int fd=openat(chain.lastObject.fd,name,SCDirectoryFlags);
        if(fd<0)return nil;
        if(fstat(fd,&after)!=0||!SCStatObjectSame(before,after)||!S_ISDIR(after.st_mode)||
            after.st_uid!=before.st_uid||(after.st_mode&0022)||!SCVolume(fd,&actual)||!SCFSIDEqual(actual,fsid)){
            close(fd);return nil;
        }
        [chain addObject:[[SCMetaFrame alloc]initWithFD:fd leaf:leaf identity:after]];
    }
    if(!SCChainStable(chain))return nil;
    NSString *leaf=parts.lastObject;const char *name=leaf.fileSystemRepresentation;
    struct stat before;
    if(!name||fstatat(chain.lastObject.fd,name,&before,AT_SYMLINK_NOFOLLOW)!=0||
        before.st_dev!=device||!S_ISREG(before.st_mode))return nil;
    SCFileIdentity *named=SCMetaIdentity(before);
    if(!named||![named matchesSnapshot:expected])return nil;
    int fd=openat(chain.lastObject.fd,name,O_EVTONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return nil;
    SCMetaOpenedFile *file=[SCMetaOpenedFile new];file.fd=fd;file.chain=[chain copy];file.leaf=leaf;
    file.identity=SCMetaIdentityCopy(expected);file.scope=scope;file.protections=[protections copy];
    fsid_t actual;
    if(!SCVolume(fd,&actual)||!SCFSIDEqual(actual,fsid)||!SCMetaOpenedStable(file)||
        !SCProtectionsCurrent(scope,protections))return nil;
    // Refuse iCloud-presented items rather than initiating download or moving
    // an advertised synchronized file. No network or content hydration requested.
#ifdef SC_METADATA_TESTING
    if(!scope.synthetic)
#endif
    {
        if(!SCOrdinaryCloudMetadataAtPath(path))return nil;
    }
    if(!SCMetaOpenedStable(file))return nil;
    if(content){
        int readable=openat(chain.lastObject.fd,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(readable<0)return nil;
        SCMetaOpenedFile *opened=[SCMetaOpenedFile new];opened.fd=readable;opened.chain=file.chain;
        opened.leaf=file.leaf;opened.identity=file.identity;opened.scope=scope;opened.protections=file.protections;
        fsid_t readableFS;
        if(!SCVolume(readable,&readableFS)||!SCFSIDEqual(readableFS,fsid)||
            !SCMetaOpenedStable(opened)||!SCMetaOpenedStable(file))return nil;
        return opened;
    }
    return file;
}
static BOOL SCReadExact(int fd,unsigned char *buf,size_t length,uint64_t at,SCCancellationToken *token) {
    size_t done=0;
    while(done<length&&!token.cancelled){
        ssize_t n=pread(fd,buf+done,length-done,(off_t)(at+done));
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return NO;
        done+=(size_t)n;
    }
    return done==length&&!token.cancelled;
}
static NSData *SCMetaDigest(NSDictionary *row,NSArray<NSString *> *p,SCCancellationToken *token,uint64_t *budget,BOOL issued) {
    uint64_t length=[row[@"bytes"] unsignedLongLongValue];
    if(!budget||length>SCMetaPerFileReadLimit||length>*budget||token.cancelled)return nil;
    SCMetaOpenedFile *f=SCMetaOpenOrdinary(row,p,YES,issued);if(!f)return nil;
    unsigned char *buffer=malloc(1024*1024);if(!buffer)return nil;
    CC_SHA256_CTX digest;unsigned char out[CC_SHA256_DIGEST_LENGTH];BOOL ok=CC_SHA256_Init(&digest)==1;
    for(uint64_t at=0;ok&&at<length;){
        size_t n=(size_t)MIN(1024ULL*1024,length-at);
        *budget-=n;
        ok=!token.cancelled&&SCMetaOpenedStable(f)&&SCReadExact(f.fd,buffer,n,at,token)&&
            CC_SHA256_Update(&digest,buffer,(CC_LONG)n)==1;
        at+=n;
    }
    ok=ok&&!token.cancelled&&SCMetaOpenedStable(f)&&CC_SHA256_Final(out,&digest)==1;
    free(buffer);return ok?[NSData dataWithBytes:out length:sizeof(out)]:nil;
}
static BOOL SCMetaContentEqual(NSDictionary *a,NSDictionary *b,NSArray<NSString *> *p,
    SCCancellationToken *token,uint64_t *budget,BOOL issued) {
    uint64_t n=[a[@"bytes"] unsignedLongLongValue];
    if(!budget||n!=[b[@"bytes"] unsignedLongLongValue]||n>SCMetaPerFileReadLimit||
        n>*budget/2||token.cancelled)return NO;
    SCMetaOpenedFile *f=SCMetaOpenOrdinary(a,p,YES,issued),*g=SCMetaOpenOrdinary(b,p,YES,issued);
    if(!f||!g||[f.identity isSameFileAsIdentity:g.identity])return NO;
    unsigned char *x=malloc(1024*1024),*y=malloc(1024*1024);
    BOOL equal=x&&y;
    for(uint64_t at=0;equal&&at<n;){
        size_t amount=(size_t)MIN(1024ULL*1024,n-at);*budget-=2*amount;
        equal=!token.cancelled&&SCMetaOpenedStable(f)&&SCMetaOpenedStable(g)&&
            SCReadExact(f.fd,x,amount,at,token)&&SCReadExact(g.fd,y,amount,at,token)&&
            memcmp(x,y,amount)==0;at+=amount;
    }
    equal=equal&&!token.cancelled&&SCMetaOpenedStable(f)&&SCMetaOpenedStable(g);
    free(x);free(y);return equal;
}
BOOL SCMetadataRowCanReview(NSDictionary *row,NSArray<NSString *> *protections) {
    if(![row isKindOfClass:NSDictionary.class]||![row[@"preview"] isEqual:@YES]||
        ![row[@"metadataOnly"] isEqual:@YES])return NO;
    SCMetaScope *s=row[@"metadataScope"];
    if(![s isMemberOfClass:SCMetaScope.class]||!s.complete||
        (s.mode!=SCMetadataModeLargeFiles&&s.mode!=SCMetadataModeVerifiedDuplicates)||
        (s.mode==SCMetadataModeVerifiedDuplicates&&(!s.verifiedReadConsent||
            ![row[@"duplicateVerified"] isEqual:@YES]||![row[@"groupNumber"] isKindOfClass:NSNumber.class])))return NO;
    return SCMetaOpenOrdinary(row,protections,NO,YES)!=nil;
}
BOOL SCMetadataRowsAreVerifiedGroup(NSDictionary *a,NSDictionary *b) {
    if(![a isKindOfClass:NSDictionary.class]||![b isKindOfClass:NSDictionary.class]||a==b)return NO;
    SCMetaScope *scope=a[@"metadataScope"];
    if(scope!=b[@"metadataScope"]||![scope isMemberOfClass:SCMetaScope.class]||
        scope.mode!=SCMetadataModeVerifiedDuplicates||!scope.verifiedReadConsent||
        ![a[@"duplicateVerified"] isEqual:@YES]||![b[@"duplicateVerified"] isEqual:@YES]||
        ![a[@"groupNumber"] isKindOfClass:NSNumber.class]||![a[@"groupNumber"] isEqual:b[@"groupNumber"]]||
        !SCMetaOriginalRow(a,scope)||!SCMetaOriginalRow(b,scope))return NO;
    return ![a[@"identity"] isSameFileAsIdentity:b[@"identity"]];
}
BOOL SCMetadataVerifyPair(NSDictionary *a,NSDictionary *b,NSArray<NSString *> *p,SCCancellationToken *token) {
    if(![token isMemberOfClass:SCCancellationToken.class]||token.cancelled||
        !SCMetadataRowsAreVerifiedGroup(a,b)||!SCMetadataRowCanReview(a,p)||!SCMetadataRowCanReview(b,p))return NO;
    uint64_t budget=2*SCMetaPerFileReadLimit;
    return SCMetaContentEqual(a,b,p,token,&budget,YES);
}
