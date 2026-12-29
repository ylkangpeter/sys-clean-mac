#import "SCRecovery.h"
#import "SCMigration.h"
#import "SCScanEngine.h"
#import "SCStorage.h"
#import "SCLanguage.h"
#import "SCTransferMetadata.h"
#import "SCManagementInspector.h"
#import <CommonCrypto/CommonDigest.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mount.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>

static int OpenLocalFolder(NSString *path){
    if(!path.isAbsolutePath||![path isEqual:[NSString pathWithComponents:path.pathComponents]])return -1;
    int fd=open("/",O_DIRECTORY|O_RDONLY|O_CLOEXEC);
    for(NSString *part in path.pathComponents){
        if([part isEqual:@"/"])continue;
        if([part isEqual:@"."]||[part isEqual:@".."]||fd<0){if(fd>=0)close(fd);return -1;}
        int next=openat(fd,part.fileSystemRepresentation,O_DIRECTORY|O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);fd=next;
    }
    struct stat st;struct statfs fs;
    BOOL ok=fd>=0&&fstat(fd,&st)==0&&st.st_uid==getuid()&&!(st.st_mode&0022)&&
        fstatfs(fd,&fs)==0&&(fs.f_flags&MNT_LOCAL)&&!(fs.f_flags&MNT_RDONLY);
    if(!ok&&fd>=0){close(fd);fd=-1;}
    return ok?fd:-1;
}
static BOOL LocalFolder(NSString *path){int fd=OpenLocalFolder(path);if(fd<0)return NO;close(fd);return YES;}
static BOOL Cancelled(void){
    SCCancellationToken *token=NSThread.currentThread.threadDictionary[@"SCMigrationCancel"];
    return token.cancelled;
}
// A writable local filesystem can still contain a cloud-synchronised folder.
// Check every ancestor, since the selected folder itself may not report the
// ubiquitous attribute even when its parent does.
static BOOL UnsynchronisedPath(NSString *path){
    for(NSString *part in path.pathComponents){
        NSString *name=part.lowercaseString;
        if([name isEqual:@"cloudstorage"]||[name isEqual:@"mobile documents"]||
           [name isEqual:@"dropbox"]||[name hasPrefix:@"onedrive"]||
           [name hasPrefix:@"google drive"]||[name hasSuffix:@".icloud"])return NO;
    }
    for(NSString *ancestor=path;ancestor.length>1;ancestor=ancestor.stringByDeletingLastPathComponent){
        NSNumber *ubiquitous=nil;
        if([[NSURL fileURLWithPath:ancestor] getResourceValue:&ubiquitous forKey:NSURLIsUbiquitousItemKey error:NULL]&&ubiquitous.boolValue)return NO;
    }
    return YES;
}
static BOOL CustomSourceAllowed(NSString *path,NSArray *policy){
    NSString *home=SCCurrentHome();
    if(!home||!path.isAbsolutePath||![path isEqual:path.stringByStandardizingPath]||
       [path caseInsensitiveCompare:home]==NSOrderedSame||SCOriginalIsProtected(path,policy))return NO;
    NSString *homePrefix=[home stringByAppendingString:@"/"];
    if(![path.lowercaseString hasPrefix:homePrefix.lowercaseString]&&
       ![path.lowercaseString hasPrefix:@"/volumes/"])return NO;
    if(!UnsynchronisedPath(path))return NO;
    NSArray *parts=path.pathComponents;
    for(NSString *part in parts){
        if([part hasPrefix:@"."]||[part caseInsensitiveCompare:@"Library"]==NSOrderedSame||
           [part caseInsensitiveCompare:@"Applications"]==NSOrderedSame||
           [part caseInsensitiveCompare:@"System"]==NSOrderedSame)return NO;
    }
    return YES;
}
static NSDictionary *ManifestDescriptor(int fd,struct stat expected,BOOL hashContent){
    struct stat live,after;
    NSDictionary *attributes=SCTransferMetadata(fd,&live);
    BOOL ok=attributes&&SCTransferStableStat(expected,live);
    NSData *hash=nil;
    if(ok&&S_ISREG(live.st_mode)){
        if(live.st_size<0||(uint64_t)live.st_size>(UINT64_C(64)<<30))ok=NO;
        if(ok&&hashContent){
            CC_SHA256_CTX ctx;CC_SHA256_Init(&ctx);
            unsigned char buffer[65536],digest[CC_SHA256_DIGEST_LENGTH];off_t total=0;
            while(ok){if(Cancelled()){ok=NO;break;}ssize_t n=pread(fd,buffer,sizeof buffer,total);if(n<0&&errno==EINTR)continue;if(n<0){ok=NO;break;}if(!n)break;total+=n;if(total>live.st_size){ok=NO;break;}CC_SHA256_Update(&ctx,buffer,(CC_LONG)n);}
            ok=ok&&total==live.st_size;CC_SHA256_Final(digest,&ctx);hash=[NSData dataWithBytes:digest length:sizeof digest];
            memset(buffer,0,sizeof buffer);
        }
    }
    ok=ok&&fstat(fd,&after)==0&&SCTransferStableStat(expected,after);
    if(!ok)return nil;
    return @{@"attributes":attributes,@"type":S_ISDIR(live.st_mode)?@"directory":@"file",
        @"size":@(S_ISDIR(live.st_mode)?0:live.st_size),@"hash":hash?:[NSData data],
        @"identity":@[@(live.st_dev),@(live.st_ino),@(live.st_ctimespec.tv_sec),@(live.st_ctimespec.tv_nsec)]};
}
// Descriptor enumeration avoids Foundation URL aliases (e.g. /var versus
// /private/var). Every opened child is checked against the parent name, and
// each directory's observed identity and timestamps are rechecked on return.
static BOOL ManifestTreeWithContent(int parent,const char *leaf,struct stat expected,dev_t device,
                                    NSString *root,NSString *relative,NSArray *policy,
                                    NSMutableDictionary *entries,uint64_t *bytes,NSUInteger depth,NSUInteger maxDepth,BOOL hashContent){
    if(Cancelled()||!SCTransferValidLeaf(leaf)||expected.st_dev!=device||depth>maxDepth||entries.count>=100000||entries[relative])return NO;
    NSString *path=relative.length?[root stringByAppendingPathComponent:relative]:root;
    if(SCPathIsProtected(path,policy)||
       ([NSThread.currentThread.threadDictionary[@"SCMigrationCustom"] boolValue]&&!CustomSourceAllowed(path,policy)))return NO;
    BOOL directory=S_ISDIR(expected.st_mode);
    if(!directory&&!S_ISREG(expected.st_mode))return NO;
    if(directory&&[NSWorkspace.sharedWorkspace isFilePackageAtPath:path])return NO;
    if(!directory){if(expected.st_size<0||(uint64_t)expected.st_size>(UINT64_C(64)<<30)-*bytes)return NO;*bytes+=(uint64_t)expected.st_size;}
    int flags=O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    int fd=openat(parent,leaf,flags|(directory?O_DIRECTORY:0));if(fd<0)return NO;
    NSDictionary *entry=ManifestDescriptor(fd,expected,hashContent);struct stat actual,now;
    BOOL ok=entry&&fstat(fd,&actual)==0&&SCTransferStableStat(expected,actual)&&
        fstatat(parent,leaf,&now,AT_SYMLINK_NOFOLLOW)==0&&SCTransferStableStat(expected,now);
    if(ok)entries[relative]=entry;
    if(ok&&directory){
        // Do not share directory offsets between successive scans, and close
        // the stream before recursing to keep FD usage to 1 per level.
        int fresh=openat(fd,".",flags|O_DIRECTORY);DIR *stream=NULL;
        if(fresh>=0&&fstat(fresh,&now)==0&&SCTransferStableStat(actual,now))stream=fdopendir(fresh);
        if(!stream){if(fresh>=0)close(fresh);ok=NO;}
        NSMutableArray<NSString *> *childNames=stream?[NSMutableArray array]:nil;
        while(stream&&ok){
            if(Cancelled()){ok=NO;break;}
            errno=0;struct dirent *child=readdir(stream);if(!child){if(errno)ok=NO;break;}
            if(!strcmp(child->d_name,".")||!strcmp(child->d_name,".."))continue;
            NSString *name=[[NSString alloc]initWithBytes:child->d_name length:child->d_namlen encoding:NSUTF8StringEncoding];
            if(!name||!name.length||!name.fileSystemRepresentation||strcmp(name.fileSystemRepresentation,child->d_name)!=0){ok=NO;break;}
            if(childNames.count>=100000||entries.count>100000-childNames.count){ok=NO;break;}
            [childNames addObject:name];
        }
        if(stream&&closedir(stream))ok=NO;
        if(ok){
            for(NSString *name in childNames){
                if(Cancelled()){ok=NO;break;}
                const char *cname=name.fileSystemRepresentation;
                struct stat st;
                if(!cname||fstatat(fd,cname,&st,AT_SYMLINK_NOFOLLOW)){ok=NO;break;}
                NSString *rel=relative.length?[relative stringByAppendingPathComponent:name]:name;
                if(!ManifestTreeWithContent(fd,cname,st,device,root,rel,policy,entries,bytes,depth+1,maxDepth,hashContent)){ok=NO;break;}
            }
        }
    }
    ok=ok&&fstat(fd,&now)==0&&SCTransferStableStat(expected,now)&&
        fstatat(parent,leaf,&now,AT_SYMLINK_NOFOLLOW)==0&&SCTransferStableStat(expected,now);
    close(fd);return ok;
}
// Manifest covers root, empty directories, ordinary bytes and bounded
// metadata. It remains an observation, not an atomic deletion authorization.
static NSDictionary *ManifestWithOptions(NSString *root,NSArray *policy,BOOL hashContent){
    if(Cancelled()||SCPathIsProtected(root,policy))return nil;
    int parent=OpenLocalFolder(root.stringByDeletingLastPathComponent);if(parent<0)return nil;
    const char *name=root.lastPathComponent.fileSystemRepresentation;
    struct stat expected,base;NSMutableDictionary *entries=[NSMutableDictionary dictionary];uint64_t bytes=0;
    NSUInteger maxDepth=SCTransferDepthLimit(1,128);
    BOOL ok=fstat(parent,&base)==0&&fstatat(parent,name,&expected,AT_SYMLINK_NOFOLLOW)==0&&
        expected.st_dev==base.st_dev&&ManifestTreeWithContent(parent,name,expected,base.st_dev,root,@"",policy,entries,&bytes,0,maxDepth,hashContent);
    close(parent);return ok?[entries copy]:nil;
}
static NSDictionary *Manifest(NSString *root,NSArray *policy){
    return ManifestWithOptions(root,policy,YES);
}
static NSDictionary *ManifestMetadataOnly(NSString *root,NSArray *policy){
    return ManifestWithOptions(root,policy,NO);
}
static BOOL ManifestEquivalent(NSDictionary *a,NSDictionary *b){
    if(!a||!b||a.count!=b.count)return NO;
    for(NSString *key in a){
        NSDictionary *x=a[key],*y=b[key];if(!y)return NO;
        for(NSString *part in @[@"attributes",@"type",@"size",@"hash"])if(![x[part] isEqual:y[part]])return NO;
    }return YES;
}
static BOOL ManifestMetadataMatches(NSDictionary *expected,NSDictionary *actual,BOOL rootMoved){
    if(!expected||!actual||expected.count!=actual.count)return NO;
    for(NSString *key in expected){
        NSDictionary *x=expected[key],*y=actual[key];if(!y)return NO;
        if(![x[@"attributes"] isEqual:y[@"attributes"]]||
           ![x[@"type"] isEqual:y[@"type"]]||
           ![x[@"size"] isEqual:y[@"size"]])return NO;
        NSArray *xi=x[@"identity"],*yi=y[@"identity"];
        if(xi.count!=4||yi.count!=4)return NO;
        if(rootMoved&&key.length==0){
            if(![xi[0] isEqual:yi[0]]||![xi[1] isEqual:yi[1]])return NO;
        }else if(![xi isEqual:yi])return NO;
    }return YES;
}
static BOOL ManifestRootSameObject(NSDictionary *a,NSDictionary *b){
    NSArray *x=a[@""][@"identity"],*y=b[@""][@"identity"];
    return x.count==4&&y.count==4&&[x[0] isEqual:y[0]]&&[x[1] isEqual:y[1]];
}
typedef NS_ENUM(NSInteger, SCMigrationBackupDiff) {
    SCMigrationBackupInvalid = 0,
    SCMigrationBackupExactMatch = 1,
    SCMigrationBackupDestAdditionsOnly = 2,
    SCMigrationBackupModified = 3,
    SCMigrationBackupMissingInDest = 4,
    SCMigrationBackupChanged = 5,
};
static BOOL IsNonBooleanNumber(id value){
    return [value isKindOfClass:NSNumber.class]&&
        CFGetTypeID((__bridge CFTypeRef)value)!=CFBooleanGetTypeID();
}
static BOOL IsExactUnsignedInt64Number(id value,uint64_t *out){
    if(!IsNonBooleanNumber(value))return NO;
    const char *type=[(NSNumber *)value objCType];
    if(!type||!*type)return NO;
    switch(type[0]){
        case 'c': case 's': case 'i': case 'l': case 'q': {
            long long v=[(NSNumber *)value longLongValue];
            if(v<0)return NO;
            if(out)*out=(uint64_t)v;
            return YES;
        }
        case 'C': case 'S': case 'I': case 'L': case 'Q': {
            if(out)*out=[(NSNumber *)value unsignedLongLongValue];
            return YES;
        }
        default:
            return NO;
    }
}
static BOOL IsLowercaseHex64(id value){
    if(![value isKindOfClass:NSString.class])return NO;
    NSString *s=(NSString *)value;
    if(s.length!=CC_SHA256_DIGEST_LENGTH*2)return NO;
    for(NSUInteger i=0;i<s.length;i++){
        unichar c=[s characterAtIndex:i];
        if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')))return NO;
    }
    return YES;
}
static void HashUpdateU64BE(CC_SHA256_CTX *ctx,uint64_t value){
    unsigned char buf[8];
    for(int i=7;i>=0;i--){
        buf[i]=(unsigned char)(value&0xFFu);
        value>>=8;
    }
    CC_SHA256_Update(ctx,buf,8);
}
static void HashUpdateBytes(CC_SHA256_CTX *ctx,const void *bytes,size_t len){
    HashUpdateU64BE(ctx,(uint64_t)len);
    const unsigned char *p=(const unsigned char *)bytes;
    size_t rem=len;
    while(rem>0){
        size_t chunk=rem>(size_t)UINT32_MAX?(size_t)UINT32_MAX:rem;
        CC_SHA256_Update(ctx,p,(CC_LONG)chunk);
        p+=chunk;rem-=chunk;
    }
}
static BOOL HashUpdateUTF8String(CC_SHA256_CTX *ctx,id value){
    if(![value isKindOfClass:NSString.class])return NO;
    NSData *data=[(NSString *)value dataUsingEncoding:NSUTF8StringEncoding];
    if(!data)return NO;
    HashUpdateBytes(ctx,data.bytes,data.length);
    return YES;
}
static BOOL HashUpdateData(CC_SHA256_CTX *ctx,id value){
    if(![value isKindOfClass:NSData.class])return NO;
    NSData *data=(NSData *)value;
    HashUpdateBytes(ctx,data.bytes,data.length);
    return YES;
}
static BOOL HashUpdateSigned64(CC_SHA256_CTX *ctx,id value){
    if(!IsNonBooleanNumber(value)||CFNumberIsFloatType((__bridge CFNumberRef)value))return NO;
    int64_t v=[(NSNumber *)value longLongValue];
    HashUpdateU64BE(ctx,(uint64_t)v);
    return YES;
}
static BOOL HashUpdateUnsigned64(CC_SHA256_CTX *ctx,id value,uint64_t *out){
    uint64_t v=0;
    if(!IsExactUnsignedInt64Number(value,&v))return NO;
    HashUpdateU64BE(ctx,v);
    if(out)*out=v;
    return YES;
}
static NSString *CanonicalManifestDigest(NSDictionary *manifest,NSUInteger *outItemCount,uint64_t *outLogicalBytes){
    if(outItemCount)*outItemCount=0;
    if(outLogicalBytes)*outLogicalBytes=0;
    if(![manifest isKindOfClass:NSDictionary.class]||!manifest.count)return nil;
    NSArray *rawKeys=manifest.allKeys;
    for(id k in rawKeys)if(![k isKindOfClass:NSString.class])return nil;
    NSArray<NSString *> *keys=[rawKeys sortedArrayUsingComparator:^NSComparisonResult(NSString *a,NSString *b){
        return [a compare:b options:NSLiteralSearch];
    }];
    CC_SHA256_CTX ctx;
    CC_SHA256_Init(&ctx);
    static const unsigned char header[]="SCMigrationManifestV1";
    CC_SHA256_Update(&ctx,header,(CC_LONG)sizeof(header));
    HashUpdateU64BE(&ctx,(uint64_t)keys.count);
    uint64_t logicalBytes=0;
    for(NSString *rel in keys){
        NSDictionary *entry=manifest[rel];
        if(![entry isKindOfClass:NSDictionary.class])return nil;
        NSString *type=entry[@"type"];
        if(![type isKindOfClass:NSString.class]||(![type isEqual:@"file"]&&![type isEqual:@"directory"]))return nil;
        NSDictionary *attrs=entry[@"attributes"];
        if(![attrs isKindOfClass:NSDictionary.class])return nil;
        NSDictionary *xattrs=attrs[@"xattrs"];
        if(![xattrs isKindOfClass:NSDictionary.class])return nil;
        uint64_t size=0;
        if(!HashUpdateUTF8String(&ctx,rel))return nil;
        if(!HashUpdateUTF8String(&ctx,type))return nil;
        if(!HashUpdateUnsigned64(&ctx,entry[@"size"],&size))return nil;
        if([type isEqual:@"file"]){
            if(UINT64_MAX-logicalBytes<size)return nil;
            logicalBytes+=size;
        }else if(size!=0)return nil;
        if(!HashUpdateData(&ctx,entry[@"hash"]))return nil;
        if(!HashUpdateUnsigned64(&ctx,attrs[@"uid"],NULL))return nil;
        if(!HashUpdateUnsigned64(&ctx,attrs[@"gid"],NULL))return nil;
        if(!HashUpdateUnsigned64(&ctx,attrs[@"mode"],NULL))return nil;
        if(!HashUpdateSigned64(&ctx,attrs[@"modifiedSec"]))return nil;
        if(!HashUpdateSigned64(&ctx,attrs[@"modifiedNS"]))return nil;
        if(!HashUpdateSigned64(&ctx,attrs[@"createdSec"]))return nil;
        if(!HashUpdateSigned64(&ctx,attrs[@"createdNS"]))return nil;
        if(!HashUpdateData(&ctx,attrs[@"acl"]))return nil;
        NSArray *rawXKeys=xattrs.allKeys;
        for(id xk in rawXKeys)if(![xk isKindOfClass:NSString.class])return nil;
        NSArray<NSString *> *xkeys=[rawXKeys sortedArrayUsingComparator:^NSComparisonResult(NSString *a,NSString *b){
            return [a compare:b options:NSLiteralSearch];
        }];
        HashUpdateU64BE(&ctx,(uint64_t)xkeys.count);
        for(NSString *xk in xkeys){
            if(!HashUpdateUTF8String(&ctx,xk))return nil;
            if(!HashUpdateData(&ctx,xattrs[xk]))return nil;
        }
    }
    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest,&ctx);
    NSMutableString *hex=[NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH*2];
    for(size_t i=0;i<CC_SHA256_DIGEST_LENGTH;i++)[hex appendFormat:@"%02x",digest[i]];
    if(outItemCount)*outItemCount=keys.count;
    if(outLogicalBytes)*outLogicalBytes=logicalBytes;
    return [hex copy];
}
static BOOL JobHasRecordedBaseline(NSDictionary *job){
    if(![job isKindOfClass:NSDictionary.class])return NO;
    for(NSString *k in @[@"manifestVersion",@"backupManifestDigest",@"backupRootIdentity",@"backupItemCount",@"backupLogicalBytes"]){
        if(job[k]!=nil)return YES;
    }
    return NO;
}
static __attribute__((unused)) BOOL BackupMatchesRecordedBaseline(NSDictionary *job,NSDictionary *backupManifest,BOOL *outHasBaseline){
    if(outHasBaseline)*outHasBaseline=NO;
    if(![job isKindOfClass:NSDictionary.class]||![backupManifest isKindOfClass:NSDictionary.class])return NO;
    if(!JobHasRecordedBaseline(job)){
        if(outHasBaseline)*outHasBaseline=NO;
        return YES;
    }
    if(outHasBaseline)*outHasBaseline=YES;
    uint64_t version=0;
    if(!IsExactUnsignedInt64Number(job[@"manifestVersion"],&version)||version!=1)return NO;
    NSString *recordedDigest=job[@"backupManifestDigest"];
    if(!IsLowercaseHex64(recordedDigest))return NO;
    NSArray *recordedRoot=job[@"backupRootIdentity"];
    if(![recordedRoot isKindOfClass:NSArray.class]||recordedRoot.count!=4)return NO;
    for(id item in recordedRoot)if(!IsNonBooleanNumber(item)||CFNumberIsFloatType((__bridge CFNumberRef)item))return NO;
    NSDictionary *rootEntry=backupManifest[@""];
    NSArray *currentRoot=[rootEntry isKindOfClass:NSDictionary.class]?rootEntry[@"identity"]:nil;
    if(![currentRoot isKindOfClass:NSArray.class]||currentRoot.count!=4)return NO;
    for(id item in currentRoot)if(!IsNonBooleanNumber(item)||CFNumberIsFloatType((__bridge CFNumberRef)item))return NO;
    if(![recordedRoot[0] isEqual:currentRoot[0]]||![recordedRoot[1] isEqual:currentRoot[1]])return NO;
    uint64_t recordedCount=0,recordedBytes=0;
    if(!IsExactUnsignedInt64Number(job[@"backupItemCount"],&recordedCount)||
       !IsExactUnsignedInt64Number(job[@"backupLogicalBytes"],&recordedBytes))return NO;
    NSUInteger curCount=0;uint64_t curBytes=0;
    NSString *curDigest=CanonicalManifestDigest(backupManifest,&curCount,&curBytes);
    if(!curDigest)return NO;
    return [recordedDigest isEqualToString:curDigest]&&
        recordedCount==(uint64_t)curCount&&
        recordedBytes==curBytes;
}
static BOOL DirectoryMetadataCoreEqual(NSDictionary *a,NSDictionary *b){
    if(![a isKindOfClass:NSDictionary.class]||![b isKindOfClass:NSDictionary.class])return NO;
    for(NSString *k in @[@"uid",@"gid",@"mode",@"acl",@"xattrs"]){
        if(!a[k]||!b[k]||![a[k] isEqual:b[k]])return NO;
    }
    return YES;
}
static __attribute__((unused)) SCMigrationBackupDiff CompareBackupToDestination(NSDictionary *backup,NSDictionary *dest,
    NSUInteger *addedCount,NSUInteger *missingCount,NSUInteger *modifiedCount){
    if(addedCount)*addedCount=0;
    if(missingCount)*missingCount=0;
    if(modifiedCount)*modifiedCount=0;
    if(!backup.count||!dest.count)return SCMigrationBackupInvalid;
    NSUInteger added=0,missing=0,modified=0;
    for(NSString *key in dest)if(!backup[key])added++;
    for(NSString *key in backup){
        NSDictionary *x=backup[key],*y=dest[key];
        if(!y){missing++;continue;}
        if(![x[@"type"] isEqual:y[@"type"]]){modified++;continue;}
        if([x[@"type"] isEqual:@"directory"]){
            if(added==0){
                for(NSString *part in @[@"attributes",@"size",@"hash"]){
                    if(![x[part] isEqual:y[part]]){modified++;break;}
                }
            }else if(!DirectoryMetadataCoreEqual(x[@"attributes"],y[@"attributes"])||
                     ![x[@"size"] isEqual:y[@"size"]]||![x[@"hash"] isEqual:y[@"hash"]]){
                modified++;
            }
        }else{
            for(NSString *part in @[@"attributes",@"type",@"size",@"hash"]){
                if(![x[part] isEqual:y[part]]){modified++;break;}
            }
        }
    }
    if(addedCount)*addedCount=added;
    if(missingCount)*missingCount=missing;
    if(modifiedCount)*modifiedCount=modified;
    if(missing>0)return SCMigrationBackupMissingInDest;
    if(modified>0)return SCMigrationBackupModified;
    if(added==0&&ManifestEquivalent(backup,dest))return SCMigrationBackupExactMatch;
    if(added>0)return SCMigrationBackupDestAdditionsOnly;
    return SCMigrationBackupModified;
}
static BOOL MoveExclusive(NSString *from,NSString *to){
    return renamex_np(from.fileSystemRepresentation,to.fileSystemRepresentation,RENAME_EXCL)==0;
}
static BOOL MatchesLink(NSString *path,NSString *target){
    struct stat st;
    return lstat(path.fileSystemRepresentation,&st)==0&&S_ISLNK(st.st_mode)&&st.st_uid==getuid()&&
        [[NSFileManager.defaultManager destinationOfSymbolicLinkAtPath:path error:NULL] isEqual:target];
}
#ifdef SC_TRASH_TESTING
static NSDictionary *testJob;
static NSArray *testPolicy;
#define SCLoadProtections() testPolicy
static BOOL SaveJob(NSString *key,NSDictionary *job){(void)key;testJob=job;return YES;}
#else
static BOOL SaveJob(NSString *key,NSDictionary *job){
    NSUserDefaults *d=NSUserDefaults.standardUserDefaults;
    if(job)[d setObject:job forKey:key];else [d removeObjectForKey:key];
    return [d synchronize]&&(job?[[d dictionaryForKey:key] isEqual:job]:![d objectForKey:key]);
}
#endif
// Call only after the potentially long destination hash pass. Check the named
// roots again after acquiring the policy lock, immediately before Trash.
static __attribute__((unused)) BOOL BackupReadyForTrash(NSString *source,NSString *dest,NSString *backup,
                                                       NSDictionary *original,NSArray *policy,
                                                       struct stat backupBefore,struct stat destBefore){
    if(Cancelled()||!ManifestMetadataMatches(original,ManifestMetadataOnly(backup,policy),NO))return NO;
    if(![SCLoadProtections() isEqual:policy]||Cancelled()||!MatchesLink(source,dest))return NO;
    struct stat current;
    return lstat(dest.fileSystemRepresentation,&current)==0&&SCTransferStableStat(destBefore,current)&&
        lstat(backup.fileSystemRepresentation,&current)==0&&SCTransferStableStat(backupBefore,current)&&
        !Cancelled();
}
static BOOL CopyVerified(NSString *from,NSString *to,NSDictionary *manifest,NSArray *policy,BOOL custom){
    int source=OpenLocalFolder(from.stringByDeletingLastPathComponent),target=OpenLocalFolder(to.stringByDeletingLastPathComponent);
    if(source<0||target<0){if(source>=0)close(source);if(target>=0)close(target);return NO;}
    struct stat base,dst,conflict;struct statfs fs;uint64_t total=0;
    for(NSDictionary *entry in manifest.allValues){uint64_t size=[entry[@"size"] unsignedLongLongValue];if(size>(UINT64_C(64)<<30)-total){total=UINT64_MAX;break;}total+=size;}
    BOOL ok=SCTransferWritableFilesystem(target)&&fstat(target,&dst)==0&&fstatfs(target,&fs)==0&&fs.f_bsize&&
        fs.f_bavail<=UINT64_MAX/fs.f_bsize&&total<=fs.f_bavail*(uint64_t)fs.f_bsize&&
        fstatat(source,from.lastPathComponent.fileSystemRepresentation,&base,AT_SYMLINK_NOFOLLOW)==0&&
        fstatat(target,to.lastPathComponent.fileSystemRepresentation,&conflict,AT_SYMLINK_NOFOLLOW)!=0&&errno==ENOENT;
    SCTransferBudget budget={0};
    if(ok)ok=SCTransferCopyAt(source,from.lastPathComponent.fileSystemRepresentation,target,to.lastPathComponent.fileSystemRepresentation,
        base,base.st_dev,dst.st_dev,0,&budget,^BOOL{return Cancelled();},@"",^BOOL(NSString *rel){
        NSString *s=rel.length?[from stringByAppendingPathComponent:rel]:from,*d=rel.length?[to stringByAppendingPathComponent:rel]:to;
        return manifest[rel]&&!SCPathIsProtected(s,policy)&& !SCPathIsProtected(d,policy)&&
            (!custom||CustomSourceAllowed(s,policy))&&[SCLoadProtections() isEqual:policy];
    });
    close(target);close(source);return ok&&budget.items==manifest.count;
}
static BOOL Unoccupied(NSString *path){
    struct stat st;return lstat(path.fileSystemRepresentation,&st)<0&&errno==ENOENT;
}
static NSString *TransferWithOptions(NSString *source,NSString *key,NSDictionary *job,NSInteger action,NSArray *policy,
                                     BOOL allowAdditions,SCMigrationBackupDiff *outDiff,NSUInteger *outAddedCount){
    (void)allowAdditions;
    if(outDiff)*outDiff=SCMigrationBackupInvalid;
    if(outAddedCount)*outAddedCount=0;
    NSString *uuid=job[@"uuid"],*dest=job[@"destination"];
    if(![uuid isKindOfClass:NSString.class]||![[NSUUID alloc]initWithUUIDString:uuid]||
       ![dest isKindOfClass:NSString.class]||![dest.lastPathComponent isEqual:[@"SysClean-" stringByAppendingString:uuid]]||
       !LocalFolder(source.stringByDeletingLastPathComponent)||!LocalFolder(dest.stringByDeletingLastPathComponent)||
       SCPathIsProtected(source,policy)||SCPathIsProtected(dest,policy)||![SCLoadProtections() isEqual:policy])
        return SCBilingual(@"路径、身份或保护设置无法确认。",@"Path, identity or protection check failed.");
    NSString *backup=[source stringByAppendingFormat:@".SysClean-%@",uuid];
    NSString *failure=SCBilingual(@"未完成。请检查访问权限、磁盘空间、目标文件系统、受保护文件、链接或正在变化的文件。文件内容及扩展属性必须验证一致。已有副本保留在原位。",@"Could not finish. Check permissions, disk space, destination filesystem, protections, links and changing files. Content and extended metadata must match. Existing copies were preserved.");
#ifndef SC_TRASH_TESTING
    if(!SCManagementAllowsOrdinaryMigration(NSThread.currentThread.threadDictionary[@"SCMigrationCancel"]?:[SCCancellationToken new]))return SCBilingual(@"无法确认设备不是组织管理状态。未移动任何文件。",@"Unmanaged device status could not be confirmed. Nothing was moved.");
    NSFileManager *fm=NSFileManager.defaultManager;
#endif
    NSString *rule=[source hasSuffix:@"/.npm/_cacache"]?@"rule:dev.npm":
        [source hasSuffix:@"/Library/Caches/pip"]?@"rule:dev.pip":nil;
    NSString *legacy=[rule isEqual:@"rule:dev.pip"]?@"rule:cache":@"rule:personal";
    for(NSString *entry in policy)if((rule&&[entry caseInsensitiveCompare:rule]==NSOrderedSame)||
        [entry caseInsensitiveCompare:legacy]==NSOrderedSame)return failure;
    for(NSString *root in @[source,backup]){
        if([dest.lowercaseString hasPrefix:[root.lowercaseString stringByAppendingString:@"/"]]||
           [root.lowercaseString hasPrefix:[dest.lowercaseString stringByAppendingString:@"/"]])return failure;
    }
    if(action==0||action==1){
        NSString *toParent=action==0?dest.stringByDeletingLastPathComponent:source.stringByDeletingLastPathComponent;
        int fd=OpenLocalFolder(toParent);BOOL supported=fd>=0&&SCTransferWritableFilesystem(fd);if(fd>=0)close(fd);
        if(!supported)return SCBilingual(@"目标文件系统无法验证完整的权限、ACL、时间戳和扩展属性；未开始复制。",@"The destination filesystem cannot verify full permissions, ACLs, timestamps and extended attributes; no copy was started.");
    }
    if(action==0){
        if(Cancelled()||!UnsynchronisedPath(source)||!UnsynchronisedPath(dest.stringByDeletingLastPathComponent)||
           ([key hasPrefix:@"SCMigration.Custom."]&&!CustomSourceAllowed(source,policy)))return failure;
        if(!Unoccupied(backup)||!Unoccupied(dest)||SCPathIsProtected(backup,policy)||
           [dest.lowercaseString hasPrefix:[source.lowercaseString stringByAppendingString:@"/"]])return failure;
        NSThread.currentThread.threadDictionary[@"SCMigrationCustom"]=@([key hasPrefix:@"SCMigration.Custom."]);
        NSDictionary *before=Manifest(source,policy);
        [NSThread.currentThread.threadDictionary removeObjectForKey:@"SCMigrationCustom"];
        NSUInteger itemCount=0;uint64_t logicalBytes=0;
        NSString *manifestDigest=before?CanonicalManifestDigest(before,&itemCount,&logicalBytes):nil;
        if(!before||!manifestDigest||!SaveJob(key,job))return failure;
        if(!CopyVerified(source,dest,before,policy,[key hasPrefix:@"SCMigration.Custom."])||!ManifestEquivalent(before,Manifest(dest,policy))||
           !ManifestMetadataMatches(before,ManifestMetadataOnly(source,policy),NO)||![SCLoadProtections() isEqual:policy]||
           Cancelled()||!MoveExclusive(source,backup))return failure;
        NSDictionary *backupMeta=ManifestMetadataOnly(backup,policy);
        if(!ManifestMetadataMatches(before,backupMeta,YES)||!ManifestRootSameObject(before,backupMeta)||symlink(dest.fileSystemRepresentation,source.fileSystemRepresentation)!=0){
            MoveExclusive(backup,source);return failure;
        }
        NSMutableDictionary *active=[job mutableCopy];
        active[@"active"]=@YES;
        active[@"manifestVersion"]=@1;
        active[@"backupManifestDigest"]=manifestDigest;
        active[@"backupRootIdentity"]=backupMeta[@""][@"identity"];
        active[@"backupItemCount"]=@(itemCount);
        active[@"backupLogicalBytes"]=@(logicalBytes);
        if(!SaveJob(key,active))return failure;
        return SCBilingual(@"迁移已完成。原路径指向目标，原目录作为备份保留。确认工作正常后，可在此核对并将备份移入废纸篓。",@"Migrated. The original path now links to the destination. After testing, return here to verify and trash the backup.");
    }
    if(action==1){
        // A restore interrupted after moving the link must never revert to stale backup data.
        NSString *oldLink=[source stringByAppendingFormat:@".restore-%@.link",uuid];
        if(!Unoccupied(oldLink)){
            if(!MatchesLink(oldLink,dest)||SCPathIsProtected(oldLink,policy))return failure;
            if(Unoccupied(source)){
                if(!MoveExclusive(oldLink,source))return failure;
            }else{
                NSDictionary *current=Manifest(source,policy);
                if(!current||!ManifestEquivalent(current,Manifest(dest,policy))||!MatchesLink(oldLink,dest)||!SaveJob(key,nil))return failure;
                return SCBilingual(@"恢复已完成，保留目标副本及旧链接供人工复核。",@"Restore complete. Destination and old link retained for manual review.");
            }
        }
        // Recover a crash between the two exclusive namespace changes.
        if(Unoccupied(source)&&[job[@"active"] isEqual:@YES]){
            if(!Manifest(dest,policy)||![SCLoadProtections() isEqual:policy]||
               symlink(dest.fileSystemRepresentation,source.fileSystemRepresentation)!=0)return failure;
        }
        if(Unoccupied(source)&&Manifest(backup,policy)&&MoveExclusive(backup,source)){
            SaveJob(key,nil);return SCBilingual(@"已恢复原目录，目标副本保留。",@"Original directory restored. Destination retained.");
        }
        if(!MatchesLink(source,dest)){
            if(Manifest(source,policy)&&[job[@"active"] isEqual:@YES]){
                NSDictionary *restored=Manifest(source,policy);
                if(!restored||!ManifestEquivalent(restored,Manifest(dest,policy))||!SaveJob(key,nil))return failure;
                return SCBilingual(@"已确认恢复完成。",@"Restore verified.");
            }
            if(Manifest(source,policy)&&Unoccupied(backup)){
                SaveJob(key,nil);return SCBilingual(@"原目录未切换，已结束待处理记录。目标副本保留。",@"The original directory was not switched. Pending record cleared. Destination retained.");
            }
            return failure;
        }
        NSDictionary *now=Manifest(dest,policy);if(!now)return failure;
        NSString *staging=[source stringByAppendingFormat:@".restore-%@",NSUUID.UUID.UUIDString];
        if(SCPathIsProtected(oldLink,policy)||SCPathIsProtected(staging,policy))return failure;
        if(!CopyVerified(dest,staging,now,policy,NO)||!ManifestEquivalent(now,Manifest(staging,policy))||
           !ManifestMetadataMatches(now,ManifestMetadataOnly(dest,policy),NO)||![SCLoadProtections() isEqual:policy]||
           !MatchesLink(source,dest)||Cancelled()||!MoveExclusive(source,oldLink))return failure;
        if(!MatchesLink(oldLink,dest)||!MoveExclusive(staging,source)){MoveExclusive(oldLink,source);return failure;}
        if(!MatchesLink(oldLink,dest)||!SaveJob(key,nil))return failure;
        return SCBilingual(@"已按目标当前内容恢复原路径。目标、已有备份及旧链接均保留。",@"Original path restored with current data. Destination, any backup and old link were retained.");
    }
#ifndef SC_TRASH_TESTING
    if(action==2&&MatchesLink(source,dest)){
        struct stat before,after;
        if(lstat(backup.fileSystemRepresentation,&before)!=0||!(S_ISDIR(before.st_mode)||S_ISREG(before.st_mode)))return failure;
        NSURL *trashed=nil;
        NSDictionary *original=Manifest(backup,policy);
        if(!original)return failure;
        BOOL hasBaseline=NO;
        if(!BackupMatchesRecordedBaseline(job,original,&hasBaseline)){
            if(outDiff)*outDiff=SCMigrationBackupChanged;
            return SCBilingual(@"原备份内容或身份已与迁移完成时记录的基准不一致，已阻止回收并保留备份。",@"The original backup content or identity no longer matches the recorded migration baseline; recycling was blocked and the backup was preserved.");
        }
        NSDictionary *destManifest=Manifest(dest,policy);
        NSUInteger added=0,missing=0,modified=0;
        SCMigrationBackupDiff diff=CompareBackupToDestination(original,destManifest,&added,&missing,&modified);
        if(outDiff)*outDiff=diff;
        if(outAddedCount)*outAddedCount=added;
        if(diff==SCMigrationBackupMissingInDest){
            return [NSString stringWithFormat:SCBilingual(@"目标目录缺少 %lu 个原备份中的项目，已保留备份。",@"Destination is missing %lu original items from the backup; backup was preserved."),(unsigned long)missing];
        }
        if(diff==SCMigrationBackupModified){
            return [NSString stringWithFormat:SCBilingual(@"目标目录中有 %lu 个原备份项目已被修改，已保留备份。",@"Destination has %lu modified original items from the backup; backup was preserved."),(unsigned long)modified];
        }
        if(diff==SCMigrationBackupInvalid)return failure;
        if(diff==SCMigrationBackupDestAdditionsOnly&&!hasBaseline){
            return SCBilingual(@"该历史迁移记录未保存备份基准摘要，仅在目标与备份完全一致时才允许回收，已保留备份。",@"This legacy migration record has no saved backup baseline digest; recycling is only allowed on an exact match, so the backup was preserved.");
        }
        if(diff==SCMigrationBackupDestAdditionsOnly&&!allowAdditions){
            return [NSString stringWithFormat:SCBilingual(@"目标目录完整包含全部原文件，且新增 %lu 项。需要再次确认后才会将原备份移入废纸篓。",@"Destination contains all original files intact plus %lu new items. Explicit second confirmation is required before moving the original backup to Trash."),(unsigned long)added];
        }
        if(![SCLoadProtections() isEqual:policy]||!MatchesLink(source,dest)||
           lstat(backup.fileSystemRepresentation,&after)!=0||
           before.st_dev!=after.st_dev||before.st_ino!=after.st_ino)return failure;
        if(Cancelled())return failure;
        SCTrashJournalTransaction *tx=SCTrashJournalBegin(uuid,backup,NULL);if(!tx)return failure;
        struct stat destBefore;
        BOOL haveDest=lstat(dest.fileSystemRepresentation,&destBefore)==0;
        NSDictionary *freshDest=haveDest?Manifest(dest,policy):nil;
        SCMigrationBackupDiff reDiff=CompareBackupToDestination(original,freshDest,NULL,NULL,NULL);
        BOOL diffAllowed=(reDiff==SCMigrationBackupExactMatch)||(allowAdditions&&hasBaseline&&reDiff==SCMigrationBackupDestAdditionsOnly);
        if(!haveDest||!diffAllowed||!BackupReadyForTrash(source,dest,backup,original,policy,before,destBefore)){
            SCTrashJournalFinish(tx,@"failed",0,NULL);return failure;
        }
        if(![fm trashItemAtURL:[NSURL fileURLWithPath:backup] resultingItemURL:&trashed error:NULL]||
           !Unoccupied(backup)||!trashed.isFileURL||lstat(trashed.path.fileSystemRepresentation,&after)!=0||
           before.st_dev!=after.st_dev||before.st_ino!=after.st_ino){
            SCTrashJournalFinish(tx,@"uncertain",0,NULL);
            return SCBilingual(@"无法确认备份移动结果，请核对原路径与废纸篓。",@"Backup move unverified. Check the original path and Trash.");
        }
        if(!SCRecoveryRecord(backup,trashed.path,uuid)){
            SCTrashJournalFinish(tx,@"uncertain",0,NULL);
            return SCBilingual(@"备份已移入废纸篓，但未能保存原位置。请在 Finder 中检查。",@"Backup moved to Trash, but its original location was not saved. Check Finder.");
        }
        uint64_t bytes=0;for(NSDictionary *node in original.allValues)bytes+=[node[@"size"] unsignedLongLongValue];
        if(!SCTrashJournalFinish(tx,@"moved",bytes,NULL))return SCBilingual(@"备份已移入废纸篓；最终日志未确认。请核对恢复记录。",@"Backup moved to Trash; final journal unconfirmed. Review recovery records.");
        return reDiff==SCMigrationBackupDestAdditionsOnly?
            SCBilingual(@"已将核对一致的原备份移入废纸篓；目标中的新增项目已保留。",@"Verified original backup moved to Trash; new items in destination were preserved."):
            SCBilingual(@"已将核对一致的备份移入废纸篓。",@"Verified backup moved to Trash.");
    }
#endif
    return failure;
}
static __attribute__((unused)) NSString *Transfer(NSString *source,NSString *key,NSDictionary *job,NSInteger action,NSArray *policy){
    return TransferWithOptions(source,key,job,action,policy,NO,NULL,NULL);
}
@interface SCMigrationCancelTarget : NSObject
@property(nonatomic,strong) SCCancellationToken *token;
- (void)cancel:(id)sender;
@end
@implementation SCMigrationCancelTarget
- (void)cancel:(id)sender { [self.token cancel]; [sender setEnabled:NO]; }
@end
static void Message(NSString *s){NSAlert *a=[NSAlert new];a.messageText=s;[a runModal];}
void SCShowMigration(NSWindow *parent,void (^refresh)(void)){
    NSString *home=SCCurrentHome();NSArray *policy=SCLoadProtections();
    if(!home||!policy){Message(SCBilingual(@"无法核验保护设置。",@"Cannot verify protection settings."));return;}
    NSAlert *pick=[NSAlert new];
    pick.messageText=SCBilingual(@"迁移目录或恢复原位置",@"Move a directory or restore it");
    pick.informativeText=SCBilingual(@"关闭正在使用目录的应用。迁移将复制并逐文件核对内容、权限、ACL、修改与创建时间及扩展属性，再用符号链接指向目标。目标必须为启用所有权的 APFS/HFS 本地卷并保持连接。访问时间可能随读取变化。",@"Close apps using this folder. Migration verifies file content, permissions, ACL, modification and creation times, and extended attributes before redirecting the original path with a symbolic link. Destination must be a local APFS/HFS volume with ownership enabled. Keep it connected; access times can change on reads.");
    NSPopUpButton *popup=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(0,0,370,28) pullsDown:NO];
    NSArray *folders=@[@"Downloads",@".npm/_cacache",@"Library/Caches/pip"];
    [popup addItemsWithTitles:folders];
    [popup addItemWithTitle:SCBilingual(@"选择其他文件或目录…",@"Choose another file or folder…")];
    [popup addItemWithTitle:SCBilingual(@"管理自选迁移记录…",@"Manage custom migrations…")];
    [popup addItemWithTitle:SCBilingual(@"应用管理选项…",@"App-managed storage options…")];
    pick.accessoryView=popup;
    [pick addButtonWithTitle:SCBilingual(@"继续",@"Continue")];[pick addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    if([pick runModal]!=NSAlertFirstButtonReturn)return;
    NSInteger choice=popup.indexOfSelectedItem;
    if(choice==5){
        Message(SCBilingual(@"对于 Xcode，请使用 Xcode 设置和 Apple 文档管理下载与模拟器；对于照片，请使用照片 App 和 Apple 的照片图库迁移指南；对于 Docker，请使用 Docker Desktop 设置中的磁盘映像位置。迁移前请退出相关应用并备份。", @"For Xcode, use Xcode settings and Apple documentation to manage downloads and simulators. For Photos, use Photos and Apple's library migration guide. For Docker, use Docker Desktop settings to change the disk image location. Quit the app and back up first."));return;
    }
    NSString *source=nil,*key=nil;
    NSUserDefaults *defaults=NSUserDefaults.standardUserDefaults;
    if(choice<3){NSString *folder=folders[choice];source=[home stringByAppendingPathComponent:folder];key=[@"SCMigration." stringByAppendingString:folder];}
    else if(choice==3){
        NSOpenPanel *picker=[NSOpenPanel openPanel];picker.canChooseDirectories=YES;picker.canChooseFiles=YES;picker.allowsMultipleSelection=NO;
        picker.message=SCBilingual(@"选择普通文件或目录。请勿选择应用管理的资料库。",@"Choose an ordinary file or folder, not an app-managed library.");
        if([picker runModal]!=NSModalResponseOK)return;
        source=picker.URL.path;
        for(NSString *existingKey in defaults.dictionaryRepresentation){
            if([existingKey hasPrefix:@"SCMigration.Custom."]&&[defaults.dictionaryRepresentation[existingKey] isKindOfClass:NSDictionary.class]&&[defaults.dictionaryRepresentation[existingKey][@"source"] isEqual:source]){key=existingKey;break;}
        }
        if(!key)key=[@"SCMigration.Custom." stringByAppendingString:NSUUID.UUID.UUIDString];
    }else{
        NSMutableArray *keys=[NSMutableArray array];
        for(NSString *candidate in defaults.dictionaryRepresentation)if([candidate hasPrefix:@"SCMigration.Custom."]&&[defaults.dictionaryRepresentation[candidate] isKindOfClass:NSDictionary.class]&&[defaults.dictionaryRepresentation[candidate][@"source"] isKindOfClass:NSString.class])[keys addObject:candidate];
        [keys sortUsingSelector:@selector(compare:)];
        if(!keys.count){Message(SCBilingual(@"没有自选迁移记录。",@"No custom migration records."));return;}
        NSAlert *records=[NSAlert new];records.messageText=SCBilingual(@"选择迁移记录",@"Choose a migration record");
        NSPopUpButton *list=[[NSPopUpButton alloc]initWithFrame:NSMakeRect(0,0,420,28) pullsDown:NO];
        for(NSString *candidate in keys)[list addItemWithTitle:[defaults dictionaryForKey:candidate][@"source"]];
        records.accessoryView=list;[records addButtonWithTitle:SCBilingual(@"继续",@"Continue")];[records addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
        if([records runModal]!=NSAlertFirstButtonReturn)return;
        key=keys[list.indexOfSelectedItem];source=[defaults dictionaryForKey:key][@"source"];
    }
    NSDictionary *job=[defaults dictionaryForKey:key];
    NSInteger action=0;
    if(!job){
        NSOpenPanel *panel=[NSOpenPanel openPanel];panel.canChooseDirectories=YES;panel.canChooseFiles=NO;
        panel.message=SCBilingual(@"选择本地目标父目录。程序会创建独立子目录。",@"Choose a local parent folder for the new destination directory.");
        if([panel runModal]!=NSModalResponseOK||!panel.URL.path.length)return;
        NSString *uuid=NSUUID.UUID.UUIDString;
        job=@{@"uuid":uuid,@"source":source,@"destination":[panel.URL.path stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:uuid]]};
    }else{
        NSAlert *pending=[NSAlert new];pending.messageText=SCBilingual(@"已有迁移记录",@"Existing migration");
        pending.informativeText=[NSString stringWithFormat:@"%@\n→ %@\n%@",source,job[@"destination"],
            SCBilingual(@"回滚会恢复目标当前内容并保留副本。只有内容一致时才允许移除旧备份。",@"Restore copies back current data. Only a verified identical backup can be moved to Trash.")];
        [pending addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[pending addButtonWithTitle:SCBilingual(@"恢复原路径",@"Restore")];
        [pending addButtonWithTitle:SCBilingual(@"核对并回收备份",@"Verify and trash backup")];
        NSModalResponse answer=[pending runModal];if(answer!=NSAlertSecondButtonReturn&&answer!=NSAlertThirdButtonReturn)return;
        action=answer==NSAlertSecondButtonReturn?1:2;
    }
    NSAlert *confirm=[NSAlert new];
    confirm.messageText=action==0?SCBilingual(@"确认迁移并切换目录？",@"Migrate and redirect this folder?"):
        action==1?SCBilingual(@"确认恢复原目录？",@"Restore this folder?"):SCBilingual(@"确认将旧备份移入废纸篓？",@"Move the old backup to Trash?");
    confirm.informativeText=[NSString stringWithFormat:@"%@\n%@\n%@.SysClean-%@",source,job[@"destination"],source,job[@"uuid"]];
    [confirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];[confirm addButtonWithTitle:SCBilingual(@"确认",@"Confirm")];
    if([confirm runModal]!=NSAlertSecondButtonReturn)return;
    NSAlert *wait=[NSAlert new];wait.messageText=SCBilingual(@"正在核验并处理文件…",@"Verifying and processing files…");
    NSProgressIndicator *spinner=[[NSProgressIndicator alloc]initWithFrame:NSMakeRect(0,0,350,20)];
    spinner.indeterminate=YES;[spinner startAnimation:nil];wait.accessoryView=spinner;
    SCCancellationToken *token=[SCCancellationToken new];
    SCMigrationCancelTarget *cancelTarget=[SCMigrationCancelTarget new];cancelTarget.token=token;
    NSButton *cancelButton=[wait addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
    cancelButton.target=cancelTarget;cancelButton.action=@selector(cancel:);
    [wait beginSheetModalForWindow:parent completionHandler:nil];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{
        NSThread.currentThread.threadDictionary[@"SCMigrationCancel"]=token;
        SCMigrationBackupDiff diff=SCMigrationBackupInvalid;
        NSUInteger addedCount=0;
        NSString *result=TransferWithOptions(source,key,job,action,policy,NO,&diff,&addedCount);
        [NSThread.currentThread.threadDictionary removeObjectForKey:@"SCMigrationCancel"];
        if(token.cancelled)result=[result stringByAppendingString:SCBilingual(@"\n已请求取消；请查看迁移记录并保留现有副本。",@"\nCancellation requested; review the migration record and retain existing copies.")];
        BOOL needsConfirmation=action==2&&diff==SCMigrationBackupDestAdditionsOnly&&JobHasRecordedBaseline(job);
        if(!needsConfirmation||token.cancelled){
            SCAppendHistory(@{@"page":@"空间迁移",@"path":source,@"timestamp":NSDate.date.description,@"result":result},NULL);
        }
        dispatch_async(dispatch_get_main_queue(),^{
            (void)cancelTarget;[parent endSheet:wait.window];
            if(needsConfirmation&&!token.cancelled){
                NSAlert *secondConfirm=[NSAlert new];
                secondConfirm.messageText=SCBilingual(@"目标目录包含新增项目，是否仍回收原备份？",@"Destination contains new items. Still move original backup to Trash?");
                secondConfirm.informativeText=[NSString stringWithFormat:SCBilingual(@"原备份中的全部文件在目标目录中均已核对一致且未修改。目标目录新增了 %lu 项；若继续，仅将原备份移入废纸篓，目标中的新增项目会保留。",@"All original files from the backup are verified identical and unmodified in the destination. The destination has %lu new items; if you continue, only the original backup will be moved to Trash while destination additions remain."),(unsigned long)addedCount];
                [secondConfirm addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
                [secondConfirm addButtonWithTitle:SCBilingual(@"仍回收原备份",@"Trash original backup")];
                if([secondConfirm runModal]!=NSAlertSecondButtonReturn){
                    if(refresh)refresh();
                    return;
                }
                NSAlert *wait2=[NSAlert new];wait2.messageText=SCBilingual(@"正在重新核验并回收备份…",@"Re-verifying and trashing backup…");
                NSProgressIndicator *spinner2=[[NSProgressIndicator alloc]initWithFrame:NSMakeRect(0,0,350,20)];
                spinner2.indeterminate=YES;[spinner2 startAnimation:nil];wait2.accessoryView=spinner2;
                SCCancellationToken *token2=[SCCancellationToken new];
                SCMigrationCancelTarget *cancelTarget2=[SCMigrationCancelTarget new];cancelTarget2.token=token2;
                NSButton *cancelButton2=[wait2 addButtonWithTitle:SCBilingual(@"取消",@"Cancel")];
                cancelButton2.target=cancelTarget2;cancelButton2.action=@selector(cancel:);
                [wait2 beginSheetModalForWindow:parent completionHandler:nil];
                dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY,0),^{@autoreleasepool{
                    NSThread.currentThread.threadDictionary[@"SCMigrationCancel"]=token2;
                    NSString *result2=TransferWithOptions(source,key,job,action,policy,YES,NULL,NULL);
                    [NSThread.currentThread.threadDictionary removeObjectForKey:@"SCMigrationCancel"];
                    if(token2.cancelled)result2=[result2 stringByAppendingString:SCBilingual(@"\n已请求取消；请查看迁移记录并保留现有副本。",@"\nCancellation requested; review the migration record and retain existing copies.")];
                    SCAppendHistory(@{@"page":@"空间迁移",@"path":source,@"timestamp":NSDate.date.description,@"result":result2},NULL);
                    dispatch_async(dispatch_get_main_queue(),^{
                        (void)cancelTarget2;[parent endSheet:wait2.window];if(refresh)refresh();Message(result2);
                    });
                }});
                return;
            }
            if(refresh)refresh();Message(result);
        });
    }});
}
