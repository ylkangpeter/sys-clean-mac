#import "SCCommandLine.h"
#import "SCMetadataAnalyzer.h"
#import "SCVolumeSnapshots.h"
#import "SCInspection.h"
#import "SCPackageInventory.h"
#import "SCSystemStorageDiagnostics.h"
#import "SCExtraDiagnostics.h"
#import "SCManagementInspector.h"
#import "SCDeveloperInventory.h"
#import "SCStorage.h"
#import "SCLanguage.h"
#import "SCLocalization.h"
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <unistd.h>

// CLI output never contains in-process authorization objects, per-row file
// identities, plan IDs, commands or unreviewed nested dictionaries. A
// snapshot includes the schema's numeric root identity for comparison only.
// Paths/names explicitly
// requested by the user remain private local output; no history writes occur.
static const NSUInteger CLIPathLimit=16384,CLIOutputLimit=8*1024*1024,CLISnapshotLimit=4*1024*1024;
static const NSUInteger CLIDiagnosticsLimit=300,CLIArgumentLimit=64;
typedef NS_ENUM(int,CLIExit){CLIExitSuccess=0,CLIExitIncomplete=1,CLIExitArguments=2,CLIExitCancelled=130};
static volatile sig_atomic_t CLISignal=0;
static void CLICancelSignal(int sig){(void)sig;CLISignal=1;}

BOOL SCCommandLineRequested(int argc,const char *argv[]){
    if(argc<=1)return NO;
    // LaunchServices on older releases may pass exactly one synthetic -psn_.
    if(argc==2&&argv[1]&&strncmp(argv[1],"-psn_",5)==0){
        const char *p=argv[1]+5;BOOL first=NO,second=NO;
        while(*p>='0'&&*p<='9'){first=YES;p++;}
        if(first&&*p=='_'){p++;while(*p>='0'&&*p<='9'){second=YES;p++;}if(second&&!*p)return NO;}
    }
    return YES;
}
static NSArray<NSString *> *CLIPathParts(NSString *path){
    if(![path isKindOfClass:NSString.class]||![path hasPrefix:@"/"]||path.length>CLIPathLimit||
        [path rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound)return nil;
    if([path isEqual:@"/"])return @[];
    NSArray *parts=[[path substringFromIndex:1] componentsSeparatedByString:@"/"];
    if(!parts.count||parts.count>64)return nil;
    for(NSString *part in parts){
        if(!part.length||[part isEqual:@"."]||[part isEqual:@".."]||
            ![part dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO]||
            [part lengthOfBytesUsingEncoding:NSUTF8StringEncoding]>255)return nil;
    }
    return [parts copy];
}
static NSNumber *CLIUnsigned(NSString *text){
    if(![text isKindOfClass:NSString.class]||!text.length||text.length>6)return nil;
    NSUInteger value=0;
    for(NSUInteger i=0;i<text.length;i++){
        unichar c=[text characterAtIndex:i];if(c<'0'||c>'9')return nil;
        value=value*10+(NSUInteger)(c-'0');if(value>102400)return nil;
    }
    return @(value);
}
static NSDictionary *CLIParse(NSArray<NSString *> *args,NSString **error){
    *error=nil;
    if(![args isKindOfClass:NSArray.class]||!args.count||args.count>CLIArgumentLimit){*error=SCL(@"cli.invalid_args");return nil;}
    NSSet *commands=[NSSet setWithArray:@[@"--scan",@"--clean",@"--snapshot",@"--diff",@"--duplicates",@"--apps",@"--startup",@"--security-audit",@"--self-test",@"--help"]];
    NSSet *valueFlags=[NSSet setWithArray:@[@"--target",@"--category",@"--min-mib",@"--filter"]];
    NSSet *boolFlags=[NSSet setWithArray:@[@"--json",@"--verify-content",@"--fixed-scope",@"--dry-run"]];
    NSMutableDictionary *opts=[NSMutableDictionary dictionary];NSMutableArray *positions=[NSMutableArray array];
    NSString *command=nil;
    for(NSUInteger i=0;i<args.count;i++){
        NSString *arg=args[i];
        if(![arg isKindOfClass:NSString.class]||!arg.length||arg.length>CLIPathLimit+32||
           [arg rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound){*error=SCL(@"cli.invalid_args");return nil;}
        if([commands containsObject:arg]){
            if(command){*error=SCL(@"cli.one_command");return nil;}
            command=[arg substringFromIndex:2];continue;
        }
        if([boolFlags containsObject:arg]){
            if(opts[arg]){*error=SCL(@"cli.duplicate_flag");return nil;}opts[arg]=@YES;continue;
        }
        NSRange equal=[arg rangeOfString:@"="];
        NSString *flag=equal.location==NSNotFound?arg:[arg substringToIndex:equal.location];
        if([valueFlags containsObject:flag]){
            if(opts[flag]){*error=SCL(@"cli.duplicate_flag");return nil;}
            NSString *value=nil;
            if(equal.location!=NSNotFound)value=[arg substringFromIndex:equal.location+1];
            else if(i+1<args.count)value=args[++i];
            if(!value.length||[value hasPrefix:@"--"]||value.length>CLIPathLimit||
                [value rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location!=NSNotFound){*error=SCL(@"cli.missing_value");return nil;}
            opts[flag]=value;continue;
        }
        if([arg hasPrefix:@"-"]){*error=SCL(@"cli.unknown_flag");return nil;}
        [positions addObject:arg];
    }
    if(!command){*error=SCL(@"cli.one_command");return nil;}
    BOOL scan=[command isEqual:@"scan"],clean=[command isEqual:@"clean"],snapshot=[command isEqual:@"snapshot"],dup=[command isEqual:@"duplicates"],diff=[command isEqual:@"diff"],apps=[command isEqual:@"apps"];
    NSString *category=opts[@"--category"]?:@"space";
    BOOL fixed=(scan||clean)&&[@[@"cleanup",@"development",@"system"] containsObject:category];
    if(clean&&(![opts[@"--dry-run"] boolValue]||!opts[@"--category"]||![@[@"cleanup",@"large-files"] containsObject:category])){
        *error=SCL(@"cli.clean_dry_run_required");return nil;
    }
    if((opts[@"--dry-run"]&&!clean)||(opts[@"--category"]&&!(scan||clean))||(opts[@"--verify-content"]&&!dup)||
        (opts[@"--filter"]&&!apps)||(opts[@"--fixed-scope"]&&!fixed)||
        (opts[@"--min-mib"]&&!(dup||((scan||clean)&&([category isEqual:@"large-files"]||[category isEqual:@"duplicates"]))))||
        (opts[@"--target"]&&!(scan||clean||snapshot||dup))){*error=SCL(@"cli.incompatible_flag");return nil;}
    if(scan&&![@[@"space",@"large-files",@"duplicates",@"cleanup",@"development",@"system"] containsObject:category]){
        *error=SCL(@"cli.invalid_category");return nil;
    }
    if(fixed){
        if(![opts[@"--fixed-scope"] boolValue]||opts[@"--target"]){*error=SCL(@"cli.fixed_scope_required");return nil;}
    }else if(scan||clean||snapshot||dup){
        if(!CLIPathParts(opts[@"--target"])){*error=SCL(@"cli.target_required");return nil;}
    }
    if(diff){
        if(positions.count!=2){*error=SCL(@"cli.diff_paths");return nil;}
        for(NSString *p in positions)if(!CLIPathParts(p).count||
            ![@[@"json",@"scsnap"] containsObject:p.pathExtension.lowercaseString]){*error=SCL(@"cli.diff_paths");return nil;}
    }else if(positions.count){*error=SCL(@"cli.unexpected_position");return nil;}
    NSNumber *min=opts[@"--min-mib"]?CLIUnsigned(opts[@"--min-mib"]):@([category isEqual:@"large-files"]?100:1);
    if(!min){*error=SCL(@"cli.invalid_minimum");return nil;}
    if(opts[@"--filter"]&&[opts[@"--filter"] length]>1024){*error=SCL(@"cli.invalid_filter");return nil;}
    NSMutableDictionary *out=[opts mutableCopy];out[@"command"]=command;out[@"category"]=category;
    out[@"minimumMiB"]=min;out[@"positions"]=[positions copy];return [out copy];
}

static NSDictionary *CLIError(NSString *command,NSString *code,NSString *message,CLIExit status){
    return @{@"schemaVersion":@1,@"command":command?:@"unknown",@"readOnly":@YES,@"status":status==CLIExitCancelled?@"cancelled":@"error",
        @"partial":@YES,@"cancelled":(status==CLIExitCancelled?@YES:@NO),@"result":@{},@"diagnosticCount":@0,@"diagnostics":@[],
        @"error":@{@"code":code,@"message":message?:@""}};
}
static NSDictionary *CLIEnvelope(NSString *command,NSDictionary *result,BOOL partial,BOOL cancelled,
    NSUInteger count,NSArray *diagnostics){
    return @{@"schemaVersion":@1,@"command":command,@"readOnly":@YES,
        @"status":cancelled?@"cancelled":partial?@"partial":@"complete",@"partial":(partial||cancelled?@YES:@NO),
        @"cancelled":(cancelled?@YES:@NO),@"result":result?:@{},@"diagnosticCount":@(count),@"diagnostics":diagnostics?:@[]};
}
static int CLIWrite(NSDictionary *value,BOOL compact,int status){
    NSJSONWritingOptions options=NSJSONWritingSortedKeys|(compact?0:NSJSONWritingPrettyPrinted);
    NSData *data=[NSJSONSerialization dataWithJSONObject:value options:options error:NULL];
    if(!data)return CLIExitIncomplete;
    if(fwrite(data.bytes,1,data.length,stdout)!=data.length||fputc('\n',stdout)==EOF||fflush(stdout)!=0)return CLIExitIncomplete;
    return status;
}
static NSArray<NSString *> *CLIUsage(void){
    return @[
        @"--help [--json]",
        @"--scan --target=/absolute/directory [--category=space|large-files|duplicates] [--min-mib=N] [--json]",
        @"--scan --category=cleanup|development|system --fixed-scope [--json]",
        @"--clean --dry-run --category=cleanup --fixed-scope [--json]",
        @"--clean --dry-run --category=large-files --target=/absolute/directory [--min-mib=N] [--json]",
        @"--snapshot --target=/absolute/directory [--json]",
        @"--diff /absolute/old.json /absolute/new.json [--json]",
        @"--duplicates --target=/absolute/directory [--min-mib=N] [--verify-content] [--json]",
        @"--apps [--filter=TEXT] [--json]",
        @"--startup [--json]",
        @"--security-audit [--json]",
        @"--self-test [--json]",
        @"snapshot create|list|compare [--directory /path] [--days N] [--json]",
        @"scan|clean --rule NAME [--dry-run] [--json]",
        @"scan [--quick|--full|--category NAME] [--directory /path] [--json]",
        @"trash list [--batch UUID] [--json] | trash preview | trash empty | trash delete --file /absolute/path",
        @"--scan <cleanup|space|large|duplicates|dev|apps|startup|system> [--directory /path] [--json]",
        @"--scan --directory /absolute/path [--json]",
        @"--clean <cleanup|large|duplicates|dev> --file /absolute/path [--file ...] [--directory /path] [--yes | --dry-run] [--json]"
    ];
}
static NSDictionary *CLIProjectRow(NSDictionary *row){
    if(![row isKindOfClass:NSDictionary.class])return nil;
    NSMutableDictionary *out=[NSMutableDictionary dictionary];
    for(NSString *key in @[@"name",@"path",@"category",@"status",@"detail",@"risk",@"bundleID",@"ruleID",@"version",@"versionGroup",@"architecture",@"scope"]){
        id value=row[key];if([value isKindOfClass:NSString.class]&&[value length]<=CLIPathLimit)out[key]=value;
    }
    for(NSString *key in @[@"bytes",@"allocated",@"fileCount",@"groupNumber",@"oldBytes",@"deltaBytes",@"hotspot",@"duplicateVerified",@"partial",@"observed"]){
        id value=row[key];if([value isKindOfClass:NSNumber.class])out[key]=value;
    }
    NSDate *date=row[@"modified"];
    if([date isKindOfClass:NSDate.class]){NSISO8601DateFormatter *f=[NSISO8601DateFormatter new];out[@"modified"]=[f stringFromDate:date];}
    // This program does not export any authorization/preview flags.
    return [out copy];
}
static NSArray *CLIProjectRows(NSArray *input,NSUInteger *omitted){
    NSMutableArray *rows=[NSMutableArray array];NSUInteger total=0;
    *omitted=0;
    if(![input isKindOfClass:NSArray.class]){*omitted=1;return @[];}
    for(NSDictionary *entry in input) @autoreleasepool {
        NSDictionary *projected=CLIProjectRow(entry);
        NSData *encoded=projected?[NSJSONSerialization dataWithJSONObject:projected options:0 error:NULL]:nil;
        if(!encoded||encoded.length>CLIOutputLimit-total||rows.count>=20000){(*omitted)++;continue;}
        [rows addObject:projected];total+=encoded.length;
    }
    return [rows copy];
}
static NSDictionary *CLIProjectMetadata(NSDictionary *raw,BOOL verified,NSUInteger *omitted){
    NSMutableDictionary *result=[NSMutableDictionary dictionary];
    for(NSString *key in @[@"logicalBytes",@"allocatedBytes",@"uniqueFiles",@"visited",@"skipped",@"omitted",@"contentReadBytes"]){
        id value=raw[key];result[key]=[value isKindOfClass:NSNumber.class]?value:@0;
    }
    result[@"scope"]=[raw[@"scope"] isKindOfClass:NSString.class]?raw[@"scope"]:@"";
    result[@"metadataOnly"]=verified?@NO:@YES;
    if(verified)result[@"verificationScope"]=@"eligible-user-owned-ordinary-files-only";
    result[@"rows"]=CLIProjectRows(raw[@"rows"],omitted);
    result[@"cliOmittedRows"]=@(*omitted);
    NSDictionary *category=raw[@"categoryLogicalBytes"];
    NSMutableDictionary *size=[NSMutableDictionary dictionary];
    for(NSString *key in @[@"apps",@"images",@"video",@"audio",@"documents",@"archive",@"other"]){
        id value=[category isKindOfClass:NSDictionary.class]?category[key]:nil;
        if([value isKindOfClass:NSNumber.class])size[key]=value;
    }
    result[@"categoryLogicalBytes"]=[size copy];
    return [result copy];
}

// Explicitly selected snapshot file only. Path components are checked without
// standardizing or following links; all directory FDs remain pinned until
// after the bounded read. No arbitrary JSON file is interpreted as a command.
static BOOL CLISameNode(struct stat a,struct stat b){
    return a.st_dev==b.st_dev&&a.st_ino==b.st_ino&&a.st_mode==b.st_mode&&a.st_uid==b.st_uid&&a.st_gid==b.st_gid;
}
static BOOL CLISameFile(struct stat a,struct stat b){
    return CLISameNode(a,b)&&a.st_size==b.st_size&&a.st_nlink==b.st_nlink&&a.st_flags==b.st_flags&&
        a.st_mtimespec.tv_sec==b.st_mtimespec.tv_sec&&a.st_mtimespec.tv_nsec==b.st_mtimespec.tv_nsec&&
        a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec&&a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec;
}
static BOOL CLILocal(int fd){struct statfs s;return fstatfs(fd,&s)==0&&(s.f_flags&MNT_LOCAL);}
static BOOL CLIPinned(int *fds,struct stat *saved,NSUInteger count,NSArray<NSString *> *parts){
    for(NSUInteger i=0;i<count;i++){
        struct stat live,named;
        if(fds[i]<0||fstat(fds[i],&live)!=0||!CLISameNode(live,saved[i])||!S_ISDIR(live.st_mode)||!CLILocal(fds[i]))return NO;
        if(i&& (fstatat(fds[i-1],parts[i-1].fileSystemRepresentation,&named,AT_SYMLINK_NOFOLLOW)!=0||!CLISameNode(live,named)))return NO;
    }
    return count>0;
}
static NSData *CLIReadSnapshot(NSString *path,SCCancellationToken *token,NSString **reason){
    *reason=@"path_binding";
    NSArray *parts=CLIPathParts(path);if(!parts.count||token.cancelled)return nil;
    int fds[65];struct stat dirs[65];NSUInteger count=0;
    const int dirFlags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC;
    int file=-1,metadata=-1;NSData *result=nil;
    fds[count]=open("/",dirFlags);
    if(fds[count]<0)return nil;
    count++;
    if(fstat(fds[0],&dirs[0])!=0||!S_ISDIR(dirs[0].st_mode)||!CLILocal(fds[0]))goto done;
    for(NSUInteger i=0;i+1<parts.count;i++){
        if(token.cancelled||!CLIPinned(fds,dirs,count,parts))goto done;
        struct stat before;
        const char *leaf=[parts[i] fileSystemRepresentation];
        if(!leaf||fstatat(fds[count-1],leaf,&before,AT_SYMLINK_NOFOLLOW)!=0||!S_ISDIR(before.st_mode))goto done;
        fds[count]=openat(fds[count-1],leaf,dirFlags);
        if(fds[count]<0)goto done;
        count++;
        if(fstat(fds[count-1],&dirs[count-1])!=0||!CLISameNode(before,dirs[count-1])||!CLILocal(fds[count-1]))goto done;
    }
    if(token.cancelled||!CLIPinned(fds,dirs,count,parts))goto done;
    *reason=@"file_metadata";
    const char *name=[parts.lastObject fileSystemRepresentation];struct stat prior,opened,after,named;
    if(!name||fstatat(fds[count-1],name,&prior,AT_SYMLINK_NOFOLLOW)!=0||!S_ISREG(prior.st_mode)||
        prior.st_uid!=getuid()||prior.st_nlink!=1||prior.st_size<=0||(uint64_t)prior.st_size>CLISnapshotLimit||
        prior.st_flags!=0)goto done;
    metadata=openat(fds[count-1],name,O_EVTONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(metadata<0||fstat(metadata,&opened)!=0||!CLISameFile(prior,opened)||!CLILocal(metadata))goto done;
    // Inspect only a documented metadata resource after nofollow binding;
    // do not open content for files advertised as iCloud placeholders.
    {
        *reason=@"cloud_metadata";
        NSNumber *cloud=nil;NSURL *url=[NSURL fileURLWithPath:path];NSError *resourceError=nil;
        BOOL available=[url getResourceValue:&cloud forKey:NSURLIsUbiquitousItemKey error:&resourceError];
        // The documented NSURL resource may have no value for a non-iCloud
        // file. Accept that case only without a reported error, when the
        // second native query also says not ubiquitous; flag-bearing objects
        // were already rejected above. Identity is rechecked below.
        if(!available||resourceError||
           (cloud&&(![cloud isKindOfClass:NSNumber.class]||cloud.boolValue))||
           [NSFileManager.defaultManager isUbiquitousItemAtURL:url])goto done;
    }
    *reason=@"binding_after_resource";
    if(token.cancelled||!CLIPinned(fds,dirs,count,parts)||fstat(metadata,&after)!=0||
        fstatat(fds[count-1],name,&named,AT_SYMLINK_NOFOLLOW)!=0||!CLISameFile(opened,after)||!CLISameFile(opened,named))goto done;
    *reason=@"content_open";
    file=openat(fds[count-1],name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(file<0||fstat(file,&after)!=0||!CLISameFile(opened,after)||!CLILocal(file))goto done;
    {
        *reason=@"content_read";
        NSMutableData *data=[NSMutableData dataWithLength:(NSUInteger)opened.st_size];NSUInteger offset=0;
        while(offset<data.length&&!token.cancelled){
            ssize_t n=pread(file,(unsigned char *)data.mutableBytes+offset,MIN((NSUInteger)65536,data.length-offset),(off_t)offset);
            if(n<0&&errno==EINTR)continue;if(n<=0)break;offset+=(NSUInteger)n;
        }
        if(!token.cancelled&&offset==data.length&&CLIPinned(fds,dirs,count,parts)&&fstat(file,&after)==0&&
            fstatat(fds[count-1],name,&named,AT_SYMLINK_NOFOLLOW)==0&&CLISameFile(opened,after)&&CLISameFile(opened,named))result=[data copy];
    }
done:
    if(file>=0)close(file);
    if(metadata>=0)close(metadata);
    while(count)close(fds[--count]);
    if(result)*reason=@"snapshot_format";
    return result;
}
static BOOL CLIJSONDepthOkay(NSData *data){
    const unsigned char *bytes=data.bytes;NSUInteger depth=0;BOOL quoted=NO,escaped=NO;
    for(NSUInteger i=0;i<data.length;i++){
        unsigned char c=bytes[i];
        if(quoted){
            if(escaped){escaped=NO;continue;}
            if(c=='\\')escaped=YES;
            else if(c=='"')quoted=NO;
            continue;
        }
        if(c=='"')quoted=YES;
        else if(c=='{'||c=='['){if(++depth>24)return NO;}
        else if(c=='}'||c==']'){if(!depth)return NO;depth--;}
    }
    return !quoted&&!depth;
}
static NSDictionary *CLIDecodeSnapshot(NSData *data){
    if(!data.length||data.length>CLISnapshotLimit)return nil;
    if(!CLIJSONDepthOkay(data))return nil;
    id parsed=[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if(![parsed isKindOfClass:NSDictionary.class])return nil;
    if([parsed[@"schemaVersion"] isEqual:@1]&&[parsed[@"command"] isEqual:@"snapshot"]&&
        [parsed[@"readOnly"] isEqual:@YES]&&[parsed[@"result"] isKindOfClass:NSDictionary.class]){
        if(![@[@"complete",@"partial"] containsObject:parsed[@"status"]?:@""]||
            ![parsed[@"partial"] isKindOfClass:NSNumber.class]||![parsed[@"cancelled"] isKindOfClass:NSNumber.class]||
            [parsed[@"cancelled"] boolValue])return nil;
        BOOL envelopePartial=[parsed[@"partial"] boolValue]||[parsed[@"status"] isEqual:@"partial"];
        parsed=parsed[@"result"][@"snapshot"];
        if(envelopePartial&&[parsed isKindOfClass:NSDictionary.class]){
            NSMutableDictionary *m=[parsed mutableCopy];m[@"partial"]=@YES;parsed=[m copy];
        }
    }
    // SCCompareVolumeSnapshots applies strict schema, row, aggregate and
    // scope compatibility validation; imported observations never authorize.
    return [parsed isKindOfClass:NSDictionary.class]&&[parsed[@"schema"] isEqual:@1]?parsed:nil;
}
static BOOL CLIInternalSelfTest(void){
    NSString *error=nil;NSDictionary *p=CLIParse(@[@"--duplicates",@"--target=/synthetic",@"--json"],&error);
    if(!p||error||[p[@"--verify-content"] boolValue]||![p[@"command"] isEqual:@"duplicates"])return NO;
    if(CLIParse(@[@"--scan"],&error)||!error||CLIParse(@[@"--scan",@"--target=/x/../y"],&error)||
        CLIParse(@[@"--scan",@"--target=/x",@"--verify-content"],&error)||
        CLIParse(@[@"--scan",@"--target=/x",@"--snapshot"],&error)||
        CLIParse(@[@"--diff",@"/a.json",@"/b.json",@"--target=/x"],&error)||
        CLIParse(@[@"--duplicates",@"--target=/x",@"--min-mib=-1"],&error)||
        CLIParse(@[@"--clean",@"--category=cleanup",@"--fixed-scope"],&error)||
        CLIParse(@[@"--clean",@"--dry-run",@"--category=duplicates",@"--target=/x"],&error))return NO;
    if(!CLIParse(@[@"--clean",@"--dry-run",@"--category=cleanup",@"--fixed-scope"],&error)||error)return NO;
    p=CLIParse(@[@"--duplicates",@"--target",@"/synthetic",@"--verify-content",@"--min-mib=0"],&error);
    if(!p||error||![p[@"--verify-content"] boolValue]||![p[@"minimumMiB"] isEqual:@0])return NO;
    NSDictionary *row=CLIProjectRow(@{@"name":@"fixture",@"path":@"/synthetic/f",@"bytes":@17,@"identity":[NSObject new],@"preview":@YES,@"metadataScope":[NSObject new]});
    if(!row||row[@"identity"]||row[@"preview"]||row[@"metadataScope"]||![NSJSONSerialization isValidJSONObject:row])return NO;
    NSDictionary *wrapped=@{@"schemaVersion":@1,@"command":@"snapshot",@"readOnly":@YES,@"status":@"complete",@"partial":@NO,@"cancelled":@NO,@"result":@{@"snapshot":@{@"schema":@1}}};
    NSData *data=[NSJSONSerialization dataWithJSONObject:wrapped options:0 error:NULL];
    return [CLIDecodeSnapshot(data) isEqual:@{@"schema":@1}]&&CLIDecodeSnapshot([@"[]" dataUsingEncoding:NSUTF8StringEncoding])==nil;
}

static NSDictionary *CLIInspectResult(NSString *command,NSString *category,NSDictionary *opt,
    SCCancellationToken *token,SCIssueSink issue,BOOL *partial,NSUInteger *omitted){
    NSArray *rows=nil;NSString *scope=nil;
    BOOL development=[category isEqual:@"development"];
    NSArray *protections=development?@[]:SCLoadProtections();
    if(!protections){issue(SCIncompleteIssue(SCL(@"cli.protections_unavailable")));*partial=YES;return @{@"rows":@[],@"scope":@""};}
    if([category isEqual:@"cleanup"]){
        scope=@"default-cache-log-temp-roots";
        rows=SCAnalyze(SCPageCleanup,token,protections,100,1,issue);
        if(![SCLoadProtections() isEqualToArray:protections]){
            issue(SCIncompleteIssue(SCL(@"cli.protections_unavailable")));rows=@[];*partial=YES;
        }
    }else if([category isEqual:@"development"]){
        scope=@"registered-user-development-directories";
        rows=SCDeveloperInventory(token,issue);
        // Inventory is deliberately a fixed, non-exhaustive list. Never
        // describe it as a comprehensive developer-package discovery.
        *partial=YES;
    }else{
        NSString *page=[command isEqual:@"apps"]?SCPageApplications:[command isEqual:@"startup"]?SCPageStartup:SCPageSystem;
        scope=[command isEqual:@"apps"]?@"registered-application-roots":[command isEqual:@"startup"]?@"registered-launch-and-login-items":@"local-system-and-management-observations";
        rows=SCInspect(page,token,protections,issue);
        if([page isEqual:SCPageApplications]&&!token.isCancelled)
            rows=[(rows?:@[]) arrayByAddingObjectsFromArray:SCInspectPackageInventory(token,protections)];
        if([page isEqual:SCPageSystem]&&!token.isCancelled)
            rows=[[(rows?:@[]) arrayByAddingObjectsFromArray:SCInspectManagement(token)] arrayByAddingObjectsFromArray:SCSystemStorageDiagnostics(token)];
        if([page isEqual:SCPageSystem]&&!token.isCancelled)rows=[rows arrayByAddingObjectsFromArray:SCExtraSystemDiagnostics(token)];
        // Inspection APIs intentionally omit unsupported/inaccessible
        // sources and expose no complete-coverage machine flag. Preserve the
        // conservative partial status even when useful rows are returned.
        *partial=YES;
        if(![SCLoadProtections() isEqualToArray:protections]){
            issue(SCIncompleteIssue(SCL(@"cli.protections_unavailable")));rows=@[];
        }
    }
    NSString *filter=opt[@"--filter"];
    if(filter.length){
        NSMutableArray *filtered=[NSMutableArray array];
        for(NSDictionary *r in rows){
            BOOL found=NO;
            for(NSString *key in @[@"name",@"path",@"bundleID",@"version",@"detail"]){
                NSString *field=[r[key] isKindOfClass:NSString.class]?r[key]:nil;
                if(field&&[field rangeOfString:filter options:NSCaseInsensitiveSearch].location!=NSNotFound){found=YES;break;}
            }
            if(found)[filtered addObject:r];
        }
        rows=[filtered copy];
    }
    if(![rows isKindOfClass:NSArray.class]){rows=@[];*partial=YES;}
    if(token.cancelled)rows=@[];
    NSMutableDictionary *result=[@{@"scope":scope?:@"",@"rows":CLIProjectRows(rows,omitted),
        @"cliOmittedRows":@(*omitted),@"scopeKind":@"fixed",@"metadataOnly":([category isEqual:@"cleanup"]||[category isEqual:@"development"]?@YES:@NO)} mutableCopy];
    if([command isEqual:@"clean"]){
        NSMutableArray *candidates=[NSMutableArray array];uint64_t bytes=0;
        for(NSDictionary *r in rows)if([r[@"preview"] isEqual:@YES]){
            [candidates addObject:r];uint64_t n=[r[@"bytes"] unsignedLongLongValue];bytes=UINT64_MAX-bytes<n?UINT64_MAX:bytes+n;
        }
        NSUInteger candidateOmitted=0;
        result[@"rows"]=CLIProjectRows(candidates,&candidateOmitted);
        result[@"observedRows"]=@(rows.count);result[@"potentialCandidateCount"]=@(candidates.count);
        result[@"potentialLogicalBytes"]=@(bytes);result[@"dryRun"]=@YES;
        result[@"cliOmittedRows"]=@(candidateOmitted);*omitted=candidateOmitted;
    }
    return [result copy];
}
static NSDictionary *CLIMetadataResult(NSString *command,NSString *category,NSDictionary *opt,
    SCCancellationToken *token,SCIssueSink issue,BOOL *partial,NSUInteger *omitted){
    BOOL snapshot=[command isEqual:@"snapshot"];
    BOOL dup=[command isEqual:@"duplicates"]||[category isEqual:@"duplicates"];
    BOOL large=[category isEqual:@"large-files"];
    BOOL verified=[opt[@"--verify-content"] boolValue];
    SCMetadataMode mode=dup?SCMetadataModeSuspectedDuplicates:large?SCMetadataModeLargeFiles:SCMetadataModeSpace;
    NSURL *url=[NSURL fileURLWithPath:opt[@"--target"] isDirectory:YES];NSUInteger min=[opt[@"minimumMiB"] unsignedIntegerValue];
    NSDictionary *report=verified?SCMetadataAnalyzeVerifiedDuplicates(url,token,min,YES,issue):
        SCMetadataAnalyze(url,mode,token,min,issue);
    *partial=!report||[report[@"partial"] boolValue]||[report[@"cancelled"] boolValue];
    NSMutableDictionary *result=[CLIProjectMetadata(report?:@{},verified,omitted) mutableCopy];
    result[@"scopeKind"]=@"selected-local-directory";
    result[@"mode"]=verified?@"verified-duplicates":dup?@"suspected-duplicates":large?@"large-files":@"space";
    result[@"minimumMiB"]=@(mode==SCMetadataModeSpace?0:min);
    if(snapshot){
        NSDictionary *capture=SCVolumeSnapshotFromReport(report);
        // Snapshot already contains bounded root rows and optional complete nested partitions.
        [result removeObjectForKey:@"rows"];result[@"cliOmittedRows"]=@0;*omitted=0;
        result[@"snapshot"]=capture?:NSNull.null;
        if(!capture||[capture[@"partial"] boolValue])*partial=YES;
    }
    if([command isEqual:@"clean"]){
        NSMutableArray *candidates=[NSMutableArray array];uint64_t bytes=0;
        for(NSDictionary *r in report[@"rows"])if([r[@"preview"] isEqual:@YES]){
            [candidates addObject:r];uint64_t n=[r[@"bytes"] unsignedLongLongValue];bytes=UINT64_MAX-bytes<n?UINT64_MAX:bytes+n;
        }
        result[@"rows"]=CLIProjectRows(candidates,omitted);
        result[@"observedRows"]=@([report[@"rows"] count]);result[@"potentialCandidateCount"]=@(candidates.count);
        result[@"potentialLogicalBytes"]=@(bytes);result[@"dryRun"]=@YES;result[@"cliOmittedRows"]=@(*omitted);
    }
    return [result copy];
}
int SCCommandLineRun(int argc,const char *argv[]){
    // All normal outcomes (including usage errors) can be redirected safely.
    // Ignore broken pipes so the caller gets a failure code rather than SIGPIPE.
    signal(SIGPIPE,SIG_IGN);
    BOOL compact=NO,valid=argc>1&&argc<=(int)CLIArgumentLimit+1;
    NSMutableArray *args=[NSMutableArray array];
    for(int n=1;n<argc;n++){
        if(argv[n]&&!strcmp(argv[n],"--json"))compact=YES;
        if(!valid)continue;
        if(!argv[n]||strnlen(argv[n],CLIPathLimit*4+129)>CLIPathLimit*4+128){valid=NO;continue;}
        NSString *a=[[NSString alloc]initWithUTF8String:argv[n]];if(!a){valid=NO;continue;}[args addObject:a];
    }
    NSString *error=nil;NSDictionary *opt=valid?CLIParse(args,&error):nil;
    if(!opt)return CLIWrite(CLIError(nil,@"invalid_arguments",error?:SCL(@"cli.invalid_args"),CLIExitArguments),compact,CLIExitArguments);
    NSString *command=opt[@"command"],*category=opt[@"category"];
    if([command isEqual:@"help"]){
        NSDictionary *result=@{@"usage":CLIUsage(),@"notes":@[SCL(@"cli.help_scope"),SCL(@"cli.help_read_only"),SCL(@"cli.help_privacy"),SCL(@"cli.help_partial"),SCL(@"cli.help_snapshot"),SCL(@"cli.help_verify"),SCBilingual(@"交互式清理与废纸篓命令：scan/clean/trash 及带必选位置分类（或 --directory/--rule）的 --scan/--clean 由本地 CLI 执行；不带位置分类的 --scan --json 会进入只读解析器（需 --target 或 --fixed-scope），新脚本建议使用 scan [--quick|--full|--category NAME] [--json]；清理默认仅预览，须显式指定 --yes 才会移入废纸篓。",@"Interactive cleanup and Trash commands: scan/clean/trash and --scan/--clean with a required positional category (or --directory/--rule) run via the local CLI; bare --scan --json (without a positional category) routes to the read-only parser (requires --target or --fixed-scope), and new scripts should use scan [--quick|--full|--category NAME] [--json]; cleaning previews by default and moves to Trash only with --yes.")],
            @"exitCodes":@{@"0":@"complete",@"1":@"partial_or_operation_failed_readonly_or_config_output_error_interactive",@"2":@"invalid_arguments_or_non_interactive_rejected",@"3":@"incomplete_limited_or_blocked_interactive_only",@"130":@"cancelled"}};
        return CLIWrite(CLIEnvelope(command,result,NO,NO,0,@[]),compact,CLIExitSuccess);
    }
    if([command isEqual:@"self-test"]){
        BOOL ok=CLIInternalSelfTest();
        NSDictionary *result=@{@"passed":@(ok),@"scope":@"pure-cli-parser-and-projection",@"nativeSuite":@"bash test.sh"};
        return CLIWrite(CLIEnvelope(command,result,!ok,NO,0,@[]),compact,ok?CLIExitSuccess:CLIExitIncomplete);
    }
    if(getuid()!=geteuid()||geteuid()==0)
        return CLIWrite(CLIError(command,@"privilege_refused",SCL(@"cli.privilege_refused"),CLIExitIncomplete),compact,CLIExitIncomplete);

    // Signal handlers only write a sig_atomic_t; the worker timer converts it
    // into the shared cancellation token without doing Objective-C in a signal.
    CLISignal=0;
    struct sigaction action={0},previousInt={0},previousTerm={0};
    action.sa_handler=CLICancelSignal;sigemptyset(&action.sa_mask);
    BOOL intOK=sigaction(SIGINT,&action,&previousInt)==0,termOK=sigaction(SIGTERM,&action,&previousTerm)==0;
    SCCancellationToken *token=[SCCancellationToken new];
    dispatch_source_t timer=dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER,0,0,dispatch_get_global_queue(QOS_CLASS_UTILITY,0));
    if(timer){
        dispatch_source_set_timer(timer,dispatch_time(DISPATCH_TIME_NOW,0),50*NSEC_PER_MSEC,10*NSEC_PER_MSEC);
        dispatch_source_set_event_handler(timer,^{if(CLISignal)[token cancel];});
        dispatch_resume(timer);
    }
    NSMutableArray *diagnostics=[NSMutableArray array];__block NSUInteger issueCount=0;__block BOOL issuePartial=NO;
    SCIssueSink issue=^(NSString *message){
        issueCount++;if(SCIsIncompleteIssue(message))issuePartial=YES;
        if(diagnostics.count<CLIDiagnosticsLimit&&[message isKindOfClass:NSString.class]){
            NSString *shown=SCDisplayIssue(message);
            if(shown.length>2048)shown=[shown substringToIndex:2048];
            [diagnostics addObject:shown?:@""];
        }
    };
    NSDictionary *result=nil,*failure=nil;BOOL partial=NO;NSUInteger omitted=0;
    @try {
        if([command isEqual:@"diff"]){
            NSArray *paths=opt[@"positions"];
            NSString *leftReason=nil,*rightReason=nil;
            NSDictionary *left=CLIDecodeSnapshot(CLIReadSnapshot(paths[0],token,&leftReason));
            NSDictionary *right=CLIDecodeSnapshot(CLIReadSnapshot(paths[1],token,&rightReason));
            if(!left||!right){
                if(!token.cancelled){
                    NSMutableDictionary *err=[CLIError(command,@"snapshot_unreadable",SCL(@"cli.snapshot_unreadable"),CLIExitIncomplete) mutableCopy];
                    err[@"result"]=@{@"snapshotInputState":!left?(leftReason?:@"unknown"):(rightReason?:@"unknown")};failure=[err copy];
                }
                partial=YES;result=@{};
            }else{
                NSDictionary *compared=SCCompareVolumeSnapshots(left,right);
                partial=![compared[@"comparable"] boolValue]||[compared[@"partial"] boolValue];
                NSMutableDictionary *clean=[@{@"comparable":(partial?@NO:@YES),@"scope":compared[@"scope"]?:@"",
                    @"rows":CLIProjectRows(compared[@"rows"],&omitted),@"reason":compared[@"reason"]?:@"",
                    @"cliOmittedRows":@(omitted),@"metadataOnly":@YES} mutableCopy];
                if([compared[@"deltaBytes"] isKindOfClass:NSNumber.class])clean[@"deltaBytes"]=compared[@"deltaBytes"];
                if([compared[@"deepRows"] isKindOfClass:NSArray.class]){
                    NSUInteger deepOmitted=0;
                    clean[@"deepRows"]=CLIProjectRows(compared[@"deepRows"],&deepOmitted);
                    clean[@"deepCliOmittedRows"]=@(deepOmitted);
                    clean[@"deepRowsMayOverlap"]=@YES;
                    for(NSString *key in @[@"deepComparedBranches",@"deepUnmatchedBranches",@"deepOmittedBefore",@"deepOmittedAfter",@"deepOmittedChanges",@"deepBothRecorded"])
                        if([compared[key] isKindOfClass:NSNumber.class])clean[key]=compared[key];
                }
                result=[clean copy];
            }
        }else if(opt[@"--target"])result=CLIMetadataResult(command,category,opt,token,issue,&partial,&omitted);
        else result=CLIInspectResult(command,category,opt,token,issue,&partial,&omitted);
    } @catch(NSException *exception){(void)exception;failure=CLIError(command,@"operation_failed",SCL(@"cli.operation_failed"),CLIExitIncomplete);}
    if(timer)dispatch_source_cancel(timer);
    if(intOK)sigaction(SIGINT,&previousInt,NULL);
    if(termOK)sigaction(SIGTERM,&previousTerm,NULL);
    BOOL cancelled=CLISignal||token.cancelled;
    if(cancelled){
        // Do not advertise a cancelled snapshot as an available baseline.
        if([command isEqual:@"snapshot"]){NSMutableDictionary *discard=[result mutableCopy];discard[@"snapshot"]=NSNull.null;result=[discard copy];}
        return CLIWrite(CLIEnvelope(command,result,YES,YES,issueCount,[diagnostics copy]),compact,CLIExitCancelled);
    }
    if(failure)return CLIWrite(failure,compact,CLIExitIncomplete);
    partial=partial||issuePartial||omitted>0||!result;
    return CLIWrite(CLIEnvelope(command,result,partial,NO,issueCount,[diagnostics copy]),compact,
        partial?CLIExitIncomplete:CLIExitSuccess);
}
