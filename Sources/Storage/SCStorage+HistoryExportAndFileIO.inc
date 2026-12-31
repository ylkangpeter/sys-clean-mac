static NSDate *HistoryDate(NSDictionary *record,NSISO8601DateFormatter *formatter){
    NSString *time=[record[@"timestamp"] isKindOfClass:NSString.class]?record[@"timestamp"]:nil;
    if(time.length&&time.length<=128)return [formatter dateFromString:time];
    id epoch=record[@"epoch"];
    return [epoch isKindOfClass:NSNumber.class]&&isfinite([epoch doubleValue])&&[epoch doubleValue]>=0?[NSDate dateWithTimeIntervalSince1970:[epoch doubleValue]]:nil;
}
NSArray<NSDictionary *> *SCFilterHistory(NSArray<NSDictionary *> *records,NSString *query,NSDate *since){
    if(![records isKindOfClass:NSArray.class]||records.count>SCHistoryLimit||
        ![query isKindOfClass:NSString.class]||query.length>4096||
        (since&&![since isKindOfClass:NSDate.class]))return @[];
    NSString *needle=[query stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSISO8601DateFormatter *formatter=[NSISO8601DateFormatter new];
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *record in records){
        if(!SafeHistoryRecord(record))continue;
        NSDate *date=since?HistoryDate(record,formatter):nil;
        if(since&&!SCTrashJournalNeedsReview(record)&&(!date||[date compare:since]==NSOrderedAscending))continue;
        if(needle.length){
            NSArray *fields=@[record[@"page"]?:@"",record[@"path"]?:@"",record[@"timestamp"]?:@"",
                record[@"outcome"]?:@"",record[@"result"]?:@"",SCHistoryPageLabel(record[@"page"]),
                SCHistoryResultLabel(record), SCHistoryDateLabel(record[@"timestamp"])];
            BOOL match=NO;
            for(NSString *field in fields)if([field rangeOfString:needle options:NSCaseInsensitiveSearch|NSDiacriticInsensitiveSearch].location!=NSNotFound){match=YES;break;}
            if(!match)continue;
        }
        [out addObject:record];
    }
    return [out copy];
}

// Quote every field to preserve CSV commas, quotes and embedded newlines. A
// text cell beginning with a possible spreadsheet formula (including after
// leading whitespace/control chars) receives a literal apostrophe. Numeric
// columns derive only from NSNumber; never from strings supplied as numbers.
static NSString *CSVCell(NSString *value){
    NSString *text=value?:@"";
    NSUInteger i=0;
    NSCharacterSet *whitespace=NSCharacterSet.whitespaceAndNewlineCharacterSet;
    NSCharacterSet *controls=NSCharacterSet.controlCharacterSet;
    BOOL possibleFormula=NO;
    while(i<text.length){
        unichar c=[text characterAtIndex:i];
        if(c=='\t'||c=='\r'||c=='\n')possibleFormula=YES;
        if(c==0xfeff||[whitespace characterIsMember:c]||[controls characterIsMember:c]){i++;continue;}
        if(c=='='||c=='+'||c=='-'||c=='@'||c==0xff1d||c==0xff0b||c==0xff0d||c==0xff20)possibleFormula=YES;
        break;
    }
    if(possibleFormula)text=[@"'" stringByAppendingString:text];
    return [NSString stringWithFormat:@"\"%@\"",[text stringByReplacingOccurrencesOfString:@"\"" withString:@"\"\""]];
}
NSData *SCHistoryCSVData(NSArray<NSDictionary *> *records,BOOL includePaths,NSString **error){
    if(error)*error=nil;
    const NSUInteger cap=16*1024*1024;
    if(![records isKindOfClass:NSArray.class]||records.count>SCHistoryLimit){
        if(error)*error=SCL(@"history.export_invalid");return nil;
    }
    NSMutableData *csv=[NSMutableData dataWithBytes:"\xef\xbb\xbf" length:3];
    NSMutableArray *columns=[@[@"timestamp",@"page",@"result",@"count",@"issues",@"cancelled",@"partial",
        @"logicalBytes",@"allocatedBytes",@"movedBytes"] mutableCopy];
    if(includePaths)[columns addObject:@"path"];
    // Machine-readable stable headers, not translated identifiers.
    NSString *line=[[columns componentsJoinedByString:@","] stringByAppendingString:@"\r\n"];
    [csv appendData:[line dataUsingEncoding:NSUTF8StringEncoding]];
    for(NSDictionary *record in records) @autoreleasepool {
        if(!SafeHistoryRecord(record))goto failed;
        NSMutableArray *cells=[NSMutableArray array];
        for(NSString *key in columns){
            id raw=[key isEqual:@"result"]?(record[@"outcome"]?:record[@"result"]):record[key];
            if([raw isKindOfClass:NSNumber.class]){
                if(!isfinite([raw doubleValue]))goto failed;
                [cells addObject:CSVCell([raw stringValue])];
            }else [cells addObject:CSVCell(raw)];
        }
        NSData *bytes=[[[cells componentsJoinedByString:@","] stringByAppendingString:@"\r\n"] dataUsingEncoding:NSUTF8StringEncoding];
        if(!bytes||bytes.length>cap-csv.length)goto failed;
        [csv appendData:bytes];
    }
    return [csv copy];
failed: if(error)*error=SCL(@"history.export_invalid");return nil;
}

static BOOL WriteAllBytes(int fd,NSData *data){
    size_t used=0;
    while(used<data.length){
        ssize_t n=write(fd,(const unsigned char *)data.bytes+used,data.length-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return NO;
        used+=(size_t)n;
    }
    return YES;
}
// Path supplied explicitly by save panel; validate literal components without
// silently resolving . or .., aliases, or remote/mounted symlink targets.
static BOOL ExportComponent(NSString *part){
    if(![part isKindOfClass:NSString.class]||!part.length||[part isEqual:@"."]||[part isEqual:@".."]||part.length>NAME_MAX)return NO;
    const char *raw=part.fileSystemRepresentation;
    return raw&&strnlen(raw,NAME_MAX+1)<=NAME_MAX&&
       [part rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound;
}
typedef struct {int fds[65];NSUInteger count;} ExportChain;
static BOOL ExportChainStable(ExportChain *chain,NSArray<NSString *> *parts){
    for(NSUInteger i=0;i<chain->count;i++){
        struct stat s;struct statfs fs;
        int fd=chain->fds[i];
        if(fd<0||fstat(fd,&s)!=0||!S_ISDIR(s.st_mode)||fstatfs(fd,&fs)!=0||!(fs.f_flags&MNT_LOCAL)||
            (s.st_uid!=0&&s.st_uid!=getuid())||(s.st_mode&0022))return NO;
        if(i&&!Same(chain->fds[i-1],parts[i-1].fileSystemRepresentation,fd))return NO;
        if(!i&&s.st_uid!=0)return NO;
    }
    return chain->count>0;
}
static BOOL ExportPrivateFile(NSData *bytes,NSString *extension,NSURL *destination,NSString **error){
    if(error)*error=nil;
    if(!bytes)return NO;
    ExportChain chain={.count=0};int fd=-1;BOOL created=NO,ok=NO;
    NSString *path=[destination isKindOfClass:NSURL.class]&&destination.isFileURL?destination.path:nil;
    NSArray<NSString *> *parts=path.length&&[path hasPrefix:@"/"]?[[path substringFromIndex:1] componentsSeparatedByString:@"/"]:nil;
    if(!parts.count||parts.count>65||path.length>16384)goto finish;
    for(NSString *part in parts)if(!ExportComponent(part))goto finish;
    if(![parts.lastObject.pathExtension.lowercaseString isEqual:extension])goto finish;
    chain.fds[chain.count++]=open("/",flags);
    for(NSUInteger i=0;i+1<parts.count;i++){
        if(!ExportChainStable(&chain,parts))goto finish;
        chain.fds[chain.count]=openat(chain.fds[chain.count-1],parts[i].fileSystemRepresentation,flags);
        chain.count++;
    }
    if(!ExportChainStable(&chain,parts))goto finish;
    int parent=chain.fds[chain.count-1];
    struct stat parentStat;
    if(fstat(parent,&parentStat)!=0||parentStat.st_uid!=getuid()||(parentStat.st_mode&0022))goto finish;
    // Reject an existing destination unconditionally, including symlinks.
    const char *name=parts.lastObject.fileSystemRepresentation;
    fd=openat(parent,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if(fd<0)goto finish;
    created=YES;
    struct stat s;
    ok=fstat(fd,&s)==0&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&s.st_nlink==1&&!(s.st_mode&0077)&&
        Same(parent,name,fd)&&SameFS(parent,fd)&&ExportChainStable(&chain,parts)&&
        WriteAllBytes(fd,bytes)&&fsync(fd)==0&&Same(parent,name,fd)&&ExportChainStable(&chain,parts);
finish:
    if(fd>=0&&close(fd)!=0)ok=NO;
    for(NSUInteger i=chain.count;i>0;i--)if(chain.fds[i-1]>=0)close(chain.fds[i-1]);
    // A failed new file may be partial. Do not unlink a possibly replaced
    // pathname; report the uncertainty so the user can inspect it.
    if(!ok&&error)*error=created?SCL(@"history.export_partial"):SCL(@"history.export_destination");
    return ok;
}

BOOL SCExportHistoryCSV(NSArray<NSDictionary *> *records,BOOL includePaths,NSURL *destination,NSString **error){
    NSData *bytes=SCHistoryCSVData(records,includePaths,error);return bytes&&ExportPrivateFile(bytes,@"csv",destination,error);
}
BOOL SCExportPrivateJSON(NSData *data,NSURL *destination,NSString **error){
    if(![data isKindOfClass:NSData.class]||!data.length||data.length>1024*1024){if(error)*error=SCL(@"prefs.invalid");return NO;}
    return ExportPrivateFile(data,@"json",destination,error);
}
NSData *SCImportPrivateJSON(NSURL *source,NSString **error){
    if(error)*error=nil;
    ExportChain chain={.count=0};int fd=-1;NSData *result=nil;NSMutableData *data=nil;
    NSString *path=[source isKindOfClass:NSURL.class]&&source.isFileURL?source.path:nil;
    NSArray<NSString *> *parts=path.length&&[path hasPrefix:@"/"]?[[path substringFromIndex:1] componentsSeparatedByString:@"/"]:nil;
    if(!parts.count||parts.count>65||path.length>16384)goto finish;
    for(NSString *part in parts)if(!ExportComponent(part))goto finish;
    if(![parts.lastObject.pathExtension.lowercaseString isEqual:@"json"])goto finish;
    chain.fds[chain.count++]=open("/",flags);
    for(NSUInteger i=0;i+1<parts.count;i++){
        if(!ExportChainStable(&chain,parts))goto finish;
        chain.fds[chain.count]=openat(chain.fds[chain.count-1],parts[i].fileSystemRepresentation,flags);
        chain.count++;
    }
    if(!ExportChainStable(&chain,parts))goto finish;
    int parent=chain.fds[chain.count-1];const char *name=parts.lastObject.fileSystemRepresentation;
    fd=openat(parent,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    struct stat before,after;
    if(fd<0||fstat(fd,&before)!=0||!S_ISREG(before.st_mode)||before.st_uid!=getuid()||before.st_nlink!=1||
        (before.st_mode&0022)||before.st_size<=0||before.st_size>1024*1024||!Same(parent,name,fd)||!SameFS(parent,fd))goto finish;
    data=[NSMutableData dataWithLength:(NSUInteger)before.st_size];NSUInteger offset=0;
    while(offset<data.length){ssize_t n=pread(fd,(unsigned char *)data.mutableBytes+offset,data.length-offset,(off_t)offset);
        if(n<0&&errno==EINTR)continue;if(n<=0)goto finish;offset+=(NSUInteger)n;}
    if(fstat(fd,&after)==0&&HistoryStatMatches(before,after)&&Same(parent,name,fd)&&ExportChainStable(&chain,parts))result=[data copy];
finish:
    if(fd>=0)close(fd);
    for(NSUInteger i=chain.count;i>0;i--)if(chain.fds[i-1]>=0)close(chain.fds[i-1]);
    if(!result&&error)*error=SCL(@"prefs.import_unreadable");
    return result;
}
