static uint64_t AddSaturating(uint64_t a,uint64_t b) {return UINT64_MAX-a<b?UINT64_MAX:a+b;}
static NSArray *SpaceRows(NSArray *files) {
    NSMutableDictionary *by=[NSMutableDictionary dictionary];
    for(NSDictionary *r in files){
        NSString *p=[r[@"path"] stringByDeletingLastPathComponent]; NSMutableDictionary *d=by[p];
        if(!d){d=[@{@"name":p.lastPathComponent,@"path":p,@"category":[r[@"personal"] boolValue]?@"自选目录":@"默认目录",
            @"status":@"只读",@"risk":@"—",@"bytes":@0,@"allocated":@0,@"count":@0} mutableCopy]; by[p]=d;}
        d[@"bytes"]=@(AddSaturating([d[@"bytes"] unsignedLongLongValue],[r[@"bytes"] unsignedLongLongValue]));
        d[@"allocated"]=@(AddSaturating([d[@"allocated"] unsignedLongLongValue],[r[@"allocated"] unsignedLongLongValue]));
        d[@"count"]=@([d[@"count"] unsignedIntegerValue]+1);
    }
    NSMutableArray *out=[NSMutableArray array];
    for(NSMutableDictionary *r in by.allValues){r[@"detail"]=[NSString stringWithFormat:SCBilingual(@"%@ 个已观察的直接普通文件；估算不代表全目录或可释放空间。",@"%@ observed direct regular files; the estimate does not represent the entire directory or reclaimable space."),r[@"count"]];[out addObject:[r copy]];}
    return out;
}
static NSData *Digest(NSDictionary *row,NSArray *protection,SCCancellationToken *token) {
    OpenFile file;
    if(!OpenObserved(row,protection,YES,&file))return nil;
    NSData *out=nil;
    unsigned char *buffer=malloc(1024*1024); if(!buffer){ReleaseFile(file);return nil;}
    CC_SHA256_CTX ctx; CC_SHA256_Init(&ctx); uint64_t total=0;
    while(!token.isCancelled){
        ssize_t n=read(file.fd,buffer,1024*1024);
        if(n<0 && errno==EINTR)continue;
        if(n<0)break;
        if(n==0){
            if(total==[row[@"bytes"] unsignedLongLongValue] && FileStable(file,row)){
                unsigned char hash[CC_SHA256_DIGEST_LENGTH]; CC_SHA256_Final(hash,&ctx);
                out=[NSData dataWithBytes:hash length:sizeof hash];
            }break;
        }
        total+=n; if(total>[row[@"bytes"] unsignedLongLongValue])break;
        CC_SHA256_Update(&ctx,buffer,(CC_LONG)n);
    }
    free(buffer); ReleaseFile(file); return token.isCancelled?nil:out;
}
static ssize_t ReadBlock(int fd,unsigned char *b,size_t cap) {
    size_t done=0; while(done<cap){ssize_t n=read(fd,b+done,cap-done);
        if(n<0&&errno==EINTR)continue; if(n<0)return -1; if(n==0)break; done+=(size_t)n;}
    return (ssize_t)done;
}
typedef NS_ENUM(NSInteger, SCComparison) { SCCompareError=-1, SCDifferent=0, SCEqual=1 };
static SCComparison EqualFiles(NSDictionary *a,NSDictionary *b,NSArray *protection,SCCancellationToken *token) {
    OpenFile left,right;
    if(!OpenObserved(a,protection,YES,&left))return SCCompareError;
    if(!OpenObserved(b,protection,YES,&right)){ReleaseFile(left);return SCCompareError;}
    unsigned char *x=malloc(1024*1024),*y=malloc(1024*1024); SCComparison result=SCCompareError;
    uint64_t total=0;
    if(x&&y)while(!token.isCancelled){
        ssize_t n=ReadBlock(left.fd,x,1024*1024),m=ReadBlock(right.fd,y,1024*1024);
        if(n<0||m<0||n!=m)break;
        if(memcmp(x,y,(size_t)n)){
            if(FileStable(left,a) && FileStable(right,b))result=SCDifferent;
            break;
        }
        if(n==0){
            if(total==[a[@"bytes"] unsignedLongLongValue] &&
               FileStable(left,a) && FileStable(right,b))result=SCEqual;
            break;
        }
        total+=n; if(total>[a[@"bytes"] unsignedLongLongValue])break;
    }
    free(x); free(y); ReleaseFile(left);ReleaseFile(right);return token.isCancelled?SCCompareError:result;
}
static NSArray *Duplicates(NSArray *rows,NSArray *protection,NSUInteger minMB,SCCancellationToken *token,SCIssueSink issue){
    NSMutableDictionary *groups=[NSMutableDictionary dictionary]; NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *r in rows){
        if(token.isCancelled)return @[];
        if(![r[@"compare"] boolValue] || [r[@"bytes"] unsignedLongLongValue]<(uint64_t)minMB*1024*1024)continue;
        NSMutableArray *group=groups[r[@"bytes"]]; if(!group)groups[r[@"bytes"]]=group=[NSMutableArray array];[group addObject:r];
    }
    NSUInteger groupNumber=0;
    for(NSArray *group in groups.allValues){
        if(group.count<2||token.isCancelled)continue;
        NSMutableDictionary *hashes=[NSMutableDictionary dictionary];
        for(NSDictionary *row in group) @autoreleasepool{
            if(token.isCancelled)break;
            NSData *d=Digest(row,protection,token);
            if(!d){issue(SCBilingual(@"[不完整] 重复文件分析：有文件状态改变、不可读取或任务取消，未归组。",@"[不完整] Duplicate analysis: a file changed, could not be read, or the task was cancelled; it was not grouped."));continue;}
            NSMutableArray *g=hashes[d];if(!g)hashes[d]=g=[NSMutableArray array];[g addObject:row];
        }
        for(NSArray *maybe in hashes.allValues){
            NSMutableArray *remaining=[maybe mutableCopy];
            while(remaining.count>1&&!token.isCancelled){
                NSDictionary *first=remaining.firstObject;[remaining removeObjectAtIndex:0];
                NSMutableArray *confirmed=[NSMutableArray arrayWithObject:first];
                NSArray *candidates=remaining;
                remaining=[NSMutableArray array];
                for(NSDictionary *other in candidates)@autoreleasepool{
                    if(token.isCancelled)break;
                    SCComparison comparison=EqualFiles(first,other,protection,token);
                    if(comparison==SCCompareError)issue(SCBilingual(@"[不完整] 重复文件逐字节比较失败，文件可能已变化。",@"[不完整] Byte-by-byte comparison failed; a file may have changed."));
                    if(comparison==SCEqual)[confirmed addObject:other];
                    else [remaining addObject:other];
                }
                if(confirmed.count<2||token.isCancelled)continue;
                NSMutableArray *stable=[NSMutableArray array];
                for(NSDictionary *r in confirmed)@autoreleasepool{
                    if(token.isCancelled)return @[];
                    if(SCScanRowCanReveal(r,protection))[stable addObject:r];
                    else issue(SCBilingual(@"[不完整] 重复文件最终身份复核失败。",@"[不完整] Final identity verification for duplicate files failed."));
                }
                if(stable.count<2)continue;
                ++groupNumber;
                NSString *groupID=NSUUID.UUID.UUIDString;
                for(NSDictionary *r in stable){NSMutableDictionary *copy=[r mutableCopy];
                    copy[@"category"]=[NSString stringWithFormat:@"重复组 %lu",(unsigned long)groupNumber];
                    copy[@"duplicateGroup"]=groupID;
                    if([r[@"preview"] boolValue])copy[@"status"]=@"内容一致，可勾选";
                    copy[@"detail"]=[r[@"detail"] stringByAppendingString:SCBilingual(@" 完整内容比对一致，每组至少保留一个文件。",@" Full contents match; retain at least one file in each group.")];
                    SCObservation *obs=r[@"observation"];
                    [out addObject:IssueRow(copy,obs.original)];
                }
            }
        }
    }
    return out;
}
