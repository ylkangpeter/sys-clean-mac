#import "SCLocalization.h"
#import "SCSnapshots.h"
#import "SCRules.h"
#import "SCIndex.h"
#import "SCApple.h"
#import "SCDeveloper.h"
#import "SCSpecial.h"
#import "SCTrashManager.h"
#import "SCTrashDelete.h"
#import "SCCLI.h"
#import "SCScanEngine.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import "SCInspection.h"
#import "SCLanguage.h"
#include <stdio.h>
#include <unistd.h>

static int Usage(int status){
    fputs("SysCleanMac snapshot create|list|compare [--directory /path] [--days N] [--json]\n"
          "SysCleanMac scan|clean --rule NAME [--dry-run] [--json] (saved rules preview only)\n"
          "SysCleanMac scan [--quick|--full|--category NAME] [--directory /path] [--json]\n"
          "Categories: developer apple icloud mail messages photos media external permissions tools system-data downloads installers browser crashes updates hidden old similar index\n"
          "SysCleanMac trash list [--batch UUID] [--json] | trash preview | trash empty | trash delete --file /absolute/path\n"
          "SysCleanMac --scan [cleanup|space|large|duplicates|dev|apps|startup|system] [--directory /path] [--json]\n"
          "SysCleanMac --clean [cleanup|large|duplicates|dev] --file /absolute/path [--file ...] [--directory /path] [--yes | --dry-run] [--json]\n"
          "Cleaning only previews unless --yes is given. --yes moves the exact eligible files to Trash.\n"
          "Duplicates reads file contents. --directory changes cleanup to manual review mode.\n",status?stderr:stdout);
    return status;
}
static NSArray *PublicRows(NSArray *rows){
    NSMutableArray *out=[NSMutableArray array];
    for(NSDictionary *row in rows){
        NSMutableDictionary *fields=[NSMutableDictionary dictionary];
        for(NSString *key in @[@"name",@"path",@"previousBytes",@"category",@"bytes",@"allocated",@"preview",@"protected",@"status",@"risk",@"detail",@"outcome",@"movedBytes",@"duplicateGroup",@"batch",@"recoveryRecorded"]){
            id value=row[key];
            if([value isKindOfClass:NSString.class]||[value isKindOfClass:NSNumber.class])fields[key]=value;
        }
        if([row[@"modified"] isKindOfClass:NSDate.class])fields[@"modifiedUnix"]=@([row[@"modified"] timeIntervalSince1970]);
        if([row[@"trashedAt"] isKindOfClass:NSDate.class])fields[@"trashedAtUnix"]=@([row[@"trashedAt"] timeIntervalSince1970]);
        [out addObject:fields];
    }
    return out;
}
static int ReportWithDetails(NSArray *rows,NSArray *issues,BOOL json,NSString *mode,int status,NSDictionary *details){
    NSArray *items=PublicRows(rows);
    if(json){
        NSMutableDictionary *result=[@{@"mode":mode,@"items":items,@"issues":issues,@"exitCode":@(status)} mutableCopy];
        if(details)[result addEntriesFromDictionary:details];
        NSData *data=[NSJSONSerialization dataWithJSONObject:result options:0 error:NULL];
        if(!data||fwrite(data.bytes,1,data.length,stdout)!=data.length)return 1;
        putchar('\n');
    }else{
        for(NSString *s in issues)fprintf(stderr,"%s\n",s.UTF8String);
        printf("%s (%lu)\n",mode.UTF8String,(unsigned long)items.count);
        for(NSDictionary *r in items){
            NSString *label=[r[@"path"] length]?r[@"path"]:r[@"name"];
            printf("%s\t%s\t%s\t%s\n",[(r[@"bytes"]?:@0) stringValue].UTF8String,
                [SCText(r[@"status"]?:@"") UTF8String],[label?:@"" UTF8String],[r[@"detail"]?:@"" UTF8String]);
        }
    }
    return status;
}
static int Report(NSArray *rows,NSArray *issues,BOOL json,NSString *mode,int status){
    return ReportWithDetails(rows,issues,json,mode,status,nil);
}
static NSString *IndexCompletionCode(SCIndexScanStatus status){
    switch(status.completion){
        case SCIndexCompletionComplete:return @"complete";
        case SCIndexCompletionLimited:return @"limited";
        case SCIndexCompletionPartial:return @"partial";
        case SCIndexCompletionCancelled:return @"cancelled";
        case SCIndexCompletionFailed:return @"failed";
    }
    return @"failed";
}
int SCCommand(NSArray<NSString *> *args){
    if(args.count==1&&[args[0] isEqual:@"--help"])return Usage(0);
    NSString *command=args.firstObject;
    if([command isEqual:@"snapshot"]){
        if(args.count<2||![@[@"create",@"list",@"compare"] containsObject:args[1]])return Usage(2);
        BOOL json=NO,hasDays=NO;NSInteger days=0;NSString *folder=nil;
        for(NSUInteger i=2;i<args.count;i++){
            if([args[i] isEqual:@"--json"])json=YES;
            else if([args[i] isEqual:@"--directory"]&&!folder){
                if(++i>=args.count||!args[i].isAbsolutePath)return Usage(2);
                folder=args[i];
            }else if([args[i] isEqual:@"--days"]&&!hasDays&&[args[1] isEqual:@"compare"]&&++i<args.count){
                hasDays=YES;
                days=[args[i] integerValue];if(days<0||days>36500||![[@(days) stringValue] isEqual:args[i]])return Usage(2);
            }else return Usage(2);
        }
        NSString *scope=folder?:@"default";
        if([args[1] isEqual:@"create"]){
            NSArray *policy=SCLoadProtections();if(!policy)return 1;
            SCCancellationToken *token=[SCCancellationToken new];NSMutableArray *notes=[NSMutableArray array];
            __block BOOL partial=NO;
            SCIssueSink issue=^(NSString *message){
                if(SCIsIncompleteIssue(message)||[message hasPrefix:@"[覆盖受限]"])partial=YES;
                if(notes.count<300)[notes addObject:message];
            };
            NSArray *rows=folder?SCAnalyzeDirectory([NSURL fileURLWithPath:folder],@"空间分析",token,policy,1,1,issue):SCAnalyze(@"空间分析",token,policy,1,1,issue);
            BOOL saved=!partial&&[SCLoadProtections() isEqual:policy]&&SCStoreSnapshotRows(scope,rows);
            if(!saved)[notes addObject:@"No snapshot saved."];
            return Report(rows,notes,json,@"snapshot-create",saved?0:3);
        }
        NSArray *history=SCReadSnapshots(scope);
        if([args[1] isEqual:@"compare"]){
            NSArray *diff=SCSnapshotChanges(history,days);
            return Report(diff?:@[],diff?@[]:@[@"No matching baseline."],json,@"snapshot-compare",diff?0:3);
        }
        NSMutableArray *rows=[NSMutableArray array];
        for(NSDictionary *snap in history)[rows addObject:@{@"name":[snap[@"date"] description],@"modified":snap[@"date"],@"detail":[NSString stringWithFormat:@"%lu folders",(unsigned long)[snap[@"rows"] count]]}];
        return Report(rows,@[],json,@"snapshot-list",0);
    }
    if([command isEqual:@"trash"]){
        if(args.count<2)return Usage(2);
        NSString *op=args[1];
        BOOL list=[op isEqual:@"list"],single=[op isEqual:@"delete"];
        NSString *batch=nil;BOOL json=NO;
        if(list)for(NSUInteger i=2;i<args.count;i++){
            if([args[i] isEqual:@"--json"]&&!json)json=YES;
            else if([args[i] isEqual:@"--batch"]&&!batch&&++i<args.count){
                batch=[[NSUUID alloc]initWithUUIDString:args[i]].UUIDString;
                if(!batch)return Usage(2);
            }else return Usage(2);
        }
        if(single?(args.count!=4||![args[2] isEqual:@"--file"]||![args[3] isAbsolutePath]):
           list?NO:
           (args.count!=2||![@[@"empty",@"preview"] containsObject:op]))return Usage(2);
        // Reject a destructive command without an interactive terminal
        // before enumerating the account's Trash or loading recovery data.
        if(!list&&![op isEqual:@"preview"]&&(!isatty(STDIN_FILENO)||!isatty(STDOUT_FILENO)))return Usage(2);
        NSArray *policy=SCLoadProtections();if(!policy)return 1;
        NSMutableArray *errors=[NSMutableArray array];
        NSArray *items=SCTrashInventory([SCCancellationToken new],policy,^(NSString *s){[errors addObject:s];});
        if(batch)items=[items filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"batch ==[c] %@",batch]];
        if(list)return Report(items,errors,json,@"trash",errors.count?3:0);
        if(errors.count)return Report(@[],errors,NO,@"blocked",3);
        if(single)items=[items filteredArrayUsingPredicate:[NSPredicate predicateWithFormat:@"path == %@",args[3]]];
        return SCTrashInteractive(items,policy,[op isEqual:@"preview"]);
    }
    if([command isEqual:@"scan"]||[command isEqual:@"clean"]){
        NSMutableArray *normalized=[NSMutableArray arrayWithObject:[@"--" stringByAppendingString:command]];
        for(NSUInteger i=1;i<args.count;i++){
            NSString *arg=args[i];
            if([arg isEqual:@"--full"])arg=@"index";
            else if([arg isEqual:@"--quick"])arg=@"cleanup";
            else if([arg isEqual:@"--category"]){if(++i>=args.count||[args[i] hasPrefix:@"-"])return Usage(2);arg=args[i];}
            [normalized addObject:arg];
        }
        args=normalized;
    }
    NSDictionary *pages=@{@"cleanup":@"系统清理",@"space":@"空间分析",@"large":@"大文件",@"duplicates":@"重复文件",
                          @"dev":@"开发工具",@"apps":@"应用管理",@"startup":@"启动项",@"system":@"系统检查",
        @"apple":@"Apple 生态",@"mail":@"邮件附件",@"messages":@"信息附件",@"photos":@"照片图库",@"media":@"媒体资源",@"icloud":@"iCloud",@"permissions":@"权限中心",@"tools":@"系统工具",
        @"external":@"外接磁盘",@"index":@"全盘索引",@"developer":@"开发环境",@"system-data":@"系统数据",
        @"downloads":@"下载管理",@"installers":@"安装包",@"browser":@"浏览器缓存",@"crashes":@"崩溃报告",
        @"updates":@"更新残留",@"hidden":@"隐藏文件",@"old":@"历史文件",@"similar":@"相似照片"};
    BOOL clean=NO,scan=NO,json=NO,yes=NO,dry=NO;
    NSString *choice=nil,*folder=nil,*ruleName=nil;
    NSMutableSet *paths=[NSMutableSet set];
    for(NSUInteger i=0;i<args.count;i++){
        NSString *arg=args[i];
        if([arg isEqual:@"--scan"])scan=YES;
        else if([arg isEqual:@"--clean"])clean=YES;
        else if([arg isEqual:@"--json"])json=YES;
        else if([arg isEqual:@"--yes"])yes=YES;
        else if([arg isEqual:@"--dry-run"])dry=YES;
        else if([arg isEqual:@"--rule"]&&!ruleName&&++i<args.count){ruleName=args[i];if(!ruleName.length||[ruleName hasPrefix:@"--"])return Usage(2);}
        else if([arg isEqual:@"--directory"]||[arg isEqual:@"--file"]){
            if(++i>=args.count||![args[i] hasPrefix:@"/"])return Usage(2);
            if([arg isEqual:@"--file"])[paths addObject:args[i]];
            else if(folder)return Usage(2);
            else folder=args[i];
        }else if(!choice&&pages[arg])choice=arg;
        else return Usage(2);
    }
    NSDictionary *rule=nil;
    if(ruleName){
        if(yes||folder||choice||paths.count||scan==clean)return Usage(2);
        for(NSDictionary *r in SCLoadRules())if([r[@"name"] isEqual:ruleName]){
            if(rule)return Usage(2);
            rule=r;
        }
        if(!rule)return Report(@[],@[@"Saved rule unavailable."],json,@"rule",3);
        folder=rule[@"directory"];scan=YES;clean=NO;
    }
    choice=choice?:@"cleanup";
    BOOL inspect=[@[@"apps",@"startup",@"system"] containsObject:choice];
    BOOL apple=[@[@"apple",@"icloud",@"mail",@"messages",@"photos",@"media",@"permissions",@"tools",@"external"] containsObject:choice];
    if((clean&&![@[@"cleanup",@"large",@"duplicates",@"dev"] containsObject:choice])||(apple&&folder))return Usage(2);
    if(clean==scan||(dry&&yes)||(scan&&(yes||paths.count))||
       (clean&&(!paths.count||inspect||[choice isEqual:@"space"]))||
       (folder&&(inspect||[choice isEqual:@"dev"])))return Usage(2);
    NSArray *p=SCLoadProtections();
    if(!p)return Report(@[],@[@"Protection settings unavailable."],json,@"error",1);
    SCCancellationToken *token=[SCCancellationToken new];
    NSMutableArray *issues=[NSMutableArray array];__block BOOL partial=NO;
    BOOL indexTask=[choice isEqual:@"index"]&&!rule;
    SCIssueSink issue=^(NSString *message){
        if(!indexTask&&(SCIsIncompleteIssue(message)||[message hasPrefix:@"[覆盖受限]"]))partial=YES;
        if(issues.count<300)[issues addObject:message];
    };
    NSUserDefaults *prefs=NSUserDefaults.standardUserDefaults;
    NSInteger large=[prefs integerForKey:@"SCLargeMB"],dup=[prefs integerForKey:@"SCDuplicateMB"];
    if(large<1||large>102400)large=100;if(dup<1||dup>102400)dup=1;
    NSString *page=pages[choice];
    NSURL *dir=folder?[NSURL fileURLWithPath:folder isDirectory:YES]:nil;
    if(rule){
        NSArray *files=SCAnalyzeRule(dir,[rule[@"recursive"] boolValue],token,p,issue);
        NSMutableArray *matched=[NSMutableArray array];
        for(NSDictionary *file in files)if(SCRuleMatches(rule,file))[matched addObject:file];
        if(![SCLoadProtections() isEqual:p])return 3;
        return Report(matched,issues,json,@"rule-preview",partial?3:0);
    }
    SCIndexScanStatus indexStatus={.completion=SCIndexCompletionFailed};
    NSArray *rows=apple?SCAppleInspect(page,token,p,issue):
        indexTask?SCIndexScanWithStatus(dir?:[NSURL fileURLWithPath:@"/"],token,p,&indexStatus,issue):
        [choice isEqual:@"developer"]?SCDeveloperInspect(dir,token,p,issue):
        [SCSpecialPages() containsObject:page]?SCSpecialScan(page,dir,token,p,issue):
        inspect?SCInspect(page,token,p,issue):folder?
        SCAnalyzeDirectory([NSURL fileURLWithPath:folder isDirectory:YES],page,token,p,large,dup,issue):
        SCAnalyze(page,token,p,large,dup,issue);
    if(![SCLoadProtections() isEqual:p])return Report(@[],@[@"Protection settings changed."],json,@"error",1);
    if(scan){
        if(indexTask){
            BOOL published=SCIndexStatusCanBrowse(indexStatus);
            NSUInteger total=published?indexStatus.totalIndexed:0;
            if(published)[issues addObject:[NSString stringWithFormat:SCBilingual(@"索引包含 %lu 项，展示前 %lu 项。",@"Index contains %lu items. Showing first %lu."),(unsigned long)total,(unsigned long)rows.count]];
            NSDictionary *details=@{@"indexStatus":IndexCompletionCode(indexStatus),@"indexCommitted":@(indexStatus.committed),@"indexBrowsable":@(published),
                @"excluded":@(indexStatus.excluded),@"unavailable":@(indexStatus.unavailable),@"totalIndexed":@(total)};
            // Limited and partial are explicitly non-complete even though
            // their newly committed read-only inventory may be browsed.
            return ReportWithDetails(published?rows:@[],issues,json,choice,indexStatus.completion==SCIndexCompletionComplete?0:3,details);
        }
        return Report(rows,issues,json,choice,partial?3:0);
    }
    NSMutableSet *selected=[NSMutableSet set];
    for(NSDictionary *row in rows)if(row[@"id"]&&[paths containsObject:row[@"path"]])[selected addObject:row[@"id"]];
    if(partial||selected.count!=paths.count){
        [issues addObject:@"Incomplete scan or unmatched file. Nothing moved."];
        return Report(@[],issues,json,@"blocked",3);
    }
    NSDictionary *plan=SCTrashPreviewWithToken(rows,selected,p,NO,token);
    if(![plan[@"canExecute"] boolValue])return Report(plan[@"skipped"],issues,json,@"blocked",3);
    if(!yes)return Report(plan[@"targets"],issues,json,@"preview",0);
    NSArray *out=SCTrashPerformPreview(plan,p,token);
    int status=0;
    for(NSDictionary *row in out){
        BOOL moved=[row[@"outcome"] isEqual:@"moved"];BOOL indexed=[row[@"recoveryRecorded"] boolValue];if(!moved||!indexed)status=3;
        if([row[@"journalHandled"] boolValue]){
            if(![row[@"journalPersisted"] boolValue])status=3;
            continue;
        }
        NSDictionary *record=@{@"page":@"CLI",@"path":row[@"path"]?:@"",@"planID":plan[@"planID"],
            @"timestamp":NSDate.date.description,@"result":row[@"status"]?:@"",@"movedBytes":row[@"movedBytes"]?:@0,
            @"issues":@(!moved||!indexed),@"detail":row[@"detail"]?:@"",@"count":@1};
        if(!SCAppendHistory(record,NULL)){status=3;if(issues.count<300)[issues addObject:@"History write failed."];}
    }
    return Report(out,issues,json,@"trash",status);
}
