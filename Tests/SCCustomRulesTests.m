#import "SCCustomRules.h"
#import "SCLocalization.h"
#include <stdio.h>
#include <stdint.h>

// No scans of real user directories, no preferences writes, no system Trash.
// Paths below are only synthetic strings under the current account's known
// home; they are never created or enumerated. The only preview tests fail
// before the metadata scanner is entered (mismatched root/disabled rule).
static int failures;
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
static NSMutableDictionary *Rule(NSString *home){
    return [@{@"name":@"Synthetic custom fixture",@"root":[home stringByAppendingPathComponent:@"Downloads/SysCleanSyntheticRuleFixture"],
        @"include":@[@"*.tmp",@"*.log"],@"exclude":@[@"keep*"],@"extensions":@[@"tmp",@"log"],
        @"days":@2,@"minBytes":@100,@"recursive":@YES,@"enabled":@YES} mutableCopy];
}
static NSMutableDictionary *Change(NSDictionary *r,NSString *key,id value){NSMutableDictionary *copy=[r mutableCopy];copy[key]=value;return copy;}
static NSData *JSON(id value){return [NSJSONSerialization dataWithJSONObject:value options:0 error:NULL];}
int main(void){
    @autoreleasepool{
        NSString *home=SCCurrentHome();CHECK(home!=nil);if(!home)return 1;
        NSString *error=nil;NSMutableDictionary *r=Rule(home);NSDictionary *normal=SCNormalizeCustomRule(r,&error);
        CHECK(normal!=nil);CHECK(error==nil);
        NSDate *now=[NSDate dateWithTimeIntervalSince1970:1720000000];NSDate *twoDays=[now dateByAddingTimeInterval:-2*86400];
        NSDate *recent=[now dateByAddingTimeInterval:-2*86400+1];NSDate *future=[now dateByAddingTimeInterval:1];
        CHECK((SCCustomRuleMatchesMetadata(normal,@[@"old.tmp"],100,twoDays,now)));
        CHECK((SCCustomRuleMatchesMetadata(normal,@[@"nested",@"OLD.LOG"],500,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"KEEP-old.tmp"],500,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"a.log"],99,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"a.tmp"],100,recent,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"a.tmp"],100,future,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"a.bin"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"..",@"a.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"hidden/.config",@"a.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@".private",@"a.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"foo.PhOtOsLiBrArY",@"a.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"My.app",@"a.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[@"bad/backslash.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(normal,@[],100,twoDays,now)));
        NSMutableDictionary *direct=Change(r,@"recursive",@NO);
        CHECK((SCCustomRuleMatchesMetadata(direct,@[@"one.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(direct,@[@"nested",@"a.tmp"],100,twoDays,now)));
        NSMutableDictionary *disabled=Change(r,@"enabled",@NO);
        CHECK((!SCCustomRuleMatchesMetadata(disabled,@[@"one.tmp"],100,twoDays,now)));
        NSMutableDictionary *unicode=Change(r,@"include",@[@"?.tmp"]);
        CHECK((SCCustomRuleMatchesMetadata(unicode,@[@"文.tmp"],100,twoDays,now)));
        CHECK((SCCustomRuleMatchesMetadata(unicode,@[@"e\u0301.tmp"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(unicode,@[@"ab.tmp"],100,twoDays,now)));
        NSMutableDictionary *extensionOnly=Change(r,@"include",@[@"*"]);
        extensionOnly[@"extensions"]=@[@"TMP"];
        CHECK((SCCustomRuleMatchesMetadata(extensionOnly,@[@"a.TMP"],100,twoDays,now)));
        CHECK((!SCCustomRuleMatchesMetadata(extensionOnly,@[@"a.log"],100,twoDays,now)));

        // Whole standard directories need a substantive filter; whole home,
        // system paths, application/package/hidden paths and peer user roots
        // cannot be enabled even with a restrictive filter.
        NSMutableDictionary *whole=Change(r,@"root",[home stringByAppendingPathComponent:@"Downloads"]);
        CHECK(SCNormalizeCustomRule(whole,&error)!=nil);
        whole[@"days"]=@0;whole[@"minBytes"]=@0;whole[@"include"]=@[@"*"];whole[@"extensions"]=@[];
        CHECK(SCNormalizeCustomRule(whole,&error)==nil);
        whole[@"include"]=@[@"?.*"];CHECK(SCNormalizeCustomRule(whole,&error)!=nil);
        whole[@"include"]=@[@"*.tmp",@"*?"];CHECK(SCNormalizeCustomRule(whole,&error)==nil);
        whole[@"include"]=@[@"*"];whole[@"extensions"]=@[@"tmp"];CHECK(SCNormalizeCustomRule(whole,&error)!=nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",home),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",@"/System/Library"),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",@"/"),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",@"/Volumes/External/Work"),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",[home stringByAppendingPathComponent:@"Library/Caches/example"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",[home stringByAppendingString:@"/Downloads/../Library"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",[home stringByAppendingPathComponent:@"Downloads/.private"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",[home stringByAppendingPathComponent:@"Downloads/Example.app/Contents"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",[home stringByAppendingPathComponent:@"Downloads/Library/Example"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",[home stringByAppendingPathComponent:@"Downloads/Managed Preferences/Example"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"root",[home stringByAppendingString:@"2/Downloads/example"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"include",@[]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"include",@[@"../../*" ]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"exclude",@[@"duplicate",@"DUPLICATE"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"extensions",@[@".tmp"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"extensions",@[@"t?mp"]),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"days",@-1),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"days",@1.25),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"days",@YES),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"days",@36501),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"minBytes",@(UINT64_MAX)),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"recursive",@1),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"enabled",@"true"),NULL)==nil);
        CHECK(SCNormalizeCustomRule(Change(r,@"unknown",@0),NULL)==nil);
        NSMutableDictionary *missing=[r mutableCopy];[missing removeObjectForKey:@"root"];
        CHECK(SCNormalizeCustomRule(missing,NULL)==nil);
        NSMutableArray *many=[NSMutableArray array];for(NSUInteger i=0;i<33;i++)[many addObject:[NSString stringWithFormat:@"item%lu",(unsigned long)i]];
        CHECK(SCNormalizeCustomRule(Change(r,@"exclude",many),NULL)==nil);

        NSData *encoded=SCCustomRulesExportJSON(@[r],&error);CHECK(encoded!=nil&&error==nil);
        NSArray *loaded=SCCustomRulesImportJSON(encoded,&error);CHECK(loaded.count==1&&error==nil);
        CHECK([loaded.firstObject isEqual:normal]);
        CHECK([SCCustomRulesImportJSON(SCCustomRulesExportJSON(@[],NULL),NULL) isEqual:@[]]);
        CHECK((!SCCustomRulesExportJSON(@[r,Change(r,@"name",@"SYNTHETIC CUSTOM FIXTURE")],NULL)));
        CHECK((!SCCustomRulesImportJSON(JSON(@{@"version":@2,@"rules":@[r]}),NULL)));
        CHECK((!SCCustomRulesImportJSON(JSON(@{@"version":@1,@"rules":@[r],@"unknown":@1}),NULL)));
        CHECK(!SCCustomRulesImportJSON([@"{\"version\":1,\"version\":1,\"rules\":[]}" dataUsingEncoding:NSUTF8StringEncoding],NULL));
        CHECK(!SCCustomRulesImportJSON([@"{\"version\":1,\"versi\\u006fn\":1,\"rules\":[]}" dataUsingEncoding:NSUTF8StringEncoding],NULL));
        CHECK(!SCCustomRulesImportJSON([@"{\"version\":1,\"rules\":[[[[[[[[[[[[[[]]]]]]]]]]]]]]}" dataUsingEncoding:NSUTF8StringEncoding],NULL));
        CHECK(!SCCustomRulesImportJSON([NSMutableData dataWithLength:256*1024+1],NULL));
        CHECK(!SCCustomRulesImportJSON([@"{" dataUsingEncoding:NSUTF8StringEncoding],NULL));
        NSDictionary *escapedName=Change(r,@"name",@"name with quote \" and slash \\");
        CHECK(SCNormalizeCustomRule(escapedName,NULL)!=nil);
        CHECK([SCCustomRulesImportJSON(SCCustomRulesExportJSON(@[escapedName],NULL),NULL).firstObject[@"name"] isEqual:escapedName[@"name"]]);

        NSData *backupData=SCPreferencesBackupData(@[@"/synthetic/private", @"ext:pdf"],@[r],&error);
        CHECK(backupData&&error==nil);
        NSDictionary *backup=SCPreferencesBackupParse(backupData,&error);
        CHECK(backup&&error==nil);
        NSDictionary *merged=SCPreferencesBackupMerge(backup,@[@"/synthetic/existing"],@[],&error);
        CHECK(merged&&[merged[@"protections"] count]==3&&[merged[@"rules"] count]==1);
        CHECK([merged[@"protections"] containsObject:@"/synthetic/existing"]);
        CHECK(SCPreferencesBackupMerge(backup,merged[@"protections"],merged[@"rules"],NULL)!=nil);
        CHECK(!SCPreferencesBackupMerge(backup,@[],@[Change(r,@"days",@999)],&error)&&error);
        CHECK(!SCPreferencesBackupParse([@"{\"version\":1,\"protections\":[],\"rules\":[],\"protections\":[]}" dataUsingEncoding:NSUTF8StringEncoding],NULL));
        CHECK(!SCPreferencesBackupParse([@"{\"version\":true,\"protections\":[],\"rules\":[]}" dataUsingEncoding:NSUTF8StringEncoding],NULL));
        CHECK(!SCPreferencesBackupParse([@"{\"version\":1,\"protections\":[\"ext:PDF\"],\"rules\":[]}" dataUsingEncoding:NSUTF8StringEncoding],NULL));
        CHECK(!SCPreferencesBackupParse([NSMutableData dataWithLength:1024*1024+1],NULL));
        CHECK((!SCPreferencesBackupData(@[@"ext:pdf",@"ext:pdf"],@[],NULL)));
        __block NSUInteger issues=0;SCCancellationToken *token=[SCCancellationToken new];
        SCIssueSink sink=^(NSString *message){(void)message;issues++;};
        NSDictionary *preview=SCPreviewCustomRule(r,[NSURL fileURLWithPath:@"/tmp/SysCleanSyntheticNonMatchingRulePath"],token,@[],sink);
        CHECK([preview[@"partial"] boolValue]&&[preview[@"rows"] count]==0&&[preview[@"error"] isKindOfClass:NSString.class]);
        preview=SCPreviewCustomRule(disabled,[NSURL fileURLWithPath:r[@"root"]],token,@[],sink);
        CHECK([preview[@"partial"] boolValue]&&[preview[@"rows"] count]==0&&issues==0);
        printf("Custom cleanup rule synthetic tests: %d failure(s)\n",failures);
    }
    return failures?1:0;
}
