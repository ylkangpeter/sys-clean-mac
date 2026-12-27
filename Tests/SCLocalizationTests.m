#import "SCLocalization.h"
#include <stdio.h>
static int failed;
#define CHECK(c) do { if (!(c)) { fprintf(stderr,"FAIL %d: %s\n",__LINE__,#c); failed++; } } while (0)
int main(void) {
    @autoreleasepool {
        NSDictionary *en=SCTestLocalizationCatalog(SCLanguageEnglish),*zh=SCTestLocalizationCatalog(SCLanguageChinese);
        CHECK(en.count>=400);
        CHECK(zh.count==en.count);
        CHECK([NSSet setWithArray:en.allKeys].count==en.count);
        CHECK([[NSSet setWithArray:en.allKeys] isEqual:[NSSet setWithArray:zh.allKeys]]);
        for(NSString *key in en){CHECK([en[key] isKindOfClass:NSString.class]&&[en[key] length]>0);CHECK([zh[key] isKindOfClass:NSString.class]&&[zh[key] length]>0);}
        CHECK([SCResolveLanguage(@[@"en-US"]) isEqual:SCLanguageEnglish]);
        CHECK([SCResolveLanguage(@[@"zh-Hans-CN",@"en-US"]) isEqual:SCLanguageChinese]);
        CHECK([SCResolveLanguage(@[@"zh_CN"]) isEqual:SCLanguageChinese]);
        CHECK([SCResolveLanguage(@[@"fr-FR",@"zh-Hans"]) isEqual:SCLanguageChinese]);
        CHECK([SCResolveLanguage(@[@"zh-Hant-TW"]) isEqual:SCLanguageEnglish]);
        CHECK([SCResolveLanguage(@[@"ja-JP"]) isEqual:SCLanguageEnglish]);
        CHECK([SCResolveLanguage(@[]) isEqual:SCLanguageEnglish]);
        CHECK(SCSetLanguagePreference(SCLanguageEnglish));
        CHECK([SCActiveLanguage() isEqual:SCLanguageEnglish]);
        CHECK([SCPageLabel(SCPageCleanup) isEqual:@"Cleanup"]);
        NSString *marker=SCIncompleteIssue(@"test");
        CHECK(SCIsIncompleteIssue(marker));
        CHECK([SCDisplayIssue(marker) isEqual:@"[Incomplete] test"]);
        NSDictionary *row=@{@"category":SCCategoryDuplicate,@"groupNumber":@3};
        CHECK([SCRowCategoryLabel(row) isEqual:@"Suspected duplicate group 3"]);
        CHECK([SCRowCategoryLabel(@{@"category":SCCategoryDuplicate,@"groupNumber":@3,@"duplicateVerified":@YES}) isEqual:@"Verified duplicate group 3"]);
        CHECK([SCPageLabel(SCPageHistory) isEqual:@"History"]);
        CHECK([SCHistoryPageLabel(@"系统清理") isEqual:@"Cleanup"]);
        CHECK([SCHistoryResultLabel(@{@"outcome":@"blocked"}) isEqual:@"Not moved"]);
        CHECK([SCHistoryResultLabel(@{@"result":@"已跳过"}) isEqual:@"Skipped"]);
        NSString *timestamp=SCHistoryTimestampNow(),*enDate=SCHistoryDateLabel(timestamp);
        CHECK(enDate.length>0 && ![enDate isEqual:@"—"]);
        CHECK([SCFormatBytes(@(1024ULL*1024ULL)) containsString:@"MB"]);
        CHECK(SCSetLanguagePreference(SCLanguageChinese));
        CHECK([SCActiveLanguage() isEqual:SCLanguageChinese]);
        CHECK([SCPageLabel(SCPageCleanup) isEqual:@"系统清理"]);
        CHECK([SCPageLabel(SCPageHistory) isEqual:@"历史记录"]);
        CHECK([SCRowCategoryLabel(row) isEqual:@"疑似重复组 3"]);
        CHECK([SCRowCategoryLabel(@{@"category":SCCategoryDuplicate,@"groupNumber":@3,@"duplicateVerified":@YES}) isEqual:@"已验证重复组 3"]);
        CHECK(SCIsIncompleteIssue(marker)&&[SCDisplayIssue(marker) isEqual:@"[不完整] test"]);
        CHECK([SCHistoryPageLabel(@"系统清理") isEqual:@"系统清理"]);
        CHECK([SCHistoryResultLabel(@{@"outcome":@"blocked"}) isEqual:@"未移动"]);
        CHECK([SCHistoryDateLabel(timestamp) length]>0);
        CHECK([SCHistoryDateLabel(@"12/2/26 10:00") containsString:@"原记录时间"]);
        CHECK([SCL(@"not.a.real.key") isEqual:@"not.a.real.key"]);
        CHECK(!SCSetLanguagePreference(@"invalid"));
        CHECK([SCActiveLanguage() isEqual:SCLanguageChinese]);
        CHECK(SCSetLanguagePreference(SCLanguageEnglish));
        printf("Localization tests: %d failures\n",failed);
    }
    return failed?1:0;
}
