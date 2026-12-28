#ifndef SC_LOCALIZATION_H
#define SC_LOCALIZATION_H
#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
// Stable routing/storage keys; labels must be translated only for presentation.
#define SCPageOverview @"page.overview"
#define SCPageCleanup @"page.cleanup"
#define SCPageSpace @"page.space"
#define SCPageLarge @"page.large"
#define SCPageDuplicates @"page.duplicates"
#define SCPageApplications @"page.applications"
#define SCPageStartup @"page.startup"
#define SCPageSystem @"page.system"
#define SCPageHistory @"page.history"
#define SCPageSettings @"page.settings"
#define SCPageReview @"page.review"
#define SCPageDeveloper @"page.developer"
#define SCPageMigration @"page.migration"
#define SCPageCustomRules @"page.custom_rules"
#define SCCategoryCache @"category.cache"
#define SCCategoryLog @"category.log"
#define SCCategoryDirectory @"category.directory"
#define SCCategoryDuplicate @"category.duplicate"
#define SCCategoryApplication @"category.application"
#define SCCategoryResidual @"category.residual"
#define SCCategoryScope @"category.scope"
#define SCCategoryLaunchAgent @"category.launch_agent"
#define SCCategoryLogin @"category.login_item"
#define SCCategorySystem @"category.system"
#define SCCategoryDisk @"category.disk"
#define SCCategoryCapacity @"category.capacity"
#define SCCategoryProtection @"category.protection"
#define SCCategoryHistory @"category.history"
#define SCCategoryPreview @"category.preview"
#define SCCategoryCustomRule @"category.custom_rule"
#define SCCategoryDeveloper @"category.developer"
#define SCCategoryMigration @"category.migration"
#define SCCategorySnapshot @"category.snapshot"

FOUNDATION_EXPORT NSNotificationName const SCLanguageDidChangeNotification;
FOUNDATION_EXPORT NSString * const SCLanguageSystem;
FOUNDATION_EXPORT NSString * const SCLanguageEnglish;
FOUNDATION_EXPORT NSString * const SCLanguageChinese;
FOUNDATION_EXPORT NSArray<NSString *> *SCLanguageChoices(void);
FOUNDATION_EXPORT NSString *SCResolveLanguage(NSArray<NSString *> *preferredLanguages);
FOUNDATION_EXPORT NSString *SCLanguagePreference(void);
FOUNDATION_EXPORT NSString *SCActiveLanguage(void);
FOUNDATION_EXPORT BOOL SCSetLanguagePreference(NSString *preference);
FOUNDATION_EXPORT NSString *SCLanguageLabel(NSString *preference);
// Stable catalog key with deterministic selected-language -> English -> key fallback.
FOUNDATION_EXPORT NSString *SCL(NSString *key);
FOUNDATION_EXPORT NSString *SCPageLabel(NSString *page);
FOUNDATION_EXPORT NSString *SCRowCategoryLabel(NSDictionary *row);
FOUNDATION_EXPORT NSString *SCFormatBytes(NSNumber *_Nullable bytes);
FOUNDATION_EXPORT NSString *SCFormatDate(id _Nullable date);
FOUNDATION_EXPORT NSString *SCPOSIXErrorDescription(int errorCode);
// Internal diagnostic envelope is never translated or used for presentation.
FOUNDATION_EXPORT NSString *SCIncompleteIssue(NSString *description);
FOUNDATION_EXPORT BOOL SCIsIncompleteIssue(NSString *_Nullable issue);
FOUNDATION_EXPORT NSString *SCDisplayIssue(NSString *_Nullable issue);
// New history uses stable IDs, machine outcome codes and ISO-8601 timestamps.
FOUNDATION_EXPORT NSString *SCHistoryTimestampNow(void);
FOUNDATION_EXPORT NSString *SCHistoryPageLabel(id _Nullable page);
FOUNDATION_EXPORT NSString *SCHistoryDateLabel(id _Nullable timestamp);
FOUNDATION_EXPORT NSString *SCHistoryResultLabel(NSDictionary *entry);
#ifdef SC_I18N_TESTING
FOUNDATION_EXPORT NSDictionary<NSString *,NSString *> *SCTestLocalizationCatalog(NSString *language);
#endif
NS_ASSUME_NONNULL_END
#endif
