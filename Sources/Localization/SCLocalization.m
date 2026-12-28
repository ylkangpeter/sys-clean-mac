#import "SCLocalization.h"
#include <errno.h>

NSNotificationName const SCLanguageDidChangeNotification=@"SCLanguageDidChange";
NSString * const SCLanguageSystem=@"system";
NSString * const SCLanguageEnglish=@"en";
NSString * const SCLanguageChinese=@"zh-Hans";
static NSString * const SCLanguagePreferenceKey=@"SCUILanguage";
static NSString * const SCIncompleteMarker=@"[SC_INCOMPLETE] ";
#ifdef SC_I18N_TESTING
static NSString *testPreference;
#endif

NSArray<NSString *> *SCLanguageChoices(void) {return @[SCLanguageSystem,SCLanguageEnglish,SCLanguageChinese];}
NSString *SCResolveLanguage(NSArray<NSString *> *preferredLanguages) {
    for(id value in preferredLanguages) {
        if(![value isKindOfClass:NSString.class])continue;
        NSString *name=[[[value stringByReplacingOccurrencesOfString:@"_" withString:@"-"] lowercaseString] copy];
        NSArray<NSString *> *parts=[name componentsSeparatedByString:@"-"];
        NSString *base=parts.firstObject;
        if([base isEqual:@"en"])return SCLanguageEnglish;
        if([base isEqual:@"zh"]){
            // Do not mislabel Traditional Chinese as Simplified Chinese.
            if([parts containsObject:@"hant"]||[parts containsObject:@"tw"]||[parts containsObject:@"hk"]||[parts containsObject:@"mo"])continue;
            return SCLanguageChinese;
        }
    }
    return SCLanguageEnglish;
}
static NSObject *PreferenceLock(void) {
    static NSObject *lock;static dispatch_once_t once;
    dispatch_once(&once,^{lock=[NSObject new];});return lock;
}
NSString *SCLanguagePreference(void) {
    @synchronized(PreferenceLock()) {
#ifdef SC_I18N_TESTING
        NSString *value=testPreference?:[NSUserDefaults.standardUserDefaults stringForKey:@"SCLanguage"]?:SCLanguageEnglish;
#else
        id value=[[NSUserDefaults standardUserDefaults] objectForKey:SCLanguagePreferenceKey]?:[NSUserDefaults.standardUserDefaults stringForKey:@"SCLanguage"];
#endif
        if([value isEqual:@"zh"])return SCLanguageChinese;
        return [value isKindOfClass:NSString.class]&&[SCLanguageChoices() containsObject:value]?value:SCLanguageSystem;
    }
}
NSString *SCActiveLanguage(void) {
    NSString *value=SCLanguagePreference();
    if([value isEqual:SCLanguageSystem])return SCResolveLanguage(NSLocale.preferredLanguages);
    return value;
}
BOOL SCSetLanguagePreference(NSString *preference) {
    if(![SCLanguageChoices() containsObject:preference])return NO;
    @synchronized(PreferenceLock()) {
#ifdef SC_I18N_TESTING
        testPreference=[preference copy];
#else
        [[NSUserDefaults standardUserDefaults] setObject:preference forKey:SCLanguagePreferenceKey];
#endif
    }
    // Controllers change preference only on the main thread when idle, making
    // all previously rendered diagnostics an immutable snapshot in one locale.
    [[NSNotificationCenter defaultCenter] postNotificationName:SCLanguageDidChangeNotification object:nil];
    return YES;
}
static NSString *ResourceDirectory(void) {
#ifdef SC_I18N_TESTING
    // Test binaries run from repository root by test.sh. Never used in app.
    return @"Resources";
#else
    return NSBundle.mainBundle.resourcePath;
#endif
}
static NSDictionary *LoadStrings(NSString *language) {
    NSString *dir=[ResourceDirectory() stringByAppendingPathComponent:[language stringByAppendingPathExtension:@"lproj"]];
    NSMutableDictionary *all=[NSMutableDictionary dictionary];
    // Every shipped table is audited for matching keys and placeholders by
    // check-localizations.py. Discover local .strings tables in a stable order
    // so modules can add their own catalogs without editing this loader.
    NSArray<NSString *> *tables=[[[NSFileManager defaultManager] contentsOfDirectoryAtPath:dir error:NULL] sortedArrayUsingSelector:@selector(compare:)];
    for(NSString *table in tables){
        if(![[table pathExtension] isEqualToString:@"strings"])continue;
        NSDictionary *strings=[NSDictionary dictionaryWithContentsOfFile:[dir stringByAppendingPathComponent:table]];
        if([strings isKindOfClass:NSDictionary.class]){
            for(NSString *key in strings)if(!all[key])all[key]=strings[key];
        }
    }
    return [all copy];
}
static NSDictionary *Catalog(NSString *language) {
    static NSDictionary *en,*zh;
    static dispatch_once_t once;
    dispatch_once(&once,^{en=LoadStrings(SCLanguageEnglish);zh=LoadStrings(SCLanguageChinese);});
    return [language isEqual:SCLanguageChinese]?zh:en;
}
NSString *SCL(NSString *key) {
    if(![key isKindOfClass:NSString.class]||!key.length)return @"";
    id s=Catalog(SCActiveLanguage())[key];
    if(![s isKindOfClass:NSString.class])s=Catalog(SCLanguageEnglish)[key];
    return [s isKindOfClass:NSString.class]?s:key;
}
#ifdef SC_I18N_TESTING
NSDictionary<NSString *,NSString *> *SCTestLocalizationCatalog(NSString *language){return Catalog(language);}
#endif
NSString *SCLanguageLabel(NSString *preference) {
    if([preference isEqual:SCLanguageEnglish])return SCL(@"language.en");
    if([preference isEqual:SCLanguageChinese])return SCL(@"language.zh_hans");
    return SCL(@"language.system");
}
NSString *SCPageLabel(NSString *page) {
    if([@[SCPageOverview,SCPageCleanup,SCPageSpace,SCPageLarge,SCPageDuplicates,SCPageApplications,
         SCPageStartup,SCPageSystem,SCPageHistory,SCPageSettings,SCPageReview,SCPageDeveloper,SCPageMigration,SCPageCustomRules] containsObject:page?:@""])return SCL(page);
    return SCL(@"common.unknown");
}
NSString *SCRowCategoryLabel(NSDictionary *row) {
    NSString *key=row[@"category"];
    if([key isEqual:SCCategoryDuplicate]&&[row[@"groupNumber"] isKindOfClass:NSNumber.class])
        return [NSString stringWithFormat:SCL([row[@"duplicateVerified"] boolValue]?@"category.verified_duplicate_group":@"category.duplicate_group"),(unsigned long)[row[@"groupNumber"] unsignedIntegerValue]];
    if([@[SCCategoryCache,SCCategoryLog,SCCategoryDirectory,SCCategoryDuplicate,SCCategoryApplication,
        SCCategoryResidual,SCCategoryScope,SCCategoryLaunchAgent,SCCategoryLogin,SCCategorySystem,
        SCCategoryDisk,SCCategoryCapacity,SCCategoryProtection,SCCategoryHistory,SCCategoryPreview,SCCategoryCustomRule,SCCategoryDeveloper,SCCategoryMigration,SCCategorySnapshot,@"category.metadata_file",@"category.metadata_scope"] containsObject:key?:@""])return SCL(key);
    return @"—";
}
static NSLocale *DisplayLocale(void) {
    return [[NSLocale alloc] initWithLocaleIdentifier:[SCActiveLanguage() isEqual:SCLanguageChinese]?@"zh_CN":@"en_US"];
}
NSString *SCFormatBytes(NSNumber *number) {
    if(![number isKindOfClass:NSNumber.class])return @"—";
    NSArray *units=@[@"B",@"KB",@"MB",@"GB",@"TB",@"PB",@"EB"];
    double value=(double)number.unsignedLongLongValue;
    NSUInteger i=0;
    while(value>=1000.0&&i+1<units.count){value/=1000.0;i++;}
    NSNumberFormatter *fmt=[NSNumberFormatter new];fmt.locale=DisplayLocale();
    fmt.numberStyle=NSNumberFormatterDecimalStyle;fmt.maximumFractionDigits=i?1:0;
    fmt.minimumFractionDigits=0;
    NSString *amount=[fmt stringFromNumber:@(value)]?:number.stringValue;
    return [NSString stringWithFormat:SCL(@"bytes.value"),amount,units[i]];
}
NSString *SCFormatDate(id obj) {
    if(![obj isKindOfClass:NSDate.class])return @"—";
    NSDateFormatter *formatter=[NSDateFormatter new];formatter.locale=DisplayLocale();
    formatter.dateStyle=NSDateFormatterShortStyle;formatter.timeStyle=NSDateFormatterShortStyle;
    return [formatter stringFromDate:obj]?:@"—";
}
NSString *SCPOSIXErrorDescription(int code) {
    switch(code){
        case EACCES:return SCL(@"error.posix.access");
        case EPERM:return SCL(@"error.posix.permission");
        case ENOENT:return SCL(@"error.posix.missing");
        case ENOTDIR:return SCL(@"error.posix.not_dir");
        case EIO:return SCL(@"error.posix.io");
        case ELOOP:return SCL(@"error.posix.symlink");
        case EBUSY:return SCL(@"error.posix.busy");
        case EINVAL:return SCL(@"error.posix.invalid");
        case EINTR:return SCL(@"error.posix.interrupted");
        case ENOMEM:return SCL(@"error.posix.memory");
        case EMFILE:case ENFILE:return SCL(@"error.posix.limit");
        case EOVERFLOW:return SCL(@"error.posix.overflow");
        case ENOSPC:return SCL(@"error.posix.no_space");
        case EROFS:return SCL(@"error.posix.read_only");
        case EEXIST:return SCL(@"error.posix.exists");
        case EISDIR:return SCL(@"error.posix.is_dir");
        case ENOTSUP:return SCL(@"error.posix.unsupported");
        case EAGAIN:return SCL(@"error.posix.retry");
        case EBADF:return SCL(@"error.posix.bad_fd");
        default:return SCL(@"common.system_error");
    }
}
NSString *SCIncompleteIssue(NSString *description) {return [SCIncompleteMarker stringByAppendingString:description?:@""];}
BOOL SCIsIncompleteIssue(NSString *issue) {return [issue hasPrefix:SCIncompleteMarker]||[issue hasPrefix:@"[不完整]"]||[issue hasPrefix:@"[覆盖受限]"];}
NSString *SCDisplayIssue(NSString *issue) {
    if(![issue hasPrefix:SCIncompleteMarker])return issue?:@"";
    return [SCL(@"common.incomplete_prefix") stringByAppendingString:[issue substringFromIndex:SCIncompleteMarker.length]];
}
static NSDictionary *LegacyHistoryMap(void) {
    static NSDictionary *map;static dispatch_once_t once;
    dispatch_once(&once,^{map=[NSDictionary dictionaryWithContentsOfFile:[ResourceDirectory() stringByAppendingPathComponent:@"LegacyHistory.plist"]]?:@{};});
    return map;
}
NSString *SCHistoryTimestampNow(void) {
    NSISO8601DateFormatter *f=[NSISO8601DateFormatter new];
    return [f stringFromDate:NSDate.date];
}
NSString *SCHistoryPageLabel(id page) {
    if(![page isKindOfClass:NSString.class])return SCL(@"history.legacy_unknown");
    NSString *mapped=LegacyHistoryMap()[page]?:page;
    if([@[@"page.trash_delete",@"page.trash_restore"] containsObject:mapped])return SCL(mapped);
    if([mapped hasPrefix:@"page."])return SCPageLabel(mapped);
    return SCL(@"history.legacy_unknown");
}
NSString *SCHistoryDateLabel(id timestamp) {
    if(![timestamp isKindOfClass:NSString.class]||![timestamp length])return @"—";
    NSISO8601DateFormatter *f=[NSISO8601DateFormatter new];NSDate *date=[f dateFromString:timestamp];
    if(date)return SCFormatDate(date);
    // Older builds stored locale-dependent strings without timezone; guessing
    // an exact date or timezone would be misleading. Preserve the original.
    return [NSString stringWithFormat:SCL(@"history.legacy_timestamp"),timestamp];
}
NSString *SCHistoryResultLabel(NSDictionary *entry) {
    NSString *code=entry[@"outcome"];
    if([code isKindOfClass:NSString.class]) {
        NSDictionary *map=@{@"invalidSelection":@"status.skipped",@"invalidCandidate":@"status.skipped",
          @"duplicate":@"status.skipped",@"partial":@"status.skipped",@"stale":@"status.skipped",
          @"invalidInput":@"status.rejected",@"invalidPlan":@"status.rejected",
          @"protectionsChanged":@"status.rejected",@"incompletePlan":@"status.rejected",
          @"invalidContext":@"status.rejected",@"cancelled":@"status.cancelled",
          @"blocked":@"status.not_moved",@"noSelection":@"status.not_moved",
          @"simulatedFailure":@"status.sim_failed",@"simulatedSuccess":@"status.sim_succeeded",
          @"simulatedUncertain":@"status.sim_uncertain",@"stopped":@"status.rejected",
          @"moved":@"parity.trash.moved",@"deleted":@"journal.deleted",
          @"restored":@"journal.restored",@"copied":@"journal.copied",@"failed":@"parity.trash.failed",
          @"uncertain":@"parity.trash.uncertain",@"noSurvivor":@"parity.duplicates.survivor.required",
          @"pending":@"journal.pending",@"reviewed":@"journal.reviewed",@"journalBlocked":@"journal.pending_failed"};
        if([entry[@"page"] isEqual:@"page.trash_delete"]||[entry[@"page"] isEqual:@"page.trash_restore"]){
            if([code isEqual:@"failed"])return SCL(@"journal.operation_failed");
            if([code isEqual:@"uncertain"])return SCL(@"journal.operation_uncertain");
        }
        NSString *k=map[code];if(k)return SCL(k);
    }
    id old=entry[@"result"];
    if(!old){
        if([entry[@"cancelled"] boolValue])return SCL(@"history.cancelled_scan");
        if([entry[@"partial"] boolValue])return SCL(@"history.incomplete_scan");
        return SCL(@"common.scan");
    }
    if(![old isKindOfClass:NSString.class])return SCL(@"history.unknown_result");
    NSString *mapped=LegacyHistoryMap()[old];if(mapped)return SCL(mapped);
    return SCL(@"history.unknown_result");
}
