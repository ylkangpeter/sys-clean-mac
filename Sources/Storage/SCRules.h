#import <AppKit/AppKit.h>
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT void SCShowPreferences(NSWindow *parent, void (^refresh)(void));
FOUNDATION_EXPORT void SCApplyAppearance(void);
FOUNDATION_EXPORT NSArray *SCLoadRules(void);
FOUNDATION_EXPORT BOOL SCValidateRules(id rules);
FOUNDATION_EXPORT BOOL SCRuleMatches(NSDictionary *rule, NSDictionary *file);
FOUNDATION_EXPORT void SCShowRules(NSWindow *parent, void (^run)(NSURL *directory, NSDictionary *rule));
FOUNDATION_EXPORT void SCShowHistoryTools(NSWindow *parent, void (^refresh)(void));
NS_ASSUME_NONNULL_END
