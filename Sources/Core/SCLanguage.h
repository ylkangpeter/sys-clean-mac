#import <Foundation/Foundation.h>
FOUNDATION_EXPORT BOOL SCEnglish(void);
FOUNDATION_EXPORT NSString *SCBilingual(NSString *zh, NSString *en);
FOUNDATION_EXPORT NSString *SCText(NSString *value);
FOUNDATION_EXPORT void SCSetLanguage(NSString *choice);

// Language is shared by all visible/retained application windows.
FOUNDATION_EXPORT BOOL SCLanguageCanChangeAcrossWindows(void);
