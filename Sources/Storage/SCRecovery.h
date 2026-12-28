#import <Foundation/Foundation.h>
FOUNDATION_EXPORT BOOL SCRecoveryRecord(NSString *original, NSString *destination, NSString *batch);
// Empty dictionary means no matching record. nil means the store cannot be verified.
FOUNDATION_EXPORT NSDictionary *SCRecoveryLookup(NSString *destination);
