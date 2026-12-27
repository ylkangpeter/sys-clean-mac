#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT BOOL SCValidProtection(NSString *entry);
FOUNDATION_EXPORT NSArray<NSString *> *_Nullable SCLoadProtections(void);
FOUNDATION_EXPORT BOOL SCSaveProtections(NSArray<NSString *> *entries);
FOUNDATION_EXPORT BOOL SCAppendHistory(NSDictionary *entry, NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCReadHistory(NSString * _Nullable * _Nullable error);
NS_ASSUME_NONNULL_END
