#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
FOUNDATION_EXPORT NSUInteger SCHistoryDays(void);
FOUNDATION_EXPORT NSUInteger SCHistoryCapacity(void);
FOUNDATION_EXPORT BOOL SCSetHistoryLimits(NSUInteger days, NSUInteger bytes);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCRedactedHistory(NSArray<NSDictionary *> *rows);
FOUNDATION_EXPORT BOOL SCValidProtection(NSString *entry);
FOUNDATION_EXPORT NSArray<NSString *> *_Nullable SCLoadProtections(void);
FOUNDATION_EXPORT BOOL SCSaveProtections(NSArray<NSString *> *entries);
FOUNDATION_EXPORT BOOL SCAppendHistory(NSDictionary *entry, NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCReadHistory(NSString * _Nullable * _Nullable error);
FOUNDATION_EXPORT BOOL SCClearHistory(NSString * _Nullable * _Nullable error);
NS_ASSUME_NONNULL_END
