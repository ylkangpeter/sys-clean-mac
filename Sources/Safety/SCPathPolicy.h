#ifndef SC_PATH_POLICY_H
#define SC_PATH_POLICY_H

#import <Foundation/Foundation.h>
#import "SCCore.h"

NS_ASSUME_NONNULL_BEGIN

#pragma mark - Version and V1 root identifiers

FOUNDATION_EXPORT NSString * const SCPathPolicyVersion;

FOUNDATION_EXPORT NSString * const SCPathRootUserCaches;
FOUNDATION_EXPORT NSString * const SCPathRootUserLogs;

#pragma mark - Lexical decisions

/*
 A lexical decision never grants filesystem access,
 traversal permission or cleanup authorization.

 Denied is deliberately the zero value.
 */
typedef NS_ENUM(NSInteger, SCPathDecision) {
    SCPathDecisionDenied = 0,
    SCPathDecisionRequiresVerification = 1
};

#pragma mark - Immutable lexical evaluation result

@interface SCPathEvaluation : NSObject <NSCopying>

@property (nonatomic, readonly)
    SCPathDecision decision;

@property (nonatomic, readonly)
    SCReasonCode reasonCode;

@property (nonatomic, copy, readonly)
    NSString *detail;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

@end

#pragma mark - Trusted root configuration snapshot

/*
 This object represents configuration supplied by a trusted
 rule registry.

 Construction validates the lexical structure only.
 It cannot establish the provenance or trustworthiness of
 the caller.

 Each element of allowedRelativePaths and
 protectedRelativePaths is an array of individual filename
 components, never a slash-delimited path.

 This class does not resolve root IDs into filesystem paths.
 */
@interface SCPathRootConfiguration : NSObject <NSCopying>

@property (nonatomic, copy, readonly)
    NSString *rootID;

@property (nonatomic, copy, readonly)
    NSArray<NSArray<NSString *> *> *allowedRelativePaths;

@property (nonatomic, copy, readonly)
    NSArray<NSArray<NSString *> *> *protectedRelativePaths;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)
    initWithRootID:(NSString *)rootID
    allowedRelativePaths:
        (NSArray<NSArray<NSString *> *> *)allowedRelativePaths
    protectedRelativePaths:
        (NSArray<NSArray<NSString *> *> *)protectedRelativePaths
    error:(NSError * _Nullable * _Nullable)error
    NS_DESIGNATED_INITIALIZER;

@end

#pragma mark - Pure lexical path policy

/*
 V1 candidate-path lexical prefilter.

 This policy:
 - performs no filesystem access;
 - performs no URL resolution;
 - accepts no absolute paths;
 - never grants execution authorization;
 - contains immutable configuration;
 - may be shared between threads after initialization.

 A candidate must be a strict descendant of an explicitly
 registered allowed path.

 This interface is not a directory traversal API.
 */
@interface SCPathPolicy : NSObject

@property (nonatomic, copy, readonly)
    NSSet<NSString *> *registeredRootIDs;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)
    initWithRootConfigurations:
        (NSArray<SCPathRootConfiguration *> *)configurations
    error:(NSError * _Nullable * _Nullable)error
    NS_DESIGNATED_INITIALIZER;

/*
 Nil, malformed, unsupported or unknown input is denied.

 RequiresVerification means only that additional independent
 filesystem verification may be considered.
 */
- (SCPathEvaluation *)
    evaluateRootID:(nullable NSString *)rootID
    relativeComponents:
        (nullable NSArray<NSString *> *)relativeComponents;

@end

NS_ASSUME_NONNULL_END

#endif