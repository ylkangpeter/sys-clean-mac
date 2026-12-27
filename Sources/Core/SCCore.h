#ifndef SC_CORE_H
#define SC_CORE_H

#import <Foundation/Foundation.h>
#include <stdint.h>

NS_ASSUME_NONNULL_BEGIN

#pragma mark - Core version

FOUNDATION_EXPORT NSString * const SCCoreVersion;
FOUNDATION_EXPORT NSString * const SCErrorDomain;
FOUNDATION_EXPORT NSString * const SCErrorReasonKey;

#pragma mark - Categories

typedef NS_ENUM(NSInteger, SCItemCategory) {
    SCItemCategoryUnknown     = 0,
    SCItemCategoryCache       = 1,
    SCItemCategoryLog         = 2,
    SCItemCategorySpace       = 3,
    SCItemCategoryLargeFile   = 4,
    SCItemCategoryDuplicate   = 5,
    SCItemCategoryApplication = 6,
    SCItemCategoryResidual    = 7,
    SCItemCategoryLoginItem   = 8,
    SCItemCategoryLaunchAgent = 9,
    SCItemCategorySystem      = 10
};

#pragma mark - File types

typedef NS_ENUM(NSInteger, SCFileKind) {
    SCFileKindUnknown      = 0,
    SCFileKindRegular      = 1,
    SCFileKindDirectory    = 2,
    SCFileKindSymbolicLink = 3,
    SCFileKindPackage      = 4,
    SCFileKindSpecial      = 5
};

#pragma mark - Safety

typedef NS_ENUM(NSInteger, SCRiskLevel) {
    SCRiskLevelUnknown = 0,
    SCRiskLevelLow     = 1,
    SCRiskLevelMedium  = 2,
    SCRiskLevelHigh    = 3
};

typedef NS_ENUM(NSInteger, SCDisposition) {
    SCDispositionUnknown  = 0,
    SCDispositionEligible = 1,
    SCDispositionReadOnly = 2,
    SCDispositionSkipped  = 3,
    SCDispositionBlocked  = 4
};

#pragma mark - Operations

typedef NS_ENUM(NSInteger, SCOperationType) {
    SCOperationTypeUnknown = 0,
    SCOperationTypeScan    = 1,
    SCOperationTypeAnalyze = 2,
    SCOperationTypeInspect = 3,
    SCOperationTypeTrash   = 4
};

typedef NS_ENUM(NSInteger, SCOperationStatus) {
    SCOperationStatusPending   = 0,
    SCOperationStatusRunning   = 1,
    SCOperationStatusSucceeded = 2,
    SCOperationStatusSkipped   = 3,
    SCOperationStatusFailed    = 4,
    SCOperationStatusCancelled = 5,
    SCOperationStatusUncertain = 6
};

typedef NS_ENUM(NSInteger, SCJobState) {
    SCJobStateIdle       = 0,
    SCJobStateScanning   = 1,
    SCJobStateReview     = 2,
    SCJobStatePreparing  = 3,
    SCJobStateConfirming = 4,
    SCJobStateExecuting  = 5,
    SCJobStateCancelling = 6,
    SCJobStateCompleted  = 7,
    SCJobStateCancelled  = 8,
    SCJobStateFailed     = 9
};

#pragma mark - Scan completion

typedef NS_ENUM(NSInteger, SCScanCompletion) {
    SCScanCompletionUnknown   = 0,
    SCScanCompletionComplete  = 1,
    SCScanCompletionPartial   = 2,
    SCScanCompletionCancelled = 3,
    SCScanCompletionFailed    = 4
};

#pragma mark - Scan phases

typedef NS_ENUM(NSInteger, SCScanPhase) {
    SCScanPhaseUnknown      = 0,
    SCScanPhasePreparing    = 1,
    SCScanPhaseEnumerating  = 2,
    SCScanPhaseInspecting   = 3,
    SCScanPhaseHashing      = 4,
    SCScanPhaseComparing    = 5,
    SCScanPhaseFinalizing   = 6,
    SCScanPhaseFinished     = 7
};

#pragma mark - Reasons

typedef NS_ENUM(NSInteger, SCReasonCode) {
    SCReasonNone                    = 0,

    SCReasonOutsideAllowedRoot      = 100,
    SCReasonUnknownRule             = 101,
    SCReasonProtectedPath           = 102,
    SCReasonPermissionDenied        = 103,
    SCReasonOwnerMismatch           = 104,
    SCReasonSymbolicLink            = 105,
    SCReasonHardLink                = 106,
    SCReasonCrossVolume             = 107,
    SCReasonUnsupportedFileType     = 108,
    SCReasonApplicationRunning      = 109,
    SCReasonApplicationStateUnknown = 110,
    SCReasonRecentlyModified        = 111,
    SCReasonIdentityChanged         = 112,
    SCReasonParentChanged           = 113,
    SCReasonFileMissing             = 114,
    SCReasonLockedFile              = 115,
    SCReasonPartialScan             = 116,
    SCReasonTrashFailed             = 117,
    SCReasonCancelled               = 118,
    SCReasonInvalidPath             = 119,
    SCReasonMetadataUnavailable     = 120,
    SCReasonPolicyChanged           = 121,
    SCReasonRuleDisabled            = 122,
    SCReasonReadOnlyCategory        = 123,
    SCReasonInvalidTimestamp        = 124,
    SCReasonResourceLimit           = 125,
    SCReasonIOError                 = 126,
    SCReasonHistoryUnavailable      = 127,
    SCReasonUnsafeParent            = 128,
    SCReasonProtectionUnavailable   = 129,
    SCReasonInvalidPlan             = 130,

    SCReasonUnknown                 = 999
};

#pragma mark - Error codes

typedef NS_ENUM(NSInteger, SCErrorCode) {
    SCErrorInvalidArgument  = 1,
    SCErrorInvalidState     = 2,
    SCErrorCancelled        = 3,
    SCErrorPermissionDenied = 4,
    SCErrorFileSystem       = 5,
    SCErrorSafetyRejected   = 6,
    SCErrorIdentityChanged  = 7,
    SCErrorUnsupported      = 8,
    SCErrorResourceLimit    = 9,
    SCErrorHistory          = 10,
    SCErrorTrash            = 11,
    SCErrorInternal         = 12
};

#pragma mark - Shared functions

FOUNDATION_EXPORT NSString *
SCReasonDescription(SCReasonCode reason);

FOUNDATION_EXPORT NSError *
SCMakeError(
    SCErrorCode code,
    SCReasonCode reason,
    NSString * _Nullable description,
    NSURL * _Nullable fileURL,
    NSError * _Nullable underlyingError
);

#pragma mark - Precise timestamps

typedef struct {
    int64_t seconds;
    int32_t nanoseconds;
} SCFileTimestamp;

FOUNDATION_EXPORT SCFileTimestamp
SCFileTimestampMake(
    int64_t seconds,
    int32_t nanoseconds
);

FOUNDATION_EXPORT BOOL
SCFileTimestampIsValid(SCFileTimestamp timestamp);

FOUNDATION_EXPORT BOOL
SCFileTimestampEqual(
    SCFileTimestamp left,
    SCFileTimestamp right
);

FOUNDATION_EXPORT NSDate * _Nullable
SCDateFromFileTimestamp(SCFileTimestamp timestamp);

#pragma mark - File identity

@interface SCFileIdentity : NSObject <NSCopying>

@property (nonatomic, readonly) uint64_t deviceID;
@property (nonatomic, readonly) uint64_t inode;
@property (nonatomic, readonly) uint32_t ownerUID;
@property (nonatomic, readonly) uint32_t mode;
@property (nonatomic, readonly) uint64_t linkCount;
@property (nonatomic, readonly) uint64_t logicalBytes;

@property (nonatomic, copy, readonly, nullable)
    NSNumber *allocatedBytes;

@property (nonatomic, readonly)
    SCFileTimestamp modificationTime;

@property (nonatomic, readonly)
    SCFileTimestamp changeTime;

@property (nonatomic, readonly)
    SCFileTimestamp birthTime;

@property (nonatomic, readonly)
    BOOL hasBirthTime;

@property (nonatomic, readonly)
    uint32_t fileFlags;

@property (nonatomic, readonly)
    SCFileKind fileKind;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)
    initWithDeviceID:(uint64_t)deviceID
               inode:(uint64_t)inode
            ownerUID:(uint32_t)ownerUID
                mode:(uint32_t)mode
           linkCount:(uint64_t)linkCount
        logicalBytes:(uint64_t)logicalBytes
      allocatedBytes:(nullable NSNumber *)allocatedBytes
    modificationTime:(SCFileTimestamp)modificationTime
          changeTime:(SCFileTimestamp)changeTime
           birthTime:(SCFileTimestamp)birthTime
        hasBirthTime:(BOOL)hasBirthTime
           fileFlags:(uint32_t)fileFlags
            fileKind:(SCFileKind)fileKind
    NS_DESIGNATED_INITIALIZER;

/*
 Compares device ID and inode only.
 This does not establish that content or state is unchanged.
 */
- (BOOL)isSameFileAsIdentity:(SCFileIdentity *)other;

/*
 Compares all stored identity and state fields.
 Does not perform filesystem access.
 */
- (BOOL)matchesSnapshot:(SCFileIdentity *)other;

@end

#pragma mark - Scan item

@interface SCScanItem : NSObject <NSCopying>

@property (nonatomic, copy, readonly)
    NSString *itemID;

@property (nonatomic, copy, readonly)
    NSString *scanID;

@property (nonatomic, readonly)
    SCItemCategory category;

@property (nonatomic, copy, readonly)
    NSString *displayName;

@property (nonatomic, copy, readonly)
    NSURL *fileURL;

@property (nonatomic, copy, readonly)
    NSString *rootID;

@property (nonatomic, copy, readonly)
    NSArray<NSString *> *relativeComponents;

@property (nonatomic, copy, readonly, nullable)
    NSString *ruleID;

@property (nonatomic, copy, readonly, nullable)
    NSString *bundleID;

@property (nonatomic, copy, readonly, nullable)
    SCFileIdentity *identity;

@property (nonatomic, readonly)
    SCRiskLevel riskLevel;

@property (nonatomic, readonly)
    SCDisposition disposition;

@property (nonatomic, copy, readonly)
    NSArray<NSNumber *> *reasonCodes;

@property (nonatomic, copy, readonly)
    NSString *detail;

/*
 Presentation-level eligibility only.
 Never use this property as execution authorization.
 */
@property (nonatomic, readonly)
    BOOL eligibleForSelection;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)
    initWithItemID:(NSString *)itemID
            scanID:(NSString *)scanID
          category:(SCItemCategory)category
       displayName:(NSString *)displayName
           fileURL:(NSURL *)fileURL
            rootID:(NSString *)rootID
relativeComponents:(NSArray<NSString *> *)relativeComponents
            ruleID:(nullable NSString *)ruleID
          bundleID:(nullable NSString *)bundleID
          identity:(nullable SCFileIdentity *)identity
         riskLevel:(SCRiskLevel)riskLevel
       disposition:(SCDisposition)disposition
       reasonCodes:(NSArray<NSNumber *> *)reasonCodes
            detail:(NSString *)detail
    NS_DESIGNATED_INITIALIZER;

@end

#pragma mark - Scan issue

@interface SCScanIssue : NSObject <NSCopying>

@property (nonatomic, copy, readonly, nullable)
    NSURL *fileURL;

@property (nonatomic, readonly)
    SCReasonCode reasonCode;

@property (nonatomic, copy, readonly)
    NSString *message;

@property (nonatomic, copy, readonly, nullable)
    NSString *errorDomain;

@property (nonatomic, readonly)
    NSInteger errorCode;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)
    initWithFileURL:(nullable NSURL *)fileURL
         reasonCode:(SCReasonCode)reasonCode
            message:(nullable NSString *)message
    underlyingError:(nullable NSError *)underlyingError
    NS_DESIGNATED_INITIALIZER;

@end

#pragma mark - Progress snapshot

@interface SCScanProgress : NSObject <NSCopying>

@property (nonatomic, copy, readonly)
    NSString *scanID;

@property (nonatomic, readonly)
    SCScanPhase phase;

@property (nonatomic, readonly)
    uint64_t visitedCount;

@property (nonatomic, readonly)
    uint64_t processedBytes;

@property (nonatomic, copy, readonly, nullable)
    NSString *currentPath;

/*
 Estimated number of entries.
 nil means the total is unknown.
 */
@property (nonatomic, copy, readonly, nullable)
    NSNumber *estimatedTotal;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)
    initWithScanID:(NSString *)scanID
             phase:(SCScanPhase)phase
      visitedCount:(uint64_t)visitedCount
    processedBytes:(uint64_t)processedBytes
       currentPath:(nullable NSString *)currentPath
    estimatedTotal:(nullable NSNumber *)estimatedTotal
    NS_DESIGNATED_INITIALIZER;

@end

#pragma mark - Scan result

@interface SCScanResult : NSObject <NSCopying>

@property (nonatomic, copy, readonly)
    NSString *scanID;

@property (nonatomic, copy, readonly)
    NSArray<SCScanItem *> *items;

@property (nonatomic, copy, readonly)
    NSArray<SCScanIssue *> *issues;

@property (nonatomic, readonly)
    SCScanCompletion completion;

@property (nonatomic, copy, readonly)
    NSDate *startedAt;

@property (nonatomic, copy, readonly)
    NSDate *endedAt;

@property (nonatomic, readonly)
    BOOL isPartial;

@property (nonatomic, readonly)
    BOOL isComplete;

@property (nonatomic, readonly)
    NSUInteger eligibleCount;

@property (nonatomic, readonly)
    NSUInteger readOnlyCount;

@property (nonatomic, readonly)
    NSUInteger skippedCount;

@property (nonatomic, readonly)
    NSUInteger blockedCount;

/*
 Sum of known logical sizes of eligible entries.
 Not an estimate of reclaimable physical disk space.
 */
@property (nonatomic, readonly)
    uint64_t eligibleLogicalBytes;

/*
 YES means the uint64_t sum saturated at UINT64_MAX.
 */
@property (nonatomic, readonly)
    BOOL eligibleLogicalBytesOverflowed;

- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)
    initWithScanID:(NSString *)scanID
             items:(NSArray<SCScanItem *> *)items
            issues:(NSArray<SCScanIssue *> *)issues
        completion:(SCScanCompletion)completion
         startedAt:(NSDate *)startedAt
           endedAt:(NSDate *)endedAt
    NS_DESIGNATED_INITIALIZER;

- (nullable SCScanItem *)itemForID:(NSString *)itemID;

@end

#pragma mark - Cancellation

/*
 One token per task.
 cancel is thread-safe and idempotent.
 A cancelled token cannot be reset.
 */
@interface SCCancellationToken : NSObject

@property (nonatomic, readonly, getter=isCancelled)
    BOOL cancelled;

- (void)cancel;

- (BOOL)checkCancellationWithError:
    (NSError * _Nullable * _Nullable)error;

@end

#pragma mark - Callback types

typedef void (^SCScanProgressHandler)(
    SCScanProgress *progress
);

typedef void (^SCScanCompletionHandler)(
    SCScanResult * _Nullable result,
    NSError * _Nullable error
);

NS_ASSUME_NONNULL_END

#endif