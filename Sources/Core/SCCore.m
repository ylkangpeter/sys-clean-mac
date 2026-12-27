#import "SCLocalization.h"
#import "SCCore.h"
#include <objc/runtime.h>

NSString * const SCCoreVersion = @"1.0";
NSString * const SCErrorDomain = @"SysClean.Core";
NSString * const SCErrorReasonKey = @"SCReasonCode";

#pragma mark - Internal validation

static BOOL SCNonEmptyString(NSString *value)
{
    return [value isKindOfClass:[NSString class]]
        && value.length > 0;
}

static BOOL SCValidFileURL(NSURL *url)
{
    if (![url isKindOfClass:[NSURL class]]) {
        return NO;
    }

    if (!url.isFileURL || url.baseURL != nil) {
        return NO;
    }

    NSString *host = url.host;

    if (host.length > 0 &&
        [host caseInsensitiveCompare:@"localhost"]
            != NSOrderedSame) {
        return NO;
    }

    if (url.query != nil || url.fragment != nil) {
        return NO;
    }

    NSString *path = url.path;

    return path.length > 0 && path.isAbsolutePath;
}

static BOOL SCUnsignedIntegerNumber(NSNumber *number)
{
    if (![number isKindOfClass:[NSNumber class]]) {
        return NO;
    }

    const char *type = number.objCType;

    if (type == NULL || type[0] == '\0') {
        return NO;
    }

    switch (type[0]) {
        case 'C':
        case 'S':
        case 'I':
        case 'L':
        case 'Q':
            return YES;

        case 'c':
        case 's':
        case 'i':
        case 'l':
        case 'q':
            return number.longLongValue >= 0;

        default:
            return NO;
    }
}

static BOOL SCValidCategory(SCItemCategory category)
{
    return category >= SCItemCategoryUnknown
        && category <= SCItemCategorySystem;
}

static BOOL SCValidFileKind(SCFileKind kind)
{
    return kind >= SCFileKindUnknown
        && kind <= SCFileKindSpecial;
}

static BOOL SCValidRisk(SCRiskLevel risk)
{
    return risk >= SCRiskLevelUnknown
        && risk <= SCRiskLevelHigh;
}

static BOOL SCValidDisposition(SCDisposition disposition)
{
    return disposition >= SCDispositionEligible
        && disposition <= SCDispositionBlocked;
}

static BOOL SCValidCompletion(SCScanCompletion completion)
{
    return completion >= SCScanCompletionComplete
        && completion <= SCScanCompletionFailed;
}

static BOOL SCValidPhase(SCScanPhase phase)
{
    return phase >= SCScanPhaseUnknown
        && phase <= SCScanPhaseFinished;
}

static BOOL SCValidReasonCode(SCReasonCode reason)
{
    return reason == SCReasonNone
        || reason == SCReasonUnknown
        || (reason >= SCReasonOutsideAllowedRoot
            && reason <= SCReasonInvalidPlan);
}

static BOOL SCValidRelativeComponent(NSString *component)
{
    if (!SCNonEmptyString(component)) {
        return NO;
    }

    if ([component isEqualToString:@"."] ||
        [component isEqualToString:@".."]) {
        return NO;
    }

    if ([component rangeOfString:@"/"].location != NSNotFound) {
        return NO;
    }

    NSUInteger length = component.length;

    for (NSUInteger index = 0; index < length; index++) {
        if ([component characterAtIndex:index] == 0) {
            return NO;
        }
    }

    return YES;
}

static NSArray<NSString *> * _Nullable
SCCopyRelativeComponents(NSArray<NSString *> *components)
{
    if (![components isKindOfClass:[NSArray class]]) {
        return nil;
    }

    NSMutableArray<NSString *> *result =
        [NSMutableArray arrayWithCapacity:components.count];

    for (id object in components) {
        if (![object isKindOfClass:[NSString class]]) {
            return nil;
        }

        NSString *component = [object copy];

        if (!SCValidRelativeComponent(component)) {
            return nil;
        }

        [result addObject:component];
    }

    return [result copy];
}

static NSArray<NSNumber *> * _Nullable
SCCopyReasonCodes(NSArray<NSNumber *> *reasonCodes)
{
    if (![reasonCodes isKindOfClass:[NSArray class]]) {
        return nil;
    }

    NSMutableArray<NSNumber *> *result =
        [NSMutableArray arrayWithCapacity:reasonCodes.count];

    for (id object in reasonCodes) {
        if (!SCUnsignedIntegerNumber(object)) {
            return nil;
        }

        NSNumber *number = object;

        if (number.unsignedLongLongValue >
            (uint64_t)SCReasonUnknown) {
            return nil;
        }

        SCReasonCode code =
            (SCReasonCode)number.integerValue;

        if (code == SCReasonNone ||
            !SCValidReasonCode(code)) {
            return nil;
        }

        NSNumber *normalized = @(code);

        if (![result containsObject:normalized]) {
            [result addObject:normalized];
        }
    }

    return [result copy];
}

#pragma mark - Reason descriptions

NSString *SCReasonDescription(SCReasonCode reason)
{
    switch (reason) {
        case SCReasonNone:
            return SCL(@"core.no.issue");

        case SCReasonOutsideAllowedRoot:
            return SCL(@"core.outside.the.allowed.directory");

        case SCReasonUnknownRule:
            return SCL(@"core.no.reviewed.rule.matched");

        case SCReasonProtectedPath:
            return SCL(@"core.protected.by.the.protection.list");

        case SCReasonPermissionDenied:
            return SCL(@"core.access.denied");

        case SCReasonOwnerMismatch:
            return SCL(@"core.the.file.is.not.owned.by.the");

        case SCReasonSymbolicLink:
            return SCL(@"core.symbolic.link");

        case SCReasonHardLink:
            return SCL(@"core.multiple.hard.links");

        case SCReasonCrossVolume:
            return SCL(@"core.cross.filesystem.item");

        case SCReasonUnsupportedFileType:
            return SCL(@"core.unsupported.file.type");

        case SCReasonApplicationRunning:
            return SCL(@"core.associated.application.is.running");

        case SCReasonApplicationStateUnknown:
            return SCL(@"core.associated.application.state.could.not.be.verified");

        case SCReasonRecentlyModified:
            return SCL(@"core.file.was.modified.recently");

        case SCReasonIdentityChanged:
            return SCL(@"core.file.identity.or.state.changed");

        case SCReasonParentChanged:
            return SCL(@"core.parent.directory.changed");

        case SCReasonFileMissing:
            return SCL(@"core.file.no.longer.exists");

        case SCReasonLockedFile:
            return SCL(@"core.file.is.locked");

        case SCReasonPartialScan:
            return SCL(@"core.incomplete.scan");

        case SCReasonTrashFailed:
            return SCL(@"core.could.not.move.to.trash");

        case SCReasonCancelled:
            return SCL(@"core.canceled.by.user");

        case SCReasonInvalidPath:
            return SCL(@"core.invalid.path");

        case SCReasonMetadataUnavailable:
            return SCL(@"core.full.file.information.unavailable");

        case SCReasonPolicyChanged:
            return SCL(@"core.safety.policy.changed");

        case SCReasonRuleDisabled:
            return SCL(@"core.corresponding.rule.is.disabled");

        case SCReasonReadOnlyCategory:
            return SCL(@"core.this.category.supports.read.only.analysis.only");

        case SCReasonInvalidTimestamp:
            return SCL(@"core.invalid.file.timestamp");

        case SCReasonResourceLimit:
            return SCL(@"core.resource.limit.reached");

        case SCReasonIOError:
            return SCL(@"core.file.i.o.error");

        case SCReasonHistoryUnavailable:
            return SCL(@"core.operation.history.unavailable");

        case SCReasonUnsafeParent:
            return SCL(@"core.parent.directory.does.not.satisfy.safety.conditions");

        case SCReasonProtectionUnavailable:
            return SCL(@"core.protection.list.unavailable");

        case SCReasonInvalidPlan:
            return SCL(@"core.invalid.execution.plan");

        case SCReasonUnknown:
        default:
            return SCL(@"core.safety.could.not.be.verified");
    }
}

#pragma mark - Error creation

NSError *SCMakeError(
    SCErrorCode code,
    SCReasonCode reason,
    NSString * _Nullable description,
    NSURL * _Nullable fileURL,
    NSError * _Nullable underlyingError)
{
    NSMutableDictionary<NSString *, id> *userInfo =
        [NSMutableDictionary dictionary];

    NSString *message = description.length > 0
        ? [description copy]
        : SCReasonDescription(reason);

    userInfo[NSLocalizedDescriptionKey] = message;
    userInfo[SCErrorReasonKey] = @(reason);

    if (fileURL != nil) {
        userInfo[NSURLErrorKey] = [fileURL copy];
    }

    if (underlyingError != nil) {
        userInfo[NSUnderlyingErrorKey] = underlyingError;
    }

    return [NSError errorWithDomain:SCErrorDomain
                              code:code
                          userInfo:[userInfo copy]];
}

#pragma mark - Timestamp functions

SCFileTimestamp SCFileTimestampMake(
    int64_t seconds,
    int32_t nanoseconds)
{
    SCFileTimestamp timestamp;

    timestamp.seconds = seconds;
    timestamp.nanoseconds = nanoseconds;

    return timestamp;
}

BOOL SCFileTimestampIsValid(SCFileTimestamp timestamp)
{
    return timestamp.nanoseconds >= 0
        && timestamp.nanoseconds < 1000000000;
}

BOOL SCFileTimestampEqual(
    SCFileTimestamp left,
    SCFileTimestamp right)
{
    return left.seconds == right.seconds
        && left.nanoseconds == right.nanoseconds;
}

NSDate * _Nullable
SCDateFromFileTimestamp(SCFileTimestamp timestamp)
{
    if (!SCFileTimestampIsValid(timestamp)) {
        return nil;
    }

    NSTimeInterval interval =
        (NSTimeInterval)timestamp.seconds
        + ((NSTimeInterval)timestamp.nanoseconds
           / 1000000000.0);

    return [NSDate dateWithTimeIntervalSince1970:interval];
}

#pragma mark - SCFileIdentity

@implementation SCFileIdentity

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
{
    self = [super init];

    if (self != nil) {
        if (!SCValidFileKind(fileKind)) {
            return nil;
        }

        if (!SCFileTimestampIsValid(modificationTime) ||
            !SCFileTimestampIsValid(changeTime)) {
            return nil;
        }

        if (hasBirthTime &&
            !SCFileTimestampIsValid(birthTime)) {
            return nil;
        }

        if (allocatedBytes != nil &&
            !SCUnsignedIntegerNumber(allocatedBytes)) {
            return nil;
        }

        _deviceID = deviceID;
        _inode = inode;
        _ownerUID = ownerUID;
        _mode = mode;
        _linkCount = linkCount;
        _logicalBytes = logicalBytes;

        _allocatedBytes = allocatedBytes != nil
            ? @(allocatedBytes.unsignedLongLongValue)
            : nil;

        _modificationTime = modificationTime;
        _changeTime = changeTime;

        _birthTime = hasBirthTime
            ? birthTime
            : SCFileTimestampMake(0, 0);

        _hasBirthTime = hasBirthTime;
        _fileFlags = fileFlags;
        _fileKind = fileKind;
    }

    return self;
}

- (BOOL)isSameFileAsIdentity:(SCFileIdentity *)other
{
    // Model subclasses may override readonly getters. They are not immutable
    // snapshots even when their inherited copyWithZone returns self.
    if (object_getClass(self) != SCFileIdentity.class ||
        object_getClass(other) != SCFileIdentity.class) {
        return NO;
    }

    return self.deviceID == other.deviceID
        && self.inode == other.inode;
}

- (BOOL)matchesSnapshot:(SCFileIdentity *)other
{
    if (![self isSameFileAsIdentity:other]) {
        return NO;
    }

    if (self.ownerUID != other.ownerUID ||
        self.mode != other.mode ||
        self.linkCount != other.linkCount ||
        self.logicalBytes != other.logicalBytes ||
        self.fileFlags != other.fileFlags ||
        self.fileKind != other.fileKind ||
        self.hasBirthTime != other.hasBirthTime) {
        return NO;
    }

    if (!SCFileTimestampEqual(
            self.modificationTime,
            other.modificationTime)) {
        return NO;
    }

    if (!SCFileTimestampEqual(
            self.changeTime,
            other.changeTime)) {
        return NO;
    }

    if (self.hasBirthTime &&
        !SCFileTimestampEqual(
            self.birthTime,
            other.birthTime)) {
        return NO;
    }

    NSNumber *left = self.allocatedBytes;
    NSNumber *right = other.allocatedBytes;

    if ((left == nil) != (right == nil)) {
        return NO;
    }

    if (left != nil &&
        ![left isEqualToNumber:right]) {
        return NO;
    }

    return YES;
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end

#pragma mark - SCScanItem

@implementation SCScanItem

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
{
    self = [super init];

    if (self != nil) {
        if (!SCNonEmptyString(itemID) ||
            !SCNonEmptyString(scanID) ||
            !SCNonEmptyString(displayName) ||
            !SCNonEmptyString(rootID)) {
            return nil;
        }

        if (![detail isKindOfClass:[NSString class]]) {
            return nil;
        }

        if (!SCValidFileURL(fileURL) ||
            !SCValidCategory(category) ||
            !SCValidRisk(riskLevel) ||
            !SCValidDisposition(disposition)) {
            return nil;
        }

        if (ruleID != nil && !SCNonEmptyString(ruleID)) {
            return nil;
        }

        if (bundleID != nil && !SCNonEmptyString(bundleID)) {
            return nil;
        }

        if (identity != nil && object_getClass(identity) != SCFileIdentity.class) {
            return nil;
        }

        NSArray<NSString *> *components =
            SCCopyRelativeComponents(relativeComponents);

        NSArray<NSNumber *> *reasons =
            SCCopyReasonCodes(reasonCodes);

        if (components == nil || reasons == nil) {
            return nil;
        }

        if (disposition == SCDispositionEligible) {
            BOOL cleanupCategory =
                category == SCItemCategoryCache ||
                category == SCItemCategoryLog;

            if (!cleanupCategory ||
                riskLevel != SCRiskLevelLow ||
                identity == nil ||
                identity.fileKind != SCFileKindRegular ||
                identity.linkCount != 1 ||
                !SCNonEmptyString(ruleID) ||
                !SCNonEmptyString(bundleID) ||
                components.count == 0 ||
                reasons.count != 0) {
                return nil;
            }
        }

        if ((disposition == SCDispositionSkipped ||
             disposition == SCDispositionBlocked) &&
            reasons.count == 0) {
            return nil;
        }

        _itemID = [itemID copy];
        _scanID = [scanID copy];
        _category = category;
        _displayName = [displayName copy];
        _fileURL = [fileURL copy];
        _rootID = [rootID copy];
        _relativeComponents = components;
        _ruleID = [ruleID copy];
        _bundleID = [bundleID copy];
        _identity = [identity copy];
        _riskLevel = riskLevel;
        _disposition = disposition;
        _reasonCodes = reasons;
        _detail = [detail copy];
    }

    return self;
}

- (BOOL)eligibleForSelection
{
    return self.disposition == SCDispositionEligible;
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end

#pragma mark - SCScanIssue

@implementation SCScanIssue

- (nullable instancetype)
    initWithFileURL:(nullable NSURL *)fileURL
         reasonCode:(SCReasonCode)reasonCode
            message:(nullable NSString *)message
    underlyingError:(nullable NSError *)underlyingError
{
    self = [super init];

    if (self != nil) {
        if (fileURL != nil && !SCValidFileURL(fileURL)) {
            return nil;
        }

        if (!SCValidReasonCode(reasonCode) ||
            reasonCode == SCReasonNone) {
            return nil;
        }

        if (message != nil &&
            ![message isKindOfClass:[NSString class]]) {
            return nil;
        }

        _fileURL = [fileURL copy];
        _reasonCode = reasonCode;

        _message = message.length > 0
            ? [message copy]
            : [SCReasonDescription(reasonCode) copy];

        _errorDomain = [underlyingError.domain copy];

        _errorCode = underlyingError != nil
            ? underlyingError.code
            : 0;
    }

    return self;
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end

#pragma mark - SCScanProgress

@implementation SCScanProgress

- (nullable instancetype)
    initWithScanID:(NSString *)scanID
             phase:(SCScanPhase)phase
      visitedCount:(uint64_t)visitedCount
    processedBytes:(uint64_t)processedBytes
       currentPath:(nullable NSString *)currentPath
    estimatedTotal:(nullable NSNumber *)estimatedTotal
{
    self = [super init];

    if (self != nil) {
        if (!SCNonEmptyString(scanID) ||
            !SCValidPhase(phase)) {
            return nil;
        }

        if (currentPath != nil &&
            ![currentPath isKindOfClass:[NSString class]]) {
            return nil;
        }

        if (estimatedTotal != nil &&
            !SCUnsignedIntegerNumber(estimatedTotal)) {
            return nil;
        }

        _scanID = [scanID copy];
        _phase = phase;
        _visitedCount = visitedCount;
        _processedBytes = processedBytes;
        _currentPath = [currentPath copy];

        _estimatedTotal = estimatedTotal != nil
            ? @(estimatedTotal.unsignedLongLongValue)
            : nil;
    }

    return self;
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end

#pragma mark - SCScanResult

@interface SCScanResult ()

@property (nonatomic, copy, readonly)
    NSDictionary<NSString *, SCScanItem *> *itemsByID;

@end

@implementation SCScanResult

- (nullable instancetype)
    initWithScanID:(NSString *)scanID
             items:(NSArray<SCScanItem *> *)items
            issues:(NSArray<SCScanIssue *> *)issues
        completion:(SCScanCompletion)completion
         startedAt:(NSDate *)startedAt
           endedAt:(NSDate *)endedAt
{
    self = [super init];

    if (self != nil) {
        if (!SCNonEmptyString(scanID) ||
            ![items isKindOfClass:[NSArray class]] ||
            ![issues isKindOfClass:[NSArray class]] ||
            ![startedAt isKindOfClass:[NSDate class]] ||
            ![endedAt isKindOfClass:[NSDate class]] ||
            !SCValidCompletion(completion)) {
            return nil;
        }

        if ([endedAt compare:startedAt] == NSOrderedAscending) {
            return nil;
        }

        NSString *scanIDCopy = [scanID copy];

        NSArray<SCScanItem *> *itemSnapshot = [[NSArray alloc] initWithArray:items];
        NSArray<SCScanIssue *> *issueSnapshot = [[NSArray alloc] initWithArray:issues];

        NSMutableDictionary<NSString *, SCScanItem *> *index =
            [NSMutableDictionary
                dictionaryWithCapacity:itemSnapshot.count];

        NSUInteger eligibleCount = 0;
        NSUInteger readOnlyCount = 0;
        NSUInteger skippedCount = 0;
        NSUInteger blockedCount = 0;

        uint64_t eligibleBytes = 0;
        BOOL overflowed = NO;

        for (id object in itemSnapshot) {
            if (object_getClass(object) != SCScanItem.class) {
                return nil;
            }

            SCScanItem *item = object;

            if (![item.scanID isEqualToString:scanIDCopy]) {
                return nil;
            }

            if (index[item.itemID] != nil) {
                return nil;
            }

            index[item.itemID] = item;

            switch (item.disposition) {
                case SCDispositionEligible: {
                    eligibleCount++;

                    uint64_t bytes =
                        item.identity.logicalBytes;

                    if (bytes > UINT64_MAX - eligibleBytes) {
                        eligibleBytes = UINT64_MAX;
                        overflowed = YES;
                    } else {
                        eligibleBytes += bytes;
                    }

                    break;
                }

                case SCDispositionReadOnly:
                    readOnlyCount++;
                    break;

                case SCDispositionSkipped:
                    skippedCount++;
                    break;

                case SCDispositionBlocked:
                    blockedCount++;
                    break;

                case SCDispositionUnknown:
                default:
                    return nil;
            }
        }

        for (id object in issueSnapshot) {
            if (object_getClass(object) != SCScanIssue.class) {
                return nil;
            }
        }

        _scanID = scanIDCopy;
        _items = itemSnapshot;
        _issues = issueSnapshot;
        _itemsByID = [index copy];

        _completion = completion;
        _startedAt = [startedAt copy];
        _endedAt = [endedAt copy];

        _eligibleCount = eligibleCount;
        _readOnlyCount = readOnlyCount;
        _skippedCount = skippedCount;
        _blockedCount = blockedCount;

        _eligibleLogicalBytes = eligibleBytes;
        _eligibleLogicalBytesOverflowed = overflowed;
    }

    return self;
}

- (BOOL)isPartial
{
    return self.completion != SCScanCompletionComplete;
}

- (BOOL)isComplete
{
    return self.completion == SCScanCompletionComplete;
}

- (nullable SCScanItem *)itemForID:(NSString *)itemID
{
    if (!SCNonEmptyString(itemID)) {
        return nil;
    }

    return self.itemsByID[itemID];
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end

#pragma mark - SCCancellationToken

@implementation SCCancellationToken {
    NSLock *_stateLock;
    BOOL _cancelled;
}

- (instancetype)init
{
    self = [super init];

    if (self != nil) {
        _stateLock = [[NSLock alloc] init];
        _cancelled = NO;
    }

    return self;
}

- (BOOL)isCancelled
{
    [_stateLock lock];

    BOOL value = _cancelled;

    [_stateLock unlock];

    return value;
}

- (void)cancel
{
    [_stateLock lock];

    _cancelled = YES;

    [_stateLock unlock];
}

- (BOOL)checkCancellationWithError:
    (NSError * _Nullable * _Nullable)error
{
    if (!self.isCancelled) {
        return YES;
    }

    if (error != NULL) {
        *error = SCMakeError(
            SCErrorCancelled,
            SCReasonCancelled,
            nil,
            nil,
            nil
        );
    }

    return NO;
}

@end
