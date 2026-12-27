#import "SCLocalization.h"
#import "SCPathPolicy.h"
#include <objc/runtime.h>

NSString * const SCPathPolicyVersion = @"1.0";

NSString * const SCPathRootUserCaches = @"user.caches";
NSString * const SCPathRootUserLogs = @"user.logs";

#pragma mark - Conservative lexical limits

/*
 Product-level limits, not claims about filesystem limits.
 */
static const NSUInteger SCPathMaximumDepth = 128;

static const NSUInteger SCPathMaximumComponentLength = 255;

static const NSUInteger SCPathMaximumRelativeLength = 4096;

static const NSUInteger SCPathMaximumConfigurationPaths = 4096;

// Copy bounded UTF-16 units rather than retaining a caller-supplied NSString
// subclass that might implement copyWithZone: as a mutable self reference.
// This is a value snapshot, not a defense against arbitrary hostile code
// running inside the same process or concurrent mutation of the input.
static NSString *SCPathCopyString(id value)
{
    if (![value isKindOfClass:NSString.class]) return nil;
    NSUInteger length=[value length];
    if (!length || length>SCPathMaximumComponentLength) return nil;
    unichar units[255];
    [value getCharacters:units range:NSMakeRange(0,length)];
    return [[NSString alloc] initWithCharacters:units length:length];
}

#pragma mark - Error helpers

static void SCPathSetConfigurationError(
    NSError * _Nullable * _Nullable error,
    SCReasonCode reason,
    NSString *message)
{
    if (error == NULL) {
        return;
    }

    *error = SCMakeError(
        SCErrorInvalidArgument,
        reason,
        message,
        nil,
        nil
    );
}

#pragma mark - Root identifier validation

static BOOL SCPathIsKnownRootID(NSString * _Nullable rootID)
{
    if (![rootID isKindOfClass:[NSString class]]) {
        return NO;
    }

    return [rootID isEqualToString:SCPathRootUserCaches]
        || [rootID isEqualToString:SCPathRootUserLogs];
}

#pragma mark - ASCII component validation

static BOOL SCPathIsValidComponent(
    NSString * _Nullable component)
{
    if (![component isKindOfClass:[NSString class]]) {
        return NO;
    }

    NSUInteger length = component.length;

    if (length == 0 ||
        length > SCPathMaximumComponentLength) {
        return NO;
    }

    if ([component isEqualToString:@"."] ||
        [component isEqualToString:@".."]) {
        return NO;
    }

    unichar first = [component characterAtIndex:0];

    unichar last =
        [component characterAtIndex:length - 1];

    if (first == ' ' ||
        last == ' ' ||
        last == '.') {
        return NO;
    }

    for (NSUInteger index = 0; index < length; index++) {
        unichar character =
            [component characterAtIndex:index];

        /*
         Reject NUL, control characters, DEL,
         non-ASCII input and Unicode lookalikes.
         */
        if (character < 0x20 || character > 0x7E) {
            return NO;
        }

        /*
         Slash is the POSIX separator.

         Backslash and colon are excluded conservatively
         to avoid ambiguous cross-representation input.
         */
        if (character == '/' ||
            character == '\\' ||
            character == ':') {
            return NO;
        }
    }

    return YES;
}

#pragma mark - Immutable component snapshots

static NSArray<NSString *> * _Nullable
SCPathCopyValidatedComponents(
    NSArray<NSString *> * _Nullable components)
{
    if (![components isKindOfClass:[NSArray class]]) {
        return nil;
    }

    NSUInteger count = components.count;

    if (count == 0 || count > SCPathMaximumDepth) {
        return nil;
    }

    NSMutableArray<NSString *> *snapshot =
        [NSMutableArray arrayWithCapacity:count];

    NSUInteger relativeLength = 0;

    for (id object in components) {
        if (![object isKindOfClass:[NSString class]]) {
            return nil;
        }

        NSString *component = SCPathCopyString(object);

        if (!SCPathIsValidComponent(component)) {
            return nil;
        }

        NSUInteger separatorLength =
            snapshot.count > 0 ? 1 : 0;

        if (separatorLength >
            SCPathMaximumRelativeLength - relativeLength) {
            return nil;
        }

        relativeLength += separatorLength;

        if (component.length >
            SCPathMaximumRelativeLength - relativeLength) {
            return nil;
        }

        relativeLength += component.length;

        [snapshot addObject:component];
    }

    return [snapshot copy];
}

static NSArray<NSArray<NSString *> *> * _Nullable
SCPathCopyValidatedPathList(
    NSArray<NSArray<NSString *> *> * _Nullable paths,
    BOOL permitsEmptyList)
{
    if (![paths isKindOfClass:[NSArray class]]) {
        return nil;
    }

    NSUInteger count = paths.count;

    if ((!permitsEmptyList && count == 0) ||
        count > SCPathMaximumConfigurationPaths) {
        return nil;
    }

    NSMutableArray<NSArray<NSString *> *> *snapshot =
        [NSMutableArray arrayWithCapacity:count];

    for (id object in paths) {
        if (![object isKindOfClass:[NSArray class]]) {
            return nil;
        }

        NSArray<NSString *> *components =
            SCPathCopyValidatedComponents(object);

        if (components == nil) {
            return nil;
        }

        [snapshot addObject:components];
    }

    return [snapshot copy];
}

#pragma mark - Exact component comparisons

static unichar SCPathASCIILowercase(unichar character)
{
    if (character >= 'A' && character <= 'Z') {
        return (unichar)(character + ('a' - 'A'));
    }

    return character;
}

static BOOL SCPathASCIIEqualIgnoringCase(
    NSString *left,
    NSString *right)
{
    NSUInteger length = left.length;

    if (length != right.length) {
        return NO;
    }

    for (NSUInteger index = 0; index < length; index++) {
        unichar a = [left characterAtIndex:index];
        unichar b = [right characterAtIndex:index];

        if (SCPathASCIILowercase(a) !=
            SCPathASCIILowercase(b)) {
            return NO;
        }
    }

    return YES;
}

/*
 Returns YES only when every entire component of prefix
 matches the corresponding component of candidate.

 "Cache" never matches "CacheBackup".

 Empty prefixes are rejected.
 */
static BOOL SCPathHasComponentPrefix(
    NSArray<NSString *> *candidate,
    NSArray<NSString *> *prefix,
    BOOL ignoreASCIICase)
{
    if (prefix.count == 0 ||
        candidate.count < prefix.count) {
        return NO;
    }

    for (NSUInteger index = 0;
         index < prefix.count;
         index++) {

        NSString *candidateComponent = candidate[index];
        NSString *prefixComponent = prefix[index];

        BOOL equal;

        if (ignoreASCIICase) {
            equal = SCPathASCIIEqualIgnoringCase(
                candidateComponent,
                prefixComponent
            );
        } else {
            equal = [candidateComponent
                isEqualToString:prefixComponent];
        }

        if (!equal) {
            return NO;
        }
    }

    return YES;
}

static BOOL SCPathIsStrictDescendant(
    NSArray<NSString *> *candidate,
    NSArray<NSString *> *allowedPath)
{
    if (candidate.count <= allowedPath.count) {
        return NO;
    }

    return SCPathHasComponentPrefix(
        candidate,
        allowedPath,
        NO
    );
}

/*
 A protected path blocks itself and all descendants.

 A candidate that is an ancestor of a protected path
 is also denied conservatively.

 Protection matching uses ASCII case folding to avoid
 accepting case variants of protected components.
 */
static BOOL SCPathConflictsWithProtection(
    NSArray<NSString *> *candidate,
    NSArray<NSString *> *protectedPath)
{
    BOOL sameOrDescendant = SCPathHasComponentPrefix(
        candidate,
        protectedPath,
        YES
    );

    if (sameOrDescendant) {
        return YES;
    }

    BOOL ancestor = SCPathHasComponentPrefix(
        protectedPath,
        candidate,
        YES
    );

    return ancestor;
}

#pragma mark - SCPathEvaluation private initializer

@interface SCPathEvaluation ()

- (instancetype)
    initWithDecision:(SCPathDecision)decision
          reasonCode:(SCReasonCode)reasonCode
              detail:(NSString *)detail;

@end

@implementation SCPathEvaluation

- (instancetype)
    initWithDecision:(SCPathDecision)decision
          reasonCode:(SCReasonCode)reasonCode
              detail:(NSString *)detail
{
    self = [super init];

    if (self != nil) {
        _decision = decision;
        _reasonCode = reasonCode;
        _detail = [detail copy];
    }

    return self;
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end

#pragma mark - Decision factories

static SCPathEvaluation *SCPathDenied(
    SCReasonCode reason,
    NSString * _Nullable detail)
{
    NSString *message = detail.length > 0
        ? detail
        : SCReasonDescription(reason);

    return [[SCPathEvaluation alloc]
        initWithDecision:SCPathDecisionDenied
              reasonCode:reason
                  detail:message];
}

static SCPathEvaluation *SCPathRequiresVerification(void)
{
    return [[SCPathEvaluation alloc]
        initWithDecision:SCPathDecisionRequiresVerification
              reasonCode:SCReasonNone
                  detail:
            SCL(@"policy.lexical.prefilter.passed.independent.filesystem.verification.is")];
}

#pragma mark - SCPathRootConfiguration

@implementation SCPathRootConfiguration

- (nullable instancetype)
    initWithRootID:(NSString *)rootID
    allowedRelativePaths:
        (NSArray<NSArray<NSString *> *> *)allowedRelativePaths
    protectedRelativePaths:
        (NSArray<NSArray<NSString *> *> *)protectedRelativePaths
    error:(NSError * _Nullable * _Nullable)error
{
    self = [super init];

    if (self != nil) {
        if (![rootID isKindOfClass:[NSString class]]) {
            SCPathSetConfigurationError(
                error,
                SCReasonOutsideAllowedRoot,
                SCL(@"policy.invalid.root.id.type")
            );

            return nil;
        }

        NSString *rootSnapshot = SCPathCopyString(rootID);

        if (!SCPathIsKnownRootID(rootSnapshot)) {
            SCPathSetConfigurationError(
                error,
                SCReasonOutsideAllowedRoot,
                SCL(@"policy.root.id.is.not.in.the.allowed")
            );

            return nil;
        }

        NSArray<NSArray<NSString *> *> *allowedSnapshot =
            SCPathCopyValidatedPathList(
                allowedRelativePaths,
                NO
            );

        if (allowedSnapshot == nil) {
            SCPathSetConfigurationError(
                error,
                SCReasonInvalidPath,
                SCL(@"policy.the.allowed.path.configuration.is.empty.or")
            );

            return nil;
        }

        NSArray<NSArray<NSString *> *> *protectedSnapshot =
            SCPathCopyValidatedPathList(
                protectedRelativePaths,
                YES
            );

        if (protectedSnapshot == nil) {
            SCPathSetConfigurationError(
                error,
                SCReasonProtectionUnavailable,
                SCL(@"policy.protected.path.configuration.is.missing.or.contains")
            );

            return nil;
        }

        _rootID = rootSnapshot;
        _allowedRelativePaths = allowedSnapshot;
        _protectedRelativePaths = protectedSnapshot;
    }

    return self;
}

- (id)copyWithZone:(NSZone *)zone
{
    (void)zone;
    return self;
}

@end

#pragma mark - SCPathPolicy internal storage

@interface SCPathPolicy ()

@property (nonatomic, copy, readonly)
    NSDictionary<NSString *, SCPathRootConfiguration *>
        *configurationsByRootID;

@end

#pragma mark - SCPathPolicy

@implementation SCPathPolicy

- (nullable instancetype)
    initWithRootConfigurations:
        (NSArray<SCPathRootConfiguration *> *)configurations
    error:(NSError * _Nullable * _Nullable)error
{
    self = [super init];

    if (self != nil) {
        if (![configurations isKindOfClass:[NSArray class]] ||
            configurations.count == 0 ||
            configurations.count > 2) {

            SCPathSetConfigurationError(
                error,
                SCReasonUnknownRule,
                SCL(@"policy.invalid.number.of.root.configurations")
            );

            return nil;
        }

        NSMutableDictionary<
            NSString *,
            SCPathRootConfiguration *
        > *index = [NSMutableDictionary
            dictionaryWithCapacity:configurations.count];

        for (id object in configurations) {
            if (object_getClass(object) != SCPathRootConfiguration.class) {

                SCPathSetConfigurationError(
                    error,
                    SCReasonUnknownRule,
                    SCL(@"policy.invalid.root.configuration.object")
                );

                return nil;
            }

            SCPathRootConfiguration *configuration = object;

            NSString *rootID = configuration.rootID;

            if (!SCPathIsKnownRootID(rootID)) {
                SCPathSetConfigurationError(
                    error,
                    SCReasonOutsideAllowedRoot,
                    SCL(@"policy.unsupported.root.id")
                );

                return nil;
            }

            if (index[rootID] != nil) {
                SCPathSetConfigurationError(
                    error,
                    SCReasonUnknownRule,
                    SCL(@"policy.duplicate.root.configuration")
                );

                return nil;
            }

            /*
             Reconstruct a validated immutable snapshot.
             No external mutable collection is retained.
             */
            SCPathRootConfiguration *snapshot =
                [[SCPathRootConfiguration alloc]
                    initWithRootID:rootID
                    allowedRelativePaths:
                        configuration.allowedRelativePaths
                    protectedRelativePaths:
                        configuration.protectedRelativePaths
                    error:error];

            if (snapshot == nil) {
                return nil;
            }

            index[snapshot.rootID] = snapshot;
        }

        _configurationsByRootID = [index copy];

        _registeredRootIDs =
            [NSSet setWithArray:
                _configurationsByRootID.allKeys];
    }

    return self;
}

- (SCPathEvaluation *)
    evaluateRootID:(nullable NSString *)rootID
    relativeComponents:
        (nullable NSArray<NSString *> *)relativeComponents
{
    /*
     Step 1: reject malformed and unknown root identifiers.
     */
    if (![rootID isKindOfClass:[NSString class]]) {
        return SCPathDenied(
            SCReasonOutsideAllowedRoot,
            SCL(@"policy.no.valid.root.id.provided")
        );
    }

    NSString *rootSnapshot = SCPathCopyString(rootID);

    if (!SCPathIsKnownRootID(rootSnapshot)) {
        return SCPathDenied(
            SCReasonOutsideAllowedRoot,
            SCL(@"policy.root.id.is.not.in.the.allowed")
        );
    }

    /*
     Step 2: the root must also be explicitly registered.
     */
    SCPathRootConfiguration *configuration =
        self.configurationsByRootID[rootSnapshot];

    if (configuration == nil) {
        return SCPathDenied(
            SCReasonUnknownRule,
            SCL(@"policy.no.trusted.rule.is.registered.for.this")
        );
    }

    /*
     Step 3: validate all components before matching.
     No normalization, URL decoding or path resolution.
     */
    NSArray<NSString *> *candidate =
        SCPathCopyValidatedComponents(relativeComponents);

    if (candidate == nil) {
        return SCPathDenied(
            SCReasonInvalidPath,
            SCL(@"policy.relative.path.is.empty.invalid.ambiguous.or")
        );
    }

    /*
     Step 4: protections override all allowed paths.
     */
    for (NSArray<NSString *> *protectedPath
         in configuration.protectedRelativePaths) {

        if (SCPathConflictsWithProtection(
                candidate,
                protectedPath)) {

            return SCPathDenied(
                SCReasonProtectedPath,
                SCL(@"policy.candidate.path.intersects.a.protection.path")
            );
        }
    }

    /*
     Step 5: require a strict component-wise descendant.
     A configured directory itself is never a candidate.
     */
    BOOL matchedAllowedPath = NO;

    for (NSArray<NSString *> *allowedPath
         in configuration.allowedRelativePaths) {

        /*
         Reject the registered allowed directory itself,
         including cases where another broader rule exists.

         Case variants are rejected as ambiguous as well.
         */
        if (candidate.count == allowedPath.count &&
            SCPathHasComponentPrefix(
                candidate,
                allowedPath,
                YES)) {

            return SCPathDenied(
                SCReasonOutsideAllowedRoot,
                SCL(@"policy.the.registered.allowed.directory.itself.cannot.be")
            );
        }

        if (SCPathIsStrictDescendant(
                candidate,
                allowedPath)) {

            matchedAllowedPath = YES;
        }
    }

    if (!matchedAllowedPath) {
        return SCPathDenied(
            SCReasonOutsideAllowedRoot,
            SCL(@"policy.candidate.path.lies.outside.the.registered.rule")
        );
    }

    /*
     Step 6: this is the strongest result this module
     can produce. It is never filesystem authorization.
     */
    return SCPathRequiresVerification();
}

@end
