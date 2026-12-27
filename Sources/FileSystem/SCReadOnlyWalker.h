#ifndef SC_READ_ONLY_WALKER_H
#define SC_READ_ONLY_WALKER_H
#import "SCPathPolicy.h"

NS_ASSUME_NONNULL_BEGIN

// Only the trusted registry may construct a walker. These are attestations,
// not a way to verify a caller's provenance. Zero/unknown always fails.
typedef NS_ENUM(NSInteger, SCProtectionEvidence) {
    SCProtectionEvidenceUnknown = 0,
    SCProtectionEvidenceVerified = 1
};

// Single-use, synchronous. No arbitrary path, file URL, item, identity or
// precomputed lexical decision is accepted. The two borrowed descriptors
// must remain stable until initialization returns. The trusted caller has
// already authenticated the parent, the root and their binding.
// Each directory lists its DIRECT regular files only. To descend into a
// child directory register its full component vector separately.
@interface SCReadOnlyWalker : NSObject
- (instancetype)init NS_UNAVAILABLE;
+ (instancetype)new NS_UNAVAILABLE;

- (nullable instancetype)initWithParentFD:(int)parentFD
                                   rootFD:(int)rootFD
                                   rootID:(NSString *)rootID
                     registeredDirectories:(NSArray<NSArray<NSString *> *> *)directories
                       builtInProtections:(NSArray<NSArray<NSString *> *> *)builtIns
                          builtInEvidence:(SCProtectionEvidence)builtInEvidence
                          userProtections:(NSArray<NSArray<NSString *> *> *)userPaths
                             userEvidence:(SCProtectionEvidence)userEvidence
                                    error:(NSError * _Nullable * _Nullable)error
    NS_DESIGNATED_INITIALIZER;

// nil: failed/cancelled, discard all observations. Non-nil: metadata only,
// keyed by immutable relative component arrays, never a cleanup plan.
// Each value is a historical observation within its own verification window;
// this is not an atomic snapshot or authority to alter any file.
// Skip diagnostics are synchronous. The label is display-only and may use
// an escaped raw name. It must never be parsed as an input path.
// The block must not throw, re-enter or mutate the registry.
- (nullable NSDictionary<NSArray<NSString *> *, SCFileIdentity *> *)
    walkWithToken:(SCCancellationToken *)token
           onSkip:(void (^)(NSString *label, SCScanIssue *issue))onSkip
            error:(NSError * _Nullable * _Nullable)error;
@end
NS_ASSUME_NONNULL_END
#endif
