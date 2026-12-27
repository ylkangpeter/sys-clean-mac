#import "SCLocalization.h"
#import <Foundation/Foundation.h>
#import "SCPathPolicy.h"

#include <stdio.h>

#pragma mark - Test infrastructure

static NSUInteger SCPathPassed = 0;
static NSUInteger SCPathFailed = 0;

static void SCPathAssert(
    BOOL condition,
    const char *expression,
    const char *file,
    int line)
{
    if (condition) {
        SCPathPassed++;
        return;
    }

    SCPathFailed++;

    fprintf(
        stderr,
        "FAIL: %s:%d: %s\n",
        file,
        line,
        expression
    );
}

#define SC_PATH_CHECK(...) \
    SCPathAssert( \
        (__VA_ARGS__), \
        #__VA_ARGS__, \
        __FILE__, \
        __LINE__ \
    )

#pragma mark - Fixtures

static SCPathRootConfiguration *
SCMakeCacheConfiguration(void)
{
    return [[SCPathRootConfiguration alloc]
        initWithRootID:SCPathRootUserCaches
        allowedRelativePaths:@[
            @[@"com.example.app", @"Cache"],
            @[@"org.example.tool", @"Temporary"]
        ]
        protectedRelativePaths:@[
            @[@"com.example.app", @"Cache", @"Accounts"],
            @[@"com.example.app", @"Cache", @"Private"],
            @[
                @"com.example.app",
                @"Cache",
                @"Nested",
                @"Secrets"
            ]
        ]
        error:NULL];
}

static SCPathRootConfiguration *
SCMakeLogConfiguration(void)
{
    return [[SCPathRootConfiguration alloc]
        initWithRootID:SCPathRootUserLogs
        allowedRelativePaths:@[
            @[@"com.example.app", @"Archived"]
        ]
        protectedRelativePaths:@[
            @[@"com.example.app", @"Archived", @"Protected"]
        ]
        error:NULL];
}

static SCPathPolicy *SCMakePolicy(void)
{
    SCPathRootConfiguration *cache =
        SCMakeCacheConfiguration();

    SCPathRootConfiguration *logs =
        SCMakeLogConfiguration();

    if (cache == nil || logs == nil) {
        return nil;
    }

    return [[SCPathPolicy alloc]
        initWithRootConfigurations:@[cache, logs]
        error:NULL];
}

#pragma mark - Decision assertions

static void SCExpectDenied(
    SCPathPolicy *policy,
    NSString *rootID,
    NSArray<NSString *> *components,
    SCReasonCode expectedReason)
{
    SCPathEvaluation *evaluation =
        [policy evaluateRootID:rootID
            relativeComponents:components];

    SC_PATH_CHECK(evaluation != nil);

    SC_PATH_CHECK(
        evaluation.decision == SCPathDecisionDenied
    );

    SC_PATH_CHECK(
        evaluation.reasonCode == expectedReason
    );

    SC_PATH_CHECK(evaluation.detail.length > 0);
}

static void SCExpectVerification(
    SCPathPolicy *policy,
    NSString *rootID,
    NSArray<NSString *> *components)
{
    SCPathEvaluation *evaluation =
        [policy evaluateRootID:rootID
            relativeComponents:components];

    SC_PATH_CHECK(evaluation != nil);

    SC_PATH_CHECK(
        evaluation.decision ==
        SCPathDecisionRequiresVerification
    );

    SC_PATH_CHECK(
        evaluation.reasonCode == SCReasonNone
    );

    SC_PATH_CHECK(evaluation.detail.length > 0);

    SC_PATH_CHECK([evaluation copy] == evaluation);
}

#pragma mark - Valid lexical candidates

static void SCTestValidCandidates(SCPathPolicy *policy)
{
    printf("Testing valid lexical candidates...\n");

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[@"com.example.app", @"Cache", @"sample.bin"]
    );

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Subdirectory",
            @"sample.bin"
        ]
    );

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"org.example.tool",
            @"Temporary",
            @"file-001.tmp"
        ]
    );

    SCExpectVerification(
        policy,
        SCPathRootUserLogs,
        @[
            @"com.example.app",
            @"Archived",
            @"2026-01.log"
        ]
    );

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"file with spaces.bin"
        ]
    );

    SC_PATH_CHECK(
        policy.registeredRootIDs.count == 2
    );

    SC_PATH_CHECK(
        [policy.registeredRootIDs
            containsObject:SCPathRootUserCaches]
    );

    SC_PATH_CHECK(
        [policy.registeredRootIDs
            containsObject:SCPathRootUserLogs]
    );
}

#pragma mark - Missing and unknown roots

static void SCTestUnknownRoots(SCPathPolicy *policy)
{
    printf("Testing missing and unknown roots...\n");

    NSArray<NSString *> *candidate = @[
        @"com.example.app",
        @"Cache",
        @"a.bin"
    ];

    SCExpectDenied(
        policy,
        nil,
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        @"",
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        @"user.documents",
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        @"system.caches",
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        @"user.caches.backup",
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        @"USER.CACHES",
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        @"user.caches ",
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        @"/Library/Caches",
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        SCPathRootUserLogs,
        candidate,
        SCReasonOutsideAllowedRoot
    );

    SCPathRootConfiguration *cache =
        SCMakeCacheConfiguration();

    if (cache == nil) {
        SC_PATH_CHECK(NO);
        return;
    }

    SCPathPolicy *cacheOnly = [[SCPathPolicy alloc]
        initWithRootConfigurations:@[cache]
        error:NULL];

    SC_PATH_CHECK(cacheOnly != nil);

    SCExpectDenied(
        cacheOnly,
        SCPathRootUserLogs,
        @[@"com.example.app", @"Archived", @"a.log"],
        SCReasonUnknownRule
    );
}

#pragma mark - Invalid components

static void SCTestInvalidComponents(SCPathPolicy *policy)
{
    printf("Testing invalid components...\n");

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        nil,
        SCReasonInvalidPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[],
        SCReasonInvalidPath
    );

    unichar characters[] = {
        'a',
        0,
        'b'
    };

    NSString *embeddedNUL =
        [NSString stringWithCharacters:characters
                               length:3];

    NSArray<NSString *> *invalidComponents = @[
        @"",
        @".",
        @"..",
        @"/",
        @"/absolute",
        @"a/b",
        @"../escape",
        @"a/../b",
        @"a\\b",
        @"a:b",
        @"a\nb",
        @"a\rb",
        @"a\tb",
        @" leading",
        @"trailing ",
        @"trailing.",
        embeddedNUL
    ];

    for (NSString *component in invalidComponents) {
        SCExpectDenied(
            policy,
            SCPathRootUserCaches,
            @[
                @"com.example.app",
                @"Cache",
                component
            ],
            SCReasonInvalidPath
        );
    }

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"",
            @"a.bin"
        ],
        SCReasonInvalidPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"..",
            @"Private",
            @"a.bin"
        ],
        SCReasonInvalidPath
    );

    NSArray *wrongTypeComponents = @[
        @"com.example.app",
        @"Cache",
        @123
    ];

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        (NSArray<NSString *> *)wrongTypeComponents,
        SCReasonInvalidPath
    );

    NSArray *nullComponents = @[
        @"com.example.app",
        @"Cache",
        [NSNull null]
    ];

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        (NSArray<NSString *> *)nullComponents,
        SCReasonInvalidPath
    );
}

#pragma mark - Prefix collisions

static void SCTestPrefixCollisions(SCPathPolicy *policy)
{
    printf("Testing component prefix collisions...\n");

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"CacheBackup",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Caches",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app.backup",
            @"Cache",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.application",
            @"Cache",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache-old",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );

    /*
     A sibling of a protected path is not itself protected.
     */
    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"AccountsBackup",
            @"a.bin"
        ]
    );

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Private-old",
            @"a.bin"
        ]
    );
}

#pragma mark - Protected paths

static void SCTestProtectedPaths(SCPathPolicy *policy)
{
    printf("Testing protected paths...\n");

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Accounts"
        ],
        SCReasonProtectedPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Accounts",
            @"data.bin"
        ],
        SCReasonProtectedPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Private",
            @"Subdirectory",
            @"data.bin"
        ],
        SCReasonProtectedPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"private",
            @"data.bin"
        ],
        SCReasonProtectedPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"ACCOUNTS",
            @"data.bin"
        ],
        SCReasonProtectedPath
    );

    /*
     An ancestor of a protected directory is denied.
     */
    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Nested"
        ],
        SCReasonProtectedPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Nested",
            @"Secrets",
            @"a.bin"
        ],
        SCReasonProtectedPath
    );

    /*
     A sibling remains eligible for further verification.
     */
    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Nested",
            @"Public",
            @"a.bin"
        ]
    );

    SCExpectDenied(
        policy,
        SCPathRootUserLogs,
        @[
            @"com.example.app",
            @"Archived",
            @"Protected",
            @"a.log"
        ],
        SCReasonProtectedPath
    );
}

#pragma mark - Uncertain lexical input

static void SCTestUncertainInput(SCPathPolicy *policy)
{
    printf("Testing uncertain lexical input...\n");

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"cache",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"COM.EXAMPLE.APP",
            @"Cache",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );

    /*
     Unicode normalization and filesystem equivalence
     are deliberately unsupported in version 1.0.
     */
    NSArray<NSString *> *unsupported = @[
        @"中文缓存.bin",
        @"caf\u00E9.bin",
        @"cafe\u0301.bin",
        @"a\u200Bb",
        @"a\u202Eb",
        @"a\uFF0Fb",
        @"\uFF0E\uFF0E"
    ];

    for (NSString *component in unsupported) {
        SCExpectDenied(
            policy,
            SCPathRootUserCaches,
            @[
                @"com.example.app",
                @"Cache",
                component
            ],
            SCReasonInvalidPath
        );
    }

    /*
     The allowed directory itself is not a candidate.
     */
    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[@"org.example.tool", @"Temporary"],
        SCReasonOutsideAllowedRoot
    );

    /*
     The configured root itself is not a candidate.
     */
    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[],
        SCReasonInvalidPath
    );
}

#pragma mark - Lexical resource limits

static void SCTestResourceLimits(SCPathPolicy *policy)
{
    printf("Testing lexical resource limits...\n");

    NSString *longComponent =
        [@"" stringByPaddingToLength:256
                          withString:@"a"
                     startingAtIndex:0];

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            longComponent
        ],
        SCReasonInvalidPath
    );

    NSString *maximumComponent =
        [@"" stringByPaddingToLength:255
                          withString:@"a"
                     startingAtIndex:0];

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            maximumComponent
        ]
    );

    NSMutableArray<NSString *> *deepPath =
        [NSMutableArray arrayWithObjects:
            @"com.example.app",
            @"Cache",
            nil];

    for (NSUInteger index = 0; index < 127; index++) {
        [deepPath addObject:@"x"];
    }

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        deepPath,
        SCReasonInvalidPath
    );

    NSMutableArray<NSString *> *longPath =
        [NSMutableArray arrayWithObjects:
            @"com.example.app",
            @"Cache",
            nil];

    for (NSUInteger index = 0; index < 20; index++) {
        [longPath addObject:maximumComponent];
    }

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        longPath,
        SCReasonInvalidPath
    );
}

#pragma mark - Invalid configurations

static void SCTestInvalidConfigurations(void)
{
    printf("Testing invalid configurations...\n");

    NSError *error = nil;

    SCPathRootConfiguration *unknownRoot =
        [[SCPathRootConfiguration alloc]
            initWithRootID:@"unknown.root"
            allowedRelativePaths:@[
                @[@"Example"]
            ]
            protectedRelativePaths:@[]
            error:&error];

    SC_PATH_CHECK(unknownRoot == nil);
    SC_PATH_CHECK(error != nil);

    SC_PATH_CHECK(
        [error.domain isEqualToString:SCErrorDomain]
    );

    SC_PATH_CHECK(
        error.code == SCErrorInvalidArgument
    );

    SC_PATH_CHECK(
        [error.userInfo[SCErrorReasonKey] integerValue]
        == SCReasonOutsideAllowedRoot
    );

    error = nil;

    SCPathRootConfiguration *emptyAllowed =
        [[SCPathRootConfiguration alloc]
            initWithRootID:SCPathRootUserCaches
            allowedRelativePaths:@[]
            protectedRelativePaths:@[]
            error:&error];

    SC_PATH_CHECK(emptyAllowed == nil);
    SC_PATH_CHECK(error != nil);

    error = nil;

    SCPathRootConfiguration *wholeRoot =
        [[SCPathRootConfiguration alloc]
            initWithRootID:SCPathRootUserCaches
            allowedRelativePaths:@[
                @[]
            ]
            protectedRelativePaths:@[]
            error:&error];

    SC_PATH_CHECK(wholeRoot == nil);
    SC_PATH_CHECK(error != nil);

    error = nil;

    SCPathRootConfiguration *traversal =
        [[SCPathRootConfiguration alloc]
            initWithRootID:SCPathRootUserCaches
            allowedRelativePaths:@[
                @[@"Example", @"..", @"Outside"]
            ]
            protectedRelativePaths:@[]
            error:&error];

    SC_PATH_CHECK(traversal == nil);
    SC_PATH_CHECK(error != nil);

    error = nil;

    SCPathRootConfiguration *badProtection =
        [[SCPathRootConfiguration alloc]
            initWithRootID:SCPathRootUserCaches
            allowedRelativePaths:@[
                @[@"Example", @"Cache"]
            ]
            protectedRelativePaths:@[
                @[@"Example", @"Cache", @".."]
            ]
            error:&error];

    SC_PATH_CHECK(badProtection == nil);
    SC_PATH_CHECK(error != nil);

    SC_PATH_CHECK(
        [error.userInfo[SCErrorReasonKey] integerValue]
        == SCReasonProtectionUnavailable
    );

    error = nil;

    SCPathPolicy *emptyPolicy =
        [[SCPathPolicy alloc]
            initWithRootConfigurations:@[]
            error:&error];

    SC_PATH_CHECK(emptyPolicy == nil);
    SC_PATH_CHECK(error != nil);

    SCPathRootConfiguration *cache =
        SCMakeCacheConfiguration();

    if (cache == nil) {
        SC_PATH_CHECK(NO);
        return;
    }

    error = nil;

    SCPathPolicy *duplicateRoots =
        [[SCPathPolicy alloc]
            initWithRootConfigurations:@[cache, cache]
            error:&error];

    SC_PATH_CHECK(duplicateRoots == nil);
    SC_PATH_CHECK(error != nil);

    SC_PATH_CHECK(
        [error.userInfo[SCErrorReasonKey] integerValue]
        == SCReasonUnknownRule
    );

    NSArray *wrongObjects = @[
        @"not-a-configuration"
    ];

    error = nil;

    SCPathPolicy *invalidObjects =
        [[SCPathPolicy alloc]
            initWithRootConfigurations:
                (NSArray<SCPathRootConfiguration *> *)
                    wrongObjects
            error:&error];

    SC_PATH_CHECK(invalidObjects == nil);
    SC_PATH_CHECK(error != nil);
}

#pragma mark - Immutable configuration snapshots

static void SCTestConfigurationImmutability(void)
{
    printf("Testing immutable configuration snapshots...\n");

    NSMutableString *rootID =
        [NSMutableString stringWithString:
            SCPathRootUserCaches];

    NSMutableString *application =
        [NSMutableString stringWithString:
            @"com.example.app"];

    NSMutableString *cacheName =
        [NSMutableString stringWithString:
            @"Cache"];

    NSMutableString *protectedName =
        [NSMutableString stringWithString:
            @"Private"];

    NSMutableArray<NSString *> *allowedComponents =
        [NSMutableArray arrayWithObjects:
            application,
            cacheName,
            nil];

    NSMutableArray<NSString *> *protectedComponents =
        [NSMutableArray arrayWithObjects:
            application,
            cacheName,
            protectedName,
            nil];

    NSMutableArray<NSArray<NSString *> *> *allowed =
        [NSMutableArray arrayWithObject:
            allowedComponents];

    NSMutableArray<NSArray<NSString *> *> *protectedPaths =
        [NSMutableArray arrayWithObject:
            protectedComponents];

    SCPathRootConfiguration *configuration =
        [[SCPathRootConfiguration alloc]
            initWithRootID:rootID
            allowedRelativePaths:allowed
            protectedRelativePaths:protectedPaths
            error:NULL];

    SC_PATH_CHECK(configuration != nil);

    if (configuration == nil) {
        return;
    }

    SC_PATH_CHECK(
        [configuration copy] == configuration
    );

    NSMutableArray<SCPathRootConfiguration *> *roots =
        [NSMutableArray arrayWithObject:configuration];

    SCPathPolicy *policy =
        [[SCPathPolicy alloc]
            initWithRootConfigurations:roots
            error:NULL];

    SC_PATH_CHECK(policy != nil);

    if (policy == nil) {
        return;
    }

    [rootID setString:@"system.caches"];
    [application setString:@"changed.app"];
    [cacheName setString:@"ChangedCache"];
    [protectedName setString:@"ChangedPrivate"];

    [allowedComponents removeAllObjects];
    [protectedComponents removeAllObjects];

    [allowed removeAllObjects];
    [protectedPaths removeAllObjects];
    [roots removeAllObjects];

    SC_PATH_CHECK(
        [configuration.rootID
            isEqualToString:SCPathRootUserCaches]
    );

    SC_PATH_CHECK(
        configuration.allowedRelativePaths.count == 1
    );

    SC_PATH_CHECK(
        configuration.protectedRelativePaths.count == 1
    );

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"a.bin"
        ]
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"com.example.app",
            @"Cache",
            @"Private",
            @"a.bin"
        ],
        SCReasonProtectedPath
    );

    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[
            @"changed.app",
            @"ChangedCache",
            @"a.bin"
        ],
        SCReasonOutsideAllowedRoot
    );
}

#pragma mark - Overlapping rules

static void SCTestOverlappingRules(void)
{
    printf("Testing overlapping rules...\n");

    SCPathRootConfiguration *configuration =
        [[SCPathRootConfiguration alloc]
            initWithRootID:SCPathRootUserCaches
            allowedRelativePaths:@[
                @[@"Example"],
                @[@"Example", @"Cache"],
                @[@"Example", @"Cache", @"Nested"]
            ]
            protectedRelativePaths:@[
                @[@"Example", @"Cache", @"Protected"]
            ]
            error:NULL];

    SC_PATH_CHECK(configuration != nil);

    if (configuration == nil) {
        return;
    }

    SCPathPolicy *policy =
        [[SCPathPolicy alloc]
            initWithRootConfigurations:@[configuration]
            error:NULL];

    SC_PATH_CHECK(policy != nil);

    if (policy == nil) {
        return;
    }

    /*
     The registered nested directory itself remains
     ineligible even when a broader allowed rule exists.
     */
    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[@"Example", @"Cache", @"Nested"],
        SCReasonOutsideAllowedRoot
    );

    SCExpectVerification(
        policy,
        SCPathRootUserCaches,
        @[@"Example", @"Cache", @"Nested", @"data.bin"]
    );

    /*
     Protection takes priority over every allowed rule.
     */
    SCExpectDenied(
        policy,
        SCPathRootUserCaches,
        @[@"Example", @"Cache", @"Protected", @"data.bin"],
        SCReasonProtectedPath
    );
}

#pragma mark - No filesystem claims

static void SCTestNoFilesystemClaims(SCPathPolicy *policy)
{
    printf("Testing lexical-only decisions...\n");

    /*
     These names are intentionally meaningless.
     The policy cannot determine whether any component
     is a symlink, directory, mount point or regular file.
     */
    NSArray<NSString *> *syntheticNames = @[
        @"might-be-symlink",
        @"might-be-mountpoint",
        @"might-not-exist",
        @"might-be-directory",
        @"might-be-hardlink"
    ];

    for (NSString *name in syntheticNames) {
        SCPathEvaluation *evaluation =
            [policy evaluateRootID:SCPathRootUserCaches
                relativeComponents:@[
                    @"com.example.app",
                    @"Cache",
                    name
                ]];

        SC_PATH_CHECK(evaluation != nil);

        SC_PATH_CHECK(
            evaluation.decision ==
            SCPathDecisionRequiresVerification
        );

        SC_PATH_CHECK(
            [evaluation.detail isEqualToString:SCL(@"policy.lexical.prefilter.passed.independent.filesystem.verification.is")]
        );
    }

    /*
     A zero-initialized decision always denies.
     */
    SCPathDecision initialDecision = (SCPathDecision)0;

    SC_PATH_CHECK(
        initialDecision == SCPathDecisionDenied
    );
}

#pragma mark - Concurrent read-only evaluation

static void SCTestConcurrentEvaluation(SCPathPolicy *policy)
{
    printf("Testing concurrent read-only evaluation...\n");

    NSOperationQueue *queue =
        [[NSOperationQueue alloc] init];

    queue.maxConcurrentOperationCount = 4;

    NSLock *lock = [[NSLock alloc] init];

    __block NSUInteger failures = 0;

    for (NSUInteger worker = 0; worker < 8; worker++) {
        [queue addOperationWithBlock:^{
            @autoreleasepool {
                NSUInteger localFailures = 0;

                for (NSUInteger index = 0;
                     index < 500;
                     index++) {

                    @autoreleasepool {
                        SCPathEvaluation *candidate =
                            [policy
                                evaluateRootID:
                                    SCPathRootUserCaches
                                relativeComponents:@[
                                    @"com.example.app",
                                    @"Cache",
                                    @"data.bin"
                                ]];

                        SCPathEvaluation *protectedItem =
                            [policy
                                evaluateRootID:
                                    SCPathRootUserCaches
                                relativeComponents:@[
                                    @"com.example.app",
                                    @"Cache",
                                    @"Private",
                                    @"data.bin"
                                ]];

                        SCPathEvaluation *outside =
                            [policy
                                evaluateRootID:
                                    SCPathRootUserCaches
                                relativeComponents:@[
                                    @"com.example.app",
                                    @"CacheBackup",
                                    @"data.bin"
                                ]];

                        if (candidate == nil ||
                            candidate.decision !=
                                SCPathDecisionRequiresVerification) {
                            localFailures++;
                        }

                        if (protectedItem == nil ||
                            protectedItem.decision !=
                                SCPathDecisionDenied ||
                            protectedItem.reasonCode !=
                                SCReasonProtectedPath) {
                            localFailures++;
                        }

                        if (outside == nil ||
                            outside.decision !=
                                SCPathDecisionDenied ||
                            outside.reasonCode !=
                                SCReasonOutsideAllowedRoot) {
                            localFailures++;
                        }
                    }
                }

                [lock lock];

                failures += localFailures;

                [lock unlock];
            }
        }];
    }

    [queue waitUntilAllOperationsAreFinished];

    SC_PATH_CHECK(failures == 0);
}

#pragma mark - Test entry point

int main(void)
{
    @autoreleasepool {
        printf(
            "SysClean PathPolicy %s - synthetic tests\n",
            SCPathPolicyVersion.UTF8String
        );

        printf(
            "Core version: %s\n\n",
            SCCoreVersion.UTF8String
        );

        SCPathPolicy *policy = SCMakePolicy();

        if (policy == nil) {
            fprintf(
                stderr,
                "Failed to construct synthetic policy.\n"
            );

            return 1;
        }

        SCTestValidCandidates(policy);
        SCTestUnknownRoots(policy);
        SCTestInvalidComponents(policy);
        SCTestPrefixCollisions(policy);
        SCTestProtectedPaths(policy);
        SCTestUncertainInput(policy);
        SCTestResourceLimits(policy);
        SCTestInvalidConfigurations();
        SCTestConfigurationImmutability();
        SCTestOverlappingRules();
        SCTestNoFilesystemClaims(policy);
        SCTestConcurrentEvaluation(policy);

        printf(
            "\nPassed: %lu\nFailed: %lu\n",
            (unsigned long)SCPathPassed,
            (unsigned long)SCPathFailed
        );

        if (SCPathFailed == 0) {
            printf("All path policy tests passed.\n");
            return 0;
        }

        fprintf(stderr, "Path policy tests failed.\n");

        return 1;
    }
}