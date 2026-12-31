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
