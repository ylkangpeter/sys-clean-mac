#pragma mark - Immutable snapshot tests

@interface SCTestIdentitySubclass : SCFileIdentity
@end
@implementation SCTestIdentitySubclass
@end

@interface SCTestItemSubclass : SCScanItem
@end
@implementation SCTestItemSubclass
@end

@interface SCTestIssueSubclass : SCScanIssue
@end
@implementation SCTestIssueSubclass
@end

static void SCTestRejectDerivedSnapshots(void)
{
    SCFileIdentity *fake=[[SCTestIdentitySubclass alloc]
        initWithDeviceID:10 inode:100 ownerUID:501 mode:0100644 linkCount:1
        logicalBytes:1024 allocatedBytes:@4096
        modificationTime:SCFileTimestampMake(1700000000,100)
        changeTime:SCFileTimestampMake(1700000001,200)
        birthTime:SCFileTimestampMake(1600000000,300) hasBirthTime:YES
        fileFlags:0 fileKind:SCFileKindRegular];
    SC_CHECK(fake != nil);
    SC_CHECK(![SCRegularIdentity(1024) matchesSnapshot:fake]);
    SC_CHECK(SCTestItem(@"fake-identity",@"scan",SCItemCategoryCache,
        SCDispositionEligible,SCRiskLevelLow,fake,@[]) == nil);
    SCScanItem *item=[[SCTestItemSubclass alloc]
        initWithItemID:@"mutable-derived" scanID:@"scan" category:SCItemCategoryCache
        displayName:@"sample" fileURL:SCTestURL() rootID:@"synthetic.cache"
        relativeComponents:@[@"cache",@"sample.bin"] ruleID:@"synthetic.rule"
        bundleID:@"test.synthetic.app" identity:SCRegularIdentity(1024)
        riskLevel:SCRiskLevelLow disposition:SCDispositionEligible
        reasonCodes:@[] detail:@"Synthetic"];
    SC_CHECK(item != nil);
    SC_CHECK(SCTestResult(@"scan",@[item],SCScanCompletionComplete)==nil);
    SCScanIssue *issue=[[SCTestIssueSubclass alloc] initWithFileURL:nil
        reasonCode:SCReasonProtectedPath message:@"Derived issue" underlyingError:nil];
    SC_CHECK(issue != nil);
    SC_CHECK(([[SCScanResult alloc] initWithScanID:@"scan" items:@[] issues:@[issue]
        completion:SCScanCompletionComplete startedAt:[NSDate dateWithTimeIntervalSince1970:100]
        endedAt:[NSDate dateWithTimeIntervalSince1970:110]])==nil);
}

static void SCTestImmutableSnapshots(void)
{
    printf("Testing immutable snapshots...\n");

    NSMutableString *name =
        [NSMutableString stringWithString:@"原始文件"];

    NSMutableString *component =
        [NSMutableString stringWithString:@"sample.bin"];

    NSMutableArray<NSString *> *components =
        [NSMutableArray arrayWithObjects:
            @"cache",
            component,
            nil];

    NSMutableArray<NSNumber *> *reasons =
        [NSMutableArray arrayWithObjects:
            @(SCReasonProtectedPath),
            @(SCReasonProtectedPath),
            nil];

    SCScanItem *item = [[SCScanItem alloc]
        initWithItemID:@"immutable-1"
                scanID:@"scan-immutable"
              category:SCItemCategoryCache
           displayName:name
               fileURL:SCTestURL()
                rootID:@"synthetic.cache"
    relativeComponents:components
                ruleID:@"synthetic.rule"
              bundleID:@"test.synthetic.app"
              identity:SCRegularIdentity(1024)
             riskLevel:SCRiskLevelLow
           disposition:SCDispositionBlocked
           reasonCodes:reasons
                detail:@"Protected"];

    SC_CHECK(item != nil);

    [name setString:@"已修改文件"];
    [component setString:@"changed.bin"];
    [components removeAllObjects];
    [reasons removeAllObjects];

    SC_CHECK([item.displayName isEqualToString:@"原始文件"]);
    SC_CHECK(item.relativeComponents.count == 2);

    SC_CHECK(
        [item.relativeComponents.lastObject
            isEqualToString:@"sample.bin"]
    );

    SC_CHECK(item.reasonCodes.count == 1);

    SC_CHECK(
        item.reasonCodes.firstObject.integerValue
        == SCReasonProtectedPath
    );
}

#pragma mark - Relative component validation

static void SCTestRelativeComponents(void)
{
    printf("Testing relative component validation...\n");

    unichar characters[] = {'a', 0, 'b'};

    NSString *embeddedNull =
        [NSString stringWithCharacters:characters length:3];

    NSArray<NSString *> *invalidComponents = @[
        @"",
        @".",
        @"..",
        @"a/b",
        @"/absolute",
        embeddedNull
    ];

    for (NSString *component in invalidComponents) {
        SCScanItem *item = [[SCScanItem alloc]
            initWithItemID:@"path-test"
                    scanID:@"scan-path"
                  category:SCItemCategoryCache
               displayName:@"sample.bin"
                   fileURL:SCTestURL()
                    rootID:@"synthetic.cache"
        relativeComponents:@[component]
                    ruleID:@"synthetic.rule"
                  bundleID:@"test.synthetic.app"
                  identity:SCRegularIdentity(1024)
                 riskLevel:SCRiskLevelLow
               disposition:SCDispositionEligible
               reasonCodes:@[]
                    detail:@"Path test"];

        SC_CHECK(item == nil);
    }

    NSURL *remoteURL =
        [NSURL URLWithString:@"https://example.invalid/sample.bin"];

    SCScanItem *remoteItem = [[SCScanItem alloc]
        initWithItemID:@"remote-url"
                scanID:@"scan-path"
              category:SCItemCategoryCache
           displayName:@"sample.bin"
               fileURL:remoteURL
                rootID:@"synthetic.cache"
    relativeComponents:@[@"sample.bin"]
                ruleID:@"synthetic.rule"
              bundleID:@"test.synthetic.app"
              identity:SCRegularIdentity(1024)
             riskLevel:SCRiskLevelLow
           disposition:SCDispositionEligible
           reasonCodes:@[]
                detail:@"Remote URL"];

    SC_CHECK(remoteItem == nil);
}

#pragma mark - Result tests

static void SCTestScanResults(void)
{
    printf("Testing scan results...\n");

    NSString *scanID = @"scan-result";

    SCScanItem *first = SCEligibleItem(
        @"first",
        scanID,
        1024
    );

    SCScanItem *second = SCEligibleItem(
        @"second",
        scanID,
        2048
    );

    SCScanItem *readOnly = SCTestItem(
        @"readonly",
        scanID,
        SCItemCategoryDuplicate,
        SCDispositionReadOnly,
        SCRiskLevelUnknown,
        SCRegularIdentity(4096),
        @[]
    );

    SCScanItem *skipped = SCTestItem(
        @"skipped",
        scanID,
        SCItemCategoryLog,
        SCDispositionSkipped,
        SCRiskLevelLow,
        nil,
        @[@(SCReasonFileMissing)]
    );

    SCScanItem *blocked = SCTestItem(
        @"blocked",
        scanID,
        SCItemCategoryCache,
        SCDispositionBlocked,
        SCRiskLevelHigh,
        nil,
        @[@(SCReasonProtectedPath)]
    );

    if (!first || !second || !readOnly || !skipped || !blocked) {
        SC_CHECK(NO);
        return;
    }

    NSMutableArray<SCScanItem *> *items =
        [NSMutableArray arrayWithObjects:
            first,
            second,
            readOnly,
            skipped,
            blocked,
            nil];

    SCScanResult *result = SCTestResult(
        scanID,
        items,
        SCScanCompletionComplete
    );

    SC_CHECK(result != nil);
    SC_CHECK(result.isComplete);
    SC_CHECK(!result.isPartial);

    SC_CHECK(result.items.count == 5);
    SC_CHECK(result.eligibleCount == 2);
    SC_CHECK(result.readOnlyCount == 1);
    SC_CHECK(result.skippedCount == 1);
    SC_CHECK(result.blockedCount == 1);

    SC_CHECK(result.eligibleLogicalBytes == 3072);
    SC_CHECK(!result.eligibleLogicalBytesOverflowed);

    SC_CHECK([result itemForID:@"first"] == first);
    SC_CHECK([result itemForID:@"missing"] == nil);
    SC_CHECK([result copy] == result);

    [items removeAllObjects];

    SC_CHECK(result.items.count == 5);

    SCScanResult *duplicateIDs = SCTestResult(
        scanID,
        @[first, first],
        SCScanCompletionComplete
    );

    SC_CHECK(duplicateIDs == nil);

    SCScanResult *wrongScanID = SCTestResult(
        @"another-scan",
        @[first],
        SCScanCompletionComplete
    );

    SC_CHECK(wrongScanID == nil);

    SCScanResult *partial = SCTestResult(
        scanID,
        @[first],
        SCScanCompletionPartial
    );

    SC_CHECK(partial.isPartial);
    SC_CHECK(!partial.isComplete);

    SCScanResult *cancelled = SCTestResult(
        scanID,
        @[first],
        SCScanCompletionCancelled
    );

    SC_CHECK(cancelled.isPartial);
    SC_CHECK(!cancelled.isComplete);

    SCScanResult *failed = SCTestResult(
        scanID,
        @[],
        SCScanCompletionFailed
    );

    SC_CHECK(failed.isPartial);
    SC_CHECK(!failed.isComplete);

    SCScanResult *empty = SCTestResult(
        scanID,
        @[],
        SCScanCompletionComplete
    );

    SC_CHECK(empty != nil);
    SC_CHECK(empty.items.count == 0);
    SC_CHECK(empty.eligibleLogicalBytes == 0);

    SCScanResult *invalidTime = [[SCScanResult alloc]
        initWithScanID:scanID
                 items:@[]
                issues:@[]
            completion:SCScanCompletionComplete
             startedAt:[NSDate dateWithTimeIntervalSince1970:200]
               endedAt:[NSDate dateWithTimeIntervalSince1970:100]];

    SC_CHECK(invalidTime == nil);
}

#pragma mark - Overflow tests

static void SCTestOverflow(void)
{
    printf("Testing integer overflow handling...\n");

    SCScanItem *large = SCEligibleItem(
        @"large",
        @"overflow",
        UINT64_MAX
    );

    SCScanItem *small = SCEligibleItem(
        @"small",
        @"overflow",
        1
    );

    if (!large || !small) {
        SC_CHECK(NO);
        return;
    }

    SCScanResult *exact = SCTestResult(
        @"overflow",
        @[large],
        SCScanCompletionComplete
    );

    SC_CHECK(exact.eligibleLogicalBytes == UINT64_MAX);
    SC_CHECK(!exact.eligibleLogicalBytesOverflowed);

    SCScanResult *overflow = SCTestResult(
        @"overflow",
        @[large, small],
        SCScanCompletionComplete
    );

    SC_CHECK(overflow.eligibleLogicalBytes == UINT64_MAX);
    SC_CHECK(overflow.eligibleLogicalBytesOverflowed);
}
