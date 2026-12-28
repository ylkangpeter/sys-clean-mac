#import "SCLocalization.h"
#import <Foundation/Foundation.h>
#import "SCCore.h"

#include <stdio.h>
#include <stdint.h>

#pragma mark - Test infrastructure

static NSUInteger SCTestPassed = 0;
static NSUInteger SCTestFailed = 0;

static void SCAssert(
    BOOL condition,
    const char *expression,
    const char *file,
    int line)
{
    if (condition) {
        SCTestPassed++;
        return;
    }

    SCTestFailed++;

    fprintf(
        stderr,
        "FAIL: %s:%d: %s\n",
        file,
        line,
        expression
    );
}

#define SC_CHECK(...) \
    SCAssert((__VA_ARGS__), #__VA_ARGS__, __FILE__, __LINE__)

#pragma mark - Synthetic fixtures

static NSURL *SCTestURL(void)
{
    return [NSURL
        URLWithString:@"file:///__SysCleanSynthetic__/cache/sample.bin"];
}

static SCFileIdentity *SCTestIdentity(
    uint64_t deviceID,
    uint64_t inode,
    uint64_t logicalBytes,
    uint64_t linkCount,
    int32_t modificationNanoseconds,
    SCFileKind fileKind,
    NSNumber *allocatedBytes)
{
    return [[SCFileIdentity alloc]
        initWithDeviceID:deviceID
                   inode:inode
                ownerUID:501
                    mode:0100644
               linkCount:linkCount
            logicalBytes:logicalBytes
          allocatedBytes:allocatedBytes
        modificationTime:SCFileTimestampMake(
            1700000000,
            modificationNanoseconds
        )
              changeTime:SCFileTimestampMake(
                  1700000001,
                  200
              )
               birthTime:SCFileTimestampMake(
                   1600000000,
                   300
               )
            hasBirthTime:YES
               fileFlags:0
                fileKind:fileKind];
}

static SCFileIdentity *SCRegularIdentity(uint64_t bytes)
{
    return SCTestIdentity(
        10,
        100,
        bytes,
        1,
        100,
        SCFileKindRegular,
        @4096
    );
}

static SCScanItem *SCTestItem(
    NSString *itemID,
    NSString *scanID,
    SCItemCategory category,
    SCDisposition disposition,
    SCRiskLevel risk,
    SCFileIdentity *identity,
    NSArray<NSNumber *> *reasons)
{
    return [[SCScanItem alloc]
        initWithItemID:itemID
                scanID:scanID
              category:category
           displayName:@"sample.bin"
               fileURL:SCTestURL()
                rootID:@"synthetic.cache"
    relativeComponents:@[@"cache", @"sample.bin"]
                ruleID:@"synthetic.rule.1"
              bundleID:@"test.synthetic.app"
              identity:identity
             riskLevel:risk
           disposition:disposition
           reasonCodes:reasons
                detail:@"Synthetic fixture"];
}

static SCScanItem *SCEligibleItem(
    NSString *itemID,
    NSString *scanID,
    uint64_t bytes)
{
    return SCTestItem(
        itemID,
        scanID,
        SCItemCategoryCache,
        SCDispositionEligible,
        SCRiskLevelLow,
        SCRegularIdentity(bytes),
        @[]
    );
}

static SCScanResult *SCTestResult(
    NSString *scanID,
    NSArray<SCScanItem *> *items,
    SCScanCompletion completion)
{
    return [[SCScanResult alloc]
        initWithScanID:scanID
                 items:items
                issues:@[]
            completion:completion
             startedAt:[NSDate dateWithTimeIntervalSince1970:100]
               endedAt:[NSDate dateWithTimeIntervalSince1970:110]];
}

#pragma mark - Timestamp tests

static void SCTestTimestamps(void)
{
    printf("Testing timestamps...\n");

    SCFileTimestamp a = SCFileTimestampMake(100, 1);
    SCFileTimestamp b = SCFileTimestampMake(100, 1);
    SCFileTimestamp c = SCFileTimestampMake(100, 2);

    SC_CHECK(SCFileTimestampIsValid(a));
    SC_CHECK(SCFileTimestampEqual(a, b));
    SC_CHECK(!SCFileTimestampEqual(a, c));

    SC_CHECK(SCFileTimestampIsValid(
        SCFileTimestampMake(0, 0)
    ));

    SC_CHECK(SCFileTimestampIsValid(
        SCFileTimestampMake(0, 999999999)
    ));

    SC_CHECK(!SCFileTimestampIsValid(
        SCFileTimestampMake(0, -1)
    ));

    SC_CHECK(!SCFileTimestampIsValid(
        SCFileTimestampMake(0, 1000000000)
    ));

    SC_CHECK(SCDateFromFileTimestamp(a) != nil);

    SC_CHECK(SCDateFromFileTimestamp(
        SCFileTimestampMake(0, -1)
    ) == nil);
}

#pragma mark - Identity tests

static void SCTestIdentities(void)
{
    printf("Testing file identity...\n");

    SCFileIdentity *a = SCRegularIdentity(1024);
    SCFileIdentity *b = SCRegularIdentity(1024);
    SCFileIdentity *resized = SCRegularIdentity(2048);

    SC_CHECK(a != nil);
    SC_CHECK(b != nil);

    SC_CHECK(a.deviceID == 10);
    SC_CHECK(a.inode == 100);
    SC_CHECK(a.ownerUID == 501);
    SC_CHECK(a.logicalBytes == 1024);
    SC_CHECK(a.linkCount == 1);
    SC_CHECK(a.fileKind == SCFileKindRegular);
    SC_CHECK(a.allocatedBytes.unsignedLongLongValue == 4096);

    SC_CHECK([a isSameFileAsIdentity:b]);
    SC_CHECK([a matchesSnapshot:b]);
    SC_CHECK([a copy] == a);

    SC_CHECK([a isSameFileAsIdentity:resized]);
    SC_CHECK(![a matchesSnapshot:resized]);

    SCFileIdentity *replaced = SCTestIdentity(
        10,
        101,
        1024,
        1,
        100,
        SCFileKindRegular,
        @4096
    );

    SC_CHECK(![a isSameFileAsIdentity:replaced]);
    SC_CHECK(![a matchesSnapshot:replaced]);

    SCFileIdentity *anotherVolume = SCTestIdentity(
        11,
        100,
        1024,
        1,
        100,
        SCFileKindRegular,
        @4096
    );

    SC_CHECK(![a isSameFileAsIdentity:anotherVolume]);

    SCFileIdentity *changedTime = SCTestIdentity(
        10,
        100,
        1024,
        1,
        101,
        SCFileKindRegular,
        @4096
    );

    SC_CHECK(![a matchesSnapshot:changedTime]);

    SCFileIdentity *hardLink = SCTestIdentity(
        10,
        100,
        1024,
        2,
        100,
        SCFileKindRegular,
        @4096
    );

    SC_CHECK(![a matchesSnapshot:hardLink]);

    SCFileIdentity *unknownAllocation = SCTestIdentity(
        10,
        100,
        1024,
        1,
        100,
        SCFileKindRegular,
        nil
    );

    SC_CHECK(unknownAllocation != nil);
    SC_CHECK(unknownAllocation.allocatedBytes == nil);
    SC_CHECK(![a matchesSnapshot:unknownAllocation]);

    SCFileIdentity *invalidTime = SCTestIdentity(
        10,
        100,
        1024,
        1,
        -1,
        SCFileKindRegular,
        @4096
    );

    SC_CHECK(invalidTime == nil);

    SCFileIdentity *negativeAllocation = SCTestIdentity(
        10,
        100,
        1024,
        1,
        100,
        SCFileKindRegular,
        @(-1)
    );

    SC_CHECK(negativeAllocation == nil);
}

#pragma mark - Scan item tests

static void SCTestScanItems(void)
{
    printf("Testing scan items...\n");

    SCScanItem *valid = SCEligibleItem(
        @"item-1",
        @"scan-1",
        1024
    );

    SC_CHECK(valid != nil);
    SC_CHECK(valid.eligibleForSelection);
    SC_CHECK(valid.reasonCodes.count == 0);
    SC_CHECK([valid copy] == valid);

    SCScanItem *readOnly = SCTestItem(
        @"item-2",
        @"scan-1",
        SCItemCategoryLargeFile,
        SCDispositionReadOnly,
        SCRiskLevelUnknown,
        SCRegularIdentity(1024),
        @[@(SCReasonReadOnlyCategory)]
    );

    SC_CHECK(readOnly != nil);
    SC_CHECK(!readOnly.eligibleForSelection);

    SCScanItem *invalidLargeFile = SCTestItem(
        @"item-3",
        @"scan-1",
        SCItemCategoryLargeFile,
        SCDispositionEligible,
        SCRiskLevelLow,
        SCRegularIdentity(1024),
        @[]
    );

    SC_CHECK(invalidLargeFile == nil);

    SCScanItem *invalidDuplicate = SCTestItem(
        @"item-4",
        @"scan-1",
        SCItemCategoryDuplicate,
        SCDispositionEligible,
        SCRiskLevelLow,
        SCRegularIdentity(1024),
        @[]
    );

    SC_CHECK(invalidDuplicate == nil);

    SCScanItem *invalidApplication = SCTestItem(
        @"item-5",
        @"scan-1",
        SCItemCategoryApplication,
        SCDispositionEligible,
        SCRiskLevelLow,
        SCRegularIdentity(1024),
        @[]
    );

    SC_CHECK(invalidApplication == nil);

    SCScanItem *unknownRisk = SCTestItem(
        @"item-6",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionEligible,
        SCRiskLevelUnknown,
        SCRegularIdentity(1024),
        @[]
    );

    SC_CHECK(unknownRisk == nil);

    SCScanItem *mediumRisk = SCTestItem(
        @"item-7",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionEligible,
        SCRiskLevelMedium,
        SCRegularIdentity(1024),
        @[]
    );

    SC_CHECK(mediumRisk == nil);

    SCScanItem *missingIdentity = SCTestItem(
        @"item-8",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionEligible,
        SCRiskLevelLow,
        nil,
        @[]
    );

    SC_CHECK(missingIdentity == nil);

    SCFileIdentity *symbolicLink = SCTestIdentity(
        10,
        101,
        128,
        1,
        100,
        SCFileKindSymbolicLink,
        @4096
    );

    SCScanItem *linkItem = SCTestItem(
        @"item-9",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionEligible,
        SCRiskLevelLow,
        symbolicLink,
        @[]
    );

    SC_CHECK(linkItem == nil);

    SCFileIdentity *hardLink = SCTestIdentity(
        10,
        102,
        128,
        2,
        100,
        SCFileKindRegular,
        @4096
    );

    SCScanItem *hardLinkItem = SCTestItem(
        @"item-10",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionEligible,
        SCRiskLevelLow,
        hardLink,
        @[]
    );

    SC_CHECK(hardLinkItem == nil);

    SCScanItem *runningApplication = SCTestItem(
        @"item-11",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionEligible,
        SCRiskLevelLow,
        SCRegularIdentity(512),
        @[@(SCReasonApplicationRunning)]
    );

    SC_CHECK(runningApplication == nil);

    SCScanItem *skipped = SCTestItem(
        @"item-12",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionSkipped,
        SCRiskLevelLow,
        nil,
        @[@(SCReasonPermissionDenied)]
    );

    SC_CHECK(skipped != nil);
    SC_CHECK(!skipped.eligibleForSelection);

    SCScanItem *missingReason = SCTestItem(
        @"item-13",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionSkipped,
        SCRiskLevelUnknown,
        nil,
        @[]
    );

    SC_CHECK(missingReason == nil);

    SCScanItem *unknownDisposition = SCTestItem(
        @"item-14",
        @"scan-1",
        SCItemCategoryCache,
        SCDispositionUnknown,
        SCRiskLevelUnknown,
        nil,
        @[]
    );

    SC_CHECK(unknownDisposition == nil);
}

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

#pragma mark - Error and issue tests

static void SCTestErrors(void)
{
    printf("Testing errors and issues...\n");

    NSError *underlying =
        [NSError errorWithDomain:NSPOSIXErrorDomain
                            code:13
                        userInfo:nil];

    NSError *error = SCMakeError(
        SCErrorPermissionDenied,
        SCReasonPermissionDenied,
        nil,
        SCTestURL(),
        underlying
    );

    SC_CHECK([error.domain isEqualToString:SCErrorDomain]);
    SC_CHECK(error.code == SCErrorPermissionDenied);

    SC_CHECK(
        [error.userInfo[SCErrorReasonKey] integerValue]
        == SCReasonPermissionDenied
    );

    SC_CHECK(error.userInfo[NSUnderlyingErrorKey] == underlying);

    SC_CHECK(
        [error.localizedDescription isEqualToString:SCL(@"core.access.denied")]
    );

    SCScanIssue *issue = [[SCScanIssue alloc]
        initWithFileURL:SCTestURL()
             reasonCode:SCReasonPermissionDenied
                message:nil
        underlyingError:underlying];

    SC_CHECK(issue != nil);
    SC_CHECK(issue.errorCode == 13);
    SC_CHECK([issue.errorDomain isEqualToString:NSPOSIXErrorDomain]);
    SC_CHECK([issue.message isEqualToString:SCL(@"core.access.denied")]);
    SC_CHECK([issue copy] == issue);

    SCScanIssue *noUnderlying = [[SCScanIssue alloc]
        initWithFileURL:nil
             reasonCode:SCReasonCancelled
                message:nil
        underlyingError:nil];

    SC_CHECK(noUnderlying != nil);
    SC_CHECK(noUnderlying.errorDomain == nil);
    SC_CHECK(noUnderlying.errorCode == 0);

    SC_CHECK(
        [SCReasonDescription((SCReasonCode)100000)
            isEqualToString:SCL(@"core.safety.could.not.be.verified")]
    );
}

#pragma mark - Progress tests

static void SCTestProgress(void)
{
    printf("Testing progress snapshots...\n");

    SCScanProgress *progress = [[SCScanProgress alloc]
        initWithScanID:@"progress-1"
                 phase:SCScanPhaseEnumerating
          visitedCount:123
        processedBytes:456
           currentPath:@"synthetic/cache"
        estimatedTotal:nil];

    SC_CHECK(progress != nil);
    SC_CHECK(progress.visitedCount == 123);
    SC_CHECK(progress.processedBytes == 456);
    SC_CHECK(progress.estimatedTotal == nil);
    SC_CHECK([progress copy] == progress);

    SCScanProgress *invalid = [[SCScanProgress alloc]
        initWithScanID:@"progress-2"
                 phase:SCScanPhaseHashing
          visitedCount:0
        processedBytes:0
           currentPath:nil
        estimatedTotal:@(-1)];

    SC_CHECK(invalid == nil);
}

#pragma mark - Cancellation tests

static void SCTestCancellation(void)
{
    printf("Testing cancellation...\n");

    SCCancellationToken *token =
        [[SCCancellationToken alloc] init];

    NSError *error = nil;

    SC_CHECK(!token.isCancelled);

    SC_CHECK([token checkCancellationWithError:&error]);
    SC_CHECK(error == nil);

    [token cancel];

    SC_CHECK(token.isCancelled);
    SC_CHECK(![token checkCancellationWithError:&error]);
    SC_CHECK(error != nil);
    SC_CHECK(error.code == SCErrorCancelled);
    SC_CHECK([error.domain isEqualToString:SCErrorDomain]);

    SC_CHECK(
        [error.userInfo[SCErrorReasonKey] integerValue]
        == SCReasonCancelled
    );

    [token cancel];
    [token cancel];

    SC_CHECK(token.isCancelled);
    SC_CHECK(![token checkCancellationWithError:NULL]);

    SCCancellationToken *other =
        [[SCCancellationToken alloc] init];

    SC_CHECK(!other.isCancelled);
}

#pragma mark - Concurrent cancellation tests

static void SCTestConcurrentCancellation(void)
{
    printf("Testing concurrent cancellation...\n");

    SCCancellationToken *token =
        [[SCCancellationToken alloc] init];

    NSOperationQueue *queue =
        [[NSOperationQueue alloc] init];

    queue.maxConcurrentOperationCount = 4;

    NSLock *failureLock = [[NSLock alloc] init];

    __block NSUInteger observedFailures = 0;

    for (NSUInteger worker = 0; worker < 8; worker++) {
        [queue addOperationWithBlock:^{
            @autoreleasepool {
                for (NSUInteger index = 0; index < 2000; index++) {
                    if ((index + worker) % 13 == 0) {
                        [token cancel];
                    }

                    BOOL first = token.isCancelled;
                    BOOL second = token.isCancelled;

                    if (first && !second) {
                        [failureLock lock];
                        observedFailures++;
                        [failureLock unlock];
                    }
                }
            }
        }];
    }

    [queue waitUntilAllOperationsAreFinished];

    SC_CHECK(token.isCancelled);
    SC_CHECK(observedFailures == 0);

    NSError *error = nil;

    SC_CHECK(![token checkCancellationWithError:&error]);
    SC_CHECK(error.code == SCErrorCancelled);
}

#pragma mark - Test entry point

int main(void)
{
    @autoreleasepool {
        printf(
            "SysClean Core %s - synthetic tests\n\n",
            SCCoreVersion.UTF8String
        );

        SCTestTimestamps();
        SCTestIdentities();
        SCTestScanItems();
        SCTestImmutableSnapshots();
        SCTestRejectDerivedSnapshots();
        SCTestRelativeComponents();
        SCTestScanResults();
        SCTestOverflow();
        SCTestErrors();
        SCTestProgress();
        SCTestCancellation();
        SCTestConcurrentCancellation();

        printf(
            "\nPassed: %lu\nFailed: %lu\n",
            (unsigned long)SCTestPassed,
            (unsigned long)SCTestFailed
        );

        if (SCTestFailed == 0) {
            printf("All tests passed.\n");
            return 0;
        }

        fprintf(stderr, "Core tests failed.\n");
        return 1;
    }
}
