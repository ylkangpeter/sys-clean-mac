#import "SCAppActions.h"
#import "SCManagementSafety.h"
#import "SCLocalization.h"
#include <stdio.h>
#include <unistd.h>
// Synthetic app-action executable cannot access the real history location.
NSString *SCCurrentHome(void){return nil;}
static unsigned failures;
#define CHECK(e) do{if(!(e)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#e);++failures;}}while(0)
int main(void){@autoreleasepool{
    NSDictionary *good=@{@"category":SCCategoryApplication,@"inspectionOwner":@(geteuid()),@"path":@"/Users/fixture/Applications/Synthetic.app"};
    CHECK(SCAppTrashCandidate(good)); // Presentation hint only, never authorizes.
    CHECK(!SCAppTrashCandidate(@{}));
    CHECK(SCManagedAppClassify(@"inspection.actions.trashed")==SCManagedAppMoved);
    CHECK(SCManagedAppClassify(@"inspection.actions.refused")==SCManagedAppRefused);
    CHECK(SCManagedAppClassify(@"inspection.actions.unindexed")==SCManagedAppMovedUnindexed);
    CHECK(SCManagedAppClassify(@"journal.pending_failed")==SCManagedAppJournalBlocked);
    CHECK(SCManagedAppClassify(@"journal.finish_failed")==SCManagedAppUncertain);
    CHECK(SCManagedAppClassify(@"unknown")==SCManagedAppUncertain);
    NSMutableDictionary *observed=[good mutableCopy];observed[@"bundleID"]=@"test.fixture.app";observed[@"inspectionDevice"]=@1;observed[@"inspectionInode"]=@2;
    CHECK(SCManagedUniqueAssociation(observed,@[observed],YES,SCCategoryApplication));
    CHECK(!SCManagedUniqueAssociation(observed,@[observed],NO,SCCategoryApplication));
    NSMutableDictionary *different=[observed mutableCopy];different[@"inspectionInode"]=@3;
    CHECK(!SCManagedUniqueAssociation(observed,@[different],YES,SCCategoryApplication));
    CHECK(!SCManagedUniqueAssociation(observed,@[observed,different],YES,SCCategoryApplication));
    different[@"bundleID"]=@"TEST.FIXTURE.APP";
    CHECK(!SCManagedUniqueAssociation(observed,@[observed,different],YES,SCCategoryApplication));
    different=[observed mutableCopy];different[@"protected"]=@YES;
    CHECK(!SCManagedUniqueAssociation(observed,@[different],YES,SCCategoryApplication));
    SCAppTrashInvalidatePreview();
    CHECK(!SCAppTrashCandidate(@{@"category":SCCategoryApplication,@"inspectionOwner":@(geteuid()),@"path":@"/System/Applications/Synthetic.app"}));
    SCCancellationToken *cancel=[SCCancellationToken new];[cancel cancel];
    CHECK(SCAppTrashPrepare(good,@[],cancel)==nil); // Doesn't inspect actual machine.
    CHECK([SCAppTrashPerformConfirmed(@{},@[],cancel) isEqual:@"inspection.actions.refused"]);
    return failures?1:0;
}}
