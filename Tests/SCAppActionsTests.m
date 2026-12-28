#import "SCAppActions.h"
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
    CHECK(!SCAppTrashCandidate(@{@"category":SCCategoryApplication,@"inspectionOwner":@(geteuid()),@"path":@"/System/Applications/Synthetic.app"}));
    SCCancellationToken *cancel=[SCCancellationToken new];[cancel cancel];
    CHECK(SCAppTrashPrepare(good,@[],cancel)==nil); // Doesn't inspect actual machine.
    CHECK([SCAppTrashPerformConfirmed(@{},@[],cancel) isEqual:@"inspection.actions.refused"]);
    return failures?1:0;
}}
