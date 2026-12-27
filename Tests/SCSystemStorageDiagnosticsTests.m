#import "SCSystemStorageDiagnostics.h"
#import "SCLocalization.h"
#include <stdio.h>
static int failures;
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#x);failures++;}}while(0)
static NSData *D(NSString *s){return [s dataUsingEncoding:NSUTF8StringEncoding];}
int main(void){@autoreleasepool{
    NSArray *rows=SCSystemStorageRowsFromEvidence(D(@"System Integrity Protection status: enabled.\n"),D(@"assessments disabled"),D(@"FileVault is On."),D(@"Snapshots for volume group containing disk /:\ncom.apple.TimeMachine.2026-12-26-113012.local\ncom.apple.TimeMachine.2026-12-26-143012.local"));
    CHECK(rows.count==4);
    CHECK([rows[0][@"detail"] isEqual:SCL(@"sysdiag.enabled")]);
    CHECK([rows[1][@"detail"] isEqual:SCL(@"sysdiag.disabled")]);
    CHECK([rows[2][@"detail"] isEqual:SCL(@"sysdiag.enabled")]);
    CHECK(([rows[3][@"detail"] isEqual:[NSString stringWithFormat:SCL(@"sysdiag.snapshot_count"),2UL]]));
    rows=SCSystemStorageRowsFromEvidence(D(@"System Integrity Protection status: enabled. (Custom Configuration)"),nil,D(@"Encryption in progress: PRIVATE_MARKER"),D(@"Snapshots for disk /:\nPRIVATE_MARKER"));
    for(NSDictionary *r in rows){CHECK([r[@"status"] isEqual:SCL(@"management.unknown")]);CHECK(![r.description containsString:@"PRIVATE_MARKER"]);}
    rows=SCSystemStorageRowsFromEvidence(nil,nil,nil,D(@"Snapshots for disk /:\n"));
    CHECK([rows[3][@"status"] isEqual:SCL(@"management.observed")]);
    CHECK(([rows[3][@"detail"] isEqual:[NSString stringWithFormat:SCL(@"sysdiag.snapshot_count"),0UL]]));
    rows=SCSystemStorageRowsFromEvidence(nil,nil,nil,D(@"Snapshots for disk /:\ncom.apple.TimeMachine.2026-12-26-113012.local\ncom.apple.TimeMachine.2026-12-26-113012.local"));
    CHECK([rows[3][@"status"] isEqual:SCL(@"management.unknown")]);
    SCCancellationToken *token=[SCCancellationToken new];[token cancel];
    CHECK(SCSystemStorageDiagnostics(token).count==0);
    printf("System storage diagnostic tests: %d failed\n",failures);return failures?1:0;
}}
