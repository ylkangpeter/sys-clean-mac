#import <Foundation/Foundation.h>

// Pure helpers shared by the legacy app menu and its fixture tests. The row
// identity is only observation evidence, never mutation authorization.
typedef NS_ENUM(NSUInteger,SCManagedAppOutcome) {
    SCManagedAppMoved, SCManagedAppRefused, SCManagedAppMovedUnindexed,
    SCManagedAppJournalBlocked, SCManagedAppUncertain
};
static inline SCManagedAppOutcome SCManagedAppClassify(NSString *result) {
    if([result isEqual:@"inspection.actions.trashed"])return SCManagedAppMoved;
    if([result isEqual:@"inspection.actions.refused"])return SCManagedAppRefused;
    if([result isEqual:@"inspection.actions.unindexed"])return SCManagedAppMovedUnindexed;
    if([result isEqual:@"journal.pending_failed"])return SCManagedAppJournalBlocked;
    return SCManagedAppUncertain;
}
static inline BOOL SCManagedSameApp(NSDictionary *selected,NSDictionary *observed) {
    if(![selected isKindOfClass:NSDictionary.class]||![observed isKindOfClass:NSDictionary.class])return NO;
    for(NSString *key in @[@"path",@"bundleID"])
        if(![selected[key] isKindOfClass:NSString.class]||![selected[key] length]||![selected[key] isEqual:observed[key]])return NO;
    for(NSString *key in @[@"inspectionOwner",@"inspectionDevice",@"inspectionInode"])
        if(![selected[key] isKindOfClass:NSNumber.class]||![selected[key] isEqual:observed[key]])return NO;
    return YES;
}
static inline BOOL SCManagedUniqueAssociation(NSDictionary *app,NSArray *rows,BOOL complete,NSString *category) {
    if(!complete||!category.length||![app[@"bundleID"] isKindOfClass:NSString.class]||![app[@"bundleID"] length])return NO;
    NSUInteger count=0;BOOL same=NO;
    for(NSDictionary *r in rows)if([r[@"category"] isEqual:category]&&[r[@"bundleID"] isKindOfClass:NSString.class]&&[r[@"bundleID"] caseInsensitiveCompare:app[@"bundleID"]]==NSOrderedSame){
        count++;same=SCManagedSameApp(app,r)&&![r[@"protected"] boolValue];
    }
    return count==1&&same;
}
