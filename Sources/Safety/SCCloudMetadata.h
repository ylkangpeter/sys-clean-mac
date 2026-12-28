#ifndef SC_CLOUD_METADATA_H
#define SC_CLOUD_METADATA_H
#import <Foundation/Foundation.h>

// NSURL allows a successful resource lookup to return nil when the value is
// not defined for that item. This is different from a failed lookup. Combine
// it with the second documented native ubiquity query. A known positive
// result, a lookup error, an unavailable lookup, or an unexpected type is
// always refused; missing-with-success alone is not sufficient evidence.
static inline BOOL SCOrdinaryCloudEvidence(BOOL available,id value,BOOL error,BOOL ubiquitous) {
    return available&&!error&&!ubiquitous&&
        (!value||([value isKindOfClass:NSNumber.class]&&![value boolValue]));
}

static inline BOOL SCCloudNamespaceDenied(NSString *path) {
    if(!path.isAbsolutePath)return YES;
    NSString *previous=nil;
    for(NSString *part in path.pathComponents){
        NSString *fold=part.lowercaseString;
        // Apple iCloud and File Provider roots cannot gain ordinary-cleanup
        // authority from missing resource values. Legacy .icloud placeholders
        // likewise remain excluded, including outside those roots.
        if([fold.pathExtension isEqual:@"icloud"]||
           ([previous isEqual:@"library"]&&([fold isEqual:@"mobile documents"]||
             [fold isEqual:@"cloudstorage"]||[fold isEqual:@"fileprovider"])))return YES;
        previous=fold;
    }
    return NO;
}

// Metadata only: callers MUST independently check nofollow descriptor
// identity, current ownership, permitted path, local volume, zero flags
// (including dataless/offline), and fresh binding before reading/moving.
// This rejects Apple's observed sync state, not a claim that an arbitrary
// third-party application could never sync a fully materialized local file.
static inline BOOL SCOrdinaryCloudMetadataAtPath(NSString *path) {
    if(SCCloudNamespaceDenied(path))return NO;
    NSURL *url=[NSURL fileURLWithPath:path];
    id value=nil;NSError *error=nil;
    BOOL available=[url getResourceValue:&value forKey:NSURLIsUbiquitousItemKey error:&error];
    BOOL ubiquitous=[NSFileManager.defaultManager isUbiquitousItemAtURL:url];
    return SCOrdinaryCloudEvidence(available,value,error!=nil,ubiquitous);
}
#endif
