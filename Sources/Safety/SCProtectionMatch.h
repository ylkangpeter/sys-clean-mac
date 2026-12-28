#import <Foundation/Foundation.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <errno.h>

static inline BOOL SCExtraProtectionValid(NSString *entry){
    if([entry hasPrefix:@"volume:"]){
        NSString *uuid=[entry substringFromIndex:7];
        return uuid.length==36&&[[NSUUID alloc]initWithUUIDString:uuid]!=nil;
    }
    if(![entry hasPrefix:@"name:"])return NO;
    NSString *glob=[entry substringFromIndex:5];
    return glob.length&&glob.length<=255&&[glob rangeOfCharacterFromSet:
        [NSCharacterSet characterSetWithCharactersInString:@"/[]\\"]].location==NSNotFound;
}
static inline NSString *SCVolumeToken(NSString *path){
    if(!path.isAbsolutePath)return nil;
    struct stat st;
    while(lstat(path.fileSystemRepresentation,&st)){
        if(errno!=ENOENT||[path isEqual:@"/"])return nil;
        path=path.stringByDeletingLastPathComponent;
    }
    NSString *uuid=nil;
    if(S_ISLNK(st.st_mode))path=path.stringByDeletingLastPathComponent;
    if(![[NSURL fileURLWithPath:path] getResourceValue:&uuid forKey:NSURLVolumeUUIDStringKey error:NULL]||!uuid.length)return nil;
    return [@"volume:" stringByAppendingString:uuid];
}
static inline BOOL SCExtraProtectionMatches(NSString *path,NSString *entry){
    if(!path.length)return NO;
    if([entry hasPrefix:@"volume:"]){
        NSString *token=SCVolumeToken(path);
        return !token||[entry caseInsensitiveCompare:token]==NSOrderedSame;
    }
    if(![entry hasPrefix:@"name:"])return NO;
    NSString *glob=[entry substringFromIndex:5].lowercaseString;
    return fnmatch(glob.fileSystemRepresentation,path.lastPathComponent.lowercaseString.fileSystemRepresentation,FNM_NOESCAPE)==0;
}
