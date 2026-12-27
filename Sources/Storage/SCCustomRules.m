#import "SCCustomRules.h"
#import "SCMetadataAnalyzer.h"
#import "SCStorage.h"
#import "SCTrashPlan.h"
#import "SCLocalization.h"
#import <CoreFoundation/CoreFoundation.h>
#include <math.h>
#include <stdint.h>

// Limits deliberately small and independent of the bounded metadata scanner.
static const NSUInteger SCMaxCustomRules=128;
static const NSUInteger SCMaxCustomJSONBytes=256*1024;
static const NSUInteger SCMaxCustomPatterns=32;
static const NSUInteger SCMaxCustomName=80;
static const NSUInteger SCMaxCustomPattern=128;
static const NSUInteger SCMaxCustomRoot=4096;
static const NSUInteger SCMaxCustomDepth=64;
static const uint64_t SCMaxCustomDays=36500;
static const uint64_t SCMaxCustomBytes=UINT64_C(1125899906842624); // 1 PiB
static NSString * const SCCustomRulesKey=@"SCCustomRulesV1";

static void SCSetRuleError(NSString **error, NSString *message) {
    if(error)*error=message;
}
static BOOL SCTextOK(id value, NSUInteger maxLength, BOOL allowEmpty) {
    if(![value isKindOfClass:NSString.class])return NO;
    NSString *s=value;
    return (allowEmpty||s.length>0) && s.length<=maxLength &&
        [s rangeOfCharacterFromSet:NSCharacterSet.controlCharacterSet].location==NSNotFound &&
        [s dataUsingEncoding:NSUTF8StringEncoding allowLossyConversion:NO]!=nil;
}
static BOOL SCBoolOK(id value) {
    return [value isKindOfClass:NSNumber.class] && CFGetTypeID((__bridge CFTypeRef)value)==CFBooleanGetTypeID();
}
static BOOL SCUnsignedOK(id value,uint64_t upper) {
    if(![value isKindOfClass:NSNumber.class] || SCBoolOK(value) ||
       CFGetTypeID((__bridge CFTypeRef)value)!=CFNumberGetTypeID() ||
       CFNumberIsFloatType((__bridge CFNumberRef)value))return NO;
    return [value compare:@0]!=NSOrderedAscending && [value compare:@(upper)]!=NSOrderedDescending;
}
static NSString *SCFold(NSString *s) {
    return [[s precomposedStringWithCanonicalMapping] lowercaseString];
}
static BOOL SCNameComponentOK(id value) {
    if(!SCTextOK(value,SCMaxCustomRoot,NO))return NO;
    NSString *s=value;
    return ![s hasPrefix:@"."] && ![s containsString:@"/"] && ![s containsString:@"\\"] &&
        ![s isEqual:@"."] && ![s isEqual:@".."];
}
// Do not descend into app bundles, libraries, virtual disks or other common
// package shapes merely because a rule's basename pattern matches a child.
// Independent SCMetadataRowCanReview remains authoritative for all filesystem
// and protection decisions; this list narrows a custom rule, never expands it.
static BOOL SCOrdinaryComponent(id value) {
    if(!SCNameComponentOK(value))return NO;
    NSString *fold=SCFold(value);NSString *ext=fold.pathExtension;
    static NSSet *packages,*protectedNames; static dispatch_once_t once;
    dispatch_once(&once,^{
        packages=[NSSet setWithArray:@[@"app",@"appex",@"bundle",@"framework",@"kext",@"plugin",@"prefpane",@"pkg",@"mpkg",@"photoslibrary",@"photolibrary",@"aplibrary",@"musiclibrary",@"itlp",@"imovielibrary",@"fcpxlibrary",@"fcpbundle",@"sparsebundle",@"backupbundle",@"rtfd",@"xcodeproj",@"xcworkspace",@"playground",@"pages",@"numbers",@"key",@"vmwarevm",@"pvm",@"systemextension",@"mobileconfig",@"provisionprofile",@"mobileprovision",@"keychain",@"keychain-db",@"p12",@"pfx",@"cer",@"crt",@"pem",@"ovpn"]];
        protectedNames=[NSSet setWithArray:@[@"library",@"system",@"applications",@"configurationprofiles",@"managed preferences",@"managed software",@"mobiledevice",@"keychains",@"private",@"profiles"]];
    });
    return ![packages containsObject:ext]&&![protectedNames containsObject:fold]&&
        ![fold hasPrefix:@"id_rsa"]&&![fold hasPrefix:@"id_ed25519"];
}
static NSArray<NSString *> *SCOrdinaryRootParts(NSString *root, NSString *home) {
    if(!SCTextOK(root,SCMaxCustomRoot,NO)||!SCTextOK(home,SCMaxCustomRoot,NO)||
       ![root hasPrefix:@"/"]||![root isEqual:root.stringByStandardizingPath]||
       ![root hasPrefix:[home stringByAppendingString:@"/"]])return nil;
    NSString *relative=[root substringFromIndex:home.length+1];
    NSArray *parts=[relative componentsSeparatedByString:@"/"];
    if(!parts.count||parts.count>SCMaxCustomDepth)return nil;
    if(![@[@"Desktop",@"Documents",@"Downloads",@"Pictures",@"Music",@"Movies"] containsObject:parts.firstObject])return nil;
    for(id p in parts)if(!SCOrdinaryComponent(p))return nil;
    return parts;
}
static NSArray<NSString *> *SCPatterns(id value, BOOL extensions, BOOL allowEmpty) {
    if(![value isKindOfClass:NSArray.class]||[value count]>SCMaxCustomPatterns||
        (!allowEmpty&&[value count]==0))return nil;
    NSMutableArray *out=[NSMutableArray array];
    NSMutableSet *seen=[NSMutableSet set];
    for(id p in value){
        if(!SCTextOK(p,SCMaxCustomPattern,NO))return nil;
        NSString *s=p;
        if([s containsString:@"/"]||[s containsString:@"\\"]||
           [s isEqual:@"."]||[s isEqual:@".."]||
           ![s isEqual:[s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]])return nil;
        // Explicit extensions are literal, no dots or wildcard tokens.
        if(extensions&&[s rangeOfCharacterFromSet:[NSCharacterSet characterSetWithCharactersInString:@".*?"]].location!=NSNotFound)return nil;
        s=SCFold(s);
        if([seen containsObject:s])return nil;
        [seen addObject:s];[out addObject:[s copy]];
    }
    return [out copy];
}
static BOOL SCRestrictedInclude(NSArray<NSString *> *patterns) {
    // A disjunction with a universal wildcard pattern does not restrict names.
    // Only accept this as a substantive whole-directory filter if every
    // pattern has at least one non-wildcard literal.
    NSCharacterSet *literal=[[NSCharacterSet characterSetWithCharactersInString:@"*?"] invertedSet];
    for(NSString *p in patterns)if([p rangeOfCharacterFromSet:literal].location==NSNotFound)return NO;
    return patterns.count>0;
}

NSDictionary *SCNormalizeCustomRule(NSDictionary *rule,NSString **error) {
    SCSetRuleError(error,nil);
    if(![rule isKindOfClass:NSDictionary.class]){SCSetRuleError(error,SCL(@"custom.rule.invalid"));return nil;}
    static NSSet *fields;static dispatch_once_t once;
    dispatch_once(&once,^{fields=[NSSet setWithArray:@[@"name",@"root",@"include",@"exclude",@"extensions",@"days",@"minBytes",@"recursive",@"enabled"]];});
    if(![[NSSet setWithArray:rule.allKeys] isEqualToSet:fields]){SCSetRuleError(error,SCL(@"custom.rule.fields"));return nil;}
    NSString *name=rule[@"name"],*root=rule[@"root"];
    if(!SCTextOK(name,SCMaxCustomName,NO)||
       ![name isEqual:[name stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet]]){
        SCSetRuleError(error,SCL(@"custom.rule.name"));return nil;
    }
    NSArray *parts=SCOrdinaryRootParts(root,SCCurrentHome());
    if(!parts){SCSetRuleError(error,SCL(@"custom.rule.root"));return nil;}
    NSArray *include=SCPatterns(rule[@"include"],NO,NO),*exclude=SCPatterns(rule[@"exclude"],NO,YES),*extensions=SCPatterns(rule[@"extensions"],YES,YES);
    if(!include||!exclude||!extensions){SCSetRuleError(error,SCL(@"custom.rule.patterns"));return nil;}
    if(!SCUnsignedOK(rule[@"days"],SCMaxCustomDays)||!SCUnsignedOK(rule[@"minBytes"],SCMaxCustomBytes)){
        SCSetRuleError(error,SCL(@"custom.rule.thresholds"));return nil;
    }
    if(!SCBoolOK(rule[@"recursive"])||!SCBoolOK(rule[@"enabled"])){
        SCSetRuleError(error,SCL(@"custom.rule.booleans"));return nil;
    }
    if(parts.count==1&&![rule[@"days"] unsignedLongLongValue]&&![rule[@"minBytes"] unsignedLongLongValue]&&
       !extensions.count&&!SCRestrictedInclude(include)){
        SCSetRuleError(error,SCL(@"custom.rule.whole_folder"));return nil;
    }
    return @{@"name":[name copy],@"root":[root copy],@"include":include,@"exclude":exclude,@"extensions":extensions,
        @"days":@([rule[@"days"] unsignedLongLongValue]),@"minBytes":@([rule[@"minBytes"] unsignedLongLongValue]),
        @"recursive":@([rule[@"recursive"] boolValue]),@"enabled":@([rule[@"enabled"] boolValue])};
}

static NSArray<NSDictionary *> *SCNormalizeRules(NSArray *rules,NSString **error) {
    if(![rules isKindOfClass:NSArray.class]||rules.count>SCMaxCustomRules){SCSetRuleError(error,SCL(@"custom.rule.limit"));return nil;}
    NSMutableArray *out=[NSMutableArray array];NSMutableSet *names=[NSMutableSet set];
    for(id r in rules){
        NSDictionary *rule=SCNormalizeCustomRule(r,error);if(!rule)return nil;
        NSString *name=SCFold(rule[@"name"]);
        if([names containsObject:name]){SCSetRuleError(error,SCL(@"custom.rule.duplicate_name"));return nil;}
        [names addObject:name];[out addObject:rule];
    }
    return [out copy];
}
static NSArray *SCReadEnvelope(id value,NSString **error) {
    if(![value isKindOfClass:NSDictionary.class]||![[NSSet setWithArray:[value allKeys]] isEqualToSet:[NSSet setWithArray:@[@"version",@"rules"]]]||
       !SCUnsignedOK(value[@"version"],1)||![value[@"version"] isEqual:@1]){
        SCSetRuleError(error,SCL(@"custom.rule.schema"));return nil;
    }
    return SCNormalizeRules(value[@"rules"],error);
}
NSData *SCCustomRulesExportJSON(NSArray<NSDictionary *> *rules,NSString **error) {
    SCSetRuleError(error,nil);
    NSArray *normal=SCNormalizeRules(rules,error);if(!normal)return nil;
    NSData *data=[NSJSONSerialization dataWithJSONObject:@{@"version":@1,@"rules":normal}
        options:NSJSONWritingSortedKeys|NSJSONWritingPrettyPrinted error:NULL];
    if(!data||data.length>SCMaxCustomJSONBytes){SCSetRuleError(error,SCL(@"custom.rule.json_limit"));return nil;}
    return data;
}

// Foundation's JSON parser may accept duplicate object keys. Reject those
// (including escaped spellings of the same key) rather than silently picking
// one meaning for an imported rule. Syntax and numeric decoding remain the
// responsibility of NSJSONSerialization. This bounded pass inspects only keys.
static void SCJSONSkipWS(NSString *s,NSUInteger *i){
    while(*i<s.length){unichar c=[s characterAtIndex:*i];if(c!=' '&&c!='\n'&&c!='\r'&&c!='\t')break;(*i)++;}
}
static NSRange SCJSONStringRange(NSString *s,NSUInteger *i){
    if(*i>=s.length||[s characterAtIndex:*i]!='"')return NSMakeRange(NSNotFound,0);
    NSUInteger start=(*i)++;
    while(*i<s.length){unichar c=[s characterAtIndex:(*i)++];if(c=='"')return NSMakeRange(start,*i-start);
        if(c=='\\'){if(*i>=s.length)return NSMakeRange(NSNotFound,0);(*i)++;}}
    return NSMakeRange(NSNotFound,0);
}
static BOOL SCJSONUnique(NSString *s,NSUInteger *i,NSUInteger depth){
    if(depth>12)return NO;
    SCJSONSkipWS(s,i);if(*i>=s.length)return NO;
    unichar c=[s characterAtIndex:*i];
    if(c=='{'||c=='['){
        BOOL object=c=='{';unichar close=object?'}':']';(*i)++;
        NSMutableSet *keys=[NSMutableSet set];SCJSONSkipWS(s,i);
        if(*i<s.length&&[s characterAtIndex:*i]==close){(*i)++;return YES;}
        for(;;){
            SCJSONSkipWS(s,i);
            if(object){NSRange r=SCJSONStringRange(s,i);if(r.location==NSNotFound)return NO;
                NSString *wrapper=[NSString stringWithFormat:@"[%@]",[s substringWithRange:r]];
                id decoded=[NSJSONSerialization JSONObjectWithData:[wrapper dataUsingEncoding:NSUTF8StringEncoding] options:0 error:NULL];
                NSString *key=[decoded isKindOfClass:NSArray.class]&&[decoded count]==1?[decoded firstObject]:nil;
                if(![key isKindOfClass:NSString.class]||[keys containsObject:key])return NO;[keys addObject:key];
                SCJSONSkipWS(s,i);if(*i>=s.length||[s characterAtIndex:(*i)++]!=':')return NO;}
            if(!SCJSONUnique(s,i,depth+1))return NO;SCJSONSkipWS(s,i);if(*i>=s.length)return NO;
            unichar sep=[s characterAtIndex:(*i)++];if(sep==close)return YES;if(sep!=',')return NO;
        }
    }
    if(c=='"')return SCJSONStringRange(s,i).location!=NSNotFound;
    NSUInteger start=*i;
    while(*i<s.length){c=[s characterAtIndex:*i];if(c==','||c=='}'||c==']'||c==' '||c=='\n'||c=='\r'||c=='\t')break;(*i)++;}
    return *i>start;
}
NSArray<NSDictionary *> *SCCustomRulesImportJSON(NSData *data,NSString **error) {
    SCSetRuleError(error,nil);
    if(![data isKindOfClass:NSData.class]||!data.length||data.length>SCMaxCustomJSONBytes){SCSetRuleError(error,SCL(@"custom.rule.json_limit"));return nil;}
    NSString *text=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];
    if(!text){SCSetRuleError(error,SCL(@"custom.rule.json"));return nil;}
    // Check nesting and key uniqueness before the full parser allocates the
    // object graph. The full parser remains authoritative for JSON syntax.
    NSUInteger i=0;if(!SCJSONUnique(text,&i,0)){SCSetRuleError(error,SCL(@"custom.rule.json_ambiguous"));return nil;}
    SCJSONSkipWS(text,&i);if(i!=text.length){SCSetRuleError(error,SCL(@"custom.rule.json"));return nil;}
    id value=[NSJSONSerialization JSONObjectWithData:data options:0 error:NULL];
    if(!value){SCSetRuleError(error,SCL(@"custom.rule.json"));return nil;}
    return SCReadEnvelope(value,error);
}
NSArray<NSDictionary *> *SCLoadCustomRules(NSString **error) {
    SCSetRuleError(error,nil);
    id stored=SCStoredPreferenceSection(@"rules",SCCustomRulesKey);
    if(!stored)return @[];
    NSArray *rules=SCReadEnvelope(stored,error);
    if(!rules||!SCCustomRulesExportJSON(rules,error))return nil;
    return rules;
}
BOOL SCSaveCustomRules(NSArray<NSDictionary *> *rules,NSString **error) {
    SCSetRuleError(error,nil);
    NSArray *normal=SCNormalizeRules(rules,error);if(!normal||!SCCustomRulesExportJSON(normal,error))return NO;
    if(!SCSetPreferenceSection(@"rules",@{@"version":@1,@"rules":normal})){SCSetRuleError(error,SCL(@"prefs.invalid"));return NO;}
    SCTrashInvalidatePreview();
    return YES;
}

// Match composed characters rather than UTF-16 code units, so ? consumes one
// real visible grapheme even in a Unicode filename. No regular-expression
// interpretation, pathname traversal, escape processing, or shell invocation.
static NSArray<NSString *> *SCGraphemes(NSString *s){
    NSMutableArray *parts=[NSMutableArray array];
    [s enumerateSubstringsInRange:NSMakeRange(0,s.length) options:NSStringEnumerationByComposedCharacterSequences
        usingBlock:^(NSString *substring,NSRange substringRange,NSRange enclosingRange,BOOL *stop){
            (void)substringRange;(void)enclosingRange;(void)stop;if(substring)[parts addObject:substring];}];
    return parts;
}
static BOOL SCGlob(NSString *pattern,NSArray<NSString *> *name){
    NSArray *p=SCGraphemes(pattern);NSUInteger i=0,j=0,afterStar=NSNotFound,retry=0;
    while(i<name.count){
        if(j<p.count&&[p[j] isEqual:@"*"]){afterStar=++j;retry=i;}
        else if(j<p.count&&([p[j] isEqual:@"?"]||[p[j] isEqual:name[i]])){i++;j++;}
        else if(afterStar!=NSNotFound){j=afterStar;i=++retry;}
        else return NO;
    }
    while(j<p.count&&[p[j] isEqual:@"*"])j++;
    return j==p.count;
}
static BOOL SCMatchesRule(NSDictionary *r,NSArray *parts,uint64_t bytes,NSDate *modified,NSDate *now){
    if(![r[@"enabled"] boolValue]||![parts isKindOfClass:NSArray.class]||!parts.count||
       parts.count>SCMaxCustomDepth+1||(![r[@"recursive"] boolValue]&&parts.count!=1)||
       ![modified isKindOfClass:NSDate.class]||![now isKindOfClass:NSDate.class])return NO;
    for(id part in parts)if(!SCOrdinaryComponent(part))return NO;
    NSTimeInterval elapsed=[now timeIntervalSinceDate:modified];
    if(!isfinite(elapsed)||elapsed<0||elapsed<(NSTimeInterval)[r[@"days"] unsignedLongLongValue]*86400.0||
       bytes<[r[@"minBytes"] unsignedLongLongValue])return NO;
    NSString *name=SCFold(parts.lastObject);
    NSArray *extensions=r[@"extensions"];
    if(extensions.count&&![extensions containsObject:name.pathExtension])return NO;
    NSArray *characters=SCGraphemes(name);BOOL included=NO;
    for(NSString *p in r[@"include"])if(SCGlob(p,characters)){included=YES;break;}
    if(!included)return NO;
    for(NSString *p in r[@"exclude"])if(SCGlob(p,characters))return NO;
    return YES;
}
BOOL SCCustomRuleMatchesMetadata(NSDictionary *rule,NSArray<NSString *> *parts,uint64_t bytes,NSDate *modified,NSDate *now){
    NSDictionary *normal=SCNormalizeCustomRule(rule,NULL);
    return normal&&SCMatchesRule(normal,parts,bytes,modified,now);
}
static NSDictionary *SCPreviewError(NSString *message,BOOL cancelled){
    return @{@"rows":@[],@"matched":@0,@"excludedNotReviewable":@0,@"visited":@0,@"omitted":@0,
        @"partial":@YES,@"cancelled":@(cancelled),@"scope":@"",@"error":message};
}
static BOOL SCProtectionsCurrent(NSArray *supplied){
    NSArray *current=SCLoadProtections();
    return [supplied isKindOfClass:NSArray.class]&&current&&[current isEqualToArray:supplied];
}
NSDictionary *SCPreviewCustomRule(NSDictionary *rule,NSURL *selected,SCCancellationToken *token,
    NSArray<NSString *> *protections,SCIssueSink issue){
    NSString *error=nil;NSDictionary *normal=SCNormalizeCustomRule(rule,&error);
    if(!normal)return SCPreviewError(error?:SCL(@"custom.rule.invalid"),NO);
    if(![normal[@"enabled"] boolValue])return SCPreviewError(SCL(@"custom.rule.disabled"),NO);
    if(![selected isKindOfClass:NSURL.class]||!selected.isFileURL||
       ![selected.path isEqual:normal[@"root"]])return SCPreviewError(SCL(@"custom.rule.choose_exact_root"),NO);
    if(![token isMemberOfClass:SCCancellationToken.class])return SCPreviewError(SCL(@"custom.rule.invalid"),NO);
    if(token.isCancelled)return SCPreviewError(SCL(@"custom.rule.cancelled"),YES);
    if(!SCProtectionsCurrent(protections))return SCPreviewError(SCL(@"custom.rule.protections"),NO);
    // A local volume mounted beneath a personal directory is still not the
    // account's normal disk. Require known internal storage before enumeration.
    NSNumber *internal=nil;
    if(![selected getResourceValue:&internal forKey:NSURLVolumeIsInternalKey error:NULL]||
       ![internal isKindOfClass:NSNumber.class]||!internal.boolValue)
        return SCPreviewError(SCL(@"custom.rule.internal_volume"),NO);
    // Keep diagnostic messages local to this preview; do not emit detailed
    // filenames in this module's default `issue` callbacks. Coverage counts are
    // carried through unchanged. SCMetadataAnalyzeFiles authenticates all rows.
    __block NSUInteger issueCount=0;
    NSDictionary *report=SCMetadataAnalyzeFiles(selected,token,0,[normal[@"recursive"] boolValue],^(NSString *message){
        (void)message;issueCount++;
    });
    if(![report isKindOfClass:NSDictionary.class]||![report[@"rows"] isKindOfClass:NSArray.class]||
       ![report[@"scope"] isEqual:normal[@"root"]])return SCPreviewError(SCL(@"custom.rule.scan_failed"),token.isCancelled);
    NSMutableArray *rows=[NSMutableArray array];NSUInteger matched=0,rejected=0;
    NSDate *now=NSDate.date;
    for(NSDictionary *row in report[@"rows"]){
        if(token.isCancelled)break;
        SCFileIdentity *identity=row[@"identity"];
        if(![identity isMemberOfClass:SCFileIdentity.class]||identity.fileKind!=SCFileKindRegular||
           !SCMatchesRule(normal,row[@"relativeComponents"],identity.logicalBytes,
                         SCDateFromFileTimestamp(identity.modificationTime),now))continue;
        matched++;
        if([row[@"preview"] isEqual:@YES]&&SCMetadataRowCanReview(row,protections))[rows addObject:row];
        else rejected++;
    }
    if(!SCProtectionsCurrent(protections))return SCPreviewError(SCL(@"custom.rule.protections"),token.isCancelled);
    NSMutableDictionary *out=[report mutableCopy];
    out[@"matched"]=@(matched);out[@"excludedNotReviewable"]=@(rejected);
    out[@"partial"]=@([report[@"partial"] boolValue]||token.isCancelled);
    out[@"cancelled"]=@([report[@"cancelled"] boolValue]||token.isCancelled);
    out[@"rows"]=[rows copy];
    if(issue&&issueCount)issue(SCL(@"custom.rule.scan_issues"));
    return [out copy];
}

// The backup includes only these two settings groups. No history, scan results,
// account identifiers, telemetry or implicit retention/cleanup authorizations.
static NSDictionary *SCValidatedBackup(id value){
    if(![value isKindOfClass:NSDictionary.class]||![[NSSet setWithArray:[value allKeys]] isEqualToSet:[NSSet setWithArray:@[@"version",@"protections",@"rules"]]]||
       ![value[@"version"] isKindOfClass:NSNumber.class]||CFGetTypeID((__bridge CFTypeRef)value[@"version"])==CFBooleanGetTypeID()||
       CFNumberIsFloatType((__bridge CFNumberRef)value[@"version"])||![value[@"version"] isEqual:@1])return nil;
    id p=value[@"protections"];if(![p isKindOfClass:NSArray.class]||[p count]>256)return nil;
    NSMutableOrderedSet *protections=[NSMutableOrderedSet orderedSet];
    for(id e in p){if(!SCValidProtection(e)||[protections containsObject:e])return nil;[protections addObject:[e copy]];}
    NSArray *rules=SCNormalizeRules(value[@"rules"],NULL);if(!rules||!SCCustomRulesExportJSON(rules,NULL))return nil;
    return @{@"version":@1,@"protections":protections.array,@"rules":rules};
}
NSData *SCPreferencesBackupData(NSArray *protections,NSArray *rules,NSString **error){
    SCSetRuleError(error,nil);
    NSDictionary *backup=SCValidatedBackup(@{@"version":@1,@"protections":protections?:NSNull.null,@"rules":rules?:NSNull.null});
    NSData *data=backup?[NSJSONSerialization dataWithJSONObject:backup options:NSJSONWritingSortedKeys|NSJSONWritingPrettyPrinted error:NULL]:nil;
    if(!data||data.length>1024*1024){SCSetRuleError(error,SCL(@"prefs.invalid"));return nil;}return data;
}
NSDictionary *SCPreferencesBackupParse(NSData *data,NSString **error){
    SCSetRuleError(error,nil);
    if(![data isKindOfClass:NSData.class]||!data.length||data.length>1024*1024){SCSetRuleError(error,SCL(@"prefs.invalid"));return nil;}
    NSString *string=[[NSString alloc]initWithData:data encoding:NSUTF8StringEncoding];NSUInteger i=0;
    if(!string||!SCJSONUnique(string,&i,0)){SCSetRuleError(error,SCL(@"prefs.invalid"));return nil;}
    SCJSONSkipWS(string,&i);
    NSDictionary *backup=i==string.length?SCValidatedBackup([NSJSONSerialization JSONObjectWithData:data options:0 error:NULL]):nil;
    if(!backup)SCSetRuleError(error,SCL(@"prefs.invalid"));
    return backup;
}
NSDictionary *SCPreferencesBackupMerge(NSDictionary *incoming,NSArray *currentProtections,NSArray *currentRules,NSString **error){
    SCSetRuleError(error,nil);
    NSDictionary *other=SCValidatedBackup(incoming);
    NSDictionary *current=SCValidatedBackup(@{@"version":@1,@"protections":currentProtections?:NSNull.null,@"rules":currentRules?:NSNull.null});
    if(!other||!current){SCSetRuleError(error,SCL(@"prefs.invalid"));return nil;}
    NSMutableOrderedSet *p=[NSMutableOrderedSet orderedSetWithArray:current[@"protections"]];
    [p addObjectsFromArray:other[@"protections"]];
    NSMutableArray *rules=[current[@"rules"] mutableCopy];
    NSMutableDictionary *names=[NSMutableDictionary dictionary];
    for(NSDictionary *r in rules) names[SCFold(r[@"name"])]=r;
    for(NSDictionary *r in other[@"rules"]){
        NSDictionary *existing=names[SCFold(r[@"name"])];
        if(existing){if(![existing isEqual:r]){SCSetRuleError(error,SCL(@"prefs.conflict"));return nil;}}
        else{[rules addObject:r];names[SCFold(r[@"name"])]=r;}
    }
    NSDictionary *merged=SCValidatedBackup(@{@"version":@1,@"protections":p.array,@"rules":rules});
    if(!merged||!SCPreferencesBackupData(merged[@"protections"],merged[@"rules"],NULL)){SCSetRuleError(error,SCL(@"prefs.invalid"));return nil;}
    return merged;
}
BOOL SCPreferencesBackupRestore(NSDictionary *incoming,NSArray *expectedProtections,NSArray *expectedRules,NSString **error){
    SCSetRuleError(error,nil);
    @synchronized(NSUserDefaults.standardUserDefaults){
        NSArray *saved=SCLoadSavedProtections(),*rules=SCLoadCustomRules(NULL);
        if(!saved||!rules||![saved isEqual:expectedProtections]||![rules isEqual:expectedRules]){
            SCSetRuleError(error,SCL(@"prefs.changed"));return NO;
        }
        NSDictionary *merged=SCPreferencesBackupMerge(incoming,saved,rules,error);
        if(!merged)return NO;
        NSMutableOrderedSet *effective=[NSMutableOrderedSet orderedSetWithArray:merged[@"protections"]];
        [effective addObjectsFromArray:SCSessionIgnoredPaths()];
        if(effective.count>256||!SCSetPreferencesBackupSections(merged[@"protections"],@{@"version":@1,@"rules":merged[@"rules"]})){
            SCSetRuleError(error,SCL(@"prefs.invalid"));return NO;
        }
        SCTrashInvalidatePreview();return YES;
    }
}
