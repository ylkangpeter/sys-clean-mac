#import "SCDeveloperInventory.h"
#import "SCDeveloperResources.h"
#import "SCMetadataAnalyzer.h"
#import "SCLocalization.h"

NSArray<NSDictionary *> *SCDeveloperInventory(SCCancellationToken *token,SCIssueSink issue){
    NSString *home=SCCurrentHome();if(!home){if(issue)issue(SCIncompleteIssue(SCL(@"developer.home_unavailable")));return @[];}
    // Non-overlapping fixed relative directories; no user/project file discovery.
    NSArray *specs=@[
        @[@"npm",@".npm",@"developer.cache",@"developer.guide.npm"],
        @[@"pip",@"Library/Caches/pip",@"developer.cache",@"developer.guide.pip"],
        @[@"Yarn",@"Library/Caches/Yarn",@"developer.cache",@"developer.guide.yarn"],
        @[@"Gradle",@".gradle/caches",@"developer.cache",@"developer.guide.gradle"],
        @[@"Cargo",@".cargo/registry",@"developer.cache",@"developer.guide.cargo"],
        @[@"Go",@"Library/Caches/go-build",@"developer.cache",@"developer.guide.go"],
        @[@"Homebrew",@"Library/Caches/Homebrew",@"developer.cache",@"developer.guide.homebrew"],
        @[@"Xcode DerivedData",@"Library/Developer/Xcode/DerivedData",@"developer.build",@"developer.guide.xcode"],
        @[@"Xcode Archives",@"Library/Developer/Xcode/Archives",@"developer.data",@"developer.guide.archives"],
        @[@"CoreSimulator",@"Library/Developer/CoreSimulator",@"developer.data",@"developer.guide.simulator"],
        @[@"VS Code",@"Library/Application Support/Code/Cache",@"developer.cache",@"developer.guide.editor"],
        @[@"JetBrains",@"Library/Caches/JetBrains",@"developer.cache",@"developer.guide.editor"],
        @[@"Codex CLI",@".codex",@"developer.data",@"developer.guide.agent"],
        @[@"Claude CLI",@".claude",@"developer.data",@"developer.guide.agent"],
        @[@"Gemini CLI",@".gemini",@"developer.data",@"developer.guide.agent"],
        @[@"Ollama",@".ollama/models",@"developer.data",@"developer.guide.models"]
    ];
    NSMutableArray *rows=[NSMutableArray array];
    for(NSArray *spec in specs){if(token.isCancelled)break;@autoreleasepool {
        NSString *path=[home stringByAppendingPathComponent:spec[1]];__block NSUInteger issues=0;
        // Do not emit individual missing-tool paths or every file-level issue.
        // Retain the aggregate observed coverage/unknown state for each root.
        NSDictionary *rep=SCMetadataAnalyze([NSURL fileURLWithPath:path isDirectory:YES],SCMetadataModeSpace,token,1,^(__unused NSString *message){issues++;});
        BOOL observed=[rep[@"rootIdentity"] isKindOfClass:SCFileIdentity.class];BOOL partial=[rep[@"partial"] boolValue]||[rep[@"cancelled"] boolValue];
        NSMutableDictionary *row=[@{@"name":spec[0],@"path":observed?path:@"",@"category":@"category.directory",@"status":SCL(!observed?@"developer.not_observed":partial?@"broad.status.partial":@"broad.status.read_only"),@"detail":[NSString stringWithFormat:@"%@ · %@",SCL(spec[2]),SCL(spec[3])],@"risk":SCL(@"broad.risk.none"),@"metadataOnly":@YES,@"preview":@NO,@"partial":@(partial),@"observed":@(observed),@"visited":rep[@"visited"]?:@0,@"skipped":rep[@"skipped"]?:@0,@"issues":@(issues)} mutableCopy];
        if(observed){row[@"bytes"]=rep[@"logicalBytes"]?:@0;row[@"allocated"]=rep[@"allocatedBytes"]?:@0;}
        [rows addObject:[row copy]];
        if(observed&&partial&&issue)issue(SCIncompleteIssue([NSString stringWithFormat:SCL(@"developer.partial"),spec[0]]));
    }}
#ifndef SC_METADATA_TESTING
    if(!token.isCancelled)[rows addObjectsFromArray:SCDeveloperResourceInventory(home,token,issue)];
#endif
    if(token.isCancelled&&issue)issue(SCIncompleteIssue(SCL(@"developer.cancelled")));
    return [rows copy];
}
