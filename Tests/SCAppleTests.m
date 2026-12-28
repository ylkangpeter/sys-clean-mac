// Pure tests; no inspection of the host's data or system actions.
#import "../Sources/Inspection/SCApple.m"
#include <stdio.h>
int main(void) {
    @autoreleasepool {
        if(!SCAUnder(@"/Users/me/Documents/a",@"/Users/me/Documents"))return 1;
        if(SCAUnder(@"/Users/me/Documents2",@"/Users/me/Documents"))return 2;
        if(!SCAProtected(@"/Users/me/Documents",@[@"~/Documents/private"],@"/Users/me"))return 3;
        if(SCAProtected(@"/Users/me/Music",@[@"~/Documents"],@"/Users/me"))return 4;
        NSDictionary *r=SCARow(@"A",@"B",@"",@0,@"ready",@"detail",@"disk");
        if(![r[@"appleAction"] isEqual:@"disk"]||![SCATools()[@"disk"] hasPrefix:@"/"])return 5;
        if(![SCACloudRoot(@"/Users/fixture") isEqualToString:@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs"])return 6;
        if(SCACloudValid(@"/Users/fixture/outside",@"/Users/fixture",@[],NULL))return 7;
        if(SCACloudValid(@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs/../escape",@"/Users/fixture",@[],NULL))return 8;
        if(SCATools()[@"cloudEvict"]||SCATools()[@"arbitrary"])return 9;
        if(!SCAProtected(@"/Users/fixture/Library/Mobile Documents/com~apple~CloudDocs/a",@[@"~/Library/Mobile Documents"],@"/Users/fixture"))return 10;
        uint8_t record[32]={0};
        attrreference_t ref={sizeof(attrreference_t),5};
        memcpy(record+4,&ref,sizeof(ref));memcpy(record+4+sizeof(ref),"test",5);
        if(![SCASnapshotName(record,sizeof(record)) isEqual:@"test"])return 11;
        if(SCASnapshotName(record,10)||SCASnapshotName(record,15))return 12;
        if(!SCAInventoryAllowed(@"/Users/fixture/Pictures/A.photoslibrary",@"/Users/fixture"))return 13;
        if(!SCAInventoryAllowed(@"/Users/fixture/Library/Messages/Attachments",@"/Users/fixture"))return 14;
        if(SCAInventoryAllowed(@"/Users/fixture/Pictures/../secret",@"/Users/fixture"))return 15;
        if(SCAInventoryAllowed(@"/Users/fixture/Pictures2/a",@"/Users/fixture"))return 16;
        if(![SCATools()[@"photos"] isEqual:@"/System/Applications/Photos.app"])return 17;
        puts("SCApple pure tests passed");
    }
    return 0;
}
