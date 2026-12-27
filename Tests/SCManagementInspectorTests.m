#import "SCManagementInspector.h"
#import "SCLocalization.h"
#include <stdio.h>
static int failures;
#define CHECK(e) do { if(!(e)){fprintf(stderr,"FAIL line %d: %s\n",__LINE__,#e);failures++;} }while(0)
static NSArray *Rows(NSString *status, id plist,SCCancellationToken *token) {
    NSData *data=plist?[NSPropertyListSerialization dataWithPropertyList:plist format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL]:nil;
    return SCManagementRowsFromEvidence([status dataUsingEncoding:NSUTF8StringEncoding],data,token);
}
static BOOL Has(NSArray *rows,NSString *key) {
    for(NSDictionary *row in rows) if([row[@"name"] isEqual:SCL(key)])return YES;
    return NO;
}
static BOOL Contains(NSArray *rows,NSString *text) {
    for(NSDictionary *row in rows)for(NSString *v in row.allValues)
        if([v containsString:text])return YES;
    return NO;
}
int main(void){@autoreleasepool{
    SCCancellationToken *token=[SCCancellationToken new];
    NSArray *rows=Rows(@"Enrolled via DEP: Yes\nMDM enrollment: Yes (User Approved)\nMDM server: https://fixture.example.invalid/path?secret=PRIVATE_MARKER\n",
      @{@"_computerLevel":@[@{@"ProfileOrganization":@"Example Organization", @"ProfileIdentifier":@"PRIVATE_MARKER",
        @"ProfileItems":@[@{@"PayloadType":@"com.apple.applicationaccess", @"PayloadContent":@{@"allowCamera":@NO,@"allowScreenShot":@NO,@"allowAirDrop":@YES,@"allowCloudDocumentSync":@"false"}},
          @{@"PayloadType":@"com.apple.systemuiserver",@"PayloadContent":@{@"mount-controls":@{@"harddisk-external":@[@"deny"]}}},
          @{@"PayloadType":@"com.apple.appstore",@"PayloadContent":@{@"restrict-store-require-admin-to-install":@YES}},
          @{@"PayloadType":@"com.apple.TCC.configuration-profile-policy", @"PayloadContent":@{@"secret":@"PRIVATE_MARKER"}},
          @{@"PayloadType":@"PRIVATE_MARKER"},@{}]}]},token);
    CHECK(Has(rows,@"management.server"));
    CHECK(Contains(rows,@"fixture.example.invalid"));
    CHECK(Contains(rows,@"Example Organization"));
    CHECK(Has(rows,@"management.camera"));CHECK(Has(rows,@"management.screenshots"));
    CHECK(!Has(rows,@"management.airdrop"));CHECK(!Has(rows,@"management.cloudsync"));
    CHECK(Has(rows,@"management.external_storage"));
    CHECK(Has(rows,@"management.appstore_admin"));CHECK(Has(rows,@"management.payload_privacy"));
    CHECK(!Contains(rows,@"PRIVATE_MARKER"));CHECK(!Contains(rows,@"?secret"));
    for(NSDictionary *row in rows){CHECK([row[@"path"] isEqual:@""]);CHECK([row[@"category"] isEqual:SCCategorySystem]);}
    rows=Rows(@"MDM enrollment: No\nMDM server: https://PRIVATE_MARKER@fixture.example.invalid/",
      @{@"username":@[@{@"ProfileOrganization":@"PRIVATE_MARKER@example.invalid",@"ProfileItems":@[]}]},token);
    CHECK(!Contains(rows,@"PRIVATE_MARKER"));CHECK(!Has(rows,@"management.server"));
    CHECK(Has(rows,@"management.effective"));CHECK(Has(rows,@"management.capabilities"));
    rows=Rows(nil,nil,token);CHECK(Has(rows,@"management.visibility"));CHECK(!Has(rows,@"management.profile"));
    [token cancel];CHECK(Rows(nil,nil,token).count==0);
    return failures?1:0;
}}
