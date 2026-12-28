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
    NSData *overrides=[@"disabled services = {\n \"com.openssh.sshd\" => true\n \"com.apple.screensharing\" => enabled\n \"PRIVATE_MARKER\" => true\n}" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *tcp=[@"Proto Recv-Q Send-Q Local Address Foreign Address (state)\ntcp4 0 0 127.0.0.1.123 PRIVATE_MARKER LISTEN\ntcp6 0 0 PRIVATE_MARKER PRIVATE_MARKER ESTABLISHED\n" dataUsingEncoding:NSUTF8StringEncoding];
    rows=SCManagementNetworkRowsFromEvidence(overrides,tcp,token);
    CHECK(rows.count==4);CHECK(!Contains(rows,@"PRIVATE_MARKER"));
    CHECK(Contains(rows,SCL(@"inspection.parity.override_disabled")));
    CHECK(Contains(rows,SCL(@"inspection.parity.override_enabled")));
    CHECK(Contains(rows,[NSString stringWithFormat:SCL(@"inspection.parity.connection_counts"),1UL,1UL]));
    rows=SCManagementNetworkRowsFromEvidence(nil,[@"tcp4 malformed" dataUsingEncoding:NSUTF8StringEncoding],token);
    CHECK(Contains(rows,SCL(@"inspection.parity.connections_unknown")));
    NSDictionary *firewall=SCManagementFirewallRowFromEvidence([@"Firewall is enabled. (State = 1)\n" dataUsingEncoding:NSUTF8StringEncoding]);
    CHECK([firewall[@"detail"] isEqual:SCL(@"inspection.parity.firewall_enabled")]);
    firewall=SCManagementFirewallRowFromEvidence([@"PRIVATE_MARKER State = 1" dataUsingEncoding:NSUTF8StringEncoding]);
    CHECK([firewall[@"detail"] isEqual:SCL(@"inspection.parity.firewall_unknown")]);CHECK(![[firewall description] containsString:@"PRIVATE_MARKER"]);
    NSData *empty=[NSPropertyListSerialization dataWithPropertyList:@{@"_computerLevel":@[],@"fixture":@[]} format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    NSData *negative=[@"Enrolled via DEP: No\nMDM enrollment: No\n" dataUsingEncoding:NSUTF8StringEncoding];
    CHECK(SCManagementOrdinaryActionEvidence(negative,empty));
    CHECK(!SCManagementOrdinaryActionEvidence(nil,empty));CHECK(!SCManagementOrdinaryActionEvidence(negative,nil));
    CHECK(!SCManagementOrdinaryActionEvidence([@"Enrolled via DEP: No\nMDM enrollment: Yes (User Approved)\n" dataUsingEncoding:NSUTF8StringEncoding],empty));
    NSData *profile=[NSPropertyListSerialization dataWithPropertyList:@{@"fixture":@[@{@"ProfileOrganization":@"synthetic"}]} format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    CHECK(!SCManagementOrdinaryActionEvidence(negative,profile));
    NSArray *receipts=SCManagementReceiptRows([@"com.example.synthetic\nPRIVATE_MARKER@invalid\n" dataUsingEncoding:NSUTF8StringEncoding]);
    // @ is not an allowed installer ID character. No raw malformed identifiers.
    CHECK(Contains(receipts,@"com.example.synthetic"));CHECK(!Contains(receipts,@"PRIVATE_MARKER"));
    NSData *receiptInfo=[NSPropertyListSerialization dataWithPropertyList:@{@"PackageIdentifier":@"com.example.synthetic",
        @"PackageVersion":@"1.2.3-beta",@"InstallLocation":@"/PRIVATE_MARKER"} format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    CHECK([SCManagementReceiptVersionFromEvidence(receiptInfo,@"com.example.synthetic") isEqual:@"1.2.3-beta"]);
    CHECK(SCManagementReceiptVersionFromEvidence(receiptInfo,@"com.example.other")==nil);
    CHECK(SCManagementReceiptVersionFromEvidence([NSMutableData dataWithLength:65*1024],@"com.example.synthetic")==nil);
    NSData *badVersion=[NSPropertyListSerialization dataWithPropertyList:@{@"PackageIdentifier":@"com.example.synthetic",
        @"PackageVersion":@"/PRIVATE_MARKER"} format:NSPropertyListXMLFormat_v1_0 options:0 error:NULL];
    CHECK(SCManagementReceiptVersionFromEvidence(badVersion,@"com.example.synthetic")==nil);
    [token cancel];CHECK(Rows(nil,nil,token).count==0);CHECK(SCManagementNetworkRowsFromEvidence(overrides,tcp,token).count==0);
    return failures?1:0;
}}
