#import "SCDeveloperResources.h"
#include <stdio.h>
#define CHECK(x) do{if(!(x)){fprintf(stderr,"FAIL %d: %s\n",__LINE__,#x);failures++;}}while(0)
static NSString *ID(char c){return [@"" stringByPaddingToLength:64 withString:[NSString stringWithFormat:@"%c",c] startingAtIndex:0];}
static NSDictionary *Row(NSArray *rows,NSString *identifier){for(NSDictionary *r in rows)if([r[@"dockerID"] isEqual:identifier])return r;return nil;}
int main(void){@autoreleasepool{
    int failures=0;NSString *cid=ID('a'),*iid=[@"sha256:" stringByAppendingString:ID('b')],*other=[@"sha256:" stringByAppendingString:ID('c')],*nid=ID('d');
    NSDictionary *network=@{@"Id":nid,@"Name":@"isolated-fixture",@"Scope":@"local",@"Driver":@"bridge",@"ConfigOnly":@NO,@"Ingress":@NO,@"ConfigFrom":@{@"Network":@""},@"Created":@"synthetic"};
    NSDictionary *container=@{@"Id":cid,@"ImageID":iid,@"State":@"exited",@"Created":@5,@"Names":@[@"/fixture"],@"SizeRw":@22,@"Mounts":@[],@"NetworkSettings":@{@"Networks":@{}}};
    NSDictionary *usedImage=@{@"Id":iid,@"ParentId":@"",@"Size":@100,@"RepoTags":@[@"example:fixture"],@"RepoDigests":@[],@"Created":@4};
    NSDictionary *freeImage=@{@"Id":other,@"ParentId":@"",@"Size":@200,@"RepoTags":NSNull.null,@"RepoDigests":NSNull.null,@"Created":@3};
    NSDictionary *volume=@{@"Name":@"fixture-volume",@"Driver":@"local"};
    NSMutableDictionary *snapshot=[@{@"engine":@"fixture-daemon",@"identity":@{@"inode":@1},@"containers":@[container],@"images":@[usedImage,freeImage],@"networks":@[network],@"volumes":@{@"Volumes":@[volume]},@"df":@{@"Images":@[@{@"Id":other,@"Size":@200,@"SharedSize":@30,@"Containers":@0},@{@"Id":iid,@"Size":@100,@"SharedSize":@30,@"Containers":@1}],@"Volumes":@[@{@"Name":@"fixture-volume",@"UsageData":@{@"Size":@18,@"RefCount":@0}}]}} mutableCopy];
    NSArray *rows=SCTestDockerRows(snapshot);CHECK(rows.count==5);
    NSDictionary *c=Row(rows,cid),*im=Row(rows,iid),*free=Row(rows,other),*v=Row(rows,@"fixture-volume"),*n=Row(rows,nid);
    CHECK([c[@"bytes"] isEqual:@22]);CHECK([v[@"bytes"] isEqual:@18]);CHECK(!n[@"bytes"]);CHECK(!SCTestDockerDeleteEndpoint(v));CHECK(!SCTestDockerDeleteEndpoint(im));CHECK([im[@"dockerRefs"] containsObject:cid]);
    CHECK(([SCTestDockerDeleteEndpoint(c) isEqual:[NSString stringWithFormat:@"/containers/%@?force=0&v=0&link=0",cid]]));
    CHECK(([SCTestDockerDeleteEndpoint(free) isEqual:[NSString stringWithFormat:@"/images/%@?force=0&noprune=1",other]]));
    CHECK(([SCTestDockerDeleteEndpoint(n) isEqual:[NSString stringWithFormat:@"/networks/%@",nid]]));
    CHECK(SCTestDockerSameCandidate(c,c));
    NSMutableDictionary *changed=[container mutableCopy];changed[@"State"]=@"running";snapshot[@"containers"]=@[changed];
    CHECK(!SCTestDockerDeleteEndpoint(Row(SCTestDockerRows(snapshot),cid)));CHECK(!SCTestDockerSameCandidate(c,Row(SCTestDockerRows(snapshot),cid)));
    changed[@"State"]=@"exited";changed[@"Mounts"]=@[@{@"Type":@"volume",@"Name":@"fixture-volume"}];changed[@"NetworkSettings"]=@{@"Networks":@{@"fixture":@{@"NetworkID":nid}}};
    snapshot[@"containers"]=@[changed];rows=SCTestDockerRows(snapshot);
    CHECK(!SCTestDockerDeleteEndpoint(Row(rows,cid)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,nid)));CHECK([Row(rows,@"fixture-volume")[@"dockerRefs"] containsObject:cid]);
    snapshot[@"containers"]=@[@{@"Id":@"not-an-id"}];rows=SCTestDockerRows(snapshot);CHECK(!SCTestDockerDeleteEndpoint(Row(rows,other)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,nid)));
    snapshot[@"containers"]=@[container];snapshot[@"engine"]=@"different-daemon";rows=SCTestDockerRows(snapshot);CHECK(!SCTestDockerSameCandidate(c,Row(rows,cid)));
    NSMutableDictionary *forged=[c mutableCopy];forged[@"dockerID"]=@"../volumes/anything";CHECK(!SCTestDockerDeleteEndpoint(forged));
    forged=[v mutableCopy];forged[@"dockerCandidate"]=@YES;CHECK(!SCTestDockerDeleteEndpoint(forged));
    [snapshot removeObjectForKey:@"volumes"];rows=SCTestDockerRows(snapshot);CHECK(!SCTestDockerDeleteEndpoint(Row(rows,cid)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,other)));CHECK(!SCTestDockerDeleteEndpoint(Row(rows,nid)));
    printf("SCDeveloperResourcesTests: %d failures. No socket, Docker Engine, external application or filesystem operation used.\n",failures);return failures?1:0;
}}
