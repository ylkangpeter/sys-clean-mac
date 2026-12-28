#import <AppKit/AppKit.h>
#import "SCScanEngine.h"
NS_ASSUME_NONNULL_BEGIN
// Explicit local inventory only; never starts a daemon or uses DOCKER_HOST,
// Docker contexts, shell, remote API or a discovered executable.
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCDeveloperResourceInventory(NSString *home, SCCancellationToken *token, SCIssueSink issue);
// Single reviewed Docker resource or fixed vendor management application.
// Returns YES when the row is a resource inventory row. No CLI mutation.
FOUNDATION_EXPORT BOOL SCDeveloperResourceManage(NSWindow * _Nullable parent, NSDictionary *row, void (^refresh)(void));
#ifdef SC_DEVELOPER_RESOURCE_TESTING
FOUNDATION_EXPORT NSArray<NSDictionary *> *SCTestDockerRows(NSDictionary *data);
FOUNDATION_EXPORT NSString * _Nullable SCTestDockerDeleteEndpoint(NSDictionary *row);
FOUNDATION_EXPORT BOOL SCTestDockerSameCandidate(NSDictionary *before,NSDictionary *after);
FOUNDATION_EXPORT NSArray<NSDictionary *> * _Nullable SCTestVBoxDependencies(NSData *data);
#endif
NS_ASSUME_NONNULL_END
