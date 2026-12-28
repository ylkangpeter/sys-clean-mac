#import <Foundation/Foundation.h>
NS_ASSUME_NONNULL_BEGIN
// No arguments (or the legacy Finder process-serial-number argument) launch
// AppKit. Every other invocation is a strict, read-only command-line request.
FOUNDATION_EXPORT BOOL SCCommandLineRequested(int argc,const char * _Nonnull argv[_Nonnull]);
FOUNDATION_EXPORT int SCCommandLineRun(int argc,const char * _Nonnull argv[_Nonnull]);
NS_ASSUME_NONNULL_END
