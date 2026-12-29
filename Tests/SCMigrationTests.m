#import "../Sources/Execution/SCMigration.m"
#include <assert.h>
#include <limits.h>
#include <stdlib.h>
int main(void){@autoreleasepool{
    char temp[PATH_MAX],resolved[PATH_MAX];size_t n=confstr(_CS_DARWIN_USER_TEMP_DIR,temp,sizeof temp);
    assert(n>1&&n<=sizeof temp&&realpath(temp,resolved));
    NSString *template=[[NSString stringWithUTF8String:resolved] stringByAppendingPathComponent:@"sysclean-legacy-migration-XXXXXX"];
    char *fixtureName=strdup(template.fileSystemRepresentation);assert(fixtureName&&mkdtemp(fixtureName));
    NSString *root=[[NSString alloc]initWithUTF8String:fixtureName];free(fixtureName);
    NSFileManager *fm=NSFileManager.defaultManager;
    NSString *file=[root stringByAppendingPathComponent:@"example.txt"];
    assert([@"abc" writeToFile:file atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    SCCancellationToken *cancelled=[SCCancellationToken new];
    [cancelled cancel];
    NSThread.currentThread.threadDictionary[@"SCMigrationCancel"]=cancelled;
    assert(!Manifest(root,@[]));
    [NSThread.currentThread.threadDictionary removeObjectForKey:@"SCMigrationCancel"];
    NSDictionary *before=Manifest(root,@[]);
    assert(LocalFolder(root)&&before.count==2&&before[@""]&&before[@"example.txt"]);
    assert(!Manifest(root,@[@"ext:txt"]));
    assert([@"def" writeToFile:file atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    assert(![before isEqual:Manifest(root,@[])]);
    NSString *link=[root stringByAppendingPathComponent:@"link"];
    assert(symlink(file.fileSystemRepresentation,link.fileSystemRepresentation)==0);
    assert(!Manifest(root,@[]));assert(MatchesLink(link,file));
    assert(!MoveExclusive(file,link));
    NSString *src=[root stringByAppendingPathComponent:@"Downloads"];
    assert([fm createDirectoryAtPath:src withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    NSString *input=[src stringByAppendingPathComponent:@"sample.txt"];
    assert([@"original" writeToFile:input atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    assert(setxattr(input.fileSystemRepresentation,"com.example.migration.test","sample-attribute",16,0,0)==0);
    NSDictionary *originalManifest=Manifest(src,@[]);assert(originalManifest);
    NSString *uuid=NSUUID.UUID.UUIDString;
    NSString *dest=[root stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:uuid]];
    NSDictionary *job=@{@"uuid":uuid,@"destination":dest};
    assert(!UnsynchronisedPath(@"/Users/test/Library/CloudStorage/provider/folder"));
    assert(!UnsynchronisedPath(@"/Users/test/onedrive - work/folder"));
    NSString *cloud=[root stringByAppendingPathComponent:@"Dropbox"];
    assert([fm createDirectoryAtPath:cloud withIntermediateDirectories:NO attributes:@{NSFilePosixPermissions:@0700} error:NULL]);
    NSString *cloudDest=[cloud stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:uuid]];
    testPolicy=@[];
    Transfer(src,@"test",@{@"uuid":uuid,@"destination":cloudDest},0,@[]);
    assert(!testJob&&Unoccupied(cloudDest)&&LocalFolder(src));
    testPolicy=@[@"ext:txt"];
    Transfer(src,@"test",job,0,testPolicy);
    assert(!testJob&&Unoccupied(dest));
    testPolicy=@[];
    Transfer(src,@"test",job,0,testPolicy);
    assert([testJob[@"active"] isEqual:@YES]&&MatchesLink(src,dest));
    assert([testJob[@"manifestVersion"] isEqual:@1]);
    assert(IsLowercaseHex64(testJob[@"backupManifestDigest"]));
    assert([testJob[@"backupRootIdentity"] isKindOfClass:NSArray.class]&&[testJob[@"backupRootIdentity"] count]==4);
    assert([testJob[@"backupItemCount"] unsignedIntegerValue]==originalManifest.count);
    assert([testJob[@"backupLogicalBytes"] unsignedLongLongValue]==8);
    {
        NSString *backupPath=[src stringByAppendingFormat:@".SysClean-%@",uuid];
        NSDictionary *backupManifest=Manifest(backupPath,@[]);
        BOOL hasBaseline=NO;
        assert(backupManifest&&BackupMatchesRecordedBaseline(testJob,backupManifest,&hasBaseline)&&hasBaseline);
        // Deleting an entry from the backup manifest must fail baseline verification.
        NSMutableDictionary *shrunkBackup=[backupManifest mutableCopy];
        [shrunkBackup removeObjectForKey:@"sample.txt"];
        assert(!BackupMatchesRecordedBaseline(testJob,shrunkBackup,&hasBaseline)&&hasBaseline);
        // Modifying an entry in the backup manifest must fail baseline verification.
        NSMutableDictionary *alteredBackup=[backupManifest mutableCopy];
        NSMutableDictionary *alteredFile=[alteredBackup[@"sample.txt"] mutableCopy];
        alteredFile[@"size"]=@9;alteredBackup[@"sample.txt"]=alteredFile;
        assert(!BackupMatchesRecordedBaseline(testJob,alteredBackup,&hasBaseline)&&hasBaseline);
        // Tampered or incomplete baseline fields must fail closed.
        NSMutableDictionary *tamperedJob=[testJob mutableCopy];
        tamperedJob[@"backupManifestDigest"]=@"0000000000000000000000000000000000000000000000000000000000000000";
        assert(!BackupMatchesRecordedBaseline(tamperedJob,backupManifest,&hasBaseline)&&hasBaseline);
        NSMutableDictionary *incompleteJob=[testJob mutableCopy];
        [incompleteJob removeObjectForKey:@"backupLogicalBytes"];
        assert(!BackupMatchesRecordedBaseline(incompleteJob,backupManifest,&hasBaseline)&&hasBaseline);
        // Legacy jobs without baseline fields report hasBaseline=NO (strict ExactMatch only).
        NSDictionary *legacyJob=@{@"uuid":uuid,@"destination":dest,@"active":@YES};
        assert(BackupMatchesRecordedBaseline(legacyJob,backupManifest,&hasBaseline)&&!hasBaseline);
    }
    assert(ManifestEquivalent(originalManifest,Manifest(dest,@[])));
    NSDictionary *destExact=Manifest(dest,@[]);
    NSUInteger added=0,missing=0,modified=0;
    assert(CompareBackupToDestination(nil,destExact,&added,&missing,&modified)==SCMigrationBackupInvalid);
    assert(CompareBackupToDestination(@{},destExact,&added,&missing,&modified)==SCMigrationBackupInvalid);
    assert(CompareBackupToDestination(originalManifest,nil,&added,&missing,&modified)==SCMigrationBackupInvalid);
    assert(CompareBackupToDestination(originalManifest,destExact,&added,&missing,&modified)==SCMigrationBackupExactMatch&&added==0&&missing==0&&modified==0);
    // Zero-addition root directory mtime change must fail as Modified.
    {
        NSMutableDictionary *rootMtimeDest=[destExact mutableCopy];
        NSMutableDictionary *re=[rootMtimeDest[@""] mutableCopy];
        NSMutableDictionary *ra=[re[@"attributes"] mutableCopy];
        ra[@"modifiedSec"]=@([ra[@"modifiedSec"] longLongValue]+1);
        re[@"attributes"]=ra;rootMtimeDest[@""]=re;
        assert(CompareBackupToDestination(originalManifest,rootMtimeDest,&added,&missing,&modified)==SCMigrationBackupModified&&added==0&&modified==1);
    }
    // Real destination addition (e.g. .DS_Store) with all originals intact.
    NSString *dsStore=[dest stringByAppendingPathComponent:@".DS_Store"];
    assert([@"ds" writeToFile:dsStore atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    NSDictionary *destAdd=Manifest(dest,@[]);
    assert(CompareBackupToDestination(originalManifest,destAdd,&added,&missing,&modified)==SCMigrationBackupDestAdditionsOnly&&added==1&&missing==0&&modified==0);
    // Missing original file even with destination additions must block.
    {
        NSMutableDictionary *missingDest=[destAdd mutableCopy];
        [missingDest removeObjectForKey:@"sample.txt"];
        assert(CompareBackupToDestination(originalManifest,missingDest,&added,&missing,&modified)==SCMigrationBackupMissingInDest&&added==1&&missing==1&&modified==0);
    }
    // Directory mode mismatch even with destination additions must block.
    {
        NSMutableDictionary *dirModeDest=[destAdd mutableCopy];
        NSMutableDictionary *re=[dirModeDest[@""] mutableCopy];
        NSMutableDictionary *ra=[re[@"attributes"] mutableCopy];
        ra[@"mode"]=@0755;re[@"attributes"]=ra;dirModeDest[@""]=re;
        assert(CompareBackupToDestination(originalManifest,dirModeDest,&added,&missing,&modified)==SCMigrationBackupModified&&modified==1);
    }
    // Verify ManifestMetadataMatches allows root ctime change only when rootMoved=YES.
    {
        NSDictionary *baseline=Manifest(dest,@[]);
        NSDictionary *srcMeta=ManifestMetadataOnly(dest,@[]);
        assert(baseline&&srcMeta&&ManifestMetadataMatches(baseline,srcMeta,NO));
        NSMutableDictionary *movedMeta=[srcMeta mutableCopy];
        NSMutableDictionary *mr=[movedMeta[@""] mutableCopy];
        NSArray *oid=mr[@"identity"];
        mr[@"identity"]=@[oid[0],oid[1],@([oid[2] longLongValue]+1),oid[3]];
        movedMeta[@""]=mr;
        assert(!ManifestMetadataMatches(baseline,movedMeta,NO));
        assert(ManifestMetadataMatches(baseline,movedMeta,YES));
    }
    char attribute[32]={0};assert(getxattr([dest stringByAppendingPathComponent:@"sample.txt"].fileSystemRepresentation,"com.example.migration.test",attribute,sizeof attribute,0,0)==16);
    assert(!memcmp(attribute,"sample-attribute",16));
    assert([@"edited" writeToFile:input atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    // Modified original file even with destination additions must block.
    NSDictionary *destMod=Manifest(dest,@[]);
    assert(CompareBackupToDestination(originalManifest,destMod,&added,&missing,&modified)==SCMigrationBackupModified&&added==1&&missing==0&&modified==1);
    assert(MoveExclusive(src,[src stringByAppendingFormat:@".restore-%@.link",uuid]));
    Transfer(src,@"test",testJob,1,testPolicy);
    assert(!testJob&&LocalFolder(src)&&LocalFolder(dest));
    assert([[NSString stringWithContentsOfFile:input encoding:NSUTF8StringEncoding error:NULL] isEqual:@"edited"]);
    NSString *single=[root stringByAppendingPathComponent:@"single.txt"];
    assert([@"file contents" writeToFile:single atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    NSString *fileUUID=NSUUID.UUID.UUIDString;
    NSString *fileDest=[root stringByAppendingPathComponent:[@"SysClean-" stringByAppendingString:fileUUID]];
    NSDictionary *fileJob=@{@"uuid":fileUUID,@"source":single,@"destination":fileDest};
    Transfer(single,@"file",fileJob,0,testPolicy);
    assert([testJob[@"active"] isEqual:@YES]&&MatchesLink(single,fileDest));
    Transfer(single,@"file",testJob,1,testPolicy);
    assert(!testJob&&[[NSString stringWithContentsOfFile:single encoding:NSUTF8StringEncoding error:NULL] isEqual:@"file contents"]);
    // Exercise the final Trash guard without calling the system Trash API.
    // Editing a child in place does not require replacing the backup root.
    NSString *saved=[root stringByAppendingPathComponent:@"guard-backup"];
    NSString *target=[root stringByAppendingPathComponent:@"guard-target"];
    NSString *redirect=[root stringByAppendingPathComponent:@"guard-link"];
    NSString *child=[saved stringByAppendingPathComponent:@"file.txt"];
    assert([fm createDirectoryAtPath:saved withIntermediateDirectories:NO attributes:nil error:NULL]);
    assert([@"original" writeToFile:child atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    assert([fm copyItemAtPath:saved toPath:target error:NULL]);
    assert(symlink(target.fileSystemRepresentation,redirect.fileSystemRepresentation)==0);
    NSDictionary *snapshot=Manifest(saved,@[]);
    struct stat savedRoot,targetRoot;
    assert(snapshot&&lstat(saved.fileSystemRepresentation,&savedRoot)==0);
    assert(lstat(target.fileSystemRepresentation,&targetRoot)==0);
    assert(BackupReadyForTrash(redirect,target,saved,snapshot,@[],savedRoot,targetRoot));
    assert(!BackupReadyForTrash(redirect,target,saved,snapshot,@[],savedRoot,savedRoot));
    assert(!BackupReadyForTrash(redirect,target,saved,snapshot,@[],targetRoot,targetRoot));
    testPolicy=@[@"ext:txt"];
    assert(!BackupReadyForTrash(redirect,target,saved,snapshot,@[],savedRoot,targetRoot));
    testPolicy=@[];
    assert([@"changed" writeToFile:child atomically:NO encoding:NSUTF8StringEncoding error:NULL]);
    assert(!BackupReadyForTrash(redirect,target,saved,snapshot,@[],savedRoot,targetRoot));
    // Isolated test-only root retained. No recursive cleanup after path checks:
    // the process does not claim same-UID races cannot replace a named object.
    fprintf(stderr,"Private synthetic migration fixture retained: %s\n",root.fileSystemRepresentation);
    puts("Migration checks passed");
}return 0;}
