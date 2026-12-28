#import "SCSpecial.h"
#import "SCLanguage.h"
#import <ImageIO/ImageIO.h>
#import <CoreGraphics/CoreGraphics.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>

NSArray *SCSpecialPages(void){
    return @[@"下载管理",@"安装包",@"历史文件",@"相似照片",@"浏览器缓存",@"系统数据",@"隐藏文件",@"更新残留",@"崩溃报告"];
}
static NSArray *Roots(NSString *page){
    if([page isEqual:@"系统数据"])return @[@"Library/Caches",@"Library/Logs",@"Library/Application Support",
        @"Library/Containers",@"Library/Group Containers",@"Library/Developer",@"Library/HTTPStorages",
        @"Library/WebKit",@"Library/Saved Application State",@"Library/Application Scripts",@"/Library/Caches",
        @"/Library/Logs",@"/Library/Updates",@"/private/var/vm"];
    if([page isEqual:@"浏览器缓存"])return @[@"Library/Caches/com.apple.Safari",@"Library/Caches/Google/Chrome",
        @"Library/Caches/Firefox",@"Library/Caches/Microsoft Edge",@"Library/Caches/BraveSoftware",
        @"Library/Caches/Chromium",@"Library/Caches/com.operasoftware.Opera",@"Library/Containers/com.apple.Safari/Data/Library/Caches"];
    if([page isEqual:@"崩溃报告"])return @[@"Library/Logs/DiagnosticReports",@"/Library/Logs/DiagnosticReports"];
    if([page isEqual:@"更新残留"])return @[@"Library/Caches",@"/Library/Updates"];
    if([page isEqual:@"相似照片"])return @[@"Pictures"];
    if([page isEqual:@"隐藏文件"])return @[@"Documents",@"Downloads",@"Desktop"];
    return @[@"Downloads"];
}
static BOOL Matches(NSString *page,NSDictionary *r){
    NSString *name=[r[@"name"] lowercaseString],*ext=name.pathExtension;
    if(!r[@"bytes"]||!name.length)return NO;
    if([page isEqual:@"安装包"])return [@[@"dmg",@"pkg",@"mpkg",@"iso",@"zip",@"7z",@"rar",@"xip"] containsObject:ext];
    if([page isEqual:@"历史文件"])return r[@"modified"]&&[r[@"modified"] timeIntervalSinceNow]<=-90*86400.0;
    if([page isEqual:@"隐藏文件"])return [name hasPrefix:@"."]||[r[@"path"] containsString:@"/."];
    if([page isEqual:@"相似照片"])return [@[@"jpeg",@"jpg",@"heic",@"png",@"tif",@"tiff",@"webp"] containsObject:ext];
    if([page isEqual:@"更新残留"]){
        NSString *p=[r[@"path"] lowercaseString];
        return [p hasPrefix:@"/library/updates/"]||[p containsString:@"sparkle"]||[p containsString:@"softwareupdate"]||[p containsString:@"/updater/"];
    }
    return YES;
}
// Compare local thumbnails. Similarity is a review hint, never deletion authority.
static NSNumber *Signature(NSDictionary *r,NSArray *policy){
    if(![r[@"compare"] boolValue]||!SCScanRowCanReveal(r,policy))return nil;
    NSURL *url=[NSURL fileURLWithPath:r[@"path"]];
    NSNumber *cloud=nil;
    if(![url getResourceValue:&cloud forKey:NSURLIsUbiquitousItemKey error:NULL]||cloud.boolValue)return nil;
    int fd=open(url.fileSystemRepresentation,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return nil;
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size<=0||st.st_size>64*1024*1024||
       !SCScanRowCanReveal(r,policy)){close(fd);return nil;}
    NSFileHandle *handle=[[NSFileHandle alloc]initWithFileDescriptor:fd closeOnDealloc:YES];
    NSData *data=[handle readDataOfLength:(NSUInteger)st.st_size];
    if(data.length!=(NSUInteger)st.st_size||!SCScanRowCanReveal(r,policy))return nil;
    CGImageSourceRef src=CGImageSourceCreateWithData((__bridge CFDataRef)data,NULL);if(!src)return nil;
    NSDictionary *options=@{(__bridge NSString *)kCGImageSourceCreateThumbnailFromImageAlways:@YES,
        (__bridge NSString *)kCGImageSourceThumbnailMaxPixelSize:@64,(__bridge NSString *)kCGImageSourceCreateThumbnailWithTransform:@YES};
    CGImageRef image=CGImageSourceCreateThumbnailAtIndex(src,0,(__bridge CFDictionaryRef)options);CFRelease(src);if(!image)return nil;
    uint8_t pixels[72]={0};CGColorSpaceRef gray=CGColorSpaceCreateDeviceGray();
    CGContextRef context=CGBitmapContextCreate(pixels,9,8,8,9,gray,kCGImageAlphaNone);
    CGColorSpaceRelease(gray);if(!context){CGImageRelease(image);return nil;}
    CGContextDrawImage(context,CGRectMake(0,0,9,8),image);CGContextRelease(context);CGImageRelease(image);
    uint64_t hash=0;
    for(int y=0;y<8;y++)for(int x=0;x<8;x++)hash=(hash<<1)|(pixels[9*y+x]>pixels[9*y+x+1]);
    return @(hash);
}
static NSArray *Similar(NSArray *rows,SCCancellationToken *token,NSArray *policy,SCIssueSink issue){
    NSMutableDictionary *buckets=[NSMutableDictionary dictionary];NSMutableArray *groups=[NSMutableArray array];
    NSUInteger skipped=0;
    for(NSDictionary *r in rows)@autoreleasepool{
        if(token.cancelled)return @[];
        NSNumber *key=Signature(r,policy);if(!key){skipped++;continue;}
        uint64_t hash=key.unsignedLongLongValue;NSMutableArray *group=nil;
        for(int i=0;i<8&&!group;i++){
            NSNumber *band=@((i<<8)|((hash>>(i*8))&255));
            for(NSArray *candidate in buckets[band]){
                if(__builtin_popcountll(hash^[candidate[0] unsignedLongLongValue])<=5){group=candidate[1];break;}
            }
        }
        if(!group){
            group=[NSMutableArray array];[groups addObject:group];
            for(int i=0;i<8;i++){
                NSNumber *band=@((i<<8)|((hash>>(i*8))&255));
                if(!buckets[band])buckets[band]=[NSMutableArray array];
                [buckets[band] addObject:@[key,group]];
            }
        }
        [group addObject:r];
    }
    if(skipped)issue([NSString stringWithFormat:SCBilingual(@"跳过 %lu 张云端、受限、超过 64 MiB 或无法解码的图片。",@"Skipped %lu cloud, restricted, oversized (>64 MiB) or undecodable images."),(unsigned long)skipped]);
    NSMutableArray *out=[NSMutableArray array];NSUInteger index=0;
    for(NSArray *group in groups)if(group.count>1){
        NSString *label=[NSString stringWithFormat:SCBilingual(@"相似组 %lu",@"Similar %lu"),(unsigned long)++index];
        for(NSDictionary *r in group){NSMutableDictionary *row=[r mutableCopy];row[@"category"]=label;row[@"preview"]=@NO;
            row[@"status"]=@"仅查看";row[@"detail"]=SCBilingual(@"按缩略图估算相似度。请在访达中对比原图。",@"Thumbnail similarity only. Compare originals in Finder.");
            row[@"originalObservation"]=r;[out addObject:[row copy]];}
    }
    return out;
}
NSArray *SCSpecialScan(NSString *page,NSURL *folder,SCCancellationToken *token,NSArray *policy,SCIssueSink issue){
    if(![SCSpecialPages() containsObject:page])return @[];
    NSString *home=SCCurrentHome();if(!home)return @[];
    NSMutableArray *out=[NSMutableArray array];
    for(NSString *relative in folder?@[folder.path]:Roots(page))@autoreleasepool{
        if(token.cancelled)return @[];
        NSString *path=relative.isAbsolutePath?relative:[home stringByAppendingPathComponent:relative];
        NSURL *url=[NSURL fileURLWithPath:path isDirectory:YES];
        if([page isEqual:@"系统数据"]){
            __block NSUInteger errors=0;
            NSArray *totals=SCAnalyzeDirectory(url,@"空间分析",token,policy,1,1,^(NSString *note){errors++;issue(note);});
            uint64_t bytes=0,allocated=0;
            for(NSDictionary *r in totals){bytes+=[r[@"bytes"] unsignedLongLongValue];allocated+=[r[@"allocated"] unsignedLongLongValue];}
            NSMutableDictionary *r=[@{@"name":relative.lastPathComponent,@"path":path,@"category":page,
                @"status":errors?SCBilingual(@"部分或未知",@"Partial or unknown"):@"统计",
                @"detail":SCBilingual(@"统计可读普通文件，不含其他专项管理的备份及共享块估算。",@"Observed regular files only. Excludes separately managed backups and shared block estimates.")} mutableCopy];
            if(totals.count||!errors){r[@"bytes"]=@(bytes);r[@"allocated"]=@(allocated);}
            [out addObject:r];continue;
        }
        NSArray *rows=SCAnalyzeDirectory(url,@"系统清理",token,policy,1,1,issue);
        for(NSDictionary *r in rows)if(Matches(page,r))[out addObject:r];
    }
    return [page isEqual:@"相似照片"]?Similar(out,token,policy,issue):out;
}
