#import <Foundation/Foundation.h>
#import <objc/runtime.h>

#define DYLD_INTERPOSE(_replacement, _replacee) \
   __attribute__((used)) static struct { const void* replacement; const void* replacee; } _interpose_##_replacee \
            __attribute__ ((section ("__DATA,__interpose"))) = { (const void*)(unsigned long)&_replacement, (const void*)(unsigned long)&_replacee };

static NSString *GetRedirectedPath(NSSearchPathDirectory directory) {
    NSArray<NSURL *> *docs = [[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask];
    NSString *docPath = docs.firstObject.path;
    if (!docPath) return nil;

    NSString *subpath = nil;
    if (directory == NSCachesDirectory) {
        subpath = @"Library/Caches";
    } else if (directory == NSApplicationSupportDirectory) {
        subpath = @"Library/Application Support";
    } else if (directory == NSLibraryDirectory) {
        subpath = @"Library";
    } else {
        return nil;
    }

    NSString *targetPath = [docPath stringByAppendingPathComponent:subpath];
    [[NSFileManager defaultManager] createDirectoryAtPath:targetPath
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    return targetPath;
}

NSArray<NSString *> *my_NSSearchPathForDirectoriesInDomains(NSSearchPathDirectory directory, NSSearchPathDomainMask domainMask, BOOL expandTilde) {
    if (domainMask & NSUserDomainMask) {
        NSString *redirected = GetRedirectedPath(directory);
        if (redirected) {
            return @[redirected];
        }
    }
    return NSSearchPathForDirectoriesInDomains(directory, domainMask, expandTilde);
}
DYLD_INTERPOSE(my_NSSearchPathForDirectoriesInDomains, NSSearchPathForDirectoriesInDomains)

NSString *my_NSHomeDirectory(void) {
    NSArray<NSURL *> *docs = [[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask];
    NSString *docPath = docs.firstObject.path;
    if (docPath) {
        [[NSFileManager defaultManager] createDirectoryAtPath:[docPath stringByAppendingPathComponent:@"Library/Caches"]
                                  withIntermediateDirectories:YES attributes:nil error:nil];
        [[NSFileManager defaultManager] createDirectoryAtPath:[docPath stringByAppendingPathComponent:@"Library/Application Support"]
                                  withIntermediateDirectories:YES attributes:nil error:nil];
        return docPath;
    }
    return NSHomeDirectory();
}
DYLD_INTERPOSE(my_NSHomeDirectory, NSHomeDirectory)

@implementation NSFileManager (PathRedirect)

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        GetRedirectedPath(NSCachesDirectory);
        GetRedirectedPath(NSApplicationSupportDirectory);

        Class cls = [NSFileManager class];
        Method orig1 = class_getInstanceMethod(cls, @selector(URLsForDirectory:inDomains:));
        Method swiz1 = class_getInstanceMethod(cls, @selector(swz_URLsForDirectory:inDomains:));
        if (orig1 && swiz1) method_exchangeImplementations(orig1, swiz1);

        Method orig2 = class_getInstanceMethod(cls, @selector(URLForDirectory:inDomain:appropriateForURL:create:error:));
        Method swiz2 = class_getInstanceMethod(cls, @selector(swz_URLForDirectory:inDomain:appropriateForURL:create:error:));
        if (orig2 && swiz2) method_exchangeImplementations(orig2, swiz2);
    });
}

- (NSArray<NSURL *> *)swz_URLsForDirectory:(NSSearchPathDirectory)directory inDomains:(NSSearchPathDomainMask)domainMask {
    if (domainMask & NSUserDomainMask) {
        NSString *redirected = GetRedirectedPath(directory);
        if (redirected) {
            return @[[NSURL fileURLWithPath:redirected isDirectory:YES]];
        }
    }
    return [self swz_URLsForDirectory:directory inDomains:domainMask];
}

- (NSURL *)swz_URLForDirectory:(NSSearchPathDirectory)directory
                        inDomain:(NSSearchPathDomainMask)domain
               appropriateForURL:(NSURL *)url
                          create:(BOOL)shouldCreate
                           error:(NSError * _Nullable *)error {
    if (domain & NSUserDomainMask) {
        NSString *redirected = GetRedirectedPath(directory);
        if (redirected) {
            return [NSURL fileURLWithPath:redirected isDirectory:YES];
        }
    }
    return [self swz_URLForDirectory:directory inDomain:domain appropriateForURL:url create:shouldCreate error:error];
}

@end
