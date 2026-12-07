#import <Foundation/Foundation.h>
#import <objc/runtime.h>

static NSURL *RedirectedURLForDirectory(NSSearchPathDirectory directory) {
    NSArray<NSURL *> *docs = [[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask];
    NSURL *docURL = docs.firstObject;
    if (!docURL) return nil;

    NSString *subpath = nil;
    if (directory == NSCachesDirectory) {
        subpath = @"Library/Caches";
    } else if (directory == NSApplicationSupportDirectory) {
        subpath = @"Library/Application Support";
    } else {
        return nil;
    }

    NSURL *targetURL = [docURL URLByAppendingPathComponent:subpath isDirectory:YES];
    [[NSFileManager defaultManager] createDirectoryAtURL:targetURL
                             withIntermediateDirectories:YES
                                              attributes:nil
                                                   error:nil];
    return targetURL;
}

@implementation NSFileManager (PathRedirect)

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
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
        NSURL *redirected = RedirectedURLForDirectory(directory);
        if (redirected) {
            return @[redirected];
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
        NSURL *redirected = RedirectedURLForDirectory(directory);
        if (redirected) {
            return redirected;
        }
    }
    return [self swz_URLForDirectory:directory inDomain:domain appropriateForURL:url create:shouldCreate error:error];
}

@end
