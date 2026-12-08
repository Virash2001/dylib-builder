#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <objc/message.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>

#ifndef LC_DYLD_CHAINED_FIXUPS
#define LC_DYLD_CHAINED_FIXUPS 0x80000034
#endif

struct pr_dyld_chained_fixups_header {
    uint32_t fixups_version;
    uint32_t starts_offset;
    uint32_t imports_offset;
    uint32_t symbols_offset;
    uint32_t imports_count;
    uint32_t imports_format;
    uint32_t symbols_format;
};

struct pr_dyld_chained_starts_in_image {
    uint32_t seg_count;
    uint32_t seg_info_offset[1];
};

struct pr_dyld_chained_starts_in_segment {
    uint32_t size;
    uint16_t page_size;
    uint16_t pointer_format;
    uint64_t segment_offset;
    uint32_t max_valid_pointer;
    uint16_t page_count;
    uint16_t page_start[1];
};

static NSString *cachedDocPath = nil;
static NSString *nsRealLib1 = nil;
static NSString *nsRealLib2 = nil;
static NSString *nsDocLib = nil;
static NSString *nsGotDataDir = nil;

static char *realLibPrefix1 = NULL;
static size_t realLibPrefix1Len = 0;
static char *realLibPrefix2 = NULL;
static size_t realLibPrefix2Len = 0;
static char *docLibPrefix = NULL;

static char *bundlePrefix1 = NULL;
static size_t bundlePrefix1Len = 0;
static char *bundlePrefix2 = NULL;
static size_t bundlePrefix2Len = 0;
static char *gotDataPrefix = NULL;
static size_t gotDataPrefixLen = 0;

static char *logFilePath = NULL;
static int loggedLookups = 0;
static BOOL odrTriggered = NO;

static NSBundle *(*orig_ODRBundle)(id, SEL) = NULL;

static void pr_log(const char *fmt, ...) {
    if (!logFilePath) return;
    FILE *f = fopen(logFilePath, "a");
    if (!f) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fprintf(f, "\n");
    fclose(f);
}

static BOOL is_protected_path(NSString *path) {
    if (!path) return NO;
    if ([path containsString:@"Application Support/Got"] || [path containsString:@"/Documents/Library"]) {
        return YES;
    }
    return NO;
}

static BOOL is_interesting_c_path(const char *path) {
    if (!path) return NO;
    if (strstr(path, "PathRedirect") || strstr(path, "LoadControl")) return NO;
    if (strncmp(path, "/System/", 8) == 0 || strncmp(path, "/usr/", 5) == 0 || strncmp(path, "/dev/", 5) == 0) return NO;
    if (odrTriggered) return YES;
    if (strstr(path, ".rpf") || strstr(path, ".bk2") || strstr(path, ".pk") || strstr(path, "Got")) {
        return YES;
    }
    return NO;
}

static BOOL HasModdedDataDir(void) {
    if (!nsGotDataDir) return NO;
    BOOL isDir = NO;
    if ([[NSFileManager defaultManager] fileExistsAtPath:nsGotDataDir isDirectory:&isDir] && isDir) {
        NSArray *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:nsGotDataDir error:nil];
        return items.count > 0;
    }
    return NO;
}

static NSString *ResolveGotDataFile(NSString *name, NSString *ext, NSString *subpath) {
    if (!nsGotDataDir || !name) return nil;
    NSString *fileName = (ext && ext.length > 0) ? [name stringByAppendingPathExtension:ext] : name;
    NSFileManager *fm = [NSFileManager defaultManager];

    if (subpath && subpath.length > 0) {
        NSString *p1 = [[nsGotDataDir stringByAppendingPathComponent:subpath] stringByAppendingPathComponent:fileName];
        if ([fm fileExistsAtPath:p1]) return p1;

        if ([subpath isEqualToString:@"data"] || [subpath isEqualToString:@"game"]) {
            NSString *p2 = [nsGotDataDir stringByAppendingPathComponent:fileName];
            if ([fm fileExistsAtPath:p2]) return p2;
        } else if ([subpath hasPrefix:@"data/"] || [subpath hasPrefix:@"game/"]) {
            NSString *trimmed = [subpath substringFromIndex:5];
            NSString *p3 = [[nsGotDataDir stringByAppendingPathComponent:trimmed] stringByAppendingPathComponent:fileName];
            if ([fm fileExistsAtPath:p3]) return p3;
        }
    }

    if ([fileName hasPrefix:@"data/"] || [fileName hasPrefix:@"game/"]) {
        NSString *trimmedName = [fileName substringFromIndex:5];
        NSString *pTrim = [nsGotDataDir stringByAppendingPathComponent:trimmedName];
        if ([fm fileExistsAtPath:pTrim]) return pTrim;
    }

    NSString *p4 = [nsGotDataDir stringByAppendingPathComponent:fileName];
    if ([fm fileExistsAtPath:p4]) return p4;

    NSString *p5 = [[nsGotDataDir stringByAppendingPathComponent:@"data"] stringByAppendingPathComponent:fileName];
    if ([fm fileExistsAtPath:p5]) return p5;

    return nil;
}

static NSString *RewriteObjCPath(NSString *path) {
    if (!path || !nsDocLib) return path;
    NSString *matched = nil;
    if (nsRealLib1 && [path hasPrefix:nsRealLib1]) {
        matched = nsRealLib1;
    } else if (nsRealLib2 && [path hasPrefix:nsRealLib2]) {
        matched = nsRealLib2;
    }
    if (matched) {
        NSString *rest = [path substringFromIndex:matched.length];
        if (rest.length == 0 || [rest hasPrefix:@"/"]) {
            return [nsDocLib stringByAppendingString:rest];
        }
    }
    return path;
}

static const char *redirect_c_path(const char *path, char *buf, size_t bufsize) {
    if (!path) return path;

    if (docLibPrefix) {
        const char *matched_rest = NULL;
        if (realLibPrefix1 && strncmp(path, realLibPrefix1, realLibPrefix1Len) == 0) {
            char next = path[realLibPrefix1Len];
            if (next == '\0' || next == '/') matched_rest = path + realLibPrefix1Len;
        } else if (realLibPrefix2 && strncmp(path, realLibPrefix2, realLibPrefix2Len) == 0) {
            char next = path[realLibPrefix2Len];
            if (next == '\0' || next == '/') matched_rest = path + realLibPrefix2Len;
        }
        if (matched_rest) {
            snprintf(buf, bufsize, "%s%s", docLibPrefix, matched_rest);
            return buf;
        }
    }

    if (gotDataPrefix) {
        if (strncmp(path, gotDataPrefix, gotDataPrefixLen) == 0 &&
            (strncmp(path + gotDataPrefixLen, "/data/", 6) == 0 || strncmp(path + gotDataPrefixLen, "/game/", 6) == 0)) {
            if (access(path, F_OK) != 0) {
                const char *tail = path + gotDataPrefixLen + 6;
                snprintf(buf, bufsize, "%s/%s", gotDataPrefix, tail);
                if (access(buf, F_OK) == 0) {
                    if (loggedLookups < 400) {
                        loggedLookups++;
                        pr_log("[GotSubMap] %s -> %s", path, buf);
                    }
                    return buf;
                }
            }
        }

        const char *brest = NULL;
        if (bundlePrefix1 && strncmp(path, bundlePrefix1, bundlePrefix1Len) == 0 && path[bundlePrefix1Len] == '/') {
            brest = path + bundlePrefix1Len + 1;
        } else if (bundlePrefix2 && strncmp(path, bundlePrefix2, bundlePrefix2Len) == 0 && path[bundlePrefix2Len] == '/') {
            brest = path + bundlePrefix2Len + 1;
        }

        if (brest && brest[0] != '\0') {
            const char *rel = brest;
            if (strncmp(brest, "data/", 5) == 0 || strncmp(brest, "game/", 5) == 0) {
                rel = brest + 5;
            }
            if (rel[0] != '\0') {
                snprintf(buf, bufsize, "%s/%s", gotDataPrefix, rel);
                if (access(buf, F_OK) == 0) {
                    if (loggedLookups < 400) {
                        loggedLookups++;
                        pr_log("[GotMap] %s -> %s", path, buf);
                    }
                    return buf;
                }
            }
        }
    }

    return path;
}

static NSString *GetRedirectedPath(NSSearchPathDirectory directory) {
    if (!cachedDocPath) return nil;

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

    NSString *targetPath = [cachedDocPath stringByAppendingPathComponent:subpath];
    [[NSFileManager defaultManager] createDirectoryAtPath:targetPath
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];
    return targetPath;
}

static NSArray<NSString *> *my_NSSearchPathForDirectoriesInDomains(NSSearchPathDirectory directory, NSSearchPathDomainMask domainMask, BOOL expandTilde) {
    if (domainMask & NSUserDomainMask) {
        NSString *redirected = GetRedirectedPath(directory);
        if (redirected) {
            return @[redirected];
        }
    }
    return NSSearchPathForDirectoriesInDomains(directory, domainMask, expandTilde);
}

static NSString *my_NSHomeDirectory(void) {
    if (cachedDocPath) {
        GetRedirectedPath(NSCachesDirectory);
        GetRedirectedPath(NSApplicationSupportDirectory);
        return cachedDocPath;
    }
    return NSHomeDirectory();
}

static FILE *my_fopen(const char *path, const char *mode) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    FILE *res = fopen(rpath, mode);
    if (loggedLookups < 400 && is_interesting_c_path(rpath)) {
        loggedLookups++;
        pr_log("[C fopen] %s -> %p", rpath, (void *)res);
    }
    return res;
}

static int my_open(const char *path, int oflag, ...) {
    mode_t mode = 0;
    if (oflag & O_CREAT) {
        va_list ap;
        va_start(ap, oflag);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    int fd = (oflag & O_CREAT) ? open(rpath, oflag, mode) : open(rpath, oflag);
    if (loggedLookups < 400 && is_interesting_c_path(rpath)) {
        loggedLookups++;
        pr_log("[C open] %s -> fd=%d", rpath, fd);
    }
    return fd;
}

static int my_stat(const char *path, struct stat *st) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    int rc = stat(rpath, st);
    if (loggedLookups < 400 && is_interesting_c_path(rpath)) {
        loggedLookups++;
        pr_log("[C stat] %s -> rc=%d", rpath, rc);
    }
    return rc;
}

static int my_lstat(const char *path, struct stat *st) {
    char buf[PATH_MAX];
    return lstat(redirect_c_path(path, buf, sizeof(buf)), st);
}

static int my_access(const char *path, int amode) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    int rc = access(rpath, amode);
    if (loggedLookups < 400 && is_interesting_c_path(rpath)) {
        loggedLookups++;
        pr_log("[C access] %s -> rc=%d", rpath, rc);
    }
    return rc;
}

static DIR *my_opendir(const char *path) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    DIR *d = opendir(rpath);
    if (loggedLookups < 400 && is_interesting_c_path(rpath)) {
        loggedLookups++;
        pr_log("[C opendir] %s -> %p", rpath, (void *)d);
    }
    return d;
}

static void *lookup_replacement(const char *sym_name) {
    if (!sym_name) return NULL;
    if (strcmp(sym_name, "_NSSearchPathForDirectoriesInDomains") == 0) return (void *)my_NSSearchPathForDirectoriesInDomains;
    if (strcmp(sym_name, "_NSHomeDirectory") == 0) return (void *)my_NSHomeDirectory;
    if (strcmp(sym_name, "_fopen") == 0) return (void *)my_fopen;
    if (strcmp(sym_name, "_open") == 0) return (void *)my_open;
    if (strcmp(sym_name, "_stat") == 0) return (void *)my_stat;
    if (strcmp(sym_name, "_lstat") == 0) return (void *)my_lstat;
    if (strcmp(sym_name, "_access") == 0) return (void *)my_access;
    if (strcmp(sym_name, "_opendir") == 0) return (void *)my_opendir;
    return NULL;
}

static BOOL write_got_slot(void **slot, void *new_val) {
    uintptr_t addr = (uintptr_t)slot;
    uintptr_t page = addr & ~(uintptr_t)(vm_page_size - 1);
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), (vm_address_t)page, vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    }
    if (kr == KERN_SUCCESS) {
        *slot = new_val;
        return YES;
    }
    return NO;
}

static void my_conditionallyBeginAccessing(id self, SEL _cmd, void (^completionHandler)(BOOL resourcesAvailable)) {
    if (!odrTriggered) {
        odrTriggered = YES;
        loggedLookups = 0;
    }
    NSSet *tags = ((NSSet *(*)(id, SEL))objc_msgSend)(self, sel_registerName("tags"));
    pr_log("[ODR] conditionallyBeginAccessingResources tags=%s -> async YES", tags ? tags.description.UTF8String : "(nil)");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if (completionHandler) {
            completionHandler(YES);
        }
    });
}

static void my_beginAccessing(id self, SEL _cmd, void (^completionHandler)(NSError * _Nullable error)) {
    if (!odrTriggered) {
        odrTriggered = YES;
        loggedLookups = 0;
    }
    NSSet *tags = ((NSSet *(*)(id, SEL))objc_msgSend)(self, sel_registerName("tags"));
    pr_log("[ODR] beginAccessingResources tags=%s -> async nil", tags ? tags.description.UTF8String : "(nil)");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        if (completionHandler) {
            completionHandler(nil);
        }
    });
}

static void my_endAccessing(id self, SEL _cmd) {
    pr_log("[ODR] endAccessingResources");
}

static NSBundle *my_ODRBundle(id self, SEL _cmd) {
    if (!odrTriggered) {
        odrTriggered = YES;
        loggedLookups = 0;
    }
    if (nsGotDataDir && HasModdedDataDir()) {
        NSBundle *gotBdl = [NSBundle bundleWithPath:nsGotDataDir];
        if (gotBdl) {
            pr_log("[ODR] bundle -> %s", gotBdl.bundlePath.UTF8String);
            return gotBdl;
        }
    }
    NSBundle *b = orig_ODRBundle ? orig_ODRBundle(self, _cmd) : nil;
    return b ? b : [NSBundle mainBundle];
}

static NSProgress *my_ODRProgress(id self, SEL _cmd) {
    NSProgress *p = [NSProgress progressWithTotalUnitCount:100];
    p.completedUnitCount = 100;
    return p;
}

static void hook_odr_requests(void) {
    Class odrCls = objc_getClass("NSBundleResourceRequest");
    if (!odrCls) return;

    Method mCond = class_getInstanceMethod(odrCls, sel_registerName("conditionallyBeginAccessingResourcesWithCompletionHandler:"));
    if (mCond) method_setImplementation(mCond, (IMP)my_conditionallyBeginAccessing);

    Method mBegin = class_getInstanceMethod(odrCls, sel_registerName("beginAccessingResourcesWithCompletionHandler:"));
    if (mBegin) method_setImplementation(mBegin, (IMP)my_beginAccessing);

    Method mEnd = class_getInstanceMethod(odrCls, sel_registerName("endAccessingResources"));
    if (mEnd) method_setImplementation(mEnd, (IMP)my_endAccessing);

    Method mBundle = class_getInstanceMethod(odrCls, sel_registerName("bundle"));
    if (mBundle && !orig_ODRBundle) {
        orig_ODRBundle = (NSBundle *(*)(id, SEL))method_getImplementation(mBundle);
        method_setImplementation(mBundle, (IMP)my_ODRBundle);
    }

    Method mProg = class_getInstanceMethod(odrCls, sel_registerName("progress"));
    if (mProg) method_setImplementation(mProg, (IMP)my_ODRProgress);

    pr_log("[ODR] Hooked NSBundleResourceRequest (dataPresent=%d)", HasModdedDataDir());
}

static void rebind_chained_fixups(const struct mach_header *header, const char *path) {
    FILE *f = fopen(path, "rb");
    if (!f) return;

    uint32_t magic = 0;
    if (fread(&magic, 4, 1, f) != 1) { fclose(f); return; }

    uint64_t slice_offset = 0;
    if (magic == 0xbebafeca) {
        uint32_t nfat = 0;
        fread(&nfat, 4, 1, f);
        nfat = __builtin_bswap32(nfat);
        for (uint32_t i = 0; i < nfat; i++) {
            uint32_t arch[5];
            if (fread(arch, 4, 5, f) != 5) break;
            if (__builtin_bswap32(arch[0]) == 0x0100000c) {
                slice_offset = __builtin_bswap32(arch[2]);
                break;
            }
        }
    }

    fseek(f, (long)slice_offset, SEEK_SET);
    struct mach_header_64 mh;
    if (fread(&mh, sizeof(mh), 1, f) != 1 || mh.magic != MH_MAGIC_64) {
        fclose(f);
        return;
    }

    struct segment_command_64 segs[32];
    uint32_t seg_count = 0;
    uint32_t fixups_off = 0, fixups_size = 0;

    long lc_pos = (long)(slice_offset + sizeof(struct mach_header_64));
    for (uint32_t i = 0; i < mh.ncmds; i++) {
        fseek(f, lc_pos, SEEK_SET);
        struct load_command lc;
        if (fread(&lc, sizeof(lc), 1, f) != 1) break;

        if (lc.cmd == LC_SEGMENT_64 && seg_count < 32) {
            fseek(f, lc_pos, SEEK_SET);
            fread(&segs[seg_count], sizeof(struct segment_command_64), 1, f);
            seg_count++;
        } else if (lc.cmd == LC_DYLD_CHAINED_FIXUPS) {
            struct linkedit_data_command ldc;
            fseek(f, lc_pos, SEEK_SET);
            fread(&ldc, sizeof(ldc), 1, f);
            fixups_off = ldc.dataoff;
            fixups_size = ldc.datasize;
        }
        lc_pos += lc.cmdsize;
    }

    if (!fixups_off || !fixups_size) {
        fclose(f);
        return;
    }

    uint8_t *buf = (uint8_t *)malloc(fixups_size);
    if (!buf) { fclose(f); return; }

    fseek(f, (long)(slice_offset + fixups_off), SEEK_SET);
    if (fread(buf, 1, fixups_size, f) != fixups_size) {
        free(buf);
        fclose(f);
        return;
    }

    struct pr_dyld_chained_fixups_header *fh = (struct pr_dyld_chained_fixups_header *)buf;
    struct pr_dyld_chained_starts_in_image *starts = (struct pr_dyld_chained_starts_in_image *)(buf + fh->starts_offset);
    uint8_t *imports = buf + fh->imports_offset;
    const char *symbols = (const char *)(buf + fh->symbols_offset);

    uint32_t max_segs = starts->seg_count < seg_count ? starts->seg_count : seg_count;
    for (uint32_t s = 0; s < max_segs; s++) {
        if (starts->seg_info_offset[s] == 0) continue;
        struct pr_dyld_chained_starts_in_segment *seg_info =
            (struct pr_dyld_chained_starts_in_segment *)((uint8_t *)starts + starts->seg_info_offset[s]);

        for (uint16_t p = 0; p < seg_info->page_count; p++) {
            uint16_t start = seg_info->page_start[p];
            if (start == 0xFFFF) continue;

            uint64_t file_pos = slice_offset + segs[s].fileoff + (uint64_t)p * seg_info->page_size + start;
            uint64_t vm_off = seg_info->segment_offset + (uint64_t)p * seg_info->page_size + start;

            while (1) {
                uint64_t raw = 0;
                fseek(f, (long)file_pos, SEEK_SET);
                if (fread(&raw, 8, 1, f) != 1) break;

                uint64_t bind = 0, next = 0, stride = 4;
                uint32_t ordinal = 0;
                uint16_t fmt = seg_info->pointer_format;

                if (fmt == 1 || fmt == 7 || fmt == 12) {
                    bind = (raw >> 62) & 1;
                    next = (raw >> 51) & 0x7FF;
                    stride = 8;
                    ordinal = (fmt == 12) ? (uint32_t)(raw & 0xFFFFFF) : (uint32_t)(raw & 0xFFFF);
                } else {
                    bind = (raw >> 63) & 1;
                    next = (raw >> 51) & 0xFFF;
                    stride = 4;
                    ordinal = (uint32_t)(raw & 0xFFFFFF);
                }

                if (bind && ordinal < fh->imports_count) {
                    uint32_t name_off = 0;
                    if (fh->imports_format == 1) {
                        uint32_t imp = ((uint32_t *)imports)[ordinal];
                        name_off = imp >> 9;
                    } else if (fh->imports_format == 2) {
                        uint32_t imp = ((uint32_t *)imports)[ordinal * 2];
                        name_off = imp >> 9;
                    } else if (fh->imports_format == 3) {
                        uint64_t imp = ((uint64_t *)imports)[ordinal * 2];
                        name_off = (uint32_t)(imp >> 32);
                    }

                    const char *sym_name = symbols + name_off;
                    void *repl = lookup_replacement(sym_name);
                    if (repl) {
                        void **slot = (void **)((uintptr_t)header + vm_off);
                        write_got_slot(slot, repl);
                    }
                }

                if (next == 0) break;
                file_pos += next * stride;
                vm_off += next * stride;
            }
        }
    }

    free(buf);
    fclose(f);
}

static void on_image_added(const struct mach_header *header, intptr_t slide) {
    if (!header || header->magic != MH_MAGIC_64) return;
    Dl_info info;
    if (!dladdr(header, &info) || !info.dli_fname) return;
    if (strstr(info.dli_fname, ".app/") == NULL) return;
    if (strstr(info.dli_fname, "PathRedirect") != NULL) return;

    rebind_chained_fixups(header, info.dli_fname);
}

static void swz_method(Class cls, SEL origSel, SEL swizSel) {
    Method orig = class_getInstanceMethod(cls, origSel);
    Method swiz = class_getInstanceMethod(cls, swizSel);
    if (orig && swiz) {
        method_exchangeImplementations(orig, swiz);
    }
}

static void swz_class_method(Class cls, SEL origSel, SEL swizSel) {
    Class meta = object_getClass((id)cls);
    Method orig = class_getClassMethod(cls, origSel);
    Method swiz = class_getClassMethod(cls, swizSel);
    if (meta && orig && swiz) {
        method_exchangeImplementations(orig, swiz);
    }
}

@implementation NSBundle (PathRedirectBundle)
- (NSString *)swz_pathForResource:(NSString *)name ofType:(NSString *)ext {
    NSString *res = [self swz_pathForResource:name ofType:ext];
    if (!res) {
        res = ResolveGotDataFile(name, ext, nil);
    }
    if ((odrTriggered || loggedLookups < 60) && loggedLookups < 400 && name) {
        loggedLookups++;
        pr_log("[Bundle path] %s.%s -> %s", name.UTF8String, ext ? ext.UTF8String : "", res ? res.UTF8String : "(nil)");
    }
    return res;
}

- (NSString *)swz_pathForResource:(NSString *)name ofType:(NSString *)ext inDirectory:(NSString *)subpath {
    NSString *res = [self swz_pathForResource:name ofType:ext inDirectory:subpath];
    if (!res) {
        res = ResolveGotDataFile(name, ext, subpath);
    }
    if ((odrTriggered || loggedLookups < 60) && loggedLookups < 400 && name) {
        loggedLookups++;
        pr_log("[Bundle pathDir] %s/%s.%s -> %s", subpath ? subpath.UTF8String : "", name.UTF8String, ext ? ext.UTF8String : "", res ? res.UTF8String : "(nil)");
    }
    return res;
}

- (NSURL *)swz_URLForResource:(NSString *)name withExtension:(NSString *)ext {
    NSURL *res = [self swz_URLForResource:name withExtension:ext];
    if (!res) {
        NSString *p = ResolveGotDataFile(name, ext, nil);
        if (p) res = [NSURL fileURLWithPath:p];
    }
    if ((odrTriggered || loggedLookups < 60) && loggedLookups < 400 && name) {
        loggedLookups++;
        pr_log("[Bundle URL] %s.%s -> %s", name.UTF8String, ext ? ext.UTF8String : "", res ? res.path.UTF8String : "(nil)");
    }
    return res;
}

- (NSURL *)swz_URLForResource:(NSString *)name withExtension:(NSString *)ext subdirectory:(NSString *)subpath {
    NSURL *res = [self swz_URLForResource:name withExtension:ext subdirectory:subpath];
    if (!res) {
        NSString *p = ResolveGotDataFile(name, ext, subpath);
        if (p) res = [NSURL fileURLWithPath:p];
    }
    if ((odrTriggered || loggedLookups < 60) && loggedLookups < 400 && name) {
        loggedLookups++;
        pr_log("[Bundle URLDir] %s/%s.%s -> %s", subpath ? subpath.UTF8String : "", name.UTF8String, ext ? ext.UTF8String : "", res ? res.path.UTF8String : "(nil)");
    }
    return res;
}

- (NSArray<NSString *> *)swz_pathsForResourcesOfType:(NSString *)ext inDirectory:(NSString *)subpath {
    NSArray<NSString *> *res = [self swz_pathsForResourcesOfType:ext inDirectory:subpath];
    if ((!res || res.count == 0) && nsGotDataDir && [self.bundlePath isEqualToString:nsGotDataDir]) {
        if ([subpath isEqualToString:@"data"] || [subpath isEqualToString:@"game"]) {
            res = [self swz_pathsForResourcesOfType:ext inDirectory:nil];
        } else if ([subpath hasPrefix:@"data/"] || [subpath hasPrefix:@"game/"]) {
            res = [self swz_pathsForResourcesOfType:ext inDirectory:[subpath substringFromIndex:5]];
        }
    }
    if (odrTriggered && loggedLookups < 400) {
        loggedLookups++;
        pr_log("[Bundle pathsList] ext=%s dir=%s -> count=%lu", ext ? ext.UTF8String : "*", subpath ? subpath.UTF8String : "", (unsigned long)res.count);
    }
    return res;
}

- (NSArray<NSURL *> *)swz_URLsForResourcesWithExtension:(NSString *)ext subdirectory:(NSString *)subpath {
    NSArray<NSURL *> *res = [self swz_URLsForResourcesWithExtension:ext subdirectory:subpath];
    if ((!res || res.count == 0) && nsGotDataDir && [self.bundlePath isEqualToString:nsGotDataDir]) {
        if ([subpath isEqualToString:@"data"] || [subpath isEqualToString:@"game"]) {
            res = [self swz_URLsForResourcesWithExtension:ext subdirectory:nil];
        } else if ([subpath hasPrefix:@"data/"] || [subpath hasPrefix:@"game/"]) {
            res = [self swz_URLsForResourcesWithExtension:ext subdirectory:[subpath substringFromIndex:5]];
        }
    }
    if (odrTriggered && loggedLookups < 400) {
        loggedLookups++;
        pr_log("[Bundle URLsList] ext=%s dir=%s -> count=%lu", ext ? ext.UTF8String : "*", subpath ? subpath.UTF8String : "", (unsigned long)res.count);
    }
    return res;
}

+ (NSString *)swz_cls_pathForResource:(NSString *)name ofType:(NSString *)ext inDirectory:(NSString *)bundlePath {
    NSString *res = [self swz_cls_pathForResource:name ofType:ext inDirectory:bundlePath];
    if (!res) {
        res = ResolveGotDataFile(name, ext, nil);
    }
    if (odrTriggered && loggedLookups < 400 && name) {
        loggedLookups++;
        pr_log("[Bundle+ path] %s.%s -> %s", name.UTF8String, ext ? ext.UTF8String : "", res ? res.UTF8String : "(nil)");
    }
    return res;
}

+ (NSURL *)swz_cls_URLForResource:(NSString *)name withExtension:(NSString *)ext subdirectory:(NSString *)subpath inBundleWithURL:(NSURL *)bundleURL {
    NSURL *res = [self swz_cls_URLForResource:name withExtension:ext subdirectory:subpath inBundleWithURL:bundleURL];
    if (!res) {
        NSString *p = ResolveGotDataFile(name, ext, subpath);
        if (p) res = [NSURL fileURLWithPath:p];
    }
    if (odrTriggered && loggedLookups < 400 && name) {
        loggedLookups++;
        pr_log("[Bundle+ URL] %s/%s.%s -> %s", subpath ? subpath.UTF8String : "", name.UTF8String, ext ? ext.UTF8String : "", res ? res.path.UTF8String : "(nil)");
    }
    return res;
}
@end

@implementation NSString (PathRedirectTilde)
- (NSString *)swz_stringByExpandingTildeInPath {
    return RewriteObjCPath([self swz_stringByExpandingTildeInPath]);
}
@end

@implementation NSURL (PathRedirectURL)
- (instancetype)swz_initFileURLWithPath:(NSString *)path {
    return [self swz_initFileURLWithPath:RewriteObjCPath(path)];
}
- (instancetype)swz_initFileURLWithPath:(NSString *)path isDirectory:(BOOL)isDir {
    return [self swz_initFileURLWithPath:RewriteObjCPath(path) isDirectory:isDir];
}
@end

@implementation NSData (PathRedirectData)
- (instancetype)swz_initWithContentsOfFile:(NSString *)path {
    return [self swz_initWithContentsOfFile:RewriteObjCPath(path)];
}
- (instancetype)swz_initWithContentsOfFile:(NSString *)path options:(NSDataReadingOptions)readOptionsMask error:(NSError * _Nullable *)errorPtr {
    return [self swz_initWithContentsOfFile:RewriteObjCPath(path) options:readOptionsMask error:errorPtr];
}
@end

@implementation NSFileHandle (PathRedirectHandle)
+ (instancetype)swz_fileHandleForReadingAtPath:(NSString *)path {
    return [self swz_fileHandleForReadingAtPath:RewriteObjCPath(path)];
}
+ (instancetype)swz_fileHandleForWritingAtPath:(NSString *)path {
    return [self swz_fileHandleForWritingAtPath:RewriteObjCPath(path)];
}
+ (instancetype)swz_fileHandleForUpdatingAtPath:(NSString *)path {
    return [self swz_fileHandleForUpdatingAtPath:RewriteObjCPath(path)];
}
@end

@implementation NSFileManager (PathRedirect)

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSArray<NSURL *> *docs = [[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask];
        cachedDocPath = [docs.firstObject.path copy];

        if (cachedDocPath) {
            NSString *sandboxRoot = [cachedDocPath stringByDeletingLastPathComponent];
            NSString *realLib = [sandboxRoot stringByAppendingPathComponent:@"Library"];
            NSString *docLib = [cachedDocPath stringByAppendingPathComponent:@"Library"];
            NSString *gotData = [docLib stringByAppendingPathComponent:@"Application Support/Got/data"];
            NSString *logPath = [cachedDocPath stringByAppendingPathComponent:@"PathRedirect.log"];

            nsRealLib1 = [realLib copy];
            nsDocLib = [docLib copy];
            nsGotDataDir = [gotData copy];

            realLibPrefix1 = strdup(realLib.UTF8String);
            realLibPrefix1Len = strlen(realLibPrefix1);

            if ([realLib hasPrefix:@"/var/"]) {
                NSString *privLib = [@"/private" stringByAppendingString:realLib];
                nsRealLib2 = [privLib copy];
                realLibPrefix2 = strdup(privLib.UTF8String);
                realLibPrefix2Len = strlen(realLibPrefix2);
            } else if ([realLib hasPrefix:@"/private/var/"]) {
                NSString *varLib = [realLib substringFromIndex:8];
                nsRealLib2 = [varLib copy];
                realLibPrefix2 = strdup(varLib.UTF8String);
                realLibPrefix2Len = strlen(realLibPrefix2);
            }

            docLibPrefix = strdup(docLib.UTF8String);
            gotDataPrefix = strdup(gotData.UTF8String);
            gotDataPrefixLen = strlen(gotDataPrefix);
            logFilePath = strdup(logPath.UTF8String);

            NSString *bPath = [[NSBundle mainBundle] bundlePath];
            if (bPath) {
                bundlePrefix1 = strdup(bPath.UTF8String);
                bundlePrefix1Len = strlen(bundlePrefix1);
                if ([bPath hasPrefix:@"/private/var/"]) {
                    NSString *bVar = [bPath substringFromIndex:8];
                    bundlePrefix2 = strdup(bVar.UTF8String);
                    bundlePrefix2Len = strlen(bundlePrefix2);
                } else if ([bPath hasPrefix:@"/var/"]) {
                    NSString *bPriv = [@"/private" stringByAppendingString:bPath];
                    bundlePrefix2 = strdup(bPriv.UTF8String);
                    bundlePrefix2Len = strlen(bundlePrefix2);
                }
            }

            FILE *f = fopen(logFilePath, "w");
            if (f) {
                fprintf(f, "=== PathRedirect v12 Init ===\nGotData: %s\nBundle: %s\n",
                        gotDataPrefix, bundlePrefix1 ? bundlePrefix1 : "(nil)");
                fclose(f);
            }

            NSFileManager *fm = [NSFileManager defaultManager];
            NSArray *items = [fm contentsOfDirectoryAtPath:gotData error:nil];
            pr_log("[GotData contents] count=%lu: %s", (unsigned long)items.count, items ? items.description.UTF8String : "(nil)");
            for (NSString *sub in @[@"base", @"redemption", @"cero"]) {
                NSArray *subItems = [fm contentsOfDirectoryAtPath:[gotData stringByAppendingPathComponent:sub] error:nil];
                if (subItems) {
                    pr_log("[GotData/%s] count=%lu: %s", sub.UTF8String, (unsigned long)subItems.count, subItems.description.UTF8String);
                }
            }

            GetRedirectedPath(NSCachesDirectory);
            GetRedirectedPath(NSApplicationSupportDirectory);
        }

        hook_odr_requests();

        Class bdlCls = [NSBundle class];
        swz_method(bdlCls, @selector(pathForResource:ofType:), @selector(swz_pathForResource:ofType:));
        swz_method(bdlCls, @selector(pathForResource:ofType:inDirectory:), @selector(swz_pathForResource:ofType:inDirectory:));
        swz_method(bdlCls, @selector(URLForResource:withExtension:), @selector(swz_URLForResource:withExtension:));
        swz_method(bdlCls, @selector(URLForResource:withExtension:subdirectory:), @selector(swz_URLForResource:withExtension:subdirectory:));
        swz_method(bdlCls, @selector(pathsForResourcesOfType:inDirectory:), @selector(swz_pathsForResourcesOfType:inDirectory:));
        swz_method(bdlCls, @selector(URLsForResourcesWithExtension:subdirectory:), @selector(swz_URLsForResourcesWithExtension:subdirectory:));
        swz_class_method(bdlCls, @selector(pathForResource:ofType:inDirectory:), @selector(swz_cls_pathForResource:ofType:inDirectory:));
        swz_class_method(bdlCls, @selector(URLForResource:withExtension:subdirectory:inBundleWithURL:), @selector(swz_cls_URLForResource:withExtension:subdirectory:inBundleWithURL:));

        Class fmCls = [NSFileManager class];
        swz_method(fmCls, @selector(URLsForDirectory:inDomains:), @selector(swz_URLsForDirectory:inDomains:));
        swz_method(fmCls, @selector(URLForDirectory:inDomain:appropriateForURL:create:error:), @selector(swz_URLForDirectory:inDomain:appropriateForURL:create:error:));
        swz_method(fmCls, @selector(fileExistsAtPath:), @selector(swz_fileExistsAtPath:));
        swz_method(fmCls, @selector(fileExistsAtPath:isDirectory:), @selector(swz_fileExistsAtPath:isDirectory:));
        swz_method(fmCls, @selector(isReadableFileAtPath:), @selector(swz_isReadableFileAtPath:));
        swz_method(fmCls, @selector(contentsOfDirectoryAtPath:error:), @selector(swz_contentsOfDirectoryAtPath:error:));
        swz_method(fmCls, @selector(subpathsOfDirectoryAtPath:error:), @selector(swz_subpathsOfDirectoryAtPath:error:));
        swz_method(fmCls, @selector(subpathsAtPath:), @selector(swz_subpathsAtPath:));
        swz_method(fmCls, @selector(attributesOfItemAtPath:error:), @selector(swz_attributesOfItemAtPath:error:));
        swz_method(fmCls, @selector(createDirectoryAtPath:withIntermediateDirectories:attributes:error:), @selector(swz_createDirectoryAtPath:withIntermediateDirectories:attributes:error:));
        swz_method(fmCls, @selector(removeItemAtPath:error:), @selector(swz_removeItemAtPath:error:));
        swz_method(fmCls, @selector(removeItemAtURL:error:), @selector(swz_removeItemAtURL:error:));
        swz_method(fmCls, @selector(copyItemAtPath:toPath:error:), @selector(swz_copyItemAtPath:toPath:error:));
        swz_method(fmCls, @selector(moveItemAtPath:toPath:error:), @selector(swz_moveItemAtPath:toPath:error:));
        swz_method(fmCls, @selector(contentsAtPath:), @selector(swz_contentsAtPath:));
        swz_method(fmCls, @selector(enumeratorAtPath:), @selector(swz_enumeratorAtPath:));

        swz_method([NSString class], @selector(stringByExpandingTildeInPath), @selector(swz_stringByExpandingTildeInPath));
        swz_method([NSURL class], @selector(initFileURLWithPath:), @selector(swz_initFileURLWithPath:));
        swz_method([NSURL class], @selector(initFileURLWithPath:isDirectory:), @selector(swz_initFileURLWithPath:isDirectory:));
        swz_method([NSData class], @selector(initWithContentsOfFile:), @selector(swz_initWithContentsOfFile:));
        swz_method([NSData class], @selector(initWithContentsOfFile:options:error:), @selector(swz_initWithContentsOfFile:options:error:));

        swz_class_method([NSFileHandle class], @selector(fileHandleForReadingAtPath:), @selector(swz_fileHandleForReadingAtPath:));
        swz_class_method([NSFileHandle class], @selector(fileHandleForWritingAtPath:), @selector(swz_fileHandleForWritingAtPath:));
        swz_class_method([NSFileHandle class], @selector(fileHandleForUpdatingAtPath:), @selector(swz_fileHandleForUpdatingAtPath:));

        _dyld_register_func_for_add_image(on_image_added);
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

- (BOOL)swz_fileExistsAtPath:(NSString *)path {
    NSString *rp = RewriteObjCPath(path);
    BOOL res = [self swz_fileExistsAtPath:rp];
    if (odrTriggered && loggedLookups < 400 && rp) {
        loggedLookups++;
        pr_log("[FM exists] %s -> %d", rp.UTF8String, res);
    }
    return res;
}

- (BOOL)swz_fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    NSString *rp = RewriteObjCPath(path);
    BOOL res = [self swz_fileExistsAtPath:rp isDirectory:isDirectory];
    if (odrTriggered && loggedLookups < 400 && rp) {
        loggedLookups++;
        pr_log("[FM existsDir] %s -> %d", rp.UTF8String, res);
    }
    return res;
}

- (BOOL)swz_isReadableFileAtPath:(NSString *)path {
    return [self swz_isReadableFileAtPath:RewriteObjCPath(path)];
}

- (NSArray<NSString *> *)swz_contentsOfDirectoryAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    return [self swz_contentsOfDirectoryAtPath:RewriteObjCPath(path) error:error];
}

- (NSArray<NSString *> *)swz_subpathsOfDirectoryAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    return [self swz_subpathsOfDirectoryAtPath:RewriteObjCPath(path) error:error];
}

- (NSArray<NSString *> *)swz_subpathsAtPath:(NSString *)path {
    return [self swz_subpathsAtPath:RewriteObjCPath(path)];
}

- (NSDictionary<NSFileAttributeKey, id> *)swz_attributesOfItemAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    return [self swz_attributesOfItemAtPath:RewriteObjCPath(path) error:error];
}

- (BOOL)swz_createDirectoryAtPath:(NSString *)path withIntermediateDirectories:(BOOL)createIntermediates attributes:(NSDictionary<NSFileAttributeKey, id> *)attributes error:(NSError * _Nullable *)error {
    return [self swz_createDirectoryAtPath:RewriteObjCPath(path) withIntermediateDirectories:createIntermediates attributes:attributes error:error];
}

- (BOOL)swz_removeItemAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    NSString *rp = RewriteObjCPath(path);
    if (is_protected_path(rp)) {
        pr_log("[Protect] Blocked removeItemAtPath: %s", rp.UTF8String);
        return YES;
    }
    return [self swz_removeItemAtPath:rp error:error];
}

- (BOOL)swz_removeItemAtURL:(NSURL *)URL error:(NSError * _Nullable *)error {
    if (URL && is_protected_path(URL.path)) {
        pr_log("[Protect] Blocked removeItemAtURL: %s", URL.path.UTF8String);
        return YES;
    }
    return [self swz_removeItemAtURL:URL error:error];
}

- (BOOL)swz_copyItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError * _Nullable *)error {
    return [self swz_copyItemAtPath:RewriteObjCPath(srcPath) toPath:RewriteObjCPath(dstPath) error:error];
}

- (BOOL)swz_moveItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError * _Nullable *)error {
    return [self swz_moveItemAtPath:RewriteObjCPath(srcPath) toPath:RewriteObjCPath(dstPath) error:error];
}

- (NSData *)swz_contentsAtPath:(NSString *)path {
    return [self swz_contentsAtPath:RewriteObjCPath(path)];
}

- (NSDirectoryEnumerator<NSString *> *)swz_enumeratorAtPath:(NSString *)path {
    return [self swz_enumeratorAtPath:RewriteObjCPath(path)];
}

@end
