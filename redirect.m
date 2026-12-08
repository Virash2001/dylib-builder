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

static char *realLibPrefix1 = NULL;
static size_t realLibPrefix1Len = 0;
static char *realLibPrefix2 = NULL;
static size_t realLibPrefix2Len = 0;
static char *docLibPrefix = NULL;
static char *logFilePath = NULL;
static int loggedLookups = 0;

static BOOL (*orig_GXDataReady)(id, SEL) = NULL;
static void (*orig_GXEnsureData)(id, SEL, id) = NULL;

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

static BOOL is_interesting_path(const char *path) {
    if (!path) return NO;
    if (strstr(path, "PathRedirect") || strstr(path, "LoadControl")) return NO;
    if (strncmp(path, "/System/", 8) == 0 || strncmp(path, "/usr/", 5) == 0 || strncmp(path, "/dev/", 5) == 0) return NO;
    if (strstr(path, ".rpf") || strstr(path, ".bk2") || strstr(path, "Got") ||
        strstr(path, "/data") || strstr(path, "asset") || strstr(path, "pack") ||
        strstr(path, "odr") || strstr(path, "ODR") || strstr(path, "OnDemand")) {
        return YES;
    }
    return NO;
}

static NSString *RewriteObjCPath(NSString *path, const char *tag) {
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
    if (!path || !docLibPrefix) return path;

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
    if (loggedLookups < 80 && is_interesting_path(rpath)) {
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
    if (loggedLookups < 80 && is_interesting_path(rpath)) {
        loggedLookups++;
        pr_log("[C open] %s -> fd=%d", rpath, fd);
    }
    return fd;
}

static int my_stat(const char *path, struct stat *st) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    int rc = stat(rpath, st);
    if (loggedLookups < 80 && is_interesting_path(rpath)) {
        loggedLookups++;
        pr_log("[C stat] %s -> rc=%d", rpath, rc);
    }
    return rc;
}

static int my_lstat(const char *path, struct stat *st) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    return lstat(rpath, st);
}

static int my_access(const char *path, int amode) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    int rc = access(rpath, amode);
    if (loggedLookups < 80 && is_interesting_path(rpath)) {
        loggedLookups++;
        pr_log("[C access] %s -> rc=%d", rpath, rc);
    }
    return rc;
}

static DIR *my_opendir(const char *path) {
    char buf[PATH_MAX];
    const char *rpath = redirect_c_path(path, buf, sizeof(buf));
    DIR *d = opendir(rpath);
    if (loggedLookups < 80 && is_interesting_path(rpath)) {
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

static void log_imp_owner(Class cls, const char *selName, BOOL isClassMethod) {
    if (!cls) return;
    SEL s = sel_registerName(selName);
    Method m = isClassMethod ? class_getClassMethod(cls, s) : class_getInstanceMethod(cls, s);
    if (!m) {
        pr_log("  %s %s.%s -> (not found)", isClassMethod ? "+" : "-", class_getName(cls), selName);
        return;
    }
    IMP imp = method_getImplementation(m);
    Dl_info info;
    const char *owner = "(unknown)";
    if (dladdr((void *)imp, &info) && info.dli_fname) {
        const char *slash = strrchr(info.dli_fname, '/');
        owner = slash ? slash + 1 : info.dli_fname;
    }
    pr_log("  %s %s.%s -> %s", isClassMethod ? "+" : "-", class_getName(cls), selName, owner);
}

static void check_hooks_and_got_strings(const char *gotPath) {
    pr_log("=== Checking Method Owners ===");
    Class odrCls = objc_getClass("NSBundleResourceRequest");
    log_imp_owner(odrCls, "initWithTags:", NO);
    log_imp_owner(odrCls, "initWithTags:bundle:", NO);
    log_imp_owner(odrCls, "conditionallyBeginAccessingResourcesWithCompletionHandler:", NO);
    log_imp_owner(odrCls, "beginAccessingResourcesWithCompletionHandler:", NO);
    log_imp_owner(odrCls, "endAccessingResources", NO);
    log_imp_owner(odrCls, "bundle", NO);

    Class bdlCls = objc_getClass("NSBundle");
    log_imp_owner(bdlCls, "pathForResource:ofType:", NO);
    log_imp_owner(bdlCls, "pathForResource:ofType:inDirectory:", NO);
    log_imp_owner(bdlCls, "URLForResource:withExtension:", NO);
    log_imp_owner(bdlCls, "URLForResource:withExtension:subdirectory:", NO);
    log_imp_owner(bdlCls, "resourcePath", NO);
    log_imp_owner(bdlCls, "resourceURL", NO);

    Class mhCls = objc_getClass("GXMetricsHelper");
    if (mhCls && class_getClassMethod(mhCls, sel_registerName("activate"))) {
        pr_log("Calling +[GXMetricsHelper activate]...");
        ((void (*)(id, SEL))objc_msgSend)((id)mhCls, sel_registerName("activate"));
        pr_log("=== Method Owners After Activate ===");
        log_imp_owner(odrCls, "conditionallyBeginAccessingResourcesWithCompletionHandler:", NO);
        log_imp_owner(odrCls, "beginAccessingResourcesWithCompletionHandler:", NO);
        log_imp_owner(bdlCls, "pathForResource:ofType:", NO);
        log_imp_owner(bdlCls, "URLForResource:withExtension:", NO);
    }

    FILE *f = fopen(gotPath, "rb");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (sz > 0 && sz < 5 * 1024 * 1024) {
        uint8_t *data = (uint8_t *)malloc(sz);
        if (data) {
            fread(data, 1, sz, f);
            pr_log("=== Got.framework Strings ===");
            long start = -1;
            int count = 0;
            for (long i = 0; i < sz && count < 180; i++) {
                uint8_t c = data[i];
                if (c >= 32 && c <= 126) {
                    if (start < 0) start = i;
                } else {
                    if (start >= 0 && (i - start) >= 5 && (i - start) < 160) {
                        data[i] = 0;
                        const char *s = (const char *)(data + start);
                        if (strncmp(s, "_OBJC_", 6) != 0 && strncmp(s, "__", 2) != 0 &&
                            strncmp(s, "@\"", 2) != 0 && strncmp(s, "v16@", 4) != 0 &&
                            strncmp(s, "v24@", 4) != 0 && strncmp(s, "@16@", 4) != 0) {
                            pr_log("  S: %s", s);
                            count++;
                        }
                    }
                    start = -1;
                }
            }
            free(data);
        }
    }
    fclose(f);
}

static BOOL HasModdedDataDir(void) {
    if (!nsDocLib) return NO;
    NSString *dataDir = [nsDocLib stringByAppendingPathComponent:@"Application Support/Got/data"];
    BOOL isDir = NO;
    if ([[NSFileManager defaultManager] fileExistsAtPath:dataDir isDirectory:&isDir] && isDir) {
        NSArray *items = [[NSFileManager defaultManager] contentsOfDirectoryAtPath:dataDir error:nil];
        return items.count > 0;
    }
    return NO;
}

static BOOL my_GXDataReady(id self, SEL _cmd) {
    BOOL orig = orig_GXDataReady ? orig_GXDataReady(self, _cmd) : NO;
    if (!orig && HasModdedDataDir()) return YES;
    return orig;
}

static void my_GXEnsureData(id self, SEL _cmd, id completion) {
    if (orig_GXEnsureData) {
        orig_GXEnsureData(self, _cmd, completion);
    }
}

static void patch_gx_session_config(void) {
    Class cfgCls = objc_getClass("GXSessionConfig");
    if (!cfgCls) return;

    Method mReady = class_getInstanceMethod(cfgCls, sel_registerName("dataReady"));
    if (mReady && !orig_GXDataReady) {
        orig_GXDataReady = (BOOL (*)(id, SEL))method_getImplementation(mReady);
        method_setImplementation(mReady, (IMP)my_GXDataReady);
    }

    Method mEnsure = class_getInstanceMethod(cfgCls, sel_registerName("ensureDataWithCompletion:"));
    if (mEnsure && !orig_GXEnsureData) {
        orig_GXEnsureData = (void (*)(id, SEL, id))method_getImplementation(mEnsure);
        method_setImplementation(mEnsure, (IMP)my_GXEnsureData);
    }

    id cfg = ((id (*)(id, SEL))objc_msgSend)((id)cfgCls, sel_registerName("shared"));
    if (!cfg) return;

    NSString *basePath = ((NSString *(*)(id, SEL))objc_msgSend)(cfg, sel_registerName("basePath"));
    NSString *dataPath = ((NSString *(*)(id, SEL))objc_msgSend)(cfg, sel_registerName("dataPath"));
    NSString *sentinelPath = ((NSString *(*)(id, SEL))objc_msgSend)(cfg, sel_registerName("sentinelPath"));

    NSString *newBase = RewriteObjCPath(basePath, NULL);
    NSString *newData = RewriteObjCPath(dataPath, NULL);
    NSString *newSentinel = RewriteObjCPath(sentinelPath, NULL);

    if (newBase) ((void (*)(id, SEL, NSString *))objc_msgSend)(cfg, sel_registerName("setBasePath:"), newBase);
    if (newSentinel) ((void (*)(id, SEL, NSString *))objc_msgSend)(cfg, sel_registerName("setSentinelPath:"), newSentinel);

    Ivar dpIvar = class_getInstanceVariable(cfgCls, "_dataPath");
    if (dpIvar && newData) {
        object_setIvar(cfg, dpIvar, newData);
    }

    if (HasModdedDataDir() && newSentinel && ![[NSFileManager defaultManager] fileExistsAtPath:newSentinel]) {
        [[NSFileManager defaultManager] createFileAtPath:newSentinel contents:[NSData data] attributes:nil];
    }

    ((void (*)(id, SEL))objc_msgSend)(cfg, sel_registerName("_startValidation"));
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

    if (strstr(info.dli_fname, "/Got.framework/") != NULL) {
        patch_gx_session_config();
        check_hooks_and_got_strings(info.dli_fname);
    }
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

@implementation NSString (PathRedirectTilde)
- (NSString *)swz_stringByExpandingTildeInPath {
    NSString *res = [self swz_stringByExpandingTildeInPath];
    return RewriteObjCPath(res, NULL);
}
@end

@implementation NSURL (PathRedirectURL)
- (instancetype)swz_initFileURLWithPath:(NSString *)path {
    return [self swz_initFileURLWithPath:RewriteObjCPath(path, NULL)];
}
- (instancetype)swz_initFileURLWithPath:(NSString *)path isDirectory:(BOOL)isDir {
    return [self swz_initFileURLWithPath:RewriteObjCPath(path, NULL) isDirectory:isDir];
}
@end

@implementation NSData (PathRedirectData)
- (instancetype)swz_initWithContentsOfFile:(NSString *)path {
    return [self swz_initWithContentsOfFile:RewriteObjCPath(path, NULL)];
}
- (instancetype)swz_initWithContentsOfFile:(NSString *)path options:(NSDataReadingOptions)readOptionsMask error:(NSError * _Nullable *)errorPtr {
    return [self swz_initWithContentsOfFile:RewriteObjCPath(path, NULL) options:readOptionsMask error:errorPtr];
}
@end

@implementation NSFileHandle (PathRedirectHandle)
+ (instancetype)swz_fileHandleForReadingAtPath:(NSString *)path {
    return [self swz_fileHandleForReadingAtPath:RewriteObjCPath(path, NULL)];
}
+ (instancetype)swz_fileHandleForWritingAtPath:(NSString *)path {
    return [self swz_fileHandleForWritingAtPath:RewriteObjCPath(path, NULL)];
}
+ (instancetype)swz_fileHandleForUpdatingAtPath:(NSString *)path {
    return [self swz_fileHandleForUpdatingAtPath:RewriteObjCPath(path, NULL)];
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
            NSString *logPath = [cachedDocPath stringByAppendingPathComponent:@"PathRedirect.log"];

            nsRealLib1 = [realLib copy];
            nsDocLib = [docLib copy];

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
            logFilePath = strdup(logPath.UTF8String);

            FILE *f = fopen(logFilePath, "w");
            if (f) {
                fprintf(f, "=== PathRedirect v7 Init ===\nDocLib: %s\n", docLibPrefix);
                fclose(f);
            }

            GetRedirectedPath(NSCachesDirectory);
            GetRedirectedPath(NSApplicationSupportDirectory);
        }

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
    NSString *rp = RewriteObjCPath(path, NULL);
    BOOL res = [self swz_fileExistsAtPath:rp];
    if (loggedLookups < 80 && is_interesting_path(rp.UTF8String)) {
        loggedLookups++;
        pr_log("[FM exists] %s -> %d", rp.UTF8String, res);
    }
    return res;
}

- (BOOL)swz_fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDirectory {
    NSString *rp = RewriteObjCPath(path, NULL);
    BOOL res = [self swz_fileExistsAtPath:rp isDirectory:isDirectory];
    if (loggedLookups < 80 && is_interesting_path(rp.UTF8String)) {
        loggedLookups++;
        pr_log("[FM existsDir] %s -> %d", rp.UTF8String, res);
    }
    return res;
}

- (BOOL)swz_isReadableFileAtPath:(NSString *)path {
    return [self swz_isReadableFileAtPath:RewriteObjCPath(path, NULL)];
}

- (NSArray<NSString *> *)swz_contentsOfDirectoryAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    return [self swz_contentsOfDirectoryAtPath:RewriteObjCPath(path, NULL) error:error];
}

- (NSArray<NSString *> *)swz_subpathsOfDirectoryAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    return [self swz_subpathsOfDirectoryAtPath:RewriteObjCPath(path, NULL) error:error];
}

- (NSArray<NSString *> *)swz_subpathsAtPath:(NSString *)path {
    return [self swz_subpathsAtPath:RewriteObjCPath(path, NULL)];
}

- (NSDictionary<NSFileAttributeKey, id> *)swz_attributesOfItemAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    return [self swz_attributesOfItemAtPath:RewriteObjCPath(path, NULL) error:error];
}

- (BOOL)swz_createDirectoryAtPath:(NSString *)path withIntermediateDirectories:(BOOL)createIntermediates attributes:(NSDictionary<NSFileAttributeKey, id> *)attributes error:(NSError * _Nullable *)error {
    return [self swz_createDirectoryAtPath:RewriteObjCPath(path, NULL) withIntermediateDirectories:createIntermediates attributes:attributes error:error];
}

- (BOOL)swz_removeItemAtPath:(NSString *)path error:(NSError * _Nullable *)error {
    return [self swz_removeItemAtPath:RewriteObjCPath(path, NULL) error:error];
}

- (BOOL)swz_copyItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError * _Nullable *)error {
    return [self swz_copyItemAtPath:RewriteObjCPath(srcPath, NULL) toPath:RewriteObjCPath(dstPath, NULL) error:error];
}

- (BOOL)swz_moveItemAtPath:(NSString *)srcPath toPath:(NSString *)dstPath error:(NSError * _Nullable *)error {
    return [self swz_moveItemAtPath:RewriteObjCPath(srcPath, NULL) toPath:RewriteObjCPath(dstPath, NULL) error:error];
}

- (NSData *)swz_contentsAtPath:(NSString *)path {
    return [self swz_contentsAtPath:RewriteObjCPath(path, NULL)];
}

- (NSDirectoryEnumerator<NSString *> *)swz_enumeratorAtPath:(NSString *)path {
    return [self swz_enumeratorAtPath:RewriteObjCPath(path, NULL)];
}

@end
