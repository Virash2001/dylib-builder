#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <string.h>

static NSString *cachedDocPath = nil;
static NSArray<NSString *> *(*orig_NSSearchPathForDirectoriesInDomains)(NSSearchPathDirectory, NSSearchPathDomainMask, BOOL) = NULL;
static NSString *(*orig_NSHomeDirectory)(void) = NULL;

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
    if (orig_NSSearchPathForDirectoriesInDomains) {
        return orig_NSSearchPathForDirectoriesInDomains(directory, domainMask, expandTilde);
    }
    return @[];
}

static NSString *my_NSHomeDirectory(void) {
    if (cachedDocPath) {
        GetRedirectedPath(NSCachesDirectory);
        GetRedirectedPath(NSApplicationSupportDirectory);
        return cachedDocPath;
    }
    return orig_NSHomeDirectory ? orig_NSHomeDirectory() : @"";
}

static void rebind_image(const struct mach_header *header, intptr_t slide) {
    if (!header || header->magic != MH_MAGIC_64) return;

    Dl_info info;
    if (!dladdr(header, &info) || !info.dli_fname) return;
    if (strstr(info.dli_fname, ".app/") == NULL) return;

    struct symtab_command *symtab_cmd = NULL;
    struct dysymtab_command *dysymtab_cmd = NULL;
    struct segment_command_64 *linkedit_seg = NULL;

    uintptr_t cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SYMTAB) {
            symtab_cmd = (struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (struct dysymtab_command *)lc;
        } else if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit_seg = seg;
            }
        }
        cur += lc->cmdsize;
    }

    if (!symtab_cmd || !dysymtab_cmd || !linkedit_seg) return;

    uintptr_t linkedit_base = (uintptr_t)slide + linkedit_seg->vmaddr - linkedit_seg->fileoff;
    struct nlist_64 *symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    char *strtab = (char *)(linkedit_base + symtab_cmd->stroff);
    uint32_t *indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_DATA) == 0 ||
                strcmp(seg->segname, "__DATA_CONST") == 0) {

                struct section_64 *sects = (struct section_64 *)((uintptr_t)seg + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    struct section_64 *sect = &sects[j];
                    uint32_t type = sect->flags & SECTION_TYPE;
                    if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS) continue;

                    uint32_t *indirect_indices = indirect_symtab + sect->reserved1;
                    void **bindings = (void **)((uintptr_t)slide + sect->addr);
                    uint32_t count = (uint32_t)(sect->size / sizeof(void *));

                    for (uint32_t k = 0; k < count; k++) {
                        uint32_t sym_idx = indirect_indices[k];
                        if (sym_idx == INDIRECT_SYMBOL_ABS || sym_idx == INDIRECT_SYMBOL_LOCAL ||
                            sym_idx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;

                        char *sym_name = strtab + symtab[sym_idx].n_un.n_strx;
                        if (strcmp(sym_name, "_NSSearchPathForDirectoriesInDomains") == 0) {
                            kern_return_t err = vm_protect(mach_task_self(), (vm_address_t)bindings, (vm_size_t)sect->size, false, VM_PROT_READ | VM_PROT_WRITE);
                            if (err != KERN_SUCCESS) {
                                vm_protect(mach_task_self(), (vm_address_t)bindings, (vm_size_t)sect->size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                            }
                            if (!orig_NSSearchPathForDirectoriesInDomains) {
                                orig_NSSearchPathForDirectoriesInDomains = bindings[k];
                            }
                            bindings[k] = (void *)my_NSSearchPathForDirectoriesInDomains;
                        } else if (strcmp(sym_name, "_NSHomeDirectory") == 0) {
                            kern_return_t err = vm_protect(mach_task_self(), (vm_address_t)bindings, (vm_size_t)sect->size, false, VM_PROT_READ | VM_PROT_WRITE);
                            if (err != KERN_SUCCESS) {
                                vm_protect(mach_task_self(), (vm_address_t)bindings, (vm_size_t)sect->size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
                            }
                            if (!orig_NSHomeDirectory) {
                                orig_NSHomeDirectory = bindings[k];
                            }
                            bindings[k] = (void *)my_NSHomeDirectory;
                        }
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
}

@implementation NSFileManager (PathRedirect)

+ (void)load {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSArray<NSURL *> *docs = [[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask];
        cachedDocPath = [docs.firstObject.path copy];

        orig_NSSearchPathForDirectoriesInDomains = dlsym(RTLD_DEFAULT, "NSSearchPathForDirectoriesInDomains");
        orig_NSHomeDirectory = dlsym(RTLD_DEFAULT, "NSHomeDirectory");

        Class cls = [NSFileManager class];
        Method orig1 = class_getInstanceMethod(cls, @selector(URLsForDirectory:inDomains:));
        Method swiz1 = class_getInstanceMethod(cls, @selector(swz_URLsForDirectory:inDomains:));
        if (orig1 && swiz1) method_exchangeImplementations(orig1, swiz1);

        Method orig2 = class_getInstanceMethod(cls, @selector(URLForDirectory:inDomain:appropriateForURL:create:error:));
        Method swiz2 = class_getInstanceMethod(cls, @selector(swz_URLForDirectory:inDomain:appropriateForURL:create:error:));
        if (orig2 && swiz2) method_exchangeImplementations(orig2, swiz2);

        if (cachedDocPath) {
            GetRedirectedPath(NSCachesDirectory);
            GetRedirectedPath(NSApplicationSupportDirectory);
        }

        _dyld_register_func_for_add_image(rebind_image);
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
