#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#include <dlfcn.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <string.h>
#include <stdlib.h>

#define STRIP_PTR(p) ((uintptr_t)(p) & 0x00007FFFFFFFFFFFULL)

static NSString *cachedDocPath = nil;
static char *cachedDocUTF8 = NULL;

static NSArray<NSString *> *(*orig_NSSearchPathForDirectoriesInDomains)(NSSearchPathDirectory, NSSearchPathDomainMask, BOOL) = NULL;
static NSString *(*orig_NSHomeDirectory)(void) = NULL;
static char *(*orig_getenv)(const char *) = NULL;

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

static char *my_getenv(const char *name) {
    if (name && strcmp(name, "HOME") == 0 && cachedDocUTF8) {
        return cachedDocUTF8;
    }
    return orig_getenv ? orig_getenv(name) : NULL;
}

static void write_got_slot(void **slot, void *new_val) {
    uintptr_t addr = (uintptr_t)slot;
    uintptr_t page = addr & ~(uintptr_t)(vm_page_size - 1);
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), (vm_address_t)page, vm_page_size, false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    }
    if (kr == KERN_SUCCESS) {
        *slot = new_val;
    }
}

static void rebind_image(const struct mach_header *header, intptr_t slide) {
    if (!header || header->magic != MH_MAGIC_64) return;

    Dl_info info;
    if (!dladdr(header, &info) || !info.dli_fname) return;
    if (strstr(info.dli_fname, ".app/") == NULL) return;
    if (strstr(info.dli_fname, "PathRedirect") != NULL) return;

    uintptr_t target_search = orig_NSSearchPathForDirectoriesInDomains ? STRIP_PTR(orig_NSSearchPathForDirectoriesInDomains) : 0;
    uintptr_t target_home   = orig_NSHomeDirectory ? STRIP_PTR(orig_NSHomeDirectory) : 0;
    uintptr_t target_getenv = orig_getenv ? STRIP_PTR(orig_getenv) : 0;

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

    uintptr_t linkedit_base = 0;
    struct nlist_64 *symtab = NULL;
    char *strtab = NULL;
    uint32_t *indirect_symtab = NULL;

    if (symtab_cmd && dysymtab_cmd && linkedit_seg && dysymtab_cmd->nindirectsyms > 0) {
        linkedit_base = (uintptr_t)slide + linkedit_seg->vmaddr - linkedit_seg->fileoff;
        symtab = (struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
        strtab = (char *)(linkedit_base + symtab_cmd->stroff);
        indirect_symtab = (uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);
    }

    cur = (uintptr_t)header + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < header->ncmds; i++) {
        struct load_command *lc = (struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            struct segment_command_64 *seg = (struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_DATA) == 0 ||
                strcmp(seg->segname, "__DATA_CONST") == 0 ||
                strcmp(seg->segname, "__AUTH_CONST") == 0) {

                struct section_64 *sects = (struct section_64 *)((uintptr_t)seg + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    struct section_64 *sect = &sects[j];
                    uint32_t type = sect->flags & SECTION_TYPE;
                    BOOL is_ptr_sect = (type == S_LAZY_SYMBOL_POINTERS ||
                                        type == S_NON_LAZY_SYMBOL_POINTERS ||
                                        strncmp(sect->sectname, "__got", 5) == 0 ||
                                        strncmp(sect->sectname, "__auth_got", 10) == 0 ||
                                        strncmp(sect->sectname, "__la_symbol_ptr", 15) == 0 ||
                                        strncmp(sect->sectname, "__nl_symbol_ptr", 15) == 0);
                    if (!is_ptr_sect) continue;

                    void **bindings = (void **)((uintptr_t)slide + sect->addr);
                    uint32_t count = (uint32_t)(sect->size / sizeof(void *));

                    for (uint32_t k = 0; k < count; k++) {
                        uintptr_t val = STRIP_PTR(bindings[k]);
                        if (target_search && val == target_search) {
                            write_got_slot(&bindings[k], (void *)my_NSSearchPathForDirectoriesInDomains);
                            continue;
                        }
                        if (target_home && val == target_home) {
                            write_got_slot(&bindings[k], (void *)my_NSHomeDirectory);
                            continue;
                        }
                        if (target_getenv && val == target_getenv) {
                            write_got_slot(&bindings[k], (void *)my_getenv);
                            continue;
                        }

                        if (indirect_symtab && (type == S_LAZY_SYMBOL_POINTERS || type == S_NON_LAZY_SYMBOL_POINTERS)) {
                            uint32_t sym_idx = indirect_symtab[sect->reserved1 + k];
                            if (sym_idx == INDIRECT_SYMBOL_ABS || sym_idx == INDIRECT_SYMBOL_LOCAL ||
                                sym_idx == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS)) continue;
                            char *sym_name = strtab + symtab[sym_idx].n_un.n_strx;
                            if (strcmp(sym_name, "_NSSearchPathForDirectoriesInDomains") == 0) {
                                write_got_slot(&bindings[k], (void *)my_NSSearchPathForDirectoriesInDomains);
                            } else if (strcmp(sym_name, "_NSHomeDirectory") == 0) {
                                write_got_slot(&bindings[k], (void *)my_NSHomeDirectory);
                            } else if (strcmp(sym_name, "_getenv") == 0) {
                                write_got_slot(&bindings[k], (void *)my_getenv);
                            }
                        }
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
}

static void init_path_redirect(void) {
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        NSArray<NSURL *> *docs = [[NSFileManager defaultManager] URLsForDirectory:NSDocumentDirectory inDomains:NSUserDomainMask];
        cachedDocPath = [docs.firstObject.path copy];
        if (cachedDocPath) {
            cachedDocUTF8 = strdup(cachedDocPath.UTF8String);
        }

        orig_NSSearchPathForDirectoriesInDomains = dlsym(RTLD_DEFAULT, "NSSearchPathForDirectoriesInDomains");
        orig_NSHomeDirectory = dlsym(RTLD_DEFAULT, "NSHomeDirectory");
        orig_getenv = dlsym(RTLD_DEFAULT, "getenv");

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

__attribute__((constructor(101)))
static void ctor_init(void) {
    init_path_redirect();
}

@implementation NSFileManager (PathRedirect)

+ (void)load {
    init_path_redirect();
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
