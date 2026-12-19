#import "ATNSocketHooks.h"
#import "ATNEngineBridge.h"
#import "ATNSocketPolicy.h"

#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/machine.h>
#include <stdatomic.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

// Symbol pointer rebinding: every call an image makes into libSystem goes
// through a pointer slot in its __got / __la_symbol_ptr sections, found via
// the indirect symbol table. Overwriting those slots in the app's own images
// redirects their calls only; nothing in the dyld shared cache is modified
// and no code pages are written, so this works on stock iOS without JIT.

typedef struct {
    const char *name; // Mach-O symbol name, leading underscore included
    void *replacement;
} ATNRebinding;

static ATNRebinding gRebindings[8];
static size_t gRebindingCount = 0;
static const struct mach_header *gSelfHeader = NULL;
static atomic_bool gInstalled;
static atomic_uint gImagesPatched;
static atomic_uint gSlotsPatched;

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000
#endif

static bool HasPrefix(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static bool ShouldPatchImage(const struct mach_header *mh) {
    if (!mh || mh == gSelfHeader || mh->magic != MH_MAGIC_64) return false;
    if (mh->flags & MH_DYLIB_IN_CACHE) return false;
    // arm64e images hold signed pointers in their GOT; an unsigned write
    // would crash on first use. Third-party apps are arm64.
    if (mh->cputype == CPU_TYPE_ARM64 && (mh->cpusubtype & ~CPU_SUBTYPE_MASK) == CPU_SUBTYPE_ARM64E) return false;
    Dl_info info;
    if (!dladdr(mh, &info) || !info.dli_fname) return false;
    const char *path = info.dli_fname;
    static const char *kSystemPrefixes[] = {
        "/System/", "/usr/", "/Developer/", "/private/preboot/", "/Library/Developer/",
    };
    for (size_t i = 0; i < sizeof(kSystemPrefixes) / sizeof(kSystemPrefixes[0]); i++) {
        if (HasPrefix(path, kSystemPrefixes[i])) return false;
    }
    return true;
}

static void *ReplacementFor(const char *symbol) {
    for (size_t i = 0; i < gRebindingCount; i++) {
        if (strcmp(symbol, gRebindings[i].name) == 0) return gRebindings[i].replacement;
    }
    return NULL;
}

static void PatchSection(const struct section_64 *sect, bool readOnlySegment, intptr_t slide,
                         const struct nlist_64 *symtab, uint32_t nsyms, const char *strtab,
                         uint32_t strsize, const uint32_t *indirect, uint32_t nindirect) {
    uint32_t type = sect->flags & SECTION_TYPE;
    if (type != S_LAZY_SYMBOL_POINTERS && type != S_NON_LAZY_SYMBOL_POINTERS) return;
    size_t count = (size_t)(sect->size / sizeof(void *));
    if (sect->reserved1 >= nindirect || count > nindirect - sect->reserved1) return;
    const uint32_t *indices = indirect + sect->reserved1;
    void **slots = (void **)((uintptr_t)sect->addr + slide);

    // Find matches first so untouched sections never change protection.
    size_t matches[16];
    void *targets[16];
    size_t nmatch = 0;
    for (size_t i = 0; i < count && nmatch < 16; i++) {
        uint32_t si = indices[i];
        if (si & (INDIRECT_SYMBOL_ABS | INDIRECT_SYMBOL_LOCAL)) continue;
        if (si >= nsyms) continue;
        uint32_t strx = symtab[si].n_un.n_strx;
        if (strx == 0 || strx >= strsize) continue;
        void *replacement = ReplacementFor(strtab + strx);
        if (replacement && slots[i] != replacement) {
            matches[nmatch] = i;
            targets[nmatch] = replacement;
            nmatch++;
        }
    }
    if (nmatch == 0) return;

    uintptr_t pageSize = (uintptr_t)getpagesize();
    uintptr_t start = (uintptr_t)slots & ~(pageSize - 1);
    size_t length = (size_t)(((uintptr_t)(slots + count) - start + pageSize - 1) & ~(pageSize - 1));
    if (readOnlySegment && mprotect((void *)start, length, PROT_READ | PROT_WRITE) != 0) return;
    for (size_t m = 0; m < nmatch; m++) {
        // Aligned pointer stores are atomic: concurrent callers see either
        // the old or the new function, both of which are valid.
        __atomic_store_n(&slots[matches[m]], targets[m], __ATOMIC_RELEASE);
    }
    if (readOnlySegment) mprotect((void *)start, length, PROT_READ);
    atomic_fetch_add(&gSlotsPatched, (unsigned)nmatch);
}

static void PatchImage(const struct mach_header *mh, intptr_t slide) {
    if (!ShouldPatchImage(mh)) return;
    const struct mach_header_64 *h = (const struct mach_header_64 *)mh;

    const struct segment_command_64 *linkedit = NULL;
    const struct symtab_command *symtabCmd = NULL;
    const struct dysymtab_command *dysymtabCmd = NULL;
    uintptr_t cursor = (uintptr_t)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cursor;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit = seg;
        } else if (lc->cmd == LC_SYMTAB) {
            symtabCmd = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtabCmd = (const struct dysymtab_command *)lc;
        }
        cursor += lc->cmdsize;
    }
    if (!linkedit || !symtabCmd || !dysymtabCmd || dysymtabCmd->nindirectsyms == 0) return;

    uintptr_t linkeditBase = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
    const struct nlist_64 *symtab = (const struct nlist_64 *)(linkeditBase + symtabCmd->symoff);
    const char *strtab = (const char *)(linkeditBase + symtabCmd->stroff);
    const uint32_t *indirect = (const uint32_t *)(linkeditBase + dysymtabCmd->indirectsymoff);

    bool patchedAny = false;
    unsigned before = atomic_load(&gSlotsPatched);
    cursor = (uintptr_t)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cursor;
        cursor += lc->cmdsize;
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
        bool isData = strcmp(seg->segname, SEG_DATA) == 0 || strcmp(seg->segname, "__DATA_DIRTY") == 0;
        bool isConst = strcmp(seg->segname, "__DATA_CONST") == 0;
        if (!isData && !isConst) continue;
        const struct section_64 *sects = (const struct section_64 *)(seg + 1);
        for (uint32_t s = 0; s < seg->nsects; s++) {
            PatchSection(&sects[s], isConst, slide, symtab, symtabCmd->nsyms, strtab, symtabCmd->strsize,
                         indirect, dysymtabCmd->nindirectsyms);
        }
    }
    patchedAny = atomic_load(&gSlotsPatched) != before;
    if (patchedAny) atomic_fetch_add(&gImagesPatched, 1);
}

static void OnImageAdded(const struct mach_header *mh, intptr_t slide) {
    PatchImage(mh, slide);
}

void ATNSocketHooksInstall(int redirectPort4, int redirectPort6, BOOL strict, BOOL bypassLAN) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        ATNSocketRealFns real;
        memset(&real, 0, sizeof(real));
        real.connect = (int (*)(int, const struct sockaddr *, socklen_t))dlsym(RTLD_DEFAULT, "connect");
        real.sendto = (ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t))
            dlsym(RTLD_DEFAULT, "sendto");
        real.sendmsg = (ssize_t (*)(int, const struct msghdr *, int))dlsym(RTLD_DEFAULT, "sendmsg");
        real.getpeername = (int (*)(int, struct sockaddr *, socklen_t *))dlsym(RTLD_DEFAULT, "getpeername");
        real.connectx = (int (*)(int, const sa_endpoints_t *, sae_associd_t, unsigned int,
                                 const struct iovec *, unsigned int, size_t *, sae_connid_t *))
            dlsym(RTLD_DEFAULT, "connectx");
        if (!real.connect || !real.sendto || !real.sendmsg || !real.getpeername) return;

        ATNSocketEngineFns engine = {ATN_RegisterRedirect, ATN_LookupRedirect};
        ATNSocketPolicyInit(&real, &engine, redirectPort4, redirectPort6, strict, bypassLAN);

        Dl_info self;
        if (!dladdr((const void *)&ATNSocketHooksInstall, &self) || !self.dli_fbase) return;
        gSelfHeader = (const struct mach_header *)self.dli_fbase;

        gRebindingCount = 0;
        gRebindings[gRebindingCount++] = (ATNRebinding){"_connect", (void *)ATNHook_connect};
        gRebindings[gRebindingCount++] = (ATNRebinding){"_sendto", (void *)ATNHook_sendto};
        gRebindings[gRebindingCount++] = (ATNRebinding){"_sendmsg", (void *)ATNHook_sendmsg};
        gRebindings[gRebindingCount++] = (ATNRebinding){"_getpeername", (void *)ATNHook_getpeername};
        if (real.connectx) {
            gRebindings[gRebindingCount++] = (ATNRebinding){"_connectx", (void *)ATNHook_connectx};
        }
        atomic_store(&gInstalled, true);
        // Runs for every image already loaded, then for each later one
        // (LiveContainer guests, dlopen'd frameworks).
        _dyld_register_func_for_add_image(OnImageAdded);
    });
}

void ATNSocketHooksSetTunnelRunning(BOOL running) { ATNSocketPolicySetTunnelRunning(running); }

BOOL ATNSocketHooksInstalled(void) { return atomic_load(&gInstalled); }

NSDictionary *ATNSocketHookCounters(void) {
    ATNSocketCounters c = ATNSocketPolicyCounters();
    return @{
        @"installed": @(atomic_load(&gInstalled)),
        @"images": @(atomic_load(&gImagesPatched)),
        @"slots": @(atomic_load(&gSlotsPatched)),
        @"redirected": @(c.redirected),
        @"tcpBlocked": @(c.tcpBlocked),
        @"udpBlocked": @(c.udpBlocked),
    };
}
