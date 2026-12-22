#import "ATNSocketHooks.h"
#import "ATNEngineBridge.h"
#import "ATNSocketPolicy.h"

#import <CFNetwork/CFNetwork.h>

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
    ATNSocketFn fn;
} ATNRebinding;

static ATNRebinding gRebindings[12];
static size_t gRebindingCount = 0;
static const struct mach_header *gSelfHeader = NULL;
static atomic_bool gInstalled;
static atomic_uint gImagesPatched;
static atomic_uint gSlotsPatched;
static atomic_uint gForeignHooks;
static ATNStreamConfigurator gStreamConfigurator = NULL;

// CFStream factories: not socket calls, so not part of the policy chain.
typedef void (*ATNCFStreamToHostFn)(CFAllocatorRef, CFStringRef, UInt32, CFReadStreamRef *, CFWriteStreamRef *);
typedef void (*ATNCFStreamToCFHostFn)(CFAllocatorRef, CFHostRef, SInt32, CFReadStreamRef *, CFWriteStreamRef *);
static ATNCFStreamToHostFn gRealStreamToHost = NULL;
static ATNCFStreamToCFHostFn gRealStreamToCFHost = NULL;

static void ATNHook_CFStreamToHost(CFAllocatorRef alloc, CFStringRef host, UInt32 port,
                                   CFReadStreamRef *rs, CFWriteStreamRef *ws) {
    gRealStreamToHost(alloc, host, port, rs, ws);
    if (gStreamConfigurator) gStreamConfigurator(rs ? *rs : NULL, ws ? *ws : NULL, host);
}

static void ATNHook_CFStreamToCFHost(CFAllocatorRef alloc, CFHostRef host, SInt32 port,
                                     CFReadStreamRef *rs, CFWriteStreamRef *ws) {
    gRealStreamToCFHost(alloc, host, port, rs, ws);
    if (!gStreamConfigurator) return;
    CFStringRef name = NULL;
    CFArrayRef names = host ? CFHostGetNames(host, NULL) : NULL;
    if (names && CFArrayGetCount(names) > 0) {
        CFTypeRef first = CFArrayGetValueAtIndex(names, 0);
        if (first && CFGetTypeID(first) == CFStringGetTypeID()) name = (CFStringRef)first;
    }
    // An address-only host has no name; treated as remote by the configurator.
    gStreamConfigurator(rs ? *rs : NULL, ws ? *ws : NULL, name);
}

void ATNSocketHooksSetStreamConfigurator(ATNStreamConfigurator fn) { gStreamConfigurator = fn; }
void ATNSocketHooksSetBlockSTUN(BOOL block) { ATNSocketPolicySetBlockSTUN(block); }

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000
#endif

static bool HasPrefix(const char *s, const char *prefix) {
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

static bool HasSuffix(const char *s, const char *suffix) {
    size_t n = strlen(s), m = strlen(suffix);
    return n >= m && strcmp(s + n - m, suffix) == 0;
}

static bool IsSystemImage(const struct mach_header *mh, const char *path) {
    if (mh && (mh->flags & MH_DYLIB_IN_CACHE)) return true;
    return path && (HasPrefix(path, "/usr/lib/") || HasPrefix(path, "/System/") ||
                    HasPrefix(path, "/private/preboot/"));
}

// True if p is code inside a system library (not an app or tweak image).
static bool IsSystemAddress(const void *p) {
    Dl_info info;
    if (!p || !dladdr(p, &info)) return false;
    return IsSystemImage((const struct mach_header *)info.dli_fbase, info.dli_fname);
}

// Looks an exported symbol up in a loaded image's own symbol table, without
// dyld. dlsym may hand back another tweak's interposed replacement; the
// image's nlist entries always describe its own code.
static void *LookupSymbolInImage(const char *imageSuffix, const char *symbol) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *name = _dyld_get_image_name(i);
        if (!name || !HasSuffix(name, imageSuffix)) continue;
        const struct mach_header_64 *h = (const struct mach_header_64 *)_dyld_get_image_header(i);
        if (!h || h->magic != MH_MAGIC_64) return NULL;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const struct segment_command_64 *linkedit = NULL;
        const struct symtab_command *symtabCmd = NULL;
        uintptr_t cursor = (uintptr_t)(h + 1);
        for (uint32_t c = 0; c < h->ncmds; c++) {
            const struct load_command *lc = (const struct load_command *)cursor;
            if (lc->cmd == LC_SEGMENT_64 &&
                strcmp(((const struct segment_command_64 *)lc)->segname, SEG_LINKEDIT) == 0) {
                linkedit = (const struct segment_command_64 *)lc;
            } else if (lc->cmd == LC_SYMTAB) {
                symtabCmd = (const struct symtab_command *)lc;
            }
            cursor += lc->cmdsize;
        }
        if (!linkedit || !symtabCmd) return NULL;
        uintptr_t base = (uintptr_t)slide + linkedit->vmaddr - linkedit->fileoff;
        const struct nlist_64 *syms = (const struct nlist_64 *)(base + symtabCmd->symoff);
        const char *strs = (const char *)(base + symtabCmd->stroff);
        for (uint32_t s = 0; s < symtabCmd->nsyms; s++) {
            const struct nlist_64 *n = &syms[s];
            if ((n->n_type & N_TYPE) != N_SECT || !(n->n_type & N_EXT) || n->n_value == 0) continue;
            uint32_t strx = n->n_un.n_strx;
            if (strx == 0 || strx >= symtabCmd->strsize) continue;
            if (strcmp(strs + strx, symbol) == 0) return (void *)(n->n_value + (uintptr_t)slide);
        }
        return NULL;
    }
    return NULL;
}

// libSystem's own implementation of a socket call, or NULL. Using whatever
// dlsym returns is not enough: with another tweak interposing the symbol,
// that is the tweak's hook, and forwarding to it from our hook (while the
// tweak forwards back to us) recursed until the stack overflowed.
static void *SystemFunction(const char *name) {
    void *p = dlsym(RTLD_DEFAULT, name);
    if (IsSystemAddress(p)) return p;
    void *kernel = dlopen("/usr/lib/system/libsystem_kernel.dylib", RTLD_LAZY | RTLD_NOLOAD);
    if (kernel) {
        p = dlsym(kernel, name);
        if (IsSystemAddress(p)) return p;
    }
    char symbol[64];
    snprintf(symbol, sizeof(symbol), "_%s", name);
    p = LookupSymbolInImage("/libsystem_kernel.dylib", symbol);
    return IsSystemAddress(p) ? p : NULL;
}

// Any exported system function, verified to live in a system image.
static void *VerifiedSystemSymbol(const char *name) {
    void *p = dlsym(RTLD_DEFAULT, name);
    return IsSystemAddress(p) ? p : NULL;
}

// Images that interpose symbols call their "originals" through their own
// GOT on purpose; never touch them.
static bool HasInterposeSection(const struct mach_header_64 *h) {
    uintptr_t cursor = (uintptr_t)(h + 1);
    for (uint32_t i = 0; i < h->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cursor;
        cursor += lc->cmdsize;
        if (lc->cmd != LC_SEGMENT_64) continue;
        const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
        const struct section_64 *sects = (const struct section_64 *)(seg + 1);
        for (uint32_t s = 0; s < seg->nsects; s++) {
            if (strncmp(sects[s].sectname, "__interpose", sizeof(sects[s].sectname)) == 0) return true;
        }
    }
    return false;
}

static bool ShouldPatchImage(const struct mach_header *mh) {
    if (!mh || mh == gSelfHeader || mh->magic != MH_MAGIC_64) return false;
    if (HasInterposeSection((const struct mach_header_64 *)mh)) return false;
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

static const ATNRebinding *RebindingFor(const char *symbol) {
    for (size_t i = 0; i < gRebindingCount; i++) {
        if (strcmp(symbol, gRebindings[i].name) == 0) return &gRebindings[i];
    }
    return NULL;
}

// A slot that already points into a different, non-system image holds
// another tweak's hook. Chain to it instead of discarding it; the policy's
// re-entrancy guard keeps the chain finite whichever way the calls go.
// A value inside the slot's own image is an unbound lazy stub, not a hook.
static void AdoptForeignHook(const ATNRebinding *rb, void *value, const struct mach_header *slotImage) {
    if (rb->fn >= ATNSocketFnCount) return; // not a chained socket call
    if (!value || value == rb->replacement || value == ATNSocketPolicySystemFn(rb->fn)) return;
    Dl_info info;
    if (!dladdr(value, &info) || !info.dli_fbase) return;
    const struct mach_header *owner = (const struct mach_header *)info.dli_fbase;
    if (owner == slotImage || owner == gSelfHeader || IsSystemImage(owner, info.dli_fname)) return;
    if (ATNSocketPolicySetNext(rb->fn, value)) atomic_fetch_add(&gForeignHooks, 1);
}

static void PatchSection(const struct mach_header *image, const struct section_64 *sect, bool readOnlySegment, intptr_t slide,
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
        const ATNRebinding *rb = RebindingFor(strtab + strx);
        if (rb && slots[i] != rb->replacement) {
            AdoptForeignHook(rb, slots[i], image);
            matches[nmatch] = i;
            targets[nmatch] = rb->replacement;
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
            PatchSection(mh, &sects[s], isConst, slide, symtab, symtabCmd->nsyms, strtab, symtabCmd->strsize,
                         indirect, dysymtabCmd->nindirectsyms);
        }
    }
    patchedAny = atomic_load(&gSlotsPatched) != before;
    if (patchedAny) atomic_fetch_add(&gImagesPatched, 1);
}

static void AddRebinding(const char *name, void *replacement, ATNSocketFn fn) {
    gRebindings[gRebindingCount].name = name;
    gRebindings[gRebindingCount].replacement = replacement;
    gRebindings[gRebindingCount].fn = fn;
    gRebindingCount++;
}

static void OnImageAdded(const struct mach_header *mh, intptr_t slide) {
    PatchImage(mh, slide);
}

void ATNSocketHooksInstall(int redirectPort4, int redirectPort6, BOOL strict, BOOL bypassLAN) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        ATNSocketRealFns real;
        memset(&real, 0, sizeof(real));
        real.connect = (int (*)(int, const struct sockaddr *, socklen_t))SystemFunction("connect");
        real.sendto = (ssize_t (*)(int, const void *, size_t, int, const struct sockaddr *, socklen_t))
            SystemFunction("sendto");
        real.sendmsg = (ssize_t (*)(int, const struct msghdr *, int))SystemFunction("sendmsg");
        real.getpeername = (int (*)(int, struct sockaddr *, socklen_t *))SystemFunction("getpeername");
        real.connectx = (int (*)(int, const sa_endpoints_t *, sae_associd_t, unsigned int,
                                 const struct iovec *, unsigned int, size_t *, sae_connid_t *))
            SystemFunction("connectx");
        // Without verified libSystem targets the hooks could loop; stay off.
        if (!real.connect || !real.sendto || !real.sendmsg || !real.getpeername) return;

        ATNSocketEngineFns engine = {ATN_RegisterRedirect, ATN_LookupRedirect};
        ATNSocketPolicyInit(&real, &engine, redirectPort4, redirectPort6, strict, bypassLAN);

        Dl_info self;
        if (!dladdr((const void *)&ATNSocketHooksInstall, &self) || !self.dli_fbase) return;
        gSelfHeader = (const struct mach_header *)self.dli_fbase;

        gRebindingCount = 0;
        AddRebinding("_connect", (void *)ATNHook_connect, ATNSocketFnConnect);
        AddRebinding("_sendto", (void *)ATNHook_sendto, ATNSocketFnSendto);
        AddRebinding("_sendmsg", (void *)ATNHook_sendmsg, ATNSocketFnSendmsg);
        AddRebinding("_getpeername", (void *)ATNHook_getpeername, ATNSocketFnGetpeername);
        if (real.connectx) AddRebinding("_connectx", (void *)ATNHook_connectx, ATNSocketFnConnectx);
        gRealStreamToHost = (ATNCFStreamToHostFn)VerifiedSystemSymbol("CFStreamCreatePairWithSocketToHost");
        gRealStreamToCFHost = (ATNCFStreamToCFHostFn)VerifiedSystemSymbol("CFStreamCreatePairWithSocketToCFHost");
        if (gRealStreamToHost) {
            AddRebinding("_CFStreamCreatePairWithSocketToHost", (void *)ATNHook_CFStreamToHost, ATNSocketFnCount);
        }
        if (gRealStreamToCFHost) {
            AddRebinding("_CFStreamCreatePairWithSocketToCFHost", (void *)ATNHook_CFStreamToCFHost, ATNSocketFnCount);
        }
        atomic_store(&gInstalled, true);
        // Runs for every image already loaded, then for each later one
        // (LiveContainer guests, dlopen'd frameworks).
        _dyld_register_func_for_add_image(OnImageAdded);
    });
}

void ATNSocketHooksSetTunnelRunning(BOOL running) { ATNSocketPolicySetTunnelRunning(running); }

void ATNSocketHooksSetTunnelIPv6(BOOL routable) { ATNSocketPolicySetTunnelIPv6(routable); }

BOOL ATNSocketHooksInstalled(void) { return atomic_load(&gInstalled); }

NSDictionary *ATNSocketHookCounters(void) {
    ATNSocketCounters c = ATNSocketPolicyCounters();
    return @{
        @"installed": @(atomic_load(&gInstalled)),
        @"images": @(atomic_load(&gImagesPatched)),
        @"slots": @(atomic_load(&gSlotsPatched)),
        @"foreignHooks": @(atomic_load(&gForeignHooks)),
        @"redirected": @(c.redirected),
        @"tcpBlocked": @(c.tcpBlocked),
        @"udpBlocked": @(c.udpBlocked),
    };
}
