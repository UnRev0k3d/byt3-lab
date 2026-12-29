/* API hashing against a REAL export table + control-flow flattening.
 * Only argument-less, read-only functions are resolved and called. */
#include "common.h"
#include "params.h"

#ifndef _WIN32
#include <dlfcn.h>
#include <link.h>
#endif

static uint32_t ror13_hash(const char *s) {
    uint32_t h = 0;
    while (*s) {
        h = (h >> 13) | (h << 19);
        h += (uint8_t)(*s++);
    }
    return h;
}

#ifdef _WIN32
typedef ULONG_PTR (WINAPI *zero_fn)(void);

static zero_fn resolve_by_hash(uint32_t wanted) {
    BYTE *base = (BYTE *)GetModuleHandleA("kernel32.dll");
    if (!base) return NULL;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY dd = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *exp = (IMAGE_EXPORT_DIRECTORY *)(base + dd.VirtualAddress);
    DWORD *names = (DWORD *)(base + exp->AddressOfNames);
    WORD *ords = (WORD *)(base + exp->AddressOfNameOrdinals);
    DWORD *funcs = (DWORD *)(base + exp->AddressOfFunctions);
    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char *name = (const char *)(base + names[i]);
        if (ror13_hash(name) != wanted) continue;
        DWORD rva = funcs[ords[i]];
        if (rva >= dd.VirtualAddress && rva < dd.VirtualAddress + dd.Size) /* forwarded export */
            return (zero_fn)(void *)GetProcAddress((HMODULE)base, name);
        return (zero_fn)(void *)(base + rva);
    }
    return NULL;
}
#else
typedef long (*zero_fn)(void);

static zero_fn resolve_by_hash(uint32_t wanted) {
    void *lib = dlopen("libc.so.6", RTLD_NOW);
    struct link_map *lm = NULL;
    if (!lib || dlinfo(lib, RTLD_DI_LINKMAP, &lm) != 0 || !lm) return NULL;
    const ElfW(Sym) *symtab = NULL;
    const char *strtab = NULL;
    for (const ElfW(Dyn) *d = lm->l_ld; d->d_tag != DT_NULL; ++d) {
        ElfW(Addr) p = d->d_un.d_ptr;
        if (p < lm->l_addr) p += lm->l_addr;
        if (d->d_tag == DT_SYMTAB) symtab = (const ElfW(Sym) *)p;
        if (d->d_tag == DT_STRTAB) strtab = (const char *)p;
    }
    if (!symtab || !strtab || (const char *)symtab >= strtab) return NULL;
    size_t count = (size_t)(strtab - (const char *)symtab) / sizeof(ElfW(Sym));
    for (size_t i = 0; i < count; ++i) {
        if (symtab[i].st_shndx == SHN_UNDEF || ELF64_ST_TYPE(symtab[i].st_info) != STT_FUNC) continue;
        if (ror13_hash(strtab + symtab[i].st_name) == wanted)
            return (zero_fn)(void *)(lm->l_addr + symtab[i].st_value);
    }
    return NULL;
}
#endif

static uint8_t fn_xor(uint8_t b, size_t i) { (void)i; return (uint8_t)(b ^ PARAM_XOR); }
static uint8_t fn_add(uint8_t b, size_t i) { return (uint8_t)((b + PARAM_ADD + (i & 7u)) & 0xFFu); }
static uint8_t fn_rot(uint8_t b, size_t i) {
    (void)i;
    return (uint8_t)(((b << PARAM_ROT) | (b >> (8 - PARAM_ROT))) & 0xFFu);
}

static int verify_token_flattened(const char *token) {
    size_t n = strlen(token);
    if (n != sizeof(expected_vec)) return 0;
    uint8_t work[sizeof(expected_vec)];
    memcpy(work, token, n);

    volatile uint32_t state = PARAM_S0; /* control-flow flattening state machine */
    int match = 1;
    for (;;) {
        switch (state) {
            case PARAM_S0:
                for (size_t i = 0; i < n; ++i) work[i] = fn_xor(work[i], i);
                state = PARAM_S1;
                break;
            case PARAM_S2:
                for (size_t i = 0; i < n; ++i) work[i] = fn_rot(work[i], i);
                state = PARAM_S3;
                break;
            case PARAM_S1:
                for (size_t i = 0; i < n; ++i) work[i] = fn_add(work[i], i);
                state = PARAM_S2;
                break;
            case PARAM_S3:
                for (size_t i = 0; i < n; ++i)
                    if (work[i] != expected_vec[i]) match = 0;
                return match;
            default:
                return 0;
        }
    }
}

int main(int argc, char **argv) {
    lab_banner();
    if (argc == 3 && strcmp(argv[1], "--token") == 0) {
        if (verify_token_flattened(argv[2])) {
            printf("ACCESS GRANTED: %s\n", argv[2]);
            return 0;
        }
        puts("ACCESS DENIED");
        return 1;
    }
    volatile uint32_t wanted[3] = { PARAM_H0, PARAM_H1, PARAM_H2 };
    unsigned int ok = 0;
    for (int i = 0; i < 3; ++i) {
        zero_fn f = resolve_by_hash(wanted[i]);
        if (f) {
            volatile long long r = (long long)f(); /* result is not used */
            (void)r;
            ++ok;
        }
    }
    printf("lvl3: resolved %u/3 functions by hash. Usage: --token <candidate>\n", ok);
    return 0;
}
