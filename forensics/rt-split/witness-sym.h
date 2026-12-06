/*
 * witness-sym.h — guarded LOCAL symbol resolution for the rt-split witnesses.
 *
 * The witnesses probe symbols that libssl carries as LOCAL (non-exported)
 * definitions.  Those symbols cannot be reached with dlsym() on the libssl
 * handle: dlsym falls through DT_NEEDED and returns libcrypto's exported
 * symbol instead.  The witnesses therefore used to reach libssl's copy at
 *     dladdr(SSL_new)->dli_fbase + <st_value captured from an older DSO>
 * which is only valid for the exact artifact the constant was read from.
 *
 * On the split libssl the probed modules are *undefined by construction*
 * (ERR_*, OBJ_*, RAND_*, the allocator funnel, the JSON provider store and the
 * init/thread statics are imports or absent).  Adding a stale offset to the
 * mapping base then dereferences meaningless memory.
 *
 * This header resolves the symbol against the target DSO's *own* ELF symbol
 * tables before any address is formed:
 *
 *   defined in this DSO      -> st_value is read from that DSO and used;
 *                               an embedded constant is never dereferenced,
 *                               only reported if it disagrees (drift).
 *   present but SHN_UNDEF    -> imported here, no local definition:
 *                               "N/A by construction: <symbol>".
 *   absent / no symbol table -> "N/A by construction: <symbol>".
 *
 * A symbol is matched by exact C name ("=NAME") or by a mangled-fragment
 * needle (Rust v0 names encode the field, e.g. "3mem9MALLOC_FN").  A name
 * with two distinct defined st_values is AMBIGUOUS and is not used.
 *
 * This is a C instrument helper: it reads a file the caller already mapped
 * as a DSO and never executes anything from it.  It is not part of the crate.
 */
#ifndef WITNESS_SYM_H
#define WITNESS_SYM_H

#include <elf.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

enum {
    WITNESS_SYM_DEFINED   = 0, /* defined here; st_value is base-relative   */
    WITNESS_SYM_UNDEF     = 1, /* named here only as an import              */
    WITNESS_SYM_ABSENT    = 2, /* not named by this DSO at all              */
    WITNESS_SYM_NO_TABLE  = 3, /* no readable .symtab/.dynsym                */
    WITNESS_SYM_AMBIGUOUS = 4  /* >1 distinct defined st_value              */
};

struct witness_sym {
    int           status;
    unsigned long st_value;
    unsigned long st_size;
    unsigned char st_info;
    unsigned char st_shndx;
    const char   *table; /* ".symtab" or ".dynsym" */
};

/* Exit-status contract shared by every witness:
 *   0  = every applicable assertion passed
 *   1  = at least one applicable assertion failed
 *   77 = nothing applicable (all probes N/A by construction)
 */
struct witness_status {
    int applicable;
    int failed;
};

static inline void witness_check(struct witness_status *st, int cond)
{
    st->applicable++;
    if (!cond)
        st->failed = 1;
}

static inline int witness_exit(const struct witness_status *st)
{
    return st->failed ? 1 : (st->applicable ? 0 : 77);
}

static inline void witness_summary(const struct witness_status *st)
{
    printf("WITNESS SUMMARY: applicable=%d failed=%d exit=%d\n",
           st->applicable, st->failed, witness_exit(st));
}

static inline const char *witness_strstatus(int s)
{
    switch (s) {
    case WITNESS_SYM_DEFINED:   return "defined";
    case WITNESS_SYM_UNDEF:     return "undefined (imported)";
    case WITNESS_SYM_ABSENT:    return "absent";
    case WITNESS_SYM_NO_TABLE:  return "no symbol table";
    case WITNESS_SYM_AMBIGUOUS: return "ambiguous";
    default:                    return "unknown";
    }
}

static inline int witness_name_match(const char *name, const char *needle)
{
    if (needle[0] == '=')
        return strcmp(name, needle + 1) == 0;
    return strstr(name, needle) != NULL;
}

static inline int witness_lookup(const char *path, const char *needle,
                                 struct witness_sym *out)
{
    int fd, saw_undef = 0, saw_defined = 0, ambiguous = 0;
    struct stat st;
    void *map;
    size_t sz;
    const unsigned char *p;
    const Elf64_Ehdr *eh;
    const Elf64_Shdr *sh;
    int pass;

    memset(out, 0, sizeof *out);
    out->status = WITNESS_SYM_ABSENT;

    fd = open(path, O_RDONLY);
    if (fd < 0) {
        out->status = WITNESS_SYM_NO_TABLE;
        return out->status;
    }
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        out->status = WITNESS_SYM_NO_TABLE;
        return out->status;
    }
    sz = (size_t)st.st_size;
    map = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        out->status = WITNESS_SYM_NO_TABLE;
        return out->status;
    }

    p  = (const unsigned char *)map;
    eh = (const Elf64_Ehdr *)p;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_ident[EI_DATA] != ELFDATA2LSB ||
        eh->e_shoff == 0 || eh->e_shnum == 0 ||
        eh->e_shentsize != sizeof(Elf64_Shdr) ||
        (size_t)eh->e_shoff + (size_t)eh->e_shnum * sizeof(Elf64_Shdr) > sz) {
        munmap(map, sz);
        out->status = WITNESS_SYM_NO_TABLE;
        return out->status;
    }

    sh = (const Elf64_Shdr *)(p + eh->e_shoff);

    /* .symtab holds LOCAL definitions; .dynsym alone would miss them. */
    for (pass = 0; pass < 2; pass++) {
        unsigned int want = (pass == 0) ? SHT_SYMTAB : SHT_DYNSYM;
        unsigned int i;

        for (i = 0; i < eh->e_shnum; i++) {
            const Elf64_Shdr *symsh = &sh[i];
            const Elf64_Shdr *strsh;
            const Elf64_Sym *syms;
            const char *strtab;
            size_t nsyms, j;

            if (symsh->sh_type != want)
                continue;
            if (symsh->sh_link >= eh->e_shnum)
                continue;
            if (symsh->sh_entsize != sizeof(Elf64_Sym))
                continue;
            strsh = &sh[symsh->sh_link];
            if ((size_t)symsh->sh_offset + (size_t)symsh->sh_size > sz ||
                (size_t)strsh->sh_offset + (size_t)strsh->sh_size > sz)
                continue;

            syms   = (const Elf64_Sym *)(p + symsh->sh_offset);
            strtab = (const char *)(p + strsh->sh_offset);
            nsyms  = (size_t)symsh->sh_size / sizeof(Elf64_Sym);

            for (j = 0; j < nsyms; j++) {
                const char *name;

                if (syms[j].st_name >= strsh->sh_size)
                    continue;
                name = strtab + syms[j].st_name;
                if (memchr(name, '\0', (size_t)(strsh->sh_size - syms[j].st_name)) == NULL)
                    continue;
                if (!witness_name_match(name, needle))
                    continue;

                if (syms[j].st_shndx == SHN_UNDEF) {
                    saw_undef = 1;
                    continue;
                }
                if (syms[j].st_shndx == SHN_ABS)
                    continue; /* absolute: not base-relative, unusable here */

                if (!saw_defined) {
                    saw_defined    = 1;
                    out->st_value  = (unsigned long)syms[j].st_value;
                    out->st_size   = (unsigned long)syms[j].st_size;
                    out->st_info   = syms[j].st_info;
                    out->st_shndx  = syms[j].st_shndx;
                    out->table     = (pass == 0) ? ".symtab" : ".dynsym";
                } else if (out->st_value != (unsigned long)syms[j].st_value) {
                    ambiguous = 1;
                }
            }
        }
    }

    munmap(map, sz);

    if (ambiguous)
        out->status = WITNESS_SYM_AMBIGUOUS;
    else if (saw_defined)
        out->status = WITNESS_SYM_DEFINED;
    else if (saw_undef)
        out->status = WITNESS_SYM_UNDEF;
    else
        out->status = WITNESS_SYM_ABSENT;
    return out->status;
}

/*
 * Resolve `needle` in `path` and, only if it is *defined there*, form
 * base + st_value.  Returns 1 on success.  On any other status prints
 *     N/A by construction: <label> (<status> in <path>)
 * and returns 0; no address is formed and nothing is dereferenced.
 *
 * `embedded` is the historical constant.  It is never used to form an
 * address; if it differs from the DSO's st_value a drift note is printed.
 */
static inline int witness_addr(const char *path, uintptr_t base,
                               const char *needle, const char *label,
                               unsigned long embedded, uintptr_t *addr)
{
    struct witness_sym s;

    witness_lookup(path, needle, &s);
    if (s.status != WITNESS_SYM_DEFINED) {
        printf("N/A by construction: %s (%s in %s)\n",
               label, witness_strstatus(s.status), path);
        return 0;
    }
    *addr = base + (uintptr_t)s.st_value;
    if (embedded != 0 && embedded != s.st_value)
        printf("  %s: st_value 0x%lx from %s (embedded 0x%lx not used)\n",
               label, s.st_value, s.table, embedded);
    return 1;
}

/*
 * GOT slots have no symbol-table name.  An embedded GOT offset may only be
 * read when it lies inside a file-backed PT_LOAD segment of this DSO, which
 * is a necessary condition for the offset to describe this artifact at all.
 */
static inline int witness_segment_contains(const char *path, unsigned long off,
                                           unsigned long need)
{
    int fd, found = 0;
    struct stat st;
    void *map;
    size_t sz;
    const unsigned char *p;
    const Elf64_Ehdr *eh;
    const Elf64_Phdr *ph;
    unsigned int i;

    fd = open(path, O_RDONLY);
    if (fd < 0)
        return 0;
    if (fstat(fd, &st) != 0 || st.st_size < (off_t)sizeof(Elf64_Ehdr)) {
        close(fd);
        return 0;
    }
    sz = (size_t)st.st_size;
    map = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED)
        return 0;
    p  = (const unsigned char *)map;
    eh = (const Elf64_Ehdr *)p;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 ||
        eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_phoff == 0 || eh->e_phnum == 0 ||
        eh->e_phentsize != sizeof(Elf64_Phdr) ||
        (size_t)eh->e_phoff + (size_t)eh->e_phnum * sizeof(Elf64_Phdr) > sz) {
        munmap(map, sz);
        return 0;
    }
    ph = (const Elf64_Phdr *)(p + eh->e_phoff);
    for (i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD)
            continue;
        if (off >= ph[i].p_vaddr &&
            off + need <= ph[i].p_vaddr + ph[i].p_filesz) {
            found = 1;
            break;
        }
    }
    munmap(map, sz);
    return found;
}

#endif /* WITNESS_SYM_H */
