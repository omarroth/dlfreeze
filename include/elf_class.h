#ifndef DLFREEZE_ELF_CLASS_H
#define DLFREEZE_ELF_CLASS_H

#include <elf.h>
#include <link.h>
#include <stdint.h>

/* dlfreeze handles ELF files of its own word size only.  <link.h> names the
 * matching types, ElfW(Sym); these name the matching macros, ELFW(ST_BIND),
 * and the EI_CLASS value. */
#if UINTPTR_MAX > 0xffffffffu
# define DLFRZ_ELF_CLASS ELFCLASS64
# define ELFW(name)      ELF64_##name
#else
# define DLFRZ_ELF_CLASS ELFCLASS32
# define ELFW(name)      ELF32_##name
#endif

/* Largest address, size or offset which an ELF field holds.  Sums of two such
 * fields wrap here, so bound them by this rather than by UINT64_MAX. */
#define DLFRZ_ELF_ADDR_MAX UINTPTR_MAX

/* GOT slots, scalar relocations, GNU hash filters and RELR entries are all
 * arrays of ELF words, ElfW(Addr).  A RELR bitmap spends its low bit on the
 * tag and so covers one word fewer than it has bits. */
#define DLFRZ_ELF_WORD_BITS (8U * sizeof(ElfW(Addr)))
#define DLFRZ_ELF_RELR_SPAN \
    ((DLFRZ_ELF_WORD_BITS - 1) * sizeof(ElfW(Addr)))

/* The machines whose C runtimes the layout checks describe, for files of this
 * word size.  A build recognizes its sibling architecture's files too. */
#if UINTPTR_MAX > UINT32_MAX
#define DLFRZ_ELF_MACHINE_KNOWN(machine) \
    ((machine) == EM_X86_64 || (machine) == EM_AARCH64)
#else
#define DLFRZ_ELF_MACHINE_KNOWN(machine) ((machine) == EM_386)
#endif

#endif
