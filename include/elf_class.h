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

#endif
