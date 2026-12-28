#ifndef DLFREEZE_ELF_ARCH_H
#define DLFREEZE_ELF_ARCH_H

#include "elf_class.h"

/* The ELF machine this build handles and its dynamic relocation types under
 * common names.  Older <elf.h> versions lack some of the numbers. */
#ifndef R_X86_64_TLSDESC
#define R_X86_64_TLSDESC     36
#endif
#ifndef R_AARCH64_COPY
#define R_AARCH64_COPY       1024
#endif
#ifndef R_AARCH64_TLS_DTPMOD
#define R_AARCH64_TLS_DTPMOD 1028
#endif
#ifndef R_AARCH64_TLS_DTPREL
#define R_AARCH64_TLS_DTPREL 1029
#endif
#ifndef R_AARCH64_TLS_TPREL
#define R_AARCH64_TLS_TPREL  1030
#endif
#ifndef R_AARCH64_TLSDESC
#define R_AARCH64_TLSDESC    1031
#endif
#ifndef R_AARCH64_IRELATIVE
#define R_AARCH64_IRELATIVE  1032
#endif

#if defined(__x86_64__)
#define ARCH_ELF_MACHINE      EM_X86_64
#define ARCH_RELOC_RELATIVE   R_X86_64_RELATIVE
#define ARCH_RELOC_GLOB_DAT   R_X86_64_GLOB_DAT
#define ARCH_RELOC_JUMP_SLOT  R_X86_64_JUMP_SLOT
#define ARCH_RELOC_ABS        R_X86_64_64
#define ARCH_RELOC_TPOFF      R_X86_64_TPOFF64
#define ARCH_RELOC_DTPMOD     R_X86_64_DTPMOD64
#define ARCH_RELOC_DTPOFF     R_X86_64_DTPOFF64
#define ARCH_RELOC_TLSDESC    R_X86_64_TLSDESC
#define ARCH_RELOC_IRELATIVE  R_X86_64_IRELATIVE
#define ARCH_RELOC_COPY       R_X86_64_COPY
#elif defined(__aarch64__)
#define ARCH_ELF_MACHINE      EM_AARCH64
#define ARCH_RELOC_RELATIVE   R_AARCH64_RELATIVE
#define ARCH_RELOC_GLOB_DAT   R_AARCH64_GLOB_DAT
#define ARCH_RELOC_JUMP_SLOT  R_AARCH64_JUMP_SLOT
#define ARCH_RELOC_ABS        R_AARCH64_ABS64
#define ARCH_RELOC_TPOFF      R_AARCH64_TLS_TPREL
#define ARCH_RELOC_DTPMOD     R_AARCH64_TLS_DTPMOD
#define ARCH_RELOC_DTPOFF     R_AARCH64_TLS_DTPREL
#define ARCH_RELOC_TLSDESC    R_AARCH64_TLSDESC
#define ARCH_RELOC_IRELATIVE  R_AARCH64_IRELATIVE
#define ARCH_RELOC_COPY       R_AARCH64_COPY
#elif defined(__i386__)
/* Extraction only: loader_unsupported.c replaces the in-process loader. */
#define ARCH_ELF_MACHINE      EM_386
#define ARCH_RELOC_RELATIVE   R_386_RELATIVE
#define ARCH_RELOC_GLOB_DAT   R_386_GLOB_DAT
#define ARCH_RELOC_JUMP_SLOT  R_386_JMP_SLOT
#define ARCH_RELOC_ABS        R_386_32
#define ARCH_RELOC_TPOFF      R_386_TLS_TPOFF
#define ARCH_RELOC_DTPMOD     R_386_TLS_DTPMOD32
#define ARCH_RELOC_DTPOFF     R_386_TLS_DTPOFF32
#define ARCH_RELOC_TLSDESC    R_386_TLS_DESC
#define ARCH_RELOC_IRELATIVE  R_386_IRELATIVE
#define ARCH_RELOC_COPY       R_386_COPY
#else
#error "dlfreeze supports only x86-64, AArch64 and (extraction) i386"
#endif

/* i386 dynamic relocations keep the addend in place (DT_REL); the others
 * store it in the table (DT_RELA).  Both start with r_offset and r_info. */
#if defined(__i386__)
typedef ElfW(Rel) dlfrz_elf_reloc;
#define ARCH_DT_RELOC         DT_REL
#define ARCH_DT_RELOCSZ       DT_RELSZ
#define ARCH_DT_RELOCENT      DT_RELENT
#else
typedef ElfW(Rela) dlfrz_elf_reloc;
#define ARCH_DT_RELOC         DT_RELA
#define ARCH_DT_RELOCSZ       DT_RELASZ
#define ARCH_DT_RELOCENT      DT_RELAENT
#endif

#endif
