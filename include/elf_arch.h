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
#else
#error "dlfreeze supports only x86-64 and AArch64"
#endif

#endif
