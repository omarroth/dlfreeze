/* src/musl_observer.c and src/glibc_observer.c, linked as programs for the
 * target's own dynamic linker and carried inside the packer. */
    .macro observer name, path
    .globl \name
    .globl \name\()_end
    .balign 16
\name:
    .incbin "\path"
\name\()_end:
    .byte 0
    .endm
    .section .rodata.dlfrz_observers,"a"
    observer dlfrz_musl_observer, DLFRZ_MUSL_OBSERVER_PATH
    observer dlfrz_glibc_observer, DLFRZ_GLIBC_OBSERVER_PATH
    .section .note.GNU-stack,"",%progbits
