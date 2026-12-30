/* src/musl_observer.c, linked as a program for the target's own dynamic
 * linker and carried inside the packer. */
    .section .rodata.dlfrz_musl_observer,"a"
    .globl dlfrz_musl_observer
    .globl dlfrz_musl_observer_end
    .balign 16
dlfrz_musl_observer:
    .incbin DLFRZ_MUSL_OBSERVER_PATH
dlfrz_musl_observer_end:
    .byte 0
    .section .note.GNU-stack,"",%progbits
