#ifndef DLFREEZE_MUSL_FACTS_H
#define DLFREEZE_MUSL_FACTS_H

#include <stdint.h>

/*
 * Private musl facts established by observation.
 *
 * src/musl_observer.c runs as an ordinary program under the target's own
 * dynamic linker, and learns each fact from what the target does rather than
 * from how its code was compiled.  The packer stores the result in the
 * artifact beside the exact libc it was learned from.
 *
 * Every *_addr is relative to the load base of the musl object.  Every
 * thread_* is relative to the address pthread_self() returns.
 */
#define DLFRZ_MUSL_FACTS_VERSION 1U

struct dlfrz_musl_facts {
    uint32_t version;           /* zero: nothing was observed */
    int32_t detach_initial;
    uint32_t pthread_size;
    uint32_t tp_self_delta;
    uint32_t thread_dtv;
    uint32_t thread_prev;
    uint32_t thread_next;
    uint32_t thread_tid;
    uint32_t thread_errno;
    uint32_t thread_detach;
    uint32_t thread_robust;
    uint32_t thread_locale;
    /* The observed object's highest PT_LOAD end, which the packer records to
     * tell it apart from every other object in the artifact. */
    uint64_t image_end;
    uint64_t can_do_threads_addr;
    uint64_t tls_head_addr;
    uint64_t tls_size_addr;
    uint64_t tls_align_addr;
    uint64_t tls_cnt_addr;
    uint64_t global_locale_addr;
    uint64_t thread_list_lock_addr;
    uint64_t init_libc_addr;
};

#endif /* DLFREEZE_MUSL_FACTS_H */
