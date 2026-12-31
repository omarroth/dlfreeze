#ifndef DLFREEZE_GLIBC_FACTS_H
#define DLFREEZE_GLIBC_FACTS_H

#include <stdint.h>

/*
 * Private glibc facts established by observation; see musl_facts.h.
 *
 * src/glibc_observer.c learns them as an ordinary program under the target's
 * own dynamic linker and libc.  glro_* and gl_* are offsets in ld.so's
 * _rtld_global_ro and _rtld_global, thread_* in struct pthread.
 */
#define DLFRZ_GLIBC_FACTS_VERSION 1U
#define DLFRZ_GLIBC_FACT_ABSENT   UINT32_MAX

enum dlfrz_glibc_fact_rseq {
    DLFRZ_GLIBC_FACT_RSEQ_NONE,
    DLFRZ_GLIBC_FACT_RSEQ_PRIVATE,      /* at thread_rseq */
    DLFRZ_GLIBC_FACT_RSEQ_PUBLIC,       /* wherever __rseq_offset says */
};

struct dlfrz_glibc_facts {
    uint32_t version;           /* zero: nothing was observed */
    uint32_t glro_size;
    uint32_t gl_size;
    uint32_t pthread_size;
    uint32_t glro_pagesize;
    uint32_t glro_minsigstacksize;
    uint32_t glro_clktck;
    uint32_t glro_auxv;
    uint32_t glro_hwcap;
    uint32_t glro_hwcap2;
    uint32_t glro_tls_static_size;
    uint32_t glro_tls_static_align;
    uint32_t glro_find_object;  /* or absent */
    uint32_t glro_dlfcn_hook;
    /* A word which must stay zero for the hook to be used, or absent. */
    uint32_t glro_rtld_active;
    uint32_t glro_fpu_control;  /* or absent */
    uint32_t glro_cpuid_7;      /* cpu_features' entry for that leaf, or absent */
    uint32_t reserved;
    uint32_t fpu_control;
    uint32_t gl_stack_flags;
    uint32_t stack_flags;       /* the value ld.so itself stores there */
    uint32_t gl_stack_used;
    uint32_t gl_stack_user;
    uint32_t gl_stack_cache;
    uint32_t thread_list;
    uint32_t thread_clear_tid;
    uint32_t initial_state;     /* the main thread's word there, unless its ID */
    uint32_t thread_robust_head;
    uint32_t thread_keys;       /* the table of key blocks, */
    uint32_t thread_key_block;  /* whose first is part of struct pthread */
    uint32_t thread_user_stack; /* the byte saying whose the stack is, */
    uint32_t user_stack;        /* and its value for one not glibc's own */
    uint32_t thread_rseq;
    uint32_t rseq_storage;
    uint32_t thread_stack_size;
    uint32_t guard_in_tcb;
    uint32_t map_tls_dtor_count;
    uint32_t ifunc_args_size;   /* zero where resolvers take none */
    /* Set by the packer once the tunable accessor, called for every early
     * identifier, has written nothing but its result. */
    uint32_t tunables_called;
    /* The highest PT_LOAD ends of ld.so and libc, which the packer records
     * to tie the facts to the objects they were learned from. */
    uint64_t rtld_end;
    uint64_t libc_end;
};

#endif /* DLFREEZE_GLIBC_FACTS_H */
