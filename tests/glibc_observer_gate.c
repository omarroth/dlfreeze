/*
 * usage: glibc_observer_gate LD_SO LIBC [FACTS]
 *
 * Observing a glibc must teach the loader exactly what decoding its code
 * does.  FACTS names saved observer output, for a machine which cannot run
 * this glibc.  Exits 77 when the validators do not recognize this build,
 * leaving nothing to compare, and 78 when it was not observed either.
 */
#include "../src/runtime_probe.c"

#include <sys/stat.h>

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "glibc observer gate: line %d: %s\n", __LINE__,  \
                    #condition);                                             \
            return 1;                                                        \
        }                                                                    \
    } while (0)

/* Everything the loader derives from either kind of evidence. */
#define LEARNED(X)                                                           \
    X(g_glibc_pthread_size)                                                  \
    X(g_glibc_pthread_tid_off)                                               \
    X(g_glibc_pthread_list_off)                                              \
    X(g_glibc_pthread_robust_off)                                            \
    X(g_glibc_pthread_stackblock_size_off)                                   \
    X(g_glibc_pthread_keys_off)                                              \
    X(g_glibc_pthread_key_block_off)                                         \
    X(g_glibc_pthread_user_stack_off)                                        \
    X(g_glibc_pthread_user_stack)                                            \
    X(g_glibc_clear_tid_protocol)                                            \
    X(g_glibc_pthread_clear_tid_off)                                         \
    X(g_glibc_pthread_initial_state)                                         \
    X(g_glibc_tcb_dtv_off)                                                   \
    X(g_glibc_link_map_tls_dtor_off)                                         \
    X(g_glibc_dlfcn_hook_offset)                                             \
    X(g_glibc_find_object_offset)                                            \
    X(g_glibc_readonly_area_offset)                                          \
    X(g_glibc_off->glro_tls_static_size)                                     \
    X(g_glibc_off->glro_tls_static_align)                                    \
    X(g_glibc_off->gl_stack_flags)                                           \
    X(g_glibc_off->gl_stack_used)                                            \
    X(g_glibc_off->gl_stack_user)                                            \
    X(g_glibc_off->gl_stack_cache)                                           \
    LEARNED_BY_ARCH(X)
#if defined(__x86_64__)
#define LEARNED_BY_ARCH(X)                                                   \
    X(g_glibc_target_fpu_control)                                            \
    X(g_glibc_x86_pointer_guard_in_tcb)                                      \
    X(g_glibc_x86_private_rseq_off)
#else
#define LEARNED_BY_ARCH(X)                                                   \
    X(g_glibc_aarch64_rseq_storage)                                          \
    X(g_glibc_aarch64_private_rseq_off)
#endif

#define NAME(value) #value,
static const char *const names[] = { LEARNED(NAME) };
#undef NAME
enum { VALUES = sizeof(names) / sizeof(names[0]) };

/* Decide the runtime as the packer does, in a process of its own. */
static int learn(const struct dlfrz_runtime_image images[2],
                 const struct dlfrz_glibc_facts *facts, long values[VALUES])
{
    static const struct dlfrz_musl_facts no_musl;
    static const struct dlfrz_glibc_facts none;
    int channel[2];
    int status;
    pid_t child;
    ssize_t received;

    if (pipe(channel) != 0 || (child = fork()) < 0)
        return -1;
    if (child == 0) {
        long result[VALUES];
        size_t n = 0;

        loader_set_observed_facts(&no_musl, facts ? facts : &none);
        if (!probe_admits_runtime(images, 2))
            _exit(1);
#define VALUE(value) result[n++] = (long)(value);
        LEARNED(VALUE)
#undef VALUE
        _exit(write(channel[1], result, sizeof(result)) ==
                      (ssize_t)sizeof(result) ? 0 : 2);
    }
    close(channel[1]);
    received = read(channel[0], values, VALUES * sizeof(*values));
    close(channel[0]);
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) ||
        WEXITSTATUS(status) > 1)
        return -1;
    return WEXITSTATUS(status) == 0 &&
           received == (ssize_t)(VALUES * sizeof(*values));
}

int main(int argc, char **argv)
{
    struct dlfrz_runtime_image images[2];
    struct dlfrz_glibc_facts facts, damaged;
    long decoded[VALUES], observed[VALUES], ignored[VALUES];
    int recognized;
    int differences = 0;

    CHECK(argc == 3 || argc == 4);
    for (int i = 0; i < 2; i++) {
        struct stat st;
        int fd = open(argv[1 + i], O_RDONLY);

        CHECK(fd >= 0 && fstat(fd, &st) == 0);
        images[i].size = (size_t)st.st_size;
        images[i].bytes = mmap(NULL, images[i].size, PROT_READ, MAP_PRIVATE,
                               fd, 0);
        CHECK(images[i].bytes != MAP_FAILED);
        close(fd);
    }
    recognized = learn(images, NULL, decoded);
    CHECK(recognized >= 0);

    if (argc == 4) {
        struct dlfrz_lib_meta metas[2] = {{0}};
        int saved = open(argv[3], O_RDONLY);

        CHECK(saved >= 0 &&
              read_observed_facts(saved, &facts, sizeof(facts)));
        CHECK(probe_image_meta(&images[0], &metas[0]) == 0 &&
              probe_image_meta(&images[1], &metas[1]) == 0);
        facts.rtld_end = metas[0].vaddr_hi;
        facts.libc_end = metas[1].vaddr_hi;
        facts.tunables_called = 1;
    } else if (!observe_glibc(images, 2, &facts)) {
        puts("not observed");
        return 78;
    }

    CHECK(learn(images, &facts, observed) == 1);
    for (int i = 0; recognized && i < VALUES; i++) {
        if (decoded[i] == observed[i])
            continue;
        fprintf(stderr, "%s: decoded 0x%lx, observed 0x%lx\n", names[i],
                (unsigned long)decoded[i], (unsigned long)observed[i]);
        differences++;
    }
    CHECK(differences == 0);

    /* Damaged facts may be refused, never adopted. */
#define REFUSES(change)                                                      \
    do {                                                                     \
        damaged = facts;                                                     \
        damaged.change;                                                      \
        CHECK(learn(images, &damaged, ignored) == 0);                        \
    } while (0)
    REFUSES(version++);
    REFUSES(rtld_end--);
    REFUSES(libc_end++);
    REFUSES(glro_size += 8);
    REFUSES(gl_size -= 8);
    REFUSES(pthread_size = 0);
    REFUSES(pthread_size += 64);
    REFUSES(glro_pagesize += 8);
    REFUSES(glro_auxv = 0);
    REFUSES(glro_tls_static_size += 8);
    REFUSES(glro_dlfcn_hook = DLFRZ_GLIBC_FACT_ABSENT);
    REFUSES(gl_stack_flags = facts.gl_size);
    REFUSES(stack_flags = 7);
    REFUSES(gl_stack_used += 8);
    REFUSES(gl_stack_user = facts.gl_size - 8);
    REFUSES(gl_stack_cache = DLFRZ_GLIBC_FACT_ABSENT);
    REFUSES(thread_list += 8);
    REFUSES(thread_clear_tid = facts.pthread_size);
    REFUSES(thread_robust_head = 0);
    REFUSES(thread_robust_head += 1);
    REFUSES(thread_keys = facts.pthread_size);
    REFUSES(thread_key_block = UINT32_MAX - 7);
    REFUSES(thread_user_stack = facts.pthread_size);
    REFUSES(user_stack = 0);
    REFUSES(thread_stack_size = facts.pthread_size - 4);
    REFUSES(map_tls_dtor_count = UINT32_MAX - 7);
#if defined(__x86_64__)
    REFUSES(fpu_control = 0);
#elif defined(__aarch64__)
    REFUSES(ifunc_args_size = 4096);
#endif
    if (!recognized)
        puts("not recognized by decoding");
    return recognized ? 0 : 77;
}
