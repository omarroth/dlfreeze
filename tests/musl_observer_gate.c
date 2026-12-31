/*
 * usage: musl_observer_gate MUSL [FACTS]
 *
 * Observing a musl must teach the loader exactly what decoding its code does.
 * FACTS names saved observer output, for a machine which cannot run MUSL.
 * Exits 77 when the validators do not recognize this build, leaving nothing
 * to compare, and 78 when observation does not understand it either.
 */
#include "../src/runtime_probe.c"

#include <sys/stat.h>

#define CHECK(condition)                                                     \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "musl observer gate: line %d: %s\n", __LINE__,   \
                    #condition);                                             \
            return 1;                                                        \
        }                                                                    \
    } while (0)

int main(int argc, char **argv)
{
    static struct dlfrz_lib_meta meta;
    static struct dlfrz_entry entry;
    struct musl_target_contract contract;
    struct musl_thread_layout thread;
    struct dlfrz_runtime_image image;
    struct loaded_obj *object = &g_all_objs[0];
    struct dlfrz_musl_facts facts, damaged;
    musl_init_libc_fn init_libc;
    int detach_initial;
    int observed = 1;
    uintptr_t self_delta;
    uint8_t *bytes;
    uint8_t random[16] = {1};
    size_t mapped;
    struct stat st;
    int fd;

    CHECK(argc == 2 || argc == 3);
    fd = open(argv[1], O_RDONLY);
    CHECK(fd >= 0 && fstat(fd, &st) == 0);
    g_page_size = (uint64_t)sysconf(_SC_PAGESIZE);
    mapped = ((size_t)st.st_size + g_page_size - 1) &
             ~(size_t)(g_page_size - 1);
    bytes = mmap(NULL, mapped, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(bytes != MAP_FAILED &&
          read(fd, bytes, (size_t)st.st_size) == st.st_size);
    image.bytes = bytes;
    image.size = (size_t)st.st_size;

    if (argc == 3) {
        int saved = open(argv[2], O_RDONLY);

        CHECK(saved >= 0 && read_observed_facts(saved, &facts, sizeof(facts)));
        CHECK(probe_image_meta(&image, &meta) == 0);
        facts.image_end = meta.vaddr_hi;
        memset(&meta, 0, sizeof(meta));
    } else {
        observed = observe_musl(&image, &facts);
    }

    CHECK(vfs_seed_hash_key(random) == 0);
    g_loader_diagnostics_suppressed = 1;
    g_is_musl_runtime = 1;
    g_musl_layout = dlfrz_musl_layout_lookup(ARCH_ELF_MACHINE, image.bytes,
                                             image.size);
    CHECK(g_musl_layout != NULL);
    select_musl_thread_layout(g_musl_layout);
    entry.data_size = image.size;
    CHECK(probe_image_meta(&image, &meta) == 0);
    CHECK(probe_load_object(image.bytes, &entry, &meta, object) == 0);

    if (!observed) {
        CHECK(!initialize_musl_target_contract(object, 1));
        puts("neither decoding nor observation understands this build");
        return 78;
    }

    /* Damaged facts may be refused, never adopted. */
    g_musl_facts = facts;
    CHECK(initialize_musl_target_contract(object, 1));
#define REFUSES(change)                                                      \
    do {                                                                     \
        damaged = facts;                                                     \
        damaged.change;                                                      \
        g_musl_facts = damaged;                                              \
        CHECK(!initialize_musl_target_contract(object, 1));                  \
    } while (0)
    REFUSES(version++);
    REFUSES(image_end--);
    REFUSES(pthread_size = 0);
    REFUSES(pthread_size = UINT32_MAX);
    REFUSES(tp_self_delta += 8);
    REFUSES(thread_dtv = 0);
    REFUSES(thread_dtv += 1);
    REFUSES(thread_prev = facts.pthread_size);
    REFUSES(thread_next = UINT32_MAX - 7);
    REFUSES(thread_robust = facts.pthread_size - 4);
    REFUSES(thread_locale = 0);
    REFUSES(thread_tid = 2);
    REFUSES(thread_errno = facts.pthread_size);
    REFUSES(thread_detach = UINT32_MAX - 3);
    REFUSES(can_do_threads_addr = 0);
    REFUSES(tls_head_addr = facts.init_libc_addr);
    REFUSES(tls_size_addr = facts.image_end - 4);
    REFUSES(tls_align_addr = UINT64_MAX);
    REFUSES(tls_cnt_addr = facts.image_end);
    REFUSES(global_locale_addr = 0);
    REFUSES(thread_list_lock_addr = facts.init_libc_addr);
    REFUSES(init_libc_addr = facts.tls_head_addr);

    memset(&g_musl_facts, 0, sizeof(g_musl_facts));
    if (!initialize_musl_target_contract(object, 1)) {
        puts("not recognized by decoding");
        return 77;
    }
    contract = g_musl_contract;
    thread = g_musl_thread;
    init_libc = g_target_musl_init_libc;
    detach_initial = g_musl_target_detach_value;
    self_delta = g_musl_tp_self_delta;

    g_musl_facts = facts;
    CHECK(initialize_musl_target_contract(object, 1));
#define SAME(field) CHECK(g_musl_contract.field == contract.field)
    SAME(thread_list_lock);
    SAME(global_locale);
    SAME(libc_can_do_threads);
    SAME(libc_tls_head);
    SAME(libc_tls_size);
    SAME(libc_tls_align);
    SAME(libc_tls_cnt);
#undef SAME
#define SAME(field) CHECK(g_musl_thread.field == thread.field)
    SAME(dtv);
    SAME(prev);
    SAME(next);
    SAME(tid);
    SAME(errno_off);
    SAME(detach_state);
    SAME(robust_head);
    SAME(locale);
#undef SAME
    CHECK(g_target_musl_init_libc == init_libc);
    CHECK(g_musl_target_detach_value == detach_initial);
    CHECK(g_musl_tp_self_delta == self_delta);
    CHECK(g_musl_contract.pthread_size == contract.pthread_size);
    return 0;
}
