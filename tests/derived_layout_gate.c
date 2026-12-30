/*
 * usage: derived_layout_gate INTERP LIBC
 *
 * A glibc 2.34+ without a table entry has its private offsets searched for.
 * On a glibc which does have one, the search must arrive at exactly the
 * recorded values, and must refuse once a piece of its evidence is damaged.
 * Exits 77 when the host has no table entry to compare with.
 */
static int g_test_derive;
#define DLFRZ_TEST_DERIVE_LAYOUTS g_test_derive
#include "../src/runtime_probe.c"

struct layout_summary {
    int admitted;
    int derived;
    int minor;
    int abi_minor;
    int hook;
    int find_object;
    int readonly_area;
    struct glibc_ver_offsets offsets;
#if defined(__x86_64__)
    struct dlfrz_glibc_x86_cpu_layout cpu;
#endif
};

static int read_file(const char *path, struct dlfrz_runtime_image *image)
{
    struct stat st;
    void *bytes;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0 || fstat(fd, &st) < 0)
        return -1;
    bytes = mmap(NULL, (size_t)st.st_size, PROT_READ | PROT_WRITE,
                 MAP_PRIVATE, fd, 0);
    close(fd);
    image->bytes = bytes;
    image->size = (size_t)st.st_size;
    return bytes == MAP_FAILED ? -1 : 0;
}

/* The loader's state is global, so every run gets its own process. */
static int run(const struct dlfrz_runtime_image *images, int derive,
               struct layout_summary *summary)
{
    struct layout_summary *shared =
        mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
             MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    int status;
    pid_t child;

    if (shared == MAP_FAILED || (child = fork()) < 0)
        return -1;
    if (child == 0) {
        g_test_derive = derive;
        if (probe_admits_runtime(images, 2) && g_glibc_off) {
            shared->derived = g_glibc_layout_derived;
            shared->minor = g_glibc_minor;
            shared->abi_minor = g_glibc_abi_minor;
            shared->hook = g_glibc_dlfcn_hook_offset;
            shared->find_object = g_glibc_find_object_offset;
            shared->readonly_area = g_glibc_readonly_area_offset;
            shared->offsets = *g_glibc_off;
            /* Only a separate libpthread has a use for these. */
            shared->offsets.glro_sysinfo_map = -1;
            shared->offsets.glro_lookup_symbol = -1;
#if defined(__x86_64__)
            shared->cpu = g_glibc_x86_cpu_contract.layout;
#endif
            shared->admitted = 1;
        }
        _exit(0);
    }
    if (waitpid(child, &status, 0) != child || status != 0)
        return -1;
    *summary = *shared;
    munmap(shared, sizeof(*shared));
    return 0;
}

static int compare(const struct layout_summary *table,
                   const struct layout_summary *derived)
{
    const int *want = (const int *)&table->offsets;
    const int *got = (const int *)&derived->offsets;
    int bad = 0;

#define SAME(field) do {                                                     \
        if (table->field != derived->field) {                                \
            fprintf(stderr, #field ": recorded %ld, derived %ld\n",          \
                    (long)table->field, (long)derived->field);               \
            bad = 1;                                                         \
        }                                                                    \
    } while (0)
    SAME(minor);
    SAME(abi_minor);
    SAME(hook);
    SAME(find_object);
    SAME(readonly_area);
#if defined(__x86_64__)
    SAME(cpu.feature_count);
    SAME(cpu.object_size);
    SAME(cpu.memset_non_temporal_threshold);
    SAME(cpu.cachesize_non_temporal_divisor);
    SAME(cpu.level4_cache_size);
#endif
#undef SAME
    for (size_t i = 0; i < sizeof(table->offsets) / sizeof(int); i++) {
        if (want[i] != got[i]) {
            fprintf(stderr, "offset field %zu: recorded %d, derived %d\n",
                    i, want[i], got[i]);
            bad = 1;
        }
    }
    return bad;
}

int main(int argc, char **argv)
{
    static const char anchor[] = "_dl_mcount";
    struct dlfrz_runtime_image images[2];
    struct layout_summary table, derived, damaged;
    uint8_t *interp;
    size_t copies = 0;

    if (argc != 3 || read_file(argv[1], &images[0]) < 0 ||
        read_file(argv[2], &images[1]) < 0 ||
        run(images, 0, &table) < 0 || run(images, 1, &derived) < 0)
        return 2;
    if (!table.admitted || table.derived || table.minor < 34)
        return 77;
    if (!derived.admitted || !derived.derived) {
        fprintf(stderr, "no layout was derived for a recorded runtime\n");
        return 1;
    }
    if (compare(&table, &derived))
        return 1;

    /* Without the public symbol which anchors the callback block. */
    interp = (uint8_t *)images[0].bytes;
    for (size_t i = 0; i + sizeof(anchor) <= images[0].size; i++) {
        if (memcmp(interp + i, anchor, sizeof(anchor)) == 0) {
            interp[i + 1] = 'X';
            copies++;
        }
    }
    if (copies == 0 || run(images, 1, &damaged) < 0 || damaged.admitted) {
        fprintf(stderr, "a layout without its anchor was derived\n");
        return 1;
    }
    return 0;
}
