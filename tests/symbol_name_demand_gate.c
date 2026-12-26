/*
 * usage: symbol_name_demand_gate SHARED_OBJECT
 *
 * Demand-computed symbol-name keys must answer every query exactly like the
 * eagerly built index, stay read-only once sealed, and give way to the
 * complete index after a bounded amount of work.
 */
#include "../src/runtime_probe.c"

#define CHECK(condition, what)                                               \
    do {                                                                     \
        if (!(condition)) {                                                  \
            fprintf(stderr, "symbol name demand gate: %s\n", what);          \
            return 1;                                                        \
        }                                                                    \
    } while (0)

static struct dlfrz_runtime_image image;
static struct dlfrz_entry entry;

static int load(struct loaded_obj *obj, int demand)
{
    struct dlfrz_lib_meta meta = {0};

    g_symbol_name_demand_fill = demand;
    return probe_image_meta(&image, &meta) == 0 &&
           probe_load_object(image.bytes, &entry, &meta, obj) == 0;
}

static int same_query(const struct symbol_lookup_query *left,
                      const struct symbol_lookup_query *right)
{
    return left->key.fingerprint == right->key.fingerprint &&
           left->key.length == right->key.length &&
           left->key.gnu_hash == right->key.gnu_hash &&
           left->key.dynstr_offset == right->key.dynstr_offset &&
           left->gnu_hash == right->gnu_hash &&
           left->sysv_hash_deferred == right->sysv_hash_deferred &&
           left->keyed_hash_deferred == right->keyed_hash_deferred &&
           strcmp(left->name, right->name) == 0;
}

static uint32_t index_of(const struct loaded_obj *obj, const Elf64_Sym *symbol)
{
    return symbol ? (uint32_t)(symbol - obj->dynsym) : 0;
}

/* Compare every kind of lookup for one symbol. */
static int same_answers(const struct loaded_obj *eager,
                        const struct loaded_obj *lazy, uint32_t index)
{
    struct symbol_lookup_query expected;
    struct symbol_lookup_query actual;
    struct symbol_version_snapshot expected_version;
    struct symbol_version_snapshot actual_version;
    uint32_t other = index + 1 < eager->dynsym_count ? index + 1 : 1;

    if (!symbol_lookup_query_init_dynsym(eager, index, NULL, 0, &expected) ||
        !symbol_lookup_query_init_dynsym(lazy, index, NULL, 0, &actual) ||
        !same_query(&expected, &actual) ||
        !loaded_symbol_name_eq_query(lazy, &lazy->dynsym[index], &actual) ||
        loaded_symbol_name_eq_query(lazy, &lazy->dynsym[other], &actual) !=
            loaded_symbol_name_eq_query(eager, &eager->dynsym[other],
                                        &expected) ||
        index_of(eager, lookup_dlsym_symbol_query(eager, &expected)) !=
            index_of(lazy, lookup_dlsym_symbol_query(lazy, &actual)) ||
        index_of(eager, lookup_object_symbol_query(eager, &expected)) !=
            index_of(lazy, lookup_object_symbol_query(lazy, &actual)))
        return 0;
    if (symbol_version_snapshot_load(eager, index, &expected_version) !=
            symbol_version_snapshot_load(lazy, index, &actual_version) ||
        !expected_version.version_key != !actual_version.version_key)
        return 0;
    if (expected_version.version_key) {
        if (!symbol_lookup_query_init_object_name(
                eager, expected_version.version,
                expected_version.version_key, &expected) ||
            !symbol_lookup_query_init_object_name(
                lazy, actual_version.version,
                actual_version.version_key, &actual) ||
            !same_query(&expected, &actual))
            return 0;
    }
    return 1;
}

int main(int argc, char **argv)
{
    static struct loaded_obj eager;
    static struct loaded_obj lazy;
    static struct loaded_obj sealed;
    static struct loaded_obj unique;
    static const uint8_t key[16] = {
        3, 1, 4, 1, 5, 9, 2, 6, 5, 3, 5, 8, 9, 7, 9, 3
    };
    struct loaded_symbol_name_key *sparse;
    const Elf64_Sym *symbol = NULL;
    struct stat st;
    uint8_t *bytes;
    uint32_t used = 0;
    int fd;

    CHECK(argc == 2, "usage: SHARED_OBJECT");
    fd = open(argv[1], O_RDONLY | O_CLOEXEC);
    CHECK(fd >= 0 && fstat(fd, &st) == 0 && st.st_size > 0,
          "unreadable object");
    bytes = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    CHECK(bytes != MAP_FAILED, "cannot map object");
    image.bytes = bytes;
    image.size = (size_t)st.st_size;
    entry.data_size = image.size;
    g_page_size = (uint64_t)sysconf(_SC_PAGESIZE);
    CHECK(vfs_seed_hash_key(key) == 0, "cannot seed keys");

    CHECK(load(&eager, 0) && load(&lazy, 1), "object was rejected");
    CHECK(eager.symbol_name_keys && !loaded_symbol_names_deferred(&eager),
          "eager object was deferred");
    CHECK(eager.dynsym_count >= LOADED_SYMBOL_NAMES_DEFER_MIN &&
              !lazy.symbol_name_keys && lazy.runtime_sparse_name_mapping &&
              loaded_symbol_names_deferred(&lazy),
          "large immutable object was not deferred");

    /* A repeated query is free, and an unused symbol costs nothing. */
    {
        struct symbol_lookup_query query;
        uint64_t work;

        CHECK(symbol_lookup_query_init_dynsym(&lazy, 1, NULL, 0, &query),
              "first query failed");
        work = lazy.symbol_name_work;
        CHECK(work != 0, "computed key was not charged");
        CHECK(symbol_lookup_query_init_dynsym(&lazy, 1, NULL, 0, &query) &&
                  lazy.symbol_name_work == work,
              "stored key was computed again");
        sparse = lazy.runtime_sparse_name_mapping;
        for (uint32_t i = 0; i < lazy.dynsym_count; i++)
            used += sparse[i].gnu_hash != 0;
        CHECK(used == 1, "unused symbols were hashed");
    }

    /* Cover the demand path, the switch to the index, and the index. */
    for (int round = 0; round < 6; round++)
        for (uint32_t i = 1; i < eager.dynsym_count; i++)
            CHECK(same_answers(&eager, &lazy, i), "answers differ");
    CHECK(lazy.symbol_name_keys && lazy.symbol_name_index,
          "work limit did not select the complete index");
    CHECK(memcmp(lazy.symbol_name_keys, eager.symbol_name_keys,
                 eager.dynsym_count * sizeof(*eager.symbol_name_keys)) == 0,
          "complete indexes differ");

    /* A sealed table is never written again, yet lookups keep working. */
    CHECK(load(&sealed, 1), "object was rejected");
    CHECK(loaded_symbol_names_seal(&sealed, 1) == 0 &&
              !g_symbol_name_demand_fill,
          "cannot seal");
    sparse = sealed.runtime_sparse_name_mapping;
    for (uint32_t i = 1; i < eager.dynsym_count; i++) {
        CHECK(same_answers(&eager, &sealed, i), "sealed answers differ");
        CHECK(sparse[i].gnu_hash == 0, "sealed table was written");
    }

    /* Whole-table queries go straight to the index. */
    CHECK(load(&unique, 1), "object was rejected");
    CHECK(unique_default_exported_symbol(&unique, "malloc", &symbol) ==
                  UNIQUE_DEFAULT_SYMBOL_FOUND &&
              symbol && unique.symbol_name_keys,
          "exact lookup failed");

    dl_release_runtime_mapping(&unique);
    CHECK(!unique.symbol_name_keys && !unique.runtime_sparse_name_mapping &&
              !unique.runtime_version_name_mapping &&
              !loaded_symbol_names_deferred(&unique),
          "release left name state behind");
    return 0;
}
