/*
 * Pack-time runtime admission.
 *
 * The packer recognizes a C runtime by its release identity and layout
 * sizes.  A direct artifact additionally decodes the target libc's code at
 * startup, and a build which fails that proof can no longer choose
 * extraction for itself.  Running the very same validators here turns such a
 * build into an ordinary extraction-mode artifact.
 *
 * Including the loader, instead of duplicating its decoders, keeps the two
 * decisions identical by construction.  Unused loader code is discarded by
 * section garbage collection.
 */
#include "loader.c"

#include "runtime_probe.h"

#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <time.h>

/* Describe one image as the packer's manifest metadata would. */
static int probe_image_meta(const struct dlfrz_runtime_image *image,
                            struct dlfrz_lib_meta *meta)
{
    ElfW(Ehdr) ehdr;
    uint64_t low = UINT64_MAX;
    uint64_t high = 0;
    int have_phdr = 0;

    if (image->size < sizeof(ehdr))
        return -1;
    memcpy(&ehdr, image->bytes, sizeof(ehdr));
    if (memcmp(ehdr.e_ident, ELFMAG, SELFMAG) != 0 ||
        ehdr.e_ident[EI_CLASS] != DLFRZ_ELF_CLASS ||
        ehdr.e_ident[EI_DATA] != ELFDATA2LSB ||
        ehdr.e_type != ET_DYN ||
        ehdr.e_phentsize != sizeof(ElfW(Phdr)) ||
        ehdr.e_phnum == 0 || ehdr.e_phnum == PN_XNUM ||
        ehdr.e_phoff > image->size ||
        ehdr.e_phnum >
            (image->size - ehdr.e_phoff) / sizeof(ElfW(Phdr)))
        return -1;
    for (size_t i = 0; i < ehdr.e_phnum; i++) {
        uint64_t table_size = (uint64_t)ehdr.e_phnum * sizeof(ElfW(Phdr));
        ElfW(Phdr) phdr;
        uint64_t end = 0;

        memcpy(&phdr, image->bytes + ehdr.e_phoff + i * sizeof(phdr),
               sizeof(phdr));
        if (phdr.p_type != PT_LOAD)
            continue;
        if (!u64_add_checked(phdr.p_vaddr, phdr.p_memsz, &end) ||
            end > UINT32_MAX)
            return -1;
        if (phdr.p_vaddr < low)
            low = phdr.p_vaddr;
        if (end > high)
            high = end;
        if (!have_phdr && ehdr.e_phoff >= phdr.p_offset &&
            ehdr.e_phoff - phdr.p_offset <= phdr.p_filesz &&
            table_size <= phdr.p_filesz - (ehdr.e_phoff - phdr.p_offset)) {
            meta->phdr_off = (uint32_t)(phdr.p_vaddr +
                                        (ehdr.e_phoff - phdr.p_offset));
            have_phdr = 1;
        }
    }
    if (high == 0)
        return -1;
    if (!have_phdr) {
        meta->phdr_off = DLFRZ_PHDR_EXTERNAL;
        meta->phdr_file_off = ehdr.e_phoff;
    }
    meta->vaddr_lo = low;
    meta->vaddr_hi = high;
    meta->entry = ehdr.e_entry;
    meta->phdr_num = ehdr.e_phnum;
    meta->phdr_entsz = ehdr.e_phentsize;
    return 0;
}

/* Follow the loader's startup mapping and parsing sequence for one object. */
static int probe_load_object(const uint8_t *payload,
                             const struct dlfrz_entry *entry,
                             struct dlfrz_lib_meta *meta,
                             struct loaded_obj *obj)
{
    struct object_reservation_bounds bounds;
    uint64_t low = page_floor(meta->vaddr_lo);
    void *reservation;

    /* With a zero base the bounds give the size of the complete interval,
     * including its trailing guard, which map_object requires us to own. */
    meta->base_addr = 0;
    if (object_reservation_bounds_from_meta(meta, &bounds) < 0)
        return -1;
    reservation = mmap(NULL, bounds.size, PROT_NONE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (reservation == MAP_FAILED || (uintptr_t)reservation < low)
        return -1;
    meta->base_addr = (uint64_t)(uintptr_t)reservation - low;
    memset(obj, 0, sizeof(*obj));
    obj->name = "libc";
    obj->visible = 1;
    obj->runtime_reservation = reservation;
    obj->runtime_reservation_size = bounds.size;
    if (map_object(payload, 0, -1, 0, meta, entry, obj, 1) < 0)
        return -1;
    obj->map_start = obj->base + low;
    obj->map_end = obj->base + meta->vaddr_hi;
    obj->map_contiguous = loaded_obj_mapping_is_contiguous(obj);
    return revalidate_loaded_gnu_properties(obj) < 0 ||
           parse_dynamic(obj, meta) < 0 ||
           validate_object_relocations(obj) < 0 ? -1 : 0;
}

static void refuse_tunable_callback(union target_tunable_value *value)
{
    (void)value;
    _exit(1);
}

static uint64_t writable_checksum(const struct loaded_obj *obj)
{
    uint64_t sum = 0;

    for (size_t i = 0; i < obj->phdr_num; i++) {
        const ElfW(Phdr) *phdr = &obj->phdr[i];
        const uint8_t *bytes = (const uint8_t *)(obj->base + phdr->p_vaddr);

        if (phdr->p_type != PT_LOAD || !(phdr->p_flags & PF_W))
            continue;
        for (uint64_t j = 0; j < phdr->p_memsz; j++)
            sum = (sum ^ bytes[j]) * UINT64_C(0x100000001b3);
    }
    return sum;
}

/* The loader lends libc this function of its unstarted copy of ld.so.  When
 * its code is not one the loader recognizes, call it as libc would: it may
 * write only the value, and must not apply a tunable which nobody set. */
static int tunable_accessor_behaves(void)
{
    uint64_t before = writable_checksum(&g_target_tunable_service);

    /* Every release has more tunables than this. */
    for (int id = 0; id < 24; id++) {
        uint8_t values[2][64];

        for (int i = 0; i < 2; i++) {
            memset(values[i], i ? 0x5a : 0xa5, sizeof(values[i]));
            g_target_tunable_get_val((enum target_tunable_id)id, values[i],
                                     refuse_tunable_callback);
            for (size_t j = sizeof(union target_tunable_value);
                 j < sizeof(values[i]); j++)
                if (values[i][j] != (i ? 0x5a : 0xa5))
                    return 0;
        }
        if (memcmp(values[0], values[1], sizeof(int32_t)) != 0)
            return 0;
    }
    return writable_checksum(&g_target_tunable_service) == before;
}

static int probe_admits_runtime(const struct dlfrz_runtime_image *images,
                                size_t count)
{
    struct dlfrz_lib_meta metas[1 + DLFRZ_RUNTIME_PROBE_MAX_LIBS];
    struct dlfrz_entry entries[1 + DLFRZ_RUNTIME_PROBE_MAX_LIBS];
    const struct dlfrz_musl_layout *musl_layout;
    const char *debug = getenv("DLFREEZE_DEBUG");
    uint8_t random[16];
    uint8_t *payload;
    size_t payload_size = 0;
    size_t first;
    size_t nobj;
    long page_size = sysconf(_SC_PAGESIZE);

    g_debug = debug && debug[0] != '0' && debug[0] != '\0';
    g_loader_diagnostics_suppressed = !g_debug;
    if (page_size <= 0 ||
        syscall(SYS_getrandom, random, sizeof(random), 0) !=
            (long)sizeof(random) ||
        vfs_seed_hash_key(random) < 0)
        return 0;
    g_page_size = (uint64_t)page_size;

    /* Present the images exactly as a manifest: page-aligned entries in one
     * payload, with the interpreter flagged as such. */
    memset(metas, 0, sizeof(metas));
    memset(entries, 0, sizeof(entries));
    for (size_t i = 0; i < count; i++) {
        if (!images[i].bytes || images[i].size > UINT32_MAX)
            return 0;
        if (probe_image_meta(&images[i], &metas[i]) < 0)
            return 0;
        entries[i].data_offset = payload_size;
        entries[i].data_size = images[i].size;
        payload_size += (images[i].size + g_page_size - 1) &
                        ~(size_t)(g_page_size - 1);
    }
    metas[0].flags = LDR_FLAG_INTERP;
    payload = mmap(NULL, payload_size, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (payload == MAP_FAILED)
        return 0;
    for (size_t i = 0; i < count; i++)
        memcpy(payload + entries[i].data_offset, images[i].bytes,
               images[i].size);

    g_glibc_minor = -1;
    g_glibc_legacy_rtld_active_offset = -1;
    g_glibc_split_pthread = 0;
    g_glibc_2_31 = 0;
    g_glibc_dlfcn_hook_offset = -1;
    g_glibc_find_object_offset = -1;
    g_glibc_readonly_area_offset = -1;
    g_glibc_layout_derived = 0;
    g_glibc_off = detect_glibc_offsets_from_interp(
        payload, 0, entries, metas, (uint32_t)count);
    musl_layout = detect_musl_layout_from_interp(
        payload, 0, entries, metas, (uint32_t)count);
    if (!g_glibc_off == !musl_layout)
        return 0;
    g_is_musl_runtime = musl_layout != NULL;
    if (g_is_musl_runtime) {
        if (count != 1)
            return 0;
        g_musl_layout = musl_layout;
        select_musl_thread_layout(musl_layout);
        first = 0;
    } else {
        if (count < 2 ||
            !embedded_glibc_libc_release_matches(
                payload, 0, entries, metas, (uint32_t)count,
                g_glibc_minor))
            return 0;
        first = 1;
    }

    nobj = count - first;
    for (size_t i = 0; i < nobj; i++)
        if (probe_load_object(payload, &entries[first + i],
                              &metas[first + i], &g_all_objs[i]) < 0)
            return 0;
    if (g_is_musl_runtime
            ? !initialize_musl_target_contract(g_all_objs, (int)nobj)
            : initialize_glibc_thread_contract(g_all_objs, (int)nobj) < 0)
        return 0;
    if (!g_is_musl_runtime &&
        !glibc_private_imports_supported(vfs_target_libc(g_all_objs, nobj)))
        return 0;
    /* glibc's helper table includes the tunable accessors of the private
     * interpreter copy.  Mapping and relocating it runs no target code. */
    if (!g_is_musl_runtime) {
        g_frozen_mem = payload;
        g_frozen_metas = metas;
        g_frozen_entries = entries;
        g_frozen_strtab = "";
        g_frozen_num_entries = (uint32_t)count;
        if (!initialize_frozen_interp_dyn_view() ||
            initialize_target_tunable_service(
                payload, 0, -1, 0, metas, entries, g_frozen_strtab,
                (uint32_t)count) < 0)
            return 0;
        if (g_glibc_facts.version != 0 && !tunable_accessor_behaves())
            return 0;
    }
    return initialize_target_libc_helpers(g_all_objs, (int)nobj) == 0;
}

static int probe_in_child(const struct dlfrz_runtime_image *images,
                          size_t count)
{
    pid_t child = fork();
    int status;

    if (child < 0)
        return 0;
    if (child == 0)
        _exit(probe_admits_runtime(images, count) ? 0 : 1);
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR)
            return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* src/observer_blobs.S; tests which exercise only the validators link without
 * it. */
extern const uint8_t dlfrz_musl_observer[] __attribute__((weak));
extern const uint8_t dlfrz_musl_observer_end[] __attribute__((weak));
extern const uint8_t dlfrz_glibc_observer[] __attribute__((weak));
extern const uint8_t dlfrz_glibc_observer_end[] __attribute__((weak));

#define OBSERVER_TIME_LIMIT_MS 20000
/* Linux 5.9; the same number everywhere, and absent from older headers. */
#define SYS_close_range_ 436

static int memory_file(const char *name, const uint8_t *bytes, size_t size)
{
    int fd = (int)syscall(SYS_memfd_create, name, 0U);

    while (fd >= 0 && size != 0) {
        ssize_t written = write(fd, bytes, size);

        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0) {
            close(fd);
            return -1;
        }
        bytes += written;
        size -= (size_t)written;
    }
    return fd;
}

/* Only these images and the result pipe reach the target's code: ld.so at
 * descriptor 3, the observer at 4 and, for glibc, libc at 5. */
#define OBSERVER_FILES 3

__attribute__((noreturn))
static void run_observer(const int files[OBSERVER_FILES], int output)
{
    const char *debug = getenv("DLFREEZE_DEBUG");
    char interp_path[] = "/proc/self/fd/3";
    char observer_path[] = "/proc/self/fd/4";
    char *argv[3] = { interp_path, observer_path, NULL };
    char *envp[1] = { NULL };
    struct rlimit processor = { 10, 10 };
    /* The usual limit.  It decides the size of the stacks which libc keeps
     * for later threads, and with it whether they get one of their own. */
    struct rlimit stack = { 8U << 20, 0 };
    struct rlimit inherited;
    int quiet = open("/dev/null", O_RDWR);
    int moved[OBSERVER_FILES];

    if (quiet < 0 || setsid() < 0 || chdir("/") < 0 ||
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        setrlimit(RLIMIT_CPU, &processor) < 0 ||
        getrlimit(RLIMIT_STACK, &inherited) < 0)
        _exit(127);
    stack.rlim_max = inherited.rlim_max;
    if (stack.rlim_cur > stack.rlim_max)
        stack.rlim_cur = stack.rlim_max;
    if (setrlimit(RLIMIT_STACK, &stack) < 0)
        _exit(127);
    /* Clear of the descriptors which are about to be replaced. */
    output = fcntl(output, F_DUPFD, 10);
    for (int i = 0; i < OBSERVER_FILES; i++)
        moved[i] = fcntl(files[i] >= 0 ? files[i] : quiet, F_DUPFD, 10);
    if (output < 0 || dup2(quiet, 0) < 0 || dup2(output, 1) < 0 ||
        ((!debug || debug[0] == '\0' || debug[0] == '0') &&
         dup2(quiet, 2) < 0))
        _exit(127);
    for (int i = 0; i < OBSERVER_FILES; i++)
        if (moved[i] < 0 || dup2(moved[i], 3 + i) < 0)
            _exit(127);
    if (syscall(SYS_close_range_, 3U + OBSERVER_FILES, ~0U, 0U) != 0)
        for (int fd = 3 + OBSERVER_FILES; fd < 1024; fd++)
            close(fd);
    execve(interp_path, argv, envp);
    _exit(127);
}

static int64_t monotonic_ms(void)
{
    struct timespec now;

    clock_gettime(CLOCK_MONOTONIC, &now);
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* The answer must have exactly this size. */
static int read_observed_facts(int fd, void *facts, size_t size)
{
    size_t length = 0;
    int64_t deadline = monotonic_ms() + OBSERVER_TIME_LIMIT_MS;

    for (;;) {
        struct pollfd ready = { .fd = fd, .events = POLLIN };
        int64_t left = deadline - monotonic_ms();
        uint8_t extra;
        ssize_t got;

        if (left <= 0)
            return 0;
        if (poll(&ready, 1, (int)left) <= 0)
            continue;
        got = length < size
            ? read(fd, (uint8_t *)facts + length, size - length)
            : read(fd, &extra, 1);
        if (got < 0 && errno == EINTR)
            continue;
        if (got == 0)
            return length == size;
        if (got < 0 || length == size)
            return 0;
        length += (size_t)got;
    }
}

static int observe(const struct dlfrz_runtime_image *interp,
                   const struct dlfrz_runtime_image *libc,
                   const uint8_t *observer, const uint8_t *observer_end,
                   void *facts, size_t facts_size)
{
    const char *disabled = getenv("DLFREEZE_NO_OBSERVE");
    int files[OBSERVER_FILES] = { -1, -1, -1 }, output[2] = { -1, -1 };
    pid_t child = -1;
    int status = -1;
    int observed = 0;

    if (!observer || !interp->bytes ||
        (disabled && disabled[0] != '\0' && disabled[0] != '0'))
        return 0;
    files[0] = memory_file("libc", interp->bytes, interp->size);
    files[1] = memory_file("observer", observer,
                           (size_t)(observer_end - observer));
    if (libc)
        files[2] = memory_file("libc", libc->bytes, libc->size);
    if (files[0] >= 0 && files[1] >= 0 && (!libc || files[2] >= 0) &&
        pipe2(output, O_CLOEXEC) == 0)
        child = fork();
    if (child == 0)
        run_observer(files, output[1]);
    if (output[1] >= 0)
        close(output[1]);
    if (child > 0) {
        observed = read_observed_facts(output[0], facts, facts_size);
        if (!observed)
            kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
        observed = observed && WIFEXITED(status) &&
                   WEXITSTATUS(status) == 0;
    }
    if (output[0] >= 0)
        close(output[0]);
    for (int i = 0; i < OBSERVER_FILES; i++)
        if (files[i] >= 0)
            close(files[i]);
    if (!observed)
        memset(facts, 0, facts_size);
    return observed;
}

static int observe_musl(const struct dlfrz_runtime_image *image,
                        struct dlfrz_musl_facts *facts)
{
    struct dlfrz_lib_meta meta = {0};

    if (!image->bytes ||
        !dlfrz_musl_layout_lookup(ARCH_ELF_MACHINE, image->bytes,
                                  image->size) ||
        probe_image_meta(image, &meta) < 0 ||
        !observe(image, NULL, dlfrz_musl_observer, dlfrz_musl_observer_end,
                 facts, sizeof(*facts)))
        return 0;
    facts->image_end = meta.vaddr_hi;
    return facts->version == DLFRZ_MUSL_FACTS_VERSION;
}

static int observe_glibc(const struct dlfrz_runtime_image *images,
                         size_t count, struct dlfrz_glibc_facts *facts)
{
    struct dlfrz_lib_meta rtld_meta = {0}, libc_meta = {0};
    const struct dlfrz_runtime_image *libc = NULL;
    int minor, development;

    for (size_t i = 0; i < count; i++) {
        struct dlfrz_elf64_dyn_view view;

        if (!images[i].bytes)
            return 0;
        if (i == 0 || !dlfrz_elf64_dyn_view_init(images[i].bytes,
                                                 images[i].size, &view) ||
            !view.have_soname ||
            strcmp((const char *)view.elf + view.dynstr_offset +
                       (size_t)view.soname_offset, "libc.so.6") != 0)
            continue;
        if (libc)
            return 0;
        libc = &images[i];
    }
    /* The loader understands older releases only through their code. */
    if (!libc || !dlfrz_glibc_elf_release_profile(
                     images[0].bytes, images[0].size, &minor, &development))
        return 0;
    if (development)
        minor = dlfrz_glibc_elf_snapshot_minor(images[0].bytes,
                                               images[0].size, 1);
    if (minor < 34 || probe_image_meta(&images[0], &rtld_meta) < 0 ||
        probe_image_meta(libc, &libc_meta) < 0 ||
        !observe(&images[0], libc, dlfrz_glibc_observer,
                 dlfrz_glibc_observer_end, facts, sizeof(*facts)))
        return 0;
    facts->rtld_end = rtld_meta.vaddr_hi;
    facts->libc_end = libc_meta.vaddr_hi;
    /* Holds only if probe_admits_runtime() then finds it to be true. */
    facts->tunables_called = 1;
    return facts->version == DLFRZ_GLIBC_FACTS_VERSION;
}

int dlfrz_runtime_probe(const struct dlfrz_runtime_image *images,
                        size_t count, struct dlfrz_observed_facts *facts)
{
    int admitted;

    if (!facts)
        return 0;
    memset(facts, 0, sizeof(*facts));
    if (!images || count == 0 || count > 1 + DLFRZ_RUNTIME_PROBE_MAX_LIBS)
        return 0;
    if (probe_in_child(images, count))
        return 1;
    if (!(count == 1 ? observe_musl(&images[0], &facts->musl)
                     : observe_glibc(images, count, &facts->glibc)))
        admitted = 0;
    else {
        /* The loader has the last word on what was observed, too. */
        loader_set_observed_facts(&facts->musl, &facts->glibc);
        admitted = probe_in_child(images, count);
        memset(&g_musl_facts, 0, sizeof(g_musl_facts));
        memset(&g_glibc_facts, 0, sizeof(g_glibc_facts));
    }
    if (!admitted)
        memset(facts, 0, sizeof(*facts));
    return admitted;
}
