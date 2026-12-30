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

/* src/musl_observer_blob.S; tests which exercise only the validators link
 * without it. */
extern const uint8_t dlfrz_musl_observer[] __attribute__((weak));
extern const uint8_t dlfrz_musl_observer_end[] __attribute__((weak));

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

/* Only the two images and the result pipe reach the target's code. */
__attribute__((noreturn))
static void run_musl_observer(int interp, int observer, int output)
{
    const char *debug = getenv("DLFREEZE_DEBUG");
    char interp_path[] = "/proc/self/fd/3";
    char observer_path[] = "/proc/self/fd/4";
    char *argv[3] = { interp_path, observer_path, NULL };
    char *envp[1] = { NULL };
    struct rlimit processor = { 10, 10 };
    int quiet = open("/dev/null", O_RDWR);
    int fds[3];

    if (quiet < 0 || setsid() < 0 || chdir("/") < 0 ||
        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) < 0 ||
        prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        setrlimit(RLIMIT_CPU, &processor) < 0)
        _exit(127);
    /* Clear of the descriptors which are about to be replaced. */
    fds[0] = fcntl(interp, F_DUPFD, 10);
    fds[1] = fcntl(observer, F_DUPFD, 10);
    fds[2] = fcntl(output, F_DUPFD, 10);
    if (fds[0] < 0 || fds[1] < 0 || fds[2] < 0 || dup2(quiet, 0) < 0 ||
        dup2(fds[2], 1) < 0 ||
        ((!debug || debug[0] == '\0' || debug[0] == '0') &&
         dup2(quiet, 2) < 0) ||
        dup2(fds[0], 3) < 0 || dup2(fds[1], 4) < 0)
        _exit(127);
    if (syscall(SYS_close_range_, 5U, ~0U, 0U) != 0)
        for (int fd = 5; fd < 1024; fd++)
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

static int read_observed_facts(int fd, struct dlfrz_musl_facts *facts)
{
    /* One byte more than the answer, to notice a longer one. */
    uint8_t bytes[sizeof(*facts) + 1];
    size_t length = 0;
    int64_t deadline = monotonic_ms() + OBSERVER_TIME_LIMIT_MS;

    while (length < sizeof(bytes)) {
        struct pollfd ready = { .fd = fd, .events = POLLIN };
        int64_t left = deadline - monotonic_ms();
        ssize_t got;

        if (left <= 0)
            return 0;
        if (poll(&ready, 1, (int)left) <= 0)
            continue;
        got = read(fd, bytes + length, sizeof(bytes) - length);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return 0;
        if (got == 0)
            break;
        length += (size_t)got;
    }
    if (length != sizeof(*facts))
        return 0;
    memcpy(facts, bytes, sizeof(*facts));
    return facts->version == DLFRZ_MUSL_FACTS_VERSION;
}

static int observe_musl(const struct dlfrz_runtime_image *image,
                        struct dlfrz_musl_facts *facts)
{
    const char *disabled = getenv("DLFREEZE_NO_OBSERVE");
    struct dlfrz_lib_meta meta = {0};
    int interp = -1, observer = -1, output[2] = { -1, -1 };
    pid_t child = -1;
    int status = -1;
    int observed = 0;

    if (!dlfrz_musl_observer ||
        (disabled && disabled[0] != '\0' && disabled[0] != '0') ||
        !image->bytes ||
        !dlfrz_musl_layout_lookup(ARCH_ELF_MACHINE, image->bytes,
                                  image->size) ||
        probe_image_meta(image, &meta) < 0)
        return 0;
    interp = memory_file("libc", image->bytes, image->size);
    observer = memory_file(
        "observer", dlfrz_musl_observer,
        (size_t)(dlfrz_musl_observer_end - dlfrz_musl_observer));
    if (interp >= 0 && observer >= 0 && pipe2(output, O_CLOEXEC) == 0)
        child = fork();
    if (child == 0)
        run_musl_observer(interp, observer, output[1]);
    if (output[1] >= 0)
        close(output[1]);
    if (child > 0) {
        observed = read_observed_facts(output[0], facts);
        if (!observed)
            kill(child, SIGKILL);
        while (waitpid(child, &status, 0) < 0 && errno == EINTR)
            ;
        observed = observed && WIFEXITED(status) &&
                   WEXITSTATUS(status) == 0;
    }
    if (output[0] >= 0)
        close(output[0]);
    if (interp >= 0)
        close(interp);
    if (observer >= 0)
        close(observer);
    if (!observed)
        memset(facts, 0, sizeof(*facts));
    else
        facts->image_end = meta.vaddr_hi;
    return observed;
}

int dlfrz_runtime_probe(const struct dlfrz_runtime_image *images,
                        size_t count, struct dlfrz_musl_facts *facts)
{
    int admitted;

    if (!facts)
        return 0;
    memset(facts, 0, sizeof(*facts));
    if (!images || count == 0 || count > 1 + DLFRZ_RUNTIME_PROBE_MAX_LIBS)
        return 0;
    if (probe_in_child(images, count))
        return 1;
    if (count != 1 || !observe_musl(&images[0], facts))
        return 0;
    /* The loader has the last word on what was observed, too. */
    g_musl_facts = *facts;
    admitted = probe_in_child(images, count);
    memset(&g_musl_facts, 0, sizeof(g_musl_facts));
    if (!admitted)
        memset(facts, 0, sizeof(*facts));
    return admitted;
}
