/*
 * Learns the private facts the direct loader needs about a glibc build.
 *
 * The packer runs this program under the target's own dynamic linker and
 * libc.  libc reaches ld.so's private state through pointers, so a child can
 * be given an altered copy of it: the word which holds a field is the one
 * which, when altered, alters what the public function using it does.
 * Nothing here depends on the compiler, its options, or the order of fields.
 *
 * Exactly one candidate must show the effect.  None or several is a failure,
 * reported by exiting without output, and the packer then uses extraction.
 */
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <link.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "glibc_facts.h"

typedef uintptr_t word;

#define STATE_MAX          8192U
#define LINK_MAP_SCAN      2048U
#define MAX_SLOTS          8
#define SCAN_THREAD_BYTES  8192U
#define PROBE_VALUE        0x12340U
#define PROBE_STACK_SIZE   (4U << 20)
#define PR_SET_PDEATHSIG_  1
#define PR_SET_DUMPABLE_   4
#define SC_MINSIGSTKSZ_    249
#if defined(__x86_64__)
#define SYS_rseq_          334
#define RSEQ_SIGNATURE     0x53053053
#else
#define SYS_rseq_          293
#define RSEQ_SIGNATURE     0xd428bc00
#endif

#if defined(__x86_64__)
__asm__(".text\n.globl _start\n.hidden _start\n.type _start,@function\n"
        "_start:\n\txor %ebp,%ebp\n\tmov %rsp,%rdi\n\tand $-16,%rsp\n"
        "\tcall observer_main\n\thlt\n");
#elif defined(__aarch64__)
__asm__(".text\n.globl _start\n.hidden _start\n.type _start,%function\n"
        "_start:\n\tmov x29,#0\n\tmov x0,sp\n\tand sp,x0,#-16\n"
        "\tbl observer_main\n\tbrk #0\n");
#else
#error unsupported architecture
#endif

/* glibc's own declarations, which the headers of the building host's libc
 * may lack or size differently. */
extern int glibc_dladdr1(const void *, Dl_info *, void **, int)
    __asm__("dladdr1");
extern void *glibc_dlmopen(long, const char *, int) __asm__("dlmopen");
extern void *glibc_dlvsym(void *, const char *, const char *)
    __asm__("dlvsym");
extern int glibc_dlinfo(void *, int, void *) __asm__("dlinfo");
#define DL_SYMENT_   1
#define DL_LINKMAP_  2
#define DI_LMID_     1

union thread_attributes {
    pthread_attr_t host;
    word glibc[16];
};

extern ElfW(Dyn) _DYNAMIC[] __attribute__((visibility("hidden")));

static struct dlfrz_glibc_facts facts;
static uint8_t *glro, *gl;
static word *glro_slots[MAX_SLOTS];
static size_t glro_slot_count;
static struct link_map *libc_map;
static uint8_t altered[STATE_MAX] __attribute__((aligned(16)));
static uint8_t *self;
static uintptr_t page;
/* Survives the disposable children. */
static volatile word *shared;

__attribute__((noreturn)) static void leave(int status)
{
    for (;;)
        syscall(SYS_exit_group, status);
}

/* The line number is visible to a developer running this by hand. */
#define REQUIRE(condition)                                                   \
    do {                                                                     \
        if (!(condition))                                                    \
            fail(__LINE__);                                                  \
    } while (0)

/* What a failed observation saw instead, for the same developer. */
static int seen, seen_error;

static void put_number(char *last, int number)
{
    for (int i = 0; i < 5; i++, number /= 10)
        *last-- = (char)('0' + number % 10);
}

__attribute__((noreturn)) static void fail(int line)
{
    char text[] = "glibc observer: line 00000 saw 00000 error 00000\n";

    put_number(text + 25, line);
    put_number(text + 35, seen);
    put_number(text + 47, seen_error);
    syscall(SYS_write, 2, text, sizeof(text) - 1);
    leave(1);
}

static uintptr_t thread_pointer(void)
{
    uintptr_t tp;

#if defined(__x86_64__)
    __asm__ volatile("mov %%fs:0,%0" : "=r"(tp));
#else
    __asm__ volatile("mrs %0,tpidr_el0" : "=r"(tp));
#endif
    return tp;
}

/* Copy memory which may not be mapped. */
static int peek(void *to, const void *from, size_t size)
{
    static int fds[2] = { -1, -1 };

    if (fds[0] < 0 && syscall(SYS_pipe2, fds, 0) != 0)
        return 0;
    if (syscall(SYS_write, fds[1], from, size) != (long)size)
        return 0;
    return syscall(SYS_read, fds[0], to, size) == (long)size;
}

static word read_word(const void *from)
{
    word value;

    memcpy(&value, from, sizeof(value));
    return value;
}

static uint32_t read_u32(const void *from)
{
    uint32_t value;

    memcpy(&value, from, sizeof(value));
    return value;
}

static int make_writable(void *address, size_t size)
{
    uintptr_t begin = (uintptr_t)address & ~(page - 1);
    uintptr_t end = ((uintptr_t)address + size + page - 1) & ~(page - 1);

    return syscall(SYS_mprotect, begin, end - begin,
                   PROT_READ | PROT_WRITE) == 0;
}

static void child_fault(int number)
{
    (void)number;
    leave(1);
}

/* Altering the wrong word may crash or hang a child.  Neither may outlive
 * the observer, reach the user as a core dump, or take long. */
static pid_t disposable_child(void)
{
    static const int faults[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP,
                                  SIGABRT };
    pid_t child = fork();

    REQUIRE(child >= 0);
    if (child == 0) {
        struct { long interval[2], value[2]; } limit = {{0, 0}, {4, 0}};

        syscall(SYS_prctl, PR_SET_PDEATHSIG_, SIGKILL, 0, 0, 0);
        syscall(SYS_prctl, PR_SET_DUMPABLE_, 0, 0, 0, 0);
        for (size_t i = 0; i < sizeof(faults) / sizeof(faults[0]); i++)
            signal(faults[i], child_fault);
        syscall(SYS_setitimer, 0, &limit, NULL);
    }
    return child;
}

static int wait_for(pid_t child)
{
    int status = -1;

    while (syscall(SYS_wait4, child, &status, 0, NULL) < 0)
        if (errno != EINTR)
            return 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* From now on, libc of this child sees the altered copy.  ld.so does not. */
static void show_altered_glro(void)
{
    for (size_t i = 0; i < glro_slot_count; i++) {
        if (!make_writable(glro_slots[i], sizeof(word)))
            leave(1);
        *glro_slots[i] = (word)altered;
    }
}

/* A word which every altered copy also has zero. */
static uint32_t cleared = DLFRZ_GLIBC_FACT_ABSENT;

/* The offset of the only aligned field which, holding VALUE, makes EFFECT
 * true. */
static uint32_t find_field(word value, size_t size, int (*effect)(void))
{
    uint32_t found = DLFRZ_GLIBC_FACT_ABSENT;

    for (size_t offset = 0; offset + size <= facts.glro_size;
         offset += size) {
        pid_t child = disposable_child();

        if (child == 0) {
            memcpy(altered, glro, facts.glro_size);
            if (cleared != DLFRZ_GLIBC_FACT_ABSENT)
                memset(altered + cleared, 0, sizeof(word));
            memcpy(altered + offset, &value, size);
            show_altered_glro();
            leave(effect() ? 0 : 1);
        }
        if (!wait_for(child))
            continue;
        REQUIRE(found == DLFRZ_GLIBC_FACT_ABSENT);
        found = (uint32_t)offset;
    }
    return found;
}

/* ---- orientation ------------------------------------------------------- */

static void *rtld_object(const char *name, uint32_t *size_out)
{
    void *address = dlsym(RTLD_DEFAULT, name);
    const ElfW(Sym) *symbol = NULL;
    Dl_info info;

    REQUIRE(address != NULL &&
            glibc_dladdr1(address, &info, (void **)&symbol, DL_SYMENT_) != 0 &&
            symbol != NULL && info.dli_saddr == address);
    REQUIRE(symbol->st_size % sizeof(word) == 0 &&
            symbol->st_size >= 16 * sizeof(word) &&
            symbol->st_size <= STATE_MAX);
    *size_out = (uint32_t)symbol->st_size;
    return address;
}

static int visit_object(struct dl_phdr_info *info, size_t size, void *data)
{
    uintptr_t known = (uintptr_t)data;
    int is_libc = 0;

    (void)size;
    for (int i = 0; i < info->dlpi_phnum; i++)
        if (info->dlpi_phdr[i].p_type == PT_LOAD)
            is_libc |= known - (info->dlpi_addr +
                                info->dlpi_phdr[i].p_vaddr) <
                       info->dlpi_phdr[i].p_memsz;
    if (!is_libc)
        return 0;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *phdr = &info->dlpi_phdr[i];
        word *words = (word *)(info->dlpi_addr + phdr->p_vaddr);

        if (phdr->p_type != PT_LOAD || !(phdr->p_flags & PF_W))
            continue;
        for (size_t j = 0; j < phdr->p_memsz / sizeof(word); j++) {
            if (words[j] != (word)glro)
                continue;
            if (glro_slot_count == MAX_SLOTS)
                return 1;
            glro_slots[glro_slot_count++] = &words[j];
        }
    }
    return 1;
}

static void observe_objects(void)
{
    const uint32_t *size = dlsym(RTLD_DEFAULT, "_thread_db_sizeof_pthread");
    struct link_map *map;
    Dl_info info;

    glro = rtld_object("_rtld_global_ro", &facts.glro_size);
    gl = rtld_object("_rtld_global", &facts.gl_size);
    REQUIRE(size != NULL && *size % 8 == 0 && *size <= SCAN_THREAD_BYTES);
    facts.pthread_size = *size;
    (void)dl_iterate_phdr(visit_object, dlsym(RTLD_DEFAULT, "getpid"));
    REQUIRE(glro_slot_count != 0 && glro_slot_count < MAX_SLOTS);
    /* Namespace zero's list of objects starts _rtld_global. */
    map = (struct link_map *)read_word(gl);
    REQUIRE(map != NULL && map->l_ld == _DYNAMIC);
    REQUIRE(dladdr(dlsym(RTLD_DEFAULT, "getpid"), &info) != 0);
    for (libc_map = map; libc_map; libc_map = libc_map->l_next)
        if (libc_map->l_addr == (uintptr_t)info.dli_fbase)
            break;
    REQUIRE(libc_map != NULL);
    self = (uint8_t *)pthread_self();
#if defined(__aarch64__)
    REQUIRE(thread_pointer() - (uintptr_t)self == facts.pthread_size);
#else
    REQUIRE(thread_pointer() == (uintptr_t)self);
#endif
}

/* ---- _rtld_global_ro --------------------------------------------------- */

static int page_size_altered(void)
{
    return getpagesize() == PROBE_VALUE;
}

static int signal_stack_altered(void)
{
    return sysconf(SC_MINSIGSTKSZ_) == PROBE_VALUE;
}

static int (*profile_frequency)(void);

static int clock_tick_altered(void)
{
    return profile_frequency() == PROBE_VALUE;
}

static const word planted_auxv[] = { 9999, PROBE_VALUE, AT_NULL, 0 };

static int auxv_altered(void)
{
    return getauxval(9999) == PROBE_VALUE;
}

static int hwcap_altered(void)
{
    return getauxval(AT_HWCAP) == PROBE_VALUE;
}

static int hwcap2_altered(void)
{
    return getauxval(AT_HWCAP2) == PROBE_VALUE;
}

static int (*find_object)(void *, void *);

static int planted_find_object(void *address, void *result)
{
    return address == &facts && result == altered ? PROBE_VALUE : 0;
}

static int find_object_altered(void)
{
    return find_object(&facts, altered) == PROBE_VALUE;
}

static size_t (*minimum_stack)(const pthread_attr_t *);
static size_t expected_growth;

static int static_tls_altered(void)
{
    union thread_attributes attributes;

    return pthread_attr_init(&attributes.host) == 0 &&
           minimum_stack(&attributes.host) - shared[0] == expected_growth;
}

static size_t round_up(size_t value, size_t alignment)
{
    return (value + alignment - 1) / alignment * alignment;
}

static void observe_static_tls(void)
{
    union thread_attributes attributes;
    word size, alignment, large = 1U << 20;

    minimum_stack = dlsym(RTLD_DEFAULT, "__pthread_get_minstack");
    REQUIRE(minimum_stack != NULL &&
            pthread_attr_init(&attributes.host) == 0);
    shared[0] = minimum_stack(&attributes.host);
    for (size_t offset = 0; offset + sizeof(word) <= facts.glro_size;
         offset += sizeof(word)) {
        pid_t child;

        /* The page size and signal stack enter the same sum. */
        size = read_word(glro + offset);
        if (size == 0 || size > (16U << 20) ||
            offset == facts.glro_pagesize ||
            offset == facts.glro_minsigstacksize)
            continue;
        child = disposable_child();
        if (child == 0) {
            /* A multiple of any alignment in use adds exactly itself. */
            expected_growth = large;
            memcpy(altered, glro, facts.glro_size);
            size += large;
            memcpy(altered + offset, &size, sizeof(size));
            show_altered_glro();
            leave(static_tls_altered() ? 0 : 1);
        }
        if (!wait_for(child))
            continue;
        REQUIRE(facts.glro_tls_static_size == 0);
        facts.glro_tls_static_size = (uint32_t)offset;
    }
    REQUIRE(facts.glro_tls_static_size != 0);
    size = read_word(glro + facts.glro_tls_static_size);
    for (size_t offset = 0; offset + sizeof(word) <= facts.glro_size;
         offset += sizeof(word)) {
        pid_t child;

        alignment = read_word(glro + offset);
        if (offset == facts.glro_tls_static_size || alignment == 0 ||
            offset == facts.glro_pagesize ||
            offset == facts.glro_minsigstacksize ||
            (alignment & (alignment - 1)) != 0 || alignment > 65536)
            continue;
        child = disposable_child();
        if (child == 0) {
            expected_growth =
                round_up(size, large) - round_up(size, alignment);
            memcpy(altered, glro, facts.glro_size);
            memcpy(altered + offset, &large, sizeof(large));
            show_altered_glro();
            leave(static_tls_altered() ? 0 : 1);
        }
        if (!wait_for(child))
            continue;
        REQUIRE(facts.glro_tls_static_align == 0);
        facts.glro_tls_static_align = (uint32_t)offset;
    }
    REQUIRE(facts.glro_tls_static_align != 0);
}

/* struct dlfcn_hook, through which libc's dynamic loading functions are
 * redirected.  Each planted member records that it was the one called. */
enum { DLOPEN, DLCLOSE, DLSYM, DLVSYM, DLERROR, DLADDR, DLADDR1, DLINFO,
       DLMOPEN, LIBC_DLOPEN_MODE, LIBC_DLSYM, LIBC_DLVSYM, LIBC_DLCLOSE,
       HOOK_MEMBERS };

/* libc calls back from functions which compilers assume never do. */
static volatile word hook_calls, hook_call_count;

/* Stands in for each function of the unwinder. */
static int unwinder_member(void)
{
    return 0;
}

static word hook_called(unsigned int member)
{
    hook_calls = hook_calls << 4 | member;
    hook_call_count++;
    if (member == LIBC_DLOPEN_MODE)
        return PROBE_VALUE;
    return member == LIBC_DLSYM ? (word)unwinder_member : 0;
}

#define HOOK_MEMBER(number)                                                  \
    static word hook_member_##number(void) { return hook_called(number); }
HOOK_MEMBER(0) HOOK_MEMBER(1) HOOK_MEMBER(2) HOOK_MEMBER(3) HOOK_MEMBER(4)
HOOK_MEMBER(5) HOOK_MEMBER(6) HOOK_MEMBER(7) HOOK_MEMBER(8) HOOK_MEMBER(9)
HOOK_MEMBER(10) HOOK_MEMBER(11) HOOK_MEMBER(12) HOOK_MEMBER(13)
HOOK_MEMBER(14) HOOK_MEMBER(15)

static word (*const planted_hook[16])(void) = {
    hook_member_0, hook_member_1, hook_member_2, hook_member_3,
    hook_member_4, hook_member_5, hook_member_6, hook_member_7,
    hook_member_8, hook_member_9, hook_member_10, hook_member_11,
    hook_member_12, hook_member_13, hook_member_14, hook_member_15,
};

static int calls_member(word member)
{
    int matched = hook_call_count == 1 && hook_calls == member;

    hook_calls = 0;
    hook_call_count = 0;
    return matched;
}

static int (*libc_backtrace)(void **, int);

static int dlfcn_redirected(void)
{
    static char name[] = "";
    void *result = NULL;
    Dl_info info;

    (void)dladdr(name, &info);
    if (!calls_member(DLADDR))
        return 0;
    (void)glibc_dladdr1(name, &info, &result, DL_LINKMAP_);
    if (!calls_member(DLADDR1))
        return 0;
    (void)dlopen(name, RTLD_NOW);
    if (!calls_member(DLOPEN))
        return 0;
    (void)glibc_dlmopen(0, name, RTLD_NOW);
    if (!calls_member(DLMOPEN))
        return 0;
    (void)dlsym(name, "x");
    if (!calls_member(DLSYM))
        return 0;
    (void)glibc_dlvsym(name, "x", "y");
    if (!calls_member(DLVSYM))
        return 0;
    (void)glibc_dlinfo(name, DI_LMID_, &result);
    if (!calls_member(DLINFO))
        return 0;
    (void)dlclose(name);
    if (!calls_member(DLCLOSE))
        return 0;
    (void)dlerror();
    if (!calls_member(DLERROR))
        return 0;
    /* libc loads its unwinder through two members of its own. */
    (void)libc_backtrace(&result, 1);
    if (hook_call_count < 2 || hook_call_count > 16 ||
        hook_calls >> (4 * (hook_call_count - 1)) != LIBC_DLOPEN_MODE)
        return 0;
    for (word i = 0; i + 1 < hook_call_count; i++)
        if ((hook_calls >> (4 * i) & 15) != LIBC_DLSYM)
            return 0;
    return 1;
}

/* 2.34 consults the hook only while another word, which a running ld.so has
 * always set, is zero.  Find that word first, with the hook in every place
 * it could be. */
static uint32_t find_hook(void)
{
    const word planted = (word)planted_hook;
    uint32_t hook = find_field(planted, sizeof(word), dlfcn_redirected);
    uint32_t active = DLFRZ_GLIBC_FACT_ABSENT;

    facts.glro_rtld_active = DLFRZ_GLIBC_FACT_ABSENT;
    if (hook != DLFRZ_GLIBC_FACT_ABSENT)
        return hook;
    for (uint32_t offset = 0; offset < facts.glro_size;
         offset += sizeof(word)) {
        pid_t child;

        if (read_word(glro + offset) == 0)
            continue;
        child = disposable_child();
        if (child == 0) {
            memcpy(altered, glro, facts.glro_size);
            for (uint32_t i = 0; i < facts.glro_size; i += sizeof(word))
                if (read_word(altered + i) == 0)
                    memcpy(altered + i, &planted, sizeof(planted));
            memset(altered + offset, 0, sizeof(word));
            show_altered_glro();
            leave(dlfcn_redirected() ? 0 : 1);
        }
        if (!wait_for(child))
            continue;
        REQUIRE(active == DLFRZ_GLIBC_FACT_ABSENT);
        active = offset;
    }
    if (active == DLFRZ_GLIBC_FACT_ABSENT)
        return active;
    facts.glro_rtld_active = active;
    cleared = active;
    hook = find_field(planted, sizeof(word), dlfcn_redirected);
    cleared = DLFRZ_GLIBC_FACT_ABSENT;
    return hook;
}

#if defined(__x86_64__)
static const uint16_t *public_fpu_control;

static uint16_t fpu_control(void)
{
    uint16_t value;

    __asm__ volatile("fnstcw %0" : "=m"(value));
    return value;
}

/* _init_first installs __fpu_control when the kernel's word differs. */
static int fpu_control_installed(void)
{
    const ElfW(Dyn) *dynamic = libc_map->l_ld;
    void (**functions)(int, char **, char **) = NULL;
    static char *none[1];
    uint16_t other = (uint16_t)(*public_fpu_control ^ 0x100);
    size_t count = 0;

    for (; dynamic->d_tag != DT_NULL; dynamic++) {
        if (dynamic->d_tag == DT_INIT_ARRAY)
            functions = (void *)(libc_map->l_addr + dynamic->d_un.d_ptr);
        if (dynamic->d_tag == DT_INIT_ARRAYSZ)
            count = dynamic->d_un.d_val / sizeof(*functions);
    }
    __asm__ volatile("fldcw %0" : : "m"(other));
    for (size_t i = 0; functions && i < count; i++)
        functions[i](0, none, none);
    return fpu_control() == *public_fpu_control;
}
#endif

static void observe_glro(void)
{
    facts.glro_pagesize = find_field(PROBE_VALUE, sizeof(word),
                                     page_size_altered);
    facts.glro_minsigstacksize = find_field(PROBE_VALUE, sizeof(word),
                                            signal_stack_altered);
    profile_frequency = dlsym(RTLD_DEFAULT, "__profile_frequency");
    REQUIRE(profile_frequency != NULL);
    facts.glro_clktck = find_field(PROBE_VALUE, sizeof(int),
                                   clock_tick_altered);
    facts.glro_auxv = find_field((word)planted_auxv, sizeof(word),
                                 auxv_altered);
    facts.glro_hwcap = find_field(PROBE_VALUE, sizeof(word), hwcap_altered);
    facts.glro_hwcap2 = find_field(PROBE_VALUE, sizeof(word),
                                   hwcap2_altered);
    REQUIRE(facts.glro_pagesize != DLFRZ_GLIBC_FACT_ABSENT &&
            facts.glro_minsigstacksize != DLFRZ_GLIBC_FACT_ABSENT &&
            facts.glro_clktck != DLFRZ_GLIBC_FACT_ABSENT &&
            facts.glro_auxv != DLFRZ_GLIBC_FACT_ABSENT &&
            facts.glro_hwcap != DLFRZ_GLIBC_FACT_ABSENT &&
            facts.glro_hwcap2 != DLFRZ_GLIBC_FACT_ABSENT);

    facts.glro_find_object = DLFRZ_GLIBC_FACT_ABSENT;
    find_object = dlsym(RTLD_DEFAULT, "_dl_find_object");
    /* RHEL 9's 2.34 has ld.so export its part of this function instead. */
    if (find_object &&
        !dlsym(RTLD_DEFAULT, "__dl_find_object_internal")) {
        facts.glro_find_object = find_field(
            (word)planted_find_object, sizeof(word), find_object_altered);
        REQUIRE(facts.glro_find_object != DLFRZ_GLIBC_FACT_ABSENT);
    }

    libc_backtrace = dlsym(RTLD_DEFAULT, "backtrace");
    REQUIRE(libc_backtrace != NULL);
    facts.glro_dlfcn_hook = find_hook();
    REQUIRE(facts.glro_dlfcn_hook != DLFRZ_GLIBC_FACT_ABSENT);
    observe_static_tls();

    facts.glro_fpu_control = DLFRZ_GLIBC_FACT_ABSENT;
    facts.glro_cpuid_7 = DLFRZ_GLIBC_FACT_ABSENT;
#if defined(__x86_64__)
    public_fpu_control = dlsym(RTLD_DEFAULT, "__fpu_control");
    REQUIRE(public_fpu_control != NULL && *public_fpu_control != 0 &&
            fpu_control() == *public_fpu_control);
    facts.fpu_control = *public_fpu_control;
    facts.glro_fpu_control = find_field(PROBE_VALUE & 0xffff,
                                        sizeof(uint16_t),
                                        fpu_control_installed);
    REQUIRE(facts.glro_fpu_control != DLFRZ_GLIBC_FACT_ABSENT);
    {
        const uint8_t *(*leaf)(unsigned int) =
            dlsym(RTLD_DEFAULT, "__x86_get_cpuid_feature_leaf");
        const uint8_t *entry = leaf ? leaf(1) : NULL;

        /* The public numbering puts CPUID leaf 7 second. */
        if (entry && (size_t)(entry - glro) < facts.glro_size)
            facts.glro_cpuid_7 = (uint32_t)(entry - glro);
    }
#endif
}

/* ---- _rtld_global and struct pthread ----------------------------------- */

static volatile int parked, released, parked_tid;

static void *parked_thread(void *unused)
{
    (void)unused;
    parked_tid = (int)syscall(SYS_gettid);
    __atomic_store_n(&parked, 1, __ATOMIC_SEQ_CST);
    while (!__atomic_load_n(&released, __ATOMIC_SEQ_CST))
        syscall(SYS_sched_yield);
    /* Only the kernel acts on this thread's exit. */
    for (;;)
        syscall(SYS_exit, 0);
    return NULL;
}

static void *brief_thread(void *unused)
{
    return unused;
}

static int in_rseq_record(uint32_t offset)
{
    return facts.rseq_storage == DLFRZ_GLIBC_FACT_RSEQ_PRIVATE &&
           offset - facts.thread_rseq < 32;
}

static void *describe_thread(void *copy)
{
    memcpy(copy, (const void *)pthread_self(), facts.pthread_size);
    return NULL;
}

/* A thread's stack is freed with it unless it is marked as the program's, as
 * the main thread's is too.  ORDINARY is a thread on a stack of glibc's. */
static void observe_user_stack(const uint8_t *ordinary)
{
    static uint8_t copy[SCAN_THREAD_BYTES];
    union thread_attributes attributes;
    pthread_t thread;
    int found = 0;
    void *stack = mmap(NULL, PROBE_STACK_SIZE, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    REQUIRE(stack != MAP_FAILED &&
            pthread_attr_init(&attributes.host) == 0 &&
            pthread_attr_setstack(&attributes.host, stack,
                                  PROBE_STACK_SIZE) == 0 &&
            pthread_create(&thread, &attributes.host, describe_thread,
                           copy) == 0 &&
            pthread_join(thread, NULL) == 0);
    for (uint32_t i = facts.thread_keys; i < facts.pthread_size; i++) {
        if (copy[i] == 0 || copy[i] > 2 || copy[i] != self[i] ||
            copy[i] == ordinary[i] || in_rseq_record(i))
            continue;
        facts.thread_user_stack = i;
        facts.user_stack = copy[i];
        found++;
    }
    REQUIRE(found == 1);
}

/* The list head whose only member is in THREAD. */
static uint32_t find_list(const uint8_t *thread, uint32_t *member)
{
    uint32_t found = DLFRZ_GLIBC_FACT_ABSENT;

    for (uint32_t i = 0; i + 2 * sizeof(word) <= facts.gl_size;
         i += sizeof(word)) {
        word next = read_word(gl + i);

        if (next != read_word(gl + i + sizeof(word)) ||
            next - (word)thread >= facts.pthread_size)
            continue;
        REQUIRE(found == DLFRZ_GLIBC_FACT_ABSENT);
        found = i;
        *member = (uint32_t)(next - (word)thread);
    }
    REQUIRE(found != DLFRZ_GLIBC_FACT_ABSENT);
    return found;
}

static void observe_threads(void)
{
    static uint8_t before[SCAN_THREAD_BYTES];
    uint32_t members[3];
    pthread_t other, brief;
    int found = 0;

    REQUIRE(pthread_create(&other, NULL, parked_thread, NULL) == 0);
    while (!__atomic_load_n(&parked, __ATOMIC_SEQ_CST))
        syscall(SYS_sched_yield);
    REQUIRE(pthread_create(&brief, NULL, brief_thread, NULL) == 0 &&
            pthread_join(brief, NULL) == 0);
    facts.gl_stack_user = find_list(self, &members[0]);
    facts.gl_stack_used = find_list((const uint8_t *)other, &members[1]);
    facts.gl_stack_cache = find_list((const uint8_t *)brief, &members[2]);
    REQUIRE(members[0] == members[1] && members[0] == members[2]);
    facts.thread_list = members[0];

    memcpy(before, (const void *)other, facts.pthread_size);
    observe_user_stack(before);
    __atomic_store_n(&released, 1, __ATOMIC_SEQ_CST);
    while (syscall(SYS_tgkill, getpid(), parked_tid, 0) == 0)
        syscall(SYS_sched_yield);
    for (uint32_t i = 0; i < facts.pthread_size; i += sizeof(uint32_t)) {
        const uint8_t *now = (const uint8_t *)other + i;

        if (read_u32(before + i) == read_u32(now) || in_rseq_record(i))
            continue;
        REQUIRE(read_u32(now) == 0);
        facts.thread_clear_tid = i;
        found++;
    }
    REQUIRE(found == 1);
    facts.initial_state = read_u32(self + facts.thread_clear_tid);
    REQUIRE(facts.initial_state != 0);
    /* Earlier releases use the thread ID itself, which is no constant. */
    if (facts.initial_state == (uint32_t)syscall(SYS_gettid))
        facts.initial_state = 0;
}

/* The kernel's list of robust mutexes, and thread-specific data. */
static void observe_main_thread(void)
{
    uint8_t *head = NULL;
    size_t size = 0;
    static uint8_t before[SCAN_THREAD_BYTES];
    pthread_key_t key;
    int found = 0;

    /* An empty list, the way back to it, and the distance from an entry to
     * its mutex, which is what the loader will store there itself. */
    for (uint32_t i = sizeof(word); i + 2 * sizeof(word) <=
                                        facts.pthread_size;
         i += sizeof(word)) {
        if (read_word(self + i) != (word)(self + i) ||
            read_word(self + i - sizeof(word)) != (word)(self + i) ||
            read_word(self + i + sizeof(word)) != (word)-32)
            continue;
        facts.thread_robust_head = i;
        found++;
    }
    REQUIRE(found == 1);
    /* Not every emulator can tell. */
    REQUIRE(syscall(SYS_get_robust_list, 0, &head, &size) != 0 ||
            head == self + facts.thread_robust_head);

    found = 0;
    REQUIRE(pthread_key_create(&key, NULL) == 0 && key < 32);
    memcpy(before, self, facts.pthread_size);
    REQUIRE(pthread_setspecific(key, altered) == 0);
    for (uint32_t i = 0; i < facts.pthread_size; i += sizeof(word)) {
        if (read_word(self + i) == read_word(before + i) ||
            read_word(self + i) != (word)altered)
            continue;
        facts.thread_key_block =
            i - (uint32_t)((2 * key + 1) * sizeof(word));
        found++;
    }
    REQUIRE(found == 1 && facts.thread_key_block < facts.pthread_size);
    found = 0;
    for (uint32_t i = 0; i < facts.pthread_size; i += sizeof(word)) {
        if (read_word(self + i) != (word)(self + facts.thread_key_block))
            continue;
        facts.thread_keys = i;
        found++;
    }
    REQUIRE(found == 1 && pthread_key_delete(key) == 0);
}

/* Whether the kernel lists the page at ADDRESS as executable. */
static int listed_executable(uintptr_t address)
{
    static char text[4096];
    uintptr_t bound[2] = { 0, 0 };
    int fd = (int)syscall(SYS_openat, -100, "/proc/self/maps", 0, 0);
    int field = 0, result = 0;
    long size;

    /* begin-end rwxp ... */
    while (fd >= 0 && (size = syscall(SYS_read, fd, text, sizeof(text))) > 0) {
        for (long i = 0; i < size; i++) {
            char c = text[i];

            if (c == '\n') {
                field = 0;
                bound[0] = bound[1] = 0;
            } else if (field < 2 && (c == '-' || c == ' ')) {
                field++;
            } else if (field < 2) {
                bound[field] = bound[field] * 16 +
                               (uintptr_t)(c <= '9' ? c - '0' : c - 'a' + 10);
            } else if (field++ == 4 && address >= bound[0] &&
                       address < bound[1]) {
                result = c == 'x';
            }
        }
    }
    if (fd >= 0)
        syscall(SYS_close, fd);
    return result;
}

/* Not every system lets a stack be executed, but each shows what was asked
 * for. */
static void *inspect_stack(void *unused)
{
    shared[1] = (word)listed_executable((uintptr_t)&unused);
    return unused;
}

/* The word which, given every permission, makes thread stacks executable. */
static int stacks_executable(uint32_t offset)
{
    pid_t child;

    shared[1] = 0;
    child = disposable_child();
    if (child == 0) {
        uint32_t everything = 7;
        union thread_attributes attributes;
        pthread_t thread;

        if (offset != DLFRZ_GLIBC_FACT_ABSENT) {
            if (!make_writable(gl + offset, sizeof(everything)))
                leave(1);
            memcpy(gl + offset, &everything, sizeof(everything));
        }
        /* Too large to be served by an earlier thread's stack. */
        if (pthread_attr_init(&attributes.host) != 0 ||
            pthread_attr_setstacksize(&attributes.host,
                                      4 * PROBE_STACK_SIZE) != 0)
            leave(1);
        shared[3] = (word)pthread_create(&thread, &attributes.host,
                                         inspect_stack, NULL);
        if (shared[3] != 0 || pthread_join(thread, NULL) != 0)
            leave(1);
        leave(0);
    }
    return wait_for(child) && shared[1] == 1;
}

static void observe_stack_flags(void)
{
    int found = 0;

    REQUIRE(!stacks_executable(DLFRZ_GLIBC_FACT_ABSENT));
    for (uint32_t i = 0; i + sizeof(uint32_t) <= facts.gl_size;
         i += sizeof(uint32_t)) {
        uint32_t value = read_u32(gl + i);

        /* PF_R | PF_W, or in later releases PROT_READ | PROT_WRITE. */
        if (value != 6 && value != 3)
            continue;
        if (!stacks_executable(i)) {
            if (shared[3] != 0)
                seen_error = (int)shared[3];
            continue;
        }
        facts.gl_stack_flags = i;
        facts.stack_flags = value;
        found++;
    }
    seen = found;
    REQUIRE(found == 1);
}

static int (*alloca_cutoff)(size_t);

/* A quarter of the thread's stack size limits its use of alloca. */
static void observe_stack_size(void)
{
    int found = 0;

    alloca_cutoff = dlsym(RTLD_DEFAULT, "__libc_alloca_cutoff");
    REQUIRE(alloca_cutoff != NULL && alloca_cutoff(2000));
    for (uint32_t i = 0; i < facts.pthread_size; i += sizeof(word)) {
        word saved = read_word(self + i), small = 4000;
        int limited;

        if (in_rseq_record(i))
            continue;
        memcpy(self + i, &small, sizeof(small));
        limited = !alloca_cutoff(2000) && alloca_cutoff(900);
        memcpy(self + i, &saved, sizeof(saved));
        if (!limited)
            continue;
        facts.thread_stack_size = i;
        found++;
    }
    REQUIRE(found == 1);
}

/* The kernel may refresh the record at any time, so one success decides. */
static int reads_cpu_from(uint8_t *record, ptrdiff_t *published,
                          ptrdiff_t offset)
{
    pid_t child = disposable_child();

    if (child == 0) {
        uint32_t cpu = PROBE_VALUE;

        if (published) {
            if (!make_writable(published, sizeof(*published)))
                leave(1);
            *published = offset;
        }
        for (int i = 0; i < 1000; i++) {
            memcpy(record + 4, &cpu, sizeof(cpu));
            if (sched_getcpu() == PROBE_VALUE)
                leave(0);
        }
        leave(1);
    }
    return wait_for(child);
}

/* Whether the calling thread registered RECORD with the kernel, or marked it
 * as refused by a kernel without the system call. */
static void *check_registration(void *offset)
{
    uint8_t *record = (uint8_t *)pthread_self() + (uintptr_t)offset;

    if (syscall(SYS_rseq_, record, 32, 1, RSEQ_SIGNATURE) == 0 ||
        (errno == ENOSYS && read_u32(record + 4) == (uint32_t)-2))
        shared[3] = 1;
    return NULL;
}

static void observe_rseq(void)
{
    ptrdiff_t *published = dlsym(RTLD_DEFAULT, "__rseq_offset");
    static uint8_t planted[32] __attribute__((aligned(32)));
    uint8_t *tp = (uint8_t *)thread_pointer();
    uint8_t *record;

    facts.thread_rseq = DLFRZ_GLIBC_FACT_ABSENT;
    if (!published)
        return;
    record = tp + *published;
    if (!reads_cpu_from(record, NULL, 0)) {
        /* 2.38 asks the vDSO, yet every thread still has a record. */
        pthread_t thread;

        REQUIRE((size_t)(record - self) < facts.pthread_size);
        shared[3] = 0;
        REQUIRE(pthread_create(&thread, NULL, check_registration,
                               (void *)(record - self)) == 0 &&
                pthread_join(thread, NULL) == 0 && shared[3] == 1);
    } else if (reads_cpu_from(planted, published, planted - tp)) {
        facts.rseq_storage = DLFRZ_GLIBC_FACT_RSEQ_PUBLIC;
        return;
    }
    REQUIRE((size_t)(record - self) < facts.pthread_size);
    facts.rseq_storage = DLFRZ_GLIBC_FACT_RSEQ_PRIVATE;
    facts.thread_rseq = (uint32_t)(record - self);
}

#if defined(__x86_64__)
/* Offsets which compilers and the ABI fix, and glibc's own pointer guard,
 * which left the thread control block in later releases. */
static void observe_control_block(void)
{
    int (*save)(word *, int) = dlsym(RTLD_DEFAULT, "__sigsetjmp");
    /* Declared const, so a direct call could be moved. */
    pthread_t (*volatile get_self)(void) = pthread_self;
    /* Eight registers, then the signal mask. */
    static word saved[2][64];
    pid_t child;

    REQUIRE(save != NULL);
    shared[2] = 0;
    child = disposable_child();
    if (child == 0) {
        word other = (word)altered;

        for (int i = 0; i < 2; i++) {
            __asm__ volatile("" : : : "memory");
            (void)save(saved[i], 0);
            __asm__ volatile("xorq %0,%%fs:0x30" : : "r"(other) : "memory");
        }
        /* The stack pointer: the same in both calls, and always mangled. */
        shared[2] = ((word *)(void *)saved[0])[6] !=
                    ((word *)(void *)saved[1])[6];
        __asm__ volatile("movq %0,%%fs:0x10" : : "r"(other) : "memory");
        leave(get_self() == (pthread_t)other ? 0 : 1);
    }
    REQUIRE(wait_for(child));
    facts.guard_in_tcb = (uint32_t)shared[2];
    REQUIRE(facts.guard_in_tcb ||
            dlsym(RTLD_DEFAULT, "__pointer_chk_guard") != NULL);
}
#endif

/* ---- struct link_map --------------------------------------------------- */

static void planted_destructor(void *unused)
{
    (void)unused;
}

static void observe_link_map(void)
{
    int (*add)(void (*)(void *), void *, void *) =
        dlsym(RTLD_DEFAULT, "__cxa_thread_atexit_impl");
    void (*call)(void) = dlsym(RTLD_DEFAULT, "__call_tls_dtors");
    const word *map = (const word *)read_word(gl);
    static word before[LINK_MAP_SCAN / sizeof(word)];
    size_t words = 0;
    int found = 0;

    REQUIRE(add != NULL && call != NULL);
    while (words < LINK_MAP_SCAN / sizeof(word) &&
           peek(&before[words], &map[words], sizeof(word)))
        words++;
    REQUIRE(add(planted_destructor, NULL, &facts) == 0);
    for (size_t i = 0; i < words; i++) {
        if (map[i] != before[i] + 1)
            continue;
        facts.map_tls_dtor_count = (uint32_t)(i * sizeof(word));
        found++;
    }
    REQUIRE(found == 1);
    call();
    REQUIRE(map[facts.map_tls_dtor_count / sizeof(word)] ==
            before[facts.map_tls_dtor_count / sizeof(word)]);
}

/* ---- indirect functions ------------------------------------------------ */

#if defined(__aarch64__)
static uint32_t resolver_args_size;

static int indirect_target(void)
{
    return 1;
}

__attribute__((used, noinline))
static int (*resolve_indirect(uint64_t hwcap, const uint64_t *args))(void)
{
    if (hwcap & (UINT64_C(1) << 62))
        resolver_args_size = (uint32_t)args[0];
    return indirect_target;
}

/* Compilers for musl refuse the ifunc attribute. */
__asm__(".hidden indirect\n"
        ".globl indirect\n"
        ".type indirect, %gnu_indirect_function\n"
        ".set indirect, resolve_indirect\n");
__attribute__((visibility("hidden"))) int indirect(void);
#endif

__attribute__((visibility("hidden"), used, noreturn))
void observer_main(void)
{
    const char *bytes = (const char *)&facts;
    size_t left = sizeof(facts);

    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(shared != MAP_FAILED);
    facts.version = DLFRZ_GLIBC_FACTS_VERSION;
    page = (uintptr_t)getpagesize();
    observe_objects();
    observe_link_map();
    observe_rseq();
#if defined(__x86_64__)
    observe_control_block();
#endif
#if defined(__aarch64__)
    REQUIRE(indirect() == 1 && resolver_args_size >= 16);
    facts.ifunc_args_size = resolver_args_size;
#endif
    observe_stack_size();
    observe_main_thread();
    observe_glro();
    observe_threads();
    observe_stack_flags();
    while (left != 0) {
        long written = syscall(SYS_write, 1, bytes, left);

        REQUIRE(written > 0);
        bytes += written;
        left -= (size_t)written;
    }
    leave(0);
}
