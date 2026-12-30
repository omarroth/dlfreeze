/*
 * Learns the private facts the direct loader needs about a musl build.
 *
 * The packer runs this program under the target's own dynamic linker, so on
 * entry the process has been initialized by the real implementation.  Each
 * fact is then established by effect: a field is the one which changes when
 * the public operation owning it is called, and a variable is the one which,
 * when altered in a disposable child, alters what pthread_create does.
 * Nothing here depends on the compiler, its options, or the order of fields.
 *
 * Exactly one candidate must show the effect.  None or several is a failure,
 * reported by exiting without output, and the packer then uses extraction.
 */
#include <errno.h>
#include <link.h>
#include <locale.h>
#include <pthread.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "musl_facts.h"

typedef uintptr_t word;

#define WORDS(bytes) ((bytes) / sizeof(word))
#define THREAD_SCAN_BYTES 1024U
#define PTHREAD_SIZE_MIN  64U
#define FAKE_OFFSET_1     0x40U
#define FAKE_OFFSET_2     0x80U
#define MAX_WRITABLE      8
#define PR_SET_PDEATHSIG_ 1
#define PR_SET_DUMPABLE_ 4
#define PR_GET_TID_ADDRESS_ 40

#if defined(__x86_64__)
#define TLS_BELOW_TP 1
__asm__(".text\n.globl _start\n.hidden _start\n.type _start,@function\n"
        "_start:\n\txor %ebp,%ebp\n\tmov %rsp,%rdi\n\tand $-16,%rsp\n"
        "\tcall observer_main\n\thlt\n");
#elif defined(__aarch64__)
#define TLS_BELOW_TP 0
__asm__(".text\n.globl _start\n.hidden _start\n.type _start,%function\n"
        "_start:\n\tmov x29,#0\n\tmov x0,sp\n\tand sp,x0,#-16\n"
        "\tbl observer_main\n\tbrk #0\n");
#else
#error unsupported architecture
#endif

extern void *__tls_get_addr(size_t *);
extern int *__errno_location(void);
extern int __libc_start_main(int (*)(int, char **, char **), int, char **,
                             void (*)(void), void (*)(void), void (*)(void));
extern char **__environ;
extern char *program_invocation_name;
extern uintptr_t __stack_chk_guard __attribute__((weak));

/* One planted TLS module with a recognizable size and alignment. */
static _Thread_local volatile char planted_data[24]
    __attribute__((aligned(64), used)) = { 1 };
static _Thread_local volatile char planted_bss[200] __attribute__((used));

struct tls_node {
    struct tls_node *next;
    void *image;
    size_t len, size, align, offset;
};

static struct dlfrz_musl_facts facts;
static uintptr_t libc_base;
static struct { uintptr_t begin, end; } writable[MAX_WRITABLE];
static size_t writable_count;
static struct tls_node planted;
static word *self;
static word entry_words[WORDS(THREAD_SCAN_BYTES)];
static size_t thread_words;
static char **real_envp;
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

__attribute__((noreturn)) static void fail(int line)
{
    char text[] = "musl observer: line 00000\n";

    for (size_t i = sizeof(text) - 3; line != 0; i--, line /= 10)
        text[i] = (char)('0' + line % 10);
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
static int peek(void *to, uintptr_t from, size_t size)
{
    static int fds[2] = { -1, -1 };

    if (fds[0] < 0 && syscall(SYS_pipe2, fds, 0) != 0)
        return 0;
    if (syscall(SYS_write, fds[1], from, size) != (long)size)
        return 0;
    return syscall(SYS_read, fds[0], to, size) == (long)size;
}

static int visit_object(struct dl_phdr_info *info, size_t size, void *data)
{
    uintptr_t known = (uintptr_t)pthread_self;
    uintptr_t own = (uintptr_t)&facts;
    const ElfW(Phdr) *tls = NULL;
    int is_libc = 0, is_own = 0;

    (void)size;
    (void)data;
    for (int i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *phdr = &info->dlpi_phdr[i];
        uintptr_t begin = info->dlpi_addr + phdr->p_vaddr;

        if (phdr->p_type == PT_TLS)
            tls = phdr;
        if (phdr->p_type != PT_LOAD)
            continue;
        is_libc |= known - begin < phdr->p_memsz;
        is_own |= own - begin < phdr->p_memsz;
    }
    if (is_libc) {
        libc_base = info->dlpi_addr;
        for (int i = 0; i < info->dlpi_phnum; i++) {
            const ElfW(Phdr) *phdr = &info->dlpi_phdr[i];

            if (phdr->p_type != PT_LOAD || !(phdr->p_flags & PF_W))
                continue;
            if (writable_count == MAX_WRITABLE)
                return 1;
            writable[writable_count].begin = info->dlpi_addr + phdr->p_vaddr;
            writable[writable_count].end =
                writable[writable_count].begin + phdr->p_memsz;
            writable_count++;
        }
    }
    if (is_own && tls) {
        planted.image = (void *)(info->dlpi_addr + tls->p_vaddr);
        planted.len = tls->p_filesz;
        planted.size = tls->p_memsz;
        planted.align = tls->p_align;
    }
    return 0;
}

static int in_libc_data(uintptr_t address, size_t size)
{
    for (size_t i = 0; i < writable_count; i++)
        if (address >= writable[i].begin && address < writable[i].end &&
            size <= writable[i].end - address)
            return 1;
    return 0;
}

/* The main thread descriptor can itself live in libc's data. */
static int in_main_thread(uintptr_t address)
{
    return address - (uintptr_t)self < thread_words * sizeof(word);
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
    pid_t child = (pid_t)syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0);

    REQUIRE(child >= 0);
    if (child == 0) {
        struct { long interval[2], value[2]; } limit = {{0, 0}, {2, 0}};

        static const int faults[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE,
                                      SIGTRAP, SIGABRT };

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

static volatile int parked_tids;
static volatile int parked_tid[2];

static void *parked_thread(void *slot)
{
    if (slot)
        *(volatile int *)slot = (int)syscall(SYS_gettid);
    __atomic_fetch_add(&parked_tids, 1, __ATOMIC_SEQ_CST);
    for (;;)
        syscall(SYS_ppoll, NULL, 0, NULL, NULL, 0);
    return NULL;
}

/* ---- struct pthread ---------------------------------------------------- */

static void observe_main_thread(void)
{
    size_t index[2] = { 1, 0 };
    uintptr_t block = (uintptr_t)__tls_get_addr(index);
    uintptr_t tp = thread_pointer();
    int found = 0;

    self = (word *)pthread_self();
    REQUIRE((uintptr_t)self <= tp && tp - (uintptr_t)self < 4096);
    facts.tp_self_delta = (uint32_t)(tp - (uintptr_t)self);
    REQUIRE(self[0] == (word)self);
    thread_words = WORDS(TLS_BELOW_TP ? THREAD_SCAN_BYTES
                                      : facts.tp_self_delta);
    REQUIRE(thread_words >= WORDS(PTHREAD_SIZE_MIN) &&
            thread_words <= WORDS(THREAD_SCAN_BYTES));
    for (size_t i = 0; i < thread_words; i++) {
        if (!peek(&entry_words[i], (uintptr_t)&self[i], sizeof(word))) {
            thread_words = i;
            break;
        }
    }
    REQUIRE(thread_words >= WORDS(PTHREAD_SIZE_MIN));

    facts.thread_errno =
        (uint32_t)((uintptr_t)__errno_location() - (uintptr_t)self);
    REQUIRE(facts.thread_errno < thread_words * sizeof(word));

    for (size_t i = 1; i < thread_words; i++) {
        word dtv[2];

        if (entry_words[i] % sizeof(word) != 0 ||
            !peek(dtv, entry_words[i], sizeof(dtv)) ||
            dtv[0] != 1 || dtv[1] != block)
            continue;
        facts.thread_dtv = (uint32_t)(i * sizeof(word));
        found++;
    }
    REQUIRE(found == 1);
    planted.offset = TLS_BELOW_TP ? tp - block : block - tp;
}

static void observe_locale(void)
{
    static word replacement[64];
    locale_t previous = uselocale((locale_t)replacement);
    int found = 0;

    for (size_t i = 1; i < thread_words; i++) {
        if (self[i] == entry_words[i] || self[i] != (word)replacement)
            continue;
        facts.thread_locale = (uint32_t)(i * sizeof(word));
        REQUIRE(in_libc_data(entry_words[i], sizeof(word)));
        facts.global_locale_addr = entry_words[i] - libc_base;
        found++;
    }
    REQUIRE(found == 1);
    REQUIRE(previous == LC_GLOBAL_LOCALE);
    REQUIRE(uselocale(LC_GLOBAL_LOCALE) == (locale_t)replacement);
    REQUIRE(self[facts.thread_locale / sizeof(word)] ==
            entry_words[facts.thread_locale / sizeof(word)]);
}

static void observe_other_threads(void)
{
    pthread_t handles[2];
    word *threads[2];
    int found = 0;
    size_t links[2] = { 0, 0 };
    int main_tid = (int)syscall(SYS_gettid);
    const int *main_ints = (const int *)entry_words;
    static int before[THREAD_SCAN_BYTES / sizeof(int)];
    size_t ints = thread_words * (sizeof(word) / sizeof(int));

    for (int i = 0; i < 2; i++) {
        REQUIRE(pthread_create(&handles[i], NULL, parked_thread,
                               (void *)&parked_tid[i]) == 0);
        threads[i] = (word *)handles[i];
    }
    while (__atomic_load_n(&parked_tids, __ATOMIC_SEQ_CST) != 2)
        syscall(SYS_sched_yield);
    for (int i = 0; i < 2; i++)
        REQUIRE(threads[i][0] == (word)threads[i] &&
                threads[i][facts.thread_locale / sizeof(word)] ==
                    libc_base + facts.global_locale_addr);

    /* A circular list: alone, both links name the thread itself. */
    for (size_t i = 1; i < thread_words; i++) {
        if (self[i] != (word)threads[0] && self[i] != (word)threads[1])
            continue;
        REQUIRE(entry_words[i] == (word)self && found < 2);
        links[found++] = i;
    }
    REQUIRE(found == 2 && self[links[0]] != self[links[1]]);
    REQUIRE(((word *)self[links[0]])[links[1]] == (word)self &&
            ((word *)self[links[1]])[links[0]] == (word)self);
    facts.thread_prev = (uint32_t)(links[0] * sizeof(word));
    facts.thread_next = (uint32_t)(links[1] * sizeof(word));

    /* An empty robust list names its own head. */
    found = 0;
    for (size_t i = 1; i < thread_words; i++) {
        if (entry_words[i] != (word)&self[i] ||
            threads[0][i] != (word)&threads[0][i] ||
            threads[1][i] != (word)&threads[1][i])
            continue;
        facts.thread_robust = (uint32_t)(i * sizeof(word));
        found++;
    }
    REQUIRE(found == 1);

    found = 0;
    for (size_t i = 0; i < ints; i++) {
        if (main_ints[i] != main_tid ||
            ((int *)threads[0])[i] != parked_tid[0] ||
            ((int *)threads[1])[i] != parked_tid[1])
            continue;
        facts.thread_tid = (uint32_t)(i * sizeof(int));
        found++;
    }
    REQUIRE(found == 1);

    for (size_t i = 0; i < ints; i++)
        before[i] = ((int *)threads[0])[i];
    REQUIRE(pthread_detach(handles[0]) == 0);
    found = 0;
    for (size_t i = 0; i < ints; i++) {
        if (((int *)threads[0])[i] == before[i])
            continue;
        REQUIRE(main_ints[i] == before[i]);
        facts.thread_detach = (uint32_t)(i * sizeof(int));
        facts.detach_initial = before[i];
        found++;
    }
    REQUIRE(found == 1);
}

/* ---- struct __libc ----------------------------------------------------- */

enum effect {
    EFFECT_TLS_HEAD,
    EFFECT_TLS_SIZE,
    EFFECT_TLS_ALIGN,
    EFFECT_TLS_CNT,
    EFFECT_THREADS,
};

#define GROWTH 0x100000U
#define ALIGNMENT 0x4000U

/* The size of the gap between a thread's vector and descriptor. */
static word thread_span(const word *thread, const word *dtv)
{
    return TLS_BELOW_TP ? (word)thread - (word)dtv : (word)dtv - (word)thread;
}

/* Runs in a child: does this alteration have the expected consequence? */
static int alteration_has_effect(enum effect effect, uintptr_t address)
{
    static const char image[8] = "planted";
    static struct tls_node nodes[2];
    pthread_t handle;
    const word *thread, *dtv;
    word before;
    uintptr_t tp;
    int status;

    REQUIRE(pthread_create(&handle, NULL, parked_thread, NULL) == 0);
    thread = (const word *)handle;
    before = thread_span(thread,
                         (const word *)thread[facts.thread_dtv /
                                              sizeof(word)]);
    switch (effect) {
    case EFFECT_TLS_HEAD:
        for (int i = 0; i < 2; i++) {
            nodes[i].image = (void *)image;
            nodes[i].len = nodes[i].size = nodes[i].align = sizeof(image);
            nodes[i].offset = i ? FAKE_OFFSET_2 : FAKE_OFFSET_1;
        }
        nodes[0].next = &nodes[1];
        *(word *)address = (word)nodes;
        break;
    case EFFECT_TLS_SIZE:
        *(word *)address += GROWTH;
        break;
    case EFFECT_TLS_ALIGN:
        /* Aligning moves the descriptor within the block: make room. */
        *(word *)(libc_base + facts.tls_size_addr) += GROWTH;
        *(word *)address = ALIGNMENT;
        break;
    case EFFECT_TLS_CNT:
        *(word *)address = 5;
        break;
    case EFFECT_THREADS:
        *(volatile uint8_t *)address = 0;
        break;
    }
    status = pthread_create(&handle, NULL, parked_thread, NULL);
    if (effect == EFFECT_THREADS)
        return status == ENOSYS;
    if (status != 0)
        return 0;
    thread = (const word *)handle;
    dtv = (const word *)thread[facts.thread_dtv / sizeof(word)];
    tp = (uintptr_t)thread + facts.tp_self_delta;
    switch (effect) {
    case EFFECT_TLS_HEAD:
        for (int i = 0; i < 2; i++) {
            word block = tp + (TLS_BELOW_TP ? -nodes[i].offset
                                            : nodes[i].offset);

            if (dtv[i + 1] != block ||
                memcmp((const void *)block, image, sizeof(image)) != 0)
                return 0;
        }
        return 1;
    case EFFECT_TLS_SIZE:
        return thread_span(thread, dtv) - before == GROWTH;
    case EFFECT_TLS_ALIGN:
        return tp % ALIGNMENT == 0;
    default:
        return dtv[0] == 5;
    }
}

static uint64_t observe_variable(enum effect effect, word low, word high)
{
    size_t step = effect == EFFECT_THREADS ? 1 : sizeof(word);
    uint64_t result = 0;
    int found = 0;

    for (size_t range = 0; range < writable_count; range++) {
        uintptr_t begin = (writable[range].begin + step - 1) & -step;

        for (uintptr_t at = begin; at + step <= writable[range].end;
             at += step) {
            word value = step == 1 ? *(volatile uint8_t *)at
                                   : *(volatile word *)at;
            pid_t child;

            if (value < low || value > high || in_main_thread(at))
                continue;
            if (effect == EFFECT_TLS_HEAD) {
                struct tls_node node;

                if (!peek(&node, value, sizeof(node)) || node.next ||
                    node.image != planted.image || node.len != planted.len ||
                    node.size != planted.size ||
                    node.align != planted.align ||
                    node.offset != planted.offset)
                    continue;
            }
            child = disposable_child();
            if (child == 0)
                leave(!alteration_has_effect(effect, at));
            if (!wait_for(child))
                continue;
            result = at - libc_base;
            found++;
        }
    }
    REQUIRE(found == 1);
    return result;
}

/* With nothing left to align, a thread's vector and descriptor fill its
 * block exactly when it comes first, as it does below the thread pointer. */
static uint32_t observe_pthread_size(void)
{
    pid_t child;

    if (!TLS_BELOW_TP)
        return facts.tp_self_delta;
    child = disposable_child();
    if (child == 0) {
        pthread_t handle;
        const word *thread;

        *(word *)(libc_base + facts.tls_align_addr) = sizeof(word);
        REQUIRE(pthread_create(&handle, NULL, parked_thread, NULL) == 0);
        thread = (const word *)handle;
        shared[0] = *(word *)(libc_base + facts.tls_size_addr) -
                    thread_span(thread, (const word *)
                        thread[facts.thread_dtv / sizeof(word)]);
        leave(0);
    }
    REQUIRE(wait_for(child) && shared[0] < 4096);
    return (uint32_t)shared[0];
}

static void observe_libc_state(void)
{
    /* What the dynamic linker adds to the descriptor's own size, and the
     * loader's init_musl_process_state repeats. */
    word span = planted.offset + (TLS_BELOW_TP ? 0 : planted.size);
    word fixed = 2 * sizeof(word) + span + 2 * planted.align;
    word size;

    facts.tls_head_addr = observe_variable(EFFECT_TLS_HEAD, 4096, -1);
    facts.tls_cnt_addr = observe_variable(EFFECT_TLS_CNT, 1, 1);
    facts.tls_size_addr = observe_variable(
        EFFECT_TLS_SIZE, fixed + PTHREAD_SIZE_MIN, fixed + 4096);
    facts.tls_align_addr =
        observe_variable(EFFECT_TLS_ALIGN, planted.align, planted.align);
    facts.can_do_threads_addr = observe_variable(EFFECT_THREADS, 1, 1);

    /* The dynamic linker's total is rounded to the planted alignment, which
     * leaves the descriptor's own size uncertain by less than that. */
    size = *(word *)(libc_base + facts.tls_size_addr) - fixed;
    facts.pthread_size = observe_pthread_size();
    REQUIRE(facts.pthread_size <= size &&
            size - facts.pthread_size < planted.align &&
            (TLS_BELOW_TP || facts.pthread_size == facts.tp_self_delta));
}

/* ---- the thread-list lock ---------------------------------------------- */

static word endless_list[32];

static void *exiting_thread(void *argument)
{
    word *thread = (word *)pthread_self();

    (void)argument;
    /* A robust list which never ends keeps this thread inside
     * pthread_exit, where it owns the thread-list lock. */
    endless_list[16] = (word)&endless_list[16];
    thread[facts.thread_robust / sizeof(word)] = (word)&endless_list[16];
    shared[0] = (word)syscall(SYS_gettid);
    pthread_exit(NULL);
}

/* Leaves that thread running, so nothing may use pthreads afterwards. */
static void observe_thread_list_lock(void)
{
    uintptr_t registered = 0;
    pthread_t handle;
    int found = 0;

    shared[0] = 0;
    REQUIRE(pthread_create(&handle, NULL, exiting_thread, NULL) == 0);
    while (found == 0) {
        syscall(SYS_sched_yield);
        for (size_t range = 0; shared[0] && range < writable_count; range++)
            for (uintptr_t at = (writable[range].begin + 3) & -(uintptr_t)4;
                 at + sizeof(int) <= writable[range].end; at += sizeof(int))
                if (*(volatile int *)at == (int)shared[0] &&
                    !in_main_thread(at)) {
                    facts.thread_list_lock_addr = at - libc_base;
                    found++;
                }
    }
    REQUIRE(found == 1);
    /* Startup registered the same word with the kernel, which not every
     * configuration reports back. */
    if (syscall(SYS_prctl, PR_GET_TID_ADDRESS_, &registered, 0, 0, 0) == 0 &&
        registered != 0)
        REQUIRE(registered == libc_base + facts.thread_list_lock_addr);
}

/* ---- __init_libc ------------------------------------------------------- */

/* The start of the function called by __libc_start_main which was running
 * at pc, given a possible return address. */
static uintptr_t called_function(uintptr_t return_address, uintptr_t pc)
{
    uintptr_t caller = (uintptr_t)__libc_start_main;
    uintptr_t target;

#if defined(__aarch64__)
    uint32_t instruction;

    /* Discard a pointer-authentication code. */
    return_address &= (UINT64_C(1) << 48) - 1;
    if (return_address % 4 != 0 || return_address - caller - 4 >= 256)
        return 0;
    instruction = *(const uint32_t *)(return_address - 4);
    if (instruction >> 26 != 0x25)
        return 0;
    target = return_address - 4 +
             (uintptr_t)((int64_t)((uint64_t)instruction << 38) >> 36);
#else
    int32_t displacement;

    if (return_address - caller - 5 >= 256 ||
        *(const uint8_t *)(return_address - 5) != 0xe8)
        return 0;
    memcpy(&displacement, (const void *)(return_address - 4),
           sizeof(displacement));
    target = return_address + (uintptr_t)(intptr_t)displacement;
#endif
    return target <= pc && pc - target < 4096 ? target : 0;
}

static void init_libc_fault(int number, siginfo_t *info, void *context)
{
    const ucontext_t *state = context;
    uintptr_t pc, sp, target = 0;

    (void)number;
    if ((uintptr_t)info->si_addr != shared[0])
        leave(1);
#if defined(__aarch64__)
    pc = (uintptr_t)state->uc_mcontext.pc;
    sp = (uintptr_t)state->uc_mcontext.sp;
    target = called_function((uintptr_t)state->uc_mcontext.regs[30], pc);
#else
    pc = (uintptr_t)state->uc_mcontext.gregs[REG_RIP];
    sp = (uintptr_t)state->uc_mcontext.gregs[REG_RSP];
#endif
    for (size_t i = 0; !target && i < 256; i++) {
        word value;

        if (!peek(&value, sp + i * sizeof(word), sizeof(value)))
            break;
        target = called_function(value, pc);
    }
    shared[1] = target;
    leave(target == 0);
}

static int unreachable_main(int argc, char **argv, char **envp)
{
    (void)argc;
    (void)argv;
    (void)envp;
    leave(1);
}

static void observe_init_libc(void)
{
    static char name[] = "/planted/name";
    char *pages = mmap(NULL, 2 * 65536, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    void (*init_libc)(char **, char *);
    pid_t child;

    /* The first thing it does with the environment is read it. */
    REQUIRE(pages != MAP_FAILED &&
            mprotect(pages + 65536, 65536, PROT_NONE) == 0);
    shared[0] = (word)(pages + 65536);
    shared[1] = 0;
    child = disposable_child();
    if (child == 0) {
        struct sigaction action;
        char **argv = (char **)(pages + 65536) - 1;

        memset(&action, 0, sizeof(action));
        action.sa_sigaction = init_libc_fault;
        action.sa_flags = SA_SIGINFO;
        sigaction(SIGSEGV, &action, NULL);
        argv[0] = name;
        __libc_start_main(unreachable_main, 0, argv, NULL, NULL, NULL);
        leave(1);
    }
    REQUIRE(wait_for(child) && shared[1] != 0);
    init_libc = (void (*)(char **, char *))shared[1];

    /* The loader calls it once its own thread descriptor is in place, so
     * it must complete without replacing that. */
    child = disposable_child();
    if (child == 0) {
        uintptr_t tp = thread_pointer();
        size_t changed = 0;

        for (size_t i = 0; i < thread_words; i++)
            entry_words[i] = self[i];
        init_libc(real_envp, name);
        for (size_t i = 0; i < thread_words; i++) {
            if (self[i] == entry_words[i] ||
                i == facts.thread_errno / sizeof(word))
                continue;
            changed++;
        }
        leave(!(thread_pointer() == tp && changed <= 1 &&
                __environ == real_envp && program_invocation_name == name));
    }
    REQUIRE(wait_for(child));
    facts.init_libc_addr = shared[1] - libc_base;
}

/* The loader reproduces what native startup put in the main descriptor.  A
 * field it does not know about is a structure it cannot build. */
static void require_no_unknown_state(void)
{
    const int *ints = (const int *)entry_words;
    size_t count = facts.pthread_size / sizeof(int);
    size_t ratio = sizeof(word) / sizeof(int);

    if (count > thread_words * ratio)
        count = thread_words * ratio;
    for (size_t i = 0; i < count; i++) {
        size_t offset = i * sizeof(int);
        size_t at_word = offset / sizeof(word) * sizeof(word);

        if (ints[i] == 0 || at_word == 0 || at_word == facts.thread_dtv ||
            at_word == facts.thread_prev || at_word == facts.thread_next ||
            at_word == facts.thread_robust ||
            at_word == facts.thread_locale || offset == facts.thread_tid ||
            offset == facts.thread_errno || offset == facts.thread_detach)
            continue;
#if defined(__x86_64__)
        if (at_word == 0x28)
            continue;
#endif
        if (&__stack_chk_guard &&
            entry_words[at_word / sizeof(word)] == __stack_chk_guard)
            continue;
        fail(__LINE__);
    }
}

__attribute__((noreturn, used, visibility("hidden")))
void observer_main(word *stack)
{
    real_envp = (char **)&stack[stack[0] + 2];
    shared = mmap(NULL, 4096, PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    REQUIRE(shared != MAP_FAILED);
    syscall(SYS_prctl, PR_SET_DUMPABLE_, 0, 0, 0, 0);
    dl_iterate_phdr(visit_object, NULL);
    REQUIRE(libc_base && writable_count && planted.image);

    observe_main_thread();
    observe_locale();
    observe_libc_state();
    observe_init_libc();
    observe_other_threads();
    require_no_unknown_state();
    observe_thread_list_lock();

    facts.version = DLFRZ_MUSL_FACTS_VERSION;
    REQUIRE(syscall(SYS_write, 1, &facts, sizeof(facts)) ==
            (long)sizeof(facts));
    leave(0);
}
