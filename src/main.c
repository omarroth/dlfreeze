//  Copyright 2026 Omar Roth
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
// 
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
// 
// You should have received a copy of the GNU Lesser General Public License
// along with this program. If not, see <http://www.gnu.org/licenses/>.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>
#include <limits.h>
#include <sys/wait.h>
#include <fnmatch.h>
#include <sys/stat.h>
#include <dirent.h>
#include <signal.h>
#include <time.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <sys/file.h>
#include <sys/auxv.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <sys/mman.h>
#include <sys/sysmacros.h>

#include "elf_parser.h"
#include "common.h"
#include "dep_resolver.h"
#include "libc_semantics.h"
#include "packer.h"

extern char **environ;

/* musl deliberately exposes the ptrace request numbers without importing
 * Linux's auxiliary UAPI header.  Keep this one stable kernel wire structure
 * local so the static tool builds against either libc's headers. */
#ifndef PTRACE_GET_SYSCALL_INFO
#define PTRACE_GET_SYSCALL_INFO 0x420e
#endif
#define DLFRZ_PTRACE_SYSCALL_INFO_ENTRY 1
#define DLFRZ_PTRACE_SYSCALL_INFO_EXIT  2
struct dlfrz_ptrace_syscall_info {
    uint8_t op;
    uint8_t reserved;
    uint16_t flags;
    uint32_t arch;
    uint64_t instruction_pointer;
    uint64_t stack_pointer;
    union {
        struct {
            uint64_t nr;
            uint64_t args[6];
        } entry;
        struct {
            int64_t rval;
            uint8_t is_error;
        } exit;
        struct {
            uint64_t nr;
            uint64_t args[6];
            uint32_t ret_data;
            uint32_t reserved2;
        } seccomp;
    };
};

static int set_trace_owner_environment(void)
{
    char owner[32];
    pid_t pid = getpid();
    int length;

    if (pid <= 0) {
        errno = EIO;
        return -1;
    }
    length = snprintf(owner, sizeof(owner), "%ld", (long)pid);
    if (length <= 0 || (size_t)length >= sizeof(owner)) {
        errno = EOVERFLOW;
        return -1;
    }
    return setenv("DLFREEZE_TRACE_OWNER_PID", owner, 1);
}

static int prepare_trace_descriptor(int fd)
{
    struct stat status;
    int descriptor_flags;
    int status_flags;

    if (fd < 0 || fstat(fd, &status) < 0 ||
        !S_ISREG(status.st_mode) || status.st_size != 0) {
        errno = EINVAL;
        return -1;
    }
    descriptor_flags = fcntl(fd, F_GETFD);
    status_flags = fcntl(fd, F_GETFL);
    if (descriptor_flags < 0 || status_flags < 0 ||
        fcntl(fd, F_SETFD, descriptor_flags & ~FD_CLOEXEC) < 0 ||
        fcntl(fd, F_SETFL, status_flags | O_APPEND | O_NONBLOCK) < 0)
        return -1;
    return 0;
}

static int set_trace_descriptor_environment(int fd, const char *fd_name,
                                            const char *identity_name)
{
    struct stat status;
    char fd_value[32];
    char identity_value[68];
    int fd_length;
    int identity_length;

    if (fd < 0 || !fd_name || !identity_name ||
        fstat(fd, &status) < 0 ||
        !S_ISREG(status.st_mode) ||
        status.st_size != 0) {
        errno = EINVAL;
        return -1;
    }
    fd_length = snprintf(fd_value, sizeof(fd_value), "%d", fd);
    if (fd_length <= 0 || (size_t)fd_length >= sizeof(fd_value)) {
        errno = EOVERFLOW;
        return -1;
    }
    identity_length = snprintf(
        identity_value, sizeof(identity_value),
        "%016" PRIx64 ":%016" PRIx64 ":%016" PRIx64 ":%016" PRIx64,
        (uint64_t)status.st_dev, (uint64_t)status.st_ino,
        (uint64_t)(status.st_mode & S_IFMT), (uint64_t)status.st_rdev);
    if (identity_length != (int)sizeof(identity_value) - 1) {
        errno = EOVERFLOW;
        return -1;
    }
    if (setenv(identity_name, identity_value, 1) < 0)
        return -1;
    return setenv(fd_name, fd_value, 1);
}

/* A traced target shares dlfreeze's foreground process group so terminal
 * input and job control behave as they do when the target is run directly.
 * Keep the packer alive for terminal-generated signals that the target has
 * already received, while still forwarding process-directed signals sent to
 * the packer itself. */
static volatile sig_atomic_t g_trace_child = -1;

/* LD_PRELOAD interposition cannot observe private libc entry points which
 * issue pathname syscalls through directly-bound aliases.  Keep the preload
 * helper for its higher-level dlopen and transaction evidence, but augment
 * libc file capture from the kernel boundary whenever ptrace is available. Each
 * successful open is bound to the descriptor the kernel returned while the
 * tracee is stopped, so a later pathname replacement cannot change which
 * bytes are admitted. */
struct kernel_file_observation {
    struct kernel_file_observation *next;
    char request[PATH_MAX];
    char source[PATH_MAX];
    struct stat status;
    int is_directory;
    int negative;
};

struct kernel_file_observation_list {
    struct kernel_file_observation *head;
    struct kernel_file_observation *tail;
    const char **patterns;
    int pattern_count;
    dev_t libc_device;
    ino_t libc_inode;
    int libc_identity_ready;
    int ptrace_started;
    int ptrace_unavailable;
};

struct kernel_trace_thread {
    struct kernel_trace_thread *next;
    pid_t pid;
    int pending;
    int dirfd;
    int flags;
    char request[PATH_MAX];
    char base_proc[64];
    struct stat base_status;
    int base_required;
    uint64_t libc_exec_start;
    uint64_t libc_exec_end;
    int initial_attach_stop;
    int resume_pending;
    int resume_signal;
};

static int file_request_matches_patterns(const char *path, int is_dir,
                                         const char **patterns,
                                         int npatterns);

static void kernel_file_observations_release(
    struct kernel_file_observation_list *list)
{
    struct kernel_file_observation *entry;

    if (!list)
        return;
    entry = list->head;
    while (entry) {
        struct kernel_file_observation *next = entry->next;

        free(entry);
        entry = next;
    }
    memset(list, 0, sizeof(*list));
}

static struct kernel_trace_thread *kernel_trace_thread_find(
    struct kernel_trace_thread **threads, pid_t pid, int create)
{
    struct kernel_trace_thread *thread;

    if (!threads || pid <= 0)
        return NULL;
    for (thread = *threads; thread; thread = thread->next)
        if (thread->pid == pid)
            return thread;
    if (!create)
        return NULL;
    thread = calloc(1, sizeof(*thread));
    if (!thread)
        return NULL;
    thread->pid = pid;
    thread->next = *threads;
    *threads = thread;
    return thread;
}

static void kernel_trace_thread_remove(struct kernel_trace_thread **threads,
                                       pid_t pid)
{
    struct kernel_trace_thread **link;

    if (!threads)
        return;
    for (link = threads; *link; link = &(*link)->next) {
        if ((*link)->pid == pid) {
            struct kernel_trace_thread *removed = *link;

            *link = removed->next;
            free(removed);
            return;
        }
    }
}

static int kernel_trace_queue_resume(struct kernel_trace_thread **threads,
                                      pid_t pid, int signal_number)
{
    struct kernel_trace_thread *thread =
        kernel_trace_thread_find(threads, pid, 1);

    if (!thread)
        return -1;
    thread->resume_signal = signal_number;
    thread->resume_pending = 1;
    return 0;
}

static int kernel_trace_resume_pending(struct kernel_trace_thread *threads)
{
    for (struct kernel_trace_thread *thread = threads;
         thread; thread = thread->next) {
        if (!thread->resume_pending)
            continue;
        thread->resume_pending = 0;
        if (ptrace(PTRACE_SYSCALL, thread->pid, NULL,
                   (void *)(intptr_t)thread->resume_signal) < 0 &&
            errno != ESRCH)
            return -1;
        /* A group exit can kill another stopped thread before its queued
         * resume. Drain its eventual exit status instead of treating ESRCH
         * as a new tracing failure. */
    }
    return 0;
}

static void kernel_trace_threads_release(struct kernel_trace_thread *threads)
{
    while (threads) {
        struct kernel_trace_thread *next = threads->next;

        free(threads);
        threads = next;
    }
}

static int kernel_trace_read_string(pid_t pid, uintptr_t address,
                                    char output[PATH_MAX])
{
    size_t position = 0;

    if (pid <= 0 || address == 0 || !output)
        return 0;
    while (position < PATH_MAX) {
        unsigned long word;
        size_t available = PATH_MAX - position;
        size_t count = available < sizeof(word) ? available : sizeof(word);

        errno = 0;
        word = (unsigned long)ptrace(
            PTRACE_PEEKDATA, pid, (void *)(address + position), NULL);
        if (word == (unsigned long)-1 && errno != 0)
            return 0;
        memcpy(output + position, &word, count);
        for (size_t i = 0; i < count; i++) {
            if (output[position + i] == '\0')
                return position + i != 0;
        }
        position += count;
    }
    output[PATH_MAX - 1] = '\0';
    return 0;
}

static int kernel_trace_proc_fd_path(char output[64], pid_t pid, int fd)
{
    int length;

    if (!output || pid <= 0 || fd < 0)
        return 0;
    length = snprintf(output, 64, "/proc/%ld/fd/%d", (long)pid, fd);
    return length > 0 && length < 64;
}

static int kernel_trace_base_snapshot(pid_t pid, int dirfd,
                                      char proc_path[64],
                                      char base[PATH_MAX],
                                      struct stat *status)
{
    ssize_t length;

    if (!proc_path || !base || !status || pid <= 0)
        return 0;
    if (dirfd == AT_FDCWD) {
        int printed = snprintf(proc_path, 64, "/proc/%ld/cwd", (long)pid);

        if (printed <= 0 || printed >= 64)
            return 0;
    } else if (!kernel_trace_proc_fd_path(proc_path, pid, dirfd)) {
        return 0;
    }
    if (stat(proc_path, status) < 0 || !S_ISDIR(status->st_mode))
        return 0;
    length = readlink(proc_path, base, PATH_MAX - 1);
    if (length <= 0 || length >= PATH_MAX - 1)
        return 0;
    base[length] = '\0';
    return base[0] == '/';
}

static int kernel_trace_build_request(
    pid_t pid, int dirfd, const char *path, char request[PATH_MAX],
    char base_proc[64], struct stat *base_status, int *base_required)
{
    char base[PATH_MAX];
    int length;

    if (!path || !path[0] || !request || !base_proc || !base_status ||
        !base_required)
        return 0;
    *base_required = 0;
    base_proc[0] = '\0';
    memset(base_status, 0, sizeof(*base_status));
    if (path[0] == '/') {
        size_t size = strnlen(path, PATH_MAX);

        if (size == 0 || size == PATH_MAX)
            return 0;
        memcpy(request, path, size + 1);
        return 1;
    }
    if (!kernel_trace_base_snapshot(
            pid, dirfd, base_proc, base, base_status))
        return 0;
    length = snprintf(request, PATH_MAX, "%s/%s", base, path);
    if (length <= 0 || length >= PATH_MAX)
        return 0;
    *base_required = 1;
    return 1;
}

static int kernel_trace_same_identity(const struct stat *left,
                                      const struct stat *right)
{
    return left && right && left->st_dev == right->st_dev &&
           left->st_ino == right->st_ino &&
           left->st_rdev == right->st_rdev &&
           (left->st_mode & S_IFMT) == (right->st_mode & S_IFMT);
}

static int kernel_trace_open_is_capture_read(int flags)
{
#ifdef O_PATH
    if (flags & O_PATH)
        return 1;
#endif
    return (flags & O_ACCMODE) == O_RDONLY &&
           !(flags & (O_CREAT | O_TRUNC)) &&
           (flags & O_TMPFILE) != O_TMPFILE;
}

/* Describe PATH as /proc/PID/maps does.  Its device differs from st_dev on
 * btrfs and some stacked filesystems, so ask about a mapping of our own. */
static int kernel_trace_mapping_identity(
    const char *path, const struct dep_file_snapshot *snapshot,
    dev_t *device, ino_t *inode)
{
    char line[PATH_MAX + 256];
    struct stat status;
    void *mapping = MAP_FAILED;
    FILE *maps;
    int found = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return 0;
    if (fstat(fd, &status) == 0 && status.st_size > 0 &&
        status.st_dev == snapshot->device &&
        status.st_ino == snapshot->inode)
        mapping = mmap(NULL, 1, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (mapping == MAP_FAILED)
        return 0;
    maps = fopen("/proc/self/maps", "re");
    while (maps && !found && fgets(line, sizeof(line), maps)) {
        unsigned long long start, end, number;
        unsigned int dev_major, dev_minor;

        if (sscanf(line, "%llx-%llx %*4s %*x %x:%x %llu",
                   &start, &end, &dev_major, &dev_minor, &number) != 5 ||
            (uintptr_t)mapping < start || (uintptr_t)mapping >= end)
            continue;
        *device = makedev(dev_major, dev_minor);
        *inode = (ino_t)number;
        found = 1;
    }
    if (maps)
        fclose(maps);
    munmap(mapping, 1);
    return found;
}

static int kernel_trace_ip_is_target_libc(
    const struct kernel_file_observation_list *observations,
    struct kernel_trace_thread *thread, uint64_t instruction_pointer)
{
    char maps_path[64];
    char line[PATH_MAX + 256];
    FILE *maps;
    int result = 0;

    if (!observations || !thread || !observations->libc_identity_ready ||
        thread->pid <= 0 || instruction_pointer == 0)
        return 0;
    if (thread->libc_exec_start != 0)
        return instruction_pointer >= thread->libc_exec_start &&
               instruction_pointer < thread->libc_exec_end;
    if (snprintf(maps_path, sizeof(maps_path), "/proc/%ld/maps",
                 (long)thread->pid) <= 0)
        return 0;
    maps = fopen(maps_path, "r");
    if (!maps)
        return 0;
    while (fgets(line, sizeof(line), maps)) {
        unsigned long long start;
        unsigned long long end;
        unsigned long long offset;
        unsigned long long inode;
        unsigned int dev_major;
        unsigned int dev_minor;
        char permissions[5];

        if (sscanf(line, "%llx-%llx %4s %llx %x:%x %llu",
                   &start, &end, permissions, &offset,
                   &dev_major, &dev_minor, &inode) != 7)
            continue;
        (void)offset;
        if (instruction_pointer < start || instruction_pointer >= end)
            continue;
        result = strchr(permissions, 'x') != NULL &&
                 (ino_t)inode == observations->libc_inode &&
                 makedev(dev_major, dev_minor) ==
                     observations->libc_device;
        if (result) {
            thread->libc_exec_start = start;
            thread->libc_exec_end = end;
        }
        break;
    }
    fclose(maps);
    return result;
}

static int kernel_file_observation_append(
    struct kernel_file_observation_list *list, const char *request,
    const char *source, const struct stat *status, int is_directory,
    int negative)
{
    struct kernel_file_observation *entry;
    size_t request_size;
    size_t source_size = 0;

    if (!list || !request || request[0] != '/' ||
        (!negative && (!source || source[0] != '/' || !status)))
        return -1;
    request_size = strnlen(request, PATH_MAX);
    if (request_size == 0 || request_size == PATH_MAX)
        return -1;
    if (!negative) {
        source_size = strnlen(source, PATH_MAX);
        if (source_size == 0 || source_size == PATH_MAX)
            return -1;
    }
    for (entry = list->head; entry; entry = entry->next) {
        if (entry->negative != negative ||
            entry->is_directory != is_directory ||
            strcmp(entry->request, request) != 0)
            continue;
        if (negative)
            return 0;
        if (strcmp(entry->source, source) == 0 &&
            entry->status.st_dev == status->st_dev &&
            entry->status.st_ino == status->st_ino &&
            entry->status.st_size == status->st_size &&
            entry->status.st_mtim.tv_sec == status->st_mtim.tv_sec &&
            entry->status.st_mtim.tv_nsec == status->st_mtim.tv_nsec &&
            entry->status.st_ctim.tv_sec == status->st_ctim.tv_sec &&
            entry->status.st_ctim.tv_nsec == status->st_ctim.tv_nsec)
            return 0;
    }
    entry = calloc(1, sizeof(*entry));
    if (!entry)
        return -1;
    memcpy(entry->request, request, request_size + 1);
    if (!negative) {
        memcpy(entry->source, source, source_size + 1);
        memcpy(&entry->status, status, sizeof(entry->status));
    }
    entry->is_directory = is_directory;
    entry->negative = negative;
    if (list->tail)
        list->tail->next = entry;
    else
        list->head = entry;
    list->tail = entry;
    return 0;
}

static int kernel_trace_record_open_result(
    struct kernel_file_observation_list *observations,
    struct kernel_trace_thread *thread, int64_t result)
{
    struct stat base_now;

    if (!observations || !thread || !thread->pending)
        return 0;
    thread->pending = 0;
    if (thread->base_required &&
        (stat(thread->base_proc, &base_now) < 0 ||
         !kernel_trace_same_identity(&thread->base_status, &base_now)))
        return 0;
    if (result >= 0) {
        char proc_path[64];
        char source[PATH_MAX];
        struct stat descriptor_status;
        struct stat source_status;
        char *canonical;

        if (result > INT_MAX ||
            !kernel_trace_proc_fd_path(
                proc_path, thread->pid, (int)result) ||
            stat(proc_path, &descriptor_status) < 0 ||
            (!S_ISREG(descriptor_status.st_mode) &&
             !S_ISDIR(descriptor_status.st_mode)))
            return 0;
        canonical = realpath(proc_path, NULL);
        if (!canonical)
            return 0;
        if (canonical[0] != '/' || strlen(canonical) >= sizeof(source)) {
            free(canonical);
            return 0;
        }
        memcpy(source, canonical, strlen(canonical) + 1);
        free(canonical);
        if (stat(source, &source_status) < 0 ||
            !kernel_trace_same_identity(
                &descriptor_status, &source_status))
            return 0;
        if (!file_request_matches_patterns(
                thread->request, S_ISDIR(descriptor_status.st_mode),
                observations->patterns, observations->pattern_count))
            return 0;
        return kernel_file_observation_append(
            observations, thread->request, source, &descriptor_status,
            S_ISDIR(descriptor_status.st_mode), 0);
    }
    if (result == -ENOTDIR &&
        file_request_matches_patterns(
            thread->request, 0,
            observations->patterns, observations->pattern_count)) {
        char rooted[PATH_MAX];
        char source[PATH_MAX];
        char *canonical;
        struct stat status;
        int length = snprintf(rooted, sizeof(rooted), "/proc/%ld/root%s",
                              (long)thread->pid, thread->request);

        if (length > 0 && length < (int)sizeof(rooted) &&
            (canonical = realpath(rooted, NULL)) != NULL) {
            size_t size = strlen(canonical);

            if (canonical[0] == '/' && size < sizeof(source) &&
                stat(canonical, &status) == 0 && S_ISREG(status.st_mode)) {
                memcpy(source, canonical, size + 1);
                free(canonical);
                return kernel_file_observation_append(
                    observations, thread->request, source, &status, 0, 0);
            }
            free(canonical);
        }
    }
    if ((result == -ENOENT || result == -ENOTDIR) &&
        file_request_matches_patterns(
            thread->request, (thread->flags & O_DIRECTORY) != 0,
            observations->patterns, observations->pattern_count))
        return kernel_file_observation_append(
            observations, thread->request, NULL, NULL, 0, 1);
    return 0;
}

static int kernel_trace_syscall_stop(
    pid_t pid, struct kernel_trace_thread **threads,
    struct kernel_file_observation_list *observations)
{
    struct dlfrz_ptrace_syscall_info info;
    struct kernel_trace_thread *thread;
    long length;

    memset(&info, 0, sizeof(info));
    length = ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info);
    if (length < 0)
        return -1;
    thread = kernel_trace_thread_find(threads, pid, 1);
    if (!thread)
        return -1;
    if (info.op == DLFRZ_PTRACE_SYSCALL_INFO_ENTRY) {
        int dirfd;
        int flags;
        uintptr_t path_address;
        char path[PATH_MAX];

        thread->pending = 0;
#ifdef SYS_open
        if (info.entry.nr == SYS_open) {
            dirfd = AT_FDCWD;
            path_address = (uintptr_t)info.entry.args[0];
            flags = (int)info.entry.args[1];
        } else
#endif
        if (info.entry.nr == SYS_openat) {
            dirfd = (int)info.entry.args[0];
            path_address = (uintptr_t)info.entry.args[1];
            flags = (int)info.entry.args[2];
        } else {
            return 0;
        }
        if (!kernel_trace_open_is_capture_read(flags) ||
            !kernel_trace_ip_is_target_libc(
                observations, thread, info.instruction_pointer) ||
            !kernel_trace_read_string(pid, path_address, path) ||
            !kernel_trace_build_request(
                pid, dirfd, path, thread->request, thread->base_proc,
                &thread->base_status, &thread->base_required))
            return 0;
        thread->dirfd = dirfd;
        thread->flags = flags;
        thread->pending = 1;
    } else if (info.op == DLFRZ_PTRACE_SYSCALL_INFO_EXIT && thread->pending) {
        if (kernel_trace_record_open_result(
                observations, thread, info.exit.rval) < 0)
            return -1;
    }
    return 0;
}

/* Ptrace reports both a signal-delivery-stop and the group-stop caused by
 * SIGSTOP/SIGTSTP/SIGTTIN/SIGTTOU with the same wait status.  GETSIGINFO is
 * defined to fail with EINVAL only for the latter.  Keeping that distinction
 * is essential for a foreground trace: the outer shell must observe the
 * dlfreeze supervisor stop along with its target, exactly as it would observe
 * an ordinary foreground process group. */
static int kernel_trace_group_stop(pid_t pid, int signal_number)
{
    siginfo_t info;

    if (signal_number != SIGSTOP && signal_number != SIGTSTP &&
        signal_number != SIGTTIN && signal_number != SIGTTOU)
        return 0;
    errno = 0;
    if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &info) == 0)
        return 0;
    if (errno == EINVAL)
        return 1;
    return -1;
}

static int kernel_trace_syscall_info_available(pid_t pid)
{
    struct dlfrz_ptrace_syscall_info info;

    memset(&info, 0, sizeof(info));
    /* A supported kernel returns the NONE record at this pre-exec SIGSTOP.
     * Older kernels reject the request, which lets us detach before the
     * target has executed and retain the preload-only compatibility path. */
    return ptrace(PTRACE_GET_SYSCALL_INFO, pid, sizeof(info), &info) >= 0;
}

static const int g_trace_forward_signals[] = {
    SIGINT, SIGTERM, SIGHUP, SIGQUIT, SIGUSR1, SIGUSR2,
    SIGPIPE, SIGALRM, SIGCONT, SIGTSTP, SIGTTIN, SIGTTOU
};

#define TRACE_FORWARD_SIGNAL_COUNT \
    (sizeof(g_trace_forward_signals) / \
     sizeof(g_trace_forward_signals[0]))

static void trace_forward_signal(int sig, siginfo_t *info, void *context)
{
    int saved_errno = errno;

    (void)context;

    /* The terminal driver targets the entire foreground process group, so a
     * SI_KERNEL signal has already reached the trace child. */
    if (g_trace_child > 0 && (!info || info->si_code != SI_KERNEL))
        kill(g_trace_child, sig);
    errno = saved_errno;
}

static void build_trace_signal_set(sigset_t *set)
{
    sigemptyset(set);
    for (size_t i = 0; i < TRACE_FORWARD_SIGNAL_COUNT; i++)
        sigaddset(set, g_trace_forward_signals[i]);
}

static int install_trace_signal_handlers(struct sigaction *old_actions)
{
    struct sigaction action;
    size_t installed = 0;

    memset(&action, 0, sizeof(action));
    action.sa_sigaction = trace_forward_signal;
    sigemptyset(&action.sa_mask);
    action.sa_flags = SA_RESTART | SA_SIGINFO;

    for (; installed < TRACE_FORWARD_SIGNAL_COUNT; installed++) {
        if (sigaction(g_trace_forward_signals[installed], &action,
                      &old_actions[installed]) < 0)
            break;
    }
    if (installed == TRACE_FORWARD_SIGNAL_COUNT)
        return 0;
    while (installed > 0) {
        installed--;
        sigaction(g_trace_forward_signals[installed],
                  &old_actions[installed], NULL);
    }
    return -1;
}

static void restore_trace_signal_handlers(
    const struct sigaction *old_actions)
{
    for (size_t i = 0; i < TRACE_FORWARD_SIGNAL_COUNT; i++)
        sigaction(g_trace_forward_signals[i], &old_actions[i], NULL);
}

static int supervise_trace_child(
    pid_t child, const sigset_t *forward_set, const sigset_t *old_mask,
    int *status_out, struct kernel_file_observation_list *observations)
{
    struct sigaction old_actions[TRACE_FORWARD_SIGNAL_COUNT];
    struct kernel_trace_thread *threads = NULL;
    const unsigned long ptrace_options =
        PTRACE_O_TRACESYSGOOD | PTRACE_O_TRACEFORK |
        PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC;
    int tracing = 0;
    int wait_failed = 0;

    g_trace_child = child;
    if (install_trace_signal_handlers(old_actions) < 0) {
        int saved_errno = errno;

        sigprocmask(SIG_SETMASK, old_mask, NULL);
        kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        g_trace_child = -1;
        errno = saved_errno;
        return -1;
    }
    if (sigprocmask(SIG_SETMASK, old_mask, NULL) < 0) {
        int saved_errno = errno;

        kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        g_trace_child = -1;
        restore_trace_signal_handlers(old_actions);
        errno = saved_errno;
        return -1;
    }

    for (;;) {
        int status;
        int wait_options = WUNTRACED | WCONTINUED
#ifdef __WALL
            | (tracing ? __WALL : 0)
#endif
            ;
        pid_t waited;

        if (tracing) {
            /* waitpid(-1) does not promise fairness. Immediately resuming
             * each busy syscall thread can make it win every subsequent
             * wait, starving a sibling's pending signal or shutdown work.
             * Drain the ready stops before waking any of their tracees. */
            waited = waitpid(-1, &status, wait_options | WNOHANG);
            if (waited == 0) {
                if (kernel_trace_resume_pending(threads) < 0) {
                    wait_failed = 1;
                    break;
                }
                waited = waitpid(-1, &status, wait_options);
            }
        } else {
            waited = waitpid(child, &status, wait_options);
        }

        if (waited < 0) {
            if (errno == EINTR)
                continue;
            wait_failed = 1;
            break;
        }
        /* TRACESYSGOOD sets bit 7 of the stop signal. Older libc wait
         * macros multiply the low wait-status word in the supplied type;
         * a signed argument can overflow for that synthetic stop. */
        unsigned int wait_bits = (unsigned int)status;
        if (WIFSTOPPED(wait_bits)) {
            int stop_signal = WSTOPSIG(wait_bits);
            unsigned int event = wait_bits >> 16;

            /* A cooperative pre-exec PTRACE_TRACEME stop is distinguishable
             * from application job control because tracing has not started
             * yet.  If ptrace was filtered out in the child, this stop never
             * occurs and the established preload-only path remains usable. */
            if (!tracing && waited == child && stop_signal == SIGSTOP) {
                if (kernel_trace_syscall_info_available(child) &&
                    ptrace(PTRACE_SETOPTIONS, child, NULL,
                           (void *)ptrace_options) == 0 &&
                    kernel_trace_thread_find(&threads, child, 1)) {
                    tracing = 1;
                    if (observations)
                        observations->ptrace_started = 1;
                    if (kernel_trace_queue_resume(&threads, child, 0) < 0) {
                        wait_failed = 1;
                        break;
                    }
                    continue;
                }
                if (observations)
                    observations->ptrace_unavailable = 1;
                if (ptrace(PTRACE_DETACH, child, NULL, NULL) < 0 &&
                    kill(child, SIGCONT) < 0) {
                    wait_failed = 1;
                    break;
                }
                continue;
            }
            if (tracing && stop_signal == (SIGTRAP | 0x80)) {
                if (kernel_trace_syscall_stop(
                        waited, &threads, observations) < 0 ||
                    kernel_trace_queue_resume(&threads, waited, 0) < 0) {
                    wait_failed = 1;
                    break;
                }
                continue;
            }
            if (tracing && stop_signal == SIGTRAP && event != 0) {
                if (event == PTRACE_EVENT_FORK ||
                    event == PTRACE_EVENT_VFORK ||
                    event == PTRACE_EVENT_CLONE) {
                    unsigned long new_pid = 0;
                    struct kernel_trace_thread *new_thread;

                    if (ptrace(PTRACE_GETEVENTMSG, waited, NULL,
                               &new_pid) < 0 || new_pid == 0 ||
                        new_pid > (unsigned long)INT_MAX ||
                        !(new_thread = kernel_trace_thread_find(
                            &threads, (pid_t)new_pid, 1))) {
                        wait_failed = 1;
                        break;
                    }
                    new_thread->initial_attach_stop = 1;
                }
                if (event == PTRACE_EVENT_EXEC) {
                    struct kernel_trace_thread *thread =
                        kernel_trace_thread_find(&threads, waited, 1);

                    if (!thread) {
                        wait_failed = 1;
                        break;
                    }
                    thread->pending = 0;
                    thread->libc_exec_start = 0;
                    thread->libc_exec_end = 0;
                }
                if (kernel_trace_queue_resume(&threads, waited, 0) < 0) {
                    wait_failed = 1;
                    break;
                }
                continue;
            }
            if (tracing) {
                struct kernel_trace_thread *thread =
                    kernel_trace_thread_find(&threads, waited, 0);
                int deliver = stop_signal;
                int group_stop;

                /* Newly attached fork/clone children first report a synthetic
                 * SIGSTOP.  Track that one stop explicitly so a later real
                 * SIGSTOP sent to a descendant retains its normal semantics. */
                if (thread && thread->initial_attach_stop &&
                    stop_signal == SIGSTOP) {
                    thread->initial_attach_stop = 0;
                    deliver = 0;
                } else {
                    group_stop = kernel_trace_group_stop(
                        waited, stop_signal);
                    if (group_stop < 0) {
                        wait_failed = 1;
                        break;
                    }
                    /* SIGSTOP cannot be terminal-generated and cannot be
                     * caught by the supervisor.  It may be an internal
                     * synchronization stop whose peer will issue SIGCONT;
                     * mirroring it would suspend that peer's parent and
                     * deadlock the protocol.  Foreground job control uses
                     * TSTP/TTIN/TTOU, while a caller which explicitly stops
                     * the whole process group stops us in the kernel too. */
                    if (group_stop && stop_signal != SIGSTOP &&
                        waited == child &&
                        kill(getpid(), SIGSTOP) < 0) {
                        wait_failed = 1;
                        break;
                    }
                    /* A group-stop has already consumed its stopping signal;
                     * reinjection would manufacture a second delivery-stop.
                     * SIGCONT has reached the whole foreground group before
                     * the supervisor returns from its own SIGSTOP. */
                    if (group_stop)
                        deliver = 0;
                }

                if (kernel_trace_queue_resume(&threads, waited, deliver) < 0) {
                    wait_failed = 1;
                    break;
                }
                continue;
            }
            if (kill(getpid(), SIGSTOP) < 0) {
                wait_failed = 1;
                break;
            }
            continue;
        }
        if (WIFCONTINUED(status))
            continue;
        if (tracing) {
            kernel_trace_thread_remove(&threads, waited);
            if (waited != child)
                continue;
        }
        *status_out = status;
        break;
    }

    if (wait_failed) {
        (void)kill(child, SIGKILL);
        while (waitpid(child, NULL,
#ifdef __WALL
                       __WALL
#else
                       0
#endif
                       ) < 0 && errno == EINTR) {}
    } else if (tracing) {
        /* The historical contract waits only for the trace owner.  Do not
         * acquire ownership of a daemonized descendant merely because
         * ptrace followed its open syscalls while the owner was live. */
        for (struct kernel_trace_thread *thread = threads;
             thread; thread = thread->next)
            (void)ptrace(PTRACE_DETACH, thread->pid, NULL,
                          (void *)(intptr_t)(thread->resume_pending
                              ? thread->resume_signal : 0));
    }
    kernel_trace_threads_release(threads);

    {
        int saved_errno = errno;

        sigprocmask(SIG_BLOCK, forward_set, NULL);
        g_trace_child = -1;
        restore_trace_signal_handlers(old_actions);
        sigprocmask(SIG_SETMASK, old_mask, NULL);
        errno = saved_errno;
    }
    return wait_failed ? -1 : 0;
}

static int prepend_ld_preload(const char *preload)
{
    const char *old = getenv("LD_PRELOAD");
    size_t preload_len = strlen(preload);
    size_t old_len = old && old[0] ? strlen(old) : 0;
    size_t value_len;
    char *value;
    int rc;

    if (old_len) {
        if (old_len > SIZE_MAX - 2 ||
            preload_len > SIZE_MAX - old_len - 2) {
            errno = EOVERFLOW;
            return -1;
        }
        value_len = preload_len + old_len + 2;
    } else {
        if (preload_len == SIZE_MAX) {
            errno = EOVERFLOW;
            return -1;
        }
        value_len = preload_len + 1;
    }
    value = malloc(value_len);
    if (!value)
        return -1;
    memcpy(value, preload, preload_len);
    if (old_len) {
        value[preload_len] = ':';
        memcpy(value + preload_len + 1, old, old_len + 1);
    } else {
        value[preload_len] = '\0';
    }
    rc = setenv("LD_PRELOAD", value, 1);
    free(value);
    return rc;
}

static void usage(const char *prog)
{
    fprintf(stderr,
        "Usage: %s [options] [--] <executable> [args...]\n\n"
        "Output:\n"
        "  -o, --output <path>  Output file  (default: <name>.frozen)\n"
        "  -a, --invocation     Freeze the whole command: the output starts the\n"
        "                       program with [args...], then its own arguments\n"
        "  -d, --direct         Prefer direct-load mode (the default)\n"
        "  -x, --extract        Force extraction mode instead of direct loading\n\n"
        "Files:\n"
        "  -I, --include <path> Embed a file, or everything in a directory,\n"
        "                       whether used or not (repeatable)\n"
        "  -t, --trace          Run the program with [args...] and embed the\n"
        "                       libraries it loads (TTY preserved)\n"
        "  -f, --include-used <glob>\n"
        "                       Embed matching files which the traced run used\n"
        "                       (requires -t, repeatable)\n"
        "  --record <dir>       Save a trace in <dir> instead of packing\n"
        "  --merge <dir>        Pack what a saved trace used (repeatable)\n\n"
        "  -v, --verbose        Verbose\n"
        "  -h, --help           Help\n\n"
        "Examples:\n"
        "  %s -o frozen_ls /bin/ls\n"
        "  %s -a -I /usr/lib/python3 -o serve -- python3 -m http.server 8080\n"
        "  %s -t -o frozen_app -- myapp --load-plugins\n"
        "  %s -t -f '/usr/share/myapp/*' -- myapp --self-test\n"
        "  %s -t -f '/usr/share/myapp/*' --record run1 -- myapp --mode-a\n"
        "  %s --merge run1 --merge run2 -o myapp.frozen -- myapp\n",
        prog, prog, prog, prog, prog, prog, prog);
}

/* locate helper binaries next to our own executable */
static char *find_sibling(const char *self, const char *name)
{
    char dir[PATH_MAX];
    strncpy(dir, self, sizeof(dir) - 1); dir[sizeof(dir)-1] = '\0';
    char *sl = strrchr(dir, '/');
    if (sl) *sl = '\0'; else strcpy(dir, ".");

    char path[PATH_MAX];
    const char *tries[] = { "%s/%s", "%s/build/%s", "%s/../lib/dlfreeze/%s", NULL };
    for (int i = 0; tries[i]; i++) {
        int len = snprintf(path, sizeof(path), tries[i], dir, name);

        if (len < 0 || (size_t)len >= sizeof(path))
            continue;
        if (access(path, R_OK) == 0) {
            char *rp = realpath(path, NULL);
            return rp ? rp : strdup(path);
        }
    }
    return NULL;
}

static char *target_interp_soname(const struct dep_list *deps)
{
    if (!deps || !deps->interp_soname || !deps->interp_soname[0])
        return NULL;
    return strdup(deps->interp_soname);
}

static int resolved_snapshot_matches_stat(
    const struct dep_file_snapshot *snapshot, const struct stat *st)
{
    return snapshot && snapshot->valid && st &&
           snapshot->device == st->st_dev &&
           snapshot->inode == st->st_ino &&
           snapshot->size == st->st_size &&
           snapshot->mtime_sec == st->st_mtim.tv_sec &&
           snapshot->mtime_nsec == st->st_mtim.tv_nsec &&
           snapshot->ctime_sec == st->st_ctim.tv_sec &&
           snapshot->ctime_nsec == st->st_ctim.tv_nsec;
}

static void resolved_snapshot_from_stat(struct dep_file_snapshot *snapshot,
                                        const struct stat *st)
{
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->device = st->st_dev;
    snapshot->inode = st->st_ino;
    snapshot->size = st->st_size;
    snapshot->mtime_sec = st->st_mtim.tv_sec;
    snapshot->mtime_nsec = st->st_mtim.tv_nsec;
    snapshot->ctime_sec = st->st_ctim.tv_sec;
    snapshot->ctime_nsec = st->st_ctim.tv_nsec;
    snapshot->valid = 1;
}

/* A resolved_lib.name is the exact DT_NEEDED lookup identity and may contain
 * a slash.  Helper ABI selection also needs the provider's ELF identity, so
 * admit an exact DT_SONAME without inferring anything from a pathname.  Parse
 * the same snapshotted file revision the resolver admitted; a replacement
 * between resolution and tracing is an error, not a host-runtime fallback. */
static int resolved_lib_soname_matches(const struct resolved_lib *lib,
                                       const char *soname)
{
    struct elf_info info = {0};
    struct stat before;
    struct stat after;
    int fd;
    int matches = -1;

    if (!lib || !lib->path || !soname || !soname[0] ||
        !lib->snapshot.valid)
        return -1;
    fd = open(lib->path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    if (fstat(fd, &before) < 0 ||
        !resolved_snapshot_matches_stat(&lib->snapshot, &before) ||
        elf_parse_fd(fd, &info) < 0 ||
        fstat(fd, &after) < 0 ||
        !resolved_snapshot_matches_stat(&lib->snapshot, &after))
        goto out;
    matches = info.soname && strcmp(info.soname, soname) == 0;

out:
    elf_info_free(&info);
    close(fd);
    return matches;
}

static int paths_name_same_file(const char *left, const char *right)
{
    struct stat left_stat;
    struct stat right_stat;

    if (strcmp(left, right) == 0)
        return 1;
    return stat(left, &left_stat) == 0 && stat(right, &right_stat) == 0 &&
           left_stat.st_dev == right_stat.st_dev &&
           left_stat.st_ino == right_stat.st_ino;
}

static int target_provider_add(const char **provider, const char *candidate)
{
    if (!candidate || !candidate[0])
        return 0;
    if (!*provider) {
        *provider = candidate;
        return 0;
    }
    return paths_name_same_file(*provider, candidate) ? 0 : -1;
}

/* Resolve a DT_VERNEED provider only through the already-selected target
 * interpreter/dependency closure.  Searching the packer's own filesystem
 * here could validate a host DSO instead of the runtime that will load the
 * helper.  Multiple distinct providers for one name are ambiguous and fail
 * closed. */
static int target_runtime_provider(const struct dep_list *deps,
                                   const char *interp_soname,
                                   const char *name,
                                   const char **path_out)
{
    const char *provider = NULL;

    if (!deps || !name || !name[0] || !path_out)
        return -1;
    /* musl's reserved libc/libpthread/libdl-style names all bind to the
     * already-loaded combined PT_INTERP object, even when a minimal target
     * has no DT_NEEDED self-edge and the interpreter exports no SONAME. */
    if (deps->runtime_family == DEP_RUNTIME_MUSL &&
        ((interp_soname && strcmp(interp_soname, name) == 0) ||
         dlfrz_musl_reserved_soname(name))) {
        if (target_provider_add(&provider, deps->interp_path) < 0)
            return -1;
    }
    if (deps->interp_path && interp_soname &&
        strcmp(interp_soname, name) == 0) {
        if (target_provider_add(&provider, deps->interp_path) < 0)
            return -1;
    }
    for (int i = 0; i < deps->count; i++) {
        int structural_match;

        if (deps->libs[i].name && strcmp(deps->libs[i].name, name) == 0) {
            structural_match = 1;
        } else {
            structural_match = resolved_lib_soname_matches(
                &deps->libs[i], name);
        }
        if (structural_match < 0)
            return -1;
        if (!structural_match)
            continue;
        if (target_provider_add(&provider, deps->libs[i].path) < 0)
            return -1;
    }
    if (!provider)
        return 0;
    *path_out = provider;
    return 1;
}

/* musl resolves a slash-free DT_NEEDED by reusing the first already-loaded
 * object whose loader shortname exactly matches the request.  That identity
 * is the name by which the startup closure loaded the object, not an
 * arbitrary DT_SONAME or the provider selected by resolving the helper in
 * isolation.  Reproduce that rule from the immutable target closure and
 * reject distinct providers for one shortname as ambiguous. */
static int target_musl_shortname_provider(const struct dep_list *deps,
                                          const char *name,
                                          const char **path_out)
{
    const char *provider = NULL;

    if (!deps || deps->runtime_family != DEP_RUNTIME_MUSL || !name ||
        !name[0] || strchr(name, '/') || !path_out)
        return -1;
    /* The dependency resolver also binds the interpreter's explicit ELF
     * SONAME to the combined libc object.  This is not its path basename:
     * the latter can collide with an unrelated runtime's libc spelling. */
    if ((dlfrz_musl_reserved_soname(name) ||
         (deps->interp_soname && strcmp(name, deps->interp_soname) == 0)) &&
        target_provider_add(&provider, deps->interp_path) < 0)
        return -1;
    for (int i = 0; i < deps->count; i++) {
        const char *loaded_name = deps->libs[i].name;

        if (!loaded_name || strchr(loaded_name, '/') ||
            strcmp(loaded_name, name) != 0)
            continue;
        if (target_provider_add(&provider, deps->libs[i].path) < 0)
            return -1;
    }
    if (!provider)
        return 0;
    *path_out = provider;
    return 1;
}

static int preload_versions_compatible(const char *helper_path,
                                       const struct elf_info *helper,
                                       struct dep_list *deps,
                                       const char *interp_soname)
{
    /* musl resolves relocations by symbol name and does not validate
     * DT_VERNEED/DT_VERDEF names.  Its Versym handling only excludes hidden
     * provider definitions.  The metadata was still parsed and bounded by
     * elf_parse(); no compatibility rejection is needed for this ABI. */
    if (deps->runtime_family == DEP_RUNTIME_MUSL)
        return 1;

    for (size_t i = 0; i < helper->version_requirement_count; i++) {
        const char *name = helper->version_requirements[i].file;
        const char *provider_path = NULL;
        char *aux_provider = NULL;
        struct elf_info provider;
        int resolved;
        int matches;

        /* One check covers every requirement in this VERNEED group. */
        for (size_t j = 0; j < i; j++)
            if (strcmp(helper->version_requirements[j].file, name) == 0)
                goto already_checked;

        resolved = target_runtime_provider(deps, interp_soname, name,
                                           &provider_path);
        if (resolved == 0) {
            resolved = dep_resolve_aux_dependency(
                deps, helper_path, name, &aux_provider);
            provider_path = aux_provider;
        }
        if (resolved != 1 || elf_parse(provider_path, &provider) < 0) {
            free(aux_provider);
            return 0;
        }
        matches = elf_version_requirements_match(helper, name, &provider);
        elf_info_free(&provider);
        free(aux_provider);
        if (!matches)
            return 0;

already_checked:
        ;
    }
    return 1;
}

/* Rank preload DSOs by ELF ABI and runtime identity, rather than compiler
 * names, libc path spelling, or application name.  Every helper dependency
 * must resolve to the exact provider already present in the target startup
 * graph; a dependency-free helper remains a valid fallback. */
static int preload_target_score(const char *path, struct dep_list *deps,
                                const char *interp_soname)
{
    struct elf_info info;
    int score = -1;
    int native_musl_dependency = 0;

    if (elf_parse(path, &info) < 0)
        return -1;
    if (!info.is_dynamic || !info.is_pie ||
        (info.interp && info.interp[0]) ||
        info.ei_class != deps->target_ei_class ||
        info.e_machine != deps->target_e_machine ||
        !preload_versions_compatible(path, &info, deps, interp_soname))
        goto out;

    score = 0;
    for (int i = 0; i < info.needed_count; i++) {
        const char *startup_provider = NULL;
        char *helper_provider = NULL;
        int runtime_match;
        int helper_match;

        /* Unlike the GNU loader, musl performs this slash-free lookup
         * against loader shortnames before searching the helper's RUNPATH.
         * Resolving the helper alone can therefore name a different file
         * even though that file will never be mapped.  The traced child is
         * still the authoritative strong-import/relocation check: a helper
         * whose name-only imports are absent cannot publish V10 readiness and
         * the trace fails without producing an artifact. */
        if (deps->runtime_family == DEP_RUNTIME_MUSL &&
            !strchr(info.needed[i], '/')) {
            runtime_match = target_musl_shortname_provider(
                deps, info.needed[i], &startup_provider);
            if (runtime_match != 1) {
                score = -1;
                goto out;
            }
            if (info.version_requirement_count == 0 &&
                paths_name_same_file(startup_provider, deps->interp_path))
                native_musl_dependency = 1;
            score++;
            continue;
        }

        runtime_match = target_runtime_provider(
            deps, interp_soname, info.needed[i], &startup_provider);

        if (runtime_match != 1 ||
            dep_resolve_aux_dependency(
                deps, path, info.needed[i], &helper_provider) != 1) {
            free(helper_provider);
            score = -1;
            goto out;
        }
        helper_match = paths_name_same_file(
            startup_provider, helper_provider);
        free(helper_provider);
        if (!helper_match) {
            score = -1;
            goto out;
        }
        score++;
    }

    /* Every helper DT_NEEDED must resolve to an identity which is already in
     * the target startup graph.  Instrumentation-only DSOs would perturb
     * RTLD_NOLOAD, weak/global lookup, and reuse semantics even if omitted
     * from the eventual manifest. */

out:
    elf_info_free(&info);
    /* A renamed musl interpreter can also satisfy a GNU helper's libc.so.6
     * shortname.  That is a valid compatibility fallback, but prefer an
     * unversioned libc helper over one whose version requirements musl
     * would ignore. GNU-specific imports may otherwise fail before trace
     * readiness is published, despite identical dependency shortnames. */
    if (score >= 0 && deps->runtime_family == DEP_RUNTIME_MUSL)
        return native_musl_dependency ? 2 : score > 0 ? 1 : 0;
    return score;
}

/* The helper defines dlopen.  Before glibc 2.34 a program which does not
 * load libdl has no definition of its own, so a weak reference which should
 * be null would find the helper's.  Return the object holding one. */
static const char *trace_exposes_dlopen(const char *exe_path,
                                        const struct dep_list *deps)
{
    const char *reference = NULL;
    struct elf_info info;

    if (deps->runtime_family != DEP_RUNTIME_GNU)
        return NULL;
    for (int i = -1; i < deps->count; i++) {
        const char *path = i < 0 ? exe_path : deps->libs[i].path;
        int provides = 0;

        if (!path || elf_parse(path, &info) < 0)
            continue;
        /* A DT_NEEDED entry may spell a pathname, so go by DT_SONAME. */
        if (i >= 0 && info.soname && strcmp(info.soname, "libdl.so.2") == 0)
            provides = 1;
        else if (i >= 0 && info.soname &&
                 strcmp(info.soname, "libc.so.6") == 0)
            for (size_t j = 0; j < info.version_definition_count; j++)
                provides |= strcmp(info.version_definitions[j].name,
                                   "GLIBC_2.34") == 0;
        if (info.references_dlopen && !reference)
            reference = path;
        elf_info_free(&info);
        if (provides)
            return NULL;
    }
    return reference;
}

static char *find_compatible_preload(const char *self,
                                     struct dep_list *deps,
                                     int verbose)
{
    static const char *const candidates[] = {
        "dlfreeze-preload.so",
        "dlfreeze-preload-static.so",
    };
    char *interp_soname;
    char *best = NULL;
    int best_score = -1;

    interp_soname = target_interp_soname(deps);

    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); i++) {
        char *path = find_sibling(self, candidates[i]);
        int score;

        if (!path)
            continue;
        score = preload_target_score(path, deps, interp_soname);
        if (score < 0) {
            if (verbose)
                printf("trace helper rejected: %s (target ABI mismatch)\n",
                       path);
            free(path);
            continue;
        }
        if (verbose)
            printf("trace helper candidate: %s (runtime score %d)\n",
                   path, score);
        if (score > best_score) {
            free(best);
            best = path;
            best_score = score;
        } else {
            free(path);
        }
    }
    if (verbose && best)
        printf("trace helper: %s\n", best);
    free(interp_soname);
    return best;
}

/* resolve a program name via PATH */
static char *resolve_executable_candidate(const char *path)
{
    struct stat st;
    char *resolved;

    if (!path || access(path, X_OK) < 0)
        return NULL;
    resolved = realpath(path, NULL);
    if (!resolved)
        return NULL;
    if (stat(resolved, &st) < 0 || !S_ISREG(st.st_mode) ||
        access(resolved, X_OK) < 0) {
        free(resolved);
        return NULL;
    }
    return resolved;
}

static char *resolve_exe(const char *name)
{
    const char *pathenv;
    const char *start;
    char *default_path = NULL;
    char *result = NULL;

    if (!name || !name[0])
        return NULL;
    if (strchr(name, '/'))
        return resolve_executable_candidate(name);

    pathenv = getenv("PATH");
    if (!pathenv) {
        size_t size = confstr(_CS_PATH, NULL, 0);

        if (size == 0 || !(default_path = malloc(size)) ||
            confstr(_CS_PATH, default_path, size) == 0) {
            free(default_path);
            return NULL;
        }
        pathenv = default_path;
    }

    /* Empty PATH components mean the current directory.  strtok_r() drops
     * those components and can therefore resolve a different executable
     * than execvp(3). */
    start = pathenv;
    for (;;) {
        const char *separator = strchr(start, ':');
        size_t dir_len = separator ? (size_t)(separator - start)
                                   : strlen(start);
        char full[PATH_MAX];
        int len;

        if (dir_len == 0)
            len = snprintf(full, sizeof(full), "./%s", name);
        else if (dir_len <= INT_MAX)
            len = snprintf(full, sizeof(full), "%.*s/%s", (int)dir_len,
                           start, name);
        else
            len = -1;
        if (len >= 0 && (size_t)len < sizeof(full) &&
            (result = resolve_executable_candidate(full)) != NULL) {
            free(default_path);
            return result;
        }
        if (!separator)
            break;
        start = separator + 1;
    }
    free(default_path);
    return NULL;
}

/* /proc/self/exe is the strongest identity because it remains attached to
 * the running file after rename/unlink.  It is not universally mounted in
 * containers and chroots, however.  AT_EXECFN is kernel-supplied and normally
 * names the same execve input; argv[0]/PATH is the final conventional fallback.
 * Both fallback spellings are canonicalized before sibling discovery so a
 * relative invocation does not accidentally search the current directory. */
static int resolve_running_executable(const char *argv0,
                                      char path[PATH_MAX])
{
    ssize_t length;
    char *resolved = NULL;
    const char *execfn;

    if (!path) {
        errno = EINVAL;
        return -1;
    }
    length = readlink("/proc/self/exe", path, PATH_MAX - 1);
    if (length >= 0 && length < PATH_MAX - 1) {
        path[length] = '\0';
        return 0;
    }

    execfn = (const char *)(uintptr_t)getauxval(AT_EXECFN);
    if (execfn && execfn[0])
        resolved = resolve_exe(execfn);
    if (!resolved && argv0 && argv0[0] &&
        (!execfn || strcmp(argv0, execfn) != 0))
        resolved = resolve_exe(argv0);
    if (!resolved) {
        errno = ENOENT;
        return -1;
    }
    length = (ssize_t)strlen(resolved);
    if (length >= PATH_MAX) {
        free(resolved);
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(path, resolved, (size_t)length + 1);
    free(resolved);
    return 0;
}

static int match_glob(const char *pattern, const char *path)
{
    /* Without FNM_PATHNAME, '*' intentionally spans directory separators. */
    return fnmatch(pattern, path, 0) == 0;
}

enum glob_token_kind {
    GLOB_TOKEN_LITERAL,
    GLOB_TOKEN_ANY,
    GLOB_TOKEN_STAR
};

/* Parse only enough of fnmatch's grammar to answer an existential question.
 * Bracket expressions are deliberately over-approximated as "any byte": this
 * can retain an irrelevant directory but can never omit a relevant one. */
static enum glob_token_kind glob_token_at(const char *pattern, size_t length,
                                          size_t position,
                                          size_t *next_position,
                                          unsigned char *literal)
{
    unsigned char value = (unsigned char)pattern[position];

    if (value == '*') {
        *next_position = position + 1;
        return GLOB_TOKEN_STAR;
    }
    if (value == '?') {
        *next_position = position + 1;
        return GLOB_TOKEN_ANY;
    }
    if (value == '\\' && position + 1 < length) {
        *literal = (unsigned char)pattern[position + 1];
        *next_position = position + 2;
        return GLOB_TOKEN_LITERAL;
    }
    if (value == '[') {
        size_t end = position + 1;

        if (end < length && (pattern[end] == '!' || pattern[end] == '^'))
            end++;
        if (end < length && pattern[end] == ']')
            end++;
        while (end < length && pattern[end] != ']') {
            if (pattern[end] == '\\' && end + 1 < length)
                end += 2;
            else
                end++;
        }
        *next_position = end < length ? end + 1 : position + 1;
        return GLOB_TOKEN_ANY;
    }
    *literal = value;
    *next_position = position + 1;
    return GLOB_TOKEN_LITERAL;
}

static void glob_epsilon_closure(const char *pattern, size_t length,
                                 unsigned char states[PATH_MAX + 1])
{
    for (size_t position = 0; position < length; position++) {
        if (states[position] && pattern[position] == '*')
            states[position + 1] = 1;
    }
}

static void glob_consume_fixed(const char *pattern, size_t length,
                               const unsigned char current[PATH_MAX + 1],
                               unsigned char next[PATH_MAX + 1],
                               unsigned char input)
{
    memset(next, 0, PATH_MAX + 1);
    for (size_t position = 0; position < length; position++) {
        size_t after;
        unsigned char literal = 0;
        enum glob_token_kind kind;

        if (!current[position])
            continue;
        kind = glob_token_at(pattern, length, position, &after, &literal);
        if (kind == GLOB_TOKEN_STAR)
            next[position] = 1;
        else if (kind == GLOB_TOKEN_ANY || literal == input)
            next[after] = 1;
    }
    glob_epsilon_closure(pattern, length, next);
}

static void glob_consume_some_nonslash(
    const char *pattern, size_t length,
    const unsigned char current[PATH_MAX + 1],
    unsigned char next[PATH_MAX + 1])
{
    memset(next, 0, PATH_MAX + 1);
    for (size_t position = 0; position < length; position++) {
        size_t after;
        unsigned char literal = 0;
        enum glob_token_kind kind;

        if (!current[position])
            continue;
        kind = glob_token_at(pattern, length, position, &after, &literal);
        if (kind == GLOB_TOKEN_STAR)
            next[position] = 1;
        else if (kind == GLOB_TOKEN_ANY || literal != '/')
            next[after] = 1;
    }
    glob_epsilon_closure(pattern, length, next);
}

/* Return whether the glob can match rpath plus exactly one non-empty path
 * component.  This is the directory-probe scope intended by -f: a glob for
 * /foo/a-prefix selects an observed /foo, while a nested /foo/bar glob does
 * not select / or /foo.
 * The NFA uses fnmatch-compatible '*' slash behavior for the fixed prefix. */
static int glob_may_match_immediate_child(const char *pattern,
                                          const char *rpath)
{
    unsigned char states[PATH_MAX + 1] = {0};
    unsigned char next[PATH_MAX + 1];
    unsigned char reachable[PATH_MAX + 1];
    size_t pattern_len = strlen(pattern);
    size_t rpath_len = strlen(rpath);

    if (pattern_len >= PATH_MAX || rpath_len >= PATH_MAX)
        return 1;
    for (size_t i = 0; i < pattern_len; i++) {
        if ((unsigned char)pattern[i] >= 0x80)
            return 1;
    }
    for (size_t i = 0; i < rpath_len; i++) {
        if ((unsigned char)rpath[i] >= 0x80)
            return 1;
    }

    states[0] = 1;
    glob_epsilon_closure(pattern, pattern_len, states);
    for (size_t i = 0; i < rpath_len; i++) {
        glob_consume_fixed(pattern, pattern_len, states, next,
                           (unsigned char)rpath[i]);
        memcpy(states, next, sizeof(states));
    }
    if (rpath_len == 0 || rpath[rpath_len - 1] != '/') {
        glob_consume_fixed(pattern, pattern_len, states, next, '/');
        memcpy(states, next, sizeof(states));
    }

    /* A child component is non-empty.  Then find the transitive closure of
     * states reachable by additional non-slash bytes. */
    glob_consume_some_nonslash(pattern, pattern_len, states, reachable);
    for (;;) {
        int changed = 0;

        if (reachable[pattern_len])
            return 1;
        glob_consume_some_nonslash(pattern, pattern_len, reachable, next);
        for (size_t i = 0; i <= pattern_len; i++) {
            if (next[i] && !reachable[i]) {
                reachable[i] = 1;
                changed = 1;
            }
        }
        glob_epsilon_closure(pattern, pattern_len, reachable);
        if (!changed)
            return reachable[pattern_len] != 0;
    }
}

/* ------------------------------------------------------------------ */
/* Capture data files opened during a traced run with the same preload */
/* helper that records exact dlopen requests.                           */
/* ------------------------------------------------------------------ */
static int dir_matches_patterns(const char *rpath, const char **patterns,
                                int npatterns)
{
    for (int i = 0; i < npatterns; i++) {
        if (match_glob(patterns[i], rpath) ||
            glob_may_match_immediate_child(patterns[i], rpath))
            return 1;
    }

    return 0;
}

static int file_request_matches_patterns(const char *path, int is_dir,
                                         const char **patterns,
                                         int npatterns)
{
    if (is_dir)
        return dir_matches_patterns(path, patterns, npatterns);

    for (int i = 0; i < npatterns; i++) {
        if (match_glob(patterns[i], path))
            return 1;
    }
    return 0;
}

static int path_is_known_dep(const char *rpath, const char *exe_path,
                             const struct dep_list *deps)
{
    if (strcmp(rpath, exe_path) == 0)
        return 1;
    if (deps->interp_path && strcmp(rpath, deps->interp_path) == 0)
        return 1;

    for (int i = 0; i < deps->count; i++) {
        if (deps->libs[i].path && strcmp(rpath, deps->libs[i].path) == 0)
            return 1;
    }

    return 0;
}

struct file_trace_snapshot {
    uint64_t device;
    uint64_t inode;
    uint64_t type;
    uint64_t size;
    uint64_t mtime_sec;
    uint64_t mtime_nsec;
    uint64_t ctime_sec;
    uint64_t ctime_nsec;
};

static int file_trace_snapshot_matches_stat(
    const struct file_trace_snapshot *snapshot, const struct stat *st,
    int is_dir);

static int path_matches_patterns(const char *path, const char **patterns,
                                 int npatterns)
{
    for (int i = 0; i < npatterns; i++)
        if (match_glob(patterns[i], path))
            return 1;
    return 0;
}

static unsigned char captured_dirent_type(int directory_fd,
                                          const struct dirent *entry)
{
    struct stat status;

    if (entry->d_type != DT_UNKNOWN)
        return entry->d_type;
    if (fstatat(directory_fd, entry->d_name, &status,
                AT_SYMLINK_NOFOLLOW) < 0)
        return DT_UNKNOWN;
    if (S_ISREG(status.st_mode)) return DT_REG;
    if (S_ISDIR(status.st_mode)) return DT_DIR;
    if (S_ISLNK(status.st_mode)) return DT_LNK;
    if (S_ISCHR(status.st_mode)) return DT_CHR;
    if (S_ISBLK(status.st_mode)) return DT_BLK;
    if (S_ISFIFO(status.st_mode)) return DT_FIFO;
    if (S_ISSOCK(status.st_mode)) return DT_SOCK;
    return DT_UNKNOWN;
}

/* Snapshot exactly the selected immediate members of a directory which the
 * traced program successfully enumerated.  Member placeholders retain
 * readdir identity and d_type only; bytes are embedded only when a member is
 * itself opened or stat'ed during the trace. */
static int snapshot_captured_directory(
    const char *request_path, const char *source_path,
    const char **patterns, int npatterns, struct data_file_list *out,
    const struct file_trace_snapshot *trace_snapshot)
{
    struct stat before_status;
    struct stat after_status;
    DIR *directory = NULL;
    int directory_fd;
    int capture_all_members;
    int retained_directory;
    int read_error = 0;

    directory_fd = open(source_path,
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (directory_fd < 0 || fstat(directory_fd, &before_status) < 0 ||
        !file_trace_snapshot_matches_stat(
            trace_snapshot, &before_status, 1)) {
        if (directory_fd >= 0)
            close(directory_fd);
        errno = ESTALE;
        return -1;
    }
    directory = fdopendir(directory_fd);
    if (!directory) {
        close(directory_fd);
        return -1;
    }

    capture_all_members = path_matches_patterns(
        request_path, patterns, npatterns);
    retained_directory = capture_all_members;
    errno = 0;
    for (;;) {
        struct dirent *entry;
        char request_child[PATH_MAX];
        size_t request_length;
        size_t name_length;
        size_t separator_length;
        unsigned char type;

        errno = 0;
        entry = readdir(directory);
        if (!entry) {
            read_error = errno;
            break;
        }
        if (strcmp(entry->d_name, ".") == 0 ||
            strcmp(entry->d_name, "..") == 0)
            continue;
        request_length = strlen(request_path);
        name_length = strlen(entry->d_name);
        separator_length = request_length == 1 && request_path[0] == '/'
            ? 0 : 1;
        if (request_length > sizeof(request_child) - 1 ||
            separator_length > sizeof(request_child) - 1 - request_length ||
            name_length > sizeof(request_child) - 1 - request_length -
                              separator_length) {
            read_error = ENAMETOOLONG;
            break;
        }
        memcpy(request_child, request_path, request_length);
        if (separator_length)
            request_child[request_length++] = '/';
        memcpy(request_child + request_length, entry->d_name,
               name_length + 1);
        if (!capture_all_members &&
            !path_matches_patterns(request_child, patterns, npatterns))
            continue;

        type = captured_dirent_type(directory_fd, entry);
        if (!dlfrz_dirent_type_canonical(type)) {
            read_error = EIO;
            break;
        }
        if (type == DT_DIR)
            data_file_list_add_directory(out, request_child);
        else
            data_file_list_add_virtual(out, request_child, type);
        if (out->failed) {
            read_error = ENOMEM;
            break;
        }
        retained_directory = 1;
    }

    if (fstat(directory_fd, &after_status) < 0 ||
        !file_trace_snapshot_matches_stat(
            trace_snapshot, &after_status, 1)) {
        if (!read_error)
            read_error = ESTALE;
    }
    if (closedir(directory) < 0 && !read_error)
        read_error = errno;
    if (read_error) {
        errno = read_error;
        return -1;
    }
    if (retained_directory)
        data_file_list_add_directory(out, request_path);
    return out->failed ? -1 : 0;
}

static int process_captured_path(const char *exe_path, const char **patterns,
                                 int npatterns, struct data_file_list *out,
                                 struct dep_list *deps,
                                 const char *request_path,
                                 const char *source_path, int is_dir,
                                 const struct stat *source_st,
                                 const struct file_trace_snapshot *trace_snapshot,
                                 const struct dep_file_snapshot *snapshot)
{
    if (is_dir) {
        if (!source_st || !S_ISDIR(source_st->st_mode))
            return -1;
        if (!dir_matches_patterns(request_path, patterns, npatterns))
            return 0;

        return snapshot_captured_directory(
            request_path, source_path, patterns, npatterns, out,
            trace_snapshot);
    }

    if (!source_st || !S_ISREG(source_st->st_mode) || !snapshot ||
        !snapshot->valid)
        return -1;

    if (strcmp(request_path, source_path) == 0 &&
        path_is_known_dep(source_path, exe_path, deps))
        return 0;

    for (int i = 0; i < npatterns; i++) {
        if (match_glob(patterns[i], request_path)) {
            data_file_list_add(out, request_path, source_path, snapshot);
            return out->failed ? -1 : 0;
        }
    }
    return 0;
}

/* Record a path that was probed during execution but did not exist at
 * freeze time.  At runtime the VFS will honour these entries and return
 * ENOENT even if the file has since appeared on the target system. */
static int process_captured_negative_path(const char **patterns, int npatterns,
                                          struct data_file_list *out,
                                          const char *path)
{
    struct stat sb;
    int selected = 0;

    if (!path || path[0] != '/')
        return -1;

    for (int i = 0; i < npatterns; i++) {
        if (match_glob(patterns[i], path)) {
            selected = 1;
            break;
        }
    }
    if (!selected)
        return 0;

    /* A selected negative observation is part of runtime lookup semantics.
     * If it appeared after the trace, silently omitting the record would let
     * the frozen program fall through to unrelated host state. */
    if (stat(path, &sb) == 0) {
        errno = ESTALE;
        return -1;
    }
    if (errno != ENOENT && errno != ENOTDIR)
        return -1;
    data_file_list_add_negative(out, path);
    return out->failed ? -1 : 0;
}

static void finish_captured_paths(struct data_file_list *out, int verbose)
{
    if (verbose || out->count > 0) {
        printf("  data files : %d matched\n", out->count);
        if (verbose) {
            for (int i = 0; i < out->count; i++) {
                printf("    %s", out->paths[i]);
                if (out->source_paths[i] &&
                    strcmp(out->paths[i], out->source_paths[i]) != 0)
                    printf(" <- %s", out->source_paths[i]);
                putchar('\n');
            }
        }
    }
}

static int file_trace_hex_value(char value)
{
    if (value >= '0' && value <= '9') return value - '0';
    if (value >= 'a' && value <= 'f') return value - 'a' + 10;
    return -1;
}

static int file_trace_hex_decode(const char *hex, size_t hex_len,
                                 char *out, size_t out_size)
{
    if (hex_len == 0 || (hex_len & 1) != 0 || hex_len / 2 >= out_size)
        return -1;
    for (size_t i = 0; i < hex_len; i += 2) {
        int hi = file_trace_hex_value(hex[i]);
        int lo = file_trace_hex_value(hex[i + 1]);

        if (hi < 0 || lo < 0 || (hi == 0 && lo == 0))
            return -1;
        out[i / 2] = (char)((hi << 4) | lo);
    }
    out[hex_len / 2] = '\0';
    return 0;
}

struct file_trace_pending_operation {
    uint64_t pid;
    uint64_t attempt;
    char begin_kind;
};

static size_t file_trace_pending_operation_index(
    const struct file_trace_pending_operation *pending, size_t count,
    uint64_t pid, uint64_t attempt)
{
    size_t index;

    for (index = 0; index < count; index++) {
        if (pending[index].pid == pid &&
            pending[index].attempt == attempt)
            break;
    }
    return index;
}

static int file_trace_pid_has_pending_call(
    const struct file_trace_pending_operation *pending, size_t count,
    uint64_t pid)
{
    for (size_t index = 0; index < count; index++) {
        if (pending[index].pid == pid &&
            pending[index].begin_kind == 'B')
            return 1;
    }
    return 0;
}

_Static_assert(sizeof(((struct stat *)0)->st_dev) <= sizeof(uint64_t),
               "file-trace device identity exceeds wire width");
_Static_assert(sizeof(((struct stat *)0)->st_ino) <= sizeof(uint64_t),
               "file-trace inode identity exceeds wire width");
_Static_assert(sizeof(((struct stat *)0)->st_size) <= sizeof(uint64_t),
               "file-trace size exceeds wire width");
_Static_assert(sizeof(((struct stat *)0)->st_mtim.tv_sec) <= sizeof(uint64_t),
               "file-trace timestamp exceeds wire width");

static int file_trace_u64_decode(const char *hex, uint64_t *value_out)
{
    uint64_t value = 0;

    if (!hex || !value_out || strlen(hex) != 16)
        return -1;
    for (size_t i = 0; i < 16; i++) {
        int digit = file_trace_hex_value(hex[i]);

        if (digit < 0)
            return -1;
        value = (value << 4) | (uint64_t)digit;
    }
    *value_out = value;
    return 0;
}

static int file_trace_fixed_u64_decode(const char *hex, uint64_t *value_out)
{
    uint64_t value = 0;

    if (!hex || !value_out)
        return -1;
    for (size_t i = 0; i < 16; i++) {
        int digit = file_trace_hex_value(hex[i]);

        if (digit < 0)
            return -1;
        value = (value << 4) | (uint64_t)digit;
    }
    *value_out = value;
    return 0;
}

static int file_trace_snapshot_decode(char *const fields[8],
                                      struct file_trace_snapshot *snapshot)
{
    uint64_t values[8];

    if (!fields || !snapshot)
        return -1;
    for (size_t i = 0; i < 8; i++) {
        if (file_trace_u64_decode(fields[i], &values[i]) < 0)
            return -1;
    }
    snapshot->device = values[0];
    snapshot->inode = values[1];
    snapshot->type = values[2];
    snapshot->size = values[3];
    snapshot->mtime_sec = values[4];
    snapshot->mtime_nsec = values[5];
    snapshot->ctime_sec = values[6];
    snapshot->ctime_nsec = values[7];
    if (snapshot->mtime_nsec > 999999999 ||
        snapshot->ctime_nsec > 999999999)
        return -1;
    return 0;
}

static void file_trace_snapshot_from_stat(struct file_trace_snapshot *snapshot,
                                          const struct stat *st)
{
    snapshot->device = (uint64_t)st->st_dev;
    snapshot->inode = (uint64_t)st->st_ino;
    snapshot->type = (uint64_t)(st->st_mode & S_IFMT);
    snapshot->size = (uint64_t)st->st_size;
    snapshot->mtime_sec = (uint64_t)st->st_mtim.tv_sec;
    snapshot->mtime_nsec = (uint64_t)st->st_mtim.tv_nsec;
    snapshot->ctime_sec = (uint64_t)st->st_ctim.tv_sec;
    snapshot->ctime_nsec = (uint64_t)st->st_ctim.tv_nsec;
}

static int file_trace_snapshot_matches_stat(
    const struct file_trace_snapshot *snapshot, const struct stat *st,
    int is_dir)
{
    struct file_trace_snapshot current;

    if (!snapshot || !st)
        return 0;
    file_trace_snapshot_from_stat(&current, st);
    if (snapshot->device != current.device ||
        snapshot->inode != current.inode || snapshot->type != current.type)
        return 0;
    if (is_dir)
        return snapshot->type == (uint64_t)S_IFDIR &&
               snapshot->size == current.size &&
               snapshot->mtime_sec == current.mtime_sec &&
               snapshot->mtime_nsec == current.mtime_nsec &&
               snapshot->ctime_sec == current.ctime_sec &&
               snapshot->ctime_nsec == current.ctime_nsec;
    return snapshot->type == (uint64_t)S_IFREG &&
           snapshot->size == current.size &&
           snapshot->mtime_sec == current.mtime_sec &&
           snapshot->mtime_nsec == current.mtime_nsec &&
           snapshot->ctime_sec == current.ctime_sec &&
           snapshot->ctime_nsec == current.ctime_nsec;
}

static int trace_fd_has_header(int trace_fd, const char *expected)
{
    char line[128];
    size_t expected_length;
    ssize_t length;

    if (trace_fd < 0 || !expected)
        return 0;
    expected_length = strlen(expected);
    if (expected_length + 1 > sizeof(line))
        return 0;
    do {
        length = pread(trace_fd, line, expected_length + 1, 0);
    } while (length < 0 && errno == EINTR);
    return length == (ssize_t)(expected_length + 1) &&
           memcmp(line, expected, expected_length) == 0 &&
           line[expected_length] == '\n';
}

static void dump_trace_fd(int trace_fd, const char *heading)
{
    char buffer[4096];
    off_t offset = 0;

    if (trace_fd < 0)
        return;
    printf("%s\n", heading);
    for (;;) {
        ssize_t length;

        do {
            length = pread(trace_fd, buffer, sizeof(buffer), offset);
        } while (length < 0 && errno == EINTR);
        if (length <= 0)
            break;
        printf("  %.*s", (int)length, buffer);
        offset += length;
    }
}

struct trace_record_blob {
    unsigned char *bytes;
    size_t size;
};

static void trace_record_blob_free(struct trace_record_blob *blob)
{
    if (!blob)
        return;
    free(blob->bytes);
    blob->bytes = NULL;
    blob->size = 0;
}

static int trace_record_blob_read_fd(int fd, struct trace_record_blob *blob)
{
    struct stat status;
    unsigned char *bytes = NULL;
    size_t size;
    size_t offset = 0;

    if (fd < 0 || !blob || blob->bytes || blob->size != 0 ||
        fstat(fd, &status) < 0 || !S_ISREG(status.st_mode) ||
        status.st_size < 0 || (uintmax_t)status.st_size > SIZE_MAX) {
        errno = EINVAL;
        return -1;
    }
    size = (size_t)status.st_size;
    if (size > 0) {
        bytes = malloc(size);
        if (!bytes)
            return -1;
    }
    while (offset < size) {
        ssize_t count = pread(fd, bytes + offset, size - offset,
                              (off_t)offset);

        if (count > 0) {
            offset += (size_t)count;
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        free(bytes);
        if (count == 0)
            errno = EIO;
        return -1;
    }
    blob->bytes = bytes;
    blob->size = size;
    return 0;
}

static int parse_preload_file_trace(int trace_fd, const char *exe_path,
                                    const char **patterns, int npatterns,
                                    struct data_file_list *out,
                                    struct dep_list *deps)
{
    FILE *tf = trace_fd >= 0 ? fdopen(trace_fd, "r") : NULL;
    char line[4 * PATH_MAX + 256];
    int saw_header = 0;
    int saw_owner = 0;
    int saw_record = 0;
    uint64_t owner_pid = 0;
    uint64_t pending_exec_attempts[1024];
    size_t pending_exec_count = 0;
    struct file_trace_pending_operation pending_operations[1024];
    size_t pending_operation_count = 0;

    if (!tf) {
        if (trace_fd >= 0)
            close(trace_fd);
        return -1;
    }
    if (flock(fileno(tf), LOCK_EX | LOCK_NB) < 0) {
        fprintf(stderr,
                "dlfreeze: file trace is still owned by a live traced "
                "process\n");
        fclose(tf);
        return -1;
    }

    while (fgets(line, sizeof(line), tf)) {
        size_t len = strlen(line);
        char request[PATH_MAX];
        char source[PATH_MAX];

        if (len == 0 || line[len - 1] != '\n') {
            fprintf(stderr, "dlfreeze: malformed or truncated file trace\n");
            fclose(tf);
            return -1;
        }
        line[--len] = '\0';
        if (len > 0 && line[len - 1] == '\r') {
            fprintf(stderr, "dlfreeze: unsupported newline in file trace\n");
            fclose(tf);
            return -1;
        }

        if (strcmp(line, "#DLFREEZE_PRELOAD_TRACE_V9") == 0) {
            if (saw_header) {
                fprintf(stderr,
                        "dlfreeze: duplicate file trace version header\n");
                fclose(tf);
                return -1;
            }
            saw_header = 1;
            continue;
        }
        if (strcmp(line, "#DLFREEZE_PRELOAD_TRACE_V8") == 0) {
            fprintf(stderr,
                    "dlfreeze: file trace V8 has no file-operation "
                    "transactions and is unsupported\n");
            fclose(tf);
            return -1;
        }
        if (strcmp(line, "#DLFREEZE_PRELOAD_TRACE_V7") == 0) {
            fprintf(stderr,
                    "dlfreeze: file trace V7 has no owner-exec provenance "
                    "and is unsupported\n");
            fclose(tf);
            return -1;
        }
        if (!saw_header) {
            fprintf(stderr, "dlfreeze: unsupported file trace format\n");
            fclose(tf);
            return -1;
        }
        if (len == 18 && line[0] == 'O' && line[1] == ' ') {
            if (saw_owner || saw_record ||
                file_trace_fixed_u64_decode(line + 2, &owner_pid) < 0 ||
                owner_pid == 0) {
                fprintf(stderr,
                        "dlfreeze: malformed or duplicate file trace owner "
                        "record\n");
                fclose(tf);
                return -1;
            }
            saw_owner = 1;
            continue;
        }
        if (len > 0 && line[0] == 'O') {
            fprintf(stderr,
                    "dlfreeze: malformed or duplicate file trace owner "
                    "record\n");
            fclose(tf);
            return -1;
        }
        if (saw_owner && len == 35 &&
            (line[0] == 'E' || line[0] == 'C') && line[1] == ' ' &&
            line[18] == ' ') {
            uint64_t record_pid;
            uint64_t attempt;
            size_t index;

            if (file_trace_fixed_u64_decode(line + 2, &record_pid) < 0 ||
                record_pid != owner_pid ||
                file_trace_fixed_u64_decode(line + 19, &attempt) < 0 ||
                attempt == 0) {
                fprintf(stderr, "dlfreeze: malformed file trace exec record\n");
                fclose(tf);
                return -1;
            }
            for (index = 0; index < pending_exec_count; index++) {
                if (pending_exec_attempts[index] == attempt)
                    break;
            }
            if (line[0] == 'E') {
                if (index != pending_exec_count ||
                    pending_exec_count >=
                        sizeof(pending_exec_attempts) /
                            sizeof(pending_exec_attempts[0])) {
                    fprintf(stderr,
                            "dlfreeze: malformed file trace exec record\n");
                    fclose(tf);
                    return -1;
                }
                pending_exec_attempts[pending_exec_count++] = attempt;
            } else {
                if (index == pending_exec_count) {
                    fprintf(stderr,
                            "dlfreeze: malformed file trace exec record\n");
                    fclose(tf);
                    return -1;
                }
                pending_exec_count--;
                pending_exec_attempts[index] =
                    pending_exec_attempts[pending_exec_count];
            }
            saw_record = 1;
            continue;
        }
        if (len > 0 && (line[0] == 'E' || line[0] == 'C')) {
            fprintf(stderr, "dlfreeze: malformed file trace exec record\n");
            fclose(tf);
            return -1;
        }
        /* V9 file calls use B/K and descriptor-table mutations use V/W.
         * Both share one pid+attempt namespace so malformed, duplicated, or
         * cross-process closes cannot make a partial trace look complete. */
        if (saw_owner && len == 35 &&
            (line[0] == 'B' || line[0] == 'K' ||
             line[0] == 'V' || line[0] == 'W') &&
            line[1] == ' ' && line[18] == ' ') {
            uint64_t record_pid;
            uint64_t attempt;
            size_t index;

            if (file_trace_fixed_u64_decode(line + 2, &record_pid) < 0 ||
                record_pid == 0 ||
                file_trace_fixed_u64_decode(line + 19, &attempt) < 0 ||
                attempt == 0) {
                fprintf(stderr,
                        "dlfreeze: malformed file trace operation record\n");
                fclose(tf);
                return -1;
            }
            index = file_trace_pending_operation_index(
                pending_operations, pending_operation_count,
                record_pid, attempt);
            if (line[0] == 'B' || line[0] == 'V') {
                if (index != pending_operation_count ||
                    pending_operation_count >=
                        sizeof(pending_operations) /
                            sizeof(pending_operations[0])) {
                    fprintf(stderr,
                            "dlfreeze: duplicate or excessive file trace "
                            "operation begin\n");
                    fclose(tf);
                    return -1;
                }
                pending_operations[pending_operation_count].pid = record_pid;
                pending_operations[pending_operation_count].attempt = attempt;
                pending_operations[pending_operation_count].begin_kind =
                    line[0];
                pending_operation_count++;
            } else {
                char expected = line[0] == 'K' ? 'B' : 'V';

                if (index == pending_operation_count ||
                    pending_operations[index].begin_kind != expected) {
                    fprintf(stderr,
                            "dlfreeze: unmatched file trace operation "
                            "commit\n");
                    fclose(tf);
                    return -1;
                }
                pending_operation_count--;
                pending_operations[index] =
                    pending_operations[pending_operation_count];
            }
            saw_record = 1;
            continue;
        }
        if (len > 0 &&
            (line[0] == 'B' || line[0] == 'K' ||
             line[0] == 'V' || line[0] == 'W')) {
            fprintf(stderr,
                    "dlfreeze: malformed file trace operation record\n");
            fclose(tf);
            return -1;
        }
        if (saw_owner && len >= 20 && line[0] == '!' && line[1] == ' ' &&
            line[18] == ' ' && line[19] != '\0') {
            uint64_t record_pid;
            int reason_valid = 1;

            for (size_t i = 19; i < len; i++) {
                if (!((line[i] >= 'a' && line[i] <= 'z') ||
                      (line[i] >= '0' && line[i] <= '9') ||
                      line[i] == '-')) {
                    reason_valid = 0;
                    break;
                }
            }
            if (!reason_valid ||
                file_trace_fixed_u64_decode(line + 2, &record_pid) < 0 ||
                record_pid == 0) {
                fprintf(stderr,
                        "dlfreeze: malformed file trace terminal record\n");
                fclose(tf);
                return -1;
            }
            fprintf(stderr,
                    "dlfreeze: preload helper reported an incomplete file "
                    "trace: %s\n", line + 19);
            fclose(tf);
            return -1;
        }
        if (len > 0 && line[0] == '!') {
            fprintf(stderr, "dlfreeze: malformed file trace terminal record\n");
            fclose(tf);
            return -1;
        }
        if (!saw_owner) {
            fprintf(stderr, "dlfreeze: missing file trace owner record\n");
            fclose(tf);
            return -1;
        }

        /* A successful open can refer to an object with no stable source
         * pathname (for example, a deleted file or a procfs file represented
         * by qemu-user as a deleted memfd).  Such an observation is harmless
         * only when its original request lies outside the capture scope. */
        if (len > 22 && line[0] == 'U' && line[1] == ' ' &&
            line[18] == ' ' && (line[19] == 'F' || line[19] == 'D') &&
            line[20] == ' ') {
            uint64_t record_pid;

            if (file_trace_fixed_u64_decode(line + 2, &record_pid) < 0 ||
                record_pid == 0 || strchr(line + 21, ' ') ||
                file_trace_hex_decode(line + 21, strlen(line + 21),
                                      request, sizeof(request)) < 0 ||
                request[0] != '/' ||
                !file_trace_pid_has_pending_call(
                    pending_operations, pending_operation_count,
                    record_pid)) {
                fprintf(stderr, "dlfreeze: malformed file trace record\n");
                fclose(tf);
                return -1;
            }
            saw_record = 1;
            if (file_request_matches_patterns(request, line[19] == 'D',
                                              patterns, npatterns)) {
                fprintf(stderr,
                        "dlfreeze: selected successful open has no stable "
                        "source path: %s\n", request);
                fclose(tf);
                return -1;
            }
            continue;
        }
        if (len < 4 || line[1] != ' ' ||
            (line[0] != 'F' && line[0] != 'D' && line[0] != 'N')) {
            fprintf(stderr, "dlfreeze: malformed file trace record\n");
            fclose(tf);
            return -1;
        }

        if (line[0] == 'N') {
            uint64_t record_pid;

            if (len <= 20 || line[18] != ' ' ||
                file_trace_fixed_u64_decode(line + 2, &record_pid) < 0 ||
                record_pid == 0 || strchr(line + 19, ' ') ||
                file_trace_hex_decode(line + 19, strlen(line + 19),
                                      request, sizeof(request)) < 0 ||
                request[0] != '/' ||
                !file_trace_pid_has_pending_call(
                    pending_operations, pending_operation_count,
                    record_pid)) {
                fprintf(stderr, "dlfreeze: malformed file trace record\n");
                fclose(tf);
                return -1;
            }
            saw_record = 1;
            if (process_captured_negative_path(patterns, npatterns, out,
                                               request) < 0) {
                fprintf(stderr,
                        "dlfreeze: selected missing path changed after "
                        "tracing: %s\n", request);
                fclose(tf);
                return -1;
            }
            continue;
        }
        {
            char *fields[11];
            char *cursor = line + 2;
            struct file_trace_snapshot trace_snapshot;
            struct dep_file_snapshot pack_snapshot = {0};
            struct stat source_st;
            int is_dir = line[0] == 'D';
            uint64_t record_pid;

            for (size_t i = 0; i < 11; i++) {
                char *next;

                fields[i] = cursor;
                next = strchr(cursor, ' ');
                if (i == 10) {
                    if (next)
                        goto malformed_success_record;
                } else {
                    if (!next)
                        goto malformed_success_record;
                    *next = '\0';
                    cursor = next + 1;
                }
                if (!fields[i][0])
                    goto malformed_success_record;
            }
            if (file_trace_u64_decode(fields[0], &record_pid) < 0 ||
                record_pid == 0 ||
                !file_trace_pid_has_pending_call(
                    pending_operations, pending_operation_count,
                    record_pid))
                goto malformed_success_record;
            if (file_trace_hex_decode(fields[1], strlen(fields[1]),
                                      request, sizeof(request)) < 0 ||
                file_trace_hex_decode(fields[2], strlen(fields[2]),
                                      source, sizeof(source)) < 0 ||
                file_trace_snapshot_decode(&fields[3], &trace_snapshot) < 0 ||
                request[0] != '/' || source[0] != '/' ||
                trace_snapshot.type !=
                    (uint64_t)(is_dir ? S_IFDIR : S_IFREG))
                goto malformed_success_record;
            saw_record = 1;

            /* Short-lived observations outside the requested capture scope
             * remain irrelevant.  Selected records below are strict. */
            if (!file_request_matches_patterns(request, is_dir,
                                               patterns, npatterns))
                continue;

            {
                char *canonical = realpath(source, NULL);

                if (!canonical || strcmp(canonical, source) != 0) {
                    fprintf(stderr,
                            "dlfreeze: captured source is no longer "
                            "canonical or readable: %s\n", source);
                    free(canonical);
                    fclose(tf);
                    return -1;
                }
                free(canonical);
            }
            if (stat(source, &source_st) != 0 ||
                (!is_dir && source_st.st_size < 0) ||
                !file_trace_snapshot_matches_stat(&trace_snapshot,
                                                  &source_st, is_dir)) {
                fprintf(stderr,
                        "dlfreeze: captured source changed after tracing: "
                        "%s\n", source);
                fclose(tf);
                return -1;
            }
            if (!is_dir)
                resolved_snapshot_from_stat(&pack_snapshot, &source_st);
            if (process_captured_path(
                    exe_path, patterns, npatterns, out, deps, request, source,
                    is_dir, &source_st, &trace_snapshot,
                    is_dir ? NULL : &pack_snapshot) < 0) {
                fprintf(stderr,
                        "dlfreeze: cannot retain captured source snapshot: "
                        "%s\n", source);
                fclose(tf);
                return -1;
            }
            continue;

malformed_success_record:
            fprintf(stderr, "dlfreeze: malformed file trace record\n");
            fclose(tf);
            return -1;
        }
    }

    if (ferror(tf) || !saw_header || !saw_owner ||
        pending_exec_count != 0 || pending_operation_count != 0) {
        if (!ferror(tf) && saw_header && saw_owner &&
            pending_exec_count != 0)
            fprintf(stderr,
                    "dlfreeze: traced owner replaced its process image "
                    "during file tracing\n");
        else if (!ferror(tf) && saw_header && saw_owner &&
                 pending_operation_count != 0)
            fprintf(stderr,
                    "dlfreeze: incomplete file operation evidence\n");
        fclose(tf);
        return -1;
    }

    fclose(tf);
    return 0;
}

static int trace_temp_path_component_is_trusted(const struct stat *status)
{
    uid_t effective_uid = geteuid();

    if (!status || !S_ISDIR(status->st_mode)) {
        errno = ENOTDIR;
        return 0;
    }
    /* Every directory owner controls the name immediately below it.  A
     * sticky directory prevents unrelated writers from replacing that child,
     * but its owner retains that authority, so admit only root and this
     * effective user as path controllers. */
    if (status->st_uid != 0 && status->st_uid != effective_uid) {
        errno = EACCES;
        return 0;
    }
    if ((status->st_mode & (S_IWGRP | S_IWOTH)) != 0 &&
        (status->st_mode & S_ISVTX) == 0) {
        errno = EACCES;
        return 0;
    }
    return 1;
}

static int trace_temp_directory_matches_path(int directory_fd,
                                             const char *canonical)
{
    struct stat descriptor_status;
    struct stat path_status;
    int path_fd;

    path_fd = open(canonical,
                   O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (path_fd < 0)
        return 0;
    if (fstat(directory_fd, &descriptor_status) < 0 ||
        fstat(path_fd, &path_status) < 0 ||
        !trace_temp_path_component_is_trusted(&descriptor_status) ||
        !trace_temp_path_component_is_trusted(&path_status)) {
        int saved_errno = errno;

        close(path_fd);
        errno = saved_errno;
        return 0;
    }
    if (descriptor_status.st_dev != path_status.st_dev ||
        descriptor_status.st_ino != path_status.st_ino) {
        close(path_fd);
        errno = ESTALE;
        return 0;
    }
    close(path_fd);
    return 1;
}

/* Resolve a user preference once, then bind every component relative to the
 * preceding descriptor.  The canonical pathname may originate through a
 * symlink, but no symlink participates in the descriptor walk admitted for
 * the later mkstemp pathname. */
static int open_trace_temp_directory(const char *candidate, char *canonical,
                                     size_t canonical_size)
{
    char resolved[PATH_MAX];
    char component[NAME_MAX + 1];
    const char *cursor;
    size_t resolved_length;
    int current_fd;

    if (!candidate || candidate[0] != '/' || !canonical ||
        canonical_size == 0) {
        errno = EINVAL;
        return -1;
    }
    if (!realpath(candidate, resolved))
        return -1;
    resolved_length = strlen(resolved);
    if (resolved_length == 0 || resolved[0] != '/' ||
        resolved_length >= canonical_size) {
        errno = ENAMETOOLONG;
        return -1;
    }

    current_fd = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (current_fd < 0)
        return -1;
    {
        struct stat status;

        if (fstat(current_fd, &status) < 0 ||
            !trace_temp_path_component_is_trusted(&status)) {
            int saved_errno = errno;

            close(current_fd);
            errno = saved_errno;
            return -1;
        }
    }

    cursor = resolved + 1;
    while (*cursor) {
        const char *end = strchr(cursor, '/');
        size_t length = end ? (size_t)(end - cursor) : strlen(cursor);
        struct stat status;
        int next_fd;

        if (length == 0 || length > NAME_MAX) {
            close(current_fd);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(component, cursor, length);
        component[length] = '\0';
        next_fd = openat(current_fd, component,
                         O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (next_fd < 0) {
            int saved_errno = errno;

            close(current_fd);
            errno = saved_errno;
            return -1;
        }
        if (fstat(next_fd, &status) < 0 ||
            !trace_temp_path_component_is_trusted(&status)) {
            int saved_errno = errno;

            close(next_fd);
            close(current_fd);
            errno = saved_errno;
            return -1;
        }
        close(current_fd);
        current_fd = next_fd;
        cursor = end ? end + 1 : cursor + length;
    }

    memcpy(canonical, resolved, resolved_length + 1);
    if (!trace_temp_directory_matches_path(current_fd, canonical)) {
        int saved_errno = errno;

        close(current_fd);
        errno = saved_errno;
        return -1;
    }
    return current_fd;
}

static int trace_tempfile_identity_matches(int directory_fd, const char *name,
                                           int file_fd)
{
    struct stat descriptor_status;
    struct stat path_status;

    if (fstat(file_fd, &descriptor_status) < 0 ||
        fstatat(directory_fd, name, &path_status, AT_SYMLINK_NOFOLLOW) < 0)
        return 0;
    if (!S_ISREG(descriptor_status.st_mode) ||
        !S_ISREG(path_status.st_mode) ||
        descriptor_status.st_dev != path_status.st_dev ||
        descriptor_status.st_ino != path_status.st_ino) {
        errno = ESTALE;
        return 0;
    }
    return 1;
}

static int finalize_trace_tempfile(int directory_fd, const char *name,
                                   int file_fd)
{
    struct stat descriptor_status;
    struct stat path_status;
    int chmod_result;

    do {
        chmod_result = fchmod(file_fd, 0600);
    } while (chmod_result < 0 && errno == EINTR);
    if (chmod_result < 0 ||
        fstat(file_fd, &descriptor_status) < 0 ||
        fstatat(directory_fd, name, &path_status, AT_SYMLINK_NOFOLLOW) < 0)
        return -1;
    if (!S_ISREG(descriptor_status.st_mode) ||
        !S_ISREG(path_status.st_mode) ||
        descriptor_status.st_dev != path_status.st_dev ||
        descriptor_status.st_ino != path_status.st_ino) {
        errno = ESTALE;
        return -1;
    }
    if ((descriptor_status.st_mode & 07777) != 0600 ||
        (path_status.st_mode & 07777) != 0600) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

static int make_trace_tempfile(char *path, size_t path_size,
                               const char *stem, int *collector_fd_out)
{
    const char *candidate = NULL;
    const char *environment = NULL;

    if (collector_fd_out)
        *collector_fd_out = -1;
    if (!path || path_size == 0 || !stem || !stem[0] ||
        !collector_fd_out ||
        strchr(stem, '/')) {
        errno = EINVAL;
        return -1;
    }
    /* The packer is not a privileged launcher, but do not let a mismatched
     * real/effective identity choose a trace destination through an inherited
     * environment.  Runtime AT_SECURE handling is enforced separately by the
     * bootstrap. */
    if (getuid() == geteuid() && getgid() == getegid())
        environment = getenv("TMPDIR");
    if (environment && environment[0] && environment[0] == '/')
        candidate = environment;

    for (int attempt = 0; attempt < 2; attempt++) {
        const char *directory = attempt == 0 && candidate ? candidate : "/tmp";
        char canonical[PATH_MAX];
        size_t directory_length;
        int directory_fd;
        int length;
        int fd;
        int collector_fd = -1;
        const char *name;

        if (attempt == 1 && !candidate)
            break;
        directory_fd = open_trace_temp_directory(
            directory, canonical, sizeof(canonical));
        if (directory_fd < 0)
            continue;
        directory_length = strlen(canonical);
        if (directory_length > INT_MAX) {
            close(directory_fd);
            errno = ENAMETOOLONG;
            continue;
        }
        length = snprintf(path, path_size, "%.*s%s%s.XXXXXX",
                          (int)directory_length, canonical,
                          directory_length == 1 ? "" : "/", stem);
        if (length < 0 || (size_t)length >= path_size) {
            close(directory_fd);
            errno = ENAMETOOLONG;
            continue;
        }
        /* mkstemp consumes a pathname rather than a directory descriptor.
         * Reopen that pathname and compare it with the component-walk result
         * immediately before creation; permissions above prevent an unrelated
         * user from changing an admitted controller after this check. */
        if (!trace_temp_directory_matches_path(directory_fd, canonical)) {
            int saved_errno = errno;

            close(directory_fd);
            errno = saved_errno;
            continue;
        }
        fd = mkstemp(path);
        if (fd >= 0) {
            name = strrchr(path, '/');
            name = name ? name + 1 : path;
            if (name[0] &&
                finalize_trace_tempfile(directory_fd, name, fd) == 0) {
                /* Some flock implementations require a writable descriptor
                 * for LOCK_EX.  This is a distinct open file description from
                 * the helper writer, not merely dup(2) of it. */
                collector_fd = openat(directory_fd, name,
                                      O_RDWR | O_CLOEXEC | O_NOFOLLOW);
            }
            if (collector_fd >= 0 &&
                trace_tempfile_identity_matches(
                    directory_fd, name, collector_fd) &&
                unlinkat(directory_fd, name, 0) == 0) {
                *collector_fd_out = collector_fd;
                close(directory_fd);
                return fd;
            }
            {
                int saved_errno = errno ? errno : EIO;

                /* Remove only the name still bound to the descriptor returned
                 * by mkstemp; never unlink an intervening replacement. */
                if (name[0] && trace_tempfile_identity_matches(
                                      directory_fd, name, fd))
                    (void)unlinkat(directory_fd, name, 0);
                if (collector_fd >= 0)
                    close(collector_fd);
                close(fd);
                close(directory_fd);
                errno = saved_errno;
                continue;
            }
        }
        {
            int saved_errno = errno;

            close(directory_fd);
            errno = saved_errno;
        }
    }
    return -1;
}

static int capture_data_files(const char *exe_path, const char *exe_identity,
                              int argc, char **argv,
                              int optind_val, const char **patterns,
                              int npatterns, struct data_file_list *out,
                              struct dep_list *deps, int verbose,
                              const char *preload_path,
                              struct trace_record_blob *record_trace)
{
    char tracef[PATH_MAX];
    char dlopen_tracef[PATH_MAX];
    sigset_t forward_set, old_mask;
    int tfd;
    int dtfd;
    int tcollector = -1;
    int dtcollector = -1;
    int st;
    pid_t pid;
    struct kernel_file_observation_list kernel_observations = {0};
    volatile int *ptrace_state = NULL;

    /* -t promises complete runtime-loading discovery.  Syscall tracing can
     * identify opened ELF files, but cannot recover the caller's exact
     * dlopen request or lookup mode.  Never turn that lossy observation into
     * a manifest entry. */
    if (!preload_path) {
        fprintf(stderr,
                "dlfreeze: a compatible preload helper is required for "
                "complete -t tracing\n");
        errno = ENOTSUP;
        return -1;
    }
    kernel_observations.patterns = patterns;
    kernel_observations.pattern_count = npatterns;
    if (deps->runtime_family == DEP_RUNTIME_MUSL &&
        deps->interp_snapshot.valid) {
        kernel_observations.libc_identity_ready =
            kernel_trace_mapping_identity(
                deps->interp_path, &deps->interp_snapshot,
                &kernel_observations.libc_device,
                &kernel_observations.libc_inode);
    } else if (deps->runtime_family == DEP_RUNTIME_GNU) {
        for (int i = 0; i < deps->count; i++) {
            if (!deps->libs[i].name ||
                strcmp(deps->libs[i].name, "libc.so.6") != 0 ||
                !deps->libs[i].snapshot.valid)
                continue;
            kernel_observations.libc_identity_ready =
                kernel_trace_mapping_identity(
                    deps->libs[i].path, &deps->libs[i].snapshot,
                    &kernel_observations.libc_device,
                    &kernel_observations.libc_inode);
            break;
        }
    }

    tfd = make_trace_tempfile(tracef, sizeof(tracef),
                              "dlfreeze-file-trace", &tcollector);
    if (tfd < 0) {
        perror("mkstemp");
        return -1;
    }
    if (prepare_trace_descriptor(tfd) < 0) {
        perror("prepare trace descriptor");
        close(tfd);
        close(tcollector);
        return -1;
    }
    dtfd = make_trace_tempfile(dlopen_tracef, sizeof(dlopen_tracef),
                               "dlfreeze-trace", &dtcollector);
    if (dtfd < 0) {
        perror("mkstemp");
        close(tfd);
        close(tcollector);
        return -1;
    }
    if (prepare_trace_descriptor(dtfd) < 0) {
        perror("prepare trace descriptor");
        close(tfd);
        close(tcollector);
        close(dtfd);
        close(dtcollector);
        return -1;
    }

    printf("Tracing dlopen calls and file access …\n");

    if (npatterns > 0) {
        ptrace_state = mmap(NULL, sizeof(*ptrace_state),
                            PROT_READ | PROT_WRITE,
                            MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        if (ptrace_state != MAP_FAILED)
            *ptrace_state = 0;
        else
            ptrace_state = NULL;
    }

    build_trace_signal_set(&forward_set);
    if (sigprocmask(SIG_BLOCK, &forward_set, &old_mask) < 0) {
        perror("sigprocmask");
        if (ptrace_state)
            munmap((void *)ptrace_state, sizeof(*ptrace_state));
        close(tfd);
        close(tcollector);
        close(dtfd);
        close(dtcollector);
        return -1;
    }

    pid = fork();
    if (pid < 0) {
        sigprocmask(SIG_SETMASK, &old_mask, NULL);
        perror("fork");
        if (ptrace_state)
            munmap((void *)ptrace_state, sizeof(*ptrace_state));
        close(tfd);
        close(tcollector);
        close(dtfd);
        close(dtcollector);
        return -1;
    }

    if (pid == 0) {
        int tstart = optind_val + 1;
        int nargs = 1 + (argc - tstart);
        char **tav;

        if (sigprocmask(SIG_SETMASK, &old_mask, NULL) < 0)
            _exit(127);
        /* Keep the traced program in the packer's foreground process group.
         * Splitting it into a new group without also transferring the
         * controlling terminal makes an interactive target a background
         * reader: its first read is stopped by SIGTTIN while the parent waits
         * forever.  No trace timeout relies on a private process group. */
        if (prepend_ld_preload(preload_path) < 0 ||
            set_trace_owner_environment() < 0 ||
            set_trace_descriptor_environment(
                dtfd, "DLFREEZE_TRACE_FD",
                "DLFREEZE_TRACE_IDENTITY") < 0 ||
            set_trace_descriptor_environment(
                tfd, "DLFREEZE_FILE_TRACE_FD",
                "DLFREEZE_FILE_TRACE_IDENTITY") < 0 ||
            unsetenv("DLFREEZE_TRACE_FILE") < 0 ||
            unsetenv("DLFREEZE_FILE_TRACE_FILE") < 0)
            _exit(127);
        tav = calloc((size_t)nargs + 1, sizeof(*tav));
        if (!tav)
            _exit(127);
        tav[0] = (char *)exe_identity;
        for (int i = tstart; i < argc; i++)
            tav[1 + i - tstart] = argv[i];
        tav[nargs] = NULL;
        /* This is an optional completeness layer around the preload trace.
         * A denied PTRACE_TRACEME leaves no stop for the parent and preserves
         * the established interposition-only behavior on restricted kernels
         * and syscall emulators. */
        if (npatterns > 0 && ptrace_state) {
            if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) == 0) {
                *ptrace_state = 1;
                raise(SIGSTOP);
            } else {
                *ptrace_state = -1;
            }
        }
        execve(exe_path, tav, environ);
        _exit(127);
    }

    /* These are the helper's open file descriptions.  Keeping either copy in
     * the collector would make its later nonblocking flock unable to detect a
     * still-running fork descendant. */
    close(dtfd);
    dtfd = -1;

    if (supervise_trace_child(
            pid, &forward_set, &old_mask, &st,
            &kernel_observations) < 0) {
        perror("waitpid");
        close(tfd);
        close(tcollector);
        close(dtcollector);
        if (ptrace_state)
            munmap((void *)ptrace_state, sizeof(*ptrace_state));
        kernel_file_observations_release(&kernel_observations);
        return -1;
    }
    close(tfd);
    tfd = -1;
    if (npatterns > 0 && (!ptrace_state || *ptrace_state != 1))
        kernel_observations.ptrace_unavailable = 1;
    if (ptrace_state)
        munmap((void *)ptrace_state, sizeof(*ptrace_state));
    ptrace_state = NULL;
    if (verbose)
        printf("trace exit status: %d\n",
               WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    if (!WIFEXITED(st)) {
        fprintf(stderr, "dlfreeze: traced execution did not exit normally\n");
        close(tcollector);
        close(dtcollector);
        kernel_file_observations_release(&kernel_observations);
        return -1;
    }

    if (!trace_fd_has_header(tcollector, "#DLFREEZE_PRELOAD_TRACE_V9") ||
        !trace_fd_has_header(dtcollector,
                             "#DLFREEZE_DLOPEN_TRACE_V10")) {
        fprintf(stderr,
                "dlfreeze: preload trace helper is incompatible with the "
                "target runtime or produced incomplete readiness records\n");
        close(tcollector);
        close(dtcollector);
        kernel_file_observations_release(&kernel_observations);
        return -1;
    }

    if (verbose)
        dump_trace_fd(dtcollector, "dlopen traced:");
    int record_fd = -1;

    if (record_trace) {
        record_fd = fcntl(dtcollector, F_DUPFD_CLOEXEC, 3);
        if (record_fd < 0) {
            perror("dlfreeze: cannot retain dlopen trace descriptor");
            close(tcollector);
            close(dtcollector);
            kernel_file_observations_release(&kernel_observations);
            return -1;
        }
    }
    if (dep_add_dlopen_libs_fd(deps, dtcollector) < 0) {
        dtcollector = -1;
        if (record_fd >= 0)
            close(record_fd);
        close(tcollector);
        kernel_file_observations_release(&kernel_observations);
        return -1;
    }
    dtcollector = -1;
    if (record_fd >= 0) {
        if (trace_record_blob_read_fd(record_fd, record_trace) < 0) {
            perror("dlfreeze: cannot retain dlopen trace recording");
            close(record_fd);
            close(tcollector);
            kernel_file_observations_release(&kernel_observations);
            return -1;
        }
        close(record_fd);
    }
    if (verbose) {
        printf("libraries after trace: %d\n", deps->count);
        for (int i = 0; i < deps->count; i++)
            if (deps->libs[i].from_dlopen)
                printf("  (dlopen) %-30s → %s\n",
                       deps->libs[i].name, deps->libs[i].path);
    }

    st = parse_preload_file_trace(tcollector, exe_path, patterns, npatterns,
                                  out, deps);
    tcollector = -1;
    if (st == 0) {
        struct kernel_file_observation *observation;

        for (observation = kernel_observations.head;
             observation; observation = observation->next) {
            struct file_trace_snapshot trace_snapshot;
            struct dep_file_snapshot pack_snapshot = {0};
            struct stat source_status;

            if (!file_request_matches_patterns(
                    observation->request, observation->is_directory,
                    patterns, npatterns))
                continue;
            if (observation->negative) {
                if (process_captured_negative_path(
                        patterns, npatterns, out,
                        observation->request) < 0) {
                    fprintf(stderr,
                            "dlfreeze: syscall-observed missing path changed "
                            "after tracing: %s\n", observation->request);
                    st = -1;
                    break;
                }
                continue;
            }
            if (stat(observation->source, &source_status) < 0 ||
                !kernel_trace_same_identity(
                    &observation->status, &source_status)) {
                fprintf(stderr,
                        "dlfreeze: syscall-observed source changed after "
                        "tracing: %s\n", observation->source);
                st = -1;
                break;
            }
            /* Native interpreters open DT_NEEDED objects through private
             * syscalls too.  Their canonical revisions are already owned by
             * the ELF dependency manifest; admitting the same inode again as
             * DATA under a symlink request would create two authorities for
             * one runtime object. */
            if (path_is_known_dep(observation->source, exe_path, deps))
                continue;
            file_trace_snapshot_from_stat(
                &trace_snapshot, &observation->status);
            if (!observation->is_directory)
                resolved_snapshot_from_stat(
                    &pack_snapshot, &source_status);
            if (process_captured_path(
                    exe_path, patterns, npatterns, out, deps,
                    observation->request, observation->source,
                    observation->is_directory, &source_status,
                    &trace_snapshot,
                    observation->is_directory ? NULL : &pack_snapshot) < 0) {
                fprintf(stderr,
                        "dlfreeze: cannot retain syscall-observed source "
                        "snapshot: %s\n", observation->source);
                st = -1;
                break;
            }
        }
    }
    if (verbose && npatterns > 0 &&
        kernel_observations.ptrace_unavailable)
        fprintf(stderr,
                "dlfreeze: warning: kernel pathname tracing is unavailable; "
                "private libc pathname capture is incomplete\n");
    if (st == 0) {
        if (npatterns > 0 && out->count == 0)
            fprintf(stderr,
                    "dlfreeze: warning: capture patterns selected no data "
                    "paths; uncaptured file accesses still use the host\n");
        finish_captured_paths(out, verbose);
    }
    kernel_file_observations_release(&kernel_observations);
    return st;
}

/* A recording deliberately retains dlfreeze's native trace wire format for
 * loader operations and a small canonical projection for selected files.
 * Raw strace pathnames are not sufficient here: they lose descriptor-bound
 * identities, failed lookups, directory snapshots, and dlopen modes. */
#define DLFRZ_RECORD_FILES_HEADER "#DLFREEZE_RECORD_FILES_V1"

static int record_component_path(char out[PATH_MAX], const char *directory,
                                 const char *component)
{
    int length;

    if (!out || !directory || !directory[0] || !component ||
        strchr(component, '/')) {
        errno = EINVAL;
        return -1;
    }
    length = snprintf(out, PATH_MAX, "%s/%s", directory, component);
    if (length < 0 || length >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int write_all_fd(int fd, const void *buffer, size_t size)
{
    const unsigned char *cursor = buffer;

    while (size > 0) {
        ssize_t count = write(fd, cursor, size);

        if (count > 0) {
            cursor += (size_t)count;
            size -= (size_t)count;
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        if (count == 0)
            errno = EIO;
        return -1;
    }
    return 0;
}

static int record_write_hex(FILE *file, const char *value)
{
    static const char digits[] = "0123456789abcdef";
    const unsigned char *cursor = (const unsigned char *)value;

    if (!file || !value)
        return -1;
    while (*cursor) {
        if (fputc(digits[*cursor >> 4], file) == EOF ||
            fputc(digits[*cursor & 15], file) == EOF)
            return -1;
        cursor++;
    }
    return 0;
}

static int record_write_snapshot(FILE *file,
                                 const struct dep_file_snapshot *snapshot)
{
    if (!file || !snapshot || !snapshot->valid)
        return -1;
    return fprintf(file,
                   " %016" PRIx64 " %016" PRIx64 " %016" PRIx64
                   " %016" PRIx64 " %016" PRIx64 " %016" PRIx64
                   " %016" PRIx64,
                   (uint64_t)snapshot->device,
                   (uint64_t)snapshot->inode,
                   (uint64_t)snapshot->size,
                   (uint64_t)snapshot->mtime_sec,
                   (uint64_t)snapshot->mtime_nsec,
                   (uint64_t)snapshot->ctime_sec,
                   (uint64_t)snapshot->ctime_nsec) < 0 ? -1 : 0;
}

static int write_record_files(FILE *file, const char *exe_path,
                              const struct dep_file_snapshot *main_snapshot,
                              const struct data_file_list *data_files)
{
    if (!file || !exe_path || !main_snapshot || !data_files ||
        fprintf(file, "%s\nT ", DLFRZ_RECORD_FILES_HEADER) < 0 ||
        record_write_hex(file, exe_path) < 0 ||
        record_write_snapshot(file, main_snapshot) < 0 ||
        fputc('\n', file) == EOF)
        return -1;

    for (int i = 0; i < data_files->count; i++) {
        switch (data_files->kinds[i]) {
        case DATA_FILE_KIND_REGULAR:
            if (fputs("R ", file) == EOF ||
                record_write_hex(file, data_files->paths[i]) < 0 ||
                fputc(' ', file) == EOF ||
                record_write_hex(file, data_files->source_paths[i]) < 0 ||
                record_write_snapshot(file, &data_files->snapshots[i]) < 0)
                return -1;
            break;
        case DATA_FILE_KIND_VIRTUAL:
            if (fprintf(file, "V %016" PRIx64 " ",
                        (uint64_t)data_files->dirent_types[i]) < 0 ||
                record_write_hex(file, data_files->paths[i]) < 0)
                return -1;
            break;
        case DATA_FILE_KIND_NEGATIVE:
            if (fputs("N ", file) == EOF ||
                record_write_hex(file, data_files->paths[i]) < 0)
                return -1;
            break;
        case DATA_FILE_KIND_DIRECTORY:
            if (fputs("D ", file) == EOF ||
                record_write_hex(file, data_files->paths[i]) < 0)
                return -1;
            break;
        default:
            errno = EINVAL;
            return -1;
        }
        if (fputc('\n', file) == EOF)
            return -1;
    }
    if (fprintf(file, "K %016" PRIx64 "\n",
                (uint64_t)data_files->count) < 0)
        return -1;
    return ferror(file) ? -1 : 0;
}

static int write_trace_record(const char *directory, const char *exe_path,
                              const struct dep_list *deps,
                              const struct data_file_list *data_files,
                              const struct trace_record_blob *trace)
{
    char trace_path[PATH_MAX];
    char files_path[PATH_MAX];
    int trace_fd = -1;
    int files_fd = -1;
    FILE *files = NULL;
    int created_directory = 0;
    int result = -1;

    if (!directory || !exe_path || !deps || !data_files || !trace ||
        !trace->bytes || trace->size == 0) {
        errno = EINVAL;
        return -1;
    }
    if (record_component_path(trace_path, directory, "dlopen.trace") < 0 ||
        record_component_path(files_path, directory, "files") < 0)
        return -1;
    if (mkdir(directory, 0700) < 0)
        return -1;
    created_directory = 1;
    trace_fd = open(trace_path,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                    0600);
    if (trace_fd < 0 || write_all_fd(trace_fd, trace->bytes, trace->size) < 0 ||
        fsync(trace_fd) < 0) {
        if (trace_fd >= 0)
            close(trace_fd);
        trace_fd = -1;
        goto out;
    }
    if (close(trace_fd) < 0) {
        trace_fd = -1;
        goto out;
    }
    trace_fd = -1;

    files_fd = open(files_path,
                    O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW,
                    0600);
    if (files_fd < 0)
        goto out;
    files = fdopen(files_fd, "w");
    if (!files)
        goto out;
    files_fd = -1;
    if (write_record_files(files, exe_path, &deps->main_snapshot,
                           data_files) < 0 || fflush(files) < 0 ||
        fsync(fileno(files)) < 0 || fclose(files) < 0) {
        files = NULL;
        goto out;
    }
    files = NULL;
    result = 0;

out:
    if (files)
        fclose(files);
    if (files_fd >= 0)
        close(files_fd);
    if (trace_fd >= 0)
        close(trace_fd);
    if (result < 0 && created_directory) {
        int saved_errno = errno ? errno : EIO;

        (void)unlink(files_path);
        (void)unlink(trace_path);
        (void)rmdir(directory);
        errno = saved_errno;
    }
    return result;
}

static int record_split_line(char *line, char **fields, size_t capacity)
{
    char *save = NULL;
    char *field;
    size_t count = 0;

    for (field = strtok_r(line, " ", &save); field;
         field = strtok_r(NULL, " ", &save)) {
        if (count >= capacity)
            return -1;
        fields[count++] = field;
    }
    return (int)count;
}

static int record_decode_path(const char *encoded, char path[PATH_MAX])
{
    return encoded &&
           file_trace_hex_decode(encoded, strlen(encoded), path, PATH_MAX) == 0
        ? 0 : -1;
}

static int record_decode_snapshot(char **fields,
                                  struct dep_file_snapshot *snapshot)
{
    uint64_t values[7];

    if (!fields || !snapshot)
        return -1;
    for (size_t i = 0; i < 7; i++)
        if (file_trace_u64_decode(fields[i], &values[i]) < 0)
            return -1;
    memset(snapshot, 0, sizeof(*snapshot));
    snapshot->device = (dev_t)values[0];
    snapshot->inode = (ino_t)values[1];
    snapshot->size = (off_t)values[2];
    snapshot->mtime_sec = (time_t)values[3];
    snapshot->mtime_nsec = (long)values[4];
    snapshot->ctime_sec = (time_t)values[5];
    snapshot->ctime_nsec = (long)values[6];
    if ((uint64_t)snapshot->device != values[0] ||
        (uint64_t)snapshot->inode != values[1] ||
        (uint64_t)snapshot->size != values[2] ||
        (uint64_t)snapshot->mtime_sec != values[3] ||
        (uint64_t)snapshot->mtime_nsec != values[4] ||
        (uint64_t)snapshot->ctime_sec != values[5] ||
        (uint64_t)snapshot->ctime_nsec != values[6] ||
        snapshot->mtime_nsec < 0 || snapshot->mtime_nsec > 999999999 ||
        snapshot->ctime_nsec < 0 || snapshot->ctime_nsec > 999999999)
        return -1;
    snapshot->valid = 1;
    return 0;
}

static int record_snapshots_equal(const struct dep_file_snapshot *left,
                                  const struct dep_file_snapshot *right)
{
    return left && right && left->valid && right->valid &&
           left->device == right->device && left->inode == right->inode &&
           left->size == right->size &&
           left->mtime_sec == right->mtime_sec &&
           left->mtime_nsec == right->mtime_nsec &&
           left->ctime_sec == right->ctime_sec &&
           left->ctime_nsec == right->ctime_nsec;
}

static int merge_record_files(const char *directory, const char *exe_path,
                              const struct dep_file_snapshot *main_snapshot,
                              const struct dep_list *deps,
                              struct data_file_list *data_files,
                              int import_entries)
{
    char files_path[PATH_MAX];
    char *line = NULL;
    size_t line_capacity = 0;
    FILE *file = NULL;
    int fd = -1;
    int saw_header = 0;
    int saw_target = 0;
    int saw_commit = 0;
    uint64_t entry_count = 0;
    int result = -1;

    if (record_component_path(files_path, directory, "files") < 0)
        return -1;
    fd = open(files_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    {
        struct stat status;

        if (fstat(fd, &status) < 0 || !S_ISREG(status.st_mode)) {
            errno = EINVAL;
            close(fd);
            return -1;
        }
    }
    file = fdopen(fd, "r");
    if (!file) {
        close(fd);
        return -1;
    }
    fd = -1;

    while (getline(&line, &line_capacity, file) >= 0) {
        char *fields[12];
        size_t length = strlen(line);
        int count;

        if (length == 0 || line[length - 1] != '\n') {
            errno = EINVAL;
            goto out;
        }
        if (length > 4U * PATH_MAX + 512U) {
            errno = EOVERFLOW;
            goto out;
        }
        line[--length] = '\0';
        if (!saw_header) {
            if (strcmp(line, DLFRZ_RECORD_FILES_HEADER) != 0) {
                errno = EINVAL;
                goto out;
            }
            saw_header = 1;
            continue;
        }
        count = record_split_line(line, fields,
                                  sizeof(fields) / sizeof(fields[0]));
        if (count < 0) {
            errno = EINVAL;
            goto out;
        }
        if (count == 9 && strcmp(fields[0], "T") == 0) {
            char recorded_path[PATH_MAX];
            struct dep_file_snapshot recorded_snapshot;

            if (saw_target ||
                record_decode_path(fields[1], recorded_path) < 0 ||
                record_decode_snapshot(&fields[2], &recorded_snapshot) < 0 ||
                recorded_path[0] != '/' ||
                strcmp(recorded_path, exe_path) != 0 ||
                !record_snapshots_equal(&recorded_snapshot, main_snapshot)) {
                errno = ESTALE;
                goto out;
            }
            saw_target = 1;
            continue;
        }
        if (!saw_target || saw_commit) {
            errno = EINVAL;
            goto out;
        }
        if (count == 2 && strcmp(fields[0], "K") == 0) {
            uint64_t committed_count;

            if (file_trace_u64_decode(fields[1], &committed_count) < 0 ||
                committed_count != entry_count) {
                errno = EINVAL;
                goto out;
            }
            saw_commit = 1;
            continue;
        }
        if (!import_entries) {
            if (!((count == 10 && strcmp(fields[0], "R") == 0) ||
                  (count == 3 && strcmp(fields[0], "V") == 0) ||
                  (count == 2 && (strcmp(fields[0], "N") == 0 ||
                                  strcmp(fields[0], "D") == 0)))) {
                errno = EINVAL;
                goto out;
            }
            entry_count++;
            continue;
        }
        if (count == 10 && strcmp(fields[0], "R") == 0) {
            char request[PATH_MAX];
            char source[PATH_MAX];
            struct dep_file_snapshot recorded_snapshot;
            struct dep_file_snapshot current_snapshot;
            struct stat status;

            if (record_decode_path(fields[1], request) < 0 ||
                record_decode_path(fields[2], source) < 0 ||
                record_decode_snapshot(&fields[3], &recorded_snapshot) < 0 ||
                request[0] != '/' || source[0] != '/' ||
                stat(source, &status) < 0 || !S_ISREG(status.st_mode)) {
                errno = ESTALE;
                goto out;
            }
            resolved_snapshot_from_stat(&current_snapshot, &status);
            if (!record_snapshots_equal(&recorded_snapshot,
                                        &current_snapshot)) {
                errno = ESTALE;
                goto out;
            }
            if (path_is_known_dep(source, exe_path, deps)) {
                entry_count++;
                continue;
            }
            data_file_list_add(data_files, request, source,
                               &current_snapshot);
        } else if (count == 3 && strcmp(fields[0], "V") == 0) {
            uint64_t type;
            char request[PATH_MAX];

            if (file_trace_u64_decode(fields[1], &type) < 0 || type > UCHAR_MAX ||
                !dlfrz_dirent_type_canonical((unsigned char)type) ||
                record_decode_path(fields[2], request) < 0 ||
                request[0] != '/') {
                errno = EINVAL;
                goto out;
            }
            data_file_list_add_virtual(data_files, request,
                                       (unsigned char)type);
        } else if (count == 2 && strcmp(fields[0], "N") == 0) {
            char request[PATH_MAX];
            struct stat status;

            if (record_decode_path(fields[1], request) < 0 ||
                request[0] != '/' ||
                stat(request, &status) == 0 ||
                (errno != ENOENT && errno != ENOTDIR)) {
                errno = ESTALE;
                goto out;
            }
            data_file_list_add_negative(data_files, request);
        } else if (count == 2 && strcmp(fields[0], "D") == 0) {
            char request[PATH_MAX];

            if (record_decode_path(fields[1], request) < 0 ||
                request[0] != '/') {
                errno = EINVAL;
                goto out;
            }
            data_file_list_add_directory(data_files, request);
        } else {
            errno = EINVAL;
            goto out;
        }
        if (data_files->failed) {
            errno = EINVAL;
            goto out;
        }
        entry_count++;
    }
    if (ferror(file) || !saw_header || !saw_target || !saw_commit) {
        if (!errno)
            errno = EINVAL;
        goto out;
    }
    result = 0;

out:
    free(line);
    if (file)
        fclose(file);
    if (fd >= 0)
        close(fd);
    return result;
}

static int merge_record_dlopen_trace(const char *directory,
                                     struct dep_list *deps)
{
    char trace_path[PATH_MAX];
    struct stat status;
    int fd;

    if (record_component_path(trace_path, directory, "dlopen.trace") < 0)
        return -1;
    fd = open(trace_path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0)
        return -1;
    if (fstat(fd, &status) < 0 || !S_ISREG(status.st_mode)) {
        int saved_errno = errno ? errno : EINVAL;

        close(fd);
        errno = saved_errno;
        return -1;
    }
    return dep_add_dlopen_libs_fd(deps, fd);
}

/* ------------------------------------------------------------------ */
/* The directories being walked, to stop at links back into one of them. */
struct include_parent {
    const struct include_parent *next;
    dev_t device;
    ino_t inode;
};

struct include_context {
    const char *exe_path;
    const struct stat *output; /* an earlier output is left out, or NULL */
    struct dep_list *deps;
    struct data_file_list *files;
    int libraries;
    int unprepared; /* libraries which are only there to be read */
    int verbose;
};

static int include_failed(const char *path)
{
    fprintf(stderr, "dlfreeze: cannot include %s: %s\n", path,
            strerror(errno));
    return -1;
}

static int include_file(struct include_context *context, const char *path,
                        const struct stat *status)
{
    struct dep_file_snapshot snapshot;
    char *source;
    int library;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        return include_failed(path);
    close(fd);
    source = realpath(path, NULL);
    if (!source)
        return include_failed(path);

    library = dep_add_included_library(context->deps, path);
    if (library < 0) {
        free(source);
        errno = errno ? errno : EINVAL;
        return include_failed(path);
    }
    context->libraries += library;
    if (library == 0 && strstr(path, ".so") && elf_check(source)) {
        context->unprepared++;
        if (context->verbose)
            printf("  not loadable without a trace of its use: %s\n", path);
    }

    data_file_list_forget_negative(context->files, path);
    /* The loader already owns the bytes of what the program starts with. */
    for (int i = 0; i < context->deps->count; i++) {
        const struct resolved_lib *lib = &context->deps->libs[i];

        if (!lib->from_dlopen && lib->device == status->st_dev &&
            lib->inode == status->st_ino) {
            data_file_list_add_virtual(context->files, path, DT_REG);
            goto out;
        }
    }
    if (strcmp(source, context->exe_path) == 0 ||
        (context->deps->interp_path &&
         strcmp(source, context->deps->interp_path) == 0)) {
        data_file_list_add_virtual(context->files, path, DT_REG);
        goto out;
    }
    resolved_snapshot_from_stat(&snapshot, status);
    data_file_list_add(context->files, path, source, &snapshot);
out:
    free(source);
    if (context->files->failed) {
        fprintf(stderr, "dlfreeze: cannot include %s: it changed since it "
                "was traced, or memory ran out\n", path);
        return -1;
    }
    return 0;
}

static int include_path(struct include_context *context, const char *path,
                        const struct include_parent *parents)
{
    struct include_parent self = { .next = parents };
    struct dirent **names = NULL;
    struct stat status;
    int count;
    int result = 0;

    if (stat(path, &status) < 0) {
        /* Only a link which leads nowhere is still an entry. */
        if (lstat(path, &status) < 0 || !S_ISLNK(status.st_mode) || !parents)
            return include_failed(path);
        data_file_list_add_virtual(context->files, path, DT_LNK);
        return context->files->failed ? -1 : 0;
    }
    if (context->output && status.st_dev == context->output->st_dev &&
        status.st_ino == context->output->st_ino)
        return 0;
    if (S_ISREG(status.st_mode))
        return include_file(context, path, &status);
    if (!S_ISDIR(status.st_mode)) {
        data_file_list_add_virtual(context->files, path,
                                   (unsigned char)IFTODT(status.st_mode));
        return context->files->failed ? -1 : 0;
    }

    self.device = status.st_dev;
    self.inode = status.st_ino;
    for (const struct include_parent *up = parents; up; up = up->next)
        if (up->device == self.device && up->inode == self.inode) {
            data_file_list_add_virtual(context->files, path, DT_LNK);
            return context->files->failed ? -1 : 0;
        }
    data_file_list_forget_negative(context->files, path);
    data_file_list_add_directory(context->files, path);
    /* Sorted, so that the same tree always makes the same output. */
    count = scandir(path, &names, NULL, alphasort);
    if (count < 0)
        return include_failed(path);
    for (int i = 0; i < count; i++) {
        const char *name = names[i]->d_name;
        char child[PATH_MAX];
        int length;

        if (result == 0 && strcmp(name, ".") != 0 &&
            strcmp(name, "..") != 0) {
            length = snprintf(child, sizeof(child), "%s%s%s", path,
                              path[1] ? "/" : "", name);
            if (length < 0 || (size_t)length >= sizeof(child)) {
                errno = ENAMETOOLONG;
                result = include_failed(path);
            } else {
                result = include_path(context, child, &self);
            }
        }
        free(names[i]);
    }
    free(names);
    if (result == 0 && context->files->failed) {
        fprintf(stderr, "dlfreeze: cannot include %s: conflicting "
                "observations, or memory ran out\n", path);
        result = -1;
    }
    return result;
}

/* PATH made absolute, without "." and ".." but with its symbolic links: the
 * spelling which a program given PATH ends up using. */
static int absolute_spelling(const char *path, char out[PATH_MAX])
{
    char joined[2 * PATH_MAX];
    char directory[PATH_MAX];
    size_t length = 0;
    int size;

    if (path[0] != '/' && !getcwd(directory, sizeof(directory)))
        return -1;
    size = snprintf(joined, sizeof(joined), "%s/%s",
                    path[0] == '/' ? "" : directory, path);
    if (size < 0 || (size_t)size >= sizeof(joined)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    for (char *part = strtok(joined, "/"); part; part = strtok(NULL, "/")) {
        size_t part_length = strlen(part);

        if (strcmp(part, ".") == 0)
            continue;
        if (strcmp(part, "..") == 0) {
            /* Past a link this leads elsewhere, so let the system decide. */
            return realpath(path, out) ? 0 : -1;
        }
        if (part_length + 2 > PATH_MAX - length) {
            errno = ENAMETOOLONG;
            return -1;
        }
        out[length++] = '/';
        memcpy(out + length, part, part_length);
        length += part_length;
    }
    if (length == 0)
        out[length++] = '/';
    out[length] = '\0';
    return 0;
}

/* Embed PATH under the name given and, since programs often resolve links
 * themselves, under its canonical one. */
static int include_tree(struct include_context *context, const char *path)
{
    char spelling[PATH_MAX];
    char canonical[PATH_MAX];

    if (absolute_spelling(path, spelling) < 0 || !realpath(path, canonical))
        return include_failed(path);
    if (include_path(context, spelling, NULL) < 0)
        return -1;
    return strcmp(spelling, canonical) == 0
        ? 0 : include_path(context, canonical, NULL);
}

/* Run the program and add the libraries it loads to DEPS. */
static int trace_dlopen_calls(const char *exe_path, const char *requested_exe,
                              int argc, char **argv, int first_argument,
                              struct dep_list *deps, const char *preload,
                              struct trace_record_blob *record_trace,
                              int verbose)
{
    int trace_failed = 0;
    char tracef[PATH_MAX];
    int collector_fd = -1;
    int tfd = make_trace_tempfile(tracef, sizeof(tracef),
                                  "dlfreeze-trace", &collector_fd);
    if (tfd < 0) {
        perror("mkstemp");
        trace_failed = 1;
    } else if (prepare_trace_descriptor(tfd) < 0) {
        perror("prepare trace descriptor");
        close(tfd);
        close(collector_fd);
        trace_failed = 1;
    } else {
        printf("Tracing dlopen calls …\n");

        sigset_t forward_set, old_mask;
        build_trace_signal_set(&forward_set);
        if (sigprocmask(SIG_BLOCK, &forward_set, &old_mask) < 0) {
            perror("sigprocmask");
            close(tfd);
            close(collector_fd);
            trace_failed = 1;
        } else {
            pid_t pid = fork();

            if (pid == 0) {
                if (sigprocmask(SIG_SETMASK, &old_mask, NULL) < 0)
                    _exit(127);
                /* Preserve foreground terminal ownership for traced
                 * interactive programs; see capture_data_files(). */
                if (prepend_ld_preload(preload) < 0 ||
                    set_trace_owner_environment() < 0 ||
                    set_trace_descriptor_environment(
                        tfd, "DLFREEZE_TRACE_FD",
                        "DLFREEZE_TRACE_IDENTITY") < 0 ||
                    unsetenv("DLFREEZE_TRACE_FILE") < 0 ||
                    unsetenv("DLFREEZE_FILE_TRACE_FILE") < 0 ||
                    unsetenv("DLFREEZE_FILE_TRACE_FD") < 0 ||
                    unsetenv("DLFREEZE_FILE_TRACE_IDENTITY") < 0)
                    _exit(127);

                int tstart = first_argument;
                int nargs = 1 + (argc - tstart);
                char **tav = calloc((size_t)nargs + 1,
                                   sizeof(char *));
                if (!tav)
                    _exit(127);
                tav[0] = (char *)requested_exe;
                for (int i = tstart; i < argc; i++)
                    tav[1 + i - tstart] = argv[i];
                tav[nargs] = NULL;
                execve(exe_path, tav, environ);
                _exit(127);
            }
            if (pid < 0) {
                sigprocmask(SIG_SETMASK, &old_mask, NULL);
                perror("fork");
                close(tfd);
                close(collector_fd);
                trace_failed = 1;
            } else {
                int st;

                /* Drop the collector's copy of the helper OFD before
                 * waiting, or a descendant-liveness lock could never
                 * distinguish parent ownership from target ownership. */
                close(tfd);
                tfd = -1;
                if (supervise_trace_child(pid, &forward_set,
                                          &old_mask, &st,
                                          NULL) < 0) {
                    perror("waitpid");
                    close(collector_fd);
                    collector_fd = -1;
                    trace_failed = 1;
                } else {
                    if (verbose)
                        printf("trace exit status: %d\n",
                               WIFEXITED(st) ? WEXITSTATUS(st) : -1);
                    if (verbose)
                        dump_trace_fd(collector_fd, "traced:");
                    if (!WIFEXITED(st) ||
                        !trace_fd_has_header(
                            collector_fd,
                            "#DLFREEZE_DLOPEN_TRACE_V10")) {
                        fprintf(
                            stderr,
                            "dlfreeze: preload trace helper is "
                            "incompatible with the target runtime "
                            "or produced no valid V10 readiness "
                            "record\n");
                        trace_failed = 1;
                        close(collector_fd);
                        collector_fd = -1;
                    } else {
                        int record_fd = -1;

                        if (record_trace)
                            record_fd = fcntl(
                                collector_fd, F_DUPFD_CLOEXEC, 3);
                        if (record_trace && record_fd < 0) {
                            perror("dlfreeze: cannot retain dlopen "
                                   "trace descriptor");
                            close(collector_fd);
                            trace_failed = 1;
                        } else if (dep_add_dlopen_libs_fd(
                                       deps, collector_fd) < 0) {
                            if (record_fd >= 0)
                                close(record_fd);
                            trace_failed = 1;
                        } else if (record_fd >= 0) {
                            if (trace_record_blob_read_fd(
                                    record_fd,
                                    record_trace) < 0) {
                                perror("dlfreeze: cannot retain "
                                       "dlopen trace recording");
                                trace_failed = 1;
                            }
                            close(record_fd);
                        }
                        collector_fd = -1;
                    }
                    if (verbose) {
                        printf("libraries after trace: %d\n",
                               deps->count);
                        for (int i = 0; i < deps->count; i++)
                            if (deps->libs[i].from_dlopen)
                                printf("  (dlopen) %-30s → %s\n",
                                       deps->libs[i].name,
                                       deps->libs[i].path);
                    }
                }
            }
        }
    }
    return trace_failed ? -1 : 0;
}

struct options {
    const char *output;
    const char *record;
    const char **patterns;  /* files to embed if used */
    const char **includes;  /* files and directories to embed anyway */
    const char **merges;
    int npatterns;
    int nincludes;
    int nmerges;
    int trace;
    int invocation;
    int extract;
    int verbose;
};

/* Returns 0 to go on, or else one more than the status to exit with. */
static int parse_options(int argc, char **argv, struct options *options)
{
    enum {
        OPT_RECORD = 256,
        OPT_MERGE,
    };
    static const struct option long_options[] = {
        { "output", required_argument, NULL, 'o' },
        { "invocation", no_argument, NULL, 'a' },
        { "direct", no_argument, NULL, 'd' },
        { "extract", no_argument, NULL, 'x' },
        { "include", required_argument, NULL, 'I' },
        { "trace", no_argument, NULL, 't' },
        { "include-used", required_argument, NULL, 'f' },
        { "record", required_argument, NULL, OPT_RECORD },
        { "merge", required_argument, NULL, OPT_MERGE },
        { "verbose", no_argument, NULL, 'v' },
        { "help", no_argument, NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };
    const char *problem = NULL;
    int direct = 0;
    int opt;

    while ((opt = getopt_long(argc, argv, "+o:adxI:tf:vh", long_options,
                              NULL)) != -1) {
        switch (opt) {
        case 'o': options->output = optarg;  break;
        case 'a': options->invocation = 1;   break;
        case 'd': direct = 1;                break;
        case 'x': options->extract = 1;      break;
        case 't': options->trace = 1;        break;
        case 'v': options->verbose = 1;      break;
        case 'I': options->includes[options->nincludes++] = optarg; break;
        case 'f': options->patterns[options->npatterns++] = optarg; break;
        case OPT_MERGE: options->merges[options->nmerges++] = optarg; break;
        case OPT_RECORD:
            if (options->record) {
                fprintf(stderr,
                        "dlfreeze: --record may be specified only once\n");
                return 2;
            }
            options->record = optarg;
            break;
        case 'h':
            usage(argv[0]);
            return 1;
        default:
            usage(argv[0]);
            return 2;
        }
    }
    if (optind >= argc) {
        fprintf(stderr, "dlfreeze: no executable specified\n");
        usage(argv[0]);
        return 2;
    }

    if (direct && options->extract)
        problem = "-d and -x select incompatible runtime modes";
    else if (options->record &&
             (!options->trace || options->nmerges > 0 || options->output))
        problem = "--record requires -t and is incompatible with --merge "
                  "and -o";
    else if (options->record && (options->invocation ||
                                 options->nincludes > 0))
        problem = "--record only saves a trace; give -a and -I when packing "
                  "it with --merge";
    else if (options->nmerges > 0 &&
             (options->trace || options->npatterns > 0))
        problem = "--merge consumes completed records and is incompatible "
                  "with -t and -f";
    else if (options->npatterns > 0 && !options->trace)
        problem = "-f requires -t (tracing mode); -I embeds files whether "
                  "used or not";
    else if (options->npatterns > 0 && options->extract)
        problem = "captured files are incompatible with forced extraction "
                  "mode (-x)";
    else if (options->nincludes > 0 && options->extract)
        problem = "included files are incompatible with forced extraction "
                  "mode (-x)";
    if (problem) {
        fprintf(stderr, "dlfreeze: %s\n", problem);
        return 2;
    }
    if (optind + 1 < argc && !options->trace && !options->invocation)
        fprintf(stderr,
                "dlfreeze: note: the arguments after %s are not frozen; "
                "use -a to freeze the whole command\n", argv[optind]);
    return 0;
}

/* Trace one run, with what it loaded and used added to DEPS and FILES. */
static int trace_program(const char *self, const char *exe_path,
                         const char *requested_exe, int argc, char **argv,
                         const struct options *options, struct dep_list *deps,
                         struct data_file_list *files,
                         struct trace_record_blob *record_trace)
{
    const char *inherited_preload = getenv("LD_PRELOAD");
    const char *inherited_audit = getenv("LD_AUDIT");
    const char *reference;
    char *preload;
    int result;

    /* A caller-supplied loader injection changes the target's initial
     * namespace before the trace helper can observe every source (audit
     * DSOs may live in a separate namespace).  Do not conflate those
     * effects with the target's resolved startup graph. */
    if ((inherited_preload && inherited_preload[0]) ||
        (inherited_audit && inherited_audit[0])) {
        fprintf(stderr,
                "dlfreeze: -t does not admit inherited LD_PRELOAD or "
                "LD_AUDIT injection\n");
        return -1;
    }
    reference = trace_exposes_dlopen(exe_path, deps);
    if (reference) {
        fprintf(stderr,
                "dlfreeze: -t cannot trace this program faithfully: "
                "%s checks for dlopen, which it would find only "
                "while traced because libdl.so.2 is not loaded\n",
                reference);
        return -1;
    }
    preload = find_compatible_preload(self, deps, options->verbose);
    if (!preload) {
        fprintf(stderr,
                "dlfreeze: -t has no ABI-compatible preload helper; "
                "syscall tracing cannot recover exact dlopen "
                "requests\n");
        return -1;
    }

    result = options->npatterns > 0
        ? capture_data_files(exe_path, requested_exe, argc, argv, optind,
                             options->patterns, options->npatterns, files,
                             deps, options->verbose, preload, record_trace)
        : trace_dlopen_calls(exe_path, requested_exe, argc, argv, optind + 1,
                             deps, preload, record_trace, options->verbose);
    free(preload);
    if (result == 0 && files->failed) {
        fprintf(stderr, "dlfreeze: cannot allocate captured-file manifest\n");
        result = -1;
    }
    return result < 0 ? -1 : 0;
}

/* Add what every record holds, once all of them have proved complete. */
static int merge_records(const struct options *options, const char *exe_path,
                         struct dep_list *deps, struct data_file_list *files)
{
    for (int i = 0; i < options->nmerges; i++) {
        if (merge_record_files(options->merges[i], exe_path,
                               &deps->main_snapshot, deps, files, 0) < 0 ||
            merge_record_dlopen_trace(options->merges[i], deps) < 0) {
            fprintf(stderr, "dlfreeze: cannot merge trace record: %s: %s\n",
                    options->merges[i], strerror(errno));
            return -1;
        }
    }
    for (int i = 0; i < options->nmerges; i++) {
        if (merge_record_files(options->merges[i], exe_path,
                               &deps->main_snapshot, deps, files, 1) < 0) {
            fprintf(stderr, "dlfreeze: cannot merge resource record: "
                    "%s: %s\n", options->merges[i], strerror(errno));
            return -1;
        }
    }
    if (files->failed) {
        fprintf(stderr,
                "dlfreeze: merged trace records contain conflicting "
                "resource observations\n");
        return -1;
    }
    if (files->count > 0 && options->extract) {
        fprintf(stderr,
                "dlfreeze: merged resource records are incompatible "
                "with forced extraction mode (-x)\n");
        return -1;
    }
    printf("Merged %d trace record%s\n", options->nmerges,
           options->nmerges == 1 ? "" : "s");
    finish_captured_paths(files, options->verbose);
    return 0;
}

int main(int argc, char **argv)
{
    struct options options = {0};
    struct trace_record_blob record_trace = {0};
    struct dep_list deps = {0};
    struct data_file_list data_files;
    char self[PATH_MAX];
    char outbuf[PATH_MAX];
    const char *requested_exe;
    char *exe_path = NULL;
    char *bootstrap = NULL;
    size_t slots = argc > 0 ? (size_t)argc : 1;
    int exit_status = 1;
    int parsed;

    data_file_list_init(&data_files);
    options.patterns = calloc(slots, sizeof(*options.patterns));
    options.includes = calloc(slots, sizeof(*options.includes));
    options.merges = calloc(slots, sizeof(*options.merges));
    if (!options.patterns || !options.includes || !options.merges) {
        fprintf(stderr, "dlfreeze: cannot allocate option storage\n");
        goto out;
    }
    parsed = parse_options(argc, argv, &options);
    if (parsed != 0) {
        exit_status = parsed - 1;
        goto out;
    }

    /* resolve target */
    requested_exe = argv[optind];
    exe_path = resolve_exe(requested_exe);
    if (!exe_path) {
        fprintf(stderr, "dlfreeze: cannot find: %s\n", requested_exe);
        goto out;
    }
    if (!elf_check(exe_path)) {
        fprintf(stderr, "dlfreeze: not an ELF: %s\n", exe_path);
        goto out;
    }

    /* locate our helper binaries */
    if (resolve_running_executable(argv[0], self) < 0) {
        perror("dlfreeze: cannot resolve its executable path");
        goto out;
    }
    bootstrap = find_sibling(self, "dlfreeze-bootstrap");
    if (!bootstrap) {
        fprintf(stderr, "dlfreeze: cannot find dlfreeze-bootstrap\n");
        goto out;
    }
    if (options.verbose)
        printf("target    : %s\nbootstrap : %s\n", exe_path, bootstrap);

    /* output path */
    if (!options.output && !options.record) {
        const char *b = strrchr(exe_path, '/');
        int out_len;

        b = b ? b + 1 : exe_path;
        out_len = snprintf(outbuf, sizeof(outbuf), "%s.frozen", b);
        if (out_len < 0 || (size_t)out_len >= sizeof(outbuf)) {
            fprintf(stderr, "dlfreeze: default output path is too long\n");
            goto out;
        }
        options.output = outbuf;
    }

    /* resolve dependencies */
    printf("Resolving dependencies for %s …\n", exe_path);
    if (dep_resolve(exe_path, &deps) < 0)
        goto out;
    if (options.verbose) {
        printf("interpreter: %s\n", deps.interp_path ? deps.interp_path : "(none)");
        printf("libraries  : %d\n", deps.count);
        for (int i = 0; i < deps.count; i++)
            printf("  %-30s → %s%s\n", deps.libs[i].name, deps.libs[i].path,
                   deps.libs[i].from_dlopen ? " (dlopen)" : "");
    }

    if (options.trace &&
        trace_program(self, exe_path, requested_exe, argc, argv, &options,
                      &deps, &data_files,
                      options.record ? &record_trace : NULL) < 0)
        goto out;
    if (options.record) {
        if (write_trace_record(options.record, exe_path, &deps, &data_files,
                               &record_trace) < 0) {
            perror("dlfreeze: cannot write trace record");
            goto out;
        }
        printf("Trace record: %s\n", options.record);
        exit_status = 0;
        goto out;
    }
    if (options.nmerges > 0 &&
        merge_records(&options, exe_path, &deps, &data_files) < 0)
        goto out;

    if (options.nincludes > 0) {
        struct stat output;
        struct include_context context = {
            .exe_path = exe_path,
            .output = stat(options.output, &output) == 0 ? &output : NULL,
            .deps = &deps,
            .files = &data_files,
            .verbose = options.verbose,
        };
        int before = data_files.count;

        for (int i = 0; i < options.nincludes; i++)
            if (include_tree(&context, options.includes[i]) < 0)
                goto out;
        printf("  included   : %d more paths, %d loadable librar%s\n",
               data_files.count - before, context.libraries,
               context.libraries == 1 ? "y" : "ies");
        if (context.unprepared > 0)
            printf("  note       : %d more librar%s could not be prepared; "
                   "trace their use with -t%s\n", context.unprepared,
                   context.unprepared == 1 ? "y" : "ies",
                   options.verbose ? "" : ", or list them with -v");
    }

    /* pack */
    {
        size_t nfiles = (size_t)deps.count + 1U +
                        (deps.interp_path ? 1U : 0U) +
                        (size_t)data_files.count;
        struct pack_options po = {
            .exe_path       = exe_path,
            .exe_name       = requested_exe,
            .output_path    = options.output,
            .bootstrap_path = bootstrap,
            .deps           = &deps,
            .direct_load    = !options.extract,
            .data_files     = data_files.count > 0 ? &data_files : NULL,
            .invocation     = argv + optind,
            .invocation_count = options.invocation ? argc - optind : 0,
        };

        printf("Packing %zu files into %s …\n", nfiles, options.output);
        if (fflush(stdout) != 0) {
            perror("dlfreeze: cannot flush diagnostics");
            goto out;
        }
        exit_status = pack_frozen(&po) < 0 ? 1 : 0;
    }

out:
    data_file_list_free(&data_files);
    dep_list_free(&deps);
    trace_record_blob_free(&record_trace);
    free(exe_path);
    free(bootstrap);
    free(options.patterns);
    free(options.includes);
    free(options.merges);
    return exit_status;
}
