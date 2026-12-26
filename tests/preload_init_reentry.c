#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdatomic.h>
#include <unistd.h>

typedef int (*phdr_callback)(struct dl_phdr_info *, size_t, void *);

extern int __real_dl_iterate_phdr(phdr_callback callback, void *data);

static _Atomic int reentry_failures;

/* Linked with --wrap=dl_iterate_phdr.  Re-enter open() on every resolver lookup: a
 * resolver without a same-thread guard recurses indefinitely, while the
 * guarded helper must use its raw openat fallback until real_open is known. */
int __wrap_dl_iterate_phdr(phdr_callback callback, void *data)
{
    int saved_errno = errno;
    int fd = open("/dev/null", O_RDONLY | O_CLOEXEC);

    if (fd < 0)
        atomic_fetch_add_explicit(&reentry_failures, 1,
                                  memory_order_relaxed);
    else
        close(fd);
    errno = saved_errno;
    return __real_dl_iterate_phdr(callback, data);
}

int dlfreeze_test_reentry_failures(void)
{
    return atomic_load_explicit(&reentry_failures, memory_order_relaxed);
}
