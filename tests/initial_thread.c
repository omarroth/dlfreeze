/* What the dynamic linker, not libc, sets up for the initial thread. */
#define _GNU_SOURCE
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static pthread_t initial;
static pthread_key_t first, late;
static pthread_mutex_t *shared;

static void destroyed(void *value)
{
    printf("destructor %s\n", (const char *)value);
    fflush(stdout);
}

static void *joiner(void *unused)
{
    void *result = NULL;
    int status = pthread_join(initial, &result);

    (void)unused;
    printf("joined %d %s\n", status, (const char *)result);
    fflush(stdout);
    /* Signals every thread glibc knows of, and waits for each. */
    printf("setegid %d\n", setegid(getegid()));
    exit(0);
}

static void *change_group(void *unused)
{
    (void)unused;
    return (void *)(long)setegid(getegid());
}

int main(void)
{
    pthread_mutexattr_t attributes;
    pthread_attr_t attr;
    pthread_t thread;
    void *stack, *result = (void *)1L;
    size_t size;
    int status;
    pid_t child;

    shared = mmap(NULL, sizeof(*shared), PROT_READ | PROT_WRITE,
                  MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (shared == MAP_FAILED)
        return 2;
    pthread_mutexattr_init(&attributes);
    pthread_mutexattr_setpshared(&attributes, PTHREAD_PROCESS_SHARED);
    pthread_mutexattr_setrobust(&attributes, PTHREAD_MUTEX_ROBUST);
    pthread_mutex_init(shared, &attributes);

    /* The kernel walks the robust list of a process which dies holding it. */
    printf("lock %d\n", pthread_mutex_lock(shared));
    printf("unlock %d\n", pthread_mutex_unlock(shared));
    fflush(stdout);
    child = fork();
    if (child == 0) {
        pthread_mutex_lock(shared);
        _exit(0);
    }
    waitpid(child, &status, 0);
    printf("owner died %d\n", pthread_mutex_lock(shared) == EOWNERDEAD);
    printf("consistent %d\n", pthread_mutex_consistent(shared));
    printf("unlock %d\n", pthread_mutex_unlock(shared));

    status = pthread_getattr_np(pthread_self(), &attr);
    pthread_attr_getstack(&attr, &stack, &size);
    printf("stack %d %d\n", status, (char *)&attr > (char *)stack &&
                                        (char *)&attr < (char *)stack + size);

    status = pthread_create(&thread, NULL, change_group, NULL);
    printf("worker setegid %d", status);
    pthread_join(thread, &result);
    printf(" %ld\n", (long)result);

    pthread_key_create(&first, destroyed);
    for (int i = 0; i < 100; i++)
        pthread_key_create(&late, destroyed);
    pthread_setspecific(first, "first");
    pthread_setspecific(late, "late");
    printf("specific %s %s\n", (char *)pthread_getspecific(first),
           (char *)pthread_getspecific(late));
    fflush(stdout);
    initial = pthread_self();
    if (pthread_create(&thread, NULL, joiner, NULL))
        return 3;
    pthread_exit("initial");
}
