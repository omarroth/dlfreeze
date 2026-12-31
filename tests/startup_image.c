/* What a prepared process must still take from its own environment.  Prints
 * the same as a native run, except for the two lines starting with '#'. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

extern int image_library_value(int);
extern __thread int image_library_tls;
extern int image_library_add(int);
extern const char image_library_text[16]; /* a copy relocation without PIC */

static __thread int own_tls = 41;
static int constructed;
static const char *constructor_name;
static int relocated_value = 3;
static int *relocated = &relocated_value;

#if defined(__GLIBC__)
static void __attribute__((constructor))
construct(int argc, char **argv, char **envp)
{
    constructed = argc;
    constructor_name = argc > 1 ? argv[1] : "none";
    (void)envp;
}
#else
/* Other C libraries need not pass a constructor any arguments. */
static void __attribute__((constructor)) construct(void)
{
    constructed = 1;
    constructor_name = "constructed";
}
#endif

static void *thread_main(void *argument)
{
    own_tls++;
    image_library_tls += 2;
    *(int *)argument = own_tls * 1000 + image_library_add(10);
    return NULL;
}

static uintptr_t stack_guard(void)
{
    uintptr_t guard = 0;

#if defined(__x86_64__)
    __asm__("mov %%fs:0x28, %0" : "=r"(guard));
#elif defined(__aarch64__)
    uintptr_t *address = dlsym(RTLD_DEFAULT, "__stack_chk_guard");

    if (address)
        guard = *address;
#endif
    return guard;
}

/* Only a process started from the image has its loader's data here. */
static int from_image(void)
{
    char line[512];
    FILE *maps = fopen("/proc/self/maps", "r");
    int found = 0;

    while (maps && fgets(line, sizeof(line), maps))
        found |= strncmp(line, "1e0000000-", 10) == 0;
    if (maps)
        fclose(maps);
    return found;
}

/* What a library opened later binds to depends on what was opened before. */
static int open_libraries(void)
{
    int (*call)(void);
    void *handle;

    if (getenv("IMAGE_OTHER") &&
        !dlopen("libimageother.so", RTLD_NOW | RTLD_GLOBAL))
        return -1;
    handle = dlopen("libimageplugin.so", RTLD_NOW);
    if (!handle)
        return -1;
    *(void **)&call = dlsym(handle, "image_plugin_call");
    return call ? call() : -1;
}

int main(int argc, char **argv)
{
    struct timespec now;
    pthread_t thread;
    int from_thread = 0;
    int status = 0;
    pid_t child;
    char *copy;
    char text[64];

    printf("args %d/%d %s", argc, constructed, constructor_name);
    for (int i = 1; i < argc; i++)
        printf(" [%s]", argv[i]);
    printf("\nenv %s\n", getenv("IMAGE_TEST") ? getenv("IMAGE_TEST") : "-");
    printf("name %d page %d uid %d\n",
           strcmp(program_invocation_name, argv[0]) == 0,
           (long)getauxval(AT_PAGESZ) == sysconf(_SC_PAGESIZE),
           getauxval(AT_UID) == (unsigned long)getuid());
    copy = malloc(4096);
    memset(copy, 'x', 4096);
    snprintf(text, sizeof(text), "%s %.2f", image_library_text, 1.5);
    memcpy(copy, text, strlen(text) + 1);
    printf("library %d %s %d %d\n", image_library_value(4), copy,
           image_library_tls, *relocated);
    free(copy);
    if (pthread_create(&thread, NULL, thread_main, &from_thread) != 0 ||
        pthread_join(thread, NULL) != 0)
        return 2;
    printf("thread %d main %d clock %d\n", from_thread, own_tls,
           clock_gettime(CLOCK_MONOTONIC, &now));
    fflush(stdout);
    child = fork();
    if (child == 0)
        _exit(own_tls + 1);
    if (child < 0 || waitpid(child, &status, 0) != child)
        return 3;
    printf("child %d self %d\n", WEXITSTATUS(status),
           dlsym(RTLD_DEFAULT, "image_library_value") != NULL);
    if (getenv("IMAGE_OPEN"))
        printf("opened %d\n", open_libraries());
    printf("#image %d\n#guard %lx\n", from_image(),
           (unsigned long)stack_guard());
    return 7;
}
