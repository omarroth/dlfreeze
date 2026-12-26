/* Open each argument; an object needing a newer CPU must only fail itself. */
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    for (int i = 1; i < argc; i++) {
        void *handle = dlopen(argv[i], RTLD_NOW);
        const char *error = handle ? "" : dlerror();
        int (*value)(void) =
            handle ? (int (*)(void))dlsym(handle, "isa_value") : NULL;

        printf("%d:%s ", i, value && value() == 7 ? "loaded" :
               strstr(error, "ISA level") ? "isa" : error);
    }
    puts("done");
    return 0;
}
