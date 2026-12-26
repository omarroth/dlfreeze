#include <dlfcn.h>
#include <stdio.h>

int main(int argc, char **argv)
{
    void *handle = argc == 2 ? dlopen(argv[1], RTLD_NOW) : NULL;

    puts(handle ? "loaded" : "failed");
    return handle == NULL;
}
