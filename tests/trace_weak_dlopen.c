/* Report whether an optional dlopen is available, as some programs do. */
#include <stdio.h>

extern void *dlopen(const char *, int) __attribute__((weak));

int main(void)
{
    void *(*volatile function)(const char *, int) = dlopen;

    printf("dlopen=%d\n", function != NULL);
    return 0;
}
