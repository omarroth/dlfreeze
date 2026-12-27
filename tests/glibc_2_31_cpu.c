/* Print what ld.so (or the direct loader in its place) recorded about the
 * CPU, which selects libc's string functions.  Only for x86-64 glibc 2.31. */
#include <stdio.h>
#include <sys/auxv.h>

#define CPU_FEATURES_OFFSET 104
#define CPU_FEATURES_SIZE 168
#define APIC_ID_OFFSET 7    /* differs between the CPUs of one machine */

extern const unsigned char _rtld_global_ro[];

int main(void)
{
    const unsigned char *features = _rtld_global_ro + CPU_FEATURES_OFFSET;

    for (int i = 0; i < CPU_FEATURES_SIZE; i++)
        if (i != APIC_ID_OFFSET)
            printf("%02x", features[i]);
    printf(" hwcap=%lx hwcap2=%lx\n", getauxval(AT_HWCAP),
           getauxval(AT_HWCAP2));
    return 0;
}
