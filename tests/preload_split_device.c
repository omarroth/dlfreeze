/* Linked with --wrap=syscall.  Report every file on another device than
 * /proc/self/maps does, as btrfs subvolumes do. */
#include <stdarg.h>
#include <sys/stat.h>
#include <sys/syscall.h>

extern long __real_syscall(long number, ...);

long __wrap_syscall(long number, ...)
{
    long a[6], result;
    va_list arguments;

    va_start(arguments, number);
    for (int i = 0; i < 6; i++)
        a[i] = va_arg(arguments, long);
    va_end(arguments);
    result = __real_syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    if (result == 0 && number == SYS_fstat)
        ((struct stat *)a[1])->st_dev++;
    else if (result == 0 && number == SYS_newfstatat)
        ((struct stat *)a[2])->st_dev++;
    return result;
}
