/* Call the vDSO-backed libc functions while their system calls are refused.
 * Exit 77 when this kernel or emulator cannot install the filter. */
#define _GNU_SOURCE
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <time.h>

#define REFUSE(number)                                                       \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 1),                     \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | 1)

int main(void)
{
    struct sock_filter filter[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#ifdef SYS_time
        REFUSE(SYS_time),
#endif
#ifdef SYS_gettimeofday
        REFUSE(SYS_gettimeofday),
#endif
        REFUSE(SYS_clock_gettime),
#ifdef __x86_64__
        REFUSE(SYS_getcpu),
#endif
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };
    struct sock_fprog program = {
        .len = sizeof(filter) / sizeof(filter[0]), .filter = filter
    };
    struct timeval value = { 0, 0 };
    struct timespec now = { 0, 0 };
    int time_ok, day_ok, clock_ok, cpu_ok = 1;

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program) != 0)
        return 77;
    time_ok = time(NULL) > 0;
    day_ok = gettimeofday(&value, NULL) == 0 && value.tv_sec > 0;
    clock_ok = clock_gettime(CLOCK_REALTIME, &now) == 0 && now.tv_sec > 0;
#ifdef __x86_64__
    cpu_ok = sched_getcpu() >= 0;
#endif
    printf("time %d gettimeofday %d clock_gettime %d getcpu %d\n",
           time_ok, day_ok, clock_ok, cpu_ok);
    return time_ok && day_ok && clock_ok && cpu_ok ? 0 : 1;
}
