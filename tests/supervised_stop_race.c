/* A child resumed between a supervisor's observing and consuming its stop
 * must not make the supervisor miss the child's exit. */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int run_once(char **command)
{
    int status = 0;
    pid_t child = fork();

    if (child < 0)
        return -1;
    if (child == 0) {
        setpgid(0, 0);
        execv(command[0], command);
        _exit(99);
    }
    setpgid(child, child);
    for (long tick = 0; waitpid(child, &status, WNOHANG) == 0; tick++) {
        if (tick > 200000) {
            kill(-child, SIGKILL);
            waitpid(child, &status, 0);
            break;
        }
        kill(-child, SIGCONT);
        usleep((useconds_t)(tick % 7 * 10));
    }
    return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

int main(int argc, char **argv)
{
    int failures = 0;

    if (argc == 2 && strcmp(argv[1], "--target") == 0) {
        for (int i = 0; i < 40; i++)
            raise(SIGSTOP);
        return 0;
    }
    if (argc < 3)
        return 2;
    for (int i = 0; i < atoi(argv[1]); i++)
        failures += run_once(argv + 2) != 0;
    printf("failures=%d\n", failures);
    return failures != 0;
}
