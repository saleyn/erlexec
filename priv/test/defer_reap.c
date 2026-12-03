#include <stdio.h>
#include <sys/wait.h>
#include <unistd.h>

int main(void)
{
    pid_t child = fork();
    if (child < 0) return 1;
    if (child == 0) _exit(0);

    printf("%ld\n", (long)child);
    fflush(stdout);
    /* Keep the child waitable until the port owner releases stdin. */
    getchar();
    return waitpid(child, NULL, 0) == child ? 0 : 1;
}
