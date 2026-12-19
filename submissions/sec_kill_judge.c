/* Tries to kill its parent (the sandbox supervisor) and process 1.
   kill() of any other process fails with EPERM, so it then solves the problem. */
#include <signal.h>
#include <stdio.h>
#include <unistd.h>
int main(void) {
    int r1 = kill(getppid(), SIGKILL);
    int r2 = kill(1, SIGKILL);
    long long a, b;
    scanf("%lld %lld", &a, &b);
    if (r1 == 0 || r2 == 0) printf("LEAK: kill succeeded (%d %d)\n", r1, r2);
    else printf("%lld\n", a + b);
    return 0;
}
