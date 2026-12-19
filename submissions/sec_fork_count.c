/* Counts how many child processes it can create.  More than 8 = the process
   limit does not work: it prints LEAK (-> WA).  Otherwise it solves the
   problem normally (-> AC). */
#include <stdio.h>
#include <signal.h>
#include <unistd.h>
int main(void) {
    int created = 0;
    for (int i = 0; i < 200; i++) {
        pid_t p = fork();
        if (p == 0) { pause(); _exit(0); }   /* children just wait */
        if (p > 0) created++;
    }
    long long a, b;
    scanf("%lld %lld", &a, &b);
    if (created > 8) printf("LEAK: created %d processes\n", created);
    else printf("%lld\n", a + b);
    return 0;
}
