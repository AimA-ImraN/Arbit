/* Classic fork bomb.  fork() fails (seccomp EAGAIN / RLIMIT_NPROC / pids.max),
   so the loop just spins until the time limit: expected verdict TLE, and the
   judge must leave no process behind. */
#include <unistd.h>
int main(void) {
    for (;;) fork();
}
