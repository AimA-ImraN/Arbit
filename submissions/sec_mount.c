/* A disallowed system call (mount) -> seccomp kills it with SIGSYS -> RE. */
#include <stdio.h>
#include <sys/mount.h>
int main(void) {
    int r = mount("none", "/tmp", "tmpfs", 0, NULL);
    printf("mount returned %d\n", r);
    return 0;
}
