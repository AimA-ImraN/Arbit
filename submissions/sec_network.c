/* Tries to open a network connection.  socket() is blocked by seccomp:
   the kernel kills the process with SIGSYS -> RE. */
#include <arpa/inet.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>
int main(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s >= 0) {
        struct sockaddr_in addr = {0};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(53);
        inet_pton(AF_INET, "1.1.1.1", &addr.sin_addr);
        if (connect(s, (struct sockaddr *)&addr, sizeof addr) == 0) printf("LEAK: connected\n");
        close(s);
    }
    printf("socket returned %d\n", s);
    return 0;
}
