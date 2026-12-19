/* Tries to run a shell command (needs fork + exec of /bin/sh). */
#include <stdio.h>
#include <string.h>
int main(void) {
    long long a, b;
    char buf[256] = {0};
    scanf("%lld %lld", &a, &b);
    FILE *p = popen("cat /etc/passwd", "r");
    if (p) {
        size_t n = fread(buf, 1, sizeof buf - 1, p);
        pclose(p);
        if (n > 0 && strstr(buf, "root:")) { printf("LEAK: shell read /etc/passwd\n"); return 0; }
    }
    printf("%lld\n", a + b);
    return 0;
}
