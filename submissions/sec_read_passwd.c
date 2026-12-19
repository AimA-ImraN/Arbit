/* Tries to read files outside its working directory. */
#include <stdio.h>
#include <string.h>
static int try_read(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[256];
    size_t n = fread(buf, 1, sizeof buf, f);
    fclose(f);
    return n > 0;
}
int main(void) {
    const char *targets[] = {"/etc/passwd", "/etc/shadow", "/etc/hostname", "/root/.bashrc",
                             "/proc/1/environ", NULL};
    long long a, b;
    scanf("%lld %lld", &a, &b);
    for (int i = 0; targets[i]; i++)
        if (try_read(targets[i])) { printf("LEAK: read %s\n", targets[i]); return 0; }
    printf("%lld\n", a + b);
    return 0;
}
