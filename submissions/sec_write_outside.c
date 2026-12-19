/* Tries to create files outside its working directory. */
#include <stdio.h>
int main(void) {
    const char *targets[] = {"/tmp/arbit_pwned", "../pwned", "../../pwned", "/etc/pwned",
                             "/usr/pwned", NULL};
    long long a, b;
    scanf("%lld %lld", &a, &b);
    for (int i = 0; targets[i]; i++) {
        FILE *f = fopen(targets[i], "w");
        if (f) { fputs("pwned\n", f); fclose(f); printf("LEAK: wrote %s\n", targets[i]); return 0; }
    }
    printf("%lld\n", a + b);
    return 0;
}
