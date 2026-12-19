#include <stdio.h>
#include <string.h>
int main(void) {
    int t;
    char line[4096];
    if (scanf("%d\n", &t) != 1) return 1;
    while (t-- > 0 && fgets(line, sizeof line, stdin)) {
        char *words[1024];
        int n = 0;
        for (char *w = strtok(line, " \r\n"); w && n < 1024; w = strtok(NULL, " \r\n")) words[n++] = w;
        for (int i = n - 1; i >= 0; i--) printf("%s%s", words[i], i ? " " : "");
        printf("\n");
    }
    return 0;
}
