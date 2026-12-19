#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(void) {
    /* touch 1 MB blocks until 1 GB: real (resident) memory grows */
    for (int i = 0; i < 1024; i++) {
        char *p = malloc(1 << 20);
        if (!p) return 1;
        memset(p, i, 1 << 20);
    }
    printf("0\n");
    return 0;
}
