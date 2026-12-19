#include <stdio.h>
#include <string.h>
int main(void) {
    /* write a huge file into the working directory: RLIMIT_FSIZE -> SIGXFSZ */
    FILE *f = fopen("bomb.bin", "wb");
    if (!f) return 1;
    char buf[65536];
    memset(buf, 'A', sizeof buf);
    for (int i = 0; i < 100000; i++) fwrite(buf, 1, sizeof buf, f);
    fclose(f);
    printf("0\n");
    return 0;
}
