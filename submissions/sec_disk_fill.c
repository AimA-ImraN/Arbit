/* Attack: fill the disk with many small files.  Each file stays under the
 * 64 KB file-size limit, so only the judge's working-directory check
 * (max files / max MB) can stop it.  Expected: RE "file limit exceeded". */
#include <stdio.h>
#include <string.h>
int main(void) {
    static char buf[60000];
    memset(buf, 'x', sizeof buf);
    char name[64];
    for (long n = 0;; n++) {
        snprintf(name, sizeof name, "f%ld", n);
        FILE *f = fopen(name, "w");
        if (!f) break;
        fwrite(buf, 1, sizeof buf, f);
        fclose(f);
    }
    printf("0\n");
    return 0;
}
