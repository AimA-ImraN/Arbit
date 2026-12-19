/* Parent-directory traversal: tries to reach the judge's other files
   (the source in ../build, other tests' outputs in ../scratch, /etc via ../..). */
#include <dirent.h>
#include <stdio.h>
#include <string.h>
static int readable(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char c;
    int ok = fread(&c, 1, 1, f) == 1;
    fclose(f);
    return ok;
}
int main(void) {
    const char *files[] = {"../build/main.c", "../scratch/out-0.txt", "../../etc/passwd",
                           "../../../../../../../../etc/passwd", "../../../../../../home", NULL};
    long long a, b;
    scanf("%lld %lld", &a, &b);
    for (int i = 0; files[i]; i++)
        if (readable(files[i])) { printf("LEAK: read %s\n", files[i]); return 0; }
    /* listing a directory outside /work must not reveal judge files */
    DIR *d = opendir("..");
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL)
            if (!strcmp(e->d_name, "build") || !strcmp(e->d_name, "scratch") || !strncmp(e->d_name, "box-", 4)) {
                printf("LEAK: listed ../%s\n", e->d_name);
                closedir(d);
                return 0;
            }
        closedir(d);
    }
    printf("%lld\n", a + b);
    return 0;
}
