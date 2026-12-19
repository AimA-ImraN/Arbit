#include <stdio.h>
int main(void) {
    for (;;) puts("flooding stdout forever");   /* output limit -> SIGXFSZ */
}
