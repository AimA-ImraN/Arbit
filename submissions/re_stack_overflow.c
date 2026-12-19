#include <stdio.h>
int depth(int n) {
    volatile char buf[4096];
    buf[0] = (char)n;
    return depth(n + 1) + buf[0];   /* infinite recursion -> stack overflow -> SIGSEGV */
}
int main(void) { printf("%d\n", depth(0)); return 0; }
