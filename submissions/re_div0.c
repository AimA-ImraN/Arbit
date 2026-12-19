#include <stdio.h>
int main(void) {
    volatile int zero = 0;
    int a = 10 / zero;          /* integer division by zero -> SIGFPE */
    printf("%d\n", a);
    return 0;
}
