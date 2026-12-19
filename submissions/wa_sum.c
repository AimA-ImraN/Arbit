#include <stdio.h>
int main(void) {
    int a, b;                      /* bug: int overflows on test 3 */
    scanf("%d %d", &a, &b);
    printf("%d\n", a + b);
    return 0;
}
