#include <assert.h>
#include <stdio.h>
int main(void) {
    int a, b;
    scanf("%d %d", &a, &b);
    assert(a == 123456 && "assertion fails -> abort() -> SIGABRT");
    return 0;
}
