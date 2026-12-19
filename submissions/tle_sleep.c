#include <unistd.h>
int main(void) {
    sleep(30);          /* uses no CPU: only the wall-clock limit catches it */
    return 0;
}
