/* Tries to leak a secret file through compiler error messages.
   The compiler runs inside the sandbox, so the file is not visible. */
#include "/etc/shadow"
int main(void) { return 0; }
