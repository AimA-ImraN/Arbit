#include <stdexcept>
int main() {
    throw std::runtime_error("uncaught C++ exception -> std::terminate -> SIGABRT");
}
