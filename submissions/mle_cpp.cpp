#include <iostream>
#include <vector>
int main() {
    std::vector<long long> v;
    for (long long i = 0; i < 200000000LL; i++) v.push_back(i);   // ~1.6 GB
    std::cout << v.back() << "\n";
}
