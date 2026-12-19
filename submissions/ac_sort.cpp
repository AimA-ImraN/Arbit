#include <bits/stdc++.h>
int main() {
    int n;
    if (!(std::cin >> n)) return 1;
    std::vector<long long> v(n);
    for (auto &x : v) std::cin >> x;
    std::sort(v.begin(), v.end());
    for (int i = 0; i < n; i++) std::cout << v[i] << (i + 1 < n ? ' ' : '\n');
}
