// What the compiler calls and a C library would supply.
extern "C" {
void* memcpy(void* d, const void* s, __SIZE_TYPE__ n) { auto* o = static_cast<char*>(d); auto* i = static_cast<const char*>(s); while (n--) *o++ = *i++; return d; }
void* memset(void* d, int c, __SIZE_TYPE__ n) { auto* o = static_cast<char*>(d); while (n--) *o++ = static_cast<char>(c); return d; }
unsigned long long __udivmoddi4(unsigned long long a, unsigned long long b, unsigned long long* rem) {
    unsigned long long q = 0, r = 0;
    for (int i = 63; i >= 0; --i) {
        r = (r << 1) | ((a >> i) & 1u);
        if (r >= b) { r -= b; q |= 1ull << i; }
    }
    if (rem) *rem = r;
    return q;
}
unsigned long long __udivdi3(unsigned long long a, unsigned long long b) { return __udivmoddi4(a, b, nullptr); }
unsigned long long __umoddi3(unsigned long long a, unsigned long long b) { unsigned long long r; __udivmoddi4(a, b, &r); return r; }
}
