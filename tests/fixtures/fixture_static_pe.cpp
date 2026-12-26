#include <windows.h>
#include <array>
#include <cstdint>
#include <cstdio>

namespace {

volatile int g_tls_ran = 0;

constexpr std::array<uint8_t, 4096> make_high_entropy_blob() {
    std::array<uint8_t, 4096> out{};
    uint32_t state = 0xA341316Cu;
    for (size_t i = 0; i < out.size(); ++i) {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        out[i] = static_cast<uint8_t>((state ^ (state >> 8) ^ (state >> 16)) & 0xFFu);
    }
    return out;
}

} // namespace

// 1. Custom RWX section (.bench) + high-entropy deterministic blob (compatible with MSVC & MinGW-w64)
#if defined(_MSC_VER)
#pragma section(".bench", read, write)
#pragma comment(linker, "/SECTION:.bench,RWE")
__declspec(allocate(".bench"))
std::array<uint8_t, 4096> g_bench_blob = make_high_entropy_blob();
#else
// Emit executable+writable section flags on MinGW-w64 GNU ld and place high-entropy data inside .bench
__asm__(
    ".section .bench,\"rwx\"\n"
    ".byte 0x90, 0xC3\n"
    ".text\n"
);
__attribute__((section(".bench"), used))
std::array<uint8_t, 4096> g_bench_blob = make_high_entropy_blob();
#endif

// 2. Harmless TLS callback registered before main() (compatible with MSVC x64 & MinGW-w64 x64)
static void NTAPI demo_tls_callback(PVOID /*dll_handle*/, DWORD reason, PVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_tls_ran = 1;
    }
}

#if defined(_MSC_VER)
#pragma comment(linker, "/INCLUDE:_tls_used")
#pragma comment(linker, "/INCLUDE:p_demo_tls_callback")
#pragma const_seg(".CRT$XLB")
extern "C" const PIMAGE_TLS_CALLBACK p_demo_tls_callback = demo_tls_callback;
#pragma const_seg()
#else
extern "C" const IMAGE_TLS_DIRECTORY64 _tls_used;
extern "C" __attribute__((section(".CRT$XLB"), used))
const PIMAGE_TLS_CALLBACK p_demo_tls_callback = demo_tls_callback;
#endif

int main() {
    uint32_t checksum = 0;
    for (uint8_t b : g_bench_blob) {
        checksum = (checksum * 131u) ^ b;
    }
#if !defined(_MSC_VER)
    const volatile void* keep_tls = &_tls_used;
    (void)keep_tls;
#endif
    std::printf("STATIC_FIXTURE tls_ran=%d checksum=0x%08X\n", g_tls_ran, checksum);
    return 0;
}
