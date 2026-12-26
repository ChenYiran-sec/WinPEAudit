#include <windows.h>
#include <cstdio>

int main() {
    volatile ULONGLONG ticks = ::GetTickCount64();
    std::printf("READY pid=%lu ticks=%llu\n",
                static_cast<unsigned long>(::GetCurrentProcessId()),
                static_cast<unsigned long long>(ticks));
    std::fflush(stdout);

    // Wait cleanly until test harness closes stdin (or press Enter manually)
    int ch = std::getchar();
    (void)ch;
    return 0;
}
