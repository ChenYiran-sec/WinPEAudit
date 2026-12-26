#include <windows.h>

static int g_plugin_banner = 1000;
static int* g_banner_ptr = &g_plugin_banner;

extern "C" __declspec(dllexport) int PluginCompute(int a, int b) {
    volatile int base = *g_banner_ptr;
    volatile int sum = base + a + b;
    return sum;
}

extern "C" __declspec(dllexport) int PluginHelper(int x) {
    volatile int pid_mix = static_cast<int>(::GetCurrentProcessId() & 0xFFu);
    volatile int acc = x * 3 + 7;
    acc ^= pid_mix;
    acc ^= pid_mix;
    return acc + g_plugin_banner;
}

BOOL APIENTRY DllMain(HMODULE /*hModule*/, DWORD reason, LPVOID /*lpReserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        g_plugin_banner = 2000;
    }
    return TRUE;
}
