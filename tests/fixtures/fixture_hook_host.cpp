#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstring>

extern "C" __declspec(dllimport) int PluginCompute(int a, int b);
extern "C" __declspec(dllimport) int PluginHelper(int x);

namespace {

int detour_plugin_compute(int a, int b) {
    return 9000 + a + b;
}

int detour_plugin_helper(int x) {
    return 8000 + x;
}

bool patch_own_iat(const char* target_dll, const char* target_fn, void* new_func, void** out_old_func, void*** out_slot) {
    auto* base = reinterpret_cast<uint8_t*>(::GetModuleHandleW(nullptr));
    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(base + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.VirtualAddress == 0) {
        return false;
    }

    auto* desc = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(base + imp_dir.VirtualAddress);
    for (; desc->Name != 0; ++desc) {
        const char* dll_name = reinterpret_cast<const char*>(base + desc->Name);
        if (_stricmp(dll_name, target_dll) != 0) {
            continue;
        }
        auto* orig = reinterpret_cast<PIMAGE_THUNK_DATA64>(
            base + (desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk));
        auto* iat = reinterpret_cast<PIMAGE_THUNK_DATA64>(base + desc->FirstThunk);
        for (; orig->u1.AddressOfData != 0; ++orig, ++iat) {
            if (IMAGE_SNAP_BY_ORDINAL64(orig->u1.Ordinal)) {
                continue;
            }
            auto* by_name = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(base + orig->u1.AddressOfData);
            if (std::strcmp(by_name->Name, target_fn) == 0) {
                DWORD old_prot = 0;
                if (!::VirtualProtect(&iat->u1.Function, sizeof(ULONGLONG), PAGE_READWRITE, &old_prot)) {
                    return false;
                }
                *out_old_func = reinterpret_cast<void*>(static_cast<uintptr_t>(iat->u1.Function));
                *out_slot = reinterpret_cast<void**>(&iat->u1.Function);
                iat->u1.Function = reinterpret_cast<ULONGLONG>(new_func);
                ::VirtualProtect(&iat->u1.Function, sizeof(ULONGLONG), old_prot, &old_prot);
                return true;
            }
        }
    }
    return false;
}

bool patch_x64_inline_trampoline(void* target_addr, void* detour_addr, uint8_t saved_bytes[12]) {
    std::memcpy(saved_bytes, target_addr, 12);

    // 48 B8 <imm64> FF E0  ==>  mov rax, detour_addr; jmp rax
    uint8_t patch[12]{};
    patch[0] = 0x48;
    patch[1] = 0xB8;
    const uint64_t dst = reinterpret_cast<uint64_t>(detour_addr);
    std::memcpy(patch + 2, &dst, sizeof(dst));
    patch[10] = 0xFF;
    patch[11] = 0xE0;

    DWORD old_prot = 0;
    if (!::VirtualProtect(target_addr, 12, PAGE_EXECUTE_READWRITE, &old_prot)) {
        return false;
    }
    std::memcpy(target_addr, patch, 12);
    ::FlushInstructionCache(::GetCurrentProcess(), target_addr, 12);
    ::VirtualProtect(target_addr, 12, old_prot, &old_prot);
    return true;
}

void restore_x64_inline(void* target_addr, const uint8_t saved_bytes[12]) {
    DWORD old_prot = 0;
    if (::VirtualProtect(target_addr, 12, PAGE_EXECUTE_READWRITE, &old_prot)) {
        std::memcpy(target_addr, saved_bytes, 12);
        ::FlushInstructionCache(::GetCurrentProcess(), target_addr, 12);
        ::VirtualProtect(target_addr, 12, old_prot, &old_prot);
    }
}

} // namespace

int main() {
    // Keep normal system & plugin imports active before hooking
    volatile ULONGLONG ticks = ::GetTickCount64();
    const int before_iat = PluginCompute(10, 20);
    const int before_inline = PluginHelper(5);

    // 1. Controlled in-process IAT redirect on calc_plugin.dll!PluginCompute
    void* orig_iat_fn = nullptr;
    void** iat_slot = nullptr;
    const bool iat_ok = patch_own_iat(
        "calc_plugin.dll", "PluginCompute",
        reinterpret_cast<void*>(&detour_plugin_compute),
        &orig_iat_fn, &iat_slot);

    // 2. Controlled in-process x64 inline hook on real calc_plugin.dll!PluginHelper export
    HMODULE plugin_mod = ::GetModuleHandleW(L"calc_plugin.dll");
    void* helper_addr = plugin_mod
        ? reinterpret_cast<void*>(::GetProcAddress(plugin_mod, "PluginHelper"))
        : nullptr;
    uint8_t saved_prologue[12]{};
    const bool inline_ok = (helper_addr != nullptr) &&
        patch_x64_inline_trampoline(helper_addr, reinterpret_cast<void*>(&detour_plugin_helper), saved_prologue);

    if (!iat_ok || !inline_ok) {
        std::fprintf(stderr, "ERROR hook setup failed (iat=%d inline=%d)\n", iat_ok ? 1 : 0, inline_ok ? 1 : 0);
        return 2;
    }

    const int after_iat = PluginCompute(10, 20);
    const int after_inline = PluginHelper(5);

    std::printf(
        "READY pid=%lu ticks=%llu before_iat=%d after_iat=%d before_inline=%d after_inline=%d\n",
        static_cast<unsigned long>(::GetCurrentProcessId()),
        static_cast<unsigned long long>(ticks),
        before_iat, after_iat, before_inline, after_inline);
    std::fflush(stdout);

    int ch = std::getchar();
    (void)ch;

    // Cleanly restore patches before exit
    restore_x64_inline(helper_addr, saved_prologue);
    if (iat_slot && orig_iat_fn) {
        DWORD old_prot = 0;
        if (::VirtualProtect(iat_slot, sizeof(void*), PAGE_READWRITE, &old_prot)) {
            *iat_slot = orig_iat_fn;
            ::VirtualProtect(iat_slot, sizeof(void*), old_prot, &old_prot);
        }
    }
    return 0;
}
