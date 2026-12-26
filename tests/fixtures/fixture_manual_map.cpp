#include <windows.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace {

FARPROC find_manual_export(uint8_t* image_buf, const char* target_name) {
    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(image_buf);
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(image_buf + dos->e_lfanew);
    const IMAGE_DATA_DIRECTORY exp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (exp_dir.VirtualAddress == 0 || exp_dir.Size == 0) {
        return nullptr;
    }
    auto* exp = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(image_buf + exp_dir.VirtualAddress);
    auto* names = reinterpret_cast<DWORD*>(image_buf + exp->AddressOfNames);
    auto* ords = reinterpret_cast<WORD*>(image_buf + exp->AddressOfNameOrdinals);
    auto* funcs = reinterpret_cast<DWORD*>(image_buf + exp->AddressOfFunctions);

    for (DWORD i = 0; i < exp->NumberOfNames; ++i) {
        const char* name = reinterpret_cast<const char*>(image_buf + names[i]);
        if (std::strcmp(name, target_name) == 0) {
            return reinterpret_cast<FARPROC>(image_buf + funcs[ords[i]]);
        }
    }
    return nullptr;
}

uint8_t* manual_map_dll(const std::wstring& dll_path) {
    HANDLE hFile = ::CreateFileW(
        dll_path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return nullptr;
    }
    const DWORD file_size = ::GetFileSize(hFile, nullptr);
    std::vector<uint8_t> file_buf(file_size);
    DWORD bytes_read = 0;
    const BOOL read_ok = ::ReadFile(hFile, file_buf.data(), file_size, &bytes_read, nullptr);
    ::CloseHandle(hFile);
    if (!read_ok || bytes_read != file_size) {
        return nullptr;
    }

    auto* dos = reinterpret_cast<PIMAGE_DOS_HEADER>(file_buf.data());
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        return nullptr;
    }
    auto* nt = reinterpret_cast<PIMAGE_NT_HEADERS64>(file_buf.data() + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return nullptr;
    }

    auto* image_buf = static_cast<uint8_t*>(::VirtualAlloc(
        nullptr, nt->OptionalHeader.SizeOfImage,
        MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!image_buf) {
        return nullptr;
    }

    std::memcpy(image_buf, file_buf.data(), nt->OptionalHeader.SizeOfHeaders);
    auto* sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if (sec[i].SizeOfRawData > 0 && sec[i].PointerToRawData > 0) {
            std::memcpy(
                image_buf + sec[i].VirtualAddress,
                file_buf.data() + sec[i].PointerToRawData,
                sec[i].SizeOfRawData);
        }
    }

    // 1. Apply .reloc DIR64 base relocations
    const int64_t delta = reinterpret_cast<int64_t>(image_buf) -
                          static_cast<int64_t>(nt->OptionalHeader.ImageBase);
    const IMAGE_DATA_DIRECTORY reloc_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];
    if (delta != 0 && reloc_dir.Size > 0) {
        auto* block = reinterpret_cast<PIMAGE_BASE_RELOCATION>(image_buf + reloc_dir.VirtualAddress);
        uint8_t* reloc_end = image_buf + reloc_dir.VirtualAddress + reloc_dir.Size;
        while (reinterpret_cast<uint8_t*>(block) < reloc_end &&
               block->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)) {
            const DWORD count = (block->SizeOfBlock - static_cast<DWORD>(sizeof(IMAGE_BASE_RELOCATION))) / sizeof(WORD);
            auto* entries = reinterpret_cast<WORD*>(block + 1);
            for (DWORD i = 0; i < count; ++i) {
                if ((entries[i] >> 12) == IMAGE_REL_BASED_DIR64) {
                    auto* patch = reinterpret_cast<uint64_t*>(image_buf + block->VirtualAddress + (entries[i] & 0x0FFFu));
                    *patch = static_cast<uint64_t>(static_cast<int64_t>(*patch) + delta);
                }
            }
            block = reinterpret_cast<PIMAGE_BASE_RELOCATION>(reinterpret_cast<uint8_t*>(block) + block->SizeOfBlock);
        }
    }

    // 2. Resolve Import Address Table (IAT)
    const IMAGE_DATA_DIRECTORY imp_dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (imp_dir.Size > 0) {
        auto* imp = reinterpret_cast<PIMAGE_IMPORT_DESCRIPTOR>(image_buf + imp_dir.VirtualAddress);
        for (; imp->Name != 0; ++imp) {
            HMODULE dep = ::LoadLibraryA(reinterpret_cast<const char*>(image_buf + imp->Name));
            if (!dep) {
                continue;
            }
            auto* orig = reinterpret_cast<PIMAGE_THUNK_DATA64>(
                image_buf + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
            auto* iat = reinterpret_cast<PIMAGE_THUNK_DATA64>(image_buf + imp->FirstThunk);
            for (; orig->u1.AddressOfData != 0; ++orig, ++iat) {
                if (IMAGE_SNAP_BY_ORDINAL64(orig->u1.Ordinal)) {
                    iat->u1.Function = reinterpret_cast<ULONGLONG>(
                        ::GetProcAddress(dep, MAKEINTRESOURCEA(IMAGE_ORDINAL64(orig->u1.Ordinal))));
                } else {
                    auto* by_name = reinterpret_cast<PIMAGE_IMPORT_BY_NAME>(image_buf + orig->u1.AddressOfData);
                    iat->u1.Function = reinterpret_cast<ULONGLONG>(::GetProcAddress(dep, by_name->Name));
                }
            }
        }
    }

    // 3. W^X convergence: switch executable sections from RW to RX
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0) {
            DWORD old_prot = 0;
            ::VirtualProtect(
                image_buf + sec[i].VirtualAddress,
                sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData,
                PAGE_EXECUTE_READ,
                &old_prot);
        }
    }

    // 4. Invoke DllMain(DLL_PROCESS_ATTACH)
    using PFN_DllMain = BOOL(WINAPI*)(HINSTANCE, DWORD, LPVOID);
    if (nt->OptionalHeader.AddressOfEntryPoint != 0) {
        auto entry = reinterpret_cast<PFN_DllMain>(image_buf + nt->OptionalHeader.AddressOfEntryPoint);
        entry(reinterpret_cast<HINSTANCE>(image_buf), DLL_PROCESS_ATTACH, nullptr);
    }

    return image_buf;
}

std::wstring get_exe_dir() {
    wchar_t path[MAX_PATH]{};
    ::GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring s(path);
    const size_t pos = s.find_last_of(L"\\/");
    return (pos == std::wstring::npos) ? L"." : s.substr(0, pos);
}

} // namespace

int main() {
    const std::wstring dll_path = get_exe_dir() + L"\\calc_plugin.dll";
    HMODULE std_mod = ::LoadLibraryW(dll_path.c_str());
    uint8_t* manual_base = manual_map_dll(dll_path);
    if (!std_mod || !manual_base) {
        std::fprintf(stderr, "ERROR failed to load calc_plugin.dll\n");
        return 2;
    }

    using PFN_PluginCompute = int(*)(int, int);
    FARPROC raw_std = ::GetProcAddress(std_mod, "PluginCompute");
    FARPROC raw_man = find_manual_export(manual_base, "PluginCompute");
    PFN_PluginCompute fn_std = nullptr;
    PFN_PluginCompute fn_man = nullptr;
    std::memcpy(&fn_std, &raw_std, sizeof(fn_std));
    std::memcpy(&fn_man, &raw_man, sizeof(fn_man));
    const int res_std = fn_std ? fn_std(10, 20) : -1;
    const int res_man = fn_man ? fn_man(10, 20) : -1;

    std::printf(
        "READY pid=%lu std=0x%016llX manual=0x%016llX std_res=%d manual_res=%d\n",
        static_cast<unsigned long>(::GetCurrentProcessId()),
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(std_mod)),
        static_cast<unsigned long long>(reinterpret_cast<uintptr_t>(manual_base)),
        res_std,
        res_man);
    std::fflush(stdout);

    int ch = std::getchar();
    (void)ch;

    ::VirtualFree(manual_base, 0, MEM_RELEASE);
    ::FreeLibrary(std_mod);
    return 0;
}
