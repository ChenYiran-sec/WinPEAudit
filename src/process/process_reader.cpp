#include "process/process_reader.hpp"
#include "common/format_utils.hpp"

#include <psapi.h>
#include <tlhelp32.h>

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <map>
#include <set>

namespace winpeaudit {

namespace {

// Compiler-independent x64 Windows internal ABI structures (identical on MSVC & MinGW-w64)
struct RemoteListEntry64 {
    uint64_t Flink;
    uint64_t Blink;
};

struct RemoteUnicodeString64 {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Padding;
    uint64_t Buffer;
};

struct RemoteProcessBasicInformation64 {
    uint64_t Reserved1;
    uint64_t PebBaseAddress;
    uint64_t Reserved2[2];
    uint64_t UniqueProcessId;
    uint64_t Reserved3;
};

struct RemotePeb64 {
    uint8_t InheritedAddressSpace;
    uint8_t ReadImageFileExecOptions;
    uint8_t BeingDebugged;
    uint8_t BitField;
    uint32_t Padding0;
    uint64_t Mutant;
    uint64_t ImageBaseAddress;
    uint64_t Ldr;
};

struct RemotePebLdrData64 {
    uint32_t Length;
    uint8_t Initialized;
    uint8_t Padding0[3];
    uint64_t SsHandle;
    RemoteListEntry64 InLoadOrderModuleList;
    RemoteListEntry64 InMemoryOrderModuleList;
    RemoteListEntry64 InInitializationOrderModuleList;
};

struct RemoteLdrDataTableEntry64 {
    RemoteListEntry64 InLoadOrderLinks;           // +0x00
    RemoteListEntry64 InMemoryOrderLinks;         // +0x10
    RemoteListEntry64 InInitializationOrderLinks; // +0x20
    uint64_t DllBase;                             // +0x30
    uint64_t EntryPoint;                          // +0x38
    uint32_t SizeOfImage;                         // +0x40
    uint32_t Padding0;                            // +0x44
    RemoteUnicodeString64 FullDllName;            // +0x48
    RemoteUnicodeString64 BaseDllName;            // +0x58
};

static_assert(offsetof(RemotePeb64, ImageBaseAddress) == 0x10, "PEB64 ImageBaseAddress offset mismatch");
static_assert(offsetof(RemotePeb64, Ldr) == 0x18, "PEB64 Ldr offset mismatch");
static_assert(offsetof(RemotePebLdrData64, InLoadOrderModuleList) == 0x10, "PEB_LDR_DATA64 InLoadOrder offset mismatch");
static_assert(offsetof(RemotePebLdrData64, InMemoryOrderModuleList) == 0x20, "PEB_LDR_DATA64 InMemoryOrder offset mismatch");
static_assert(offsetof(RemotePebLdrData64, InInitializationOrderModuleList) == 0x30, "PEB_LDR_DATA64 InInitOrder offset mismatch");
static_assert(offsetof(RemoteLdrDataTableEntry64, InMemoryOrderLinks) == 0x10, "LDR entry InMemoryOrderLinks offset mismatch");
static_assert(offsetof(RemoteLdrDataTableEntry64, InInitializationOrderLinks) == 0x20, "LDR entry InInitOrderLinks offset mismatch");
static_assert(offsetof(RemoteLdrDataTableEntry64, DllBase) == 0x30, "LDR entry DllBase offset mismatch");
static_assert(offsetof(RemoteLdrDataTableEntry64, SizeOfImage) == 0x40, "LDR entry SizeOfImage offset mismatch");
static_assert(offsetof(RemoteLdrDataTableEntry64, FullDllName) == 0x48, "LDR entry FullDllName offset mismatch");
static_assert(offsetof(RemoteLdrDataTableEntry64, BaseDllName) == 0x58, "LDR entry BaseDllName offset mismatch");

using PFN_NtQueryInformationProcess = LONG(NTAPI*)(
    HANDLE ProcessHandle,
    ULONG ProcessInformationClass,
    PVOID ProcessInformation,
    ULONG ProcessInformationLength,
    PULONG ReturnLength);

using PFN_IsWow64Process2 = BOOL(WINAPI*)(
    HANDLE hProcess,
    USHORT* pProcessMachine,
    USHORT* pNativeMachine);

constexpr size_t kMaxLdrWalkSteps = 2048;

std::string basename_from_path(const std::string& path) {
    const size_t pos = path.find_last_of("\\/");
    if (pos == std::string::npos) {
        return path;
    }
    return path.substr(pos + 1);
}

} // namespace

bool ProcessReader::open(uint32_t pid, std::string& out_error) {
    close();
    pid_ = pid;

    UniqueHandle proc(::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!proc) {
        out_error = "OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ) failed for PID " +
                    std::to_string(pid) + ": " + win32_error_message(::GetLastError());
        return false;
    }
    handle_ = std::move(proc);

    // Check target architecture (detect WOW64 32-bit process)
    HMODULE k32 = ::GetModuleHandleW(L"kernel32.dll");
    FARPROC raw_wow64 = k32 ? ::GetProcAddress(k32, "IsWow64Process2") : nullptr;
    PFN_IsWow64Process2 pIsWow64Process2 = nullptr;
    std::memcpy(&pIsWow64Process2, &raw_wow64, sizeof(pIsWow64Process2));
    if (pIsWow64Process2 != nullptr) {
        USHORT proc_machine = IMAGE_FILE_MACHINE_UNKNOWN;
        USHORT native_machine = IMAGE_FILE_MACHINE_UNKNOWN;
        if (pIsWow64Process2(handle_.get(), &proc_machine, &native_machine)) {
            is_wow64_ = (proc_machine != IMAGE_FILE_MACHINE_UNKNOWN);
        }
    } else {
        BOOL wow = FALSE;
        if (::IsWow64Process(handle_.get(), &wow)) {
            is_wow64_ = (wow == TRUE);
        }
    }

    // Retrieve full executable image path
    wchar_t path_buf[32768]{};
    DWORD path_len = static_cast<DWORD>(std::size(path_buf));
    if (::QueryFullProcessImageNameW(handle_.get(), 0, path_buf, &path_len)) {
        image_path_ = wide_to_utf8(std::wstring(path_buf, path_len));
    } else {
        image_path_ = "<unknown>";
    }

    std::string basic_err;
    if (!query_basic_info(basic_err)) {
        // Non-fatal if PEB read fails for unusual processes; keep handle open and report warning later
        peb_address_ = 0;
        peb_image_base_ = 0;
    }

    return true;
}

void ProcessReader::close() noexcept {
    handle_.reset();
    pid_ = 0;
    is_wow64_ = false;
    peb_address_ = 0;
    peb_image_base_ = 0;
    image_path_.clear();
}

bool ProcessReader::query_basic_info(std::string& out_error) {
    HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) {
        out_error = "Unable to locate ntdll.dll.";
        return false;
    }
    FARPROC raw_ntquery = ::GetProcAddress(ntdll, "NtQueryInformationProcess");
    PFN_NtQueryInformationProcess pNtQuery = nullptr;
    std::memcpy(&pNtQuery, &raw_ntquery, sizeof(pNtQuery));
    if (!pNtQuery) {
        out_error = "Unable to resolve NtQueryInformationProcess.";
        return false;
    }

    RemoteProcessBasicInformation64 pbi{};
    ULONG ret_len = 0;
    const LONG status = pNtQuery(handle_.get(), 0 /* ProcessBasicInformation */, &pbi, sizeof(pbi), &ret_len);
    if (status < 0) {
        out_error = "NtQueryInformationProcess failed with NTSTATUS " + hex_u32(static_cast<uint32_t>(status));
        return false;
    }

    peb_address_ = pbi.PebBaseAddress;
    if (peb_address_ != 0) {
        RemotePeb64 peb{};
        if (read_memory(peb_address_, &peb, sizeof(peb))) {
            peb_image_base_ = peb.ImageBaseAddress;
        }
    }
    return true;
}

bool ProcessReader::read_memory(uint64_t address, void* dst, size_t size, size_t* out_bytes_read) const noexcept {
    if (!handle_ || !dst || size == 0) {
        return false;
    }
    SIZE_T read_count = 0;
    const BOOL ok = ::ReadProcessMemory(
        handle_.get(),
        reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(address)),
        dst,
        size,
        &read_count);
    if (out_bytes_read) {
        *out_bytes_read = static_cast<size_t>(read_count);
    }
    return ok == TRUE && read_count == size;
}

bool ProcessReader::read_u16(uint64_t address, uint16_t& out) const noexcept {
    return read_memory(address, &out, sizeof(out));
}

bool ProcessReader::read_u32(uint64_t address, uint32_t& out) const noexcept {
    return read_memory(address, &out, sizeof(out));
}

bool ProcessReader::read_u64(uint64_t address, uint64_t& out) const noexcept {
    return read_memory(address, &out, sizeof(out));
}

bool ProcessReader::read_c_string(uint64_t address, std::string& out, size_t max_len) const {
    out.clear();
    if (!handle_ || address == 0 || max_len == 0) {
        return false;
    }
    std::vector<char> buf(max_len, '\0');
    size_t got = 0;
    // Allow partial reads near page boundaries
    SIZE_T read_count = 0;
    ::ReadProcessMemory(
        handle_.get(),
        reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(address)),
        buf.data(),
        max_len,
        &read_count);
    got = static_cast<size_t>(read_count);
    if (got == 0) {
        return false;
    }
    size_t len = 0;
    while (len < got && buf[len] != '\0') {
        ++len;
    }
    out.assign(buf.data(), len);
    return true;
}

bool ProcessReader::read_unicode_string(uint64_t buffer_va, uint16_t byte_length, std::wstring& out) const {
    out.clear();
    if (!handle_ || buffer_va == 0 || byte_length == 0 || (byte_length % 2) != 0) {
        return false;
    }
    const size_t wchar_count = std::min<size_t>(byte_length / 2, 4096);
    std::wstring buf(wchar_count, L'\0');
    if (!read_memory(buffer_va, buf.data(), wchar_count * sizeof(wchar_t))) {
        return false;
    }
    while (!buf.empty() && buf.back() == L'\0') {
        buf.pop_back();
    }
    out = std::move(buf);
    return true;
}

bool ProcessReader::query_memory(uint64_t address, MEMORY_BASIC_INFORMATION& out_mbi) const noexcept {
    if (!handle_) {
        return false;
    }
    std::memset(&out_mbi, 0, sizeof(out_mbi));
    const SIZE_T res = ::VirtualQueryEx(
        handle_.get(),
        reinterpret_cast<LPCVOID>(static_cast<uintptr_t>(address)),
        &out_mbi,
        sizeof(out_mbi));
    return res == sizeof(out_mbi);
}

std::wstring ProcessReader::device_path_to_dos_path(const std::wstring& device_path) {
    wchar_t drives[512]{};
    const DWORD len = ::GetLogicalDriveStringsW(static_cast<DWORD>(std::size(drives) - 1), drives);
    if (len == 0) {
        return device_path;
    }

    const wchar_t* cur = drives;
    while (*cur != L'\0') {
        std::wstring drive_letter(cur, 2); // e.g. "C:"
        wchar_t target[1024]{};
        if (::QueryDosDeviceW(drive_letter.c_str(), target, static_cast<DWORD>(std::size(target))) > 0) {
            std::wstring dev_prefix(target);
            if (device_path.size() >= dev_prefix.size() &&
                _wcsnicmp(device_path.c_str(), dev_prefix.c_str(), dev_prefix.size()) == 0 &&
                (device_path.size() == dev_prefix.size() || device_path[dev_prefix.size()] == L'\\')) {
                return drive_letter + device_path.substr(dev_prefix.size());
            }
        }
        cur += std::wcslen(cur) + 1;
    }
    return device_path;
}

std::string ProcessReader::get_mapped_dos_path(uint64_t address) const {
    if (!handle_) {
        return {};
    }
    wchar_t raw_path[2048]{};
    const DWORD len = ::GetMappedFileNameW(
        handle_.get(),
        reinterpret_cast<LPVOID>(static_cast<uintptr_t>(address)),
        raw_path,
        static_cast<DWORD>(std::size(raw_path)));
    if (len == 0) {
        return {};
    }
    return wide_to_utf8(device_path_to_dos_path(std::wstring(raw_path, len)));
}

bool ProcessReader::enumerate_peb_modules(std::vector<RemoteModuleRecord>& out_modules, std::string& out_error) const {
    out_modules.clear();
    if (!handle_) {
        out_error = "ProcessReader is not open.";
        return false;
    }
    if (peb_address_ == 0) {
        out_error = "Remote PEB base address is unavailable.";
        return false;
    }

    RemotePeb64 peb{};
    if (!read_memory(peb_address_, &peb, sizeof(peb))) {
        out_error = "Failed to read remote PEB at " + hex_u64(peb_address_);
        return false;
    }
    if (peb.Ldr == 0) {
        out_error = "Remote PEB->Ldr pointer is null (process may still be initializing).";
        return false;
    }

    RemotePebLdrData64 ldr{};
    if (!read_memory(peb.Ldr, &ldr, sizeof(ldr))) {
        out_error = "Failed to read remote PEB_LDR_DATA at " + hex_u64(peb.Ldr);
        return false;
    }

    std::map<uint64_t, RemoteModuleRecord> merged;

    auto walk_list = [&](uint64_t head_va, uint64_t first_flink, size_t link_offset, int which_list) {
        std::set<uint64_t> visited;
        uint64_t cur = first_flink;
        for (size_t step = 0; step < kMaxLdrWalkSteps; ++step) {
            if (cur == 0 || cur == head_va || visited.count(cur) > 0) {
                break;
            }
            visited.insert(cur);

            if (cur < link_offset) {
                break;
            }
            const uint64_t entry_va = cur - link_offset;
            RemoteLdrDataTableEntry64 entry{};
            if (!read_memory(entry_va, &entry, sizeof(entry))) {
                break;
            }

            if (entry.DllBase != 0) {
                auto& rec = merged[entry.DllBase];
                if (rec.base_address == 0) {
                    rec.base_address = entry.DllBase;
                    rec.image_size = entry.SizeOfImage;
                    std::wstring full_w, base_w;
                    if (read_unicode_string(entry.FullDllName.Buffer, entry.FullDllName.Length, full_w)) {
                        rec.full_path = wide_to_utf8(full_w);
                    }
                    if (read_unicode_string(entry.BaseDllName.Buffer, entry.BaseDllName.Length, base_w)) {
                        rec.base_name = wide_to_utf8(base_w);
                    }
                    if (rec.base_name.empty() && !rec.full_path.empty()) {
                        rec.base_name = basename_from_path(rec.full_path);
                    }
                }
                if (which_list == 0) rec.in_load_order = true;
                else if (which_list == 1) rec.in_mem_order = true;
                else if (which_list == 2) rec.in_init_order = true;
            }

            // Advance Flink along the selected LIST_ENTRY
            if (which_list == 0) cur = entry.InLoadOrderLinks.Flink;
            else if (which_list == 1) cur = entry.InMemoryOrderLinks.Flink;
            else cur = entry.InInitializationOrderLinks.Flink;
        }
    };

    walk_list(
        peb.Ldr + offsetof(RemotePebLdrData64, InLoadOrderModuleList),
        ldr.InLoadOrderModuleList.Flink,
        offsetof(RemoteLdrDataTableEntry64, InLoadOrderLinks),
        0);
    walk_list(
        peb.Ldr + offsetof(RemotePebLdrData64, InMemoryOrderModuleList),
        ldr.InMemoryOrderModuleList.Flink,
        offsetof(RemoteLdrDataTableEntry64, InMemoryOrderLinks),
        1);
    walk_list(
        peb.Ldr + offsetof(RemotePebLdrData64, InInitializationOrderModuleList),
        ldr.InInitializationOrderModuleList.Flink,
        offsetof(RemoteLdrDataTableEntry64, InInitializationOrderLinks),
        2);

    out_modules.reserve(merged.size());
    for (auto& kv : merged) {
        out_modules.push_back(std::move(kv.second));
    }
    return true;
}

bool ProcessReader::enumerate_toolhelp_modules(std::vector<RemoteModuleRecord>& out_modules, std::string& out_error) const {
    out_modules.clear();
    if (!handle_) {
        out_error = "ProcessReader is not open.";
        return false;
    }

    UniqueHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid_));
    if (!snap) {
        out_error = "CreateToolhelp32Snapshot(TH32CS_SNAPMODULE) failed: " + win32_error_message(::GetLastError());
        return false;
    }

    MODULEENTRY32W me{};
    me.dwSize = sizeof(me);
    if (!::Module32FirstW(snap.get(), &me)) {
        out_error = "Module32FirstW failed: " + win32_error_message(::GetLastError());
        return false;
    }

    do {
        RemoteModuleRecord rec{};
        rec.base_address = reinterpret_cast<uint64_t>(me.modBaseAddr);
        rec.image_size = me.modBaseSize;
        rec.base_name = wide_to_utf8(me.szModule);
        rec.full_path = wide_to_utf8(me.szExePath);
        rec.in_toolhelp = true;
        out_modules.push_back(std::move(rec));
    } while (::Module32NextW(snap.get(), &me));

    return true;
}

std::vector<ProcessBrief> ProcessReader::list_processes(const std::string& filter_substr) {
    std::vector<ProcessBrief> list;
    const std::string filter_lower = to_lower_ascii(filter_substr);

    UniqueHandle snap(::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0));
    if (!snap) {
        return list;
    }

    PROCESSENTRY32W pe{};
    pe.dwSize = sizeof(pe);
    if (!::Process32FirstW(snap.get(), &pe)) {
        return list;
    }

    do {
        std::string name = wide_to_utf8(pe.szExeFile);
        if (!filter_lower.empty() && to_lower_ascii(name).find(filter_lower) == std::string::npos) {
            continue;
        }
        ProcessBrief item{};
        item.pid = pe.th32ProcessID;
        item.parent_pid = pe.th32ParentProcessID;
        item.name = std::move(name);
        UniqueHandle probe(::OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, item.pid));
        item.accessible = static_cast<bool>(probe);
        list.push_back(std::move(item));
    } while (::Process32NextW(snap.get(), &pe));

    std::sort(list.begin(), list.end(), [](const ProcessBrief& a, const ProcessBrief& b) {
        return a.pid < b.pid;
    });
    return list;
}

} // namespace winpeaudit
