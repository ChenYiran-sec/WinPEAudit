#include "pe/pe_utils.hpp"
#include "common/format_utils.hpp"

#include <array>
#include <cctype>
#include <cmath>
#include <cstring>

namespace winpeaudit {

double compute_shannon_entropy(const uint8_t* data, size_t size) noexcept {
    if (!data || size == 0) {
        return 0.0;
    }
    std::array<size_t, 256> counts{};
    for (size_t i = 0; i < size; ++i) {
        ++counts[data[i]];
    }

    double entropy = 0.0;
    const double total = static_cast<double>(size);
    for (size_t c : counts) {
        if (c == 0) {
            continue;
        }
        const double p = static_cast<double>(c) / total;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

bool is_standard_section_name(const std::string& name) noexcept {
    // MinGW/GCC long section names reference COFF string table as "/<digits>"
    if (name.size() >= 2 && name[0] == '/') {
        bool all_digits = true;
        for (size_t i = 1; i < name.size(); ++i) {
            if (!std::isdigit(static_cast<unsigned char>(name[i]))) {
                all_digits = false;
                break;
            }
        }
        if (all_digits) {
            return true;
        }
    }

    static const char* kStandardNames[] = {
        ".text", ".rdata", ".data", ".pdata", ".xdata", ".rsrc", ".reloc",
        ".bss", ".idata", ".edata", ".tls", ".CRT", ".debug", ".eh_fram",
        ".rodata", ".gfids", ".giats", ".gljmp", ".00cfg", ".msvcjmc",
        ".textbss", ".didat", ".sdata", ".srdata", "_RDATA", "PAGE", "INIT",
        "CODE", "DATA", "BSS", "CONST"
    };
    for (const char* std_name : kStandardNames) {
        if (name == std_name) {
            return true;
        }
    }
    return false;
}

std::string classify_notable_api(const std::string& api_name) {
    // Process & Thread Operations
    if (api_name == "OpenProcess" || api_name == "CreateRemoteThread" ||
        api_name == "CreateRemoteThreadEx" || api_name == "WriteProcessMemory" ||
        api_name == "ReadProcessMemory" || api_name == "QueueUserAPC" ||
        api_name == "NtQueueApcThread" || api_name == "SetThreadContext" ||
        api_name == "GetThreadContext" || api_name == "ResumeThread" ||
        api_name == "SuspendThread" || api_name == "NtUnmapViewOfSection") {
        return "Process/Thread Control";
    }
    // Virtual Memory Protection / Allocation
    if (api_name == "VirtualAlloc" || api_name == "VirtualAllocEx" ||
        api_name == "VirtualProtect" || api_name == "VirtualProtectEx" ||
        api_name == "NtAllocateVirtualMemory" || api_name == "NtProtectVirtualMemory" ||
        api_name == "NtMapViewOfSection") {
        return "Memory Management";
    }
    // Dynamic API / Module Loading
    if (api_name == "LoadLibraryA" || api_name == "LoadLibraryW" ||
        api_name == "LoadLibraryExA" || api_name == "LoadLibraryExW" ||
        api_name == "GetProcAddress" || api_name == "LdrLoadDll") {
        return "Dynamic Loading";
    }
    // Anti-Debug / Inspection Primitives
    if (api_name == "IsDebuggerPresent" || api_name == "CheckRemoteDebuggerPresent" ||
        api_name == "NtQueryInformationProcess" || api_name == "OutputDebugStringA" ||
        api_name == "OutputDebugStringW" || api_name == "AddVectoredExceptionHandler") {
        return "Inspection/Anti-Debug";
    }
    // Security / AMSI Interfaces
    if (api_name == "AmsiInitialize" || api_name == "AmsiScanBuffer" ||
        api_name == "AmsiOpenSession" || api_name == "EtwEventWrite") {
        return "Security/Telemetry Interface";
    }
    return {};
}

std::string machine_to_string(uint16_t machine) {
    switch (machine) {
        case IMAGE_FILE_MACHINE_I386:  return "x86 (IMAGE_FILE_MACHINE_I386)";
        case IMAGE_FILE_MACHINE_AMD64: return "x64 (IMAGE_FILE_MACHINE_AMD64)";
        case IMAGE_FILE_MACHINE_ARM64: return "ARM64 (IMAGE_FILE_MACHINE_ARM64)";
        default:                       return "Unknown (" + hex_u16(machine) + ")";
    }
}

std::string subsystem_to_string(uint16_t subsystem) {
    switch (subsystem) {
        case IMAGE_SUBSYSTEM_NATIVE:                  return "Native";
        case IMAGE_SUBSYSTEM_WINDOWS_GUI:             return "Windows GUI";
        case IMAGE_SUBSYSTEM_WINDOWS_CUI:             return "Windows CUI (Console)";
        case IMAGE_SUBSYSTEM_EFI_APPLICATION:         return "EFI Application";
        default:                                      return "Subsystem(" + std::to_string(subsystem) + ")";
    }
}

DecodedBranch decode_x64_branch(uint64_t rip, const uint8_t* bytes, size_t len) {
    DecodedBranch out{};
    if (!bytes || len < 2) {
        return out;
    }

    // 1) E9 <rel32> : jmp rel32
    if (bytes[0] == 0xE9 && len >= 5) {
        int32_t rel = 0;
        std::memcpy(&rel, bytes + 1, sizeof(rel));
        out.is_branch = true;
        out.kind = "jmp rel32 (E9)";
        out.target_va = static_cast<uint64_t>(static_cast<int64_t>(rip + 5) + rel);
        out.instruction_len = 5;
        return out;
    }

    // 2) EB <rel8> : jmp rel8
    if (bytes[0] == 0xEB && len >= 2) {
        int8_t rel = static_cast<int8_t>(bytes[1]);
        out.is_branch = true;
        out.kind = "jmp rel8 (EB)";
        out.target_va = static_cast<uint64_t>(static_cast<int64_t>(rip + 2) + rel);
        out.instruction_len = 2;
        return out;
    }

    // 3) FF 25 <disp32> or 48 FF 25 <disp32> : jmp qword ptr [rip + disp32]
    if (bytes[0] == 0xFF && bytes[1] == 0x25 && len >= 6) {
        int32_t disp = 0;
        std::memcpy(&disp, bytes + 2, sizeof(disp));
        out.is_branch = true;
        out.is_indirect = true;
        out.kind = "jmp [rip+disp32] (FF 25)";
        out.slot_va = static_cast<uint64_t>(static_cast<int64_t>(rip + 6) + disp);
        out.instruction_len = 6;
        return out;
    }
    if (bytes[0] == 0x48 && bytes[1] == 0xFF && len >= 7 && bytes[2] == 0x25) {
        int32_t disp = 0;
        std::memcpy(&disp, bytes + 3, sizeof(disp));
        out.is_branch = true;
        out.is_indirect = true;
        out.kind = "rex.w jmp [rip+disp32] (48 FF 25)";
        out.slot_va = static_cast<uint64_t>(static_cast<int64_t>(rip + 7) + disp);
        out.instruction_len = 7;
        return out;
    }

    // 4) 48 B8 <imm64> FF E0 : mov rax, imm64; jmp rax
    //    48 B8 <imm64> 50 C3 : mov rax, imm64; push rax; ret
    if (len >= 12 && bytes[0] == 0x48 && bytes[1] == 0xB8) {
        uint64_t imm = 0;
        std::memcpy(&imm, bytes + 2, sizeof(imm));
        if (bytes[10] == 0xFF && bytes[11] == 0xE0) {
            out.is_branch = true;
            out.kind = "mov rax, imm64; jmp rax";
            out.target_va = imm;
            out.instruction_len = 12;
            return out;
        }
        if (bytes[10] == 0x50 && bytes[11] == 0xC3) {
            out.is_branch = true;
            out.kind = "mov rax, imm64; push rax; ret";
            out.target_va = imm;
            out.instruction_len = 12;
            return out;
        }
    }

    // 5) 49 BA <imm64> 41 FF E2 : mov r10, imm64; jmp r10
    //    49 BB <imm64> 41 FF E3 : mov r11, imm64; jmp r11
    if (len >= 13 && bytes[0] == 0x49 && (bytes[1] == 0xBA || bytes[1] == 0xBB) &&
        bytes[10] == 0x41 && bytes[11] == 0xFF &&
        ((bytes[1] == 0xBA && bytes[12] == 0xE2) || (bytes[1] == 0xBB && bytes[12] == 0xE3))) {
        uint64_t imm = 0;
        std::memcpy(&imm, bytes + 2, sizeof(imm));
        out.is_branch = true;
        out.kind = (bytes[1] == 0xBA) ? "mov r10, imm64; jmp r10" : "mov r11, imm64; jmp r11";
        out.target_va = imm;
        out.instruction_len = 13;
        return out;
    }

    // 6) 68 <lo32> C7 44 24 04 <hi32> C3 : push lo32; mov dword [rsp+4], hi32; ret
    if (len >= 14 && bytes[0] == 0x68 &&
        bytes[5] == 0xC7 && bytes[6] == 0x44 && bytes[7] == 0x24 && bytes[8] == 0x04 &&
        bytes[13] == 0xC3) {
        uint32_t lo = 0;
        uint32_t hi = 0;
        std::memcpy(&lo, bytes + 1, sizeof(lo));
        std::memcpy(&hi, bytes + 9, sizeof(hi));
        out.is_branch = true;
        out.kind = "push/mov [rsp+4]/ret";
        out.target_va = (static_cast<uint64_t>(hi) << 32) | lo;
        out.instruction_len = 14;
        return out;
    }

    return out;
}

} // namespace winpeaudit
