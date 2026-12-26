#include "auditors/hook_auditor.hpp"
#include "common/format_utils.hpp"
#include "pe/pe_image.hpp"
#include "pe/pe_utils.hpp"

#include <algorithm>
#include <cstring>
#include <map>
#include <memory>
#include <set>

namespace winpeaudit {

namespace {

constexpr size_t kPrologueBytes = 16;
constexpr size_t kMaxExportsPerAppDll = 512;

struct CachedDiskPe {
    bool loaded = false;
    PeImage pe;
    PeExportTable exports;
    std::map<std::string, const PeExportEntry*> exports_by_name;
    std::map<uint16_t, const PeExportEntry*> exports_by_ordinal;
    std::set<uint32_t> reloc_rvas;
};

std::string normalize_dll_name(const std::string& name) {
    std::string lower = to_lower_ascii(name);
    if (lower.size() > 4 && lower.substr(lower.size() - 4) == ".dll") {
        lower.resize(lower.size() - 4);
    }
    return lower;
}

bool is_windows_system_path(const std::string& path) {
    const std::string lower = to_lower_ascii(path);
    return lower.find("\\windows\\system32\\") != std::string::npos ||
           lower.find("\\windows\\syswow64\\") != std::string::npos ||
           lower.find("\\windows\\winsxs\\") != std::string::npos;
}

bool is_apiset_name(const std::string& dll_name) {
    const std::string lower = to_lower_ascii(dll_name);
    return lower.rfind("api-ms-win-", 0) == 0 || lower.rfind("ext-ms-win-", 0) == 0;
}

bool is_known_windows_core_redirect(const std::string& imported_norm, const std::string& owner_norm) {
    if (imported_norm == "kernel32" && (owner_norm == "kernelbase" || owner_norm == "ntdll")) return true;
    if (imported_norm == "advapi32" && (owner_norm == "kernelbase" || owner_norm == "sechost" || owner_norm == "ntdll")) return true;
    if (imported_norm == "user32" && (owner_norm == "win32u" || owner_norm == "ntdll" || owner_norm == "kernelbase")) return true;
    if (imported_norm == "gdi32" && (owner_norm == "gdi32full" || owner_norm == "win32u" || owner_norm == "ntdll")) return true;
    if (imported_norm == "msvcrt" && (owner_norm == "ucrtbase" || owner_norm == "ntdll" || owner_norm == "kernelbase")) return true;
    if (imported_norm == "ws2_32" && (owner_norm == "ntdll" || owner_norm == "kernelbase")) return true;
    if (imported_norm == "ole32" && (owner_norm == "combase" || owner_norm == "kernelbase")) return true;
    if (imported_norm == "shlwapi" && (owner_norm == "kernelbase" || owner_norm == "shcore")) return true;
    if (imported_norm == "shell32" && (owner_norm == "windows.storage" || owner_norm == "shcore" || owner_norm == "kernelbase")) return true;
    return false;
}

const RemoteModuleRecord* find_module_containing(
    const std::vector<RemoteModuleRecord>& modules,
    uint64_t address) {
    for (const auto& m : modules) {
        if (m.image_size > 0 &&
            address >= m.base_address &&
            address < m.base_address + static_cast<uint64_t>(m.image_size)) {
            return &m;
        }
    }
    return nullptr;
}

const RemoteModuleRecord* find_module_by_name(
    const std::vector<RemoteModuleRecord>& modules,
    const std::string& dll_name) {
    const std::string want = normalize_dll_name(dll_name);
    for (const auto& m : modules) {
        if (normalize_dll_name(m.base_name) == want) {
            return &m;
        }
    }
    return nullptr;
}

void collect_relocations(const PeImage& pe, std::set<uint32_t>& out_rvas) {
    const IMAGE_DATA_DIRECTORY dir = pe.data_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC);
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return;
    }
    uint32_t offset = 0;
    while (offset + sizeof(IMAGE_BASE_RELOCATION) <= dir.Size) {
        IMAGE_BASE_RELOCATION block{};
        if (!pe.read_at_rva(dir.VirtualAddress + offset, &block, sizeof(block))) {
            break;
        }
        if (block.SizeOfBlock < sizeof(IMAGE_BASE_RELOCATION) ||
            offset + block.SizeOfBlock > dir.Size) {
            break;
        }
        const uint32_t count = (block.SizeOfBlock - static_cast<uint32_t>(sizeof(IMAGE_BASE_RELOCATION))) / 2u;
        for (uint32_t i = 0; i < count; ++i) {
            uint16_t entry = 0;
            if (!pe.read_at_rva(dir.VirtualAddress + offset + static_cast<uint32_t>(sizeof(block)) + i * 2u, &entry, sizeof(entry))) {
                break;
            }
            const uint16_t type = entry >> 12;
            const uint16_t rel_off = entry & 0x0FFFu;
            if (type == IMAGE_REL_BASED_DIR64 || type == IMAGE_REL_BASED_HIGHLOW) {
                const uint32_t width = (type == IMAGE_REL_BASED_DIR64) ? 8u : 4u;
                for (uint32_t b = 0; b < width; ++b) {
                    out_rvas.insert(block.VirtualAddress + rel_off + b);
                }
            }
        }
        offset += block.SizeOfBlock;
    }
}

CachedDiskPe* get_or_load_disk_pe(
    std::map<std::string, std::unique_ptr<CachedDiskPe>>& cache,
    const RemoteModuleRecord& mod) {
    const std::string key = to_lower_ascii(mod.full_path);
    auto it = cache.find(key);
    if (it != cache.end()) {
        return it->second.get();
    }
    auto item = std::make_unique<CachedDiskPe>();
    std::string err;
    if (!mod.full_path.empty() && PeImage::load_from_file(utf8_to_wide(mod.full_path), item->pe, err)) {
        item->loaded = true;
        item->exports = item->pe.parse_exports();
        for (const auto& exp : item->exports.entries) {
            if (!exp.name.empty()) {
                item->exports_by_name[exp.name] = &exp;
            }
            item->exports_by_ordinal[exp.ordinal] = &exp;
        }
        collect_relocations(item->pe, item->reloc_rvas);
    }
    CachedDiskPe* raw = item.get();
    cache[key] = std::move(item);
    return raw;
}

bool resolve_forwarder_allows_owner(
    const std::vector<RemoteModuleRecord>& modules,
    std::map<std::string, std::unique_ptr<CachedDiskPe>>& cache,
    const std::string& imported_dll,
    const PeImportEntry& imp_entry,
    const RemoteModuleRecord* owner,
    int depth = 0) {
    if (!owner || depth > 4) {
        return false;
    }
    const std::string imp_norm = normalize_dll_name(imported_dll);
    const std::string owner_norm = normalize_dll_name(owner->base_name);
    if (imp_norm == owner_norm) {
        return true;
    }
    if (is_apiset_name(imported_dll) && is_windows_system_path(owner->full_path)) {
        return true;
    }
    if (is_known_windows_core_redirect(imp_norm, owner_norm) && is_windows_system_path(owner->full_path)) {
        return true;
    }

    const RemoteModuleRecord* imp_mod = find_module_by_name(modules, imported_dll);
    if (!imp_mod) {
        return false;
    }
    CachedDiskPe* disk = get_or_load_disk_pe(cache, *imp_mod);
    if (!disk || !disk->loaded) {
        return false;
    }

    const PeExportEntry* exp = nullptr;
    if (imp_entry.by_ordinal) {
        auto it = disk->exports_by_ordinal.find(imp_entry.ordinal);
        if (it != disk->exports_by_ordinal.end()) exp = it->second;
    } else {
        auto it = disk->exports_by_name.find(imp_entry.name);
        if (it != disk->exports_by_name.end()) exp = it->second;
    }
    if (!exp || !exp->is_forwarded || exp->forwarder.empty()) {
        return false;
    }

    const size_t dot = exp->forwarder.find('.');
    if (dot == std::string::npos) {
        return false;
    }
    const std::string next_dll = exp->forwarder.substr(0, dot);
    const std::string next_fn = exp->forwarder.substr(dot + 1);

    if (normalize_dll_name(next_dll) == owner_norm) {
        return true;
    }
    if (is_apiset_name(next_dll) && is_windows_system_path(owner->full_path)) {
        return true;
    }

    PeImportEntry next_entry{};
    if (!next_fn.empty() && next_fn[0] == '#') {
        next_entry.by_ordinal = true;
        try {
            next_entry.ordinal = static_cast<uint16_t>(std::stoul(next_fn.substr(1)));
        } catch (...) {
            return false;
        }
    } else {
        next_entry.by_ordinal = false;
        next_entry.name = next_fn;
    }
    return resolve_forwarder_allows_owner(modules, cache, next_dll, next_entry, owner, depth + 1);
}

void inspect_function_prologue(
    const ProcessReader& reader,
    const std::vector<RemoteModuleRecord>& modules,
    const RemoteModuleRecord& owner_mod,
    const CachedDiskPe& disk_pe,
    const std::string& func_label,
    uint32_t func_rva,
    std::set<uint64_t>& checked_vas,
    size_t& out_checked_count,
    AuditReport& report) {
    const uint64_t func_va = owner_mod.base_address + func_rva;
    if (checked_vas.count(func_va) > 0) {
        return;
    }
    checked_vas.insert(func_va);

    uint8_t disk_bytes[kPrologueBytes]{};
    uint8_t mem_bytes[kPrologueBytes]{};
    if (!disk_pe.pe.read_at_rva(func_rva, disk_bytes, kPrologueBytes)) {
        return;
    }
    if (!reader.read_memory(func_va, mem_bytes, kPrologueBytes)) {
        return;
    }
    ++out_checked_count;

    if (std::memcmp(disk_bytes, mem_bytes, kPrologueBytes) == 0) {
        return;
    }

    // Ignore differences strictly at base-relocated byte offsets
    bool has_non_reloc_diff = false;
    for (uint32_t i = 0; i < kPrologueBytes; ++i) {
        if (disk_bytes[i] != mem_bytes[i] && disk_pe.reloc_rvas.count(func_rva + i) == 0) {
            has_non_reloc_diff = true;
            break;
        }
    }
    if (!has_non_reloc_diff) {
        return;
    }

    DecodedBranch mem_branch = decode_x64_branch(func_va, mem_bytes, kPrologueBytes);
    if (mem_branch.is_branch) {
        uint64_t target_va = mem_branch.target_va;
        bool resolved_target = !mem_branch.is_indirect;
        if (mem_branch.is_indirect) {
            resolved_target = reader.read_u64(mem_branch.slot_va, target_va);
        }

        const RemoteModuleRecord* target_owner = resolved_target
            ? find_module_containing(modules, target_va)
            : nullptr;
        const bool external_jump = !target_owner || target_owner->base_address != owner_mod.base_address;

        // If on-disk prologue was ALREADY an indirect thunk to a legitimate Windows core DLL, do not false-positive
        DecodedBranch disk_branch = decode_x64_branch(func_va, disk_bytes, kPrologueBytes);
        if (disk_branch.is_branch && disk_branch.is_indirect && mem_branch.is_indirect &&
            target_owner && is_windows_system_path(owner_mod.full_path) &&
            is_windows_system_path(target_owner->full_path)) {
            return;
        }

        // Real-world Windows internals: e.g., VCRUNTIME140.dll!memcpy patches its own E9 jmp thunk
        // at DllMain based on CPUID ISA features (AVX2/ERMS), staying strictly inside the same system DLL.
        if (disk_branch.is_branch && !external_jump && is_windows_system_path(owner_mod.full_path)) {
            Finding f{};
            f.rule_id = "HOOK-INTRA-DISPATCH";
            f.category = "Hook Integrity";
            f.severity = Severity::Info;
            f.location = owner_mod.base_name + "!" + func_label + " @ " + hex_u64(func_va);
            f.summary = "Intra-module branch thunk retargeted within Windows system DLL (" + mem_branch.kind + ").";
            f.note = "Commonly caused by legitimate runtime CPUID ISA dispatch (e.g., VCRUNTIME140.dll memcpy/memset optimization).";
            f.add_evidence("function", owner_mod.base_name + "!" + func_label);
            f.add_evidence("address", hex_u64(func_va));
            f.add_evidence("disk_bytes", format_bytes_hex(disk_bytes, kPrologueBytes));
            f.add_evidence("memory_bytes", format_bytes_hex(mem_bytes, kPrologueBytes));
            if (resolved_target) {
                f.add_evidence("target_va", hex_u64(target_va));
                f.add_evidence("target_owner", target_owner->base_name + " (" + hex_u64(target_owner->base_address) + ")");
            }
            report.findings.push_back(std::move(f));
            return;
        }

        Finding f{};
        f.rule_id = "HOOK-INLINE-PROLOGUE";
        f.category = "Hook Integrity";
        f.severity = external_jump ? Severity::High : Severity::Medium;
        f.location = owner_mod.base_name + "!" + func_label + " @ " + hex_u64(func_va);
        f.summary = "Inline prologue modification detected (" + mem_branch.kind + ")" +
                    (external_jump ? " redirecting execution outside owning module." : " redirecting within module.");
        f.note = "In-memory prologue bytes diverge from on-disk PE section and transfer control via a trampoline branch.";
        f.add_evidence("function", owner_mod.base_name + "!" + func_label);
        f.add_evidence("address", hex_u64(func_va));
        f.add_evidence("branch_kind", mem_branch.kind);
        f.add_evidence("disk_bytes", format_bytes_hex(disk_bytes, kPrologueBytes));
        f.add_evidence("memory_bytes", format_bytes_hex(mem_bytes, kPrologueBytes));
        if (resolved_target) {
            f.add_evidence("target_va", hex_u64(target_va));
            f.add_evidence("target_owner", target_owner
                ? (target_owner->base_name + " (" + hex_u64(target_owner->base_address) + ")")
                : "<unbacked memory>");
        }
        report.findings.push_back(std::move(f));
        return;
    }

    // Non-branch prologue tampering (e.g. ret / xor eax,eax; ret return-patch)
    const bool looks_like_ret_patch =
        (mem_bytes[0] == 0xC3) ||
        (mem_bytes[0] == 0x33 && mem_bytes[1] == 0xC0 && mem_bytes[2] == 0xC3) ||
        (mem_bytes[0] == 0x31 && mem_bytes[1] == 0xC0 && mem_bytes[2] == 0xC3) ||
        (mem_bytes[0] == 0xB8 && (mem_bytes[5] == 0xC3 || mem_bytes[5] == 0xC2));

    Finding f{};
    f.rule_id = looks_like_ret_patch ? "HOOK-INLINE-RET-PATCH" : "HOOK-PROLOGUE-MODIFIED";
    f.category = "Hook Integrity";
    f.severity = looks_like_ret_patch ? Severity::High : Severity::Medium;
    f.location = owner_mod.base_name + "!" + func_label + " @ " + hex_u64(func_va);
    f.summary = looks_like_ret_patch
        ? "Function prologue patched to return immediately (ret / xor eax,eax; ret)."
        : "In-memory function prologue bytes differ from clean on-disk PE file.";
    f.add_evidence("function", owner_mod.base_name + "!" + func_label);
    f.add_evidence("address", hex_u64(func_va));
    f.add_evidence("disk_bytes", format_bytes_hex(disk_bytes, kPrologueBytes));
    f.add_evidence("memory_bytes", format_bytes_hex(mem_bytes, kPrologueBytes));
    report.findings.push_back(std::move(f));
}

} // namespace

void run_hook_audit(
    const ProcessReader& reader,
    const std::vector<RemoteModuleRecord>& modules,
    AuditReport& report) {
    if (modules.empty()) {
        report.warnings.push_back("Hook audit skipped: no loaded modules available.");
        return;
    }

    // Locate main executable module
    const RemoteModuleRecord* main_mod = nullptr;
    for (const auto& m : modules) {
        if (reader.peb_image_base() != 0 && m.base_address == reader.peb_image_base()) {
            main_mod = &m;
            break;
        }
    }
    if (!main_mod) {
        for (const auto& m : modules) {
            const std::string lower = to_lower_ascii(m.base_name);
            if (lower.size() > 4 && lower.substr(lower.size() - 4) == ".exe") {
                main_mod = &m;
                break;
            }
        }
    }
    if (!main_mod) {
        main_mod = &modules.front();
    }

    std::map<std::string, std::unique_ptr<CachedDiskPe>> disk_cache;
    CachedDiskPe* main_disk = get_or_load_disk_pe(disk_cache, *main_mod);
    if (!main_disk || !main_disk->loaded) {
        report.warnings.push_back("Hook audit skipped: failed to load main executable from disk (" + main_mod->full_path + ").");
        return;
    }
    if (!main_disk->pe.is_pe64()) {
        report.warnings.push_back("Hook audit skipped: target main module is PE32 (x86); x64 hook audit requires PE32+.");
        return;
    }

    size_t iat_slots_checked = 0;
    size_t prologues_checked = 0;
    std::set<uint64_t> checked_prologue_vas;

    // 1. Audit ALL IAT entries of the main module + prologues of resolved imported functions
    const auto imports = main_disk->pe.parse_imports();
    for (const auto& dll : imports) {
        for (const auto& fn : dll.functions) {
            const uint64_t slot_va = main_mod->base_address + fn.iat_rva;
            uint64_t live_ptr = 0;
            if (!reader.read_u64(slot_va, live_ptr) || live_ptr == 0) {
                continue;
            }
            ++iat_slots_checked;

            const std::string fn_label = fn.by_ordinal
                ? ("#" + std::to_string(fn.ordinal))
                : fn.name;

            const RemoteModuleRecord* owner = find_module_containing(modules, live_ptr);
            const bool legit_owner = resolve_forwarder_allows_owner(
                modules, disk_cache, dll.dll_name, fn, owner);

            if (!legit_owner) {
                Finding f{};
                f.rule_id = "HOOK-IAT-REDIRECT";
                f.category = "Hook Integrity";
                f.severity = Severity::High;
                f.location = main_mod->base_name + " IAT[" + dll.dll_name + "!" + fn_label + "]";
                f.summary = "IAT entry points to unexpected " +
                            (owner ? ("module '" + owner->base_name + "'") : std::string("unbacked memory")) +
                            " instead of '" + dll.dll_name + "'.";
                f.note = "Classic IAT Hook signature: the import pointer slot was overwritten to route calls through a detour.";
                f.add_evidence("imported_api", dll.dll_name + "!" + fn_label);
                f.add_evidence("iat_slot_va", hex_u64(slot_va));
                f.add_evidence("iat_slot_rva", hex_u32(fn.iat_rva));
                f.add_evidence("live_target_va", hex_u64(live_ptr));
                f.add_evidence("actual_owner", owner
                    ? (owner->base_name + " (" + hex_u64(owner->base_address) + ")")
                    : "<unbacked memory>");
                report.findings.push_back(std::move(f));
            } else if (owner != nullptr) {
                // Prologue integrity check on the resolved target function inside its owning DLL
                CachedDiskPe* owner_disk = get_or_load_disk_pe(disk_cache, *owner);
                if (owner_disk && owner_disk->loaded && live_ptr >= owner->base_address) {
                    const uint32_t target_rva = static_cast<uint32_t>(live_ptr - owner->base_address);
                    inspect_function_prologue(
                        reader, modules, *owner, *owner_disk,
                        fn_label, target_rva,
                        checked_prologue_vas, prologues_checked, report);
                }
            }
        }
    }

    // 2. Also audit named exports of non-system (application/plugin) DLLs for inline hooks
    for (const auto& mod : modules) {
        if (mod.base_address == main_mod->base_address) {
            continue;
        }
        if (is_windows_system_path(mod.full_path)) {
            continue;
        }
        CachedDiskPe* disk = get_or_load_disk_pe(disk_cache, mod);
        if (!disk || !disk->loaded) {
            continue;
        }
        size_t count = 0;
        for (const auto& exp : disk->exports.entries) {
            if (exp.is_forwarded || exp.rva == 0) {
                continue;
            }
            if (++count > kMaxExportsPerAppDll) {
                break;
            }
            const std::string label = exp.name.empty() ? ("#" + std::to_string(exp.ordinal)) : exp.name;
            inspect_function_prologue(
                reader, modules, mod, *disk,
                label, exp.rva,
                checked_prologue_vas, prologues_checked, report);
        }
    }

    report.add_metadata("iat_slots_checked", std::to_string(iat_slots_checked));
    report.add_metadata("prologues_checked", std::to_string(prologues_checked));
}

} // namespace winpeaudit
