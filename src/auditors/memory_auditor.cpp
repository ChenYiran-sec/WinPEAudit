#include "auditors/memory_auditor.hpp"
#include "common/format_utils.hpp"

#include <cstring>
#include <set>

namespace winpeaudit {

namespace {

struct RemotePeProbeResult {
    bool has_valid_pe = false;
    bool is_pe64 = false;
    uint16_t num_sections = 0;
    uint32_t size_of_image = 0;
    uint32_t entry_point_rva = 0;
    std::string export_dll_name;
};

RemotePeProbeResult probe_remote_pe_header(const ProcessReader& reader, uint64_t base_va) {
    RemotePeProbeResult res{};
    if (base_va == 0) {
        return res;
    }

    MEMORY_BASIC_INFORMATION mbi{};
    if (!reader.query_memory(base_va, mbi) ||
        mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return res;
    }

    uint8_t header[0x1000]{};
    const size_t to_read = static_cast<size_t>(std::min<SIZE_T>(sizeof(header), mbi.RegionSize));
    if (to_read < sizeof(IMAGE_DOS_HEADER)) {
        return res;
    }
    if (!reader.read_memory(base_va, header, to_read)) {
        return res;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, header, sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        return res;
    }
    if (dos.e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)) ||
        static_cast<size_t>(dos.e_lfanew) + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + sizeof(WORD) > to_read) {
        return res;
    }

    const size_t nt_off = static_cast<size_t>(dos.e_lfanew);
    DWORD sig = 0;
    std::memcpy(&sig, header + nt_off, sizeof(sig));
    if (sig != IMAGE_NT_SIGNATURE) {
        return res;
    }

    IMAGE_FILE_HEADER fh{};
    std::memcpy(&fh, header + nt_off + sizeof(DWORD), sizeof(fh));

    const size_t opt_off = nt_off + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    WORD magic = 0;
    std::memcpy(&magic, header + opt_off, sizeof(magic));

    uint32_t export_rva = 0;
    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC &&
        opt_off + sizeof(IMAGE_OPTIONAL_HEADER64) <= to_read) {
        IMAGE_OPTIONAL_HEADER64 opt{};
        std::memcpy(&opt, header + opt_off, sizeof(opt));
        res.has_valid_pe = true;
        res.is_pe64 = true;
        res.num_sections = fh.NumberOfSections;
        res.size_of_image = opt.SizeOfImage;
        res.entry_point_rva = opt.AddressOfEntryPoint;
        export_rva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC &&
               opt_off + sizeof(IMAGE_OPTIONAL_HEADER32) <= to_read) {
        IMAGE_OPTIONAL_HEADER32 opt{};
        std::memcpy(&opt, header + opt_off, sizeof(opt));
        res.has_valid_pe = true;
        res.is_pe64 = false;
        res.num_sections = fh.NumberOfSections;
        res.size_of_image = opt.SizeOfImage;
        res.entry_point_rva = opt.AddressOfEntryPoint;
        export_rva = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    }

    if (res.has_valid_pe && export_rva != 0 && export_rva < res.size_of_image) {
        IMAGE_EXPORT_DIRECTORY exp{};
        if (reader.read_memory(base_va + export_rva, &exp, sizeof(exp)) && exp.Name != 0) {
            reader.read_c_string(base_va + exp.Name, res.export_dll_name, 128);
        }
    }

    return res;
}

} // namespace

void run_memory_audit(
    const ProcessReader& reader,
    const std::vector<RemoteModuleRecord>& known_modules,
    AuditReport& report) {
    SYSTEM_INFO sys_info{};
    ::GetSystemInfo(&sys_info);
    const uint64_t max_user_addr = reinterpret_cast<uint64_t>(sys_info.lpMaximumApplicationAddress);

    std::set<uint64_t> known_module_bases;
    for (const auto& m : known_modules) {
        known_module_bases.insert(m.base_address);
    }

    std::set<uint64_t> reported_pe_alloc_bases;
    std::set<uint64_t> seen_unlisted_image_bases;

    size_t total_regions = 0;
    size_t unbacked_exec_count = 0;
    size_t rwx_count = 0;

    uint64_t addr = 0;
    MEMORY_BASIC_INFORMATION mbi{};
    while (addr < max_user_addr && reader.query_memory(addr, mbi)) {
        ++total_regions;
        const uint64_t base_va = reinterpret_cast<uint64_t>(mbi.BaseAddress);
        const uint64_t alloc_va = reinterpret_cast<uint64_t>(mbi.AllocationBase);
        const uint64_t region_size = static_cast<uint64_t>(mbi.RegionSize);

        if (mbi.State == MEM_COMMIT) {
            const bool exec_now = is_executable_protect(mbi.Protect);
            const DWORD cur_base_prot = mbi.Protect & 0xFFu;
            const DWORD alloc_base_prot = mbi.AllocationProtect & 0xFFu;

            // Funnel Layer A: Unlisted MEM_IMAGE (present in VAD/VirtualQueryEx, missing from PEB->Ldr)
            if (mbi.Type == MEM_IMAGE && alloc_va != 0 &&
                !known_module_bases.empty() &&
                known_module_bases.count(alloc_va) == 0 &&
                seen_unlisted_image_bases.count(alloc_va) == 0) {
                seen_unlisted_image_bases.insert(alloc_va);
                const std::string mapped_path = reader.get_mapped_dos_path(alloc_va);
                // Resource/data-only mapped files without execute pages are common (e.g. .mui/.nls),
                // so only flag MEM_IMAGE regions that contain executable code or valid PE header.
                if (exec_now) {
                    Finding f{};
                    f.rule_id = "MEM-UNLISTED-IMAGE";
                    f.category = "Memory Forensics";
                    f.severity = Severity::High;
                    f.location = "AllocationBase " + hex_u64(alloc_va);
                    f.summary = "Executable MEM_IMAGE section is not registered in PEB->Ldr module list.";
                    f.note = "Can occur when a loaded DLL is unlinked from PEB->Ldr or mapped directly via NtMapViewOfSection.";
                    f.add_evidence("allocation_base", hex_u64(alloc_va));
                    f.add_evidence("region_base", hex_u64(base_va));
                    f.add_evidence("mapped_file", mapped_path.empty() ? "<unknown>" : mapped_path);
                    f.add_evidence("protect", protect_to_string(mbi.Protect));
                    report.findings.push_back(std::move(f));
                }
            }

            // Funnel Layer B: Executable RWX page inside MEM_IMAGE (tampered/self-modifying code section)
            if (mbi.Type == MEM_IMAGE && cur_base_prot == PAGE_EXECUTE_READWRITE) {
                ++rwx_count;
                const std::string mapped_path = reader.get_mapped_dos_path(alloc_va);
                Finding f{};
                f.rule_id = "MEM-IMAGE-RWX";
                f.category = "Memory Forensics";
                f.severity = Severity::High;
                f.location = hex_u64(base_va) + " (size " + hex_u64(region_size, 6) + ")";
                f.summary = "MEM_IMAGE region has PAGE_EXECUTE_READWRITE (RWX) protection.";
                f.note = "Normal Windows image code sections are RX; RWX image pages indicate runtime patching, unpacking, or hook tampering.";
                f.add_evidence("module_file", mapped_path.empty() ? "<unknown>" : mapped_path);
                f.add_evidence("allocation_protect", protect_to_string(mbi.AllocationProtect));
                f.add_evidence("current_protect", protect_to_string(mbi.Protect));
                report.findings.push_back(std::move(f));
            }

            // Funnel Layer C: Unbacked Executable Memory (MEM_PRIVATE / MEM_MAPPED + Execute)
            if ((mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) && exec_now) {
                ++unbacked_exec_count;
                const bool is_rwx = (cur_base_prot == PAGE_EXECUTE_READWRITE);
                if (is_rwx) {
                    ++rwx_count;
                }

                // Probe AllocationBase (and BaseAddress) for MZ + PE headers
                RemotePeProbeResult pe_probe = probe_remote_pe_header(reader, alloc_va);
                uint64_t pe_found_va = alloc_va;
                if (!pe_probe.has_valid_pe && base_va != alloc_va) {
                    pe_probe = probe_remote_pe_header(reader, base_va);
                    pe_found_va = base_va;
                }

                const bool wx_drift =
                    (alloc_base_prot == PAGE_READWRITE && cur_base_prot == PAGE_EXECUTE_READ);
                const std::string mapped_file = (mbi.Type == MEM_MAPPED)
                    ? reader.get_mapped_dos_path(alloc_va)
                    : std::string();

                // 1) Primary Unbacked Executable Memory finding
                {
                    Finding f{};
                    f.rule_id = "MEM-UNBACKED-EXEC";
                    f.category = "Memory Forensics";
                    f.severity = (pe_probe.has_valid_pe || is_rwx) ? Severity::High : Severity::Medium;
                    f.location = hex_u64(base_va) + " (size " + hex_u64(region_size, 6) + ")";
                    f.summary = "Executable " + mem_type_to_string(mbi.Type) +
                                " memory without standard MEM_IMAGE backing.";
                    f.note = pe_probe.has_valid_pe
                        ? "Strong manual-mapping / reflective PE indicator: private executable memory paired with valid PE headers."
                        : "Unbacked executable pages can indicate shellcode, manual loaders, or legitimate JIT engines (.NET/V8/Java).";
                    f.add_evidence("base_address", hex_u64(base_va));
                    f.add_evidence("allocation_base", hex_u64(alloc_va));
                    f.add_evidence("region_size", hex_u64(region_size, 6));
                    f.add_evidence("mem_type", mem_type_to_string(mbi.Type));
                    f.add_evidence("allocation_protect", protect_to_string(mbi.AllocationProtect));
                    f.add_evidence("current_protect", protect_to_string(mbi.Protect));
                    if (!mapped_file.empty()) {
                        f.add_evidence("mapped_file", mapped_file);
                    }
                    report.findings.push_back(std::move(f));
                }

                // 2) Protection Drift finding (RW -> RX W^X convergence or persistent RWX)
                if (wx_drift || is_rwx) {
                    Finding f{};
                    f.rule_id = "MEM-PROT-DRIFT";
                    f.category = "Memory Forensics";
                    f.severity = (is_rwx || pe_probe.has_valid_pe) ? Severity::High : Severity::Medium;
                    f.location = hex_u64(base_va);
                    f.summary = is_rwx
                        ? "Unbacked memory region holds persistent RWX (PAGE_EXECUTE_READWRITE) protection."
                        : "Memory protection transitioned from PAGE_READWRITE (Alloc) to PAGE_EXECUTE_READ (Current).";
                    f.note = "Typical signature of manual PE mapping or staged code writing followed by VirtualProtect(RX).";
                    f.add_evidence("allocation_base", hex_u64(alloc_va));
                    f.add_evidence("allocation_protect", protect_to_string(mbi.AllocationProtect));
                    f.add_evidence("current_protect", protect_to_string(mbi.Protect));
                    report.findings.push_back(std::move(f));
                }

                // 3) Remote MZ/PE Header detection (deduplicated per AllocationBase)
                if (pe_probe.has_valid_pe && reported_pe_alloc_bases.count(pe_found_va) == 0) {
                    reported_pe_alloc_bases.insert(pe_found_va);
                    Finding f{};
                    f.rule_id = "MEM-PE-HEADER";
                    f.category = "Memory Forensics";
                    f.severity = Severity::High;
                    f.location = "AllocationBase " + hex_u64(pe_found_va);
                    f.summary = "Valid MZ/PE header found in unbacked " + mem_type_to_string(mbi.Type) + " memory" +
                                (pe_probe.export_dll_name.empty() ? "." : (" (export name: " + pe_probe.export_dll_name + ")."));
                    f.note = "High-confidence manually mapped / reflectively loaded PE image bypassing OS loader registration.";
                    f.add_evidence("pe_base", hex_u64(pe_found_va));
                    f.add_evidence("pe_arch", pe_probe.is_pe64 ? "PE32+ (x64)" : "PE32 (x86)");
                    f.add_evidence("sections", std::to_string(pe_probe.num_sections));
                    f.add_evidence("size_of_image", hex_u32(pe_probe.size_of_image));
                    f.add_evidence("entry_point_rva", hex_u32(pe_probe.entry_point_rva));
                    if (!pe_probe.export_dll_name.empty()) {
                        f.add_evidence("export_dll_name", pe_probe.export_dll_name);
                    }
                    report.findings.push_back(std::move(f));
                }
            }
        }

        const uint64_t next = base_va + region_size;
        if (next <= addr) {
            break;
        }
        addr = next;
    }

    report.add_metadata("vm_regions_scanned", std::to_string(total_regions));
    report.add_metadata("unbacked_exec_regions", std::to_string(unbacked_exec_count));
    report.add_metadata("rwx_regions", std::to_string(rwx_count));
}

} // namespace winpeaudit
