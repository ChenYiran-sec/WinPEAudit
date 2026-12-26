#include "auditors/static_auditor.hpp"
#include "common/format_utils.hpp"
#include "pe/pe_image.hpp"
#include "pe/pe_utils.hpp"

#include <map>
#include <set>
#include <sstream>

namespace winpeaudit {

bool run_static_pe_audit(const std::wstring& file_path, AuditReport& report, std::string& out_error) {
    PeImage pe;
    if (!PeImage::load_from_file(file_path, pe, out_error)) {
        return false;
    }

    report.mode = "pe";
    report.target = wide_to_utf8(file_path);
    report.architecture = pe.is_pe64() ? "PE32+ (x64)" : "PE32 (x86)";
    report.timestamp_utc = current_utc_iso8601();

    report.add_metadata("machine", machine_to_string(pe.machine()));
    report.add_metadata("subsystem", subsystem_to_string(pe.subsystem()));
    report.add_metadata("file_size", std::to_string(pe.file_size()) + " bytes");
    report.add_metadata("image_base", hex_u64(pe.image_base(), pe.is_pe64() ? 16 : 8));
    report.add_metadata("entry_point_rva", hex_u32(pe.entry_point_rva()));
    report.add_metadata("size_of_image", hex_u32(pe.size_of_image()));
    report.add_metadata("section_count", std::to_string(pe.sections().size()));
    report.add_metadata("aslr_enabled", (pe.dll_characteristics() & IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) ? "yes" : "no");
    report.add_metadata("nx_compat", (pe.dll_characteristics() & IMAGE_DLLCHARACTERISTICS_NX_COMPAT) ? "yes" : "no");

    const auto imports = pe.parse_imports();
    const auto exports = pe.parse_exports();
    const auto tls_callbacks = pe.parse_tls_callbacks();

    size_t total_import_funcs = 0;
    for (const auto& dll : imports) {
        total_import_funcs += dll.functions.size();
    }
    report.add_metadata("import_dll_count", std::to_string(imports.size()));
    report.add_metadata("import_func_count", std::to_string(total_import_funcs));
    report.add_metadata("export_func_count", std::to_string(exports.entries.size()));
    report.add_metadata("tls_callback_count", std::to_string(tls_callbacks.size()));

    // 1. Section table audit (W+X, high entropy, non-standard section names, entry point section)
    for (const auto& sec : pe.sections()) {
        SectionSummary summary{};
        summary.name = sec.name;
        summary.virtual_address = sec.virtual_address;
        summary.virtual_size = sec.virtual_size;
        summary.raw_address = sec.raw_offset;
        summary.raw_size = sec.raw_size;
        summary.characteristics = sec.characteristics;
        summary.entropy = sec.entropy;
        report.sections.push_back(summary);

        const bool is_w = (sec.characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        const bool is_x = (sec.characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;

        if (is_w && is_x) {
            Finding f{};
            f.rule_id = "PE-SEC-WX";
            f.category = "Static PE";
            f.severity = Severity::High;
            f.location = "Section " + sec.name + " (RVA " + hex_u32(sec.virtual_address) + ")";
            f.summary = "Section has both WRITE and EXECUTE permissions (violates W^X).";
            f.note = "Writable+executable sections are typical of packers, self-modifying stubs, or custom shellcode containers.";
            f.add_evidence("section", sec.name);
            f.add_evidence("flags", section_flags_to_string(sec.characteristics));
            f.add_evidence("characteristics", hex_u32(sec.characteristics));
            f.add_evidence("entropy", format_double(sec.entropy, 3));
            report.findings.push_back(std::move(f));
        }

        if (!is_standard_section_name(sec.name)) {
            Finding f{};
            f.rule_id = "PE-SEC-ANOMALY";
            f.category = "Static PE";
            f.severity = Severity::Medium;
            f.location = "Section " + sec.name + " (RVA " + hex_u32(sec.virtual_address) + ")";
            f.summary = "Non-standard PE section name detected: '" + sec.name + "'.";
            f.note = "Custom section names can come from packers, custom compiler pragmas (#pragma section), or embedded payloads.";
            f.add_evidence("section", sec.name);
            f.add_evidence("flags", section_flags_to_string(sec.characteristics));
            f.add_evidence("raw_size", std::to_string(sec.raw_size));
            f.add_evidence("entropy", format_double(sec.entropy, 3));
            report.findings.push_back(std::move(f));
        }

        if (sec.raw_size >= 512 && sec.entropy >= 7.0) {
            Finding f{};
            f.rule_id = "PE-HIGH-ENTROPY";
            f.category = "Static PE";
            f.severity = (sec.entropy >= 7.4) ? Severity::Medium : Severity::Low;
            f.location = "Section " + sec.name + " (RVA " + hex_u32(sec.virtual_address) + ")";
            f.summary = "High Shannon entropy (" + format_double(sec.entropy, 3) + " bits/byte) in section '" + sec.name + "'.";
            f.note = "High entropy (>= 7.0) suggests compression, encryption, or random key/resource blobs.";
            f.add_evidence("section", sec.name);
            f.add_evidence("entropy", format_double(sec.entropy, 4));
            f.add_evidence("raw_size", std::to_string(sec.raw_size));
            report.findings.push_back(std::move(f));
        }
    }

    // Check if EntryPoint resides in a non-standard / writable section
    if (pe.entry_point_rva() != 0) {
        const PeSectionInfo* ep_sec = pe.find_section_by_rva(pe.entry_point_rva());
        if (ep_sec == nullptr) {
            Finding f{};
            f.rule_id = "PE-EP-OUTSIDE-SECTIONS";
            f.category = "Static PE";
            f.severity = Severity::High;
            f.location = "EntryPoint RVA " + hex_u32(pe.entry_point_rva());
            f.summary = "AddressOfEntryPoint does not fall inside any declared PE section.";
            f.add_evidence("entry_point_rva", hex_u32(pe.entry_point_rva()));
            report.findings.push_back(std::move(f));
        } else if ((ep_sec->characteristics & IMAGE_SCN_MEM_WRITE) != 0) {
            Finding f{};
            f.rule_id = "PE-EP-WRITABLE";
            f.category = "Static PE";
            f.severity = Severity::High;
            f.location = "EntryPoint in section " + ep_sec->name;
            f.summary = "Entry point resides inside a writable section.";
            f.add_evidence("entry_point_rva", hex_u32(pe.entry_point_rva()));
            f.add_evidence("section", ep_sec->name);
            f.add_evidence("flags", section_flags_to_string(ep_sec->characteristics));
            report.findings.push_back(std::move(f));
        }
    }

    // 2. TLS Callback audit (Week 4 lab mechanism)
    if (!tls_callbacks.empty()) {
        Finding f{};
        f.rule_id = "PE-TLS-CALLBACK";
        f.category = "Static PE";
        f.severity = Severity::Medium;
        f.location = "IMAGE_DIRECTORY_ENTRY_TLS";
        f.summary = "PE defines " + std::to_string(tls_callbacks.size()) + " TLS callback(s) executed before main entry point.";
        f.note = "TLS callbacks run under the OS loader before AddressOfEntryPoint; commonly used by runtime init or anti-debug checks.";
        for (size_t i = 0; i < tls_callbacks.size(); ++i) {
            const uint64_t va = tls_callbacks[i];
            const uint64_t rva = (va >= pe.image_base()) ? (va - pe.image_base()) : 0;
            f.add_evidence(
                "callback_" + std::to_string(i),
                "VA=" + hex_u64(va, pe.is_pe64() ? 16 : 8) + " (RVA=" + hex_u32(static_cast<uint32_t>(rva)) + ")");
        }
        report.findings.push_back(std::move(f));
    }

    // 3. Overlay data check
    const uint64_t overlay = pe.overlay_size();
    if (overlay > 0) {
        Finding f{};
        f.rule_id = "PE-OVERLAY-DATA";
        f.category = "Static PE";
        f.severity = (overlay >= 4096) ? Severity::Low : Severity::Info;
        f.location = "EOF Overlay";
        f.summary = "File contains " + std::to_string(overlay) + " bytes of trailing overlay data past last section.";
        f.note = "Overlays may hold Authenticode signatures, installers, or appended payloads.";
        f.add_evidence("overlay_bytes", std::to_string(overlay));
        report.findings.push_back(std::move(f));
    }

    // 4. Import table notable API profile & suspiciously sparse IAT check
    std::map<std::string, std::set<std::string>> notable_by_cat;
    for (const auto& dll : imports) {
        for (const auto& fn : dll.functions) {
            if (!fn.by_ordinal) {
                const std::string cat = classify_notable_api(fn.name);
                if (!cat.empty()) {
                    notable_by_cat[cat].insert(dll.dll_name + "!" + fn.name);
                }
            }
        }
    }

    if (!notable_by_cat.empty()) {
        Finding f{};
        f.rule_id = "PE-NOTABLE-IMPORTS";
        f.category = "Static PE";
        f.severity = Severity::Info;
        f.location = "Import Directory";
        f.summary = "Imported APIs span " + std::to_string(notable_by_cat.size()) + " security-relevant capability category(ies).";
        f.note = "Informational capability profile; these APIs are dual-use and common in legitimate system tools as well.";
        for (const auto& kv : notable_by_cat) {
            std::ostringstream joined;
            bool first = true;
            for (const auto& api : kv.second) {
                if (!first) joined << ", ";
                joined << api;
                first = false;
            }
            f.add_evidence(kv.first, joined.str());
        }
        report.findings.push_back(std::move(f));
    }

    const bool has_dyn_load = notable_by_cat.count("Dynamic Loading") > 0;
    if (total_import_funcs > 0 && total_import_funcs <= 6 && has_dyn_load) {
        Finding f{};
        f.rule_id = "PE-MINIMAL-IAT-DYNLOAD";
        f.category = "Static PE";
        f.severity = Severity::Medium;
        f.location = "Import Directory";
        f.summary = "Very small static IAT (" + std::to_string(total_import_funcs) + " imports) combined with dynamic loading APIs.";
        f.note = "Minimal IAT paired with LoadLibrary/GetProcAddress often indicates runtime API resolution or packed stubs.";
        f.add_evidence("import_func_count", std::to_string(total_import_funcs));
        report.findings.push_back(std::move(f));
    }

    return true;
}

} // namespace winpeaudit
