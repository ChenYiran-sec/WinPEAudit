#include "auditors/module_auditor.hpp"
#include "common/format_utils.hpp"

#include <algorithm>
#include <map>

namespace winpeaudit {

void run_module_audit(
    const ProcessReader& reader,
    AuditReport& report,
    std::vector<RemoteModuleRecord>& out_merged_modules) {
    out_merged_modules.clear();

    std::vector<RemoteModuleRecord> peb_mods;
    std::string peb_err;
    const bool peb_ok = reader.enumerate_peb_modules(peb_mods, peb_err);
    if (!peb_ok) {
        report.warnings.push_back("PEB->Ldr enumeration skipped: " + peb_err);
    }

    std::vector<RemoteModuleRecord> th_mods;
    std::string th_err;
    const bool th_ok = reader.enumerate_toolhelp_modules(th_mods, th_err);
    if (!th_ok) {
        report.warnings.push_back("Toolhelp32 module enumeration skipped: " + th_err);
    }

    std::map<uint64_t, RemoteModuleRecord> merged;
    for (const auto& m : peb_mods) {
        merged[m.base_address] = m;
    }
    for (const auto& m : th_mods) {
        auto it = merged.find(m.base_address);
        if (it == merged.end()) {
            merged[m.base_address] = m;
        } else {
            it->second.in_toolhelp = true;
            if (it->second.base_name.empty()) it->second.base_name = m.base_name;
            if (it->second.full_path.empty()) it->second.full_path = m.full_path;
            if (it->second.image_size == 0) it->second.image_size = m.image_size;
        }
    }

    out_merged_modules.reserve(merged.size());
    for (auto& kv : merged) {
        const auto& m = kv.second;
        out_merged_modules.push_back(m);

        ModuleSummary summary{};
        summary.name = m.base_name;
        summary.path = m.full_path;
        summary.base_address = m.base_address;
        summary.image_size = m.image_size;
        summary.in_peb_load_order = m.in_load_order;
        summary.in_peb_mem_order = m.in_mem_order;
        summary.in_peb_init_order = m.in_init_order;
        summary.in_toolhelp = m.in_toolhelp;
        report.modules.push_back(std::move(summary));

        if (peb_ok && th_ok) {
            const bool missing_core_peb = (!m.in_load_order || !m.in_mem_order);
            if (missing_core_peb && m.in_toolhelp) {
                Finding f{};
                f.rule_id = "MOD-PEB-UNLINKED";
                f.category = "Module Integrity";
                f.severity = Severity::High;
                f.location = m.base_name + " @ " + hex_u64(m.base_address);
                f.summary = "Module appears in Toolhelp32 snapshot but is missing from PEB->Ldr Load/Memory list.";
                f.note = "Indicates deliberate PEB list unlinking to evade naive module enumeration.";
                f.add_evidence("base_address", hex_u64(m.base_address));
                f.add_evidence("in_load_order", m.in_load_order ? "true" : "false");
                f.add_evidence("in_mem_order", m.in_mem_order ? "true" : "false");
                f.add_evidence("in_toolhelp", "true");
                report.findings.push_back(std::move(f));
            } else if (m.in_load_order != m.in_mem_order) {
                Finding f{};
                f.rule_id = "MOD-PEB-LIST-MISMATCH";
                f.category = "Module Integrity";
                f.severity = Severity::High;
                f.location = m.base_name + " @ " + hex_u64(m.base_address);
                f.summary = "Inconsistency between PEB InLoadOrderModuleList and InMemoryOrderModuleList.";
                f.add_evidence("base_address", hex_u64(m.base_address));
                f.add_evidence("in_load_order", m.in_load_order ? "true" : "false");
                f.add_evidence("in_mem_order", m.in_mem_order ? "true" : "false");
                report.findings.push_back(std::move(f));
            }
        }
    }

    report.add_metadata("loaded_module_count", std::to_string(out_merged_modules.size()));
    if (reader.peb_address() != 0) {
        report.add_metadata("peb_address", hex_u64(reader.peb_address()));
        report.add_metadata("peb_image_base", hex_u64(reader.peb_image_base()));
    }
}

} // namespace winpeaudit
