#pragma once

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace winpeaudit {

enum class Severity {
    Info = 0,
    Low = 1,
    Medium = 2,
    High = 3
};

inline const char* severity_to_string(Severity sev) noexcept {
    switch (sev) {
        case Severity::Info:   return "INFO";
        case Severity::Low:    return "LOW";
        case Severity::Medium: return "MEDIUM";
        case Severity::High:   return "HIGH";
    }
    return "INFO";
}

struct EvidenceItem {
    std::string key;
    std::string value;
};

struct Finding {
    std::string rule_id;
    std::string category;
    Severity severity = Severity::Info;
    std::string location;
    std::string summary;
    std::string note;
    std::vector<EvidenceItem> evidence;

    void add_evidence(std::string key, std::string value) {
        evidence.push_back(EvidenceItem{std::move(key), std::move(value)});
    }
};

struct SectionSummary {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_address = 0;
    uint32_t raw_size = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
};

struct ModuleSummary {
    std::string name;
    std::string path;
    uint64_t base_address = 0;
    uint32_t image_size = 0;
    bool in_peb_load_order = false;
    bool in_peb_mem_order = false;
    bool in_peb_init_order = false;
    bool in_toolhelp = false;
};

struct AuditReport {
    std::string tool_version = "1.0.0";
    std::string mode;          // "pe" or "proc"
    std::string target;        // file path or process name/path
    uint32_t pid = 0;
    std::string architecture;  // "PE32 (x86)", "PE32+ (x64)", "x64", etc.
    std::string timestamp_utc;

    std::vector<EvidenceItem> metadata;
    std::vector<SectionSummary> sections;
    std::vector<ModuleSummary> modules;
    std::vector<Finding> findings;
    std::vector<std::string> warnings;

    void add_metadata(std::string key, std::string value) {
        metadata.push_back(EvidenceItem{std::move(key), std::move(value)});
    }

    size_t count_by_severity(Severity sev) const noexcept {
        size_t count = 0;
        for (const auto& f : findings) {
            if (f.severity == sev) {
                ++count;
            }
        }
        return count;
    }
};

} // namespace winpeaudit
