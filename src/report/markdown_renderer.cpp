#include "report/markdown_renderer.hpp"
#include "common/format_utils.hpp"

#include <sstream>

namespace winpeaudit {

std::string render_report_markdown(const AuditReport& report) {
    std::ostringstream oss;
    oss << "# WinPEAudit Report\n\n";
    oss << "- **Tool Version**: `" << report.tool_version << "`\n";
    oss << "- **Mode**: `" << report.mode << "`\n";
    oss << "- **Target**: `" << report.target << "`\n";
    if (report.pid != 0) {
        oss << "- **PID**: `" << report.pid << "`\n";
    }
    oss << "- **Architecture**: `" << report.architecture << "`\n";
    oss << "- **UTC Timestamp**: `" << report.timestamp_utc << "`\n";
    oss << "- **Summary**: Total `" << report.findings.size()
        << "` (HIGH: `" << report.count_by_severity(Severity::High)
        << "`, MEDIUM: `" << report.count_by_severity(Severity::Medium)
        << "`, LOW: `" << report.count_by_severity(Severity::Low)
        << "`, INFO: `" << report.count_by_severity(Severity::Info) << "`)\n\n";

    if (!report.metadata.empty()) {
        oss << "## Metadata\n\n";
        oss << "| Field | Value |\n| :--- | :--- |\n";
        for (const auto& kv : report.metadata) {
            oss << "| `" << kv.key << "` | `" << kv.value << "` |\n";
        }
        oss << "\n";
    }

    if (!report.sections.empty()) {
        oss << "## PE Sections\n\n";
        oss << "| Name | VirtAddr | VirtSize | RawAddr | RawSize | Entropy | Flags |\n";
        oss << "| :--- | :--- | :--- | :--- | :--- | :---: | :--- |\n";
        for (const auto& s : report.sections) {
            oss << "| `" << s.name << "` | `" << hex_u32(s.virtual_address)
                << "` | `" << hex_u32(s.virtual_size)
                << "` | `" << hex_u32(s.raw_address)
                << "` | `" << hex_u32(s.raw_size)
                << "` | " << format_double(s.entropy, 3)
                << " | `" << section_flags_to_string(s.characteristics) << "` |\n";
        }
        oss << "\n";
    }

    oss << "## Findings\n\n";
    if (report.findings.empty()) {
        oss << "_No anomalies or notable indicators detected._\n\n";
    } else {
        for (size_t i = 0; i < report.findings.size(); ++i) {
            const auto& f = report.findings[i];
            oss << "### " << (i + 1) << ". `[" << severity_to_string(f.severity) << "]` `"
                << f.rule_id << "` — " << f.category << "\n\n";
            oss << "- **Location**: `" << f.location << "`\n";
            oss << "- **Summary**: " << f.summary << "\n";
            if (!f.note.empty()) {
                oss << "- **Note**: " << f.note << "\n";
            }
            if (!f.evidence.empty()) {
                oss << "\n| Evidence | Value |\n| :--- | :--- |\n";
                for (const auto& ev : f.evidence) {
                    oss << "| `" << ev.key << "` | `" << ev.value << "` |\n";
                }
            }
            oss << "\n";
        }
    }

    if (!report.warnings.empty()) {
        oss << "## Warnings\n\n";
        for (const auto& w : report.warnings) {
            oss << "- " << w << "\n";
        }
        oss << "\n";
    }

    return oss.str();
}

} // namespace winpeaudit
