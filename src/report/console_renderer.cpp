#include "report/console_renderer.hpp"
#include "common/format_utils.hpp"

#include <iomanip>

namespace winpeaudit {

void render_report_console(const AuditReport& report, std::ostream& out, bool verbose) {
    out << "================================================================================\n";
    out << "  WinPEAudit v" << report.tool_version << "  |  Mode: " << report.mode
        << "  |  Arch: " << report.architecture << "\n";
    out << "================================================================================\n";
    out << "  Target    : " << report.target << "\n";
    if (report.pid != 0) {
        out << "  PID       : " << report.pid << "\n";
    }
    out << "  UTC Time  : " << report.timestamp_utc << "\n";
    out << "  Findings  : Total=" << report.findings.size()
        << " (HIGH=" << report.count_by_severity(Severity::High)
        << ", MEDIUM=" << report.count_by_severity(Severity::Medium)
        << ", LOW=" << report.count_by_severity(Severity::Low)
        << ", INFO=" << report.count_by_severity(Severity::Info) << ")\n";

    if (!report.metadata.empty()) {
        out << "\n[Metadata]\n";
        for (const auto& kv : report.metadata) {
            out << "  " << std::left << std::setw(22) << kv.key << ": " << kv.value << "\n";
        }
    }

    if (!report.sections.empty()) {
        out << "\n[PE Sections (" << report.sections.size() << ")]\n";
        out << "  " << std::left << std::setw(10) << "Name"
            << std::setw(12) << "VirtAddr"
            << std::setw(12) << "VirtSize"
            << std::setw(12) << "RawAddr"
            << std::setw(12) << "RawSize"
            << std::setw(10) << "Entropy"
            << "Flags\n";
        out << "  ----------------------------------------------------------------------------\n";
        for (const auto& s : report.sections) {
            out << "  " << std::left << std::setw(10) << s.name
                << std::setw(12) << hex_u32(s.virtual_address)
                << std::setw(12) << hex_u32(s.virtual_size)
                << std::setw(12) << hex_u32(s.raw_address)
                << std::setw(12) << hex_u32(s.raw_size)
                << std::setw(10) << format_double(s.entropy, 3)
                << section_flags_to_string(s.characteristics) << "\n";
        }
    }

    if (verbose && !report.modules.empty()) {
        out << "\n[Loaded Modules (" << report.modules.size() << ")]\n";
        out << "  " << std::left << std::setw(20) << "BaseAddress"
            << std::setw(12) << "Size"
            << std::setw(14) << "L/M/I/TH"
            << "Name\n";
        out << "  ----------------------------------------------------------------------------\n";
        for (const auto& m : report.modules) {
            std::string flags;
            flags += m.in_peb_load_order ? 'L' : '-';
            flags += m.in_peb_mem_order ? 'M' : '-';
            flags += m.in_peb_init_order ? 'I' : '-';
            flags += '/';
            flags += m.in_toolhelp ? 'T' : '-';
            out << "  " << std::left << std::setw(20) << hex_u64(m.base_address)
                << std::setw(12) << hex_u32(m.image_size)
                << std::setw(14) << flags
                << m.name << "\n";
        }
    }

    out << "\n[Findings]\n";
    if (report.findings.empty()) {
        out << "  No anomalies or notable indicators detected.\n";
    } else {
        for (size_t i = 0; i < report.findings.size(); ++i) {
            const auto& f = report.findings[i];
            out << "  #" << (i + 1) << " [" << severity_to_string(f.severity) << "] "
                << f.rule_id << " (" << f.category << ")\n";
            out << "      Location : " << f.location << "\n";
            out << "      Summary  : " << f.summary << "\n";
            if (!f.note.empty()) {
                out << "      Note     : " << f.note << "\n";
            }
            for (const auto& ev : f.evidence) {
                out << "      - " << ev.key << ": " << ev.value << "\n";
            }
        }
    }

    if (!report.warnings.empty()) {
        out << "\n[Warnings]\n";
        for (const auto& w : report.warnings) {
            out << "  ! " << w << "\n";
        }
    }
    out << "================================================================================\n";
}

void render_process_list_console(const std::vector<ProcessBrief>& procs, std::ostream& out) {
    out << std::left << std::setw(8) << "PID"
        << std::setw(8) << "PPID"
        << std::setw(12) << "Readable"
        << "ImageName\n";
    out << "----------------------------------------------------------------\n";
    for (const auto& p : procs) {
        out << std::left << std::setw(8) << p.pid
            << std::setw(8) << p.parent_pid
            << std::setw(12) << (p.accessible ? "YES" : "denied")
            << p.name << "\n";
    }
    out << "Total listed: " << procs.size() << "\n";
}

} // namespace winpeaudit
