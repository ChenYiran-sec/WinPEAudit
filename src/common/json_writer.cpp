#include "common/json_writer.hpp"
#include "common/format_utils.hpp"

#include <cstdio>
#include <sstream>

namespace winpeaudit {

std::string escape_json_string(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 8);
    for (unsigned char c : input) {
        switch (c) {
            case '\"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8]{};
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

static void write_indent(std::ostringstream& oss, int level) {
    for (int i = 0; i < level; ++i) {
        oss << "  ";
    }
}

static void write_kv_object(std::ostringstream& oss, const std::vector<EvidenceItem>& items, int indent) {
    if (items.empty()) {
        oss << "{}";
        return;
    }
    oss << "{\n";
    for (size_t i = 0; i < items.size(); ++i) {
        write_indent(oss, indent + 1);
        oss << "\"" << escape_json_string(items[i].key) << "\": \""
            << escape_json_string(items[i].value) << "\"";
        if (i + 1 < items.size()) {
            oss << ",";
        }
        oss << "\n";
    }
    write_indent(oss, indent);
    oss << "}";
}

std::string render_report_json(const AuditReport& report) {
    std::ostringstream oss;
    oss << "{\n";
    oss << "  \"tool\": \"WinPEAudit\",\n";
    oss << "  \"version\": \"" << escape_json_string(report.tool_version) << "\",\n";
    oss << "  \"mode\": \"" << escape_json_string(report.mode) << "\",\n";
    oss << "  \"target\": \"" << escape_json_string(report.target) << "\",\n";
    oss << "  \"pid\": " << report.pid << ",\n";
    oss << "  \"architecture\": \"" << escape_json_string(report.architecture) << "\",\n";
    oss << "  \"timestamp_utc\": \"" << escape_json_string(report.timestamp_utc) << "\",\n";

    oss << "  \"summary\": {\n";
    oss << "    \"total_findings\": " << report.findings.size() << ",\n";
    oss << "    \"high\": " << report.count_by_severity(Severity::High) << ",\n";
    oss << "    \"medium\": " << report.count_by_severity(Severity::Medium) << ",\n";
    oss << "    \"low\": " << report.count_by_severity(Severity::Low) << ",\n";
    oss << "    \"info\": " << report.count_by_severity(Severity::Info) << "\n";
    oss << "  },\n";

    oss << "  \"metadata\": ";
    write_kv_object(oss, report.metadata, 1);
    oss << ",\n";

    oss << "  \"sections\": [";
    if (!report.sections.empty()) {
        oss << "\n";
        for (size_t i = 0; i < report.sections.size(); ++i) {
            const auto& sec = report.sections[i];
            write_indent(oss, 2);
            oss << "{\n";
            write_indent(oss, 3); oss << "\"name\": \"" << escape_json_string(sec.name) << "\",\n";
            write_indent(oss, 3); oss << "\"virtual_address\": \"" << hex_u32(sec.virtual_address) << "\",\n";
            write_indent(oss, 3); oss << "\"virtual_size\": " << sec.virtual_size << ",\n";
            write_indent(oss, 3); oss << "\"raw_address\": \"" << hex_u32(sec.raw_address) << "\",\n";
            write_indent(oss, 3); oss << "\"raw_size\": " << sec.raw_size << ",\n";
            write_indent(oss, 3); oss << "\"characteristics\": \"" << hex_u32(sec.characteristics) << "\",\n";
            write_indent(oss, 3); oss << "\"flags\": \"" << escape_json_string(section_flags_to_string(sec.characteristics)) << "\",\n";
            write_indent(oss, 3); oss << "\"entropy\": " << format_double(sec.entropy, 4) << "\n";
            write_indent(oss, 2); oss << "}";
            if (i + 1 < report.sections.size()) oss << ",";
            oss << "\n";
        }
        write_indent(oss, 1);
    }
    oss << "],\n";

    oss << "  \"modules\": [";
    if (!report.modules.empty()) {
        oss << "\n";
        for (size_t i = 0; i < report.modules.size(); ++i) {
            const auto& mod = report.modules[i];
            write_indent(oss, 2);
            oss << "{\n";
            write_indent(oss, 3); oss << "\"name\": \"" << escape_json_string(mod.name) << "\",\n";
            write_indent(oss, 3); oss << "\"path\": \"" << escape_json_string(mod.path) << "\",\n";
            write_indent(oss, 3); oss << "\"base_address\": \"" << hex_u64(mod.base_address) << "\",\n";
            write_indent(oss, 3); oss << "\"image_size\": " << mod.image_size << ",\n";
            write_indent(oss, 3); oss << "\"in_peb_load_order\": " << (mod.in_peb_load_order ? "true" : "false") << ",\n";
            write_indent(oss, 3); oss << "\"in_peb_mem_order\": " << (mod.in_peb_mem_order ? "true" : "false") << ",\n";
            write_indent(oss, 3); oss << "\"in_peb_init_order\": " << (mod.in_peb_init_order ? "true" : "false") << ",\n";
            write_indent(oss, 3); oss << "\"in_toolhelp\": " << (mod.in_toolhelp ? "true" : "false") << "\n";
            write_indent(oss, 2); oss << "}";
            if (i + 1 < report.modules.size()) oss << ",";
            oss << "\n";
        }
        write_indent(oss, 1);
    }
    oss << "],\n";

    oss << "  \"findings\": [";
    if (!report.findings.empty()) {
        oss << "\n";
        for (size_t i = 0; i < report.findings.size(); ++i) {
            const auto& f = report.findings[i];
            write_indent(oss, 2);
            oss << "{\n";
            write_indent(oss, 3); oss << "\"rule_id\": \"" << escape_json_string(f.rule_id) << "\",\n";
            write_indent(oss, 3); oss << "\"category\": \"" << escape_json_string(f.category) << "\",\n";
            write_indent(oss, 3); oss << "\"severity\": \"" << severity_to_string(f.severity) << "\",\n";
            write_indent(oss, 3); oss << "\"location\": \"" << escape_json_string(f.location) << "\",\n";
            write_indent(oss, 3); oss << "\"summary\": \"" << escape_json_string(f.summary) << "\",\n";
            write_indent(oss, 3); oss << "\"note\": \"" << escape_json_string(f.note) << "\",\n";
            write_indent(oss, 3); oss << "\"evidence\": ";
            write_kv_object(oss, f.evidence, 3);
            oss << "\n";
            write_indent(oss, 2); oss << "}";
            if (i + 1 < report.findings.size()) oss << ",";
            oss << "\n";
        }
        write_indent(oss, 1);
    }
    oss << "],\n";

    oss << "  \"warnings\": [";
    if (!report.warnings.empty()) {
        oss << "\n";
        for (size_t i = 0; i < report.warnings.size(); ++i) {
            write_indent(oss, 2);
            oss << "\"" << escape_json_string(report.warnings[i]) << "\"";
            if (i + 1 < report.warnings.size()) oss << ",";
            oss << "\n";
        }
        write_indent(oss, 1);
    }
    oss << "]\n";
    oss << "}\n";
    return oss.str();
}

} // namespace winpeaudit
