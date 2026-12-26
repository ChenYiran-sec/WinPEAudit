#pragma once

#include "common/finding.hpp"
#include <string>

namespace winpeaudit {

std::string escape_json_string(const std::string& input);
std::string render_report_json(const AuditReport& report);

} // namespace winpeaudit
