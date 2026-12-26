#pragma once

#include "common/finding.hpp"
#include <string>

namespace winpeaudit {

std::string render_report_markdown(const AuditReport& report);

} // namespace winpeaudit
