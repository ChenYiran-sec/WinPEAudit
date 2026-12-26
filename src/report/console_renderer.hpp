#pragma once

#include "common/finding.hpp"
#include "process/process_reader.hpp"

#include <ostream>
#include <vector>

namespace winpeaudit {

void render_report_console(const AuditReport& report, std::ostream& out, bool verbose = false);
void render_process_list_console(const std::vector<ProcessBrief>& procs, std::ostream& out);

} // namespace winpeaudit
