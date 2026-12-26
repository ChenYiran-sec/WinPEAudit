#pragma once

#include "common/finding.hpp"
#include "process/process_reader.hpp"

#include <vector>

namespace winpeaudit {

void run_module_audit(
    const ProcessReader& reader,
    AuditReport& report,
    std::vector<RemoteModuleRecord>& out_merged_modules);

} // namespace winpeaudit
