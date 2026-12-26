#pragma once

#include "common/finding.hpp"
#include "process/process_reader.hpp"

#include <vector>

namespace winpeaudit {

void run_hook_audit(
    const ProcessReader& reader,
    const std::vector<RemoteModuleRecord>& modules,
    AuditReport& report);

} // namespace winpeaudit
