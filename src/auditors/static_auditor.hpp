#pragma once

#include "common/finding.hpp"
#include <string>

namespace winpeaudit {

bool run_static_pe_audit(const std::wstring& file_path, AuditReport& report, std::string& out_error);

} // namespace winpeaudit
