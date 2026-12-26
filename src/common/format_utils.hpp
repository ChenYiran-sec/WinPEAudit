#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace winpeaudit {

std::string wide_to_utf8(const std::wstring& wide);
std::wstring utf8_to_wide(const std::string& utf8);

std::string to_lower_ascii(std::string s);
std::string hex_u64(uint64_t value, int width = 16);
std::string hex_u32(uint32_t value, int width = 8);
std::string hex_u16(uint16_t value, int width = 4);
std::string format_bytes_hex(const uint8_t* data, size_t size);
std::string format_double(double value, int precision = 2);

std::string protect_to_string(DWORD protect);
std::string mem_type_to_string(DWORD type);
std::string section_flags_to_string(uint32_t characteristics);
std::string win32_error_message(DWORD error_code);
std::string current_utc_iso8601();

bool is_executable_protect(DWORD protect) noexcept;
bool is_writable_protect(DWORD protect) noexcept;

} // namespace winpeaudit
