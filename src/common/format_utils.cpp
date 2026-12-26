#include "common/format_utils.hpp"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <iomanip>
#include <sstream>

namespace winpeaudit {

std::string wide_to_utf8(const std::wstring& wide) {
    if (wide.empty()) {
        return {};
    }
    const int needed = ::WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
        nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    ::WideCharToMultiByte(
        CP_UTF8, 0, wide.data(), static_cast<int>(wide.size()),
        out.data(), needed, nullptr, nullptr);
    return out;
}

std::wstring utf8_to_wide(const std::string& utf8) {
    if (utf8.empty()) {
        return {};
    }
    const int needed = ::MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
        nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<size_t>(needed), L'\0');
    ::MultiByteToWideChar(
        CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()),
        out.data(), needed);
    return out;
}

std::string to_lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string hex_u64(uint64_t value, int width) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << std::setfill('0') << std::setw(width) << value;
    return oss.str();
}

std::string hex_u32(uint32_t value, int width) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << std::setfill('0') << std::setw(width) << value;
    return oss.str();
}

std::string hex_u16(uint16_t value, int width) {
    std::ostringstream oss;
    oss << "0x" << std::uppercase << std::hex << std::setfill('0') << std::setw(width) << value;
    return oss.str();
}

std::string format_bytes_hex(const uint8_t* data, size_t size) {
    if (!data || size == 0) {
        return {};
    }
    std::ostringstream oss;
    oss << std::uppercase << std::hex << std::setfill('0');
    for (size_t i = 0; i < size; ++i) {
        if (i > 0) {
            oss << ' ';
        }
        oss << std::setw(2) << static_cast<unsigned int>(data[i]);
    }
    return oss.str();
}

std::string format_double(double value, int precision) {
    std::ostringstream oss;
    oss << std::fixed << std::setprecision(precision) << value;
    return oss.str();
}

bool is_executable_protect(DWORD protect) noexcept {
    if ((protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return false;
    }
    switch (protect & 0xFFu) {
        case PAGE_EXECUTE:
        case PAGE_EXECUTE_READ:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

bool is_writable_protect(DWORD protect) noexcept {
    if ((protect & (PAGE_NOACCESS | PAGE_GUARD)) != 0) {
        return false;
    }
    switch (protect & 0xFFu) {
        case PAGE_READWRITE:
        case PAGE_WRITECOPY:
        case PAGE_EXECUTE_READWRITE:
        case PAGE_EXECUTE_WRITECOPY:
            return true;
        default:
            return false;
    }
}

std::string protect_to_string(DWORD protect) {
    if (protect == 0) {
        return "NONE";
    }
    std::string base;
    switch (protect & 0xFFu) {
        case PAGE_NOACCESS:          base = "PAGE_NOACCESS (---)"; break;
        case PAGE_READONLY:          base = "PAGE_READONLY (R--)"; break;
        case PAGE_READWRITE:         base = "PAGE_READWRITE (RW-)"; break;
        case PAGE_WRITECOPY:         base = "PAGE_WRITECOPY (WC-)"; break;
        case PAGE_EXECUTE:           base = "PAGE_EXECUTE (--X)"; break;
        case PAGE_EXECUTE_READ:      base = "PAGE_EXECUTE_READ (R-X)"; break;
        case PAGE_EXECUTE_READWRITE: base = "PAGE_EXECUTE_READWRITE (RWX)"; break;
        case PAGE_EXECUTE_WRITECOPY: base = "PAGE_EXECUTE_WRITECOPY (ERWC)"; break;
        default:                     base = "UNKNOWN(" + hex_u32(protect & 0xFFu, 2) + ")"; break;
    }
    if (protect & PAGE_GUARD) {
        base += "|GUARD";
    }
    if (protect & PAGE_NOCACHE) {
        base += "|NOCACHE";
    }
    return base;
}

std::string mem_type_to_string(DWORD type) {
    switch (type) {
        case MEM_IMAGE:   return "MEM_IMAGE";
        case MEM_PRIVATE: return "MEM_PRIVATE";
        case MEM_MAPPED:  return "MEM_MAPPED";
        default:          return "UNKNOWN(" + hex_u32(type, 8) + ")";
    }
}

std::string section_flags_to_string(uint32_t characteristics) {
    std::string flags;
    flags += (characteristics & IMAGE_SCN_MEM_READ)    ? 'R' : '-';
    flags += (characteristics & IMAGE_SCN_MEM_WRITE)   ? 'W' : '-';
    flags += (characteristics & IMAGE_SCN_MEM_EXECUTE) ? 'X' : '-';
    if (characteristics & IMAGE_SCN_CNT_CODE)               flags += " CODE";
    if (characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA)   flags += " IDATA";
    if (characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) flags += " UDATA";
    return flags;
}

std::string win32_error_message(DWORD error_code) {
    wchar_t* msg_buf = nullptr;
    const DWORD flags = FORMAT_MESSAGE_ALLOCATE_BUFFER |
                        FORMAT_MESSAGE_FROM_SYSTEM |
                        FORMAT_MESSAGE_IGNORE_INSERTS;
    const DWORD len = ::FormatMessageW(
        flags, nullptr, error_code, 0,
        reinterpret_cast<LPWSTR>(&msg_buf), 0, nullptr);
    std::string result;
    if (len > 0 && msg_buf != nullptr) {
        std::wstring ws(msg_buf, len);
        while (!ws.empty() && (ws.back() == L'\r' || ws.back() == L'\n' || ws.back() == L' ')) {
            ws.pop_back();
        }
        result = wide_to_utf8(ws);
        ::LocalFree(msg_buf);
    } else {
        result = "Win32 error";
    }
    return result + " (code=" + std::to_string(error_code) + ")";
}

std::string current_utc_iso8601() {
    SYSTEMTIME st{};
    ::GetSystemTime(&st);
    char buf[32]{};
    std::snprintf(
        buf, sizeof(buf),
        "%04u-%02u-%02uT%02u:%02u:%02uZ",
        st.wYear, st.wMonth, st.wDay,
        st.wHour, st.wMinute, st.wSecond);
    return std::string(buf);
}

} // namespace winpeaudit
