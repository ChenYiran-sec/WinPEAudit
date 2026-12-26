#pragma once

#include "common/win32_raii.hpp"

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace winpeaudit {

struct RemoteModuleRecord {
    uint64_t base_address = 0;
    uint32_t image_size = 0;
    std::string base_name;
    std::string full_path;
    bool in_load_order = false;
    bool in_mem_order = false;
    bool in_init_order = false;
    bool in_toolhelp = false;
};

struct ProcessBrief {
    uint32_t pid = 0;
    uint32_t parent_pid = 0;
    std::string name;
    bool accessible = false;
};

class ProcessReader {
public:
    bool open(uint32_t pid, std::string& out_error);
    void close() noexcept;

    bool is_open() const noexcept { return static_cast<bool>(handle_); }
    uint32_t pid() const noexcept { return pid_; }
    HANDLE handle() const noexcept { return handle_.get(); }
    bool is_wow64() const noexcept { return is_wow64_; }
    uint64_t peb_address() const noexcept { return peb_address_; }
    uint64_t peb_image_base() const noexcept { return peb_image_base_; }
    const std::string& image_path() const noexcept { return image_path_; }

    bool read_memory(uint64_t address, void* dst, size_t size, size_t* out_bytes_read = nullptr) const noexcept;
    bool read_u16(uint64_t address, uint16_t& out) const noexcept;
    bool read_u32(uint64_t address, uint32_t& out) const noexcept;
    bool read_u64(uint64_t address, uint64_t& out) const noexcept;
    bool read_c_string(uint64_t address, std::string& out, size_t max_len = 512) const;
    bool read_unicode_string(uint64_t buffer_va, uint16_t byte_length, std::wstring& out) const;

    bool query_memory(uint64_t address, MEMORY_BASIC_INFORMATION& out_mbi) const noexcept;
    std::string get_mapped_dos_path(uint64_t address) const;

    bool enumerate_peb_modules(std::vector<RemoteModuleRecord>& out_modules, std::string& out_error) const;
    bool enumerate_toolhelp_modules(std::vector<RemoteModuleRecord>& out_modules, std::string& out_error) const;

    static std::vector<ProcessBrief> list_processes(const std::string& filter_substr = "");

private:
    bool query_basic_info(std::string& out_error);
    static std::wstring device_path_to_dos_path(const std::wstring& device_path);

    UniqueHandle handle_;
    uint32_t pid_ = 0;
    bool is_wow64_ = false;
    uint64_t peb_address_ = 0;
    uint64_t peb_image_base_ = 0;
    std::string image_path_;
};

} // namespace winpeaudit
