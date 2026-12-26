#pragma once

#include <windows.h>
#include <cstdint>
#include <string>
#include <vector>

namespace winpeaudit {

struct PeSectionInfo {
    std::string name;
    uint32_t virtual_address = 0;
    uint32_t virtual_size = 0;
    uint32_t raw_offset = 0;
    uint32_t raw_size = 0;
    uint32_t characteristics = 0;
    double entropy = 0.0;
};

struct PeImportEntry {
    bool by_ordinal = false;
    uint16_t ordinal = 0;
    std::string name;
    uint32_t iat_rva = 0;
};

struct PeImportDll {
    std::string dll_name;
    uint32_t original_first_thunk = 0;
    uint32_t first_thunk = 0;
    std::vector<PeImportEntry> functions;
};

struct PeExportEntry {
    uint16_t ordinal = 0;
    std::string name;
    uint32_t rva = 0;
    bool is_forwarded = false;
    std::string forwarder;
};

struct PeExportTable {
    std::string dll_name;
    uint32_t ordinal_base = 0;
    std::vector<PeExportEntry> entries;
};

class PeImage {
public:
    static bool load_from_file(const std::wstring& path, PeImage& out_image, std::string& out_error);
    static bool load_from_buffer(std::vector<uint8_t> bytes, PeImage& out_image, std::string& out_error);

    bool is_valid() const noexcept { return valid_; }
    bool is_pe64() const noexcept { return is_pe64_; }
    uint16_t machine() const noexcept { return machine_; }
    uint32_t timestamp() const noexcept { return timestamp_; }
    uint32_t entry_point_rva() const noexcept { return entry_point_rva_; }
    uint64_t image_base() const noexcept { return image_base_; }
    uint32_t size_of_image() const noexcept { return size_of_image_; }
    uint32_t size_of_headers() const noexcept { return size_of_headers_; }
    uint16_t subsystem() const noexcept { return subsystem_; }
    uint16_t dll_characteristics() const noexcept { return dll_characteristics_; }
    uint32_t file_alignment() const noexcept { return file_alignment_; }
    uint32_t section_alignment() const noexcept { return section_alignment_; }
    size_t file_size() const noexcept { return data_.size(); }
    const std::vector<uint8_t>& raw_bytes() const noexcept { return data_; }
    const std::vector<PeSectionInfo>& sections() const noexcept { return sections_; }

    IMAGE_DATA_DIRECTORY data_directory(size_t index) const noexcept;
    bool rva_to_foa(uint32_t rva, uint32_t& out_foa) const noexcept;
    bool read_at_foa(uint32_t foa, void* dst, size_t length) const noexcept;
    bool read_at_rva(uint32_t rva, void* dst, size_t length) const noexcept;
    bool read_c_string_at_rva(uint32_t rva, std::string& out_str, size_t max_len = 512) const;

    std::vector<PeImportDll> parse_imports() const;
    PeExportTable parse_exports() const;
    std::vector<uint64_t> parse_tls_callbacks() const;
    uint64_t overlay_size() const noexcept;
    const PeSectionInfo* find_section_by_rva(uint32_t rva) const noexcept;

private:
    bool parse_headers(std::string& out_error);

    bool valid_ = false;
    bool is_pe64_ = false;
    uint16_t machine_ = 0;
    uint32_t timestamp_ = 0;
    uint32_t entry_point_rva_ = 0;
    uint64_t image_base_ = 0;
    uint32_t size_of_image_ = 0;
    uint32_t size_of_headers_ = 0;
    uint16_t subsystem_ = 0;
    uint16_t dll_characteristics_ = 0;
    uint32_t file_alignment_ = 0;
    uint32_t section_alignment_ = 0;
    IMAGE_DATA_DIRECTORY data_dirs_[IMAGE_NUMBEROF_DIRECTORY_ENTRIES]{};
    std::vector<PeSectionInfo> sections_;
    std::vector<uint8_t> data_;
};

} // namespace winpeaudit
