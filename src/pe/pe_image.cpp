#include "pe/pe_image.hpp"
#include "common/format_utils.hpp"
#include "common/win32_raii.hpp"
#include "pe/pe_utils.hpp"

#include <algorithm>
#include <cstring>

namespace winpeaudit {

namespace {

constexpr uint64_t kMaxPeFileBytes = 256ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxImportDescriptors = 4096;
constexpr size_t kMaxThunksPerDll = 16384;
constexpr size_t kMaxExports = 65536;
constexpr size_t kMaxTlsCallbacks = 64;

bool range_in_bounds(size_t total, uint64_t offset, uint64_t length) noexcept {
    if (offset > total) {
        return false;
    }
    return length <= (total - offset);
}

} // namespace

bool PeImage::load_from_file(const std::wstring& path, PeImage& out_image, std::string& out_error) {
    UniqueHandle file(::CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));

    if (!file) {
        out_error = "Failed to open PE file: " + win32_error_message(::GetLastError());
        return false;
    }

    LARGE_INTEGER file_size_li{};
    if (!::GetFileSizeEx(file.get(), &file_size_li) || file_size_li.QuadPart <= 0) {
        out_error = "PE file is empty or size query failed.";
        return false;
    }
    if (static_cast<uint64_t>(file_size_li.QuadPart) > kMaxPeFileBytes) {
        out_error = "PE file exceeds 256 MB safety limit.";
        return false;
    }

    std::vector<uint8_t> buffer(static_cast<size_t>(file_size_li.QuadPart));
    size_t total_read = 0;
    while (total_read < buffer.size()) {
        const size_t remaining = buffer.size() - total_read;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(remaining, 0x1000000u));
        DWORD bytes_read = 0;
        if (!::ReadFile(file.get(), buffer.data() + total_read, chunk, &bytes_read, nullptr)) {
            out_error = "Failed to read PE file: " + win32_error_message(::GetLastError());
            return false;
        }
        if (bytes_read == 0) {
            break;
        }
        total_read += bytes_read;
    }
    if (total_read != buffer.size()) {
        out_error = "Short read while loading PE file.";
        return false;
    }

    return load_from_buffer(std::move(buffer), out_image, out_error);
}

bool PeImage::load_from_buffer(std::vector<uint8_t> bytes, PeImage& out_image, std::string& out_error) {
    out_image = PeImage{};
    out_image.data_ = std::move(bytes);
    if (!out_image.parse_headers(out_error)) {
        out_image.valid_ = false;
        return false;
    }
    out_image.valid_ = true;
    return true;
}

bool PeImage::parse_headers(std::string& out_error) {
    if (data_.size() < sizeof(IMAGE_DOS_HEADER)) {
        out_error = "File smaller than IMAGE_DOS_HEADER.";
        return false;
    }

    IMAGE_DOS_HEADER dos{};
    std::memcpy(&dos, data_.data(), sizeof(dos));
    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        out_error = "Missing MZ DOS signature.";
        return false;
    }
    if (dos.e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER)) ||
        !range_in_bounds(data_.size(), static_cast<uint64_t>(dos.e_lfanew), sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER))) {
        out_error = "Invalid or out-of-bounds e_lfanew offset.";
        return false;
    }

    const uint64_t nt_off = static_cast<uint64_t>(dos.e_lfanew);
    DWORD signature = 0;
    std::memcpy(&signature, data_.data() + nt_off, sizeof(signature));
    if (signature != IMAGE_NT_SIGNATURE) {
        out_error = "Missing PE\\0\\0 NT signature.";
        return false;
    }

    IMAGE_FILE_HEADER file_hdr{};
    std::memcpy(&file_hdr, data_.data() + nt_off + sizeof(DWORD), sizeof(file_hdr));
    machine_ = file_hdr.Machine;
    timestamp_ = file_hdr.TimeDateStamp;

    const uint64_t opt_off = nt_off + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (file_hdr.SizeOfOptionalHeader < sizeof(WORD) ||
        !range_in_bounds(data_.size(), opt_off, file_hdr.SizeOfOptionalHeader)) {
        out_error = "Optional header extends past end of file.";
        return false;
    }

    WORD magic = 0;
    std::memcpy(&magic, data_.data() + opt_off, sizeof(magic));

    uint32_t dir_count = 0;
    uint64_t dir_array_off = 0;

    if (magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        if (file_hdr.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory)) {
            out_error = "Truncated PE32+ optional header.";
            return false;
        }
        IMAGE_OPTIONAL_HEADER64 opt{};
        const size_t copy_len = std::min<size_t>(sizeof(opt), file_hdr.SizeOfOptionalHeader);
        std::memcpy(&opt, data_.data() + opt_off, copy_len);

        is_pe64_ = true;
        entry_point_rva_ = opt.AddressOfEntryPoint;
        image_base_ = opt.ImageBase;
        size_of_image_ = opt.SizeOfImage;
        size_of_headers_ = opt.SizeOfHeaders;
        subsystem_ = opt.Subsystem;
        dll_characteristics_ = opt.DllCharacteristics;
        file_alignment_ = opt.FileAlignment;
        section_alignment_ = opt.SectionAlignment;
        dir_count = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        dir_array_off = opt_off + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
    } else if (magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        if (file_hdr.SizeOfOptionalHeader < offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory)) {
            out_error = "Truncated PE32 optional header.";
            return false;
        }
        IMAGE_OPTIONAL_HEADER32 opt{};
        const size_t copy_len = std::min<size_t>(sizeof(opt), file_hdr.SizeOfOptionalHeader);
        std::memcpy(&opt, data_.data() + opt_off, copy_len);

        is_pe64_ = false;
        entry_point_rva_ = opt.AddressOfEntryPoint;
        image_base_ = opt.ImageBase;
        size_of_image_ = opt.SizeOfImage;
        size_of_headers_ = opt.SizeOfHeaders;
        subsystem_ = opt.Subsystem;
        dll_characteristics_ = opt.DllCharacteristics;
        file_alignment_ = opt.FileAlignment;
        section_alignment_ = opt.SectionAlignment;
        dir_count = std::min<uint32_t>(opt.NumberOfRvaAndSizes, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
        dir_array_off = opt_off + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
    } else {
        out_error = "Unsupported PE optional header magic: " + hex_u16(magic);
        return false;
    }

    std::memset(data_dirs_, 0, sizeof(data_dirs_));
    for (uint32_t i = 0; i < dir_count; ++i) {
        const uint64_t entry_off = dir_array_off + static_cast<uint64_t>(i) * sizeof(IMAGE_DATA_DIRECTORY);
        if (entry_off + sizeof(IMAGE_DATA_DIRECTORY) <= opt_off + file_hdr.SizeOfOptionalHeader &&
            range_in_bounds(data_.size(), entry_off, sizeof(IMAGE_DATA_DIRECTORY))) {
            std::memcpy(&data_dirs_[i], data_.data() + entry_off, sizeof(IMAGE_DATA_DIRECTORY));
        }
    }

    const uint64_t sec_table_off = opt_off + file_hdr.SizeOfOptionalHeader;
    const uint64_t sec_table_bytes = static_cast<uint64_t>(file_hdr.NumberOfSections) * sizeof(IMAGE_SECTION_HEADER);
    if (!range_in_bounds(data_.size(), sec_table_off, sec_table_bytes)) {
        out_error = "Section header table extends past end of file.";
        return false;
    }

    sections_.clear();
    sections_.reserve(file_hdr.NumberOfSections);
    for (WORD i = 0; i < file_hdr.NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER raw_sec{};
        std::memcpy(
            &raw_sec,
            data_.data() + sec_table_off + static_cast<uint64_t>(i) * sizeof(IMAGE_SECTION_HEADER),
            sizeof(raw_sec));

        char name_buf[9]{};
        std::memcpy(name_buf, raw_sec.Name, 8);

        PeSectionInfo info{};
        info.name = std::string(name_buf);
        info.virtual_address = raw_sec.VirtualAddress;
        info.virtual_size = raw_sec.Misc.VirtualSize;
        info.raw_offset = raw_sec.PointerToRawData;
        info.raw_size = raw_sec.SizeOfRawData;
        info.characteristics = raw_sec.Characteristics;

        if (info.raw_size > 0 && info.raw_offset < data_.size()) {
            const size_t avail = std::min<size_t>(info.raw_size, data_.size() - info.raw_offset);
            info.entropy = compute_shannon_entropy(data_.data() + info.raw_offset, avail);
        }
        sections_.push_back(std::move(info));
    }

    return true;
}

IMAGE_DATA_DIRECTORY PeImage::data_directory(size_t index) const noexcept {
    if (index >= IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
        return IMAGE_DATA_DIRECTORY{0, 0};
    }
    return data_dirs_[index];
}

const PeSectionInfo* PeImage::find_section_by_rva(uint32_t rva) const noexcept {
    for (const auto& sec : sections_) {
        const uint32_t span = std::max(sec.virtual_size, sec.raw_size);
        if (span == 0) {
            continue;
        }
        if (rva >= sec.virtual_address &&
            static_cast<uint64_t>(rva) < static_cast<uint64_t>(sec.virtual_address) + span) {
            return &sec;
        }
    }
    return nullptr;
}

bool PeImage::rva_to_foa(uint32_t rva, uint32_t& out_foa) const noexcept {
    if (!valid_) {
        return false;
    }
    if (rva < size_of_headers_ && rva < data_.size()) {
        out_foa = rva;
        return true;
    }
    for (const auto& sec : sections_) {
        const uint32_t span = std::max(sec.virtual_size, sec.raw_size);
        if (span == 0) {
            continue;
        }
        if (rva >= sec.virtual_address &&
            static_cast<uint64_t>(rva) < static_cast<uint64_t>(sec.virtual_address) + span) {
            const uint32_t delta = rva - sec.virtual_address;
            if (delta >= sec.raw_size) {
                return false; // In BSS / zero-padded tail, not physically backed on disk
            }
            const uint64_t foa = static_cast<uint64_t>(sec.raw_offset) + delta;
            if (foa >= data_.size()) {
                return false;
            }
            out_foa = static_cast<uint32_t>(foa);
            return true;
        }
    }
    return false;
}

bool PeImage::read_at_foa(uint32_t foa, void* dst, size_t length) const noexcept {
    if (!valid_ || !dst || !range_in_bounds(data_.size(), foa, length)) {
        return false;
    }
    std::memcpy(dst, data_.data() + foa, length);
    return true;
}

bool PeImage::read_at_rva(uint32_t rva, void* dst, size_t length) const noexcept {
    uint32_t foa = 0;
    if (!rva_to_foa(rva, foa)) {
        return false;
    }
    return read_at_foa(foa, dst, length);
}

bool PeImage::read_c_string_at_rva(uint32_t rva, std::string& out_str, size_t max_len) const {
    out_str.clear();
    uint32_t foa = 0;
    if (!rva_to_foa(rva, foa)) {
        return false;
    }
    const size_t avail = std::min(max_len, data_.size() - foa);
    const uint8_t* ptr = data_.data() + foa;
    size_t len = 0;
    while (len < avail && ptr[len] != 0) {
        ++len;
    }
    out_str.assign(reinterpret_cast<const char*>(ptr), len);
    return true;
}

std::vector<PeImportDll> PeImage::parse_imports() const {
    std::vector<PeImportDll> result;
    const IMAGE_DATA_DIRECTORY dir = data_directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
    if (dir.VirtualAddress == 0) {
        return result;
    }

    for (size_t i = 0; i < kMaxImportDescriptors; ++i) {
        IMAGE_IMPORT_DESCRIPTOR desc{};
        const uint32_t desc_rva = dir.VirtualAddress + static_cast<uint32_t>(i * sizeof(IMAGE_IMPORT_DESCRIPTOR));
        if (!read_at_rva(desc_rva, &desc, sizeof(desc))) {
            break;
        }
        if (desc.Name == 0 && desc.FirstThunk == 0 && desc.OriginalFirstThunk == 0) {
            break;
        }
        if (desc.Name == 0 || desc.FirstThunk == 0) {
            continue;
        }

        PeImportDll dll{};
        if (!read_c_string_at_rva(desc.Name, dll.dll_name, 260)) {
            continue;
        }
        dll.original_first_thunk = desc.OriginalFirstThunk;
        dll.first_thunk = desc.FirstThunk;

        const uint32_t lookup_rva = (desc.OriginalFirstThunk != 0) ? desc.OriginalFirstThunk : desc.FirstThunk;
        const uint32_t stride = is_pe64_ ? 8u : 4u;

        for (size_t t = 0; t < kMaxThunksPerDll; ++t) {
            const uint32_t thunk_rva = lookup_rva + static_cast<uint32_t>(t * stride);
            const uint32_t iat_rva = desc.FirstThunk + static_cast<uint32_t>(t * stride);
            uint64_t thunk_val = 0;
            if (is_pe64_) {
                if (!read_at_rva(thunk_rva, &thunk_val, sizeof(uint64_t))) {
                    break;
                }
            } else {
                uint32_t val32 = 0;
                if (!read_at_rva(thunk_rva, &val32, sizeof(uint32_t))) {
                    break;
                }
                thunk_val = val32;
            }
            if (thunk_val == 0) {
                break;
            }

            PeImportEntry entry{};
            entry.iat_rva = iat_rva;
            const uint64_t ord_flag = is_pe64_ ? 0x8000000000000000ULL : 0x80000000ULL;
            if ((thunk_val & ord_flag) != 0) {
                entry.by_ordinal = true;
                entry.ordinal = static_cast<uint16_t>(thunk_val & 0xFFFFu);
            } else {
                entry.by_ordinal = false;
                const uint32_t hint_name_rva = static_cast<uint32_t>(thunk_val & 0x7FFFFFFFu);
                if (!read_c_string_at_rva(hint_name_rva + 2u, entry.name, 260)) {
                    entry.name = "<unreadable>";
                }
            }
            dll.functions.push_back(std::move(entry));
        }

        result.push_back(std::move(dll));
    }

    return result;
}

PeExportTable PeImage::parse_exports() const {
    PeExportTable table{};
    const IMAGE_DATA_DIRECTORY dir = data_directory(IMAGE_DIRECTORY_ENTRY_EXPORT);
    if (dir.VirtualAddress == 0 || dir.Size == 0) {
        return table;
    }

    IMAGE_EXPORT_DIRECTORY exp{};
    if (!read_at_rva(dir.VirtualAddress, &exp, sizeof(exp))) {
        return table;
    }

    table.ordinal_base = exp.Base;
    read_c_string_at_rva(exp.Name, table.dll_name, 260);

    const uint32_t num_funcs = std::min<uint32_t>(exp.NumberOfFunctions, static_cast<uint32_t>(kMaxExports));
    const uint32_t num_names = std::min<uint32_t>(exp.NumberOfNames, static_cast<uint32_t>(kMaxExports));

    std::vector<std::string> names_by_func_idx(num_funcs);
    for (uint32_t i = 0; i < num_names; ++i) {
        uint32_t name_rva = 0;
        uint16_t name_ord = 0;
        if (!read_at_rva(exp.AddressOfNames + i * 4u, &name_rva, sizeof(name_rva)) ||
            !read_at_rva(exp.AddressOfNameOrdinals + i * 2u, &name_ord, sizeof(name_ord))) {
            break;
        }
        if (name_ord < num_funcs) {
            std::string fn_name;
            if (read_c_string_at_rva(name_rva, fn_name, 260)) {
                names_by_func_idx[name_ord] = std::move(fn_name);
            }
        }
    }

    table.entries.reserve(num_funcs);
    for (uint32_t i = 0; i < num_funcs; ++i) {
        uint32_t func_rva = 0;
        if (!read_at_rva(exp.AddressOfFunctions + i * 4u, &func_rva, sizeof(func_rva))) {
            break;
        }
        if (func_rva == 0) {
            continue;
        }
        PeExportEntry entry{};
        entry.ordinal = static_cast<uint16_t>(exp.Base + i);
        entry.name = names_by_func_idx[i];
        entry.rva = func_rva;
        if (func_rva >= dir.VirtualAddress &&
            static_cast<uint64_t>(func_rva) < static_cast<uint64_t>(dir.VirtualAddress) + dir.Size) {
            entry.is_forwarded = true;
            read_c_string_at_rva(func_rva, entry.forwarder, 260);
        }
        table.entries.push_back(std::move(entry));
    }

    return table;
}

std::vector<uint64_t> PeImage::parse_tls_callbacks() const {
    std::vector<uint64_t> callbacks;
    const IMAGE_DATA_DIRECTORY dir = data_directory(IMAGE_DIRECTORY_ENTRY_TLS);
    if (dir.VirtualAddress == 0) {
        return callbacks;
    }

    uint64_t cb_array_va = 0;
    if (is_pe64_) {
        IMAGE_TLS_DIRECTORY64 tls{};
        if (!read_at_rva(dir.VirtualAddress, &tls, sizeof(tls))) {
            return callbacks;
        }
        cb_array_va = tls.AddressOfCallBacks;
    } else {
        IMAGE_TLS_DIRECTORY32 tls{};
        if (!read_at_rva(dir.VirtualAddress, &tls, sizeof(tls))) {
            return callbacks;
        }
        cb_array_va = tls.AddressOfCallBacks;
    }

    if (cb_array_va <= image_base_ || (cb_array_va - image_base_) > 0xFFFFFFFFULL) {
        return callbacks;
    }

    const uint32_t cb_array_rva = static_cast<uint32_t>(cb_array_va - image_base_);
    const uint32_t stride = is_pe64_ ? 8u : 4u;

    for (size_t i = 0; i < kMaxTlsCallbacks; ++i) {
        uint64_t cb_va = 0;
        if (is_pe64_) {
            if (!read_at_rva(cb_array_rva + static_cast<uint32_t>(i * stride), &cb_va, sizeof(uint64_t))) {
                break;
            }
        } else {
            uint32_t val32 = 0;
            if (!read_at_rva(cb_array_rva + static_cast<uint32_t>(i * stride), &val32, sizeof(uint32_t))) {
                break;
            }
            cb_va = val32;
        }
        if (cb_va == 0) {
            break;
        }
        callbacks.push_back(cb_va);
    }

    return callbacks;
}

uint64_t PeImage::overlay_size() const noexcept {
    if (!valid_) {
        return 0;
    }
    uint64_t max_end = size_of_headers_;
    for (const auto& sec : sections_) {
        if (sec.raw_size == 0) {
            continue;
        }
        const uint64_t end = static_cast<uint64_t>(sec.raw_offset) + sec.raw_size;
        if (end > max_end) {
            max_end = end;
        }
    }
    if (data_.size() > max_end) {
        return data_.size() - max_end;
    }
    return 0;
}

} // namespace winpeaudit
