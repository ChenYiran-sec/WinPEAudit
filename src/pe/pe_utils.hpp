#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace winpeaudit {

struct DecodedBranch {
    bool is_branch = false;
    bool is_indirect = false;
    std::string kind;           // e.g. "jmp rel32", "jmp [rip+disp32]", "mov rax+jmp rax"
    uint64_t target_va = 0;     // direct target if !is_indirect
    uint64_t slot_va = 0;       // pointer address to dereference if is_indirect
    size_t instruction_len = 0;
};

double compute_shannon_entropy(const uint8_t* data, size_t size) noexcept;
bool is_standard_section_name(const std::string& name) noexcept;
std::string classify_notable_api(const std::string& api_name);
std::string machine_to_string(uint16_t machine);
std::string subsystem_to_string(uint16_t subsystem);

DecodedBranch decode_x64_branch(uint64_t rip, const uint8_t* bytes, size_t len);

} // namespace winpeaudit
