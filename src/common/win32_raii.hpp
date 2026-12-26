#pragma once

#include <windows.h>
#include <utility>

namespace winpeaudit {

class UniqueHandle {
public:
    UniqueHandle() noexcept = default;
    explicit UniqueHandle(HANDLE handle) noexcept : handle_(normalize(handle)) {}

    ~UniqueHandle() noexcept { reset(); }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr)) {}

    UniqueHandle& operator=(UniqueHandle&& other) noexcept {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    HANDLE get() const noexcept { return handle_; }
    explicit operator bool() const noexcept { return handle_ != nullptr; }

    void reset(HANDLE new_handle = nullptr) noexcept {
        if (handle_ != nullptr) {
            ::CloseHandle(handle_);
        }
        handle_ = normalize(new_handle);
    }

    HANDLE release() noexcept {
        return std::exchange(handle_, nullptr);
    }

private:
    static HANDLE normalize(HANDLE h) noexcept {
        return (h == INVALID_HANDLE_VALUE) ? nullptr : h;
    }

    HANDLE handle_ = nullptr;
};

} // namespace winpeaudit
