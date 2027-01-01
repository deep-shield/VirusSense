#include "code_view.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <new>
#include <stdexcept>
#include <string>
#include <vector>

namespace vs {
namespace {

constexpr uint64_t kMaxInputSize = 500ull * 1024u * 1024u;
constexpr size_t kMaxTextViewBytes = 16u * 1024u * 1024u;

bool readPrefix(const std::wstring& path, std::vector<uint8_t>& data,
                bool& truncated, std::string& error) {
    data.clear();
    truncated = false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        error = "Cannot open the selected file.";
        return false;
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > kMaxInputSize) {
        CloseHandle(file);
        error = "The file is too large or its size cannot be determined.";
        return false;
    }
    const uint64_t fileSize = static_cast<uint64_t>(size.QuadPart);
    const size_t toRead = static_cast<size_t>(std::min<uint64_t>(fileSize, kMaxTextViewBytes));
    truncated = fileSize > static_cast<uint64_t>(toRead);
    try {
        data.resize(toRead);
    } catch (const std::bad_alloc&) {
        CloseHandle(file);
        error = "Not enough memory to read the selected file.";
        return false;
    } catch (const std::length_error&) {
        CloseHandle(file);
        error = "The selected file is too large to read.";
        return false;
    }
    size_t total = 0;
    while (total < data.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - total, 1024u * 1024u));
        DWORD received = 0;
        if (!ReadFile(file, data.data() + total, chunk, &received, nullptr) || received == 0) {
            CloseHandle(file);
            error = "Failed while reading the selected file.";
            data.clear();
            return false;
        }
        total += received;
    }
    CloseHandle(file);
    return true;
}

std::string wideToUtf8(const wchar_t* data, int length) {
    if (!data || length <= 0) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, 0, data, length,
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string result(static_cast<size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, 0, data, length, result.data(), needed,
                            nullptr, nullptr) != needed) {
        return {};
    }
    return result;
}

bool validUtf8(const uint8_t* data, size_t size) {
    if (size == 0) return true;
    return MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
                               reinterpret_cast<const char*>(data), static_cast<int>(size),
                               nullptr, 0) > 0;
}

std::string acpToUtf8(const uint8_t* data, size_t size) {
    if (size == 0) return {};
    const int wideNeeded = MultiByteToWideChar(CP_ACP, 0,
                                                reinterpret_cast<const char*>(data),
                                                static_cast<int>(size), nullptr, 0);
    if (wideNeeded <= 0) return {};
    std::wstring wide(static_cast<size_t>(wideNeeded), L'\0');
    if (MultiByteToWideChar(CP_ACP, 0, reinterpret_cast<const char*>(data),
                            static_cast<int>(size), wide.data(), wideNeeded) != wideNeeded) {
        return {};
    }
    return wideToUtf8(wide.data(), wideNeeded);
}

void sanitizeText(std::string& text) {
    std::replace(text.begin(), text.end(), '\0', ' ');
}

} // namespace

TextFileView readTextFile(const std::wstring& path) {
    TextFileView view;
    std::vector<uint8_t> data;
    if (!readPrefix(path, data, view.truncated, view.error)) return view;
    if (data.empty()) return view;

    const bool utf16le = data.size() >= 2 && data[0] == 0xFF && data[1] == 0xFE;
    const bool utf16be = data.size() >= 2 && data[0] == 0xFE && data[1] == 0xFF;
    if (utf16le || utf16be) {
        const size_t offset = 2;
        const size_t pairCount = (data.size() - offset) / 2;
        if ((data.size() - offset) % 2 != 0) view.truncated = true;
        std::vector<wchar_t> wide;
        wide.reserve(pairCount);
        for (size_t i = 0; i < pairCount; ++i) {
            const size_t at = offset + i * 2;
            const uint16_t unit = utf16le
                ? static_cast<uint16_t>(data[at] | (static_cast<uint16_t>(data[at + 1]) << 8))
                : static_cast<uint16_t>((static_cast<uint16_t>(data[at]) << 8) | data[at + 1]);
            wide.push_back(static_cast<wchar_t>(unit));
        }
        view.text = wideToUtf8(wide.data(), static_cast<int>(wide.size()));
        if (view.text.empty() && !wide.empty()) view.error = "Cannot convert UTF-16 text to UTF-8.";
    } else {
        const bool utf8Bom = data.size() >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF;
        const size_t offset = utf8Bom ? 3 : 0;
        const uint8_t* textData = data.data() + offset;
        const size_t textSize = data.size() - offset;
        if (std::memchr(textData, 0, textSize) != nullptr) {
            view.error = "The selected file is not a text script.";
            return view;
        }
        if (validUtf8(textData, textSize)) {
            view.text.assign(reinterpret_cast<const char*>(textData), textSize);
        } else {
            view.text = acpToUtf8(textData, textSize);
            if (view.text.empty() && textSize != 0) view.error = "Cannot convert the selected text.";
        }
    }
    sanitizeText(view.text);
    return view;
}

} // namespace vs
