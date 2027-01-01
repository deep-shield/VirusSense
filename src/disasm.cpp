#include "disasm.hpp"

#include <windows.h>
#include <capstone/capstone.h>

#include "core/hashing.hpp"
#include <capstone/x86.h>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iomanip>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <new>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace vs {
namespace {

constexpr size_t kMaxInputSize = 500ull * 1024u * 1024u;
constexpr size_t kMaxCodeSize = 4u * 1024u * 1024u;
constexpr size_t kMaxInstructions = 200000;
constexpr size_t kMaxOutputSize = 4u * 1024u * 1024u;
constexpr size_t kMaxCodeSections = 256;
constexpr size_t kMaxAllSections = 512;
constexpr size_t kMaxStringXrefs = 256;
constexpr size_t kMaxAllStringXrefs = 1024;
constexpr size_t kMaxMapInstructions = 200000;
constexpr size_t kMaxMapFunctions = 4096;
constexpr size_t kMaxMapValues = 256;
constexpr size_t kMaxCfgBlocks = 4096;
constexpr size_t kMaxCfgEdges = 16384;

bool rangeValid(const std::vector<uint8_t>& data, size_t offset, size_t size) {
    return offset <= data.size() && size <= data.size() - offset;
}

uint16_t read16(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint16_t>(data[offset]) |
           static_cast<uint16_t>(static_cast<uint16_t>(data[offset + 1]) << 8);
}

uint32_t read32(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint32_t>(data[offset]) |
           (static_cast<uint32_t>(data[offset + 1]) << 8) |
           (static_cast<uint32_t>(data[offset + 2]) << 16) |
           (static_cast<uint32_t>(data[offset + 3]) << 24);
}

bool readBinaryFile(const std::wstring& path, std::vector<uint8_t>& data,
                    std::string& error, const std::atomic<bool>* cancellation) {
    data.clear();
    if (cancellation && cancellation->load()) {
        error = "Operation cancelled.";
        return false;
    }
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
    try {
        data.resize(static_cast<size_t>(size.QuadPart));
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
        if (cancellation && cancellation->load()) {
            CloseHandle(file);
            error = "Operation cancelled.";
            data.clear();
            return false;
        }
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

struct SectionInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawPointer = 0;
    uint32_t characteristics = 0;
};

std::string hexValue(uint64_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << value;
    return out.str();
}

bool executableFileBacked(const SectionInfo& section, size_t fileSize) {
    return (section.characteristics & 0x20000000u) != 0 && section.rawSize > 0 &&
           section.rawPointer < fileSize;
}

uint64_t read64(const std::vector<uint8_t>& data, size_t offset) {
    return static_cast<uint64_t>(read32(data, offset)) |
           (static_cast<uint64_t>(read32(data, offset + 4)) << 32);
}

constexpr size_t kBadOffset = std::numeric_limits<size_t>::max();

size_t rvaToOffset(uint32_t rva, const std::vector<SectionInfo>& sections,
                   uint32_t sizeOfHeaders, size_t fileSize) {
    if (rva < sizeOfHeaders && rva < fileSize) return rva;
    for (const auto& section : sections) {
        if (rva < section.virtualAddress) continue;
        const uint64_t delta = static_cast<uint64_t>(rva) - section.virtualAddress;
        if (delta >= section.rawSize) continue;
        const uint64_t offset = static_cast<uint64_t>(section.rawPointer) + delta;
        if (offset < fileSize) return static_cast<size_t>(offset);
    }
    return kBadOffset;
}

std::string readPeString(const std::vector<uint8_t>& data, size_t offset, size_t maxLength) {
    if (offset >= data.size()) return {};
    std::string result;
    for (size_t i = 0; i < maxLength && offset + i < data.size(); ++i) {
        const char c = static_cast<char>(data[offset + i]);
        if (c == '\0') break;
        result.push_back(c >= 0x20 && c <= 0x7E ? c : '.');
    }
    return result;
}

void addNote(std::vector<std::string>& notes, const std::string& note) {
    if (notes.size() < 16) notes.push_back(note);
}

bool hasInstructionGroup(const cs_insn& insn, uint32_t group) {
    if (!insn.detail) return false;
    for (uint8_t i = 0; i < insn.detail->groups_count; ++i) {
        if (insn.detail->groups[i] == group) return true;
    }
    return false;
}

bool isJumpInstruction(const cs_insn& insn) {
    return hasInstructionGroup(insn, CS_GRP_JUMP) || insn.id == X86_INS_LJMP ||
           insn.mnemonic[0] == 'j' || std::strcmp(insn.mnemonic, "loop") == 0 ||
           std::strcmp(insn.mnemonic, "loope") == 0 || std::strcmp(insn.mnemonic, "loopne") == 0;
}

bool isCallInstruction(const cs_insn& insn) {
    return hasInstructionGroup(insn, CS_GRP_CALL) || std::strcmp(insn.mnemonic, "call") == 0 ||
           std::strcmp(insn.mnemonic, "lcall") == 0;
}

bool isReturnInstruction(const cs_insn& insn) {
    return hasInstructionGroup(insn, CS_GRP_RET) || hasInstructionGroup(insn, CS_GRP_IRET) ||
           std::strcmp(insn.mnemonic, "ret") == 0 || std::strcmp(insn.mnemonic, "retn") == 0 ||
           std::strcmp(insn.mnemonic, "retf") == 0 || std::strcmp(insn.mnemonic, "iret") == 0 ||
           std::strcmp(insn.mnemonic, "iretd") == 0 || std::strcmp(insn.mnemonic, "iretq") == 0;
}

bool isUnconditionalJump(const cs_insn& insn) {
    return std::strcmp(insn.mnemonic, "jmp") == 0 || std::strcmp(insn.mnemonic, "ljmp") == 0;
}

void parseImports(const std::vector<uint8_t>& data, const std::vector<SectionInfo>& sections,
                  size_t optionalOffset, size_t optionalSize, bool is64,
                  std::map<uint64_t, std::string>& imports,
                  std::vector<std::string>& notes) {
    const size_t dirCountOffset = is64 ? 108 : 92;
    const size_t directoriesOffset = is64 ? 112 : 96;
    if (optionalSize < directoriesOffset + 12 || dirCountOffset + 4 > optionalSize) {
        addNote(notes, "Import directory is unavailable because the optional header is truncated.");
        return;
    }
    const uint32_t directoryCount = read32(data, optionalOffset + dirCountOffset);
    if (directoryCount <= 1) return;
    const uint32_t importRva = read32(data, optionalOffset + directoriesOffset + 8);
    if (importRva == 0) return;
    const uint32_t sizeOfHeaders = optionalSize >= 64
        ? read32(data, optionalOffset + 60) : 0;
    size_t descriptorOffset = rvaToOffset(importRva, sections, sizeOfHeaders, data.size());
    if (descriptorOffset == kBadOffset) {
        addNote(notes, "Import directory is outside the file; IAT names may be incomplete.");
        return;
    }

    const size_t thunkSize = is64 ? 8 : 4;
    const uint64_t ordinalFlag = is64 ? (1ull << 63) : (1ull << 31);
    size_t totalFunctions = 0;
    for (size_t descriptor = 0; descriptor < 512; ++descriptor) {
        if (!rangeValid(data, descriptorOffset, 20)) {
            addNote(notes, "Import descriptor table is truncated.");
            break;
        }
        const uint32_t originalThunk = read32(data, descriptorOffset);
        const uint32_t nameRva = read32(data, descriptorOffset + 12);
        const uint32_t firstThunk = read32(data, descriptorOffset + 16);
        if (originalThunk == 0 && nameRva == 0 && firstThunk == 0) break;
        const size_t nameOffset = rvaToOffset(nameRva, sections, sizeOfHeaders, data.size());
        const std::string dll = nameOffset == kBadOffset
            ? std::string() : readPeString(data, nameOffset, 256);
        if (dll.empty()) {
            addNote(notes, "Import DLL name is invalid; IAT names may be incomplete.");
            break;
        }
        const uint32_t thunkRva = originalThunk != 0 ? originalThunk : firstThunk;
        size_t thunkOffset = rvaToOffset(thunkRva, sections, sizeOfHeaders, data.size());
        if (thunkOffset == kBadOffset) {
            addNote(notes, "Import thunk table is outside the file.");
            break;
        }
        for (size_t function = 0; function < 8192 && totalFunctions < 65536; ++function) {
            const uint64_t offset64 = static_cast<uint64_t>(thunkOffset) +
                                      static_cast<uint64_t>(function) * thunkSize;
            if (offset64 > data.size()) {
                addNote(notes, "Import thunk table is truncated.");
                break;
            }
            const size_t offset = static_cast<size_t>(offset64);
            uint64_t thunk = 0;
            if (is64) {
                if (!rangeValid(data, offset, 8)) {
                    addNote(notes, "Import thunk table is truncated.");
                    break;
                }
                thunk = read64(data, offset);
            } else {
                if (!rangeValid(data, offset, 4)) {
                    addNote(notes, "Import thunk table is truncated.");
                    break;
                }
                thunk = read32(data, offset);
            }
            if (thunk == 0) break;

            std::string functionName;
            if ((thunk & ordinalFlag) != 0) {
                functionName = "ord" + std::to_string(thunk & 0xFFFFu);
            } else {
                const uint64_t functionValue = thunk & ~ordinalFlag;
                if (functionValue > std::numeric_limits<uint32_t>::max()) {
                    addNote(notes, "Import function RVA is invalid.");
                    break;
                }
                const size_t functionOffset = rvaToOffset(
                    static_cast<uint32_t>(functionValue), sections, sizeOfHeaders, data.size());
                if (functionOffset == kBadOffset || functionOffset + 2 >= data.size()) {
                    addNote(notes, "Import function name is outside the file.");
                    break;
                }
                functionName = readPeString(data, functionOffset + 2, 256);
                if (functionName.empty()) {
                    addNote(notes, "Import function name is invalid.");
                    break;
                }
            }
            if (firstThunk != 0) {
                const uint64_t iatRva = static_cast<uint64_t>(firstThunk) +
                                        static_cast<uint64_t>(function) * thunkSize;
                imports[iatRva] = dll + "!" + functionName;
            }
            ++totalFunctions;
        }
        descriptorOffset += 20;
    }
    if (totalFunctions >= 65536) addNote(notes, "Import parsing reached its function limit.");
}

std::string lowerAscii(std::string value) {
    for (char& c : value) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return value;
}

std::string apiBaseName(const std::string& api) {
    const size_t separator = api.find('!');
    return lowerAscii(separator == std::string::npos ? api : api.substr(separator + 1));
}

bool hasApi(const std::vector<std::string>& sequence, const char* expected) {
    const std::string wanted = lowerAscii(expected);
    for (const auto& api : sequence) {
        if (apiBaseName(api) == wanted) return true;
    }
    return false;
}

bool hasOrderedApi(const std::vector<std::string>& sequence,
                   std::initializer_list<const char*> expected) {
    size_t index = 0;
    for (const auto& api : sequence) {
        if (index >= expected.size()) break;
        if (apiBaseName(api) == lowerAscii(*std::next(expected.begin(), index))) ++index;
    }
    return index == expected.size();
}

void appendUnique(std::vector<uint64_t>& values, uint64_t value) {
    if (values.size() >= kMaxMapValues) return;
    if (std::find(values.begin(), values.end(), value) == values.end()) values.push_back(value);
}

void appendUnique(std::vector<std::string>& values, const std::string& value) {
    if (values.size() >= kMaxMapValues) return;
    if (std::find(values.begin(), values.end(), value) == values.end()) values.push_back(value);
}

void addHint(FunctionMapEntry& entry, const char* text, const char* explanation,
             int confidence) {
    entry.hints.push_back(text);
    if (entry.hintDetails.size() < kMaxMapValues)
        entry.hintDetails.push_back({text, explanation, entry.address, confidence});
}

} // namespace

bool PeCodeDocument::load(const std::wstring& path, const std::atomic<bool>* cancellation) {
    data_.clear();
    sections_.clear();
    allSections_.clear();
    error_.clear();
    machine_.clear();
    importAddresses_.clear();
    imageBase_ = 0;
    entryPointRva_ = 0;
    sizeOfHeaders_ = 0;
    sha256_.clear();
    notes_.clear();
    sectionsTruncated_ = false;

    if (!readBinaryFile(path, data_, error_, cancellation)) return false;
    if (cancellation) {
        Sha256 sha;
        size_t offset = 0;
        while (offset < data_.size()) {
            if (cancellation->load()) {
                error_ = "Operation cancelled.";
                data_.clear();
                return false;
            }
            const size_t amount = std::min<size_t>(data_.size() - offset, 1024u * 1024u);
            sha.update(data_.data() + offset, amount);
            offset += amount;
        }
        sha256_ = sha.finalHex();
        if (cancellation->load()) {
            error_ = "Operation cancelled.";
            data_.clear();
            sha256_.clear();
            return false;
        }
    } else {
        sha256_ = sha256Hex(data_.data(), data_.size());
    }
    if (data_.size() < 0x40 || read16(data_, 0) != 0x5A4D) {
        error_ = "The selected file is not a DOS/PE executable.";
        return false;
    }
    const uint32_t peOffset = read32(data_, 0x3C);
    if (!rangeValid(data_, peOffset, 24) || read32(data_, peOffset) != 0x00004550) {
        error_ = "PE header not found.";
        return false;
    }
    const uint16_t machine = read16(data_, peOffset + 4);
    const uint16_t sectionCount = read16(data_, peOffset + 6);
    const uint16_t optionalSize = read16(data_, peOffset + 20);
    const size_t optionalOffset = static_cast<size_t>(peOffset) + 24;
    if (!rangeValid(data_, optionalOffset, optionalSize) || optionalSize < 2) {
        error_ = "Invalid optional header.";
        return false;
    }
    const uint16_t magic = read16(data_, optionalOffset);
    const bool is64 = magic == 0x20B;
    if (magic != 0x10B && !is64) {
        error_ = "Unsupported PE optional-header format.";
        return false;
    }
    if (machine != 0x14C && machine != 0x8664) {
        error_ = "Only x86 and x64 PE files are supported by this viewer.";
        return false;
    }
    if ((is64 && machine != 0x8664) || (!is64 && machine != 0x14C)) {
        error_ = "PE optional-header and machine types do not match.";
        return false;
    }
    if (optionalSize >= 20) entryPointRva_ = read32(data_, optionalOffset + 16);
    if (optionalSize >= 64) sizeOfHeaders_ = read32(data_, optionalOffset + 60);
    if (optionalSize >= 32) {
        imageBase_ = is64 ? read64(data_, optionalOffset + 24)
                          : static_cast<uint64_t>(read32(data_, optionalOffset + 28));
    }

    const size_t sectionTable = optionalOffset + optionalSize;
    if (!rangeValid(data_, sectionTable, static_cast<size_t>(sectionCount) * 40)) {
        error_ = "Invalid section table.";
        return false;
    }
    std::vector<SectionInfo> allSections;
    allSections.reserve(sectionCount);
    for (uint16_t i = 0; i < sectionCount; ++i) {
        const size_t offset = sectionTable + static_cast<size_t>(i) * 40;
        SectionInfo section;
        section.name.assign(reinterpret_cast<const char*>(data_.data() + offset), 8);
        const size_t firstZero = section.name.find('\0');
        if (firstZero != std::string::npos) section.name.resize(firstZero);
        section.virtualAddress = read32(data_, offset + 12);
        section.rawSize = read32(data_, offset + 16);
        section.rawPointer = read32(data_, offset + 20);
        section.characteristics = read32(data_, offset + 36);
        allSections.push_back(section);
        if (section.rawSize > 0 && section.rawPointer < data_.size() &&
            allSections_.size() < kMaxAllSections) {
            PeCodeSectionInfo info;
            info.name = section.name;
            info.virtualAddress = section.virtualAddress;
            info.rawSize = section.rawSize;
            info.rawPointer = section.rawPointer;
            info.characteristics = section.characteristics;
            allSections_.push_back(std::move(info));
        }
        if (!executableFileBacked(section, data_.size())) continue;
        if (sections_.size() >= kMaxCodeSections) {
            sectionsTruncated_ = true;
            continue;
        }
        PeCodeSectionInfo info;
        info.name = section.name;
        info.virtualAddress = section.virtualAddress;
        info.rawSize = section.rawSize;
        info.rawPointer = section.rawPointer;
        info.characteristics = section.characteristics;
        sections_.push_back(std::move(info));
    }
    if (sections_.empty()) {
        error_ = "No executable section with file-backed data was found.";
        return false;
    }
    machine_ = is64 ? "x64" : "x86";
    parseImports(data_, allSections, optionalOffset, optionalSize, is64,
                 importAddresses_, notes_);
    return true;
}

size_t PeCodeDocument::defaultSectionIndex() const {
    for (size_t i = 0; i < sections_.size(); ++i) {
        if (sections_[i].name == ".text") return i;
    }
    return 0;
}

bool PeCodeDocument::isKnownRva(uint64_t rva) const {
    if (rva < sizeOfHeaders_ && rva < data_.size()) return true;
    if (importAddresses_.find(rva) != importAddresses_.end()) return true;
    for (const auto& section : allSections_) {
        if (rva < section.virtualAddress) continue;
        const uint64_t delta = rva - section.virtualAddress;
        if (delta >= section.rawSize || section.rawPointer >= data_.size()) continue;
        const uint64_t available = static_cast<uint64_t>(data_.size()) - section.rawPointer;
        if (delta < available) return true;
    }
    return false;
}

bool PeCodeDocument::absoluteToRva(uint64_t value, uint64_t& rva) const {
    if (imageBase_ == 0) {
        if (!isKnownRva(value)) return false;
        rva = value;
        return true;
    }
    if (value < imageBase_ || value - imageBase_ > 0xFFFFFFFFull) return false;
    const uint64_t candidate = value - imageBase_;
    if (!isKnownRva(candidate)) return false;
    rva = candidate;
    return true;
}

std::string PeCodeDocument::disassemble(size_t sectionIndex, std::string& error) const {
    error.clear();
    if (sectionIndex >= sections_.size()) {
        error = "Invalid code section index.";
        return {};
    }
    const PeCodeSectionInfo& section = sections_[sectionIndex];
    const size_t available = data_.size() - section.rawPointer;
    const size_t codeSize = std::min<size_t>(section.rawSize, available);
    const bool codeTruncated = section.rawSize > available || codeSize > kMaxCodeSize;
    const size_t actualCodeSize = std::min(codeSize, kMaxCodeSize);

    csh handle = 0;
    const cs_mode mode = machine_ == "x64" ? CS_MODE_64 : CS_MODE_32;
    const cs_err openError = cs_open(CS_ARCH_X86, mode, &handle);
    if (openError != CS_ERR_OK) {
        error = std::string("Capstone initialization failed: ") + cs_strerror(openError);
        return {};
    }
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(handle, data_.data() + section.rawPointer,
                                   actualCodeSize, section.virtualAddress,
                                   kMaxInstructions, &instructions);
    std::ostringstream out;
    out << "Section: " << section.name << " | Index: " << sectionIndex
        << " | Address: " << hexValue(section.virtualAddress)
        << " | Bytes: " << actualCodeSize << "\n";
    out << "Machine: " << machine_ << " | Static disassembly only\n";
    if (sectionsTruncated_) out << "Note: executable section list is capped at 256 entries.\n";
    out << "\n";

    size_t outputSize = 0;
    bool outputTruncated = false;
    for (size_t i = 0; i < count; ++i) {
        const cs_insn& insn = instructions[i];
        std::ostringstream line;
        line << hexValue(insn.address) << ": ";
        for (size_t b = 0; b < insn.size && b < 8; ++b) {
            line << std::hex << std::setw(2) << std::setfill('0')
                 << static_cast<unsigned>(insn.bytes[b]) << ' ';
        }
        line << std::dec << " | " << insn.mnemonic;
        if (insn.op_str[0] != '\0') line << ' ' << insn.op_str;
        line << "\n";
        const std::string lineText = line.str();
        if (outputSize + lineText.size() > kMaxOutputSize) {
            out << "... output truncated ...\n";
            outputTruncated = true;
            break;
        }
        out << lineText;
        outputSize += lineText.size();
    }
    if (count == 0) out << "No instructions could be decoded from this section.\n";
    if (codeTruncated || count == kMaxInstructions || outputTruncated)
        out << "\n... listing truncated: code, instruction, or output limit reached ...\n";
    if (instructions) cs_free(instructions, count);
    cs_close(&handle);
    return out.str();
}

std::string PeCodeDocument::disassembleFunction(const FunctionMap& map, size_t functionIndex,
                                                 std::string& error) const {
    error.clear();
    if (functionIndex >= map.entries.size()) {
        error = "Invalid function index.";
        return {};
    }
    const FunctionMapEntry& entry = map.entries[functionIndex];
    if (entry.endAddress <= entry.address) {
        error = "The selected function has an invalid approximate range.";
        return {};
    }
    const size_t sectionIndex = entry.sectionIndex;
    if (sectionIndex >= sections_.size()) {
        error = "The selected function section is unavailable.";
        return {};
    }

    const std::string listing = disassemble(sectionIndex, error);
    if (!error.empty()) return {};
    std::ostringstream output;
    output << "Function RVA: " << hexValue(entry.address) << " .. " << hexValue(entry.endAddress)
           << " (exclusive)\n";
    output << "Section: " << entry.section << " | Machine: " << machine_
           << " | Static function view\n\n";

    std::istringstream input(listing);
    std::string line;
    size_t included = 0;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.size() < 4 || line[0] != '0' || line[1] != 'x') continue;
        const size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        try {
            const uint64_t address = std::stoull(line.substr(2, colon - 2), nullptr, 16);
            if (address >= entry.address && address < entry.endAddress) {
                output << line << '\n';
                ++included;
            }
        } catch (...) {
            continue;
        }
    }
    if (included == 0) {
        error = "No instructions were found in the selected approximate function range.";
        return {};
    }
    if (listing.find("truncated") != std::string::npos)
        output << "\n... source listing was truncated ...\n";
    return output.str();
}

std::vector<StringXref> PeCodeDocument::findStringXrefsImpl(
    size_t sectionIndex, const FunctionMap* map, uint64_t functionBegin,
    uint64_t functionEnd, bool acrossFunctions, size_t cap, size_t instructionLimit,
    size_t& instructionsUsed, bool& truncated,
    const std::atomic<bool>* cancellation) const {
    truncated = false;
    instructionsUsed = 0;
    std::vector<StringXref> result;
    if (cancellation && cancellation->load()) return result;
    if (sectionIndex >= sections_.size() || cap == 0 || instructionLimit == 0 ||
        (!acrossFunctions && functionEnd <= functionBegin) ||
        (acrossFunctions && (!map || map->entries.empty()))) return result;
    const PeCodeSectionInfo& section = sections_[sectionIndex];
    std::map<uint64_t, size_t> functionStarts;
    if (acrossFunctions) {
        for (size_t i = 0; i < map->entries.size(); ++i) {
            const auto& entry = map->entries[i];
            if (entry.sectionIndex == sectionIndex) functionStarts.emplace(entry.address, i);
        }
    }
    const size_t available = data_.size() - section.rawPointer;
    const size_t codeSize = std::min<size_t>(section.rawSize, available);
    const size_t actualCodeSize = std::min(codeSize, kMaxCodeSize);
    if (section.rawSize > available || codeSize > actualCodeSize) truncated = true;

    auto readString = [&](uint64_t rva) -> std::string {
        size_t offset = kBadOffset;
        if (rva < sizeOfHeaders_ && rva < data_.size()) {
            offset = static_cast<size_t>(rva);
        } else {
            for (const auto& candidate : allSections_) {
                if (rva < candidate.virtualAddress) continue;
                const uint64_t delta = rva - candidate.virtualAddress;
                if (delta >= candidate.rawSize || candidate.rawPointer >= data_.size()) continue;
                const uint64_t offset64 = static_cast<uint64_t>(candidate.rawPointer) + delta;
                if (offset64 < data_.size()) {
                    offset = static_cast<size_t>(offset64);
                    break;
                }
            }
        }
        if (offset == kBadOffset) return {};

        std::string ascii;
        for (size_t i = 0; i < 256 && offset + i < data_.size(); ++i) {
            const uint8_t c = data_[offset + i];
            if (c == 0) break;
            if (c < 0x20 || c > 0x7E) {
                ascii.clear();
                break;
            }
            ascii.push_back(static_cast<char>(c));
        }
        if (ascii.size() >= 4) return ascii;

        std::string wide;
        bool valid = true;
        for (size_t i = 0; i + 1 < 512 && offset + i + 1 < data_.size(); i += 2) {
            const uint8_t low = data_[offset + i];
            const uint8_t high = data_[offset + i + 1];
            if (low == 0 && high == 0) break;
            if (high != 0 || low < 0x20 || low > 0x7E) {
                valid = false;
                break;
            }
            wide.push_back(static_cast<char>(low));
        }
        if (valid && wide.size() >= 4) return wide;
        return {};
    };

    if (cancellation && cancellation->load()) return result;
    csh handle = 0;
    const cs_mode mode = machine_ == "x64" ? CS_MODE_64 : CS_MODE_32;
    if (cs_open(CS_ARCH_X86, mode, &handle) != CS_ERR_OK) return result;
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(handle, data_.data() + section.rawPointer, actualCodeSize,
                                   section.virtualAddress, instructionLimit, &instructions);
    instructionsUsed = count;
    if (cancellation && cancellation->load()) {
        if (instructions) cs_free(instructions, count);
        cs_close(&handle);
        return {};
    }
    if (count == instructionLimit) truncated = true;
    bool stop = false;
    for (size_t i = 0; i < count && !stop; ++i) {
        if (cancellation && cancellation->load()) break;
        const cs_insn& insn = instructions[i];
        size_t functionIndex = std::numeric_limits<size_t>::max();
        uint64_t functionRva = functionBegin;
        if (acrossFunctions) {
            auto functionIt = functionStarts.upper_bound(insn.address);
            if (functionIt == functionStarts.begin()) continue;
            --functionIt;
            const auto& candidate = map->entries[functionIt->second];
            if (candidate.sectionIndex != sectionIndex || insn.address < candidate.address ||
                insn.address >= candidate.endAddress) continue;
            functionIndex = functionIt->second;
            functionRva = candidate.address;
        } else if (insn.address < functionBegin || insn.address >= functionEnd) {
            continue;
        }
        if (!insn.detail) continue;
        const bool isBranch = isCallInstruction(insn) || isJumpInstruction(insn);
        for (uint8_t operandIndex = 0; operandIndex < insn.detail->x86.op_count; ++operandIndex) {
            const cs_x86_op& operand = insn.detail->x86.operands[operandIndex];
            uint64_t target = 0;
            bool hasTarget = false;
            if (operand.type == X86_OP_MEM) {
                if (operand.mem.base == X86_REG_RIP) {
                    // Disassembly uses RVA as the Capstone address, so a
                    // RIP-relative target is already in RVA space.
                    const int64_t relative = static_cast<int64_t>(insn.address) +
                                             static_cast<int64_t>(insn.size) + operand.mem.disp;
                    if (relative >= 0) {
                        target = static_cast<uint64_t>(relative);
                        hasTarget = true;
                    }
                } else if (operand.mem.base == X86_REG_INVALID &&
                           operand.mem.index == X86_REG_INVALID && operand.mem.disp >= 0) {
                    hasTarget = absoluteToRva(static_cast<uint64_t>(operand.mem.disp), target);
                }
            } else if (operand.type == X86_OP_IMM && operand.imm >= 0 && !isBranch) {
                // Absolute/immediate string pointers are heuristic candidates;
                // branch immediates are deliberately excluded.
                const uint64_t immediate = static_cast<uint64_t>(operand.imm);
                hasTarget = absoluteToRva(immediate, target);
                if (!hasTarget && isKnownRva(immediate)) {
                    // Some hand-written samples store an RVA in an immediate.
                    // This fallback is intentionally limited to string search.
                    target = immediate;
                    hasTarget = true;
                }
            }
            if (!hasTarget) continue;
            const std::string value = readString(target);
            if (value.empty()) continue;
            const bool duplicate = std::any_of(result.begin(), result.end(), [&](const StringXref& xref) {
                return xref.instructionRva == insn.address && xref.targetRva == target &&
                       xref.functionIndex == functionIndex;
            });
            if (duplicate) continue;
            if (result.size() >= cap) {
                truncated = true;
                stop = true;
                break;
            }
            StringXref xref;
            xref.instructionRva = insn.address;
            xref.targetRva = target;
            xref.value = value;
            xref.functionIndex = functionIndex;
            xref.functionRva = functionRva;
            result.push_back(std::move(xref));
        }
    }
    if (cancellation && cancellation->load()) result.clear();
    if (instructions) cs_free(instructions, count);
    cs_close(&handle);
    return result;
}

std::vector<StringXref> PeCodeDocument::findStringXrefs(
    size_t sectionIndex, uint64_t functionBegin, uint64_t functionEnd, bool& truncated) const {
    size_t instructionsUsed = 0;
    return findStringXrefsImpl(sectionIndex, nullptr, functionBegin, functionEnd, false,
                               kMaxStringXrefs, kMaxInstructions, instructionsUsed, truncated,
                               nullptr);
}

std::vector<StringXref> PeCodeDocument::findStringXrefsAll(
    const FunctionMap& map, bool& truncated,
    const std::atomic<bool>* cancellation) const {
    truncated = false;
    std::vector<StringXref> result;
    if (cancellation && cancellation->load()) return result;
    size_t remainingInstructions = kMaxMapInstructions;
    for (size_t sectionIndex = 0; sectionIndex < sections_.size(); ++sectionIndex) {
        if (cancellation && cancellation->load()) {
            result.clear();
            break;
        }
        if (result.size() >= kMaxAllStringXrefs || remainingInstructions == 0) {
            truncated = true;
            break;
        }
        size_t instructionsUsed = 0;
        bool sectionTruncated = false;
        std::vector<StringXref> sectionResult = findStringXrefsImpl(
            sectionIndex, &map, 0, 0, true, kMaxAllStringXrefs - result.size(),
            remainingInstructions, instructionsUsed, sectionTruncated, cancellation);
        if (cancellation && cancellation->load()) {
            result.clear();
            break;
        }
        remainingInstructions -= std::min(remainingInstructions, instructionsUsed);
        result.insert(result.end(), std::make_move_iterator(sectionResult.begin()),
                      std::make_move_iterator(sectionResult.end()));
        if (sectionTruncated) {
            truncated = true;
            break;
        }
    }
    if (cancellation && cancellation->load()) result.clear();
    return result;
}

FunctionCfg PeCodeDocument::buildCfg(const FunctionMap& map, size_t functionIndex) const {
    FunctionCfg cfg;
    cfg.notes.push_back(
        "Approximate CFG from linear Capstone disassembly; indirect branches and overlapping functions may be incomplete.");
    if (functionIndex >= map.entries.size()) {
        cfg.notes.push_back("Invalid function index.");
        return cfg;
    }
    const auto& entry = map.entries[functionIndex];
    if (entry.endAddress <= entry.address || entry.sectionIndex >= sections_.size() ||
        entry.address < sections_[entry.sectionIndex].virtualAddress) {
        cfg.notes.push_back("The selected function has an invalid approximate range.");
        return cfg;
    }
    const auto& section = sections_[entry.sectionIndex];
    const uint64_t delta = entry.address - section.virtualAddress;
    if (delta >= section.rawSize || section.rawPointer >= data_.size()) {
        cfg.notes.push_back("The selected function is outside file-backed section data.");
        return cfg;
    }
    const uint64_t offset64 = static_cast<uint64_t>(section.rawPointer) + delta;
    if (offset64 >= data_.size()) {
        cfg.notes.push_back("The selected function starts outside the file.");
        return cfg;
    }
    const size_t startOffset = static_cast<size_t>(offset64);
    const size_t available = data_.size() - startOffset;
    const size_t sectionRemaining = section.rawSize - static_cast<size_t>(delta);
    const size_t rangeBytes = static_cast<size_t>(std::min<uint64_t>(entry.endAddress - entry.address,
                                                                     sectionRemaining));
    const size_t actualCodeSize = std::min(std::min(rangeBytes, available),
                                           static_cast<size_t>(kMaxCodeSize));
    if (actualCodeSize == 0) {
        cfg.notes.push_back("No file-backed bytes are available for this function.");
        return cfg;
    }

    csh handle = 0;
    const cs_mode mode = machine_ == "x64" ? CS_MODE_64 : CS_MODE_32;
    const cs_err openError = cs_open(CS_ARCH_X86, mode, &handle);
    if (openError != CS_ERR_OK) {
        cfg.notes.push_back(std::string("Capstone initialization failed: ") + cs_strerror(openError));
        return cfg;
    }
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* instructions = nullptr;
    const size_t count = cs_disasm(handle, data_.data() + startOffset, actualCodeSize,
                                   entry.address, kMaxMapInstructions, &instructions);
    if (count == 0) {
        if (instructions) cs_free(instructions, count);
        cs_close(&handle);
        cfg.notes.push_back("No instructions could be decoded in the selected function range.");
        return cfg;
    }

    if (rangeBytes > actualCodeSize || count == kMaxMapInstructions)
        cfg.notes.push_back("CFG is partial: code or instruction limit reached.");

    struct InstrInfo {
        const cs_insn* insn = nullptr;
        bool jump = false;
        bool conditional = false;
        bool terminator = false;
        bool direct = false;
        bool hasTarget = false;
        uint64_t target = 0;
    };
    std::vector<InstrInfo> infos;
    infos.reserve(count);
    std::set<uint64_t> leaders;
    leaders.insert(entry.address);
    for (size_t i = 0; i < count; ++i) {
        InstrInfo info;
        info.insn = &instructions[i];
        const char* mnemonic = info.insn->mnemonic;
        info.jump = isJumpInstruction(*info.insn);
        info.conditional = info.jump && !isUnconditionalJump(*info.insn);
        info.terminator = info.jump || isReturnInstruction(*info.insn) ||
                          std::strcmp(mnemonic, "ud2") == 0;
        if (info.jump && info.insn->detail && info.insn->detail->x86.op_count > 0) {
            const cs_x86_op& operand = info.insn->detail->x86.operands[0];
            if (operand.type == X86_OP_IMM && operand.imm >= 0) {
                info.direct = true;
                info.hasTarget = true;
                info.target = static_cast<uint64_t>(operand.imm);
                if (info.target >= entry.address && info.target < entry.endAddress)
                    leaders.insert(info.target);
            }
        }
        if (info.terminator) {
            const uint64_t next = info.insn->address + info.insn->size;
            if (next > entry.address && next < entry.endAddress) leaders.insert(next);
        }
        infos.push_back(info);
    }

    struct BuildBlock {
        BasicBlock block;
        bool terminator = false;
        bool jump = false;
        bool conditional = false;
        bool direct = false;
        bool hasTarget = false;
        uint64_t target = 0;
        uint64_t nextAddress = 0;
    };
    std::vector<BuildBlock> blocks;
    bool open = false;
    bool stopped = false;
    size_t start = 0;
    auto finishBlock = [&](size_t first, size_t last, uint64_t end, uint64_t nextAddress) {
        if (first > last || end <= infos[first].insn->address || blocks.size() >= kMaxCfgBlocks) {
            stopped = true;
            return;
        }
        BuildBlock build;
        build.block.address = infos[first].insn->address;
        build.block.endAddress = end;
        build.block.instructionCount = last - first + 1;
        const cs_insn& firstInsn = *infos[first].insn;
        build.block.firstInstruction = firstInsn.mnemonic;
        if (firstInsn.op_str[0] != '\0') build.block.firstInstruction += " " + std::string(firstInsn.op_str);
        if (build.block.firstInstruction.size() > 160) {
            build.block.firstInstruction.resize(157);
            build.block.firstInstruction += "...";
        }
        const InstrInfo& lastInfo = infos[last];
        build.terminator = lastInfo.terminator;
        build.jump = lastInfo.jump;
        build.conditional = lastInfo.conditional;
        build.direct = lastInfo.direct;
        build.hasTarget = lastInfo.hasTarget;
        build.target = lastInfo.target;
        build.nextAddress = nextAddress;
        blocks.push_back(std::move(build));
    };

    for (size_t i = 0; i < count && !stopped; ++i) {
        if (!open) {
            start = i;
            open = true;
        }
        if (open && i != start && leaders.find(infos[i].insn->address) != leaders.end()) {
            finishBlock(start, i - 1, infos[i].insn->address, infos[i].insn->address);
            start = i;
        }
        if (open && infos[i].terminator) {
            uint64_t next = i + 1 < count ? infos[i + 1].insn->address
                                          : infos[i].insn->address + infos[i].insn->size;
            if (next > entry.endAddress) next = entry.endAddress;
            finishBlock(start, i, next, next);
            open = false;
        }
        if (blocks.size() >= kMaxCfgBlocks && i + 1 < count) {
            stopped = true;
            cfg.notes.push_back("Basic block limit reached; CFG is partial.");
        }
    }
    if (open && !stopped) {
        const uint64_t next = infos[count - 1].insn->address + infos[count - 1].insn->size;
        finishBlock(start, count - 1, std::min(next, entry.endAddress), std::min(next, entry.endAddress));
    }
    infos.clear();
    if (instructions) cs_free(instructions, count);
    cs_close(&handle);

    if (blocks.empty()) {
        cfg.notes.push_back("No basic blocks could be constructed.");
        return cfg;
    }
    std::map<uint64_t, size_t> blockByAddress;
    for (size_t i = 0; i < blocks.size(); ++i) blockByAddress[blocks[i].block.address] = i;
    bool missingTargetNote = false;
    bool edgeLimitNote = false;
    bool indirectNote = false;
    auto addEdge = [&](size_t from, uint64_t to, bool conditional, bool fallthrough) {
        const auto it = blockByAddress.find(to);
        if (it == blockByAddress.end()) {
            if (to < entry.endAddress && !missingTargetNote) {
                cfg.notes.push_back("Some branch targets do not coincide with a discovered basic block.");
                missingTargetNote = true;
            }
            return;
        }
        if (cfg.edges.size() >= kMaxCfgEdges) {
            if (!edgeLimitNote) {
                cfg.notes.push_back("CFG edge limit reached; some edges are omitted.");
                edgeLimitNote = true;
            }
            return;
        }
        cfg.edges.push_back({blocks[from].block.address, blocks[it->second].block.address,
                             conditional, fallthrough});
    };
    for (size_t i = 0; i < blocks.size(); ++i) {
        const auto& build = blocks[i];
        if (!build.terminator) {
            addEdge(i, build.nextAddress, false, true);
            continue;
        }
        if (!build.jump) continue;
        if (build.direct && build.hasTarget) {
            addEdge(i, build.target, build.conditional, false);
        } else if (!build.direct && !indirectNote) {
            cfg.notes.push_back("An indirect jump has no resolved CFG target.");
            indirectNote = true;
        }
        if (build.conditional) addEdge(i, build.nextAddress, true, true);
    }
    for (const auto& block : blocks) cfg.blocks.push_back(std::move(block.block));
    return cfg;
}

FunctionMap PeCodeDocument::buildFunctionMap() const {
    FunctionMap map;
    map.notes.push_back(
        "Approximate static map: direct calls and resolvable IAT imports only; not a full CFG or decompilation.");
    for (const auto& note : notes_) addNote(map.notes, note);

    auto sectionIndexForRva = [&](uint64_t address) -> size_t {
        for (size_t i = 0; i < sections_.size(); ++i) {
            const auto& section = sections_[i];
            if (address < section.virtualAddress) continue;
            const uint64_t delta = address - section.virtualAddress;
            if (delta < section.rawSize) return i;
        }
        return sections_.size();
    };

    std::map<uint64_t, FunctionMapEntry> entries;
    bool entryLimitReached = false;
    auto ensureEntry = [&](uint64_t address) {
        const size_t sectionIndex = sectionIndexForRva(address);
        if (sectionIndex >= sections_.size() || entries.find(address) != entries.end()) return;
        if (entries.size() >= kMaxMapFunctions) {
            entryLimitReached = true;
            return;
        }
        const auto& section = sections_[sectionIndex];
        FunctionMapEntry entry;
        entry.address = address;
        entry.endAddress = address + 1;
        entry.section = section.name;
        entry.sectionIndex = sectionIndex;
        entries.emplace(address, std::move(entry));
    };
    for (const auto& section : sections_) ensureEntry(section.virtualAddress);
    ensureEntry(entryPointRva_);

    struct DecodedSection {
        size_t sectionIndex;
        cs_insn* instructions;
        size_t count;
    };
    struct PatternFlags {
        unsigned xorRegister = 0;
        bool backwardJump = false;
    };

    csh handle = 0;
    const cs_mode mode = machine_ == "x64" ? CS_MODE_64 : CS_MODE_32;
    const cs_err openError = cs_open(CS_ARCH_X86, mode, &handle);
    if (openError != CS_ERR_OK) {
        addNote(map.notes, std::string("Capstone initialization failed: ") + cs_strerror(openError));
        return map;
    }
    cs_option(handle, CS_OPT_SYNTAX, CS_OPT_SYNTAX_INTEL);
    cs_option(handle, CS_OPT_DETAIL, CS_OPT_ON);

    std::vector<DecodedSection> decoded;
    size_t totalInstructions = 0;
    bool mapTruncated = false;
    for (size_t sectionIndex = 0; sectionIndex < sections_.size(); ++sectionIndex) {
        if (totalInstructions >= kMaxMapInstructions) {
            mapTruncated = true;
            break;
        }
        const auto& section = sections_[sectionIndex];
        const size_t available = data_.size() - section.rawPointer;
        const size_t codeSize = std::min<size_t>(section.rawSize, available);
        const size_t actualCodeSize = std::min(codeSize, kMaxCodeSize);
        const size_t remaining = kMaxMapInstructions - totalInstructions;
        cs_insn* instructions = nullptr;
        const size_t count = cs_disasm(handle, data_.data() + section.rawPointer,
                                       actualCodeSize, section.virtualAddress,
                                       remaining, &instructions);
        if (count == 0) {
            if (instructions) cs_free(instructions, count);
            continue;
        }
        decoded.push_back({sectionIndex, instructions, count});
        totalInstructions += count;
        for (size_t i = 0; i < count; ++i) {
            const cs_insn& insn = instructions[i];
            if (!insn.detail || !isCallInstruction(insn) || insn.detail->x86.op_count == 0) continue;
            const cs_x86_op& operand = insn.detail->x86.operands[0];
            if (operand.type == X86_OP_IMM && operand.imm >= 0)
                ensureEntry(static_cast<uint64_t>(operand.imm));
        }
    }
    if (totalInstructions >= kMaxMapInstructions) mapTruncated = true;

    std::map<uint64_t, PatternFlags> flags;
    std::map<uint64_t, std::vector<std::string>> sequences;
    bool unresolvedIndirect = false;
    for (const auto& decodedSection : decoded) {
        std::vector<uint64_t> sectionEntries;
        for (const auto& item : entries) {
            if (item.second.sectionIndex == decodedSection.sectionIndex)
                sectionEntries.push_back(item.first);
        }
        for (size_t i = 0; i < decodedSection.count; ++i) {
            const cs_insn& insn = decodedSection.instructions[i];
            auto entryIt = std::upper_bound(sectionEntries.begin(), sectionEntries.end(), insn.address);
            if (entryIt == sectionEntries.begin()) continue;
            --entryIt;
            auto currentIt = entries.find(*entryIt);
            if (currentIt == entries.end()) continue;
            FunctionMapEntry& current = currentIt->second;
            const uint64_t currentAddress = currentIt->first;
            ++current.instructionCount;
            auto& pattern = flags[currentAddress];
            auto& sequence = sequences[currentAddress];

            const bool isCall = isCallInstruction(insn);
            const bool isJump = isJumpInstruction(insn);
            if (!isCall && !isJump) {
                if (std::strcmp(insn.mnemonic, "xor") == 0 && insn.detail &&
                    insn.detail->x86.op_count > 0 &&
                    insn.detail->x86.operands[0].type == X86_OP_REG)
                    pattern.xorRegister = insn.detail->x86.operands[0].reg;
                continue;
            }

            uint64_t target = 0;
            bool hasTarget = false;
            if (insn.detail && insn.detail->x86.op_count > 0) {
                const cs_x86_op& operand = insn.detail->x86.operands[0];
                if (operand.type == X86_OP_IMM && operand.imm >= 0) {
                    // Direct branch immediates are RVA values because Capstone
                    // was started at the section RVA.
                    target = static_cast<uint64_t>(operand.imm);
                    hasTarget = true;
                } else if (operand.type == X86_OP_MEM) {
                    if (operand.mem.base == X86_REG_RIP) {
                        const int64_t address = static_cast<int64_t>(insn.address) +
                            static_cast<int64_t>(insn.size) + operand.mem.disp;
                        if (address >= 0) {
                            target = static_cast<uint64_t>(address);
                            hasTarget = true;
                        }
                    } else if (operand.mem.base == X86_REG_INVALID &&
                               operand.mem.index == X86_REG_INVALID && operand.mem.disp >= 0) {
                        hasTarget = absoluteToRva(static_cast<uint64_t>(operand.mem.disp), target);
                    }
                }
            }
            if (!hasTarget) {
                unresolvedIndirect = true;
                continue;
            }
            if (isCall) appendUnique(current.calls, target);
            if (isJump) {
                appendUnique(current.jumps, target);
                if (target < insn.address) pattern.backwardJump = true;
            }
            const auto importIt = importAddresses_.find(target);
            if (importIt != importAddresses_.end()) {
                appendUnique(current.apiCalls, importIt->second);
                if (sequence.size() < 128) sequence.push_back(importIt->second);
            }
        }
    }
    for (const auto& decodedSection : decoded) {
        if (decodedSection.instructions)
            cs_free(decodedSection.instructions, decodedSection.count);
    }
    cs_close(&handle);

    for (auto it = entries.begin(); it != entries.end(); ++it) {
        const auto next = std::next(it);
        if (next != entries.end() && next->second.sectionIndex == it->second.sectionIndex) {
            it->second.endAddress = next->first;
            continue;
        }
        const size_t sectionIndex = it->second.sectionIndex;
        if (sectionIndex < sections_.size()) {
            const auto& section = sections_[sectionIndex];
            it->second.endAddress = static_cast<uint64_t>(section.virtualAddress) + section.rawSize;
        }
    }

    for (auto& item : entries) {
        FunctionMapEntry& entry = item.second;
        const auto& sequence = sequences[item.first];
        const auto& pattern = flags[item.first];
        const bool antiDebug = hasApi(sequence, "IsDebuggerPresent") ||
                               hasApi(sequence, "CheckRemoteDebuggerPresent") ||
                               hasApi(sequence, "NtQueryInformationProcess");
        if (antiDebug) addHint(entry, "Possible anti-debugging API use; verify manually.",
            "Anti-debugging APIs were resolved in this function. Confirm the surrounding logic manually.", 65);
        if (hasOrderedApi(sequence, {"OpenProcess", "WriteProcessMemory", "CreateRemoteThread"}))
            addHint(entry, "Possible process-injection API sequence: OpenProcess -> WriteProcessMemory -> CreateRemoteThread.",
                "The ordered API sequence matches a common injection pattern. This is heuristic, not proof of injection.", 80);
        bool hasLoadLibrary = false;
        for (const auto& api : sequence) {
            const std::string name = apiBaseName(api);
            if (name.rfind("loadlibrary", 0) == 0) hasLoadLibrary = true;
        }
        if (hasLoadLibrary && hasApi(sequence, "GetProcAddress"))
            addHint(entry, "Possible dynamic API resolution through LoadLibrary/GetProcAddress.",
                "A LoadLibrary/GetProcAddress pair may resolve APIs at runtime; inspect the arguments and call site.", 60);
        if (pattern.xorRegister != 0 && pattern.backwardJump)
            addHint(entry, "Possible XOR decoding loop (heuristic; verify manually).",
                "An XOR operation and backward jump may form a decoding loop. Verify data flow before drawing conclusions.", 45);
        map.entries.push_back(std::move(entry));
    }

    static const char base64Alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const uint8_t* alphabetBegin = reinterpret_cast<const uint8_t*>(base64Alphabet);
    const size_t alphabetSize = sizeof(base64Alphabet) - 1;
    if (std::search(data_.begin(), data_.end(), alphabetBegin, alphabetBegin + alphabetSize) != data_.end())
        map.notes.push_back("Base64 alphabet found in file data; possible codec table, not proof of Base64 use.");
    if (entryLimitReached) map.notes.push_back("Function entry limit reached; some call targets are omitted.");
    if (mapTruncated) map.notes.push_back("Function map instruction limit reached; analysis is partial.");
    if (unresolvedIndirect) map.notes.push_back("Some indirect calls could not be resolved to an IAT entry.");
    if (sectionsTruncated_) map.notes.push_back("Executable section list is capped at 256 entries.");
    return map;
}

std::string disassemblePeFile(const std::wstring& path, std::string& error) {
    PeCodeDocument document;
    if (!document.load(path)) {
        error = document.error();
        return {};
    }
    std::string disassemblyError;
    std::string result = document.disassemble(document.defaultSectionIndex(), disassemblyError);
    error = disassemblyError;
    return result;
}

} // namespace vs
