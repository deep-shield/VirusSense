#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace vs {

struct PeCodeSectionInfo {
    std::string name;
    uint32_t virtualAddress = 0;
    uint32_t rawSize = 0;
    uint32_t rawPointer = 0;
    uint32_t characteristics = 0;
};

struct HintDetail {
    std::string text;
    std::string explanation;
    uint64_t address = 0; // Function RVA when no single instruction is available
    int confidence = 0;   // Heuristic confidence, not a verdict
};

struct StringXref {
    uint64_t instructionRva = 0;
    uint64_t targetRva = 0;
    std::string value;
    size_t functionIndex = std::numeric_limits<size_t>::max();
    uint64_t functionRva = 0;
};

struct FunctionMapEntry {
    uint64_t address = 0; // RVA, not an absolute virtual address
    uint64_t endAddress = 0; // Exclusive RVA; approximate next entry or section end
    size_t sectionIndex = std::numeric_limits<size_t>::max();
    std::string section;
    std::vector<uint64_t> calls;
    std::vector<uint64_t> jumps;
    std::vector<std::string> apiCalls;
    std::vector<std::string> hints;
    std::vector<HintDetail> hintDetails;
    size_t instructionCount = 0;
};

struct FunctionMap {
    std::vector<FunctionMapEntry> entries;
    std::vector<std::string> notes;
};

struct CfgEdge {
    uint64_t from = 0;
    uint64_t to = 0;
    bool conditional = false;
    bool fallthrough = false;
};

struct BasicBlock {
    uint64_t address = 0;
    uint64_t endAddress = 0;
    size_t instructionCount = 0;
    std::string firstInstruction;
};

struct FunctionCfg {
    std::vector<BasicBlock> blocks;
    std::vector<CfgEdge> edges;
    std::vector<std::string> notes;
};

// Owns the bytes of one analyzed PE file. Loading and disassembly are static only.
class PeCodeDocument {
public:
    bool load(const std::wstring& path, const std::atomic<bool>* cancellation = nullptr);

    const std::string& error() const { return error_; }
    const std::string& machine() const { return machine_; }
    const std::vector<PeCodeSectionInfo>& sections() const { return sections_; }
    bool sectionsTruncated() const { return sectionsTruncated_; }
    size_t defaultSectionIndex() const;
    uint64_t imageBase() const { return imageBase_; }
    uint32_t entryPointRva() const { return entryPointRva_; }
    const std::string& sha256() const { return sha256_; }

    // Disassembles one file-backed executable section. The sample is never executed.
    std::string disassemble(size_t sectionIndex, std::string& error) const;

    // Builds an approximate static call map. It is not a full CFG or a decompiler.
    FunctionMap buildFunctionMap() const;

    // Restricts a section listing to one approximate function range.
    std::string disassembleFunction(const FunctionMap& map, size_t functionIndex,
                                    std::string& error) const;

    // Finds printable ASCII/UTF-16LE strings referenced by code in one function range.
    // The cap is applied after range filtering; truncated reports when entries were omitted.
    std::vector<StringXref> findStringXrefs(size_t sectionIndex, uint64_t functionBegin,
                                            uint64_t functionEnd, bool& truncated) const;

    // Finds string references across all approximate function ranges in one pass per section.
    std::vector<StringXref> findStringXrefsAll(
        const FunctionMap& map, bool& truncated,
        const std::atomic<bool>* cancellation = nullptr) const;

    // Builds an approximate basic-block CFG for one function range.
    FunctionCfg buildCfg(const FunctionMap& map, size_t functionIndex) const;

private:
    bool isKnownRva(uint64_t rva) const;
    bool absoluteToRva(uint64_t value, uint64_t& rva) const;
    std::vector<StringXref> findStringXrefsImpl(
        size_t sectionIndex, const FunctionMap* map, uint64_t functionBegin,
        uint64_t functionEnd, bool acrossFunctions, size_t cap, size_t instructionLimit,
        size_t& instructionsUsed, bool& truncated,
        const std::atomic<bool>* cancellation) const;

    std::vector<uint8_t> data_;
    std::vector<PeCodeSectionInfo> sections_;
    std::vector<PeCodeSectionInfo> allSections_;
    std::map<uint64_t, std::string> importAddresses_;
    std::string error_;
    std::string machine_;
    uint64_t imageBase_ = 0;
    uint32_t entryPointRva_ = 0;
    uint32_t sizeOfHeaders_ = 0;
    std::string sha256_;
    std::vector<std::string> notes_;
    bool sectionsTruncated_ = false;
};

// Compatibility wrapper: disassembles the default executable section (.text when present).
std::string disassemblePeFile(const std::wstring& path, std::string& error);

} // namespace vs
