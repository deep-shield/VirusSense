#include "parsers/pe_parser.hpp"
#include "cli_api.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <limits>
#include <set>
#include <unordered_set>

#include "core/buffer.hpp"
#include "core/entropy.hpp"
#include "core/hashing.hpp"
#include "core/safe_math.hpp"
#include "intel/api_db.hpp"

namespace vs {

namespace {

std::string hex32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "0x%08X", v);
    return buf;
}

const char* machineName(uint16_t m) {
    switch (m) {
        case 0x014c: return "i386";
        case 0x8664: return "x86-64";
        case 0x01c0: return "ARM";
        case 0x01c4: return "ARM Thumb-2";
        case 0xaa64: return "ARM64";
        case 0x0200: return "IA64";
        case 0x0166: return "MIPS16";
        case 0x01f0: return "PowerPC";
        case 0x5032: return "RISC-V 32";
        case 0x5064: return "RISC-V 64";
        case 0x0ebc: return "EFI byte code";
        default: return "unknown";
    }
}

const char* subsystemName(uint16_t s) {
    switch (s) {
        case 1: return "Native";
        case 2: return "Windows GUI";
        case 3: return "Windows Console";
        case 7: return "POSIX";
        case 9: return "Windows CE";
        case 10: return "EFI application";
        case 11: return "EFI boot driver";
        case 12: return "EFI runtime driver";
        case 14: return "Xbox";
        case 16: return "Windows boot application";
        default: return "unknown";
    }
}

bool isPackerSection(const std::string& name, bool& upx) {
    static const char* k[] = {
        "upx0", "upx1", "upx2", ".upx", ".themida", ".vmp0", ".vmp1", ".vmp2",
        ".enigma1", ".enigma2", ".petite", ".aspack", ".adata", ".boom", ".ccg",
        ".charmve", ".mackt", ".neolit", ".nsp0", ".nsp1", ".nsp2", ".perplex",
        ".rlpack", ".sforce3", ".shrink", ".spack", ".svkp", ".taz", ".tsuarch",
        ".tsustub", ".winlice", "mpress1", "mpress2", ".maskpe", "pec2to",
        ".pebundle", ".packed", ".rlp", ".ndata"
    };
    const std::string low = toLowerAscii(name);
    for (const char* p : k) {
        if (low == p) {
            upx = low.find("upx") != std::string::npos;
            return true;
        }
    }
    return false;
}

size_t rvaToOff(uint32_t rva, const std::vector<PeSection>& secs, uint32_t sizeOfHeaders,
                size_t fileSize) {
    constexpr size_t kBad = static_cast<size_t>(-1);
    if (rva < sizeOfHeaders) return rva < fileSize ? rva : kBad;
    for (const auto& s : secs) {
        const uint32_t span = std::max(s.vsize, s.rawsize);
        if (span == 0) continue;
        if (rva >= s.vaddr && rva - s.vaddr < span) {
            const uint32_t delta = rva - s.vaddr;
            // All callers need file-backed bytes. A RVA in the virtual-only
            // tail must not be silently mapped into the next file region.
            if (delta >= s.rawsize) return kBad;
            const uint64_t off = static_cast<uint64_t>(s.rawptr) + delta;
            return off < fileSize ? static_cast<size_t>(off) : kBad;
        }
    }
    return kBad;
}

} // namespace

void analyzePe(const uint8_t* data, size_t size, const Options& opts, AnalysisResult& r) {
    (void)opts;
    if (analysisCancellationRequested()) return;
    PeInfo pe;
    ByteReader rd(data, size);
    bool complete = true;
    const auto markIncomplete = [&](const char* message) {
        complete = false;
        if (pe.error.empty()) pe.error = message;
    };

    auto u16at = [&](size_t off, uint16_t& v) -> bool {
        const uint8_t* p = rd.at(off, 2);
        if (!p) return false;
        v = static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
        return true;
    };
    auto u32at = [&](size_t off, uint32_t& v) -> bool {
        const uint8_t* p = rd.at(off, 4);
        if (!p) return false;
        v = static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        return true;
    };
    auto u64at = [&](size_t off, uint64_t& v) -> bool {
        const uint8_t* p = rd.at(off, 8);
        if (!p) return false;
        const uint32_t lo = static_cast<uint32_t>(p[0]) |
            (static_cast<uint32_t>(p[1]) << 8) |
            (static_cast<uint32_t>(p[2]) << 16) |
            (static_cast<uint32_t>(p[3]) << 24);
        const uint32_t hi = static_cast<uint32_t>(p[4]) |
            (static_cast<uint32_t>(p[5]) << 8) |
            (static_cast<uint32_t>(p[6]) << 16) |
            (static_cast<uint32_t>(p[7]) << 24);
        v = static_cast<uint64_t>(lo) | (static_cast<uint64_t>(hi) << 32);
        return true;
    };

    uint16_t mz = 0;
    if (!u16at(0, mz) || mz != 0x5A4D) {
        pe.error = "missing MZ signature";
        r.pe = std::move(pe);
        return;
    }
    uint32_t lfanew = 0;
    if (!u32at(0x3C, lfanew) || lfanew < 0x40 ||
        static_cast<uint64_t>(lfanew) + 24 > static_cast<uint64_t>(size)) {
        pe.error = "invalid e_lfanew (DOS stub only or corrupt)";
        r.pe = std::move(pe);
        addEvidence(r, "pe", "anomaly", "Broken PE header", pe.error, 3, Severity::Low,
                    {"anomaly:header"});
        return;
    }
    uint32_t sig = 0;
    if (!u32at(lfanew, sig) || sig != 0x00004550) {
        pe.error = "missing PE signature";
        r.pe = std::move(pe);
        return;
    }

    const size_t coff = static_cast<size_t>(lfanew) + 4;
    uint16_t numSections = 0, sizeOpt = 0;
    if (!u16at(coff, pe.machine) || !u16at(coff + 2, numSections) ||
        !u32at(coff + 4, pe.timestamp) || !u16at(coff + 16, sizeOpt) ||
        !u16at(coff + 18, pe.characteristics)) {
        pe.error = "truncated COFF header";
        r.pe = std::move(pe);
        return;
    }
    pe.machineName = machineName(pe.machine);
    pe.timestampUtc = timestampToUtc(pe.timestamp);

    const size_t opt = coff + 20;
    uint16_t magic = 0;
    if (!u16at(opt, magic) || (magic != 0x10b && magic != 0x20b)) {
        pe.error = "unknown optional header magic";
        r.pe = std::move(pe);
        return;
    }
    pe.pe32plus = magic == 0x20b;
    const size_t dirOffsetInOpt = pe.pe32plus ? 112 : 96;
    const size_t dirOff = opt + dirOffsetInOpt;
    const size_t numDirsOff = opt + (pe.pe32plus ? 108 : 92);
    if (sizeOpt < dirOffsetInOpt || !rangeInBuffer(opt, sizeOpt, size)) {
        pe.error = "truncated optional header";
        r.pe = std::move(pe);
        return;
    }

    bool optionalOk = u32at(opt + 16, pe.entryPointRva);
    if (pe.pe32plus) {
        optionalOk = u64at(opt + 24, pe.imageBase) && optionalOk;
    } else {
        uint32_t ib = 0;
        const bool ok = u32at(opt + 28, ib);
        optionalOk = ok && optionalOk;
        if (ok) pe.imageBase = ib;
    }
    optionalOk = u32at(opt + 56, pe.sizeOfImage) && optionalOk;
    optionalOk = u32at(opt + 60, pe.sizeOfHeaders) && optionalOk;
    optionalOk = u16at(opt + 68, pe.subsystem) && optionalOk;
    optionalOk = u16at(opt + 70, pe.dllCharacteristics) && optionalOk;
    if (!optionalOk) {
        pe.error = "truncated optional header fields";
        r.pe = std::move(pe);
        return;
    }
    pe.subsystemName = subsystemName(pe.subsystem);
    pe.aslr = (pe.dllCharacteristics & 0x0040) != 0;
    pe.dep = (pe.dllCharacteristics & 0x0100) != 0;
    pe.cfg = (pe.dllCharacteristics & 0x4000) != 0;

    uint32_t numDirs = 0;
    if (!u32at(numDirsOff, numDirs)) {
        pe.error = "missing data-directory count";
        r.pe = std::move(pe);
        return;
    }
    const size_t availableDirs = (sizeOpt - dirOffsetInOpt) / 8;
    if (numDirs > availableDirs) markIncomplete("data-directory count exceeds optional header");
    numDirs = static_cast<uint32_t>(std::min<size_t>(numDirs, std::min<size_t>(16, availableDirs)));
    uint32_t dirRva[16] = {0}, dirSize[16] = {0};
    for (uint32_t i = 0; i < numDirs; ++i) {
        if (!u32at(dirOff + i * 8, dirRva[i]) ||
            !u32at(dirOff + i * 8 + 4, dirSize[i])) {
            pe.error = "truncated data directory";
            r.pe = std::move(pe);
            return;
        }
    }

    // --- sections ---
    const size_t secOff = opt + sizeOpt;
    if (numSections > 96) {
        addEvidence(r, "pe", "anomaly", "Absurd section count",
                    std::to_string(numSections) + " sections (max 96 per spec)", 4,
                    Severity::Medium, {"anomaly:sections"});
        numSections = 96;
    }
    uint64_t maxRawEnd = pe.sizeOfHeaders;
    std::set<std::string> secNames;
    for (uint16_t i = 0; i < numSections; ++i) {
        if (analysisCancellationRequested()) return;
        const size_t o = secOff + i * 40;
        const uint8_t* p = rd.at(o, 40);
        if (!p) {
            markIncomplete("truncated section table");
            addEvidence(r, "pe", "anomaly", "Truncated section table",
                        "section table extends past EOF", 4, Severity::Medium, {"anomaly:header"});
            break;
        }
        PeSection s;
        for (int k = 0; k < 8 && p[k]; ++k) {
            const char c = static_cast<char>(p[k]);
            s.name.push_back((c >= 0x20 && c <= 0x7E) ? c : '.');
        }
        u32at(o + 8, s.vsize);
        u32at(o + 12, s.vaddr);
        u32at(o + 16, s.rawsize);
        u32at(o + 20, s.rawptr);
        u32at(o + 36, s.chars);
        s.exec = (s.chars & 0x20000000) != 0;
        s.write = (s.chars & 0x80000000) != 0;
        s.read = (s.chars & 0x40000000) != 0;
        if (s.exec) s.flags.push_back("X");
        if (s.write) s.flags.push_back("W");
        if (s.read) s.flags.push_back("R");
        if (s.chars & 0x00000020) s.flags.push_back("CODE");
        if (s.chars & 0x10000000) s.flags.push_back("SHARED");

        if (s.rawsize > 0) {
            const uint64_t rawEnd = static_cast<uint64_t>(s.rawptr) + s.rawsize;
            if (s.rawptr >= size || rawEnd > static_cast<uint64_t>(size))
                markIncomplete("section raw data outside file");
            if (s.rawptr < size) {
                const size_t n = std::min<size_t>(s.rawsize, size - s.rawptr);
                s.entropy = shannonEntropy(data + s.rawptr, n);
                maxRawEnd = std::max<uint64_t>(maxRawEnd, static_cast<uint64_t>(s.rawptr) + n);
            }
        }
        if (!secNames.insert(s.name).second && !s.name.empty()) {
            addEvidence(r, "pe", "anomaly", "Duplicate section name", s.name, 2, Severity::Low,
                        {"anomaly:sections"});
        }
        if (s.exec && s.write) {
            s.flags.push_back("RWX");
            addEvidence(r, "pe", "anomaly", "Writable + executable section",
                        s.name + " (self-modifying / unpacking code)", 5, Severity::Medium,
                        {"anomaly:rwx"});
        }
        if (s.entropy > 7.0 && s.rawsize >= 1024) {
            s.flags.push_back("HIGH-ENTROPY");
            addEvidence(r, "pe", "pack", "High-entropy section",
                        s.name + " entropy=" + std::to_string(s.entropy).substr(0, 5) +
                            " (packed/encrypted content)",
                        6, Severity::Medium, {"pack:high_entropy"});
        }
        bool upx = false;
        if (isPackerSection(s.name, upx)) {
            s.flags.push_back("PACKER-NAME");
            addEvidence(r, "pe", "pack", "Known packer section name", s.name, 6, Severity::Medium,
                        {upx ? "pack:upx" : "pack:section"});
        }
        if (s.rawsize == 0 && s.vsize > 0 && (s.exec || (s.chars & 0x40))) {
            addEvidence(r, "pe", "anomaly", "Virtual-only section",
                        s.name + " raw=0 virtual=" + std::to_string(s.vsize), 2, Severity::Low,
                        {"anomaly:virtual"});
        }
        if (s.vsize > 0 && s.rawsize > 0 && static_cast<uint64_t>(s.vsize) > static_cast<uint64_t>(s.rawsize) * 10 && s.entropy > 6.5) {
            addEvidence(r, "pe", "pack", "Large virtual/raw size ratio",
                        s.name + " (possible unpacking stub)", 3, Severity::Low,
                        {"pack:ratio"});
        }
        pe.sections.push_back(std::move(s));
    }

    // --- entry point sanity ---
    const PeSection* epSec = nullptr;
    for (const auto& s : pe.sections) {
        const uint32_t span = std::max(s.vsize, s.rawsize);
        if (pe.entryPointRva >= s.vaddr && pe.entryPointRva - s.vaddr < span) {
            epSec = &s;
            break;
        }
    }
    if (!epSec && pe.entryPointRva >= pe.sizeOfHeaders) {
        addEvidence(r, "pe", "anomaly", "Entry point outside sections",
                    "EP RVA " + hex32(pe.entryPointRva), 5, Severity::Medium, {"anomaly:ep"});
    } else if (epSec) {
        if (epSec->write)
            addEvidence(r, "pe", "anomaly", "Entry point in writable section", epSec->name, 5,
                        Severity::Medium, {"anomaly:ep"});
        else if (!epSec->exec)
            addEvidence(r, "pe", "anomaly", "Entry point in non-executable section", epSec->name,
                        4, Severity::Medium, {"anomaly:ep"});
    }

    // --- imports ---
    size_t totalFuncs = 0;
    bool hasLoadLib = false, hasGetProc = false;
    std::unordered_set<std::string> apiSeen;
    std::string impString;
    if (dirRva[1] != 0) {
        size_t off = rvaToOff(dirRva[1], pe.sections, pe.sizeOfHeaders, size);
        constexpr size_t kBad = static_cast<size_t>(-1);
        if (off == kBad) markIncomplete("import directory outside file");
        for (int d = 0; d < 512 && off != kBad && complete; ++d) {
            if (analysisCancellationRequested()) return;
            uint32_t oft = 0, nameRva = 0, ft = 0, tds = 0, fwd = 0;
            if (!u32at(off, oft) || !u32at(off + 4, tds) || !u32at(off + 8, fwd) ||
                !u32at(off + 12, nameRva) || !u32at(off + 16, ft)) {
                markIncomplete("truncated import descriptor");
                break;
            }
            if (oft == 0 && nameRva == 0 && ft == 0) break;
            const size_t nameOff = rvaToOff(nameRva, pe.sections, pe.sizeOfHeaders, size);
            std::string dll = nameOff == kBad ? "" : rd.cstrAt(nameOff, 256);
            if (dll.empty()) {
                markIncomplete("invalid import DLL name");
                break;
            }
            PeImport imp;
            imp.dll = dll;

            std::string dllLow = toLowerAscii(dll);
            for (const char* suf : {".dll", ".ocx", ".sys"}) {
                const std::string s = suf;
                if (endsWith(dllLow, s)) {
                    dllLow = dllLow.substr(0, dllLow.size() - s.size());
                    break;
                }
            }

            const uint32_t thunkRva = oft != 0 ? oft : ft;
            size_t toff = rvaToOff(thunkRva, pe.sections, pe.sizeOfHeaders, size);
            const int thunkSize = pe.pe32plus ? 8 : 4;
            const uint64_t ordFlag = pe.pe32plus ? (1ull << 63) : (1ull << 31);
            for (int f = 0; f < 8192 && toff != kBad && totalFuncs < 65536 && complete; ++f) {
                if (analysisCancellationRequested()) return;
                uint64_t thunk = 0;
                bool ok = pe.pe32plus ? u64at(toff, thunk) : [&] {
                    uint32_t t32 = 0;
                    if (!u32at(toff, t32)) return false;
                    thunk = t32;
                    return true;
                }();
                if (!ok) {
                    markIncomplete("truncated import thunk");
                    break;
                }
                if (thunk == 0) break;
                std::string func;
                if (thunk & ordFlag) {
                    func = "ord" + std::to_string(thunk & 0xFFFF);
                } else {
                    const uint64_t fnValue = thunk & ~ordFlag;
                    if (fnValue > std::numeric_limits<uint32_t>::max()) {
                        markIncomplete("import function RVA exceeds 32 bits");
                        break;
                    }
                    const uint32_t fnRva = static_cast<uint32_t>(fnValue);
                    const size_t fnOff = rvaToOff(fnRva, pe.sections, pe.sizeOfHeaders, size);
                    if (fnOff == kBad) {
                        markIncomplete("import function RVA outside file");
                        break;
                    }
                    func = rd.cstrAt(fnOff + 2, 256);
                    if (func.empty()) {
                        markIncomplete("invalid import function name");
                        break;
                    }
                }
                imp.funcs.push_back(func);
                ++totalFuncs;
                if (!impString.empty()) impString += ',';
                impString += dllLow + "." + toLowerAscii(func);

                const std::string funcLow = toLowerAscii(func);
                if (funcLow == "loadlibrarya" || funcLow == "loadlibraryw" ||
                    funcLow == "loadlibrary" || funcLow == "loadlibraryexa" ||
                    funcLow == "loadlibraryexw") hasLoadLib = true;
                if (funcLow == "getprocaddress") hasGetProc = true;

                if (const ApiInfo* ai = lookupApi(func)) {
                    if (apiSeen.insert(toLowerAscii(ai->name)).second) {
                        addEvidence(r, "pe.imports", "api", std::string(ai->name),
                                    dll + "!" + func + " - " + ai->why, ai->weight,
                                    ai->weight >= 7 ? Severity::High
                                                    : (ai->weight >= 4 ? Severity::Medium
                                                                       : Severity::Low),
                                    {ai->tag});
                    }
                }
                toff += static_cast<size_t>(thunkSize);
            }
            pe.imports.push_back(std::move(imp));
            off += 20;
        }
    }
    if (!impString.empty()) pe.imphash = md5Hex(impString);

    if (totalFuncs == 0 && dirRva[14] == 0) {
        addEvidence(r, "pe", "anomaly", "No import table",
                    "no imports and not .NET - API resolution hidden or packed", 5,
                    Severity::Medium, {"anomaly:no_imports"});
    } else if (totalFuncs <= 4 && hasLoadLib && hasGetProc) {
        addEvidence(r, "pe", "pack", "Dynamic API resolution only",
                    "tiny import table (LoadLibrary/GetProcAddress) - typical packer stub", 6,
                    Severity::Medium, {"pack:dynamic_api"});
    }

    // --- exports ---
    if (dirRva[0] != 0 && dirSize[0] >= 40) {
        const size_t eo = rvaToOff(dirRva[0], pe.sections, pe.sizeOfHeaders, size);
        constexpr size_t kBad = static_cast<size_t>(-1);
        if (eo != kBad) {
            uint32_t nameRva = 0, numNames = 0, addrNames = 0, addrFuncs = 0, numFuncs = 0;
            u32at(eo + 12, nameRva);
            u32at(eo + 20, numFuncs);
            u32at(eo + 24, numNames);
            u32at(eo + 28, addrFuncs);
            u32at(eo + 32, addrNames);
            const size_t no = rvaToOff(nameRva, pe.sections, pe.sizeOfHeaders, size);
            if (no != kBad) pe.exportName = rd.cstrAt(no, 256);
            const size_t namesOff = rvaToOff(addrNames, pe.sections, pe.sizeOfHeaders, size);
            const size_t funcsOff = rvaToOff(addrFuncs, pe.sections, pe.sizeOfHeaders, size);
            const uint32_t n = std::min<uint32_t>(numNames, 4096);
            for (uint32_t i = 0; i < n && namesOff != kBad; ++i) {
                if (analysisCancellationRequested()) return;
                uint32_t nr = 0;
                if (!u32at(namesOff + i * 4, nr)) break;
                const size_t so = rvaToOff(nr, pe.sections, pe.sizeOfHeaders, size);
                if (so == kBad) break;
                pe.exports.push_back(rd.cstrAt(so, 256));
            }
            // forwarders: function RVA inside export directory => forwarder string
            uint32_t fwdCount = 0;
            const uint32_t nf = std::min<uint32_t>(numFuncs, 4096);
            for (uint32_t i = 0; i < nf && funcsOff != kBad; ++i) {
                if (analysisCancellationRequested()) return;
                uint32_t fr = 0;
                if (!u32at(funcsOff + i * 4, fr)) break;
                if (fr >= dirRva[0] && static_cast<uint64_t>(fr) < static_cast<uint64_t>(dirRva[0]) + dirSize[0]) {
                    const size_t fo = rvaToOff(fr, pe.sections, pe.sizeOfHeaders, size);
                    if (fo != kBad && fwdCount < 32) {
                        pe.notes.push_back("forwarder: " + rd.cstrAt(fo, 256));
                        ++fwdCount;
                    }
                }
            }
        }
    }

    // --- TLS callbacks ---
    if (dirRva[9] != 0) {
        constexpr size_t kBad = static_cast<size_t>(-1);
        const size_t to = rvaToOff(dirRva[9], pe.sections, pe.sizeOfHeaders, size);
        if (to != kBad) {
            uint64_t cbVa = 0;
            const bool ok = pe.pe32plus ? u64at(to + 24, cbVa) : [&] {
                uint32_t v32 = 0;
                if (!u32at(to + 12, v32)) return false;
                cbVa = v32;
                return true;
            }();
            if (ok && cbVa >= pe.imageBase &&
                cbVa - pe.imageBase <= std::numeric_limits<uint32_t>::max()) {
                const uint32_t cbRva = static_cast<uint32_t>(cbVa - pe.imageBase);
                size_t co = rvaToOff(cbRva, pe.sections, pe.sizeOfHeaders, size);
                while (co != kBad && pe.tlsCallbacks < 64) {
                    uint64_t ptr = 0;
                    const bool got = pe.pe32plus ? u64at(co, ptr) : [&] {
                        uint32_t v32 = 0;
                        if (!u32at(co, v32)) return false;
                        ptr = v32;
                        return true;
                    }();
                    if (!got || ptr == 0) break;
                    ++pe.tlsCallbacks;
                    co += pe.pe32plus ? 8 : 4;
                }
            }
        }
        if (pe.tlsCallbacks > 0) {
            addEvidence(r, "pe", "anomaly", "TLS callbacks present",
                        std::to_string(pe.tlsCallbacks) +
                            " callback(s) execute before the entry point (anti-debug trick)",
                        4, Severity::Medium, {"anti:debug"});
        }
    }

    // --- debug directory / PDB ---
    if (dirRva[6] != 0 && dirSize[6] >= 28) {
        constexpr size_t kBad = static_cast<size_t>(-1);
        const size_t dbgOff = rvaToOff(dirRva[6], pe.sections, pe.sizeOfHeaders, size);
        for (uint32_t i = 0; i < dirSize[6] / 28 && i < 32 && dbgOff != kBad; ++i) {
            const size_t e = dbgOff + i * 28;
            uint32_t type = 0, ptrRaw = 0, sz = 0;
            if (!u32at(e + 12, type) || !u32at(e + 16, sz) || !u32at(e + 24, ptrRaw)) break;
            if (type == 2) {
                const size_t raw = static_cast<size_t>(ptrRaw);
                if (rangeInBuffer(raw, 24, size) && std::memcmp(data + raw, "RSDS", 4) == 0) {
                    pe.pdbPath = rd.cstrAt(raw + 24, 260);
                    if (!pe.pdbPath.empty()) {
                        addEvidence(r, "pe.debug", "meta", "PDB path leaked", pe.pdbPath, 1,
                                    Severity::Info, {"meta:pdb"});
                        if (r.iocs.size() < 400)
                            r.iocs.push_back({"pdb", pe.pdbPath, "pe.debug"});
                    }
                }
            }
        }
    }

    // --- .NET CLR ---
    if (dirRva[14] != 0) {
        constexpr size_t kBad = static_cast<size_t>(-1);
        const size_t co = rvaToOff(dirRva[14], pe.sections, pe.sizeOfHeaders, size);
        if (co != kBad) {
            pe.dotNet = true;
            uint32_t metaRva = 0;
            if (u32at(co + 8, metaRva)) {
                const size_t mo = rvaToOff(metaRva, pe.sections, pe.sizeOfHeaders, size);
                if (mo != kBad) {
                    uint32_t msig = 0, vlen = 0;
                    if (u32at(mo, msig) && msig == 0x424A5342 && u32at(mo + 12, vlen) &&
                        vlen <= 256) {
                        pe.clrVersion = rd.cstrAt(mo + 16, vlen);
                    }
                }
            }
            addEvidence(r, "pe", "meta", ".NET managed assembly",
                        "CLR metadata present" +
                            (pe.clrVersion.empty() ? "" : " (" + pe.clrVersion + ")") +
                            "; IL code is not disassembled by this build",
                        2, Severity::Info, {"meta:dotnet"});
            r.limitations.push_back(".NET IL bodies are not disassembled (metadata only).");
        }
    }

    // --- Rich header ---
    for (size_t i = 0x40; i + 4 < lfanew && i < 0x400; ++i) {
        if (std::memcmp(data + i, "Rich", 4) == 0) {
            pe.richHeader = true;
            break;
        }
    }
    if (pe.richHeader) pe.notes.push_back("Rich header present (MSVC linker toolchain)");

    // --- overlay ---
    if (size > maxRawEnd + 16) {
        pe.overlaySize = size - maxRawEnd;
        pe.overlayEntropy = shannonEntropy(data + maxRawEnd, static_cast<size_t>(pe.overlaySize));
        if (pe.overlayEntropy > 7.0 && pe.overlaySize >= 1024) {
            addEvidence(r, "pe", "pack", "High-entropy overlay",
                        formatBytes(pe.overlaySize) + " appended data, entropy=" +
                            std::to_string(pe.overlayEntropy).substr(0, 5) +
                            " (encrypted payload/config)",
                        4, Severity::Medium, {"pack:overlay"});
        } else if (pe.overlaySize >= 512) {
            addEvidence(r, "pe", "anomaly", "Appended overlay data",
                        formatBytes(pe.overlaySize) + " beyond last section", 2, Severity::Low,
                        {"anomaly:overlay"});
        }
        // embedded PE inside overlay (dropper)
        int found = 0;
        const size_t scanEnd = static_cast<size_t>(std::min<uint64_t>(size, maxRawEnd + 4 * 1024 * 1024));
        for (size_t i = static_cast<size_t>(maxRawEnd); i + 0x40 < scanEnd && found < 4; ++i) {
            if ((i & 0xFFF) == 0 && analysisCancellationRequested()) return;
            if (data[i] == 'M' && data[i + 1] == 'Z') {
                uint32_t lf = 0;
                if (u32at(i + 0x3C, lf) && lf >= 0x40 && lf < 0x1000) {
                    uint32_t ps = 0;
                    if (u32at(i + lf, ps) && ps == 0x4550) {
                        ++found;
                        i += 0x40;
                    }
                }
            }
        }
        if (found > 0) {
            addEvidence(r, "pe", "anomaly", "Embedded PE in overlay",
                        std::to_string(found) + " embedded executable(s) - dropper layout", 5,
                        Severity::Medium, {"drop:embedded_pe"});
        }
    }

    // --- timestamp / mitigations / layout sanity ---
    const uint32_t now = static_cast<uint32_t>(std::time(nullptr));
    if (pe.timestamp == 0) {
        addEvidence(r, "pe", "anomaly", "Zeroed compile timestamp", "often stripped by packers",
                    2, Severity::Low, {"anomaly:time"});
    } else if (static_cast<uint64_t>(pe.timestamp) > static_cast<uint64_t>(now) + 86400) {
        addEvidence(r, "pe", "anomaly", "Future compile timestamp", pe.timestampUtc, 3,
                    Severity::Low, {"anomaly:time"});
    } else if (pe.timestamp < 946684800u) {
        addEvidence(r, "pe", "anomaly", "Ancient/forged compile timestamp", pe.timestampUtc, 2,
                    Severity::Low, {"anomaly:time"});
    }
    if ((pe.characteristics & 0x2000) == 0 && !pe.aslr && !pe.dep) {
        addEvidence(r, "pe", "anomaly", "No ASLR/DEP mitigations",
                    "old toolchain or hand-crafted binary", 2, Severity::Low,
                    {"anomaly:no_mitigations"});
    }
    if (!pe.sections.empty()) {
        const auto& last = pe.sections.back();
        if (pe.sizeOfImage > 0 && static_cast<uint64_t>(last.vaddr) + std::max(last.vsize, last.rawsize) > pe.sizeOfImage) {
            addEvidence(r, "pe", "anomaly", "SizeOfImage smaller than last section",
                        "layout inconsistency", 3, Severity::Low, {"anomaly:layout"});
        }
    }

    pe.valid = complete;
    if (!complete && pe.error.empty()) pe.error = "incomplete PE structure";
    r.pe = std::move(pe);
}

} // namespace vs
