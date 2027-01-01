#include "parsers/doc_parser.hpp"
#include "cli_api.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <map>
#include <new>
#include <regex>
#include <stdexcept>
#include <utility>

#include "core/buffer.hpp"
#include "core/file_type.hpp"
#include "intel/ioc_patterns.hpp"
#include "parsers/archive_parser.hpp"
#include "parsers/cfb.hpp"
#include "parsers/ovba.hpp"
#include "parsers/script_parser.hpp"

#ifdef VS_HAVE_ZLIB
#include <zlib.h>
#endif

namespace vs {

namespace {

struct VbaModule {
    std::string name;
    std::string streamName;
    uint32_t offset = 0;
};

uint32_t le32(const std::string& s, size_t off) {
    if (off > s.size() || s.size() - off < 4) return 0;
    return static_cast<uint32_t>(static_cast<uint8_t>(s[off])) |
           (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 1])) << 8) |
           (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 2])) << 16) |
           (static_cast<uint32_t>(static_cast<uint8_t>(s[off + 3])) << 24);
}

std::string xmlUnescape(const std::string& s) {
    static const std::pair<const char*, char> entities[] = {
        {"&lt;", '<'}, {"&gt;", '>'}, {"&quot;", '"'}, {"&apos;", '\''}, {"&amp;", '&'}
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size();) {
        bool replaced = false;
        if (s[i] == '&') {
            for (const auto& entity : entities) {
                const std::string name = entity.first;
                if (s.compare(i, name.size(), name) == 0) {
                    out.push_back(entity.second);
                    i += name.size();
                    replaced = true;
                    break;
                }
            }
        }
        if (!replaced) out.push_back(s[i++]);
    }
    return out;
}

// MS-OVBA 2.3.4.2 dir stream: record id/size walk.
bool parseVbaDir(const std::string& dir, std::vector<VbaModule>& mods) {
    ByteReader rd(reinterpret_cast<const uint8_t*>(dir.data()), dir.size());
    VbaModule cur;
    bool have = false;
    for (int i = 0; i < 4096; ++i) {
        uint16_t id = 0;
        uint32_t size = 0;
        if (!rd.u16(id) || !rd.u32(size)) break;
        if (id == 0x002B) break; // PROJECTTERMINATOR
        if (id == 0x0009) {      // PROJECTVERSION: size=4 quirk + Major(4) + Minor(2)
            if (size != 4) return false;
            uint32_t major = 0;
            uint16_t minor = 0;
            if (!rd.u32(major) || !rd.u16(minor)) return false;
            continue;
        }
        if (size > 1024 * 1024 || size > rd.remaining()) return false;
        const std::string data = rd.rawAt(rd.pos(), size);
        if (data.size() != size || !rd.skip(size)) return false;
        switch (id) {
            case 0x0019: // MODULENAME
                if (have && !cur.streamName.empty()) mods.push_back(cur);
                cur = VbaModule{};
                cur.name = data;
                have = true;
                break;
            case 0x001A: // MODULESTREAMNAME
                cur.streamName = data;
                break;
            case 0x0031: // MODULEOFFSET
                if (data.size() < 4) return false;
                cur.offset = le32(data, 0);
                break;
            default:
                break;
        }
        if (mods.size() >= 64) break;
    }
    if (have && !cur.streamName.empty() && mods.size() < 64) mods.push_back(cur);
    return !mods.empty();
}

const char* kAutoExecTokens[] = {
    "autoopen", "auto_open", "document_open", "workbook_open", "autoexec",
    "autoclose", "auto_close", "document_close", "document_beforeclose",
    "workbook_activate", "autoexit"
};

void analyzeVbaProject(const uint8_t* p, size_t n, DocInfo& doc, AnalysisResult& r) {
    if (analysisCancellationRequested()) return;
    CfbFile cfb;
    if (!cfb.parse(p, n)) {
        doc.notes.push_back("VBA container unreadable: " + cfb.error());
        addEvidence(r, "doc", "doc", "Malformed VBA container", cfb.error(), 3, Severity::Low,
                    {"doc:corrupt"});
        return;
    }
    for (const auto& e : cfb.entries()) {
        if (analysisCancellationRequested()) return;
        if (doc.streams.size() < 200) doc.streams.push_back(e.path);
        if (endsWith(e.name, "Ole10Native")) {
            addEvidence(r, "doc", "doc", "Embedded OLE package (Ole10Native)",
                        e.path + " - classic dropper vector", 4, Severity::Medium,
                        {"doc:embedded"});
        }
    }
    const bool vba = cfb.hasStorage("VBA") || cfb.find("_VBA_PROJECT") != nullptr;
    if (vba) {
        addEvidence(r, "doc", "doc", "VBA macro project present",
                    "VBA storage / _VBA_PROJECT stream found", 8, Severity::High, {"doc:macro"});
    }
    if (cfb.find("Equation Native")) {
        addEvidence(r, "doc", "doc", "Equation Native OLE stream",
                    "Equation Editor attack surface (CVE-2017-11882 family)", 6, Severity::High,
                    {"doc:equation"});
    }
    if (cfb.find("EncryptedPackage")) {
        addEvidence(r, "doc", "doc", "Encrypted OOXML package",
                    "password-protected document payload", 5, Severity::Medium,
                    {"doc:encrypted"});
    }

    const CfbEntry* dirE = cfb.find("VBA/dir");
    if (!dirE) dirE = cfb.find("dir");
    if (!vba || !dirE) return;

    std::vector<uint8_t> dirRaw;
    if (!cfb.readStream(*dirE, dirRaw, 4 * 1024 * 1024)) return;
    std::string dirText;
    if (!ovbaDecompress(dirRaw.data(), dirRaw.size(), 0, dirText, 4 * 1024 * 1024)) {
        doc.notes.push_back("VBA dir stream decompression failed");
        return;
    }
    std::vector<VbaModule> mods;
    if (!parseVbaDir(dirText, mods)) {
        doc.notes.push_back("VBA dir stream parsed but no modules found");
        return;
    }
    for (const auto& m : mods) {
        if (analysisCancellationRequested()) return;
        const CfbEntry* se = cfb.find("VBA/" + m.streamName);
        if (!se) se = cfb.find(m.streamName);
        if (!se) continue;
        std::vector<uint8_t> raw;
        if (!cfb.readStream(*se, raw, 4 * 1024 * 1024)) continue;
        constexpr size_t kMaxModuleSource = 2 * 1024 * 1024;
        if (m.offset > kMaxModuleSource) continue;
        std::string moduleText;
        if (!ovbaDecompress(raw.data(), raw.size(), 0, moduleText,
                            kMaxModuleSource + static_cast<size_t>(m.offset)) ||
            m.offset > moduleText.size())
            continue;
        const std::string src = moduleText.substr(static_cast<size_t>(m.offset));
        doc.macroModules.push_back(m.name);
        const std::string low = toLowerAscii(src);
        scanVbaSource(src, "doc.vba", r);
        scanTextForIocs(src, "doc.vba", r);
        for (const char* tok : kAutoExecTokens) {
            if (low.find(tok) != std::string::npos) {
                doc.autoExec.push_back(m.name + " (" + tok + ")");
                break;
            }
        }
        if (doc.macroSnippets.size() < 8)
            doc.macroSnippets.push_back(m.name + ": " + src.substr(0, 400));
    }
}

void analyzeOoxml(const uint8_t* data, size_t size, DocInfo& doc, AnalysisResult& r) {
    if (analysisCancellationRequested()) return;
    doc.kind = "ooxml";
    if (!r.archive) {
        doc.notes.push_back("OOXML analysis requires ZIP listing");
        return;
    }
    bool sawVba = false;
    for (const auto& e : r.archive->entries) {
        if (analysisCancellationRequested()) return;
        const std::string low = toLowerAscii(e.name);
        if (endsWith(low, "vbaproject.bin") || endsWith(low, "vbaproject.otm")) {
            sawVba = true;
            std::vector<uint8_t> buf;
            if (readZipEntry(data, size, e, buf, 8 * 1024 * 1024)) {
                analyzeVbaProject(buf.data(), buf.size(), doc, r);
            } else {
                addEvidence(r, "doc", "doc", "VBA project present (not inspected)", e.name, 6,
                            Severity::Medium, {"doc:macro"});
                r.limitations.push_back(
                    "vbaProject.bin could not be decompressed (build without zlib?).");
            }
        }
    }
    static const std::regex reRel(R"(<Relationship\b[^>]*>)", std::regex::optimize);
    static const std::regex reTargetDouble(R"RX(Target\s*=\s*"([^"]*)")RX", std::regex::optimize);
    static const std::regex reTargetSingle(R"RX(Target\s*=\s*'([^']*)')RX", std::regex::optimize);
    static const std::regex reExternalDouble(R"RX(TargetMode\s*=\s*"External")RX", std::regex::optimize);
    static const std::regex reExternalSingle(R"RX(TargetMode\s*=\s*'External')RX", std::regex::optimize);
    int relsDone = 0;
    for (const auto& e : r.archive->entries) {
        if (analysisCancellationRequested()) return;
        if (relsDone >= 32) break;
        if (!endsWith(toLowerAscii(e.name), ".rels")) continue;
        std::vector<uint8_t> buf;
        if (!readZipEntry(data, size, e, buf, 1024 * 1024)) continue;
        ++relsDone;
        const std::string xml(buf.begin(), buf.end());
        auto it = std::sregex_iterator(xml.begin(), xml.end(), reRel);
        for (; it != std::sregex_iterator(); ++it) {
            if (analysisCancellationRequested()) return;
            const std::string tag = it->str();
            if (!std::regex_search(tag, reExternalDouble) &&
                !std::regex_search(tag, reExternalSingle))
                continue;
            std::smatch m;
            if (!std::regex_search(tag, m, reTargetDouble) &&
                !std::regex_search(tag, m, reTargetSingle))
                continue;
            const std::string target = xmlUnescape(m[1].str());
            if (doc.externalTargets.size() < 400) doc.externalTargets.push_back(target);
            const std::string tlow = toLowerAscii(target);
            if (endsWith(tlow, ".dotm") || endsWith(tlow, ".docm") || endsWith(tlow, ".xltm") ||
                endsWith(tlow, ".xlsm")) {
                addEvidence(r, "doc", "doc", "Remote template injection",
                            e.name + " -> " + target, 7, Severity::High,
                            {"doc:template_injection"});
            } else {
                addEvidence(r, "doc", "doc", "External relationship target",
                            e.name + " -> " + target, 5, Severity::Medium, {"doc:external"});
            }
            if (tlow.find("http://") == 0 || tlow.find("https://") == 0 ||
                tlow.find("file://") == 0 || tlow.find("\\\\") == 0) {
                if (r.iocs.size() < 400) r.iocs.push_back({"url", target, "doc.rels"});
            }
        }
    }
    if (!sawVba) doc.notes.push_back("OOXML container without VBA project");
}

#ifdef VS_HAVE_ZLIB
bool inflateRaw(const uint8_t* p, size_t n, std::string& out, size_t cap) {
    out.clear();
    if (!p || n == 0) return false;
    z_stream zs{};
    if (n > std::numeric_limits<uInt>::max() || inflateInit2(&zs, 15) != Z_OK) return false;
    zs.next_in = const_cast<Bytef*>(p);
    zs.avail_in = static_cast<uInt>(n);
    char buf[65536];
    bool ok = false;
    try {
        while (true) {
        const size_t remaining = cap - out.size();
        const size_t outCapacity = remaining >= sizeof(buf) ? sizeof(buf) : remaining + 1;
        zs.next_out = reinterpret_cast<Bytef*>(buf);
        zs.avail_out = static_cast<uInt>(outCapacity);
        const int rc = inflate(&zs, Z_NO_FLUSH);
        const size_t produced = outCapacity - zs.avail_out;
        if (produced > remaining) break;
        out.append(buf, produced);
        if (rc == Z_STREAM_END) {
            ok = zs.avail_in == 0;
            break;
        }
        if (rc != Z_OK) break;
        if (produced == 0 && zs.avail_in == 0) break;
        }
    } catch (const std::bad_alloc&) {
        inflateEnd(&zs);
        out.clear();
        return false;
    } catch (const std::length_error&) {
        inflateEnd(&zs);
        out.clear();
        return false;
    }
    inflateEnd(&zs);
    if (!ok) out.clear();
    return ok;
}
#endif

void analyzePdf(const uint8_t* data, size_t size, DocInfo& doc, AnalysisResult& r) {
    doc.kind = "pdf";
    if (!data || size == 0) {
        doc.notes.push_back("empty PDF input");
        return;
    }
    const size_t scanN = std::min<size_t>(size, 16 * 1024 * 1024);
    const std::string head(reinterpret_cast<const char*>(data), scanN);
    const std::string low = toLowerAscii(head);

    struct Tok { const char* s; int w; const char* tag; const char* title; };
    static const Tok toks[] = {
        {"/OpenAction", 5, "pdf:openaction", "Automatic open action"},
        {"/JavaScript", 5, "pdf:js", "JavaScript present"},
        {"/JS", 4, "pdf:js", "JavaScript reference (/JS)"},
        {"/Launch", 5, "pdf:launch", "Launch action (can run commands)"},
        {"/EmbeddedFile", 4, "pdf:embedded", "Embedded file"},
        {"/AA", 3, "pdf:aa", "Additional (automatic) actions"},
        {"/XFA", 3, "pdf:xfa", "XFA form (scripting surface)"},
        {"/RichMedia", 3, "pdf:richmedia", "RichMedia annotation"},
        {"/Encrypt", 2, "pdf:encrypted", "Encrypted PDF"},
        {"/URI", 1, "pdf:uri", "URI action"},
        {"/SubmitForm", 2, "pdf:submit", "Form submission action"},
        {"/GoToR", 2, "pdf:goto", "Remote go-to action"},
    };
    std::map<std::string, int> tagCount;
    for (const auto& t : toks) {
        size_t pos = 0, count = 0;
        while (count < 999 && (pos = head.find(t.s, pos)) != std::string::npos) {
            ++count;
            pos += std::strlen(t.s);
        }
        if (count == 0) continue;
        doc.pdfFlags.push_back(std::string(t.s) + " x" + std::to_string(count));
        int& c = tagCount[t.tag];
        if (c < 2) {
            ++c;
            addEvidence(r, "doc.pdf", "doc", t.title,
                        std::string(t.s) + " x" + std::to_string(count), t.w,
                        t.w >= 5 ? Severity::Medium : Severity::Low, {t.tag});
        }
    }
    static const char* jsExploit[] = {
        "app.launchurl", "util.printf", "unescape(", "%u9090",
        "this.exportdataobject", "collab.collectemailinfo", "media.newplayer"
    };
    for (const char* k : jsExploit) {
        if (low.find(k) != std::string::npos) {
            addEvidence(r, "doc.pdf", "doc", "Suspicious PDF JavaScript", k, 6, Severity::High,
                        {"pdf:js_exploit"});
        }
    }

#ifdef VS_HAVE_ZLIB
    size_t workBudget = 8 * 1024 * 1024;
    int streams = 0;
    int attempts = 0;
    size_t from = 0;
    while (attempts < 64 && workBudget > 0) {
        size_t s = head.find("stream", from);
        if (s == std::string::npos) break;
        if (s >= 3 && head.compare(s - 3, 3, "end") == 0) {
            from = s + 6;
            continue;
        }
        ++attempts;
        from = s + 6;
        size_t ds = from;
        if (ds < head.size() && head[ds] == '\r') ++ds;
        if (ds < head.size() && head[ds] == '\n') ++ds;
        else continue;
        const size_t se = head.find("endstream", ds);
        if (se == std::string::npos || se <= ds) break;
        from = se + 9;
        size_t len = se - ds;
        while (len > 0 && (head[ds + len - 1] == '\r' || head[ds + len - 1] == '\n')) --len;
        const size_t dictStart = s > 256 ? s - 256 : 0;
        const std::string dict = head.substr(dictStart, s - dictStart);
        if (dict.find("/FlateDecode") == std::string::npos) continue;
        const size_t attemptCap = std::min<size_t>(workBudget, 2 * 1024 * 1024);
        workBudget -= attemptCap;
        std::string inflated;
        if (!inflateRaw(data + ds, len, inflated, attemptCap)) continue;
        ++streams;
        const std::string ilow = toLowerAscii(inflated);
        for (const char* k : jsExploit) {
            if (ilow.find(k) != std::string::npos) {
                addEvidence(r, "doc.pdf", "doc", "Suspicious JS in compressed stream",
                            std::string(k) + " (flate stream #" + std::to_string(streams) + ")",
                            6, Severity::High, {"pdf:js_exploit"});
            }
        }
        if (ilow.find("/js") != std::string::npos ||
            ilow.find("/javascript") != std::string::npos) {
            addEvidence(r, "doc.pdf", "doc", "JavaScript in compressed object stream",
                        "flate stream #" + std::to_string(streams), 4, Severity::Medium,
                        {"pdf:js"});
        }
        scanTextForIocs(inflated, "doc.pdf.stream", r);
    }
    if (streams > 0) doc.notes.push_back("inflated " + std::to_string(streams) + " flate stream(s)");
#else
    r.limitations.push_back("PDF compressed streams not inspected (build without zlib).");
#endif
}

void analyzeRtf(const uint8_t* data, size_t size, DocInfo& doc, AnalysisResult& r) {
    doc.kind = "rtf";
    if (!data || size == 0) {
        doc.notes.push_back("empty RTF input");
        return;
    }
    const size_t scanN = std::min<size_t>(size, 8 * 1024 * 1024);
    const std::string low = toLowerAscii(std::string(reinterpret_cast<const char*>(data), scanN));
    struct Tok { const char* s; int w; const char* tag; const char* title; };
    static const Tok toks[] = {
        {"\\objupdate", 6, "rtf:objupdate", "Auto-updating OLE object (exploit delivery)"},
        {"\\objemb", 3, "rtf:objemb", "Embedded OLE object"},
        {"\\object", 2, "rtf:object", "OLE object"},
        {"equation.3", 6, "doc:equation", "Equation Editor object (CVE-2017-11882 surface)"},
        {"equation native", 6, "doc:equation", "Equation Native object"},
        {"eqnedit", 5, "doc:equation", "Equation Editor class"},
        {"\\shp", 2, "rtf:shp", "Shape object (exploit surface)"},
    };
    for (const auto& t : toks) {
        if (low.find(t.s) != std::string::npos) {
            addEvidence(r, "doc.rtf", "doc", t.title, t.s, t.w,
                        t.w >= 5 ? Severity::High : Severity::Low, {t.tag});
            doc.rtfFlags.push_back(t.s);
        }
    }
    if (low.find("4d5a90") != std::string::npos) {
        addEvidence(r, "doc.rtf", "doc", "PE payload hex-embedded in RTF",
                    "MZ header (4D5A90) inside \\objdata hex", 7, Severity::High,
                    {"rtf:embedded_pe"});
    }
    static const std::regex reBigObj(R"(\\objdata\s*[0-9a-f\s]{10000,})", std::regex::optimize);
    if (std::regex_search(low, reBigObj)) {
        addEvidence(r, "doc.rtf", "doc", "Large \\objdata hex blob",
                    ">10KB hex object data (shellcode/payload)", 4, Severity::Medium,
                    {"rtf:objdata_large"});
    }
}

} // namespace

void analyzeDoc(const uint8_t* data, size_t size, const FileFacts& f, const Options& opts,
                AnalysisResult& r) {
    (void)opts;
    if (analysisCancellationRequested()) return;
    DocInfo doc;
    if (f.type == "ole") {
        doc.kind = "ole";
        analyzeVbaProject(data, size, doc, r);
    } else if (f.type == "zip") {
        analyzeOoxml(data, size, doc, r);
    } else if (f.type == "pdf") {
        analyzePdf(data, size, doc, r);
    } else if (f.type == "rtf") {
        analyzeRtf(data, size, doc, r);
    } else {
        doc.kind = f.type;
        doc.notes.push_back("document format not supported");
        r.limitations.push_back("Document format '" + f.type + "' not supported.");
    }
    r.doc = std::move(doc);
}

} // namespace vs
