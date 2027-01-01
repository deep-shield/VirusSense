#include "gui_inspect.hpp"

#include "gui_json.hpp"

#include <algorithm>
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>

namespace vs {
namespace {

std::string stringValue(const GuiJsonValue* value) {
    return value && value->type == GuiJsonValue::Type::String ? value->string : std::string();
}

std::string stringField(const GuiJsonValue& value, const char* key) {
    return stringValue(value.get(key));
}

std::string numberField(const GuiJsonValue& value, const char* key) {
    const GuiJsonValue* member = value.get(key);
    return member && member->type == GuiJsonValue::Type::Number ? member->numberText : std::string();
}

bool boolField(const GuiJsonValue& value, const char* key) {
    const GuiJsonValue* member = value.get(key);
    return member && member->type == GuiJsonValue::Type::Bool && member->boolean;
}

uint64_t uintField(const GuiJsonValue& value, const char* key) {
    const GuiJsonValue* member = value.get(key);
    if (!member || member->type != GuiJsonValue::Type::Number || member->numberText.empty())
        return 0;
    try {
        size_t used = 0;
        const uint64_t result = std::stoull(member->numberText, &used);
        return used == member->numberText.size() ? result : 0;
    } catch (...) {
        return 0;
    }
}

bool isNull(const GuiJsonValue* value) {
    return !value || value->type == GuiJsonValue::Type::Null;
}

std::string yesNo(bool value) {
    return value ? "yes" : "no";
}

std::string hexValue(uint64_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << value;
    return out.str();
}

std::string joinStrings(const GuiJsonValue* array, const std::string& separator = ", ") {
    if (!array || array->type != GuiJsonValue::Type::Array) return {};
    std::string result;
    for (const auto& item : array->array) {
        if (item.type != GuiJsonValue::Type::String) continue;
        if (!result.empty()) result += separator;
        result += item.string;
    }
    return result;
}

std::string joinNumbers(const GuiJsonValue* array) {
    if (!array || array->type != GuiJsonValue::Type::Array) return {};
    std::string result;
    for (const auto& item : array->array) {
        if (item.type != GuiJsonValue::Type::Number) continue;
        if (!result.empty()) result += ", ";
        result += item.numberText;
    }
    return result;
}

void appendUnderstandingList(std::ostringstream& out, const char* title,
                             const GuiJsonValue* values) {
    out << "\n" << title << ":\n";
    if (!values || values->type != GuiJsonValue::Type::Array || values->array.empty()) {
        out << "  None recorded.\n";
        return;
    }
    const size_t shown = std::min(values->array.size(), static_cast<size_t>(256));
    for (size_t i = 0; i < shown; ++i) {
        if (values->array[i].type == GuiJsonValue::Type::String)
            out << "  - " << values->array[i].string << "\n";
    }
    if (shown < values->array.size()) out << "  ... items omitted ...\n";
}

std::string formatUnderstanding(const GuiJsonValue* root) {
    const GuiJsonValue* understanding = root ? root->get("understanding") : nullptr;
    if (!understanding || understanding->type != GuiJsonValue::Type::Object)
        return "Understanding Mode data is unavailable in this report. Run Analyze again.";
    std::ostringstream out;
    out << "Understanding Mode\n==================\n";
    out << "File: " << stringField(*understanding, "file_name") << "\n";
    out << stringField(*understanding, "headline") << "\n\n";
    out << "What this means:\n" << stringField(*understanding, "plain_verdict") << "\n";
    out << "\nConfidence: " << numberField(*understanding, "confidence") << "/100 ("
        << stringField(*understanding, "confidence_label")
        << "). Confidence describes evidence availability, not a probability of safety.\n";
    appendUnderstandingList(out, "Why this verdict was reached", understanding->get("reasons"));
    appendUnderstandingList(out, "Limitations and uncertainty", understanding->get("uncertainties"));
    appendUnderstandingList(out, "Suggested next steps", understanding->get("next_steps"));
    appendUnderstandingList(out, "How the score was calculated",
                            understanding->get("score_explanations"));
    const GuiJsonValue* issues = understanding->get("rule_issues");
    if (issues && issues->type == GuiJsonValue::Type::Array && !issues->array.empty()) {
        out << "\nRule lint findings:\n";
        const size_t shown = std::min(issues->array.size(), static_cast<size_t>(256));
        for (size_t i = 0; i < shown; ++i) {
            const GuiJsonValue& issue = issues->array[i];
            out << "  - " << stringField(issue, "code") << " (rule "
                << numberField(issue, "rule") << "): " << stringField(issue, "message") << "\n";
        }
    }
    const GuiJsonValue* coverage = understanding->get("rule_coverage");
    if (coverage && coverage->type == GuiJsonValue::Type::Array && !coverage->array.empty()) {
        out << "\nCustom-rule dry-run coverage:\n";
        const size_t shown = std::min(coverage->array.size(), static_cast<size_t>(256));
        for (size_t i = 0; i < shown; ++i) {
            const GuiJsonValue& item = coverage->array[i];
            out << "  - " << stringField(item, "id") << ": "
                << (boolField(item, "matched") ? "matched " : "not matched ")
                << numberField(item, "matched_evidence") << " evidence item(s)\n";
        }
    }
    out << "\nFindings in plain language:\n";
    const GuiJsonValue* findings = understanding->get("findings");
    if (!findings || findings->type != GuiJsonValue::Type::Array || findings->array.empty()) {
        out << "  No evidence entries were available for explanation.\n";
        return out.str();
    }
    const size_t shown = std::min(findings->array.size(), static_cast<size_t>(256));
    for (size_t i = 0; i < shown; ++i) {
        const GuiJsonValue& finding = findings->array[i];
        out << "  #" << numberField(finding, "id") << " ["
            << stringField(finding, "severity") << "] "
            << stringField(finding, "explanation") << "\n";
        out << "    Technical finding: " << stringField(finding, "title") << "\n";
        const std::string detail = stringField(finding, "detail");
        if (!detail.empty()) out << "    Detail: " << detail << "\n";
        out << "    Points: " << numberField(finding, "weight") << "\n";
    }
    if (shown < findings->array.size()) out << "  ... findings omitted ...\n";
    return out.str();
}

std::string formatPe(const GuiJsonValue* pe) {
    if (isNull(pe)) return "No PE data in this file.";
    std::ostringstream out;
    out << "Valid: " << yesNo(boolField(*pe, "valid")) << "\n";
    out << "Machine: " << stringField(*pe, "machine_name") << "\n";
    out << "Subsystem: " << stringField(*pe, "subsystem_name") << "\n";
    out << "Format: " << (boolField(*pe, "pe32plus") ? "PE32+" : "PE32") << "\n";
    out << "Timestamp: " << stringField(*pe, "timestamp_utc") << "\n";
    out << "Image base: " << hexValue(uintField(*pe, "image_base")) << "\n";
    out << "Entry point RVA: " << hexValue(uintField(*pe, "entry_point_rva")) << "\n";
    out << "Size of image: " << numberField(*pe, "size_of_image") << "\n";
    out << "Size of headers: " << numberField(*pe, "size_of_headers") << "\n";
    out << "ASLR: " << yesNo(boolField(*pe, "aslr")) << " | DEP: "
        << yesNo(boolField(*pe, "dep")) << " | CFG: " << yesNo(boolField(*pe, "cfg")) << "\n";
    out << ".NET: " << yesNo(boolField(*pe, "dotnet")) << " | TLS callbacks: "
        << numberField(*pe, "tls_callbacks") << "\n";
    out << "Overlay: " << numberField(*pe, "overlay_size") << " bytes | entropy "
        << numberField(*pe, "overlay_entropy") << "\n";
    out << "Imphash: " << stringField(*pe, "imphash") << "\n";

    const GuiJsonValue* sections = pe->get("sections");
    const size_t sectionCount = sections && sections->type == GuiJsonValue::Type::Array
        ? sections->array.size() : 0;
    out << "\nSections (" << sectionCount << "):\n";
    if (sections && sections->type == GuiJsonValue::Type::Array) {
        size_t index = 0;
        for (const auto& section : sections->array) {
            out << "  " << stringField(section, "name")
                << " | VSize=" << numberField(section, "virtual_size")
                << " | VAddr=" << hexValue(uintField(section, "virtual_address"))
                << " | RawSize=" << numberField(section, "raw_size")
                << " | RawPtr=" << numberField(section, "raw_pointer")
                << " | Entropy=" << numberField(section, "entropy")
                << " | Flags=" << joinStrings(section.get("flags")) << "\n";
            if (++index >= 500) {
                out << "  ... sections truncated ...\n";
                break;
            }
        }
    }

    const GuiJsonValue* imports = pe->get("imports");
    const size_t importCount = imports && imports->type == GuiJsonValue::Type::Array
        ? imports->array.size() : 0;
    out << "\nImports (" << importCount << " DLL(s)):\n";
    if (imports && imports->type == GuiJsonValue::Type::Array) {
        for (const auto& import : imports->array) {
            out << "  " << stringField(import, "dll") << ":\n";
            const std::string functions = joinStrings(import.get("functions"));
            if (!functions.empty()) out << "    " << functions << "\n";
        }
    }
    const std::string exports = joinStrings(pe->get("exports"));
    out << "\nExports: " << (exports.empty() ? "none" : exports) << "\n";
    const std::string notes = joinStrings(pe->get("notes"), "\n");
    if (!notes.empty()) out << "\nNotes:\n" << notes << "\n";
    return out.str();
}

std::string formatScript(const GuiJsonValue* script) {
    if (isNull(script)) return "No script data in this file.";
    std::ostringstream out;
    out << "Language: " << stringField(*script, "language") << "\n";
    out << "Lines: " << numberField(*script, "line_count") << "\n";
    out << "Entropy: " << numberField(*script, "entropy") << "\n";
    out << "Scan truncated: " << yesNo(boolField(*script, "scan_truncated")) << "\n";
    out << "Decoded layers: " << numberField(*script, "decoded_layers") << "\n";
    const std::string notes = joinStrings(script->get("decoded_notes"), "\n");
    if (!notes.empty()) out << "\nDecoded notes:\n" << notes << "\n";
    const GuiJsonValue* commands = script->get("commands");
    if (commands && commands->type == GuiJsonValue::Type::Array && !commands->array.empty()) {
        out << "\nSuspicious commands:\n";
        for (const auto& command : commands->array)
            out << "  - " << stringValue(&command) << "\n";
    }
    return out.str();
}

std::string formatArchive(const GuiJsonValue* archive) {
    if (isNull(archive)) return "No archive data in this file.";
    std::ostringstream out;
    out << "Format: " << stringField(*archive, "format") << "\n";
    out << "Listing complete: " << yesNo(boolField(*archive, "listing_complete")) << "\n";
    out << "Encrypted: " << yesNo(boolField(*archive, "encrypted"))
        << " | Solid: " << yesNo(boolField(*archive, "solid")) << "\n";
    out << "Total uncompressed: " << numberField(*archive, "total_uncompressed") << "\n";
    out << "Nested: " << numberField(*archive, "nested_count")
        << " | Executables: " << numberField(*archive, "executable_count")
        << " | Scripts: " << numberField(*archive, "script_count") << "\n";
    out << "OOXML: " << yesNo(boolField(*archive, "is_ooxml"))
        << " | VBA: " << yesNo(boolField(*archive, "has_vba")) << "\n";
    const GuiJsonValue* entries = archive->get("entries");
    const size_t count = entries && entries->type == GuiJsonValue::Type::Array
        ? entries->array.size() : 0;
    out << "\nEntries (" << count << "):\n";
    if (entries && entries->type == GuiJsonValue::Type::Array) {
        size_t index = 0;
        for (const auto& entry : entries->array) {
            out << "  " << stringField(entry, "name")
                << " | Size=" << numberField(entry, "size")
                << " | Packed=" << numberField(entry, "compressed_size")
                << " | Method=" << numberField(entry, "method")
                << " | CRC=" << numberField(entry, "crc")
                << " | Flags=" << joinStrings(entry.get("flags")) << "\n";
            if (++index >= 500) {
                out << "  ... entries truncated ...\n";
                break;
            }
        }
    }
    const std::string notes = joinStrings(archive->get("notes"), "\n");
    if (!notes.empty()) out << "\nNotes:\n" << notes << "\n";
    return out.str();
}

std::string formatStrings(const GuiJsonValue* root) {
    const GuiJsonValue* strings = root->get("strings");
    if (isNull(strings)) return "No string data in this file.";
    std::ostringstream out;
    out << "Total strings: " << numberField(*strings, "count") << "\n";
    const GuiJsonValue* sample = strings->get("sample");
    if (!sample || sample->type != GuiJsonValue::Type::Array || sample->array.empty())
        return out.str() + "No string sample available.";
    out << "\nSample (" << sample->array.size() << "):\n";
    size_t index = 0;
    for (const auto& item : sample->array) {
        out << "  " << hexValue(uintField(item, "offset")) << " | "
            << (boolField(item, "wide") ? "U16" : "ASC") << " | "
            << stringValue(&item) << "\n";
        if (++index >= 500) {
            out << "  ... strings truncated ...\n";
            break;
        }
    }
    return out.str();
}

std::string formatIocs(const GuiJsonValue* root) {
    const GuiJsonValue* iocs = root->get("iocs");
    if (!iocs || iocs->type != GuiJsonValue::Type::Array || iocs->array.empty())
        return "No IOCs found.";
    std::ostringstream out;
    out << "IOCs (" << iocs->array.size() << "):\n";
    for (const auto& ioc : iocs->array) {
        out << "  [" << stringField(ioc, "kind") << "] " << stringField(ioc, "value")
            << " | Source: " << stringField(ioc, "source") << "\n";
    }
    return out.str();
}

std::string formatDocuments(const GuiJsonValue* root) {
    const GuiJsonValue* doc = root->get("doc");
    if (isNull(doc)) return "No document data in this file.";
    std::ostringstream out;
    out << "Kind: " << stringField(*doc, "kind") << "\n";
    const auto writeArray = [&out, doc](const char* key, const char* title) {
        const std::string values = joinStrings(doc->get(key), "\n");
        if (!values.empty()) out << "\n" << title << ":\n" << values << "\n";
    };
    writeArray("macro_modules", "VBA modules");
    writeArray("auto_exec", "Auto-exec");
    writeArray("macro_snippets", "Macro snippets");
    writeArray("streams", "OLE streams");
    writeArray("pdf_flags", "PDF flags");
    writeArray("rtf_flags", "RTF flags");
    writeArray("external_targets", "External targets");
    writeArray("notes", "Notes");
    return out.str();
}

std::string formatEvidence(const GuiJsonValue* root) {
    const GuiJsonValue* rules = root->get("rules");
    const GuiJsonValue* evidence = root->get("evidence");
    const bool hasRules = rules && rules->type == GuiJsonValue::Type::Array && !rules->array.empty();
    const bool hasEvidence = evidence && evidence->type == GuiJsonValue::Type::Array &&
                             !evidence->array.empty();
    if (!hasRules && !hasEvidence) return "No rules or evidence found.";
    std::ostringstream out;
    if (hasRules) {
        out << "Rules (" << rules->array.size() << "):\n";
        for (const auto& rule : rules->array) {
            out << "  [" << stringField(rule, "severity") << "] "
                << stringField(rule, "family") << " (+" << numberField(rule, "weight") << ")\n"
                << "    " << stringField(rule, "description") << "\n"
                << "    Evidence IDs: " << joinNumbers(rule.get("evidence")) << "\n";
        }
    }
    if (hasEvidence) {
        out << "\nEvidence (" << evidence->array.size() << "):\n";
        for (const auto& item : evidence->array) {
            out << "  #" << numberField(item, "id") << " [" << stringField(item, "severity")
                << "] (+" << numberField(item, "weight") << ") "
                << stringField(item, "title") << "\n"
                << "    " << stringField(item, "detail") << "\n"
                << "    Source: " << stringField(item, "source")
                << " | Kind: " << stringField(item, "kind")
                << " | Tags: " << joinStrings(item.get("tags")) << "\n";
        }
    }
    return out.str();
}

} // namespace

std::vector<std::string> buildInspectionTabs(const std::string& jsonText,
                                             std::string& error) {
    GuiJsonValue root;
    if (!parseGuiJson(jsonText, root, error)) return {};
    std::vector<std::string> tabs;
    tabs.push_back(formatPe(root.get("pe")));
    tabs.push_back(formatScript(root.get("script")));
    tabs.push_back(formatArchive(root.get("archive")));
    tabs.push_back(formatStrings(&root));
    tabs.push_back(formatIocs(&root));
    tabs.push_back(formatDocuments(&root));
    tabs.push_back(formatEvidence(&root));
    return tabs;
}

std::string buildUnderstandingTab(const std::string& jsonText, std::string& error) {
    GuiJsonValue root;
    if (!parseGuiJson(jsonText, root, error)) return {};
    return formatUnderstanding(&root);
}

} // namespace vs
