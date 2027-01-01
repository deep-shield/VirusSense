#include "diff.hpp"

#include "gui_json.hpp"

#include <algorithm>
#include <initializer_list>
#include <set>
#include <sstream>
#include <string>

namespace vs {
namespace {

const GuiJsonValue* path(const GuiJsonValue& root, std::initializer_list<const char*> keys) {
    const GuiJsonValue* current = &root;
    for (const char* key : keys) {
        if (!current) return nullptr;
        current = current->get(key);
    }
    return current;
}

std::string textValue(const GuiJsonValue* value) {
    if (!value) return {};
    if (!value->numberText.empty()) return value->numberText;
    return value->string;
}

bool scoreNumber(const std::string& text, int& value) {
    if (text.empty()) return false;
    std::istringstream input(text);
    if (!(input >> value)) return false;
    input >> std::ws;
    return input.eof() && value >= 0 && value <= 100;
}

std::string tupleKey(std::initializer_list<std::string> fields) {
    std::ostringstream out;
    for (const auto& field : fields) out << field.size() << ':' << field << '|';
    return out.str();
}

std::set<std::string> imports(const GuiJsonValue& root) {
    std::set<std::string> result;
    const GuiJsonValue* list = path(root, {"pe", "imports"});
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& entry : list->array) {
        const std::string dll = textValue(entry.get("dll"));
        const GuiJsonValue* functions = entry.get("functions");
        if (dll.empty() || !functions || functions->type != GuiJsonValue::Type::Array) continue;
        for (const auto& function : functions->array) {
            const std::string name = textValue(&function);
            if (!name.empty()) result.insert(tupleKey({dll, name}));
        }
    }
    return result;
}

std::set<std::string> sections(const GuiJsonValue& root) {
    std::set<std::string> result;
    const GuiJsonValue* list = path(root, {"pe", "sections"});
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& section : list->array) {
        const std::string name = textValue(section.get("name"));
        if (!name.empty()) result.insert(name);
    }
    return result;
}

std::set<std::string> strings(const GuiJsonValue& root) {
    std::set<std::string> result;
    const GuiJsonValue* list = path(root, {"strings", "sample"});
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& item : list->array) {
        const std::string value = textValue(item.get("value"));
        if (!value.empty()) result.insert(value);
    }
    return result;
}

std::set<std::string> stringArray(const GuiJsonValue* list) {
    std::set<std::string> result;
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& item : list->array) {
        const std::string value = textValue(&item);
        if (!value.empty()) result.insert(value);
    }
    return result;
}

std::set<std::string> rules(const GuiJsonValue& root) {
    std::set<std::string> result;
    const GuiJsonValue* list = path(root, {"rules"});
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& entry : list->array) {
        const std::string id = textValue(entry.get("id"));
        const std::string family = textValue(entry.get("family"));
        const std::string description = textValue(entry.get("description"));
        if (!id.empty() || !family.empty() || !description.empty())
            result.insert(tupleKey({id, family, description}));
    }
    return result;
}

std::set<std::string> behaviors(const GuiJsonValue& root) {
    return stringArray(path(root, {"verdict", "behaviors"}));
}

std::set<std::string> iocs(const GuiJsonValue& root) {
    std::set<std::string> result;
    const GuiJsonValue* list = path(root, {"iocs"});
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& entry : list->array) {
        const std::string kind = textValue(entry.get("kind"));
        const std::string value = textValue(entry.get("value"));
        const std::string source = textValue(entry.get("source"));
        if (!kind.empty() || !value.empty() || !source.empty())
            result.insert(tupleKey({kind, value, source}));
    }
    return result;
}

std::set<std::string> evidence(const GuiJsonValue& root) {
    std::set<std::string> result;
    const GuiJsonValue* list = path(root, {"evidence"});
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& entry : list->array) {
        const std::string source = textValue(entry.get("source"));
        const std::string kind = textValue(entry.get("kind"));
        const std::string title = textValue(entry.get("title"));
        const std::string detail = textValue(entry.get("detail"));
        if (!source.empty() || !kind.empty() || !title.empty() || !detail.empty())
            result.insert(tupleKey({source, kind, title, detail}));
    }
    return result;
}

std::set<std::string> archiveEntries(const GuiJsonValue& root) {
    std::set<std::string> result;
    const GuiJsonValue* list = path(root, {"archive", "entries"});
    if (!list || list->type != GuiJsonValue::Type::Array) return result;
    for (const auto& entry : list->array) {
        const std::string name = textValue(entry.get("name"));
        if (!name.empty()) result.insert(name);
    }
    return result;
}

std::set<std::string> macroModules(const GuiJsonValue& root) {
    return stringArray(path(root, {"doc", "macro_modules"}));
}

void appendSetDiff(std::ostringstream& out, const char* title,
                   const std::set<std::string>& first, const std::set<std::string>& second) {
    out << "\n" << title << ":\n";
    size_t removed = 0;
    for (const auto& value : first) {
        if (second.find(value) == second.end()) {
            if (removed >= 100) {
                out << "... additional removals omitted ...\n";
                break;
            }
            out << "- " << value << "\n";
            ++removed;
        }
    }
    size_t added = 0;
    for (const auto& value : second) {
        if (first.find(value) == first.end()) {
            if (added >= 100) {
                out << "... additional additions omitted ...\n";
                break;
            }
            out << "+ " << value << "\n";
            ++added;
        }
    }
    if (removed == 0 && added == 0) out << "  no differences\n";
}

} // namespace

std::string diffJsonReports(const std::string& firstJson, const std::string& secondJson,
                            std::string& error) {
    error.clear();
    GuiJsonValue first;
    GuiJsonValue second;
    std::string parseError;
    if (!parseGuiJson(firstJson, first, parseError)) {
        error = "Unable to parse the first JSON report: " + parseError;
        return {};
    }
    parseError.clear();
    if (!parseGuiJson(secondJson, second, parseError)) {
        error = "Unable to parse the second JSON report: " + parseError;
        return {};
    }

    const std::string firstName = textValue(path(first, {"file", "name"}));
    const std::string secondName = textValue(path(second, {"file", "name"}));
    const std::string firstHash = textValue(path(first, {"file", "sha256"}));
    const std::string secondHash = textValue(path(second, {"file", "sha256"}));
    std::ostringstream out;
    out << "Semantic sample diff (static JSON comparison)\n";
    out << "First: " << (firstName.empty() ? "<unnamed>" : firstName) << " | "
        << (firstHash.empty() ? "unknown hash" : firstHash) << "\n";
    out << "Second: " << (secondName.empty() ? "<unnamed>" : secondName) << " | "
        << (secondHash.empty() ? "unknown hash" : secondHash) << "\n\n";
    if (!firstHash.empty() && firstHash == secondHash) {
        out << "Files have identical SHA-256 hashes; no content difference was detected.\n";
        return out.str();
    }

    const GuiJsonValue* firstVerdict = path(first, {"verdict"});
    const GuiJsonValue* secondVerdict = path(second, {"verdict"});
    const std::string firstScore = textValue(firstVerdict ? firstVerdict->get("score") : nullptr);
    const std::string secondScore = textValue(secondVerdict ? secondVerdict->get("score") : nullptr);
    const std::string firstLevel = textValue(firstVerdict ? firstVerdict->get("level") : nullptr);
    const std::string secondLevel = textValue(secondVerdict ? secondVerdict->get("level") : nullptr);
    out << "Verdict: " << (firstLevel.empty() ? "?" : firstLevel) << " (" << firstScore << ") -> "
        << (secondLevel.empty() ? "?" : secondLevel) << " (" << secondScore << ")\n";

    out << "\nPlain-language summary:\n";
    int firstScoreValue = 0, secondScoreValue = 0;
    const bool firstNumeric = scoreNumber(firstScore, firstScoreValue);
    const bool secondNumeric = scoreNumber(secondScore, secondScoreValue);
    if (firstNumeric && secondNumeric) {
        if (secondScoreValue > firstScoreValue)
            out << "The second sample has a higher heuristic risk score; review its new evidence.\n";
        else if (secondScoreValue < firstScoreValue)
            out << "The second sample has a lower heuristic risk score; this is not proof of safety.\n";
        else
            out << "Both samples have the same heuristic score; compare the detailed evidence below.\n";
    } else if (firstScore != secondScore) {
        out << "The reported scores differ, but at least one value is unavailable or malformed.\n";
    } else {
        out << "The reported scores are equal or unavailable; compare the detailed evidence below.\n";
    }
    if (firstLevel != secondLevel)
        out << "The heuristic category changed from " << (firstLevel.empty() ? "unknown" : firstLevel)
            << " to " << (secondLevel.empty() ? "unknown" : secondLevel) << ".\n";
    out << "Added and removed items below are static report differences, not proof of intent.\n\n";

    const std::string firstEntry = textValue(path(first, {"pe", "entry_point_rva"}));
    const std::string secondEntry = textValue(path(second, {"pe", "entry_point_rva"}));
    if (!firstEntry.empty() || !secondEntry.empty())
        out << "Entry point RVA: " << (firstEntry.empty() ? "?" : firstEntry) << " -> "
            << (secondEntry.empty() ? "?" : secondEntry) << "\n";
    const std::string firstBase = textValue(path(first, {"pe", "image_base"}));
    const std::string secondBase = textValue(path(second, {"pe", "image_base"}));
    if (!firstBase.empty() || !secondBase.empty())
        out << "Image base: " << (firstBase.empty() ? "?" : firstBase) << " -> "
            << (secondBase.empty() ? "?" : secondBase) << "\n";

    const std::string firstImphash = textValue(path(first, {"pe", "imphash"}));
    const std::string secondImphash = textValue(path(second, {"pe", "imphash"}));
    if (!firstImphash.empty() || !secondImphash.empty())
        out << "Imphash: " << (firstImphash.empty() ? "?" : firstImphash) << " -> "
            << (secondImphash.empty() ? "?" : secondImphash) << "\n";

    appendSetDiff(out, "Imports removed/added", imports(first), imports(second));
    appendSetDiff(out, "Sections removed/added", sections(first), sections(second));
    appendSetDiff(out, "Strings sample removed/added", strings(first), strings(second));
    appendSetDiff(out, "Behavior rules removed/added", rules(first), rules(second));
    appendSetDiff(out, "Behaviors removed/added", behaviors(first), behaviors(second));
    appendSetDiff(out, "IOCs removed/added", iocs(first), iocs(second));
    appendSetDiff(out, "Evidence removed/added", evidence(first), evidence(second));
    appendSetDiff(out, "Archive entries removed/added", archiveEntries(first), archiveEntries(second));
    appendSetDiff(out, "Macro modules removed/added", macroModules(first), macroModules(second));
    out << "\nNote: strings are limited to the JSON sample; this is a semantic report diff, not a complete binary or pseudocode diff.\n";
    return out.str();
}

} // namespace vs
