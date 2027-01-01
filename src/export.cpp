#include "export.hpp"

#include <iomanip>
#include <locale>
#include <map>
#include <sstream>
#include <type_traits>
#include <utility>

namespace vs {

namespace {

size_t validUtf8Length(const std::string& text, size_t pos) {
    if (pos >= text.size()) return 0;
    const unsigned char first = static_cast<unsigned char>(text[pos]);
    if (first < 0x80) return 1;

    size_t length = 0;
    uint32_t codePoint = 0;
    uint32_t minimum = 0;
    if (first >= 0xC2 && first <= 0xDF) {
        length = 2;
        codePoint = first & 0x1F;
        minimum = 0x80;
    } else if (first >= 0xE0 && first <= 0xEF) {
        length = 3;
        codePoint = first & 0x0F;
        minimum = 0x800;
    } else if (first >= 0xF0 && first <= 0xF4) {
        length = 4;
        codePoint = first & 0x07;
        minimum = 0x10000;
    } else {
        return 0;
    }

    if (length > text.size() - pos) return 0;
    for (size_t k = 1; k < length; ++k) {
        const unsigned char next = static_cast<unsigned char>(text[pos + k]);
        if ((next & 0xC0) != 0x80) return 0;
        codePoint = (codePoint << 6) | (next & 0x3F);
    }
    if (codePoint < minimum || codePoint > 0x10FFFF ||
        (codePoint >= 0xD800 && codePoint <= 0xDFFF)) {
        return 0;
    }
    return length;
}

std::string sanitizeUtf8(const std::string& text) {
    std::string out;
    out.reserve(text.size());
    for (size_t i = 0; i < text.size();) {
        const size_t length = validUtf8Length(text, i);
        if (length == 0) {
            out += "\xEF\xBF\xBD";
            ++i;
        } else {
            out.append(text, i, length);
            i += length;
        }
    }
    return out;
}

void appendCodePoint(std::string& out, uint32_t codePoint) {
    if (codePoint <= 0x7F) {
        out.push_back(static_cast<char>(codePoint));
    } else if (codePoint <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | (codePoint >> 6)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else if (codePoint <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | (codePoint >> 12)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    } else {
        out.push_back(static_cast<char>(0xF0 | (codePoint >> 18)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((codePoint >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (codePoint & 0x3F)));
    }
}

std::string wideToUtf8(const std::wstring& value) {
    using UnsignedWchar = typename std::make_unsigned<wchar_t>::type;
    std::string out;
    size_t i = 0;
    while (i < value.size()) {
        uint32_t codePoint = static_cast<uint32_t>(
            static_cast<UnsignedWchar>(value[i]));
        if (sizeof(wchar_t) == 2 && codePoint >= 0xD800 && codePoint <= 0xDBFF) {
            if (i + 1 < value.size()) {
                const uint32_t low = static_cast<uint32_t>(
                    static_cast<UnsignedWchar>(value[i + 1]));
                if (low >= 0xDC00 && low <= 0xDFFF) {
                    codePoint = 0x10000 + ((codePoint - 0xD800) << 10) +
                                (low - 0xDC00);
                    ++i;
                } else {
                    codePoint = 0xFFFD;
                }
            } else {
                codePoint = 0xFFFD;
            }
        } else if ((codePoint >= 0xD800 && codePoint <= 0xDFFF) ||
                   codePoint > 0x10FFFF) {
            codePoint = 0xFFFD;
        }
        appendCodePoint(out, codePoint);
        ++i;
    }
    return out;
}

std::string addressHex(uint64_t value) {
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "0x" << std::hex << std::nouppercase << value;
    return out.str();
}

std::string addressNumber(uint64_t value) {
    return std::to_string(static_cast<unsigned long long>(value));
}

std::string jsonEscape(const std::string& value) {
    const std::string clean = sanitizeUtf8(value);
    std::string out;
    out.reserve(clean.size() + 8);
    for (unsigned char c : clean) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c == 0x7F) {
                    const char* digits = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(digits[(c >> 4) & 0x0F]);
                    out.push_back(digits[c & 0x0F]);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string jsonString(const std::string& value) {
    return "\"" + jsonEscape(value) + "\"";
}

void appendJsonAddressArray(std::ostringstream& out,
                            const std::vector<uint64_t>& values) {
    out << "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out << ", ";
        out << addressNumber(values[i]);
    }
    out << "]";
}

void appendJsonStringArray(std::ostringstream& out,
                           const std::vector<std::string>& values) {
    out << "[";
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out << ", ";
        out << jsonString(values[i]);
    }
    out << "]";
}

std::vector<ExportFunctionNode> makeExportNodes(const FunctionMap& map) {
    std::vector<ExportFunctionNode> nodes;
    nodes.reserve(map.entries.size());
    for (const auto& entry : map.entries) {
        ExportFunctionNode node;
        node.address = entry.address;
        node.section = entry.section;
        node.calls = entry.calls;
        node.apiCalls = entry.apiCalls;
        nodes.push_back(std::move(node));
    }
    return nodes;
}

struct GraphNode {
    uint64_t address = 0;
    std::string section;
    bool external = false;
    std::string id;
};

struct GraphEdge {
    size_t source = 0;
    size_t target = 0;
    uint64_t targetAddress = 0;
};

struct GraphData {
    std::vector<GraphNode> nodes;
    std::vector<GraphEdge> edges;
};

std::string makeNodeId(uint64_t address, size_t occurrence) {
    const std::string hex = addressHex(address);
    std::string id = "fn_" + hex.substr(2);
    if (occurrence != 0) id += "_" + std::to_string(occurrence + 1);
    return id;
}

GraphData buildGraph(const FunctionMap& map) {
    GraphData graph;
    std::map<uint64_t, size_t> addressNodes;
    std::map<uint64_t, size_t> occurrences;

    for (const auto& entry : map.entries) {
        const size_t occurrence = occurrences[entry.address]++;
        GraphNode node;
        node.address = entry.address;
        node.section = entry.section;
        node.id = makeNodeId(entry.address, occurrence);
        const size_t index = graph.nodes.size();
        if (addressNodes.find(entry.address) == addressNodes.end()) {
            addressNodes.emplace(entry.address, index);
        }
        graph.nodes.push_back(std::move(node));
    }

    for (size_t i = 0; i < map.entries.size(); ++i) {
        for (uint64_t call : map.entries[i].calls) {
            size_t target = 0;
            if (call == map.entries[i].address) {
                target = i;
            } else {
                const auto found = addressNodes.find(call);
                if (found != addressNodes.end()) {
                    target = found->second;
                } else {
                    target = graph.nodes.size();
                    GraphNode external;
                    external.address = call;
                    external.external = true;
                    external.id = makeNodeId(call, 0);
                    addressNodes.emplace(call, target);
                    graph.nodes.push_back(std::move(external));
                }
            }
            graph.edges.push_back(GraphEdge{i, target, call});
        }
    }
    return graph;
}

std::string graphNodeLabel(const GraphNode& node) {
    std::string label = addressHex(node.address);
    if (node.external) {
        label += "\n(external)";
    } else if (node.section.empty()) {
        label += "\n(no section)";
    } else {
        label += "\n" + node.section;
    }
    return label;
}

std::string dotEscape(const std::string& value) {
    const std::string clean = sanitizeUtf8(value);
    std::string out;
    for (unsigned char c : clean) {
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '"': out += "\\\""; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c == 0x7F) {
                    out.push_back(' ');
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string xmlEscape(const std::string& value) {
    const std::string clean = sanitizeUtf8(value);
    std::string out;
    for (unsigned char c : clean) {
        switch (c) {
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&apos;"; break;
            case '\t': out += "&#x9;"; break;
            case '\n': out += "&#xA;"; break;
            case '\r': out += "&#xD;"; break;
            default:
                if (c < 0x20) {
                    out += "&#xFFFD;";
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    return out;
}

std::string markdownText(const std::string& value) {
    const std::string clean = sanitizeUtf8(value);
    std::string out;
    for (unsigned char c : clean) {
        if (c < 0x20 || c == 0x7F) {
            out.push_back(' ');
            continue;
        }
        switch (c) {
            case '\\': out += "\\\\"; break;
            case '|': out += "\\|"; break;
            case '`': out += "&#96;"; break;
            case '[': out += "&#91;"; break;
            case ']': out += "&#93;"; break;
            case '&': out += "&amp;"; break;
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            default: out.push_back(static_cast<char>(c)); break;
        }
    }
    return out;
}

std::string markdownCodeSpan(const std::string& value) {
    const std::string clean = sanitizeUtf8(value);
    std::string content;
    size_t maximumBackticks = 0;
    size_t currentBackticks = 0;
    for (unsigned char c : clean) {
        if (c < 0x20 || c == 0x7F) {
            content.push_back(' ');
            currentBackticks = 0;
            continue;
        }
        content.push_back(static_cast<char>(c));
        if (c == '`') {
            ++currentBackticks;
            if (currentBackticks > maximumBackticks) {
                maximumBackticks = currentBackticks;
            }
        } else {
            currentBackticks = 0;
        }
    }
    if (content.empty()) return "`(empty)`";

    const std::string fence(maximumBackticks + 1, '`');
    if (content.front() == '`' || content.back() == '`' ||
        content.front() == ' ' || content.back() == ' ') {
        content = " " + content + " ";
    }
    return fence + content + fence;
}

std::string formatAddressList(const std::vector<uint64_t>& values) {
    if (values.empty()) return "(none)";
    std::string out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out += ", ";
        out += markdownCodeSpan(addressHex(values[i]));
    }
    return out;
}

std::string formatStringList(const std::vector<std::string>& values) {
    if (values.empty()) return "(none)";
    std::string out;
    for (size_t i = 0; i < values.size(); ++i) {
        if (i != 0) out += ", ";
        const std::string escaped = markdownText(values[i]);
        out += escaped.empty() ? "(empty)" : escaped;
    }
    return out;
}

} // namespace

std::string callGraphDot(const FunctionMap& map) {
    const GraphData graph = buildGraph(map);
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "digraph VirusSenseCallGraph {\n";
    out << "  rankdir=LR;\n";
    out << "  node [shape=box, style=rounded];\n";
    for (const auto& node : graph.nodes) {
        out << "  \"" << dotEscape(node.id) << "\" [label=\""
            << dotEscape(graphNodeLabel(node)) << "\"];\n";
    }
    for (const auto& edge : graph.edges) {
        out << "  \"" << dotEscape(graph.nodes[edge.source].id) << "\" -> \""
            << dotEscape(graph.nodes[edge.target].id) << "\";\n";
    }
    out << "}\n";
    return out.str();
}

std::string callGraphGraphML(const FunctionMap& map) {
    const GraphData graph = buildGraph(map);
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    out << "<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n";
    out << "  <key id=\"address\" for=\"node\" attr.name=\"address\" attr.type=\"string\"/>\n";
    out << "  <key id=\"section\" for=\"node\" attr.name=\"section\" attr.type=\"string\"/>\n";
    out << "  <key id=\"kind\" for=\"node\" attr.name=\"kind\" attr.type=\"string\"/>\n";
    out << "  <key id=\"targetAddress\" for=\"edge\" attr.name=\"targetAddress\" attr.type=\"string\"/>\n";
    out << "  <graph id=\"VirusSenseCallGraph\" edgedefault=\"directed\">\n";
    for (const auto& node : graph.nodes) {
        out << "    <node id=\"" << xmlEscape(node.id) << "\">\n";
        out << "      <data key=\"address\">" << xmlEscape(addressHex(node.address))
            << "</data>\n";
        out << "      <data key=\"section\">" << xmlEscape(node.section) << "</data>\n";
        out << "      <data key=\"kind\">" << (node.external ? "external" : "function")
            << "</data>\n";
        out << "    </node>\n";
    }
    for (size_t i = 0; i < graph.edges.size(); ++i) {
        const GraphEdge& edge = graph.edges[i];
        out << "    <edge id=\"e" << i << "\" source=\""
            << xmlEscape(graph.nodes[edge.source].id) << "\" target=\""
            << xmlEscape(graph.nodes[edge.target].id) << "\">\n";
        out << "      <data key=\"targetAddress\">" << xmlEscape(addressHex(edge.targetAddress))
            << "</data>\n";
        out << "    </edge>\n";
    }
    out << "  </graph>\n";
    out << "</graphml>\n";
    return out.str();
}

std::string functionMapJson(const FunctionMap& map) {
    const std::vector<ExportFunctionNode> nodes = makeExportNodes(map);
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "{\n  \"functions\": [";
    if (!nodes.empty()) out << "\n";
    for (size_t i = 0; i < nodes.size(); ++i) {
        if (i != 0) out << ",\n";
        const ExportFunctionNode& node = nodes[i];
        out << "    {\n";
        out << "      \"address\": " << addressNumber(node.address) << ",\n";
        out << "      \"section\": " << jsonString(node.section) << ",\n";
        out << "      \"calls\": ";
        appendJsonAddressArray(out, node.calls);
        out << ",\n      \"apiCalls\": ";
        appendJsonStringArray(out, node.apiCalls);
        out << "\n    }";
    }
    if (!nodes.empty()) out << "\n  ";
    out << "],\n  \"notes\": ";
    appendJsonStringArray(out, map.notes);
    out << "\n}\n";
    return out.str();
}

std::string workspaceMarkdown(const std::wstring& path, const std::string& summary,
                              const std::vector<std::string>& tabs, const FunctionMap& map) {
    const std::string pathText = wideToUtf8(path);
    const std::vector<ExportFunctionNode> nodes = makeExportNodes(map);
    std::ostringstream out;
    out.imbue(std::locale::classic());
    out << "# VirusSense workspace\n\n";
    out << "> Static export only; no sample was executed.\n\n";
    out << "- Path: " << (pathText.empty() ? "(empty path)" : markdownCodeSpan(pathText)) << "\n";
    out << "- Summary: " << (summary.empty() ? "(empty)" : markdownText(summary)) << "\n\n";

    out << "## Tabs\n\n";
    if (tabs.empty()) {
        out << "_No tabs provided._\n";
    } else {
        for (const auto& tab : tabs) {
            out << "- " << (tab.empty() ? "(empty)" : markdownText(tab)) << "\n";
        }
    }

    out << "\n## Function map\n\n";
    out << "Function entries: " << nodes.size() << "\n\n";
    if (nodes.empty()) {
        out << "_No function entries._\n";
    } else {
        out << "| Address | Section | Direct calls | API calls |\n";
        out << "|---|---|---|---|\n";
        for (const auto& node : nodes) {
            out << "| " << markdownCodeSpan(addressHex(node.address)) << " | ";
            out << (node.section.empty() ? "(none)" : markdownText(node.section)) << " | ";
            out << formatAddressList(node.calls) << " | ";
            out << formatStringList(node.apiCalls) << " |\n";
        }
    }

    out << "\n## Map notes\n\n";
    if (map.notes.empty()) {
        out << "_No map notes._\n";
    } else {
        for (const auto& note : map.notes) {
            out << "- " << (note.empty() ? "(empty)" : markdownText(note)) << "\n";
        }
    }
    return out.str();
}

} // namespace vs
