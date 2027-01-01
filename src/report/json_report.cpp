#include "report/json_report.hpp"
#include "core/json.hpp"
#include "intel/behavior_map.hpp"
#include "intel/understanding.hpp"

namespace vs {

namespace {

void writeStringsArray(JsonWriter& j, const std::vector<std::string>& v) {
    j.beginArray();
    for (const auto& s : v) j.valueString(s);
    j.endArray();
}

void writePe(JsonWriter& j, const PeInfo& pe) {
    j.beginObject();
    j.field("valid", pe.valid);
    j.field("error", pe.error);
    j.field("machine", pe.machine);
    j.field("machine_name", pe.machineName);
    j.field("timestamp", pe.timestamp);
    j.field("timestamp_utc", pe.timestampUtc);
    j.field("characteristics", pe.characteristics);
    j.field("dll_characteristics", pe.dllCharacteristics);
    j.field("subsystem", pe.subsystem);
    j.field("subsystem_name", pe.subsystemName);
    j.field("image_base", pe.imageBase);
    j.field("entry_point_rva", pe.entryPointRva);
    j.field("size_of_image", pe.sizeOfImage);
    j.field("size_of_headers", pe.sizeOfHeaders);
    j.field("pe32plus", pe.pe32plus);
    j.field("aslr", pe.aslr);
    j.field("dep", pe.dep);
    j.field("cfg", pe.cfg);
    j.field("dotnet", pe.dotNet);
    j.field("clr_version", pe.clrVersion);
    j.field("tls_callbacks", pe.tlsCallbacks);
    j.field("overlay_size", pe.overlaySize);
    j.field("overlay_entropy", pe.overlayEntropy);
    j.field("pdb_path", pe.pdbPath);
    j.field("imphash", pe.imphash);
    j.field("rich_header", pe.richHeader);
    j.key("sections");
    j.beginArray();
    for (const auto& s : pe.sections) {
        j.beginObject();
        j.field("name", s.name);
        j.field("virtual_size", s.vsize);
        j.field("virtual_address", s.vaddr);
        j.field("raw_size", s.rawsize);
        j.field("raw_pointer", s.rawptr);
        j.field("characteristics", s.chars);
        j.field("entropy", s.entropy);
        j.field("executable", s.exec);
        j.field("writable", s.write);
        j.field("readable", s.read);
        j.key("flags");
        writeStringsArray(j, s.flags);
        j.endObject();
    }
    j.endArray();
    j.key("imports");
    j.beginArray();
    for (const auto& i : pe.imports) {
        j.beginObject();
        j.field("dll", i.dll);
        j.key("functions");
        writeStringsArray(j, i.funcs);
        j.endObject();
    }
    j.endArray();
    j.key("exports");
    writeStringsArray(j, pe.exports);
    j.field("export_name", pe.exportName);
    j.key("notes");
    writeStringsArray(j, pe.notes);
    j.endObject();
}

void writeScript(JsonWriter& j, const ScriptInfo& s) {
    j.beginObject();
    j.field("language", s.language);
    j.field("line_count", s.lineCount);
    j.field("entropy", s.entropy);
    j.field("scan_truncated", s.scanTruncated);
    j.field("decoded_layers", s.decodedLayers);
    j.key("decoded_notes");
    writeStringsArray(j, s.decodedNotes);
    j.key("commands");
    writeStringsArray(j, s.commands);
    j.endObject();
}

void writeArchive(JsonWriter& j, const ArchiveInfo& a) {
    j.beginObject();
    j.field("format", a.format);
    j.field("listing_complete", a.listingComplete);
    j.field("encrypted", a.encrypted);
    j.field("solid", a.solid);
    j.field("total_uncompressed", a.totalUncompressed);
    j.field("nested_count", a.nestedCount);
    j.field("executable_count", a.execCount);
    j.field("script_count", a.scriptCount);
    j.field("has_vba", a.hasVba);
    j.field("is_ooxml", a.isOoxml);
    j.key("entries");
    j.beginArray();
    for (const auto& e : a.entries) {
        j.beginObject();
        j.field("name", e.name);
        j.field("size", e.size);
        j.field("compressed_size", e.compSize);
        j.field("method", e.method);
        j.field("crc", e.crc);
        j.field("encrypted", e.encrypted);
        j.field("directory", e.directory);
        j.field("name_entropy", e.nameEntropy);
        j.key("flags");
        writeStringsArray(j, e.flags);
        j.endObject();
    }
    j.endArray();
    j.key("notes");
    writeStringsArray(j, a.notes);
    j.endObject();
}

void writeDoc(JsonWriter& j, const DocInfo& d) {
    j.beginObject();
    j.field("kind", d.kind);
    j.key("macro_modules");
    writeStringsArray(j, d.macroModules);
    j.key("auto_exec");
    writeStringsArray(j, d.autoExec);
    j.key("macro_snippets");
    writeStringsArray(j, d.macroSnippets);
    j.key("streams");
    writeStringsArray(j, d.streams);
    j.key("pdf_flags");
    writeStringsArray(j, d.pdfFlags);
    j.key("rtf_flags");
    writeStringsArray(j, d.rtfFlags);
    j.key("external_targets");
    writeStringsArray(j, d.externalTargets);
    j.key("notes");
    writeStringsArray(j, d.notes);
    j.endObject();
}

} // namespace

std::string buildJsonReport(const AnalysisResult& r) {
    JsonWriter j;
    j.beginObject();

    j.key("tool");
    j.beginObject();
    j.field("name", "VirusSense");
    j.field("version", kVersion);
    j.field("schema", "1.0");
    j.field("mode", "offline-static");
    j.endObject();

    j.key("analysis");
    j.beginObject();
    j.field("started_utc", r.startedUtc);
    j.field("duration_ms", r.durationMs);
    j.key("options");
    j.beginObject();
    j.field("min_string_len", r.opts.minStringLen);
    j.field("max_strings", r.opts.maxStrings);
    j.field("script_scan_limit", r.opts.scriptScanLimit);
    j.field("decode_layers", r.opts.decodeLayers);
    j.field("max_archive_entries", r.opts.maxArchiveEntries);
    j.field("custom_rules_path", r.opts.customRulesPath);
    j.field("custom_rules_sha256", r.opts.customRulesSha256);
    j.endObject();
    j.endObject();

    j.key("file");
    j.beginObject();
    j.field("path", r.file.path);
    j.field("name", r.file.name);
    j.field("extension", r.file.extension);
    j.field("size", r.file.size);
    j.field("md5", r.file.md5);
    j.field("sha256", r.file.sha256);
    j.field("type", r.file.type);
    j.field("type_label", r.file.typeLabel);
    j.field("script_lang", r.file.scriptLang);
    j.field("extension_mismatch", r.file.extensionMismatch);
    j.field("entropy", r.file.entropy);
    j.endObject();

    j.key("verdict");
    j.beginObject();
    j.field("score", r.score);
    j.field("level", r.verdict);
    j.key("behaviors");
    writeStringsArray(j, r.behaviors);
    j.key("breakdown");
    j.beginObject();
    j.field("raw_points", r.breakdown.raw);
    j.key("capped_by_kind");
    j.beginObject();
    for (const auto& kv : r.breakdown.cappedByKind) j.field(kv.first, kv.second);
    j.endObject();
    j.field("total", r.breakdown.total);
    j.endObject();
    j.endObject();

    j.key("pe");
    if (r.pe) writePe(j, *r.pe); else j.valueNull();
    j.key("script");
    if (r.script) writeScript(j, *r.script); else j.valueNull();
    j.key("archive");
    if (r.archive) writeArchive(j, *r.archive); else j.valueNull();
    j.key("doc");
    if (r.doc) writeDoc(j, *r.doc); else j.valueNull();

    j.key("iocs");
    j.beginArray();
    for (const auto& i : r.iocs) {
        j.beginObject();
        j.field("kind", i.kind);
        j.field("value", i.value);
        j.field("source", i.source);
        j.endObject();
    }
    j.endArray();

    j.key("strings");
    j.beginObject();
    j.field("count", r.stringCount);
    j.key("sample");
    j.beginArray();
    for (const auto& s : r.stringsSample) {
        j.beginObject();
        j.field("offset", s.offset);
        j.field("value", s.value);
        j.field("wide", s.wide);
        j.endObject();
    }
    j.endArray();
    j.endObject();

    j.key("evidence");
    j.beginArray();
    for (size_t i = 0; i < r.evidence.size(); ++i) {
        const auto& e = r.evidence[i];
        j.beginObject();
        j.field("id", i);
        j.field("source", e.source);
        j.field("kind", e.kind);
        j.field("title", e.title);
        j.field("detail", e.detail);
        j.field("weight", e.weight);
        j.field("severity", severityName(e.severity));
        j.key("tags");
        writeStringsArray(j, e.tags);
        j.endObject();
    }
    j.endArray();

    j.key("rules");
    j.beginArray();
    for (const auto& hit : r.rules) {
        j.beginObject();
        j.field("id", hit.id);
        j.field("family", hit.family);
        j.field("description", hit.description);
        j.field("weight", hit.weight);
        j.field("severity", severityName(hit.severity));
        j.key("evidence");
        j.beginArray();
        for (size_t idx : hit.evidence) j.valueUint(idx);
        j.endArray();
        j.endObject();
    }
    j.endArray();

    j.key("behavior_map");
    j.beginArray();
    const std::vector<BehaviorMapping> behaviorMap = buildBehaviorMap(r);
    for (const auto& mapping : behaviorMap) {
        j.beginObject();
        j.field("id", mapping.id);
        j.field("name", mapping.name);
        j.field("tactic", mapping.tactic);
        j.key("evidence");
        writeStringsArray(j, mapping.evidence);
        j.endObject();
    }
    j.endArray();

    j.key("understanding");
    const UnderstandingReport understanding = buildUnderstandingReport(r);
    j.beginObject();
    j.field("headline", understanding.headline);
    j.field("file_name", understanding.fileName);
    j.field("plain_verdict", understanding.plainVerdict);
    j.field("confidence", understanding.confidence);
    j.field("confidence_label", understanding.confidenceLabel);
    j.key("reasons");
    writeStringsArray(j, understanding.reasons);
    j.key("uncertainties");
    writeStringsArray(j, understanding.uncertainties);
    j.key("next_steps");
    writeStringsArray(j, understanding.nextSteps);
    j.key("score_explanations");
    writeStringsArray(j, understanding.scoreExplanations);
    j.key("rule_issues");
    j.beginArray();
    for (const auto& issue : understanding.ruleIssues) {
        j.beginObject();
        j.field("rule", issue.ruleIndex);
        j.field("id", issue.id);
        j.field("code", issue.code);
        j.field("message", issue.message);
        j.endObject();
    }
    j.endArray();
    j.key("rule_coverage");
    j.beginArray();
    size_t matchedRules = 0;
    for (const auto& coverage : r.ruleCoverage) {
        if (coverage.matched) ++matchedRules;
    }
    for (const auto& coverage : understanding.ruleCoverage) {
        j.beginObject();
        j.field("rule", coverage.ruleIndex);
        j.field("id", coverage.id);
        j.field("matched", coverage.matched);
        j.field("matched_evidence", coverage.matchedEvidence);
        j.endObject();
    }
    j.endArray();
    j.field("matched_rules", matchedRules);
    j.key("findings");
    j.beginArray();
    for (const auto& finding : understanding.findings) {
        j.beginObject();
        j.field("id", finding.evidenceId);
        j.field("title", finding.title);
        j.field("explanation", finding.explanation);
        j.field("detail", finding.detail);
        j.field("weight", finding.weight);
        j.field("severity", finding.severity);
        j.endObject();
    }
    j.endArray();
    j.endObject();

    j.key("limitations");
    writeStringsArray(j, r.limitations);

    j.endObject();
    return j.str();
}

} // namespace vs
