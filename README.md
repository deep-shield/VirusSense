# VirusSense

Offline static triage tool for suspicious files, written in C++17.
**Samples are never executed** — only their bytes are read, in user mode, without drivers,
and without conflicting with antivirus software. It works on Windows and Linux (with its own PE parser,
without a dependency on the Windows API).

Linux CLI build instructions: see `README-linux.md` and `scripts/build-linux.sh`.

## Screenshots

![Static analysis summary](docs/screenshots/analysis-summary.png)

![Ghidra decompilation in progress](docs/screenshots/decompiled-running.png)

![Decompiled functions](docs/screenshots/decompiled-functions.png)

## VirusTotal reference

[VirusTotal file report](https://www.virustotal.com/gui/file/559892c929d27b281990b01df28ad24222428ee4dc9e72f3a1b1baf93d1f4ea3)

Do not trust this file or this link blindly. An antivirus engine can flag a file because of a known signature or heuristic behavior, but the exact reason for this file cannot be determined from the hash alone. The detection names and details in the VirusTotal report are required. Even my assessment should not be treated as a guarantee.

## Features

| Format | Capabilities |
|---|---|
| PE (`.exe/.dll/.sys/.scr`) | DOS/COFF/optional headers, sections + entropy, imports/exports, forwarders, imphash, TLS callbacks, PDB from the debug directory, .NET CLR, overlay (including nested PE), packer hints (UPX/Themida/VMProtect/MPRESS..., RWX, EP anomalies, dynamic API resolution) |
| Scripts (`.bat/.cmd/.ps1/.py/.js/.vbs/.hta`) | ~120 dangerous patterns (encoded commands, IEX, certutil/bitsadmin/mshta/regsvr32, wmic, schtasks, registry run keys, vssadmin/wbadmin/bcdedit, AMSI bypass, Defender exclusions...), obfuscation (base64, hex, char arrays, backticks, concatenation, `%var:~n,m%`), **one-level deobfuscation**: base64 → ASCII/UTF-16LE, `0xNN` arrays, `Chr()`/`fromCharCode` chains — decoded content is scanned as text |
| Archives (`.zip/.rar/.7z`) | ZIP/ZIP64 — native central directory parser; RAR4/RAR5 — native header parsing (names, sizes, encryption, solid archives); 7z — header probe (full listing when built with libarchive). Searches for exe/scripts/nested archives, path traversal, double extensions, RTLO, ADS, zip-bomb ratio, password-protected archives. **Nothing is extracted to disk** |
| Documents (`.doc/.xls/.docm/.xlsm/.pdf/.rtf`) | CFB container + **MS-OVBA decompression of VBA** → real macro source → scanning for AutoOpen/Shell/URLDownloadToFile; OOXML: `vbaProject.bin`, external relationships (remote template injection); PDF: /OpenAction /JS /Launch /EmbeddedFile + FlateDecode stream inflation; RTF: \objupdate, Equation.3 (CVE-2017-11882 surface), hex-embedded PE |
| Other | SHA-256/MD5/imphash (without OpenSSL), Shannon entropy, ASCII/UTF-16 strings, IOCs (URLs/IPs/onion domains, Run keys, browser credential/wallet/Discord/FTP paths, LSASS/mimikatz, stratum/xmrig, ransom notes, Discord/Telegram webhooks) |

## Behavioral classification

21 rules built on capability tags (AND of OR groups): RAT, process hollowing,
keylogger, ransomware (crypto and script), winlocker, dropper, stealer, wiper,
miner, bind-shell backdoor, anti-analysis cluster, obfuscated downloader,
PDF auto-JS, macro autoexec, persistence, webhook exfiltration, LSASS theft,
packed+suspicious, weaponized archive. Each triggered rule is included in the report
with an explanation and evidence indexes.

## Scoring

The sum of evidence weights with a **cap per category** (api ≤ 45, rule ≤ 70,
script ≤ 45, doc ≤ 32, archive ≤ 26, obf ≤ 20, ioc ≤ 18, anomaly ≤ 18, pack ≤ 12...),
with the final score clamped to 0–100:

- `0–20` low · `21–50` medium · `51–80` high · `81–100` critical

The report always explains the score: a list of triggered rules, APIs, IOCs, and anomalies.

## Build

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

- Windows: MSVC (`cmake -G "Visual Studio 17 2022"`) or MinGW.
- **No mandatory external dependencies**.
- Optional: `zlib` (OOXML/PDF stream inflation), `libarchive` (full 7z/RAR listing).
  CMake finds them automatically; without them functionality degrades honestly and is marked in the report.
- Tests: `ctest --test-dir build` (unit + integration tests with synthetic samples, Python 3).

For the Visual Studio ImGui project, set the `VCPKG_ROOT` and `CAPSTONE_ROOT` environment variables
instead of using machine-specific absolute paths.

## Usage

```bash
virussense sample.exe
virussense sample.ps1 --json report.json --md report.md
virussense archive.zip --verbose --no-color
virussense file.bin --quiet            # one line: score=NN verdict=...
virussense file.bin --json -           # JSON only on stdout
```

Options: `--json <path|->`, `--md <path|->` / `--markdown <path|->`, `--html <path|->`,
`--rules <path>`, `--explain`, `--no-color`, `--verbose/-v`, `--quiet/-q`, `--no-decode`,
`--strings N`, `--min-len N` (2..4096),
`--scan-limit MB`, `--max-entries N`,
`--help`, `--version`.

Exit codes: `0` low · `1` medium · `2` high · `3` critical · `4` argument error ·
`10` I/O error · `11` file exceeds the limit. Suitable for CI/pipelines.

## Limits and security

- Input ≤ **500 MB** (larger files are rejected with code 11).
- Archives: listing only, guard 200 MB for the declared unpacked size,
  cap of 20000 entries; reading individual ZIP entries (for VBA) is limited to 8 MB.
- Core readers use bounded, checked reads; malformed input is rejected or marked incomplete. The shared JSON reader rejects nesting deeper than 64 levels. Resource limits still apply to hostile archives and decoded content.
- Strings from files are never executed; decoded layers are scanned only as text.
- Test real malware **only in an isolated VM**.
- Do not disable SAC/WDAC or modify trust stores to run this project.

## Architecture

```
src/
├── main.cpp                  # CLI, orchestration, exit codes
├── core/                     # types, bounds-reader, entropy, MD5/SHA-256,
│                             # file_type (magic+ext), strings, JSON-writer, scoring
├── intel/                    # api_db (~160 WinAPI entries with weights), rule_db (21 rules),
│                             # ioc_patterns (regex+literal, deduplication, caps)
├── parsers/                  # pe_parser, script_parser (+deobfuscation),
│                             # archive_parser (ZIP/ZIP64/RAR4/RAR5/7z),
│                             # cfb (OLE2), ovba (MS-OVBA), doc_parser
└── report/                   # console (ANSI/VT), JSON, Markdown
tests/                        # unit tests (CTest) + synthetic sample generator
```

## Known limitations

- ZIP/RAR CRC values are not verified: the parser checks structure and metadata, but not data integrity.
- PDF Flate scanning uses `stream`/`endstream` boundaries, not `/Length`; some non-standard streams may be skipped.
- Report path collision checks are not atomic when files change in parallel.
- 7z without libarchive provides header metadata only (encoded headers require a codec).
- .NET: CLR metadata is read, but IL bodies are not disassembled.
- ELF/Mach-O: strings/IOCs only.
- imphash is an approximation of Mandiant: ordinals are not resolved to names.
- Capstone disassembler, YARA, and VirusTotal-by-hash are in the roadmap, not in this build.

## Roadmap

1. Capstone: basic EP disassembly + RWX stub search.
2. YARA rules (optional engine).
3. VirusTotal lookup by SHA-256 (separate opt-in flag, network disabled by default).
4. GUI / batch mode, directory scanning.

## ImGui + Capstone viewer (Windows)

- `VirusSenseImGui.vcxproj` is a separate target; the existing CLI and Win32 GUI remain available.
- Build `VirusSense.sln` with Visual Studio, platform `x64`, configuration `Release`.
- The resulting files are `build-vs/Release/virussense.exe` and `build-vs/Release/virussense_imgui.exe`.
- The ImGui window runs the shared analyzer in-process and reads its JSON report from a temporary file. It does not launch a child `virussense.exe`, so application-control policy for a separate CLI binary does not block the Analyze action. The console target remains available as `virussense.exe`.
- The Inspection tabs are populated from the JSON report. The Code tab statically decodes x86/x64 executable sections with Capstone 5.0.6 and provides a section selector; the analyzed file is never executed.
- The Code tab also displays UTF-8, UTF-16LE and UTF-16BE text scripts, with an ASCII case-insensitive line filter. Text display is capped at 16 MiB and reports when truncated.
- Each disassembly is bounded to 4 MiB of code, 200000 instructions, and approximately 4 MiB of text output. At most 256 executable sections are listed. This is disassembly, not source-code recovery.
- The Functions tab provides an approximate RVA call map with direct calls/jumps, resolvable IAT API names, incoming/outgoing references, range-aware string xrefs, and static hints for anti-debugging, dynamic API resolution, possible XOR loops, and injection API sequences. The Graph tab renders the selected function's local call graph, including root and self-edges. These are heuristic views, not a full control-flow graph or a decompiler. The separate Decompiled tab uses the official Ghidra headless engine; libghidra and deglyph are not used.
- Rebuilding an executable invalidates its Authenticode signature. Sign the final build through your normal organizational process before runtime testing; do not disable SAC/WDAC or add exclusions.
- ImGui 1.93.1 uses the Win32 and DirectX 11 backends. Automated execution can be blocked by Windows Application Control; do not disable SAC/WDAC or change trust settings to run it.

## ImGui workspace UI

- The header displays an avatar through WIC and a DirectX 11 shader resource view. A generic placeholder is included in `assets/avatar.jpg`; replace it with your own image if desired. The JPEG is embedded as `RCDATA` resource 101 in `virussense_imgui.exe` by `resources.rc`.
- The build also copies the avatar into `build-vs/<Configuration>/assets/`; the external asset is a fallback when the embedded resource cannot be decoded.
- The **Settings** button provides avatar visibility and dark/light theme controls. The dark theme uses Discord-inspired slate and blurple accents; it is not a Discord clone.
- If the image cannot be loaded, the header falls back to initials instead of failing.
- In-process analyzer failures include the exit code and, when available, JSON parsing diagnostics in a font-safe English format.
- Replace the placeholder avatar with your own image if desired, and ensure you have distribution rights before publishing it.

## Ghidra pseudocode and embedded avatar (Windows)

- The **Decompiled** tab invokes the official Ghidra 11.4.2 headless analyzer as an external engine. Ghidra is Apache-2.0 licensed; this is not a libghidra integration or a complete Ghidra clone.
- Java 21 is required. The tested local installation is `tools/ghidra` beside the project. For another installation, set `VIRUSSENSE_GHIDRA_HOME` or enter **Settings -> Ghidra home (optional)**. The expected file is `support/analyzeHeadless.bat` below that directory. The C++ loader starts `java.exe` directly with `-Djava.system.class.loader=ghidra.GhidraClassLoader`; it does not invoke `cmd.exe` or a shell batch file.
- `ghidra_scripts/DecompileVirusSense.java` is copied next to the ImGui executable during the build. The loader also checks the project script directory. The script emits an explicit `VirusSense-Status: OK` or `VirusSense-Status: ERROR` prefix; the C++ loader accepts pseudocode only after validating that status and exposes diagnostics in the tab.
- Select a PE file, press **Analyze**, open **Decompiled**, and press **Decompile selected** or **Decompile all**. The worker runs in the background so the UI remains responsive. Selected mode uses the function RVA from the current code map; if Ghidra finds only a containing function, the output explicitly reports its actual entry RVA.
- A successful import creates a reusable temporary Ghidra project keyed by sample path/hash and Ghidra home/script identity. Repeated work on the same sample uses `-process ... -noanalysis` instead of importing it again. Failed or changed work is discarded, and the reusable project is removed during application shutdown.
- The export is capped at 80 functions by default, 30 seconds per function, a 300000 ms process timeout, 4 MiB of script output, and an 8 MiB GUI display buffer. Truncation and errors are shown in the tab.
- Ghidra imports the sample as data for static analysis. The sample is never executed. Pseudocode can contain incomplete names, types, and control flow; review it before drawing conclusions.
- The avatar is embedded in the exe as a Windows resource. Keep the external `assets/avatar.jpg` only as a fallback. Ensure you have distribution rights before publishing either form.
- Rebuilding invalidates Authenticode signatures. Use your normal signing process and do not disable SAC/WDAC or change trust settings to run an unsigned candidate.

## ImGui analysis workspace: Graph, Diff, caching, and cancellation

- **Code**, **Functions**, and **Decompiled** are synchronized by the selected function RVA and PE section index. Changing the primary file or reloading the code map invalidates the old map and decompilation job; stale worker completions are discarded.
- **String references** are filtered to the selected function range before the 256-reference cap is applied. The UI shows up to 32 references and reports truncation. RIP-relative, absolute, and immediate operands are heuristic candidates; unresolved indirect references are not invented.
- **Graph** is a local, approximate call-graph view. It includes edges from the root and explicit self-call loops. The separate **CFG** tab shows approximate basic blocks and direct/conditional/fallthrough edges; neither view is a complete CFG or source-code recovery.
- **Diff** performs a semantic comparison of two JSON reports produced by the same analyzer, including hashes, verdict, entry point/image base, imports, sections, strings sample, rules, behaviors, IOCs, evidence, archive entries, and macro modules. It is not a complete binary or pseudocode diff.
- Analysis, diff, Ghidra, and cross-function xref work run in background workers. Cancellation is cooperative and is checked during long parser/string/IOC phases and while waiting for analyzer serialization. Closing the window joins the workers. The xref worker uses an independent document snapshot, supports **Cancel xref search**, discards results from stale file/map generations, and verifies the content hash again before publishing successful entries.
- Analysis cache identity includes the content SHA-256, full path, file name, extension, and analyzer options. Reports are accepted only when their file identity and SHA-256 match the analyzed snapshot. Decompile cache identity additionally includes the function RVA, Ghidra home, script path/hash, and engine limits. Changing file contents requires a new analysis or decompilation.
- The analyzer remains static-only: samples are read as bytes and are never executed. Pseudocode and heuristic hints require manual verification.
- Building all targets does not guarantee that Windows will permit execution. Application Control can block generated binaries; do not disable SAC/WDAC, add exclusions, or change trust stores to work around that policy.

## Advanced static workspace (CFG, xrefs, export, clustering, bookmarks)

- **CFG** builds an approximate basic-block graph for the selected function from bounded Capstone disassembly. It records direct branch, conditional branch, and fallthrough edges. Indirect jumps, overlapping function ranges, malformed input, and instruction/block limits can make the graph partial; notes are shown in the tab.
- **Xrefs** searches string references across all approximate function ranges in one pass per section. It also searches function-map entries for API names, RVAs, and direct calls. The all-function search has a global 200000-instruction budget and a 1024-result cap; the view shows at most 128 string matches and 64 map matches. Results are heuristic and require manual verification.
- **Export** offers call-graph DOT, call-graph GraphML, function-map JSON, raw analyzer JSON, and a Markdown workspace report through a save dialog. Export verifies volume/file identity, protects against path aliases and hardlinks, and uses temporary-file replacement. It never intentionally overwrites the input sample. DOT/GraphML include direct calls and self-edges; JSON/Markdown are static exports, not executable content.
- **Cluster** collects up to 64 analyzed samples in the current workspace. It uses exact SHA-256 duplicates, nonempty equal imphash, and conservative Jaccard thresholds (imports 0.80, sections 0.85, strings 0.75) with deterministic connected components. Clusters are triage hints, not proof of malware family or verdict.
- **Bookmarks** saves function RVA, sample path/hash, and a note in `%LOCALAPPDATA%\VirusSense\bookmarks.json`. The file is limited to 1024 entries, 4096 bytes per note, and 64 MiB of serialized JSON. Loading requires a nonempty valid path, a 64-character SHA-256, an exact non-negative integer RVA literal, and valid UTF-8 notes. The file is replaced atomically. **Open** verifies the saved content hash, reanalyzes the sample, and selects the saved function when it is present.
- All new analysis remains static-only. No sample is executed, and no SAC/WDAC bypass, trust-store change, libghidra integration, or external publication is part of these features.

## Research Workspace 2.0 (offline and local-only)

- The existing offline analyzer and local WinAPI signature database are preserved. No network service is required, and samples are never executed.
- **Custom rules:** use `--rules <path>` with a JSON file containing a `rules` array. Each rule has a unique `custom:` ID (8-256 bytes), `family`, `description`, `weight`, `severity`, nonempty `any_of` tag groups, and `min_evidence` from 1 to the group count. Limits are 1 MiB input, 256 rules, 32 groups per rule, 16 tags per group, and 256 bytes per tag. Empty groups, zero `min_evidence`, output-path collisions, and evaluation-budget exhaustion are rejected; partial custom results are never scored or cached. Custom hits are appended after built-in rules and are included in scoring.
- **Behavior map:** JSON reports include a deterministic `behavior_map` with heuristic technique-style labels, tactics, and evidence references. These are triage hints, not official ATT&CK attribution.
- **Deep PE inspection:** an additional bounded pass checks relocation, debug/PDB, TLS callback, and Authenticode directory structures and appends notes/evidence without executing the sample.
- **HTML reports:** use `--html <path>` in the CLI or **Export -> Export HTML report** in ImGui. Reports are self-contained, use inline CSS, escape dynamic text, include bounded script/archive/document sections when present, and make no external requests.
- **Multi-sample workspace:** the **Workspace** tab supports Add current, Scan folder, Save, Reload, Clear, Open, Set compare, Remove, progress, and cancellation. Folder scans are capped at 4096 visited entries and 64 paths per job. Metadata is stored in `%LOCALAPPDATA%\VirusSense\workspace.json` (64 samples, 64 MiB cap); raw JSON is not persisted. Open verifies the saved SHA-256 before reanalysis.
- **UI preferences:** `%LOCALAPPDATA%\VirusSense\ui_preferences.json` stores avatar/theme/Ghidra/rules settings, up to 32 recent files, and up to 32 profiles. Failed loads are fail-closed and never overwrite valid saved data.
- **Navigation and productivity:** Ctrl+K opens the command palette. Graph and CFG filters reduce displayed nodes/edges and report caps. Decompiled provides pseudocode filtering, a function index with containing-function fallback, scrolling, and pseudocode export.
- **Tests:** CMake builds `vs_research_tests` for custom rules, full behavior-map determinism, deep-PE idempotence, HTML escaping and sections, JSON nesting limits, workspace round-trip, and deterministic malformed-input fuzzing. Integration tests also cover `--rules`, `behavior_map`, `--html`, and rules/output/input path collisions.

## Analysis Intelligence 2.0 (offline and local-only)

- **Rule intelligence:** custom rules now receive lint checks for duplicate tags, insufficient distinct tags and duplicate signatures, plus assignment-aware dry-run coverage and matched evidence counts.
- **Score explanations:** Understanding Mode explains category contributions and raw-versus-capped scoring in plain language.
- **Deep PE:** bounded delay-import and exception-directory inspection complements the existing relocation, debug, TLS and Authenticode passes.
- **Plain-language diff:** semantic report comparison explains heuristic score/category changes without claiming proof of intent or safety.
- **Documentation:** see `docs/analysis-intelligence-2.md`; the 115-item roadmap remains a planning backlog, not a completion claim.

## Understanding Mode 1.0 (offline and local-only)

- **Plain language for every analyst:** the deterministic `understanding` object explains the current verdict, confidence, evidence, limitations, and safe next steps without executing the sample or contacting a service.
- **CLI:** use `--explain` for a plain-text explanation. It cannot be combined with a stdout JSON/Markdown/HTML report.
- **Reports:** JSON, self-contained HTML, and Markdown include the Understanding Mode section while preserving the original technical evidence.
- **ImGui:** the **Plain language** checkbox enables the **Understand** tab; **Export -> Export plain-language report** writes UTF-8 text. Explanations are invalidated when the file or custom rules change.
- **Accuracy:** confidence describes evidence availability, not a probability of safety. Static analysis can miss packed or dynamic behavior; a low score is not a guarantee.
- **Documentation:** see `docs/understanding-mode.md` for the delivered batch and `docs/roadmap-115.md` for the 115-item planning backlog. Backlog items are not completion claims.

## License

MIT. Tool for defense and research; a static score is not a verdict,
verify findings before taking action.
