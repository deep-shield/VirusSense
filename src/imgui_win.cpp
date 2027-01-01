#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commdlg.h>
#include <d3d11.h>
#include <wincodec.h>
#include <shlobj.h>
#include <objbase.h>

#define IMGUI_DEFINE_MATH_OPERATORS
#include <imgui.h>
#include <imgui_impl_win32.h>
#include <imgui_impl_dx11.h>

#include "analysis_runner.hpp"
#include "bookmarks.hpp"
#include "workspace.hpp"
#include "ui_preferences.hpp"
#include "cli_api.hpp"
#include "code_view.hpp"
#include "core/hashing.hpp"
#include "core/types.hpp"
#include "decompiler.hpp"
#include "diff.hpp"
#include "disasm.hpp"
#include "export.hpp"
#include "cluster.hpp"
#include "gui_inspect.hpp"
#include "gui_json.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cwchar>
#include <filesystem>
#include <iomanip>
#include <initializer_list>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <set>
#include <string>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>
#include <cstring>

using vs::GuiJsonValue;
using vs::parseGuiJson;

static ID3D11Device* g_device = nullptr;
static ID3D11DeviceContext* g_context = nullptr;
static IDXGISwapChain* g_swapChain = nullptr;
static ID3D11RenderTargetView* g_renderTarget = nullptr;
static UINT g_resizeWidth = 0;
static UINT g_resizeHeight = 0;
static bool g_swapChainOccluded = false;
static ID3D11ShaderResourceView* g_avatarView = nullptr;
static bool g_comInitialized = false;
static bool g_showAvatar = true;
static bool g_lightTheme = false;
static bool g_settingsOpen = false;
static std::string g_exportMessage;
static std::string g_exportError;
static std::vector<vs::SampleFingerprint> g_clusterSamples;
static std::vector<vs::SampleCluster> g_clusters;
static std::string g_clusterMessage;
static std::vector<vs::Bookmark> g_bookmarks;
static bool g_bookmarksLoaded = false;
static char g_bookmarkNote[512] = {};
static std::string g_bookmarkMessage;
static uint64_t g_pendingFunctionRva = 0;
static std::string g_pendingBookmarkHash;
static bool g_hasPendingFunction = false;
static bool g_preferencesLoaded = false;
static bool g_preferencesLoadFailed = false;
static std::vector<std::wstring> g_recentFiles;
static std::vector<vs::UiProfile> g_profiles;
static std::string g_preferencesMessage;
static char g_profileName[128] = {};
static bool g_commandPaletteOpen = false;
static char g_commandQuery[256] = {};
static char g_graphFilter[256] = {};
static char g_cfgFilter[256] = {};
static char g_decompiledSearch[256] = {};
static size_t g_decompiledScrollLine = std::numeric_limits<size_t>::max();
static std::string g_decompiledNavigationMessage;
static char g_customRulesPathUtf8[32768] = {};
static std::vector<vs::WorkspaceSample> g_workspaceSamples;
static std::mutex g_workspaceMutex;
static std::thread g_workspaceThread;
static std::atomic<bool> g_workspaceRunning{false};
static std::atomic<uint64_t> g_workspaceGeneration{0};
static std::shared_ptr<std::atomic<bool>> g_workspaceCancellation;
static size_t g_workspaceTotal = 0;
static size_t g_workspaceCompleted = 0;
static std::string g_workspaceMessage;
static bool g_workspaceLoaded = false;
static bool g_workspaceLoadFailed = false;

static char g_filePath[32768] = {};
static std::wstring g_codePath;
static std::string g_codeHash;
static uint64_t g_codeGeneration = 0;
static std::atomic<uint64_t> g_fileGeneration{0};
static std::string g_summary = "Select a file and press Analyze.";
static bool g_understandingMode = true;
static bool g_understandingResultValid = false;
static std::string g_understandingText = "Run Analyze to generate a plain-language explanation.";
static std::vector<std::string> g_tabs(8, g_summary);
static vs::PeCodeDocument g_peCode;
static bool g_codeIsPe = false;
static bool g_codeHasText = false;
static bool g_codeTruncated = false;
static size_t g_selectedSection = 0;
static std::string g_codeRaw = "Run analysis to populate the code view.";
static std::string g_codeFiltered = g_codeRaw;
static std::string g_codeFilterApplied;
static size_t g_codeMatchCount = 0;
static bool g_codeFilterDirty = true;
static char g_codeSearch[256] = {};
static vs::FunctionMap g_functionMap;
static size_t g_selectedFunction = 0;
static size_t g_xrefSection = std::numeric_limits<size_t>::max();
static size_t g_xrefFunction = std::numeric_limits<size_t>::max();
static std::vector<vs::StringXref> g_stringXrefs;
static bool g_xrefsDirty = true;
static bool g_xrefsTruncated = false;
static vs::FunctionCfg g_functionCfg;
static size_t g_cfgFunction = std::numeric_limits<size_t>::max();
static bool g_cfgDirty = true;
static std::vector<vs::StringXref> g_allStringXrefs;
static bool g_allXrefsDirty = true;
static bool g_allXrefsTruncated = false;
static std::string g_allXrefsError;
static std::thread g_allXrefsThread;
static std::atomic<bool> g_allXrefsRunning{false};
static std::atomic<uint64_t> g_allXrefsGeneration{0};
static std::shared_ptr<std::atomic<bool>> g_allXrefsCancellation;
static std::mutex g_allXrefsMutex;
struct AllXrefsWorkerResult {
    uint64_t generation = 0;
    std::wstring path;
    std::string hash;
    std::vector<vs::StringXref> entries;
    bool truncated = false;
    std::string error;
};
static AllXrefsWorkerResult g_allXrefsWorkerResult;
static char g_xrefSearch[256] = {};

static char g_ghidraHome[32768] = {};
static std::wstring g_customRulesPath;
static std::string g_decompiledText = "Select a PE file and press Decompile.";
static std::string g_decompiledError;
static std::string g_decompiledDiagnostics;
static bool g_decompiledTruncated = false;
static std::atomic<bool> g_decompileRunning{false};
static std::atomic<uint64_t> g_decompileGeneration{0};
static std::mutex g_decompileMutex;
static std::thread g_decompileThread;
static std::map<std::string, vs::GhidraDecompileResult> g_decompileCache;
static bool g_decompiledFromCache = false;

static std::thread g_analysisThread;
static std::atomic<bool> g_analysisRunning{false};
static std::atomic<uint64_t> g_analysisGeneration{0};
static std::mutex g_analysisMutex;
static vs::AnalysisRunResult g_analysisResult;
static std::wstring g_analysisSamplePath;
static uint64_t g_analysisResultGeneration = 0;
static vs::AnalysisCancellationToken g_analysisCancellation;

static char g_diffPath[32768] = {};
static std::thread g_diffThread;
static std::atomic<bool> g_diffRunning{false};
static std::atomic<uint64_t> g_diffGeneration{0};
static std::mutex g_diffMutex;
static vs::AnalysisCancellationToken g_diffCancellation;
static std::string g_diffText = "Select a comparison file and press Compare.";
static std::string g_diffError;

static bool createDeviceD3D(HWND window);
static void cleanupDeviceD3D();
static void createRenderTarget();
static void cleanupRenderTarget();
static LRESULT WINAPI wndProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam);

static std::wstring utf8ToWide(const std::string& text) {
    if (text.empty()) return {};
    const int inputSize = static_cast<int>(text.size());
    int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), inputSize,
                                     nullptr, 0);
    UINT codePage = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    if (needed <= 0) {
        codePage = CP_ACP;
        flags = 0;
        needed = MultiByteToWideChar(codePage, flags, text.data(), inputSize, nullptr, 0);
    }
    if (needed <= 0) return {};
    std::wstring result(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(codePage, flags, text.data(), inputSize, result.data(), needed);
    return result;
}

static std::string wideToUtf8(const std::wstring& text) {
    if (text.empty()) return {};
    const int inputSize = static_cast<int>(text.size());
    const int needed = WideCharToMultiByte(CP_UTF8, 0, text.data(), inputSize,
                                           nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string result(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, text.data(), inputSize, result.data(), needed,
                        nullptr, nullptr);
    return result;
}

static bool hashFileForCache(const std::wstring& path, std::string& hash,
                             const std::atomic<bool>* cancellation = nullptr) {
    hash.clear();
    if (cancellation && cancellation->load()) return false;
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart < 0 ||
        static_cast<uint64_t>(size.QuadPart) > 500ull * 1024u * 1024u) {
        CloseHandle(file);
        return false;
    }
    vs::Sha256 sha;
    uint8_t buffer[64 * 1024];
    for (;;) {
        if (cancellation && cancellation->load()) {
            CloseHandle(file);
            hash.clear();
            return false;
        }
        DWORD received = 0;
        if (!ReadFile(file, buffer, static_cast<DWORD>(sizeof(buffer)), &received, nullptr)) {
            CloseHandle(file);
            return false;
        }
        if (received == 0) break;
        sha.update(buffer, received);
    }
    CloseHandle(file);
    hash = sha.finalHex();
    return !hash.empty();
}

static std::string lowerHex(std::string value) {
    for (char& c : value) {
        if (c >= 'A' && c <= 'F') c = static_cast<char>(c - 'A' + 'a');
    }
    return value;
}

static bool workspaceContentMatches(const std::wstring& path, const std::string& expectedHash) {
    if (path.empty() || expectedHash.empty()) return false;
    std::string actualHash;
    return hashFileForCache(path, actualHash) && lowerHex(actualHash) == lowerHex(expectedHash);
}

static bool currentWorkspaceContentMatches() {
    return workspaceContentMatches(utf8ToWide(g_filePath), g_codeHash);
}

static std::wstring getModuleDirectory() {
    wchar_t modulePath[MAX_PATH + 1];
    const DWORD length = GetModuleFileNameW(nullptr, modulePath, MAX_PATH);
    if (length == 0 || length >= MAX_PATH) return {};
    std::wstring path(modulePath, length);
    const size_t slash = path.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return {};
    path.resize(slash);
    return path;
}

static std::wstring findAvatarPath() {
    const std::wstring directory = getModuleDirectory();
    if (directory.empty()) return {};
    const std::wstring local = directory + L"\\assets\\avatar.jpg";
    if (GetFileAttributesW(local.c_str()) != INVALID_FILE_ATTRIBUTES) return local;
    const std::wstring project = directory + L"\\..\\..\\assets\\avatar.jpg";
    if (GetFileAttributesW(project.c_str()) != INVALID_FILE_ATTRIBUTES) return project;
    return {};
}

template <typename T>
static void releaseCom(T*& pointer) {
    if (pointer) {
        pointer->Release();
        pointer = nullptr;
    }
}

static bool createEmbeddedAvatarDecoder(IWICImagingFactory* factory,
                                        IWICBitmapDecoder** decoder,
                                        IStream** stream) {
    *decoder = nullptr;
    *stream = nullptr;

    HMODULE module = GetModuleHandleW(nullptr);
    HRSRC resource = FindResourceW(module, MAKEINTRESOURCEW(101), RT_RCDATA);
    if (!resource) return false;
    const DWORD size = SizeofResource(module, resource);
    HGLOBAL source = LoadResource(module, resource);
    if (size == 0 || !source) return false;
    const void* sourceData = LockResource(source);
    if (!sourceData) return false;

    HGLOBAL copy = GlobalAlloc(GMEM_MOVEABLE, static_cast<SIZE_T>(size));
    if (!copy) return false;
    void* copyData = GlobalLock(copy);
    if (!copyData) {
        GlobalFree(copy);
        return false;
    }
    std::memcpy(copyData, sourceData, size);
    GlobalUnlock(copy);

    IStream* localStream = nullptr;
    HRESULT hr = CreateStreamOnHGlobal(copy, TRUE, &localStream);
    if (FAILED(hr)) {
        GlobalFree(copy);
        return false;
    }

    IWICBitmapDecoder* localDecoder = nullptr;
    hr = factory->CreateDecoderFromStream(localStream, nullptr,
                                          WICDecodeMetadataCacheOnLoad, &localDecoder);
    if (FAILED(hr)) {
        if (localDecoder) localDecoder->Release();
        localStream->Release();
        return false;
    }
    *decoder = localDecoder;
    *stream = localStream;
    return true;
}

static bool loadAvatarTexture() {
    if (g_avatarView) return true;
    if (!g_device) return false;
    const std::wstring path = findAvatarPath();

    if (!g_comInitialized) {
        const HRESULT comResult = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED |
                                                   COINIT_DISABLE_OLE1DDE);
        if (FAILED(comResult) && comResult != RPC_E_CHANGED_MODE) return false;
        if (SUCCEEDED(comResult)) g_comInitialized = true;
    }

    IWICImagingFactory* factory = nullptr;
    IWICBitmapDecoder* decoder = nullptr;
    IStream* embeddedStream = nullptr;
    IWICBitmapFrameDecode* frame = nullptr;
    IWICFormatConverter* converter = nullptr;
    bool success = false;
    do {
        HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
                                      IID_PPV_ARGS(&factory));
        if (FAILED(hr)) break;
        if (!createEmbeddedAvatarDecoder(factory, &decoder, &embeddedStream)) {
            if (path.empty()) break;
            hr = factory->CreateDecoderFromFilename(path.c_str(), nullptr, GENERIC_READ,
                                                    WICDecodeMetadataCacheOnLoad, &decoder);
            if (FAILED(hr)) break;
        }
        hr = decoder->GetFrame(0, &frame);
        if (FAILED(hr)) break;
        hr = factory->CreateFormatConverter(&converter);
        if (FAILED(hr)) break;
        hr = converter->Initialize(frame, GUID_WICPixelFormat32bppPRGBA,
                                   WICBitmapDitherTypeNone, nullptr, 0.0,
                                   WICBitmapPaletteTypeCustom);
        if (FAILED(hr)) break;

        UINT width = 0;
        UINT height = 0;
        if (FAILED(converter->GetSize(&width, &height)) || width == 0 || height == 0 ||
            width > 4096 || height > 4096) break;
        std::vector<uint8_t> pixels;
        try {
            pixels.resize(static_cast<size_t>(width) * height * 4);
        } catch (...) {
            break;
        }
        if (FAILED(converter->CopyPixels(nullptr, width * 4,
                                         static_cast<UINT>(pixels.size()), pixels.data()))) break;

        D3D11_TEXTURE2D_DESC description{};
        description.Width = width;
        description.Height = height;
        description.MipLevels = 1;
        description.ArraySize = 1;
        description.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
        description.SampleDesc.Count = 1;
        description.Usage = D3D11_USAGE_DEFAULT;
        description.BindFlags = D3D11_BIND_SHADER_RESOURCE;
        D3D11_SUBRESOURCE_DATA initial{};
        initial.pSysMem = pixels.data();
        initial.SysMemPitch = width * 4;
        ID3D11Texture2D* texture = nullptr;
        hr = g_device->CreateTexture2D(&description, &initial, &texture);
        if (FAILED(hr)) break;
        hr = g_device->CreateShaderResourceView(texture, nullptr, &g_avatarView);
        texture->Release();
        if (FAILED(hr)) break;
        success = true;
    } while (false);

    releaseCom(converter);
    releaseCom(frame);
    releaseCom(decoder);
    releaseCom(embeddedStream);
    releaseCom(factory);
    if (!success) releaseCom(g_avatarView);
    return success;
}

static void cleanupAvatarTexture() {
    releaseCom(g_avatarView);
    if (g_comInitialized) {
        CoUninitialize();
        g_comInitialized = false;
    }
}

static void applyTheme(bool light) {
    if (light) {
        ImGui::StyleColorsLight();
        return;
    }
    ImGui::StyleColorsDark();
    auto& colors = ImGui::GetStyle().Colors;
    colors[ImGuiCol_WindowBg] = ImVec4(0.055f, 0.063f, 0.078f, 1.0f);
    colors[ImGuiCol_ChildBg] = ImVec4(0.065f, 0.075f, 0.090f, 1.0f);
    colors[ImGuiCol_FrameBg] = ImVec4(0.10f, 0.11f, 0.14f, 1.0f);
    colors[ImGuiCol_Header] = ImVec4(0.12f, 0.13f, 0.17f, 1.0f);
    colors[ImGuiCol_HeaderHovered] = ImVec4(0.20f, 0.22f, 0.30f, 1.0f);
    colors[ImGuiCol_HeaderActive] = ImVec4(0.345f, 0.396f, 0.949f, 1.0f);
    colors[ImGuiCol_Tab] = ImVec4(0.10f, 0.11f, 0.14f, 1.0f);
    colors[ImGuiCol_TabHovered] = ImVec4(0.20f, 0.22f, 0.30f, 1.0f);
    colors[ImGuiCol_TabSelected] = ImVec4(0.345f, 0.396f, 0.949f, 1.0f);
    colors[ImGuiCol_Button] = ImVec4(0.345f, 0.396f, 0.949f, 1.0f);
    colors[ImGuiCol_ButtonHovered] = ImVec4(0.42f, 0.47f, 0.98f, 1.0f);
    colors[ImGuiCol_ButtonActive] = ImVec4(0.28f, 0.32f, 0.80f, 1.0f);
}

static std::string summaryFromJson(const std::string& jsonText, int exitCode, bool fromCache) {
    std::string summary = "Analysis finished with exit code " + std::to_string(exitCode) + ".";
    vs::GuiJsonValue root;
    std::string parseError;
    if (vs::parseGuiJson(jsonText, root, parseError)) {
        const vs::GuiJsonValue* verdict = root.get("verdict");
        if (verdict) {
            const vs::GuiJsonValue* score = verdict->get("score");
            const vs::GuiJsonValue* level = verdict->get("level");
            if (score && level && !level->string.empty()) {
                summary += "\nRisk: " + std::to_string(static_cast<int>(score->number)) +
                           "/100 " + level->string + ".";
            }
        }
    }
    summary += "\nStatic analysis completed in the GUI process.";
    if (fromCache) summary += " Loaded from cache.";
    return summary;
}

static void loadCodeForPath(const std::wstring& path);
static void selectFunction(size_t functionIndex, bool preserveDecompile = false);
static void onFilePathChanged();
static void onCustomRulesChanged();
static bool ensurePreferencesLoaded();
static void persistPreferences();
static void rememberRecentFile(const std::wstring& path);
static void renderCommandPalette();
static void invalidateWorkspaceJob();
static void shutdownWorkspace();
static void invalidateCodeForAnalysis();
static void onComparisonFileChanged();
static void invalidateDecompile(const std::string& message);
static void invalidateAllStringXrefs();
static void pollAllStringXrefs();

static void applyAnalysisResult() {
    vs::AnalysisRunResult result;
    std::wstring path;
    uint64_t resultGeneration = 0;
    {
        std::lock_guard<std::mutex> lock(g_analysisMutex);
        result = g_analysisResult;
        path = g_analysisSamplePath;
        resultGeneration = g_analysisResultGeneration;
    }
    if (resultGeneration != g_analysisGeneration.load() || path != utf8ToWide(g_filePath)) return;
    g_understandingResultValid = false;
    g_understandingText = "Run Analyze to generate a plain-language explanation.";
    if (result.exitCode < 0 || result.exitCode > 3 || !result.error.empty()) {
        g_summary = result.error.empty()
            ? "In-process analysis failed with exit code " + std::to_string(result.exitCode) + "."
            : result.error;
        g_understandingText = g_summary;
        g_tabs.assign(8, g_summary);
        return;
    }
    if (result.json.empty()) {
        g_summary = result.error.empty()
            ? "In-process analysis failed with exit code " + std::to_string(result.exitCode) + "."
            : result.error;
        g_understandingText = g_summary;
        g_tabs.assign(8, g_summary);
        return;
    }
    std::string currentHash;
    if (!hashFileForCache(path, currentHash)) {
        g_summary = "Unable to verify the analyzed file; run Analyze again.";
        g_understandingText = g_summary;
        g_tabs.assign(8, g_summary);
        return;
    }
    if (!result.sha256.empty() && currentHash != result.sha256) {
        g_summary = "The file changed during analysis. Run Analyze again.";
        g_understandingText = g_summary;
        g_tabs.assign(8, g_summary);
        return;
    }

    rememberRecentFile(path);
    g_summary = summaryFromJson(result.json, result.exitCode, result.fromCache);
    g_tabs.assign(8, g_summary);
    std::string inspectionError;
    const std::vector<std::string> sections = vs::buildInspectionTabs(result.json, inspectionError);
    if (sections.size() == 7) {
        for (size_t i = 0; i < sections.size(); ++i) g_tabs[i + 1] = sections[i];
    } else {
        const std::string message = "Unable to parse JSON report: " +
            (inspectionError.empty() ? std::string("unknown error") : inspectionError);
        for (size_t i = 1; i < g_tabs.size(); ++i) g_tabs[i] = message;
    }
    std::string understandingError;
    g_understandingText = vs::buildUnderstandingTab(result.json, understandingError);
    if (g_understandingText.empty()) {
        g_understandingText = "Unable to parse Understanding Mode data: " +
            (understandingError.empty() ? std::string("unknown error") : understandingError);
    } else {
        g_understandingResultValid = true;
    }
    if (!path.empty()) loadCodeForPath(path);
    if (g_hasPendingFunction && path == utf8ToWide(g_filePath)) {
        if (lowerHex(g_pendingBookmarkHash) == lowerHex(result.sha256)) {
            for (size_t i = 0; i < g_functionMap.entries.size(); ++i) {
                if (g_functionMap.entries[i].address == g_pendingFunctionRva) {
                    selectFunction(i);
                    break;
                }
            }
        } else {
            g_bookmarkMessage = "Bookmark content changed; the saved function was not selected.";
        }
        g_hasPendingFunction = false;
        g_pendingFunctionRva = 0;
        g_pendingBookmarkHash.clear();
    }
}

static void pollAnalysis() {
    if (!g_analysisThread.joinable() || g_analysisRunning.load()) return;
    g_analysisThread.join();
    applyAnalysisResult();
}

static void startAnalysis() {
    pollAnalysis();
    if (g_analysisRunning.load()) return;
    if (g_filePath[0] == '\0') {
        g_summary = "Select a file first.";
        return;
    }
    const std::wstring path = utf8ToWide(g_filePath);
    invalidateCodeForAnalysis();
    const uint64_t generation = g_analysisGeneration.fetch_add(1) + 1;
    g_summary = "Analyzing in the background...";
    g_tabs.assign(8, g_summary);
    auto cancellation = std::make_shared<std::atomic<bool>>(false);
    g_analysisCancellation = cancellation;
    {
        std::lock_guard<std::mutex> lock(g_analysisMutex);
        g_analysisResult = vs::AnalysisRunResult();
        g_analysisSamplePath = path;
        g_analysisResultGeneration = generation;
    }
    const std::wstring rulesPath = g_customRulesPath;
    g_analysisRunning.store(true);
    try {
        g_analysisThread = std::thread([path, cancellation, generation, rulesPath]() {
            vs::AnalysisRunResult result;
            try {
                result = vs::runAnalysisInProcess(path, cancellation, rulesPath);
            } catch (...) {
                result.error = "The analysis worker failed with an unexpected error.";
                result.exitCode = 10;
            }
            {
                std::lock_guard<std::mutex> lock(g_analysisMutex);
                g_analysisResult = std::move(result);
                g_analysisSamplePath = path;
                g_analysisResultGeneration = generation;
            }
            g_analysisRunning.store(false);
        });
    } catch (...) {
        g_analysisRunning.store(false);
        {
            std::lock_guard<std::mutex> lock(g_analysisMutex);
            g_analysisResult.error = "Unable to start the analysis worker thread.";
            g_analysisResult.exitCode = 10;
            g_analysisSamplePath = path;
            g_analysisResultGeneration = generation;
        }
        applyAnalysisResult();
    }
}

static void selectComparisonFile() {
    std::wstring file(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.lpstrFile = file.data();
    dialog.nMaxFile = static_cast<DWORD>(file.size());
    dialog.lpstrFilter = L"All files\0*.*\0\0";
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&dialog)) {
        file.resize(std::wcslen(file.c_str()));
        const std::string utf8 = wideToUtf8(file);
        std::strncpy(g_diffPath, utf8.c_str(), IM_ARRAYSIZE(g_diffPath) - 1);
        g_diffPath[IM_ARRAYSIZE(g_diffPath) - 1] = '\0';
        onComparisonFileChanged();
    }
}

static void pollDiff();

static void startDiff() {
    pollDiff();
    if (g_diffRunning.load()) return;
    if (g_filePath[0] == '\0' || g_diffPath[0] == '\0') {
        std::lock_guard<std::mutex> lock(g_diffMutex);
        g_diffError = "Select both the primary and comparison files.";
        return;
    }
    const std::wstring first = utf8ToWide(g_filePath);
    const std::wstring second = utf8ToWide(g_diffPath);
    const std::wstring rulesPath = g_customRulesPath;
    const uint64_t generation = g_diffGeneration.fetch_add(1) + 1;
    auto cancellation = std::make_shared<std::atomic<bool>>(false);
    g_diffCancellation = cancellation;
    {
        std::lock_guard<std::mutex> lock(g_diffMutex);
        g_diffText = "Analyzing both files and computing the diff...";
        g_diffError.clear();
    }
    g_diffRunning.store(true);
    try {
        g_diffThread = std::thread([first, second, cancellation, generation, rulesPath]() {
            std::string text;
            std::string error;
            try {
                const vs::AnalysisRunResult firstResult = vs::runAnalysisInProcess(first, cancellation, rulesPath);
                if (cancellation->load()) {
                    error = "Diff cancelled.";
                } else if (firstResult.json.empty()) {
                    error = firstResult.error.empty() ? "Primary analysis produced no JSON report."
                                                     : firstResult.error;
                } else {
                    const vs::AnalysisRunResult secondResult = vs::runAnalysisInProcess(second, cancellation, rulesPath);
                    if (cancellation->load()) {
                        error = "Diff cancelled.";
                    } else if (secondResult.json.empty()) {
                        error = secondResult.error.empty() ? "Comparison analysis produced no JSON report."
                                                          : secondResult.error;
                    } else {
                        std::string firstHash;
                        std::string secondHash;
                        const bool firstVerified = hashFileForCache(first, firstHash) &&
                                                   firstResult.sha256 == firstHash;
                        const bool secondVerified = hashFileForCache(second, secondHash) &&
                                                    secondResult.sha256 == secondHash;
                        if (cancellation->load()) {
                            error = "Diff cancelled.";
                        } else if (!firstVerified || !secondVerified) {
                            error = "A file changed during the diff. Press Compare again.";
                        } else {
                            text = vs::diffJsonReports(firstResult.json, secondResult.json, error);
                        }
                    }
                }
            } catch (...) {
                error = "The diff worker failed with an unexpected error.";
            }
            {
                std::lock_guard<std::mutex> lock(g_diffMutex);
                if (generation == g_diffGeneration.load()) {
                    g_diffText = std::move(text);
                    g_diffError = std::move(error);
                }
            }
            g_diffRunning.store(false);
        });
    } catch (...) {
        g_diffRunning.store(false);
        std::lock_guard<std::mutex> lock(g_diffMutex);
        if (generation == g_diffGeneration.load())
            g_diffError = "Unable to start the diff worker thread.";
    }
}

static void pollDiff() {
    if (g_diffThread.joinable() && !g_diffRunning.load()) g_diffThread.join();
}

static void shutdownAnalysisAndDiff() {
    if (g_analysisCancellation) g_analysisCancellation->store(true);
    if (g_diffCancellation) g_diffCancellation->store(true);
    if (g_analysisThread.joinable()) g_analysisThread.join();
    if (g_diffThread.joinable()) g_diffThread.join();
}

static void selectFile() {
    std::wstring file(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = nullptr;
    dialog.lpstrFile = file.data();
    dialog.nMaxFile = static_cast<DWORD>(file.size());
    dialog.lpstrFilter = L"All files\0*.*\0\0";
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&dialog)) {
        file.resize(std::wcslen(file.c_str()));
        const std::string utf8 = wideToUtf8(file);
        std::strncpy(g_filePath, utf8.c_str(), IM_ARRAYSIZE(g_filePath) - 1);
        g_filePath[IM_ARRAYSIZE(g_filePath) - 1] = '\0';
        onFilePathChanged();
    }
}

static std::string asciiLower(std::string value) {
    for (char& c : value) {
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    }
    return value;
}

static std::string filterCodeText(const std::string& text, const std::string& query,
                                  size_t& matches) {
    matches = 0;
    if (query.empty()) return text;
    const std::string needle = asciiLower(query);
    std::istringstream input(text);
    std::ostringstream output;
    std::string line;
    size_t lineNumber = 1;
    while (std::getline(input, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (asciiLower(line).find(needle) != std::string::npos) {
            output << lineNumber << ": " << line << '\n';
            ++matches;
        }
        ++lineNumber;
    }
    if (matches == 0) output << "No matching lines.";
    return output.str();
}

static void setCodeRaw(std::string text) {
    g_codeRaw = std::move(text);
    g_codeFilterDirty = true;
}

static void refreshCodeFilter() {
    if (!g_codeFilterDirty && g_codeFilterApplied == g_codeSearch) return;
    g_codeFiltered = filterCodeText(g_codeRaw, g_codeSearch, g_codeMatchCount);
    g_codeFilterApplied = g_codeSearch;
    g_codeFilterDirty = false;
}

static void invalidateDecompile(const std::string& message) {
    g_decompileGeneration.fetch_add(1);
    g_decompiledNavigationMessage.clear();
    g_decompiledScrollLine = std::numeric_limits<size_t>::max();
    if (g_decompileRunning.load()) vs::requestGhidraCancellation();
    std::lock_guard<std::mutex> lock(g_decompileMutex);
    g_decompiledText = message;
    g_decompiledError.clear();
    g_decompiledDiagnostics.clear();
    g_decompiledTruncated = false;
    g_decompiledFromCache = false;
}

static void invalidateAllStringXrefs() {
    if (g_allXrefsCancellation) g_allXrefsCancellation->store(true);
    g_allXrefsGeneration.fetch_add(1);
    g_allXrefsDirty = true;
    g_allStringXrefs.clear();
    g_allXrefsTruncated = false;
    g_allXrefsError.clear();
}

static void onFilePathChanged() {
    g_fileGeneration.fetch_add(1);
    g_hasPendingFunction = false;
    g_pendingFunctionRva = 0;
    g_pendingBookmarkHash.clear();
    g_analysisGeneration.fetch_add(1);
    g_diffGeneration.fetch_add(1);
    if (g_analysisCancellation) g_analysisCancellation->store(true);
    if (g_diffCancellation) g_diffCancellation->store(true);
    invalidateDecompile("File changed. Run Analyze and Decompile again.");

    g_codePath.clear();
    g_codeHash.clear();
    g_codeGeneration = 0;
    g_codeIsPe = false;
    g_codeHasText = false;
    g_codeTruncated = false;
    g_selectedSection = 0;
    g_functionMap = vs::FunctionMap();
    g_selectedFunction = 0;
    g_xrefsDirty = true;
    g_xrefSection = std::numeric_limits<size_t>::max();
    g_xrefFunction = std::numeric_limits<size_t>::max();
    g_xrefsTruncated = false;
    g_stringXrefs.clear();
    g_cfgDirty = true;
    g_cfgFunction = std::numeric_limits<size_t>::max();
    g_functionCfg = vs::FunctionCfg();
    invalidateAllStringXrefs();
    g_summary = "File changed. Run Analyze to refresh results.";
    g_understandingResultValid = false;
    g_understandingText = "File changed. Run Analyze to refresh Understanding Mode.";
    g_tabs.assign(8, g_summary);
    setCodeRaw("File changed. Run Analyze to reload the code view.");
    {
        std::lock_guard<std::mutex> lock(g_diffMutex);
        g_diffText = "Primary file changed. Press Compare again.";
        g_diffError.clear();
    }
}

static void invalidateCodeForAnalysis() {
    g_fileGeneration.fetch_add(1);
    g_codePath.clear();
    g_codeHash.clear();
    g_codeGeneration = 0;
    g_codeIsPe = false;
    g_codeHasText = false;
    g_codeTruncated = false;
    g_selectedSection = 0;
    g_functionMap = vs::FunctionMap();
    g_selectedFunction = 0;
    g_xrefsDirty = true;
    g_xrefSection = std::numeric_limits<size_t>::max();
    g_xrefFunction = std::numeric_limits<size_t>::max();
    g_xrefsTruncated = false;
    g_stringXrefs.clear();
    g_cfgDirty = true;
    g_cfgFunction = std::numeric_limits<size_t>::max();
    g_functionCfg = vs::FunctionCfg();
    invalidateAllStringXrefs();
    invalidateDecompile("Analysis started. Press Decompile again after the results.");
    g_understandingResultValid = false;
    g_understandingText = "Analysis is running. The previous explanation is no longer valid.";
    setCodeRaw("Analysis is running. The previous code map is no longer valid.");
}

static void onComparisonFileChanged() {
    g_diffGeneration.fetch_add(1);
    if (g_diffCancellation) g_diffCancellation->store(true);
    std::lock_guard<std::mutex> lock(g_diffMutex);
    g_diffText = "Comparison file changed. Press Compare again.";
    g_diffError.clear();
}

static void onCustomRulesChanged() {
    g_analysisGeneration.fetch_add(1);
    g_diffGeneration.fetch_add(1);
    if (g_analysisCancellation) g_analysisCancellation->store(true);
    if (g_diffCancellation) g_diffCancellation->store(true);
    invalidateWorkspaceJob();
    g_summary = "Custom rules changed. Run Analyze again.";
    g_understandingResultValid = false;
    g_understandingText = "Custom rules changed. Run Analyze to refresh Understanding Mode.";
    g_tabs.assign(8, g_summary);
}

static int customRulesPathEditCallback(ImGuiInputTextCallbackData* data) {
    if (data->EventFlag == ImGuiInputTextFlags_CallbackEdit) {
        g_customRulesPath = utf8ToWide(data->Buf);
        onCustomRulesChanged();
    }
    return 0;
}

static int filePathEditCallback(ImGuiInputTextCallbackData* data) {
    if (data->EventFlag == ImGuiInputTextFlags_CallbackEdit) onFilePathChanged();
    return 0;
}

static int diffPathEditCallback(ImGuiInputTextCallbackData* data) {
    if (data->EventFlag == ImGuiInputTextFlags_CallbackEdit) onComparisonFileChanged();
    return 0;
}

static std::string mapHex(uint64_t value) {
    std::ostringstream out;
    out << "0x" << std::hex << value;
    return out.str();
}

static void appendMapAddresses(std::ostringstream& out, const char* title,
                               const std::vector<uint64_t>& values) {
    out << "\n" << title << " (" << values.size() << "):\n";
    if (values.empty()) {
        out << "  none\n";
        return;
    }
    for (uint64_t value : values) out << "  " << mapHex(value) << "\n";
}

static void showFunctionInCode(size_t functionIndex, bool preserveDecompile = false) {
    if (functionIndex >= g_functionMap.entries.size()) return;
    if (!preserveDecompile)
        invalidateDecompile("Function selection changed. Press Decompile again.");
    g_cfgDirty = true;
    const size_t section = g_functionMap.entries[functionIndex].sectionIndex;
    if (section >= g_peCode.sections().size()) return;
    g_selectedSection = section;
    std::string error;
    const std::string text = g_peCode.disassembleFunction(g_functionMap, functionIndex, error);
    if (!error.empty()) setCodeRaw("Error: " + error);
    else setCodeRaw(text);
    g_xrefsDirty = true;
}

static void selectFunction(size_t functionIndex, bool preserveDecompile) {
    if (functionIndex >= g_functionMap.entries.size()) return;
    g_selectedFunction = functionIndex;
    showFunctionInCode(functionIndex, preserveDecompile);
}

static void ensureStringXrefs() {
    if (g_functionMap.entries.empty() || g_selectedFunction >= g_functionMap.entries.size()) return;
    const auto& selected = g_functionMap.entries[g_selectedFunction];
    const size_t section = selected.sectionIndex;
    if (section >= g_peCode.sections().size()) return;
    if (!g_xrefsDirty && g_xrefSection == section && g_xrefFunction == g_selectedFunction) return;
    g_stringXrefs = g_peCode.findStringXrefs(section, selected.address, selected.endAddress,
                                              g_xrefsTruncated);
    g_xrefSection = section;
    g_xrefFunction = g_selectedFunction;
    g_xrefsDirty = false;
}

static std::string formatFunctionEntry(const vs::FunctionMap& map, size_t functionIndex) {
    if (functionIndex >= map.entries.size()) return "Invalid function selection.";
    const vs::FunctionMapEntry& entry = map.entries[functionIndex];
    std::ostringstream out;
    out << "Function RVA: " << mapHex(entry.address) << " .. " << mapHex(entry.endAddress) << "\n";
    out << "Section: " << entry.section << "\n";
    out << "Decoded instructions: " << entry.instructionCount << "\n";
    appendMapAddresses(out, "Direct calls", entry.calls);
    appendMapAddresses(out, "Direct jumps", entry.jumps);

    out << "\nCalled by (" << map.entries.size() << " entries checked):\n";
    size_t incoming = 0;
    for (const auto& other : map.entries) {
        if (std::find(other.calls.begin(), other.calls.end(), entry.address) == other.calls.end()) continue;
        if (incoming >= 64) {
            out << "  ... additional callers omitted ...\n";
            break;
        }
        out << "  " << mapHex(other.address) << "\n";
        ++incoming;
    }
    if (incoming == 0) out << "  none resolved\n";

    out << "\nAPI calls (" << entry.apiCalls.size() << "):\n";
    if (entry.apiCalls.empty()) out << "  none resolved\n";
    for (const auto& api : entry.apiCalls) out << "  " << api << "\n";
    out << "\nPattern hints:\n";
    if (entry.hintDetails.empty()) {
        if (entry.hints.empty()) out << "  none\n";
        for (const auto& hint : entry.hints) out << "  - " << hint << "\n";
    } else {
        for (const auto& hint : entry.hintDetails) {
            out << "  - [" << hint.confidence << "%] " << mapHex(hint.address) << ": " << hint.text << "\n";
            out << "    Why: " << hint.explanation << "\n";
        }
    }
    return out.str();
}

static std::string formatFunctionNotes(const std::vector<std::string>& notes) {
    if (notes.empty()) return "No additional map notes.";
    std::ostringstream out;
    for (const auto& note : notes) out << "- " << note << "\n";
    return out.str();
}

static void loadCodeForPath(const std::wstring& path) {
    invalidateDecompile("Code map reloaded. Press Decompile again.");
    g_codePath = path;
    g_codeGeneration = g_fileGeneration.load();
    g_codeIsPe = g_peCode.load(path);
    g_codeHash = g_peCode.sha256();
    if (g_codeHash.empty()) hashFileForCache(path, g_codeHash);
    g_codeHasText = false;
    g_codeTruncated = false;
    g_selectedSection = 0;
    g_functionMap = vs::FunctionMap();
    g_selectedFunction = 0;
    g_xrefsDirty = true;
    g_xrefSection = std::numeric_limits<size_t>::max();
    g_xrefFunction = std::numeric_limits<size_t>::max();
    g_xrefsTruncated = false;
    g_stringXrefs.clear();
    g_cfgDirty = true;
    g_cfgFunction = std::numeric_limits<size_t>::max();
    g_functionCfg = vs::FunctionCfg();
    invalidateAllStringXrefs();
    if (g_codeIsPe) {
        g_selectedSection = g_peCode.defaultSectionIndex();
        std::string error;
        setCodeRaw(g_peCode.disassemble(g_selectedSection, error));
        if (!error.empty()) setCodeRaw("Error: " + error);
        g_functionMap = g_peCode.buildFunctionMap();
        return;
    }

    vs::TextFileView text = vs::readTextFile(path);
    if (text.error.empty()) {
        g_codeHasText = true;
        g_codeTruncated = text.truncated;
        const std::string prefix = text.truncated
            ? "[Showing the first 16 MiB of text; the file is larger.]\n\n" : "";
        setCodeRaw(prefix + text.text);
        return;
    }
    setCodeRaw("No static code view is available for this file.\n\nPE: " +
               g_peCode.error() + "\nText: " + text.error);
}

static void pollDecompile() {
    if (!g_decompileThread.joinable() || g_decompileRunning.load()) return;
    g_decompileThread.join();
}

static bool decompileContextValid() {
    return g_codeIsPe && !g_functionMap.entries.empty() && !g_codeHash.empty() &&
           g_codePath == utf8ToWide(g_filePath) &&
           g_codeGeneration == g_fileGeneration.load();
}

static void startDecompile(bool selectedOnly) {
    pollDecompile();
    if (g_decompileRunning.load()) return;
    g_decompiledNavigationMessage.clear();
    g_decompiledScrollLine = std::numeric_limits<size_t>::max();
    {
        std::lock_guard<std::mutex> lock(g_decompileMutex);
        g_decompiledDiagnostics.clear();
    }
    const std::wstring currentPath = utf8ToWide(g_filePath);
    if (g_filePath[0] == '\0' || !g_codeIsPe || g_functionMap.entries.empty()) {
        std::lock_guard<std::mutex> lock(g_decompileMutex);
        g_decompiledError = "Select and analyze a PE file first.";
        return;
    }
    if (g_codePath != currentPath || g_codeGeneration != g_fileGeneration.load()) {
        std::lock_guard<std::mutex> lock(g_decompileMutex);
        g_decompiledError = "The code map belongs to a different file. Run Analyze again.";
        return;
    }
    if (!currentWorkspaceContentMatches()) {
        onFilePathChanged();
        std::lock_guard<std::mutex> lock(g_decompileMutex);
        g_decompiledError = "The file content changed. Run Analyze again before decompiling.";
        return;
    }
    if (selectedOnly && g_selectedFunction >= g_functionMap.entries.size()) {
        std::lock_guard<std::mutex> lock(g_decompileMutex);
        g_decompiledError = "Select a valid function first.";
        return;
    }

    const std::wstring samplePath = currentPath;
    const std::wstring home = g_ghidraHome[0] == '\0' ? std::wstring() : utf8ToWide(g_ghidraHome);
    const std::wstring functionRva = selectedOnly
        ? utf8ToWide(mapHex(g_functionMap.entries[g_selectedFunction].address)) : std::wstring();
    const uint64_t generation = g_decompileGeneration.fetch_add(1) + 1;
    const uint64_t contextGeneration = g_fileGeneration.load();
    {
        std::lock_guard<std::mutex> lock(g_decompileMutex);
        g_decompiledText = selectedOnly
            ? "Ghidra is decompiling the selected function..."
            : "Ghidra is importing the sample and decompiling functions...";
        g_decompiledError.clear();
        g_decompiledDiagnostics.clear();
        g_decompiledTruncated = false;
        g_decompiledFromCache = false;
    }
    vs::clearGhidraCancellation();
    g_decompileRunning.store(true);
    try {
        g_decompileThread = std::thread([samplePath, home, functionRva, generation, contextGeneration]() {
            vs::GhidraDecompileResult result;
            bool fromCache = false;
            try {
                std::string sampleHash;
                if (!hashFileForCache(samplePath, sampleHash)) {
                    result.error = "Unable to hash the selected file for the decompiler cache.";
                } else {
                    const std::string samplePathUtf8 = wideToUtf8(samplePath);
                    const std::wstring effectiveHome = home.empty() ? vs::findGhidraHome() : home;
                    const std::wstring scriptPath = vs::findGhidraScript();
                    std::string scriptHash;
                    if (!scriptPath.empty()) hashFileForCache(scriptPath, scriptHash);
                    const std::string functionUtf8 = wideToUtf8(functionRva);
                    std::ostringstream keyBuilder;
                    keyBuilder << "v3|sha256=" << sampleHash
                               << "|path=" << samplePathUtf8.size() << ':' << samplePathUtf8
                               << "|function=" << functionUtf8
                               << "|home=" << wideToUtf8(effectiveHome)
                               << "|script=" << wideToUtf8(scriptPath)
                               << "|script-sha256=" << scriptHash
                               << "|max-functions=80|per-function-timeout-ms=30000"
                               << "|process-timeout-ms=300000";
                    const std::string key = keyBuilder.str();
                    {
                        std::lock_guard<std::mutex> lock(g_decompileMutex);
                        const auto it = g_decompileCache.find(key);
                        if (it != g_decompileCache.end()) {
                            result = it->second;
                            fromCache = true;
                        }
                    }
                    if (!fromCache)
                        result = vs::decompileWithGhidra(samplePath, home, L"", 80, functionRva);

                    std::string afterHash;
                    if (!hashFileForCache(samplePath, afterHash) || afterHash != sampleHash) {
                        result.pseudocode.clear();
                        result.error = "The input file changed during decompilation.";
                        fromCache = false;
                    } else if (!fromCache && result.error.empty() && !result.pseudocode.empty()) {
                        std::lock_guard<std::mutex> lock(g_decompileMutex);
                        if (g_decompileCache.size() >= 16) g_decompileCache.erase(g_decompileCache.begin());
                        g_decompileCache[key] = result;
                    }
                }
            } catch (...) {
                result.error = "The Ghidra worker failed with an unexpected error.";
            }
            {
                std::lock_guard<std::mutex> lock(g_decompileMutex);
                if (generation == g_decompileGeneration.load() &&
                    contextGeneration == g_fileGeneration.load()) {
                    g_decompiledText = fromCache ? "Loaded from cache.\n\n" + result.pseudocode
                                                       : std::move(result.pseudocode);
                    g_decompiledError = std::move(result.error);
                    g_decompiledDiagnostics = std::move(result.diagnostics);
                    g_decompiledTruncated = result.truncated;
                    g_decompiledFromCache = fromCache;
                    if (g_decompiledText.empty() && g_decompiledError.empty()) {
                        g_decompiledError = "Ghidra produced no pseudocode output.";
                    }
                }
            }
            g_decompileRunning.store(false);
        });
    } catch (...) {
        g_decompileRunning.store(false);
        std::lock_guard<std::mutex> lock(g_decompileMutex);
        if (generation == g_decompileGeneration.load() &&
            contextGeneration == g_fileGeneration.load())
            g_decompiledError = "Unable to start the Ghidra worker thread.";
            g_decompiledDiagnostics.clear();
    }
}

static void shutdownDecompile() {
    if (!g_decompileThread.joinable()) return;
    vs::requestGhidraCancellation();
    g_decompileThread.join();
}

static void analyze() {
    startAnalysis();
}

static void ensureFunctionCfg() {
    if (g_functionMap.entries.empty() || g_selectedFunction >= g_functionMap.entries.size()) return;
    if (!g_cfgDirty && g_cfgFunction == g_selectedFunction) return;
    g_functionCfg = g_peCode.buildCfg(g_functionMap, g_selectedFunction);
    g_cfgFunction = g_selectedFunction;
    g_cfgDirty = false;
}

static void pollAllStringXrefs() {
    if (!g_allXrefsThread.joinable() || g_allXrefsRunning.load()) return;
    g_allXrefsThread.join();
    AllXrefsWorkerResult result;
    {
        std::lock_guard<std::mutex> lock(g_allXrefsMutex);
        result = std::move(g_allXrefsWorkerResult);
        g_allXrefsWorkerResult = AllXrefsWorkerResult();
    }
    if (result.generation != g_allXrefsGeneration.load() ||
        result.path != g_codePath || result.path != utf8ToWide(g_filePath) ||
        result.hash.empty() || g_codeHash.empty() ||
        lowerHex(result.hash) != lowerHex(g_codeHash) ||
        g_codeGeneration != g_fileGeneration.load()) {
        g_allXrefsDirty = true;
        return;
    }
    if (result.error.empty() && !workspaceContentMatches(result.path, result.hash)) {
        g_allStringXrefs.clear();
        g_allXrefsTruncated = false;
        g_allXrefsError = "The file changed after the xref search. Run Analyze again.";
        g_allXrefsDirty = false;
        return;
    }
    g_allStringXrefs = std::move(result.entries);
    g_allXrefsTruncated = result.truncated;
    g_allXrefsError = std::move(result.error);
    g_allXrefsDirty = false;
}

static void startAllStringXrefs() {
    pollAllStringXrefs();
    // A finished std::thread remains joinable until it is joined. Never
    // move-assign a new thread over the previous joinable thread object.
    if (!g_codeIsPe || g_functionMap.entries.empty() || !g_allXrefsDirty ||
        g_allXrefsRunning.load() || g_allXrefsThread.joinable()) return;
    if (g_codePath.empty() || g_codeHash.empty() ||
        g_codePath != utf8ToWide(g_filePath) ||
        g_codeGeneration != g_fileGeneration.load()) {
        g_allXrefsDirty = true;
        return;
    }

    const std::wstring samplePath = g_codePath;
    const std::string expectedHash = g_codeHash;
    const vs::FunctionMap functionMap = g_functionMap;
    const uint64_t generation = g_allXrefsGeneration.load();
    std::shared_ptr<std::atomic<bool>> cancellation;
    g_allXrefsError.clear();
    g_allXrefsRunning.store(true);
    try {
        cancellation = std::make_shared<std::atomic<bool>>(false);
        g_allXrefsCancellation = cancellation;
        g_allXrefsThread = std::thread(
            [samplePath, expectedHash, functionMap, generation, cancellation]() {
                AllXrefsWorkerResult result;
                result.generation = generation;
                result.path = samplePath;
                result.hash = expectedHash;
                auto cancelled = [&]() { return cancellation->load(); };
                auto setCancelled = [&]() {
                    result.entries.clear();
                    result.truncated = false;
                    result.error = "Cross-function xref search cancelled.";
                };
                try {
                    if (cancelled()) {
                        setCancelled();
                    } else {
                        vs::PeCodeDocument document;
                        if (!document.load(samplePath, cancellation.get())) {
                            if (cancelled()) setCancelled();
                            else result.error = document.error().empty()
                                ? "Unable to reload the file for cross-function xref search."
                                : document.error();
                        } else if (cancelled()) {
                            setCancelled();
                        } else if (document.sha256().empty() ||
                                   lowerHex(document.sha256()) != lowerHex(expectedHash)) {
                            result.error = "The file content changed before the xref search.";
                        } else {
                            result.entries = document.findStringXrefsAll(
                                functionMap, result.truncated, cancellation.get());
                            if (cancelled()) {
                                setCancelled();
                            } else {
                                std::string afterHash;
                                const bool hashRead = hashFileForCache(
                                    samplePath, afterHash, cancellation.get());
                                if (cancelled()) {
                                    setCancelled();
                                } else if (!hashRead) {
                                    result.entries.clear();
                                    result.truncated = false;
                                    result.error = "Unable to verify the file after the xref search. Run Analyze again.";
                                } else if (lowerHex(afterHash) != lowerHex(expectedHash)) {
                                    result.entries.clear();
                                    result.truncated = false;
                                    result.error = "The file changed during the xref search. Run Analyze again.";
                                }
                            }
                        }
                    }
                } catch (...) {
                    if (cancelled()) {
                        setCancelled();
                    } else {
                        result.entries.clear();
                        result.truncated = false;
                        result.error = "The cross-function xref worker failed with an unexpected error.";
                    }
                }
                if (cancelled()) setCancelled();
                {
                    std::lock_guard<std::mutex> lock(g_allXrefsMutex);
                    g_allXrefsWorkerResult = std::move(result);
                }
                g_allXrefsRunning.store(false);
            });
    } catch (...) {
        g_allXrefsRunning.store(false);
        g_allXrefsCancellation.reset();
        g_allXrefsError = "Unable to start the cross-function xref worker thread.";
        g_allXrefsDirty = false;
    }
}

static void ensureAllStringXrefs() {
    if (!g_codeIsPe || g_functionMap.entries.empty() || !g_allXrefsDirty) return;
    startAllStringXrefs();
}

static void shutdownAllStringXrefs() {
    if (g_allXrefsCancellation) g_allXrefsCancellation->store(true);
    g_allXrefsGeneration.fetch_add(1);
    if (g_allXrefsThread.joinable()) g_allXrefsThread.join();
}

static void renderCfg() {
    if (!g_codeIsPe || g_functionMap.entries.empty()) {
        ImGui::TextUnformatted("Analyze a PE file to build an approximate CFG.");
        return;
    }
    if (g_selectedFunction >= g_functionMap.entries.size()) g_selectedFunction = 0;
    ImGui::InputText("Filter CFG", g_cfgFilter, IM_ARRAYSIZE(g_cfgFilter));
    const std::string cfgQuery = asciiLower(g_cfgFilter);
    auto cfgMatches = [&](const vs::BasicBlock& block) {
        if (cfgQuery.empty()) return true;
        const std::string haystack = mapHex(block.address) + " " + mapHex(block.endAddress) +
                                     " " + block.firstInstruction;
        return asciiLower(haystack).find(cfgQuery) != std::string::npos;
    };
    ensureFunctionCfg();
    ImGui::Text("Function: %s | Blocks: %llu | Edges: %llu",
                mapHex(g_functionMap.entries[g_selectedFunction].address).c_str(),
                static_cast<unsigned long long>(g_functionCfg.blocks.size()),
                static_cast<unsigned long long>(g_functionCfg.edges.size()));
    for (const auto& note : g_functionCfg.notes) ImGui::TextWrapped("%s", note.c_str());
    std::map<uint64_t, std::vector<const vs::CfgEdge*>> edgesByFrom;
    for (const auto& edge : g_functionCfg.edges) edgesByFrom[edge.from].push_back(&edge);
    std::set<uint64_t> visibleBlocks;
    for (const auto& block : g_functionCfg.blocks) {
        if (cfgMatches(block)) visibleBlocks.insert(block.address);
    }
    ImGui::Separator();
    ImGui::BeginChild("CfgBlocks", ImVec2(0, 0), true, ImGuiWindowFlags_HorizontalScrollbar);
    size_t shown = 0;
    for (const auto& block : g_functionCfg.blocks) {
        if (visibleBlocks.find(block.address) == visibleBlocks.end()) continue;
        if (shown >= 256) {
            ImGui::TextUnformatted("  ... additional blocks omitted from this view ...");
            break;
        }
        ImGui::Text("Block %s .. %s | %llu instructions | %s",
                    mapHex(block.address).c_str(), mapHex(block.endAddress).c_str(),
                    static_cast<unsigned long long>(block.instructionCount),
                    block.firstInstruction.c_str());
        const auto it = edgesByFrom.find(block.address);
        if (it != edgesByFrom.end()) {
            for (const vs::CfgEdge* edge : it->second) {
                if (visibleBlocks.find(edge->from) == visibleBlocks.end() ||
                    visibleBlocks.find(edge->to) == visibleBlocks.end()) continue;
                ImGui::Text("  -> %s%s%s", mapHex(edge->to).c_str(),
                            edge->conditional ? " | conditional" : "",
                            edge->fallthrough ? " | fallthrough" : "");
            }
        }
        ++shown;
    }
    if (shown == 0 && !cfgQuery.empty())
        ImGui::TextUnformatted("No CFG blocks match the filter.");
    ImGui::EndChild();
}

static void renderXrefs() {
    if (!g_codeIsPe || g_functionMap.entries.empty()) {
        ImGui::TextUnformatted("Analyze a PE file to enable cross-function xref search.");
        return;
    }
    ImGui::InputText("Search API, RVA, call, string", g_xrefSearch, IM_ARRAYSIZE(g_xrefSearch));
    ImGui::SameLine();
    ImGui::TextDisabled("Up to 128 string and 64 map matches are shown.");
    ensureAllStringXrefs();
    if (g_allXrefsRunning.load()) {
        ImGui::TextUnformatted("Searching string references across functions in the background...");
        if (g_allXrefsCancellation) {
            ImGui::SameLine();
            if (ImGui::SmallButton("Cancel xref search"))
                g_allXrefsCancellation->store(true);
        }
    } else if (!g_allXrefsError.empty()) {
        ImGui::TextWrapped("Xref search failed: %s", g_allXrefsError.c_str());
    } else if (g_allXrefsDirty) {
        ImGui::TextUnformatted("Cross-function xref search is queued.");
    }
    const std::string query = asciiLower(g_xrefSearch);
    auto matches = [&](const std::string& value) {
        return query.empty() || asciiLower(value).find(query) != std::string::npos;
    };
    ImGui::Separator();
    ImGui::TextUnformatted("String references across functions:");
    size_t shown = 0;
    for (const auto& xref : g_allStringXrefs) {
        if (xref.functionIndex >= g_functionMap.entries.size()) continue;
        const std::string haystack = mapHex(xref.functionRva) + " " + mapHex(xref.instructionRva) +
                                     " " + mapHex(xref.targetRva) + " " + xref.value;
        if (!matches(haystack)) continue;
        const std::string label = "fn " + mapHex(xref.functionRva) + " | " +
            mapHex(xref.instructionRva) + " -> " + mapHex(xref.targetRva) + " | " + xref.value +
            "##xref" + std::to_string(shown);
        if (ImGui::Selectable(label.c_str())) selectFunction(xref.functionIndex);
        if (++shown >= 128) break;
    }
    if (shown == 0 && !g_allXrefsRunning.load() && g_allXrefsError.empty() && !g_allXrefsDirty)
        ImGui::TextUnformatted("  no matching string references");
    if (g_allXrefsTruncated && !g_allXrefsRunning.load() && g_allXrefsError.empty())
        ImGui::TextUnformatted("  Cross-function xref results are partial (work or result limit).");

    ImGui::Separator();
    ImGui::TextUnformatted("Function map matches (API, RVA, calls):");
    size_t mapShown = 0;
    if (!query.empty()) {
        for (size_t i = 0; i < g_functionMap.entries.size(); ++i) {
            const auto& entry = g_functionMap.entries[i];
            std::string haystack = mapHex(entry.address) + " " + entry.section;
            for (const auto& api : entry.apiCalls) haystack += " " + api;
            for (uint64_t call : entry.calls) haystack += " " + mapHex(call);
            if (!matches(haystack)) continue;
            const std::string label = mapHex(entry.address) + " | " + entry.section +
                " | APIs " + std::to_string(entry.apiCalls.size()) +
                " | calls " + std::to_string(entry.calls.size()) + "##map" + std::to_string(i);
            if (ImGui::Selectable(label.c_str())) selectFunction(i);
            if (++mapShown >= 64) break;
        }
    }
    if (mapShown == 0)
        ImGui::TextUnformatted(query.empty() ? "  enter a query to search function map entries"
                                             : "  no matching function map entries");
}

static void renderCallGraph() {
    if (g_functionMap.entries.empty()) {
        ImGui::TextUnformatted("No PE function map is available for this file.");
        return;
    }
    if (g_selectedFunction >= g_functionMap.entries.size()) g_selectedFunction = 0;
    ImGui::InputText("Filter graph", g_graphFilter, IM_ARRAYSIZE(g_graphFilter));
    const std::string graphQuery = asciiLower(g_graphFilter);
    auto graphMatches = [&](const std::string& value) {
        return graphQuery.empty() || asciiLower(value).find(graphQuery) != std::string::npos;
    };
    struct GraphItem {
        std::string label;
        bool api = false;
        size_t functionIndex = 0;
    };
    std::vector<GraphItem> items;
    const size_t rootIndex = g_selectedFunction;
    items.push_back({mapHex(g_functionMap.entries[rootIndex].address), false, rootIndex});
    bool graphTruncated = false;
    auto addInternal = [&](uint64_t rva) {
        if (!graphMatches(mapHex(rva))) return;
        for (size_t i = 0; i < g_functionMap.entries.size(); ++i) {
            if (g_functionMap.entries[i].address != rva) continue;
            const bool duplicate = std::any_of(items.begin(), items.end(), [&](const GraphItem& item) {
                return !item.api && item.functionIndex == i;
            });
            if (!duplicate) {
                if (items.size() >= 11) {
                    graphTruncated = true;
                    return;
                }
                items.push_back({mapHex(rva), false, i});
            }
            return;
        }
    };
    for (uint64_t call : g_functionMap.entries[rootIndex].calls) addInternal(call);
    for (const auto& api : g_functionMap.entries[rootIndex].apiCalls) {
        if (!graphMatches(api)) continue;
        if (items.size() >= 15) {
            graphTruncated = true;
            break;
        }
        items.push_back({"API " + api, true, 0});
    }

    ImGui::TextUnformatted("Filter matches function RVAs and API names; the root is preserved.");
    ImGui::BeginChild("CallGraphCanvas", ImVec2(0, 320), true);
    const ImVec2 origin = ImGui::GetCursorScreenPos();
    const float width = std::max(320.0f, ImGui::GetContentRegionAvail().x);
    ImGui::Dummy(ImVec2(width, 320));
    ImDrawList* draw = ImGui::GetWindowDrawList();
    const float nodeWidth = 170.0f;
    const float nodeHeight = 42.0f;
    auto position = [&](size_t index) {
        if (index == 0) return origin + ImVec2(20.0f, 120.0f);
        const size_t n = index - 1;
        const size_t column = n % 3;
        const size_t row = n / 3;
        return origin + ImVec2(240.0f + static_cast<float>(column) * 190.0f,
                               20.0f + static_cast<float>(row) * 58.0f);
    };
    auto center = [&](const ImVec2& min) {
        return min + ImVec2(nodeWidth * 0.5f, nodeHeight * 0.5f);
    };
    const ImVec2 rootMin = position(0);
    for (size_t i = 1; i < items.size(); ++i) {
        if (items[i].api)
            draw->AddLine(center(rootMin), center(position(i)), IM_COL32(120, 140, 180, 255), 2.0f);
    }
    for (size_t i = 0; i < items.size(); ++i) {
        if (items[i].api) continue;
        const auto& entry = g_functionMap.entries[items[i].functionIndex];
        for (uint64_t call : entry.calls) {
            for (size_t j = 0; j < items.size(); ++j) {
                if (items[j].api || g_functionMap.entries[items[j].functionIndex].address != call)
                    continue;
                if (i == j) {
                    // A root self-call has no other node; draw an explicit loop.
                    const ImVec2 c = center(position(i));
                    const ImU32 color = IM_COL32(90, 110, 150, 255);
                    draw->AddLine(c + ImVec2(20.0f, -21.0f), c + ImVec2(60.0f, -45.0f), color, 1.0f);
                    draw->AddLine(c + ImVec2(60.0f, -45.0f), c + ImVec2(85.0f, -10.0f), color, 1.0f);
                    draw->AddLine(c + ImVec2(85.0f, -10.0f), c + ImVec2(20.0f, 21.0f), color, 1.0f);
                    continue;
                }
                draw->AddLine(center(position(i)), center(position(j)),
                              IM_COL32(90, 110, 150, 255), 1.0f);
            }
        }
    }
    for (size_t i = 0; i < items.size(); ++i) {
        const ImVec2 min = position(i);
        const ImVec2 max = min + ImVec2(nodeWidth, nodeHeight);
        const ImU32 color = items[i].api ? IM_COL32(65, 55, 90, 255) : IM_COL32(35, 45, 65, 255);
        draw->AddRectFilled(min, max, color, 5.0f);
        draw->AddRect(min, max, IM_COL32(120, 150, 220, 255), 5.0f);
        draw->AddText(min + ImVec2(8.0f, 12.0f), IM_COL32_WHITE, items[i].label.c_str());
        if (!items[i].api && ImGui::IsMouseHoveringRect(min, max) && ImGui::IsMouseClicked(0))
            selectFunction(items[i].functionIndex);
    }
    ImGui::EndChild();
    ImGui::Text("Root: %s | Direct calls: %llu | API calls: %llu",
                mapHex(g_functionMap.entries[rootIndex].address).c_str(),
                static_cast<unsigned long long>(g_functionMap.entries[rootIndex].calls.size()),
                static_cast<unsigned long long>(g_functionMap.entries[rootIndex].apiCalls.size()));
    if (graphTruncated)
        ImGui::TextUnformatted("Graph display is capped; some matching nodes or edges are omitted.");
    ImGui::TextUnformatted("Click an internal node to synchronize Functions and Code.");
}

static std::wstring fullPathForCompare(const std::wstring& path) {
    std::wstring full(32768, L'\0');
    const DWORD length = GetFullPathNameW(path.c_str(), static_cast<DWORD>(full.size()),
                                          full.data(), nullptr);
    if (length == 0 || length >= full.size()) return path;
    full.resize(length);
    return full;
}

static bool samePathForExport(const std::wstring& first, const std::wstring& second) {
    return _wcsicmp(fullPathForCompare(first).c_str(), fullPathForCompare(second).c_str()) == 0;
}

struct ExportFileIdentity {
    DWORD volume = 0;
    DWORD indexLow = 0;
    DWORD indexHigh = 0;
};

static bool getExportFileIdentity(const std::wstring& path, ExportFileIdentity& identity) {
    HANDLE file = CreateFileW(path.c_str(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION information{};
    const bool ok = GetFileInformationByHandle(file, &information) != FALSE;
    CloseHandle(file);
    if (!ok) return false;
    identity.volume = information.dwVolumeSerialNumber;
    identity.indexLow = information.nFileIndexLow;
    identity.indexHigh = information.nFileIndexHigh;
    return true;
}

static bool sameExportIdentity(const ExportFileIdentity& first, const ExportFileIdentity& second) {
    return first.volume == second.volume && first.indexLow == second.indexLow &&
           first.indexHigh == second.indexHigh;
}

static bool checkExportDestination(const std::wstring& path, const std::wstring& protectedPath,
                                   std::string& error) {
    if (protectedPath.empty()) return true;
    if (samePathForExport(path, protectedPath)) {
        error = "Refusing to overwrite the input sample.";
        return false;
    }
    const bool protectedExists = GetFileAttributesW(protectedPath.c_str()) != INVALID_FILE_ATTRIBUTES;
    const bool destinationExists = GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    if (!protectedExists) return true;
    ExportFileIdentity protectedIdentity;
    if (!getExportFileIdentity(protectedPath, protectedIdentity)) {
        error = "Cannot verify the input file identity; export was refused.";
        return false;
    }
    if (destinationExists) {
        ExportFileIdentity destinationIdentity;
        if (!getExportFileIdentity(path, destinationIdentity)) {
            error = "Cannot verify the export destination identity; export was refused.";
            return false;
        }
        if (sameExportIdentity(protectedIdentity, destinationIdentity)) {
            error = "Refusing to overwrite the input sample through a file alias.";
            return false;
        }
    }
    return true;
}

static bool writeTextFile(const std::wstring& path, const std::string& content,
                          const std::wstring& protectedPath, std::string& error) {
    if (!checkExportDestination(path, protectedPath, error)) return false;
    HANDLE file = INVALID_HANDLE_VALUE;
    std::wstring temporaryPath;
    for (int attempt = 0; attempt < 100; ++attempt) {
        temporaryPath = path + L".vs-tmp-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                        std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(attempt);
        file = CreateFileW(temporaryPath.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                           FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_FILE_EXISTS) {
            error = "Unable to create a temporary export file.";
            return false;
        }
    }
    if (file == INVALID_HANDLE_VALUE) {
        error = "Unable to allocate a unique temporary export file.";
        return false;
    }
    size_t total = 0;
    bool ok = true;
    while (total < content.size()) {
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(1024u * 1024u,
                                                                 content.size() - total));
        DWORD written = 0;
        if (!WriteFile(file, content.data() + total, chunk, &written, nullptr) || written == 0) {
            ok = false;
            break;
        }
        total += written;
    }
    if (ok && !FlushFileBuffers(file)) ok = false;
    if (!CloseHandle(file)) ok = false;
    if (!ok) {
        DeleteFileW(temporaryPath.c_str());
        error = "Failed while writing the export file.";
        return false;
    }
    if (!checkExportDestination(path, protectedPath, error)) {
        DeleteFileW(temporaryPath.c_str());
        return false;
    }
    if (!MoveFileExW(temporaryPath.c_str(), path.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(temporaryPath.c_str());
        error = "Failed to replace the export destination.";
        return false;
    }
    return true;
}

static bool saveTextWithDialog(const wchar_t* defaultName, const std::string& content,
                               std::string& error) {
    error.clear();
    std::wstring file(32768, L'\0');
    wcscpy_s(file.data(), file.size(), defaultName);
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.lpstrFile = file.data();
    dialog.nMaxFile = static_cast<DWORD>(file.size());
    dialog.lpstrFilter = L"All files\0*.*\0\0";
    dialog.Flags = OFN_EXPLORER | OFN_OVERWRITEPROMPT | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetSaveFileNameW(&dialog)) return false;
    file.resize(std::wcslen(file.c_str()));
    return writeTextFile(file, content, utf8ToWide(g_filePath), error);
}

static bool currentCustomRulesMatch(const std::string& json) {
    GuiJsonValue root;
    std::string error;
    if (!parseGuiJson(json, root, error)) return false;
    const GuiJsonValue* analysis = root.get("analysis");
    if (!analysis || analysis->type != GuiJsonValue::Type::Object) return false;
    const GuiJsonValue* options = analysis->get("options");
    if (!options || options->type != GuiJsonValue::Type::Object) return false;
    const GuiJsonValue* pathValue = options->get("custom_rules_path");
    const GuiJsonValue* hashValue = options->get("custom_rules_sha256");
    if (!pathValue || pathValue->type != GuiJsonValue::Type::String ||
        !hashValue || hashValue->type != GuiJsonValue::Type::String)
        return false;
    const std::string& reportedPath = pathValue->string;
    const std::string& expectedHash = hashValue->string;
    if (reportedPath.empty()) return expectedHash.empty() && g_customRulesPath.empty();
    if (g_customRulesPath.empty() || expectedHash.empty()) return false;
    std::string actualHash;
    return hashFileForCache(g_customRulesPath, actualHash) &&
           lowerHex(actualHash) == lowerHex(expectedHash);
}

static std::string currentReportJson() {
    vs::AnalysisRunResult result;
    std::wstring path;
    uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(g_analysisMutex);
        result = g_analysisResult;
        path = g_analysisSamplePath;
        generation = g_analysisResultGeneration;
    }
    if (generation != g_analysisGeneration.load() || path != utf8ToWide(g_filePath) ||
        result.sha256.empty() || result.exitCode < 0 || result.exitCode > 3 ||
        !result.error.empty() || result.json.empty() ||
        !workspaceContentMatches(path, result.sha256) ||
        !currentCustomRulesMatch(result.json)) return {};
    return result.json;
}

static std::string currentReportHtml() {
    vs::AnalysisRunResult result;
    std::wstring path;
    uint64_t generation = 0;
    {
        std::lock_guard<std::mutex> lock(g_analysisMutex);
        result = g_analysisResult;
        path = g_analysisSamplePath;
        generation = g_analysisResultGeneration;
    }
    if (generation != g_analysisGeneration.load() || path != utf8ToWide(g_filePath) ||
        result.sha256.empty() || result.exitCode < 0 || result.exitCode > 3 ||
        !result.error.empty() || result.html.empty() ||
        !workspaceContentMatches(path, result.sha256) ||
        !currentCustomRulesMatch(result.json)) return {};
    return result.html;
}

static std::string currentUnderstandingText() {
    const std::string json = currentReportJson();
    if (json.empty()) return {};
    std::string error;
    std::string text = vs::buildUnderstandingTab(json, error);
    if (text.empty() && !error.empty()) return {};
    return text;
}

static void refreshUnderstandingContentStatus() {
    if (!g_understandingResultValid || g_analysisRunning.load()) return;
    static ULONGLONG lastCheck = 0;
    const ULONGLONG now = GetTickCount64();
    if (now - lastCheck < 1000) return;

    const std::string json = currentReportJson();
    // Record completion time, not start time, so slow I/O cannot cause a
    // second hash on the next frame.
    lastCheck = GetTickCount64();
    if (json.empty()) {
        g_understandingResultValid = false;
        g_understandingText = "File or rules changed. Run Analyze to refresh Understanding Mode.";
        return;
    }
    std::string error;
    const std::string text = vs::buildUnderstandingTab(json, error);
    if (!text.empty()) {
        g_understandingText = text;
        g_understandingResultValid = true;
    } else {
        g_understandingResultValid = false;
        g_understandingText = "Understanding Mode data is unavailable. Run Analyze again.";
    }
}

static const GuiJsonValue* jsonPath(const GuiJsonValue& root,
                                    std::initializer_list<const char*> keys) {
    const GuiJsonValue* current = &root;
    for (const char* key : keys) {
        if (!current) return nullptr;
        current = current->get(key);
    }
    return current;
}

static std::string jsonScalar(const GuiJsonValue* value) {
    if (!value) return {};
    if (value->type == GuiJsonValue::Type::String) return value->string;
    if (value->type == GuiJsonValue::Type::Number) return value->numberText;
    return {};
}

static std::vector<std::string> jsonStringArray(const GuiJsonValue* value, size_t cap) {
    std::vector<std::string> result;
    if (!value || value->type != GuiJsonValue::Type::Array) return result;
    for (const auto& item : value->array) {
        if (result.size() >= cap) break;
        const std::string text = jsonScalar(&item);
        if (!text.empty()) result.push_back(text);
    }
    return result;
}

static bool currentFingerprint(vs::SampleFingerprint& fingerprint, std::string& error) {
    const std::string json = currentReportJson();
    if (json.empty()) {
        error = "Run Analyze for the current file before adding it to the cluster.";
        return false;
    }
    GuiJsonValue root;
    std::string parseError;
    if (!parseGuiJson(json, root, parseError)) {
        error = "Unable to parse the current report: " + parseError;
        return false;
    }
    fingerprint = vs::SampleFingerprint();
    fingerprint.path = utf8ToWide(jsonScalar(jsonPath(root, {"file", "path"})));
    fingerprint.sha256 = jsonScalar(jsonPath(root, {"file", "sha256"}));
    fingerprint.imphash = jsonScalar(jsonPath(root, {"pe", "imphash"}));
    if (fingerprint.sha256.empty()) {
        error = "The current report has no SHA-256 fingerprint.";
        return false;
    }
    const GuiJsonValue* imports = jsonPath(root, {"pe", "imports"});
    if (imports && imports->type == GuiJsonValue::Type::Array) {
        for (const auto& entry : imports->array) {
            if (fingerprint.imports.size() >= 2048) break;
            const std::string dll = jsonScalar(entry.get("dll"));
            if (dll.empty()) continue;
            const auto functions = jsonStringArray(entry.get("functions"),
                                                    2048 - fingerprint.imports.size());
            if (functions.empty()) {
                fingerprint.imports.push_back(dll);
            } else {
                for (const auto& function : functions) {
                    if (fingerprint.imports.size() >= 2048) break;
                    fingerprint.imports.push_back(dll + "!" + function);
                }
            }
        }
    }
    const GuiJsonValue* sections = jsonPath(root, {"pe", "sections"});
    if (sections && sections->type == GuiJsonValue::Type::Array) {
        for (const auto& section : sections->array) {
            const std::string name = jsonScalar(section.get("name"));
            if (!name.empty()) fingerprint.sections.push_back(name);
            if (fingerprint.sections.size() >= 256) break;
        }
    }
    const GuiJsonValue* strings = jsonPath(root, {"strings", "sample"});
    if (strings && strings->type == GuiJsonValue::Type::Array) {
        for (const auto& item : strings->array) {
            const std::string value = jsonScalar(item.get("value"));
            if (!value.empty()) fingerprint.strings.push_back(value);
            if (fingerprint.strings.size() >= 512) break;
        }
    }
    return true;
}

static bool workspaceSampleFromJson(const std::wstring& path, const std::string& expectedHash,
                                    const std::string& json, vs::WorkspaceSample& sample,
                                    std::string& error) {
    sample = vs::WorkspaceSample();
    if (path.empty() || json.empty()) {
        error = "The analysis report is empty.";
        return false;
    }
    GuiJsonValue root;
    if (!parseGuiJson(json, root, error)) return false;
    const std::string reportPath = jsonScalar(jsonPath(root, {"file", "path"}));
    const std::string reportHash = jsonScalar(jsonPath(root, {"file", "sha256"}));
    if (reportPath != wideToUtf8(path) || reportHash.size() != 64 ||
        (!expectedHash.empty() && lowerHex(reportHash) != lowerHex(expectedHash))) {
        error = "The report identity does not match the workspace sample.";
        return false;
    }
    sample.path = path;
    sample.sha256 = lowerHex(reportHash);
    sample.name = jsonScalar(jsonPath(root, {"file", "name"}));
    if (sample.name.empty()) {
        const std::string fullPath = wideToUtf8(path);
        const size_t slash = fullPath.find_last_of("/\\");
        sample.name = slash == std::string::npos ? fullPath : fullPath.substr(slash + 1);
    }
    if (sample.name.size() > 256) {
        error = "The sample name exceeds the workspace limit.";
        return false;
    }
    sample.verdict = jsonScalar(jsonPath(root, {"verdict", "level"}));
    if (sample.verdict != "low" && sample.verdict != "medium" &&
        sample.verdict != "high" && sample.verdict != "critical") {
        error = "The report has an invalid verdict.";
        return false;
    }
    const std::string scoreText = jsonScalar(jsonPath(root, {"verdict", "score"}));
    char* end = nullptr;
    const long score = std::strtol(scoreText.c_str(), &end, 10);
    if (scoreText.empty() || end == scoreText.c_str() || !end || *end != '\0' ||
        score < 0 || score > 100) {
        error = "The report has an invalid score.";
        return false;
    }
    sample.score = static_cast<int>(score);
    if (json.size() <= 4u * 1024u * 1024u) sample.json = json;
    return true;
}

static bool ensureWorkspaceLoaded() {
    if (g_workspaceLoaded) return !g_workspaceLoadFailed;
    g_workspaceLoaded = true;
    std::string error;
    std::vector<vs::WorkspaceSample> samples =
        vs::loadWorkspace(vs::workspaceStoragePath(), error);
    if (!error.empty()) {
        g_workspaceLoadFailed = true;
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = error;
        return false;
    }
    g_workspaceLoadFailed = false;
    std::lock_guard<std::mutex> lock(g_workspaceMutex);
    g_workspaceSamples = std::move(samples);
    return true;
}

static void persistWorkspace() {
    if (!ensureWorkspaceLoaded()) return;
    if (g_workspaceRunning.load()) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Cancel the workspace scan before saving.";
        return;
    }
    std::vector<vs::WorkspaceSample> samples;
    {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        samples = g_workspaceSamples;
    }
    std::string error;
    const bool ok = vs::saveWorkspace(samples, vs::workspaceStoragePath(), error);
    std::lock_guard<std::mutex> lock(g_workspaceMutex);
    g_workspaceMessage = ok ? "Workspace saved." : error;
}

static void addCurrentWorkspaceSample() {
    if (!ensureWorkspaceLoaded()) return;
    if (g_workspaceRunning.load()) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Cancel the workspace scan before editing it.";
        return;
    }
    const std::string json = currentReportJson();
    if (json.empty()) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Run Analyze for the current file before adding it to the workspace.";
        return;
    }
    vs::WorkspaceSample sample;
    std::string error;
    if (!workspaceSampleFromJson(utf8ToWide(g_filePath), g_codeHash, json, sample, error)) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = error;
        return;
    }
    {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        const auto existing = std::find_if(g_workspaceSamples.begin(), g_workspaceSamples.end(),
            [&](const vs::WorkspaceSample& item) { return item.path == sample.path; });
        if (existing != g_workspaceSamples.end()) *existing = std::move(sample);
        else {
            if (g_workspaceSamples.size() >= 64) {
                g_workspaceMessage = "Workspace limit reached (64 samples).";
                return;
            }
            g_workspaceSamples.push_back(std::move(sample));
        }
        g_workspaceMessage = "Current sample added to the workspace.";
    }
    persistWorkspace();
}

static void invalidateWorkspaceJob() {
    if (g_workspaceCancellation) g_workspaceCancellation->store(true);
    g_workspaceGeneration.fetch_add(1);
    if (g_workspaceRunning.load()) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Workspace job cancellation requested.";
    }
}

static void pollWorkspace() {
    if (g_workspaceThread.joinable() && !g_workspaceRunning.load()) g_workspaceThread.join();
}

static bool workspaceSupportedExtension(const std::wstring& extension) {
    static const char* extensions[] = {
        ".exe", ".dll", ".sys", ".scr", ".bat", ".cmd", ".ps1", ".py", ".js",
        ".vbs", ".hta", ".zip", ".rar", ".7z", ".doc", ".docm", ".xls", ".xlsm",
        ".pdf", ".rtf",
    };
    const std::string lower = vs::toLowerAscii(wideToUtf8(extension));
    for (const char* candidate : extensions) {
        if (lower == candidate) return true;
    }
    return false;
}

static void startWorkspaceFolderScan(const std::wstring& root) {
    if (root.empty() || g_workspaceRunning.load()) return;
    invalidateWorkspaceJob();
    pollWorkspace();
    if (g_workspaceThread.joinable() || !ensureWorkspaceLoaded()) return;
    auto cancellation = std::make_shared<std::atomic<bool>>(false);
    const uint64_t generation = g_workspaceGeneration.load();
    const std::wstring rulesPath = g_customRulesPath;
    {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceTotal = 0;
        g_workspaceCompleted = 0;
        g_workspaceMessage = "Scanning folder...";
    }
    g_workspaceCancellation = cancellation;
    g_workspaceRunning.store(true);
    try {
        g_workspaceThread = std::thread([root, cancellation, generation, rulesPath]() {
            bool incomplete = false;
            bool hadError = false;
            std::string lastError;
            std::string enumerationError;
            try {
                std::vector<std::wstring> paths;
                std::error_code error;
                std::filesystem::recursive_directory_iterator it(
                    root, std::filesystem::directory_options::skip_permission_denied, error);
                const std::filesystem::recursive_directory_iterator end;
                if (error) {
                    incomplete = true;
                    enumerationError = "Unable to enumerate the selected folder.";
                    error.clear();
                }
                size_t visited = 0;
                while (it != end && visited < 4096 && paths.size() < 64 &&
                       !cancellation->load() && generation == g_workspaceGeneration.load()) {
                    const auto entry = *it;
                    std::error_code typeError;
                    const bool symlink = entry.is_symlink(typeError);
                    if (typeError) {
                        incomplete = true;
                        enumerationError = "A symbolic link could not be inspected.";
                    }
                    typeError.clear();
                    const bool regular = entry.is_regular_file(typeError);
                    if (typeError) {
                        incomplete = true;
                        enumerationError = "A filesystem entry could not be inspected.";
                    }
                    if (!symlink && regular && !typeError &&
                        workspaceSupportedExtension(entry.path().extension().wstring()))
                        paths.push_back(entry.path().wstring());
                    ++visited;
                    it.increment(error);
                    if (error) {
                        incomplete = true;
                        enumerationError = "The folder iterator reported an error.";
                        error.clear();
                    }
                }
                if (!cancellation->load() && generation == g_workspaceGeneration.load() &&
                    it != end) {
                    incomplete = true;
                    if (enumerationError.empty()) enumerationError = "Entry or path cap reached.";
                }
                {
                    std::lock_guard<std::mutex> lock(g_workspaceMutex);
                    if (generation == g_workspaceGeneration.load()) g_workspaceTotal = paths.size();
                }
                for (const auto& path : paths) {
                    if (cancellation->load() || generation != g_workspaceGeneration.load()) break;
                    vs::AnalysisRunResult result = vs::runAnalysisInProcess(path, cancellation, rulesPath);
                    if (cancellation->load() || generation != g_workspaceGeneration.load()) break;
                    vs::WorkspaceSample sample;
                    std::string sampleError;
                    bool ok = !result.json.empty() &&
                        workspaceSampleFromJson(path, result.sha256, result.json, sample, sampleError);
                    if (ok) {
                        std::string currentHash;
                        if (!hashFileForCache(path, currentHash, cancellation.get()) ||
                            lowerHex(currentHash) != lowerHex(result.sha256)) {
                            ok = false;
                            sampleError = "The file changed during workspace analysis.";
                        }
                    }
                    if (!ok) {
                        hadError = true;
                        lastError = !sampleError.empty() ? sampleError :
                            (!result.error.empty() ? result.error : "Workspace sample validation failed.");
                    }
                    std::lock_guard<std::mutex> lock(g_workspaceMutex);
                    if (generation != g_workspaceGeneration.load() || cancellation->load()) break;
                    if (!ok) {
                        g_workspaceMessage = lastError;
                    } else {
                        const auto existing = std::find_if(
                            g_workspaceSamples.begin(), g_workspaceSamples.end(),
                            [&](const vs::WorkspaceSample& item) { return item.path == sample.path; });
                        if (existing != g_workspaceSamples.end()) *existing = std::move(sample);
                        else if (g_workspaceSamples.size() < 64) g_workspaceSamples.push_back(std::move(sample));
                        else {
                            hadError = true;
                            lastError = "Workspace limit reached (64 samples).";
                            g_workspaceMessage = lastError;
                        }
                        if (g_workspaceMessage != "Workspace limit reached (64 samples).")
                            g_workspaceMessage = "Analyzed " + wideToUtf8(path);
                    }
                    ++g_workspaceCompleted;
                }
            } catch (...) {
                hadError = true;
                lastError = "The workspace worker failed with an unexpected error.";
            }
            {
                std::lock_guard<std::mutex> lock(g_workspaceMutex);
                if (generation == g_workspaceGeneration.load()) {
                    if (cancellation->load()) g_workspaceMessage = "Workspace scan cancelled.";
                    else if (incomplete)
                        g_workspaceMessage = "Workspace scan incomplete: " +
                            (enumerationError.empty() ? std::string("entry or path cap reached")
                                                      : enumerationError) +
                            (hadError && !lastError.empty() ? "; sample errors: " + lastError : "");
                    else if (hadError)
                        g_workspaceMessage = "Workspace scan finished with errors: " + lastError;
                    else if (g_workspaceTotal == 0) g_workspaceMessage = "No supported files found.";
                    else g_workspaceMessage = "Workspace scan finished.";
                }
            }
            g_workspaceRunning.store(false);
        });
    } catch (...) {
        g_workspaceRunning.store(false);
        g_workspaceCancellation.reset();
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Unable to start the workspace worker thread.";
    }
}

static void selectWorkspaceFolder() {
    wchar_t display[MAX_PATH] = {};
    BROWSEINFOW browse{};
    browse.lpszTitle = L"Select a folder to analyze into the workspace";
    browse.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    browse.pszDisplayName = display;
    LPITEMIDLIST selection = SHBrowseForFolderW(&browse);
    if (!selection) return;
    wchar_t path[MAX_PATH] = {};
    const bool ok = SHGetPathFromIDListW(selection, path) != FALSE;
    CoTaskMemFree(selection);
    if (ok) startWorkspaceFolderScan(path);
}

static void openWorkspaceSample(size_t index) {
    if (!ensureWorkspaceLoaded()) return;
    vs::WorkspaceSample sample;
    {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        if (index >= g_workspaceSamples.size()) return;
        sample = g_workspaceSamples[index];
    }
    if (sample.sha256.empty() || !workspaceContentMatches(sample.path, sample.sha256)) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "The workspace file is missing or its content hash changed.";
        return;
    }
    const std::string utf8 = wideToUtf8(sample.path);
    std::strncpy(g_filePath, utf8.c_str(), IM_ARRAYSIZE(g_filePath) - 1);
    g_filePath[IM_ARRAYSIZE(g_filePath) - 1] = '\0';
    onFilePathChanged();
    startAnalysis();
}

static void removeWorkspaceSample(size_t index) {
    if (!ensureWorkspaceLoaded()) return;
    invalidateWorkspaceJob();
    pollWorkspace();
    if (g_workspaceRunning.load()) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Wait for the workspace scan to stop before removing samples.";
        return;
    }
    {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        if (index >= g_workspaceSamples.size()) return;
        g_workspaceSamples.erase(g_workspaceSamples.begin() + index);
    }
    persistWorkspace();
}

static void clearWorkspace() {
    if (!ensureWorkspaceLoaded()) return;
    invalidateWorkspaceJob();
    pollWorkspace();
    if (g_workspaceRunning.load()) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Wait for the workspace scan to stop before clearing it.";
        return;
    }
    {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceSamples.clear();
        g_workspaceTotal = 0;
        g_workspaceCompleted = 0;
        g_workspaceMessage = "Workspace cleared.";
    }
    persistWorkspace();
}

static void reloadWorkspace() {
    invalidateWorkspaceJob();
    pollWorkspace();
    if (g_workspaceRunning.load()) {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = "Wait for the workspace scan to stop before reloading.";
        return;
    }
    std::string error;
    std::vector<vs::WorkspaceSample> samples =
        vs::loadWorkspace(vs::workspaceStoragePath(), error);
    if (!error.empty()) {
        g_workspaceLoadFailed = true;
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        g_workspaceMessage = error;
        return;
    }
    std::lock_guard<std::mutex> lock(g_workspaceMutex);
    g_workspaceSamples = std::move(samples);
    g_workspaceLoaded = true;
    g_workspaceLoadFailed = false;
    g_workspaceMessage = "Workspace reloaded.";
}

static void renderWorkspace() {
    pollWorkspace();
    if (!ensureWorkspaceLoaded()) {
        if (ImGui::Button("Reload")) reloadWorkspace();
        std::string message;
        {
            std::lock_guard<std::mutex> lock(g_workspaceMutex);
            message = g_workspaceMessage;
        }
        ImGui::TextWrapped("%s", message.c_str());
        return;
    }
    if (ImGui::Button("Add current sample")) addCurrentWorkspaceSample();
    ImGui::SameLine();
    if (ImGui::Button("Scan folder...")) selectWorkspaceFolder();
    ImGui::SameLine();
    if (ImGui::Button("Save")) persistWorkspace();
    ImGui::SameLine();
    if (ImGui::Button("Reload")) reloadWorkspace();
    ImGui::SameLine();
    if (ImGui::Button("Clear")) clearWorkspace();
    if (g_workspaceRunning.load()) {
        if (ImGui::Button("Cancel workspace scan") && g_workspaceCancellation)
            g_workspaceCancellation->store(true);
    }
    std::vector<vs::WorkspaceSample> samples;
    std::string message;
    size_t total = 0, completed = 0;
    bool running = false;
    {
        std::lock_guard<std::mutex> lock(g_workspaceMutex);
        samples = g_workspaceSamples;
        message = g_workspaceMessage;
        total = g_workspaceTotal;
        completed = g_workspaceCompleted;
        running = g_workspaceRunning.load();
    }
    if (running && total != 0)
        ImGui::ProgressBar(static_cast<float>(completed) / static_cast<float>(total));
    if (!message.empty()) ImGui::TextWrapped("%s", message.c_str());
    ImGui::Text("Workspace samples: %llu / 64", static_cast<unsigned long long>(samples.size()));
    ImGui::Separator();
    for (size_t i = 0; i < samples.size(); ++i) {
        const auto& sample = samples[i];
        ImGui::PushID(static_cast<int>(i));
        const std::string hashPrefix = sample.sha256.substr(0, std::min<size_t>(12, sample.sha256.size()));
        ImGui::Text("%s | %s | score %d/100 | %s",
                    wideToUtf8(sample.path).c_str(), sample.verdict.c_str(), sample.score,
                    hashPrefix.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Open")) openWorkspaceSample(i);
        ImGui::SameLine();
        if (ImGui::SmallButton("Set compare")) {
            const std::string path = wideToUtf8(sample.path);
            std::strncpy(g_diffPath, path.c_str(), IM_ARRAYSIZE(g_diffPath) - 1);
            g_diffPath[IM_ARRAYSIZE(g_diffPath) - 1] = '\0';
            onComparisonFileChanged();
        }
        ImGui::SameLine();
        if (ImGui::SmallButton("Remove")) {
            removeWorkspaceSample(i);
            ImGui::PopID();
            break;
        }
        ImGui::PopID();
    }
    if (samples.empty()) ImGui::TextUnformatted("No workspace samples. Scan a folder or add the current sample.");
}

static void shutdownWorkspace() {
    invalidateWorkspaceJob();
    if (g_workspaceThread.joinable()) g_workspaceThread.join();
}

static void addCurrentToCluster() {
    if (g_clusterSamples.size() >= 64) {
        g_clusterMessage = "Cluster list is limited to 64 samples.";
        return;
    }
    vs::SampleFingerprint fingerprint;
    std::string error;
    if (!currentFingerprint(fingerprint, error)) {
        g_clusterMessage = error;
        return;
    }
    const auto duplicate = std::find_if(g_clusterSamples.begin(), g_clusterSamples.end(),
        [&](const vs::SampleFingerprint& item) {
            return item.sha256 == fingerprint.sha256 && item.path == fingerprint.path;
        });
    if (duplicate != g_clusterSamples.end()) {
        g_clusterMessage = "This sample is already in the cluster list.";
        return;
    }
    g_clusterSamples.push_back(std::move(fingerprint));
    g_clusters.clear();
    g_clusterMessage = "Sample added. Add more samples and press Cluster samples.";
}

static void renderCluster() {
    ImGui::Text("Samples in this workspace cluster: %llu / 64",
                static_cast<unsigned long long>(g_clusterSamples.size()));
    if (ImGui::Button("Add current sample")) addCurrentToCluster();
    ImGui::SameLine();
    if (ImGui::Button("Clear list")) {
        g_clusterSamples.clear();
        g_clusters.clear();
        g_clusterMessage.clear();
    }
    ImGui::SameLine();
    if (ImGui::Button("Cluster samples")) g_clusters = vs::clusterSamples(g_clusterSamples);
    if (!g_clusterMessage.empty()) ImGui::TextWrapped("%s", g_clusterMessage.c_str());
    ImGui::Separator();
    for (size_t i = 0; i < g_clusterSamples.size(); ++i) {
        const auto& sample = g_clusterSamples[i];
        ImGui::PushID(static_cast<int>(i));
        ImGui::Text("[%llu] %s | sha256 %.12s | imphash %.12s",
                    static_cast<unsigned long long>(i), wideToUtf8(sample.path).c_str(),
                    sample.sha256.c_str(), sample.imphash.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Remove")) {
            g_clusterSamples.erase(g_clusterSamples.begin() + i);
            g_clusters.clear();
            ImGui::PopID();
            break;
        }
        ImGui::PopID();
    }
    if (g_clusterSamples.empty()) ImGui::TextUnformatted("No samples added yet.");
    ImGui::Separator();
    ImGui::TextUnformatted("Heuristic clusters use exact hashes, imphash, and conservative Jaccard similarity.");
    size_t shownClusters = 0;
    for (const auto& cluster : g_clusters) {
        ImGui::Text("Cluster %llu: %llu sample(s)",
                    static_cast<unsigned long long>(cluster.id),
                    static_cast<unsigned long long>(cluster.members.size()));
        for (const auto& reason : cluster.reasons) ImGui::Text("  - %s", reason.c_str());
        size_t shownMembers = 0;
        for (size_t member : cluster.members) {
            if (member >= g_clusterSamples.size()) continue;
            if (shownMembers >= 64) {
                ImGui::TextUnformatted("  ... additional members omitted ...");
                break;
            }
            ImGui::Text("  [%llu] %s", static_cast<unsigned long long>(member),
                        wideToUtf8(g_clusterSamples[member].path).c_str());
            ++shownMembers;
        }
        ++shownClusters;
        if (shownClusters >= 32) {
            if (cluster.id + 1 < g_clusters.size())
                ImGui::TextUnformatted("... additional clusters omitted ...");
            break;
        }
    }
}

static void ensureBookmarksLoaded() {
    if (g_bookmarksLoaded) return;
    g_bookmarksLoaded = true;
    std::string error;
    g_bookmarks = vs::loadBookmarks(error);
    if (!error.empty()) g_bookmarkMessage = error;
}

static void persistBookmarks() {
    std::string error;
    if (!vs::saveBookmarks(g_bookmarks, error)) {
        g_bookmarkMessage = error;
    } else {
        g_bookmarkMessage = "Bookmarks saved.";
    }
}

static void addBookmark() {
    ensureBookmarksLoaded();
    if (!g_codeIsPe || g_functionMap.entries.empty() || g_selectedFunction >= g_functionMap.entries.size() ||
        g_filePath[0] == '\0') {
        g_bookmarkMessage = "Analyze a PE file and select a function first.";
        return;
    }
    if (!currentWorkspaceContentMatches()) {
        g_bookmarkMessage = "The file content changed. Run Analyze again before bookmarking.";
        return;
    }
    if (g_bookmarks.size() >= 1024) {
        g_bookmarkMessage = "Bookmark limit reached (1024).";
        return;
    }
    vs::Bookmark bookmark;
    bookmark.samplePath = utf8ToWide(g_filePath);
    bookmark.sha256 = g_peCode.sha256();
    bookmark.functionRva = g_functionMap.entries[g_selectedFunction].address;
    bookmark.note = g_bookmarkNote;
    const auto existing = std::find_if(g_bookmarks.begin(), g_bookmarks.end(),
        [&](const vs::Bookmark& item) {
            return item.samplePath == bookmark.samplePath && item.sha256 == bookmark.sha256 &&
                   item.functionRva == bookmark.functionRva;
        });
    if (existing != g_bookmarks.end()) *existing = std::move(bookmark);
    else g_bookmarks.push_back(std::move(bookmark));
    g_bookmarkNote[0] = '\0';
    persistBookmarks();
}

static void openBookmark(size_t index) {
    if (index >= g_bookmarks.size()) return;
    const vs::Bookmark bookmark = g_bookmarks[index];
    if (bookmark.sha256.empty() || !workspaceContentMatches(bookmark.samplePath, bookmark.sha256)) {
        g_bookmarkMessage = "The bookmarked file is missing or its content hash changed.";
        return;
    }
    const std::string path = wideToUtf8(bookmark.samplePath);
    std::strncpy(g_filePath, path.c_str(), IM_ARRAYSIZE(g_filePath) - 1);
    g_filePath[IM_ARRAYSIZE(g_filePath) - 1] = '\0';
    onFilePathChanged();
    g_pendingFunctionRva = bookmark.functionRva;
    g_pendingBookmarkHash = lowerHex(bookmark.sha256);
    g_hasPendingFunction = true;
    startAnalysis();
}

static void renderBookmarks() {
    ensureBookmarksLoaded();
    ImGui::TextWrapped("Storage: %s", wideToUtf8(vs::bookmarksStoragePath()).c_str());
    ImGui::InputText("Bookmark note", g_bookmarkNote, IM_ARRAYSIZE(g_bookmarkNote));
    if (ImGui::Button("Bookmark selected function")) addBookmark();
    ImGui::SameLine();
    if (ImGui::Button("Reload from disk")) {
        std::string error;
        g_bookmarks = vs::loadBookmarks(error);
        g_bookmarksLoaded = true;
        g_bookmarkMessage = error.empty() ? "Bookmarks reloaded." : error;
    }
    if (!g_bookmarkMessage.empty()) ImGui::TextWrapped("%s", g_bookmarkMessage.c_str());
    ImGui::Separator();
    size_t shown = 0;
    for (size_t i = 0; i < g_bookmarks.size(); ++i) {
        const auto& bookmark = g_bookmarks[i];
        ImGui::PushID(static_cast<int>(i));
        ImGui::Text("%s | %s | %s", wideToUtf8(bookmark.samplePath).c_str(),
                    mapHex(bookmark.functionRva).c_str(), bookmark.note.c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton("Open")) openBookmark(i);
        ImGui::SameLine();
        if (ImGui::SmallButton("Delete")) {
            g_bookmarks.erase(g_bookmarks.begin() + i);
            persistBookmarks();
            ImGui::PopID();
            break;
        }
        ImGui::PopID();
        if (++shown >= 256) {
            ImGui::TextUnformatted("... additional bookmarks omitted from this view ...");
            break;
        }
    }
    if (g_bookmarks.empty()) ImGui::TextUnformatted("No bookmarks saved.");
}

struct DecompiledFunctionRef {
    uint64_t rva = 0;
    std::string name;
    size_t line = 0;
};

static bool parseHexU64(const std::string& text, uint64_t& value) {
    try {
        size_t used = 0;
        const unsigned long long parsed = std::stoull(text, &used, 16);
        if (used != text.size()) return false;
        value = static_cast<uint64_t>(parsed);
        return true;
    } catch (...) {
        return false;
    }
}

static std::vector<DecompiledFunctionRef> decompiledFunctionRefs(const std::string& text) {
    std::vector<DecompiledFunctionRef> refs;
    std::set<uint64_t> seen;
    std::string pendingRva;
    std::istringstream input(text);
    std::string line;
    size_t lineNumber = 0;
    while (std::getline(input, line) && refs.size() < 80) {
        ++lineNumber;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        const std::string rvaPrefix = "// Decompiled function entry RVA: ";
        if (line.rfind(rvaPrefix, 0) == 0) {
            pendingRva = line.substr(rvaPrefix.size());
            continue;
        }
        if (line.rfind("// Function ", 0) != 0) continue;
        const size_t colon = line.find(": ");
        const size_t at = line.rfind(" @ ");
        if (colon == std::string::npos) continue;
        const size_t nameEnd = at == std::string::npos ? line.size() : at;
        if (nameEnd <= colon + 2) continue;
        const std::string name = line.substr(colon + 2, nameEnd - colon - 2);
        uint64_t rva = 0;
        if (!pendingRva.empty() && parseHexU64(pendingRva, rva)) {
            // Selected-function mode supplies an explicit RVA.
        } else if (at != std::string::npos) {
            uint64_t address = 0;
            if (parseHexU64(line.substr(at + 3), address)) {
                const uint64_t imageBase = g_peCode.imageBase();
                if (imageBase != 0 && address >= imageBase &&
                    address - imageBase <= 0xFFFFFFFFull)
                    rva = address - imageBase;
                else
                    rva = address;
            }
        }
        pendingRva.clear();
        if (rva == 0 || name.empty() || !seen.insert(rva).second) continue;
        refs.push_back({rva, name, lineNumber});
    }
    return refs;
}

static vs::UiPreferences currentPreferences() {
    vs::UiPreferences preferences;
    preferences.showAvatar = g_showAvatar;
    preferences.lightTheme = g_lightTheme;
    preferences.ghidraHome = utf8ToWide(g_ghidraHome);
    preferences.customRulesPath = g_customRulesPath;
    preferences.recentFiles = g_recentFiles;
    preferences.profiles = g_profiles;
    return preferences;
}

static void applyPreferences(const vs::UiPreferences& preferences) {
    g_showAvatar = preferences.showAvatar;
    g_lightTheme = preferences.lightTheme;
    g_recentFiles = preferences.recentFiles;
    g_profiles = preferences.profiles;
    g_customRulesPath = preferences.customRulesPath;

    const std::string home = wideToUtf8(preferences.ghidraHome);
    std::strncpy(g_ghidraHome, home.c_str(), IM_ARRAYSIZE(g_ghidraHome) - 1);
    g_ghidraHome[IM_ARRAYSIZE(g_ghidraHome) - 1] = '\0';
    const std::string rules = wideToUtf8(preferences.customRulesPath);
    std::strncpy(g_customRulesPathUtf8, rules.c_str(), IM_ARRAYSIZE(g_customRulesPathUtf8) - 1);
    g_customRulesPathUtf8[IM_ARRAYSIZE(g_customRulesPathUtf8) - 1] = '\0';
    applyTheme(g_lightTheme);
}

static bool ensurePreferencesLoaded() {
    if (g_preferencesLoaded) return !g_preferencesLoadFailed;
    g_preferencesLoaded = true;
    std::string error;
    const vs::UiPreferences preferences = vs::loadUiPreferences(error);
    if (!error.empty()) {
        g_preferencesLoadFailed = true;
        g_preferencesMessage = error;
        return false;
    }
    g_preferencesLoadFailed = false;
    applyPreferences(preferences);
    return true;
}

static void reloadPreferences() {
    g_preferencesLoaded = false;
    g_preferencesLoadFailed = false;
    if (ensurePreferencesLoaded()) g_preferencesMessage = "Preferences reloaded.";
}

static void persistPreferences() {
    if (!ensurePreferencesLoaded()) return;
    const vs::UiPreferences preferences = currentPreferences();
    std::string error;
    if (!vs::saveUiPreferences(preferences, error)) g_preferencesMessage = error;
    else g_preferencesMessage = "Preferences saved.";
}

static void rememberRecentFile(const std::wstring& path) {
    if (path.empty() || !ensurePreferencesLoaded()) return;
    g_recentFiles.erase(std::remove(g_recentFiles.begin(), g_recentFiles.end(), path),
                        g_recentFiles.end());
    g_recentFiles.insert(g_recentFiles.begin(), path);
    if (g_recentFiles.size() > 32) g_recentFiles.resize(32);
    persistPreferences();
}

static void selectCustomRulesFile() {
    wchar_t file[32768] = {};
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.lpstrFile = file;
    dialog.nMaxFile = static_cast<DWORD>(IM_ARRAYSIZE(file));
    dialog.lpstrFilter = L"JSON rules\0*.json\0All files\0*.*\0\0";
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (!GetOpenFileNameW(&dialog)) return;
    const std::wstring path(file, wcslen(file));
    g_customRulesPath = path;
    const std::string utf8 = wideToUtf8(path);
    std::strncpy(g_customRulesPathUtf8, utf8.c_str(), IM_ARRAYSIZE(g_customRulesPathUtf8) - 1);
    g_customRulesPathUtf8[IM_ARRAYSIZE(g_customRulesPathUtf8) - 1] = '\0';
    onCustomRulesChanged();
    persistPreferences();
}

static void openRecentFile(size_t index) {
    if (index >= g_recentFiles.size()) return;
    const std::wstring path = g_recentFiles[index];
    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
        g_preferencesMessage = "The recent file is missing.";
        return;
    }
    const std::string utf8 = wideToUtf8(path);
    std::strncpy(g_filePath, utf8.c_str(), IM_ARRAYSIZE(g_filePath) - 1);
    g_filePath[IM_ARRAYSIZE(g_filePath) - 1] = '\0';
    onFilePathChanged();
    startAnalysis();
}

static void saveProfile() {
    if (!ensurePreferencesLoaded()) return;
    const std::string name = g_profileName;
    if (name.empty()) {
        g_preferencesMessage = "Enter a profile name first.";
        return;
    }
    vs::UiProfile profile;
    profile.name = name;
    profile.showAvatar = g_showAvatar;
    profile.lightTheme = g_lightTheme;
    profile.ghidraHome = utf8ToWide(g_ghidraHome);
    profile.customRulesPath = g_customRulesPath;
    const auto existing = std::find_if(g_profiles.begin(), g_profiles.end(),
        [&](const vs::UiProfile& item) { return item.name == profile.name; });
    if (existing != g_profiles.end()) *existing = std::move(profile);
    else {
        if (g_profiles.size() >= 32) {
            g_preferencesMessage = "Profile limit reached (32).";
            return;
        }
        g_profiles.push_back(std::move(profile));
    }
    g_profileName[0] = '\0';
    persistPreferences();
}

static void loadProfile(size_t index) {
    if (index >= g_profiles.size()) return;
    const vs::UiProfile profile = g_profiles[index];
    g_showAvatar = profile.showAvatar;
    g_lightTheme = profile.lightTheme;
    g_ghidraHome[0] = '\0';
    const std::string home = wideToUtf8(profile.ghidraHome);
    std::strncpy(g_ghidraHome, home.c_str(), IM_ARRAYSIZE(g_ghidraHome) - 1);
    g_ghidraHome[IM_ARRAYSIZE(g_ghidraHome) - 1] = '\0';
    g_customRulesPath = profile.customRulesPath;
    const std::string rules = wideToUtf8(profile.customRulesPath);
    std::strncpy(g_customRulesPathUtf8, rules.c_str(), IM_ARRAYSIZE(g_customRulesPathUtf8) - 1);
    g_customRulesPathUtf8[IM_ARRAYSIZE(g_customRulesPathUtf8) - 1] = '\0';
    applyTheme(g_lightTheme);
    onCustomRulesChanged();
    persistPreferences();
}

static void deleteProfile(size_t index) {
    if (index >= g_profiles.size()) return;
    g_profiles.erase(g_profiles.begin() + index);
    persistPreferences();
}

static void renderCommandPalette() {
    if (!g_commandPaletteOpen) return;
    ImGui::SetNextWindowSize(ImVec2(520, 360), ImGuiCond_FirstUseEver);
    if (ImGui::Begin("Command palette", &g_commandPaletteOpen)) {
        ImGui::InputText("Command", g_commandQuery, IM_ARRAYSIZE(g_commandQuery));
        ImGui::Separator();
        enum class Command { Analyze, SelectFile, Decompile, ToggleTheme, Settings, Save };
        struct CommandItem { const char* label; Command command; };
        const CommandItem commands[] = {
            {"Analyze", Command::Analyze},
            {"Select file...", Command::SelectFile},
            {"Decompile selected", Command::Decompile},
            {"Toggle light theme", Command::ToggleTheme},
            {"Open Settings", Command::Settings},
            {"Save preferences", Command::Save},
        };
        const std::string query = asciiLower(g_commandQuery);
        for (const auto& item : commands) {
            if (!query.empty() && asciiLower(item.label).find(query) == std::string::npos) continue;
            if (!ImGui::Selectable(item.label)) continue;
            switch (item.command) {
                case Command::Analyze: analyze(); break;
                case Command::SelectFile: selectFile(); break;
                case Command::Decompile: startDecompile(true); break;
                case Command::ToggleTheme:
                    g_lightTheme = !g_lightTheme;
                    applyTheme(g_lightTheme);
                    persistPreferences();
                    break;
                case Command::Settings: g_settingsOpen = true; break;
                case Command::Save: persistPreferences(); break;
            }
            g_commandPaletteOpen = false;
            g_commandQuery[0] = '\0';
        }
    }
    ImGui::End();
    if (!g_commandPaletteOpen) g_commandQuery[0] = '\0';
}

static void renderUi() {
    (void)ensurePreferencesLoaded();
    pollAnalysis();
    pollDiff();
    pollDecompile();
    pollAllStringXrefs();
    pollWorkspace();
    const ImGuiIO& io = ImGui::GetIO();
    ImGui::SetNextWindowPos(ImVec2(0, 0));
    ImGui::SetNextWindowSize(io.DisplaySize);
    ImGui::Begin("VirusSense", nullptr,
                 ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize |
                     ImGuiWindowFlags_NoMove | ImGuiWindowFlags_NoCollapse);
    if (g_showAvatar) {
        if (g_avatarView) {
            const ImTextureRef avatar(reinterpret_cast<ImTextureID>(g_avatarView));
            ImGui::Image(avatar, ImVec2(42, 42));
        } else {
            ImGui::Text("VS");
        }
        ImGui::SameLine();
    }
    ImGui::Text("VirusSense");
    ImGui::SameLine();
    ImGui::TextDisabled("Static analysis workspace");
    ImGui::SameLine(ImGui::GetWindowWidth() - 240.0f);
    if (ImGui::Button("Commands")) {
        g_commandQuery[0] = '\0';
        g_commandPaletteOpen = true;
    }
    ImGui::SameLine();
    ImGui::Checkbox("Plain language", &g_understandingMode);
    ImGui::SameLine();
    if (ImGui::Button("Settings")) g_settingsOpen = true;
    ImGui::Separator();
    if (ImGui::Button("Select file...")) selectFile();
    ImGui::SameLine();
    ImGui::InputText("File", g_filePath, IM_ARRAYSIZE(g_filePath),
                     ImGuiInputTextFlags_CallbackEdit, filePathEditCallback);
    ImGui::SameLine();
    if (ImGui::Button(g_analysisRunning.load() ? "Cancel analysis" : "Analyze")) {
        if (g_analysisRunning.load()) {
            if (g_analysisCancellation) g_analysisCancellation->store(true);
        } else {
            analyze();
        }
    }
    ImGui::Separator();

    const char* labels[] = {
        "Summary", "PE", "Script", "Archive", "Strings", "IOCs", "Documents", "Evidence",
    };
    if (ImGui::BeginTabBar("InspectionTabs")) {
        for (size_t i = 0; i < 8; ++i) {
            if (ImGui::BeginTabItem(labels[i])) {
                ImGui::BeginChild("Report", ImVec2(0, 0), true,
                                  ImGuiWindowFlags_HorizontalScrollbar);
                ImGui::TextUnformatted(g_tabs[i].c_str());
                ImGui::EndChild();
                ImGui::EndTabItem();
            }
        }
        if (g_understandingMode && ImGui::BeginTabItem("Understand")) {
            ImGui::BeginChild("UnderstandingReport", ImVec2(0, 0), true,
                              ImGuiWindowFlags_HorizontalScrollbar);
            refreshUnderstandingContentStatus();
            ImGui::TextUnformatted(g_understandingText.c_str());
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Code")) {
            if (g_codeIsPe && !g_peCode.sections().empty()) {
                const auto& sections = g_peCode.sections();
                const std::string preview = sections[g_selectedSection].name + " [" +
                    std::to_string(g_selectedSection) + "]";
                if (ImGui::BeginCombo("Section", preview.c_str())) {
                    for (size_t i = 0; i < sections.size(); ++i) {
                        const std::string label = sections[i].name + "##" + std::to_string(i);
                        if (ImGui::Selectable(label.c_str(), i == g_selectedSection)) {
                            g_selectedSection = i;
                            g_xrefsDirty = true;
                            std::string error;
                            setCodeRaw(g_peCode.disassemble(i, error));
                            if (!error.empty()) setCodeRaw("Error: " + error);
                        }
                    }
                    ImGui::EndCombo();
                }
                ImGui::SameLine();
                ImGui::Text("Machine: %s", g_peCode.machine().c_str());
            }
            ImGui::SetNextItemWidth(260.0f);
            ImGui::InputText("Filter code (ASCII)", g_codeSearch, IM_ARRAYSIZE(g_codeSearch));
            refreshCodeFilter();
            ImGui::SameLine();
            if (g_codeSearch[0] != '\0') {
                ImGui::Text("Matching lines: %llu",
                            static_cast<unsigned long long>(g_codeMatchCount));
            } else {
                ImGui::Text("%s", g_codeHasText ? "Full text view" : "Static code view");
            }
            if (g_codeTruncated) ImGui::Text("Text display is limited to 16 MiB.");
            ImGui::Separator();
            ImGui::BeginChild("CodeReport", ImVec2(0, 0), true,
                              ImGuiWindowFlags_HorizontalScrollbar);
            ImGui::TextUnformatted(g_codeFiltered.c_str());
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Functions")) {
            if (g_codeIsPe && !g_functionMap.entries.empty()) {
                if (g_selectedFunction >= g_functionMap.entries.size()) g_selectedFunction = 0;
                const auto& selected = g_functionMap.entries[g_selectedFunction];
                const std::string preview = mapHex(selected.address) + " | " + selected.section;
                if (ImGui::BeginCombo("Function", preview.c_str())) {
                    for (size_t i = 0; i < g_functionMap.entries.size(); ++i) {
                        const auto& entry = g_functionMap.entries[i];
                        const std::string label = mapHex(entry.address) + " | " + entry.section +
                            "##" + std::to_string(i);
                        if (ImGui::Selectable(label.c_str(), i == g_selectedFunction))
                            selectFunction(i);
                    }
                    ImGui::EndCombo();
                }
                if (ImGui::Button("Show function in Code")) showFunctionInCode(g_selectedFunction);
                ImGui::SameLine();
                ImGui::BeginDisabled(!decompileContextValid());
                if (ImGui::Button("Decompile selected")) startDecompile(true);
                ImGui::EndDisabled();
                ImGui::Separator();
                ImGui::BeginChild("FunctionNotes", ImVec2(0, 140), true,
                                  ImGuiWindowFlags_HorizontalScrollbar);
                const std::string notes = formatFunctionNotes(g_functionMap.notes);
                ImGui::TextUnformatted(notes.c_str());
                ImGui::EndChild();
                ImGui::BeginChild("FunctionDetails", ImVec2(0, 0), true,
                                  ImGuiWindowFlags_HorizontalScrollbar);
                const std::string details = formatFunctionEntry(g_functionMap, g_selectedFunction);
                ImGui::TextUnformatted(details.c_str());
                ImGui::EndChild();
                ImGui::Separator();
                ensureStringXrefs();
                ImGui::TextUnformatted("String references in the selected function:");
                size_t shownXrefs = 0;
                for (const auto& xref : g_stringXrefs) {
                    const std::string label = mapHex(xref.targetRva) + " | " + xref.value +
                        "##" + std::to_string(shownXrefs);
                    if (ImGui::Selectable(label.c_str())) {
                        showFunctionInCode(g_selectedFunction);
                        const std::string instruction = mapHex(xref.instructionRva);
                        std::strncpy(g_codeSearch, instruction.c_str(), IM_ARRAYSIZE(g_codeSearch) - 1);
                        g_codeSearch[IM_ARRAYSIZE(g_codeSearch) - 1] = '\0';
                        g_codeFilterDirty = true;
                    }
                    if (++shownXrefs >= 32) break;
                }
                if (shownXrefs == 0)
                    ImGui::TextUnformatted("  none resolved (RIP-relative, absolute, and immediate heuristics)");
                else if (shownXrefs < g_stringXrefs.size())
                    ImGui::Text("  showing first 32 of %llu references",
                                static_cast<unsigned long long>(g_stringXrefs.size()));
                if (g_xrefsTruncated)
                    ImGui::TextUnformatted("  String xref results are partial (xref or decoding limit).");
            } else {
                ImGui::TextUnformatted("No PE function map is available for this file.");
                ImGui::BeginChild("FunctionNotesEmpty", ImVec2(0, 0), true,
                                  ImGuiWindowFlags_HorizontalScrollbar);
                const std::string notes = formatFunctionNotes(g_functionMap.notes);
                ImGui::TextUnformatted(notes.c_str());
                ImGui::EndChild();
            }
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Diff")) {
            ImGui::InputText("Comparison file", g_diffPath, IM_ARRAYSIZE(g_diffPath),
                             ImGuiInputTextFlags_CallbackEdit, diffPathEditCallback);
            ImGui::SameLine();
            if (ImGui::Button("Select comparison...")) selectComparisonFile();
            if (g_diffRunning.load()) {
                if (ImGui::Button("Cancel diff")) {
                    if (g_diffCancellation) g_diffCancellation->store(true);
                }
                ImGui::SameLine();
                ImGui::TextUnformatted("Running...");
            } else if (ImGui::Button("Compare")) {
                startDiff();
            }
            std::string text;
            std::string error;
            {
                std::lock_guard<std::mutex> lock(g_diffMutex);
                text = g_diffText;
                error = g_diffError;
            }
            if (!error.empty()) ImGui::TextWrapped("Error: %s", error.c_str());
            ImGui::Separator();
            ImGui::BeginChild("DiffReport", ImVec2(0, 0), true,
                              ImGuiWindowFlags_HorizontalScrollbar);
            ImGui::TextUnformatted(text.c_str());
            ImGui::EndChild();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Graph")) {
            renderCallGraph();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("CFG")) {
            renderCfg();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Xrefs")) {
            renderXrefs();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Export")) {
            ImGui::TextUnformatted("Export the current static workspace. The sample is never executed.");
            auto exportText = [&](const wchar_t* defaultName, const std::string& content) {
                g_exportMessage.clear();
                g_exportError.clear();
                std::string error;
                if (saveTextWithDialog(defaultName, content, error)) {
                    g_exportMessage = "Export saved.";
                } else if (!error.empty()) {
                    g_exportError = error;
                }
            };
            auto requireMap = [&]() {
                if (!g_codeIsPe || g_functionMap.entries.empty() || !currentWorkspaceContentMatches()) {
                    g_exportMessage.clear();
                    g_exportError = "Analyze the current file content to export its function map.";
                    return false;
                }
                return true;
            };
            if (ImGui::Button("Export call graph DOT") && requireMap())
                exportText(L"virussense-callgraph.dot", vs::callGraphDot(g_functionMap));
            ImGui::SameLine();
            if (ImGui::Button("Export call graph GraphML") && requireMap())
                exportText(L"virussense-callgraph.graphml", vs::callGraphGraphML(g_functionMap));
            if (ImGui::Button("Export function map JSON") && requireMap())
                exportText(L"virussense-functions.json", vs::functionMapJson(g_functionMap));
            ImGui::SameLine();
            if (ImGui::Button("Export workspace Markdown")) {
                if (!g_filePath[0] || !currentWorkspaceContentMatches()) {
                    g_exportMessage.clear();
                    g_exportError = "The current file content does not match the workspace. Run Analyze again.";
                } else {
                    exportText(L"virussense-workspace.md", vs::workspaceMarkdown(
                        utf8ToWide(g_filePath), g_summary, g_tabs, g_functionMap));
                }
            }
            if (ImGui::Button("Export raw analysis JSON")) {
                const std::string json = currentReportJson();
                if (json.empty()) {
                    g_exportMessage.clear();
                    g_exportError = "Run Analyze for the current file before exporting raw JSON.";
                } else {
                    exportText(L"virussense-report.json", json);
                }
            }
            if (ImGui::Button("Export HTML report")) {
                const std::string html = currentReportHtml();
                if (html.empty()) {
                    g_exportMessage.clear();
                    g_exportError = "Run Analyze for the current file before exporting HTML.";
                } else {
                    exportText(L"virussense-report.html", html);
                }
            }
            if (ImGui::Button("Export plain-language report")) {
                const std::string text = currentUnderstandingText();
                if (text.empty()) {
                    g_exportMessage.clear();
                    g_exportError = "Run Analyze for the current file before exporting Understanding Mode.";
                } else {
                    exportText(L"virussense-understanding.txt", text);
                }
            }
            if (!g_exportMessage.empty()) ImGui::TextWrapped("%s", g_exportMessage.c_str());
            if (!g_exportError.empty()) ImGui::TextWrapped("Error: %s", g_exportError.c_str());
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Cluster")) {
            renderCluster();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Bookmarks")) {
            renderBookmarks();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Workspace")) {
            renderWorkspace();
            ImGui::EndTabItem();
        }
        if (ImGui::BeginTabItem("Decompiled")) {
            pollDecompile();
            if (!g_codeIsPe) {
                ImGui::TextUnformatted("Select and analyze a PE file to enable Ghidra pseudocode.");
            } else {
                ImGui::TextUnformatted("Engine: Ghidra headless (external, Apache-2.0)");
                ImGui::TextUnformatted("Static analysis only; the sample is never executed.");
                if (!decompileContextValid())
                    ImGui::TextUnformatted("Run Analyze for the current file to enable decompilation.");
                ImGui::BeginDisabled(!decompileContextValid());
                if (ImGui::Button("Decompile selected")) startDecompile(true);
                ImGui::SameLine();
                if (ImGui::Button("Decompile all")) startDecompile(false);
                ImGui::EndDisabled();
                ImGui::SameLine();
                if (g_decompileRunning.load()) {
                    if (ImGui::Button("Cancel")) vs::requestGhidraCancellation();
                    ImGui::SameLine();
                    ImGui::TextUnformatted("Running...");
                } else {
                    ImGui::TextUnformatted("Ready");
                }

                std::string text;
                std::string error;
                std::string diagnostics;
                bool truncated = false;
                {
                    std::lock_guard<std::mutex> lock(g_decompileMutex);
                    text = g_decompiledText;
                    error = g_decompiledError;
                    diagnostics = g_decompiledDiagnostics;
                    truncated = g_decompiledTruncated;
                }
                ImGui::InputText("Filter pseudocode", g_decompiledSearch,
                                 IM_ARRAYSIZE(g_decompiledSearch));
                if (!g_decompiledNavigationMessage.empty())
                    ImGui::TextWrapped("%s", g_decompiledNavigationMessage.c_str());
                const std::vector<DecompiledFunctionRef> functionRefs = decompiledFunctionRefs(text);
                if (!functionRefs.empty()) {
                    const std::string preview = "Function index (" +
                        std::to_string(functionRefs.size()) + ")";
                    if (ImGui::BeginCombo("Pseudocode functions", preview.c_str())) {
                        for (size_t i = 0; i < functionRefs.size(); ++i) {
                            const auto& ref = functionRefs[i];
                            const std::string label = mapHex(ref.rva) + " | " + ref.name +
                                "##decompiled-function-" + std::to_string(i);
                            if (!ImGui::Selectable(label.c_str())) continue;
                            size_t matched = std::numeric_limits<size_t>::max();
                            for (size_t functionIndex = 0;
                                 functionIndex < g_functionMap.entries.size(); ++functionIndex) {
                                if (g_functionMap.entries[functionIndex].address == ref.rva) {
                                    matched = functionIndex;
                                    break;
                                }
                            }
                            if (matched == std::numeric_limits<size_t>::max()) {
                                for (size_t functionIndex = 0;
                                     functionIndex < g_functionMap.entries.size(); ++functionIndex) {
                                    const auto& entry = g_functionMap.entries[functionIndex];
                                    if (ref.rva >= entry.address && ref.rva < entry.endAddress) {
                                        matched = functionIndex;
                                        break;
                                    }
                                }
                            }
                            if (matched != std::numeric_limits<size_t>::max()) {
                                selectFunction(matched, true);
                                g_decompiledSearch[0] = '\0';
                                g_decompiledScrollLine = ref.line;
                                g_decompiledNavigationMessage = "Navigated to " + ref.name +
                                    " (" + mapHex(ref.rva) + ").";
                            } else {
                                g_decompiledNavigationMessage = "No approximate function range matches " +
                                    mapHex(ref.rva) + ".";
                            }
                        }
                        ImGui::EndCombo();
                    }
                }
                ImGui::SameLine();
                if (ImGui::Button("Export pseudocode")) {
                    g_exportMessage.clear();
                    g_exportError.clear();
                    std::string exportError;
                    if (saveTextWithDialog(L"virussense-pseudocode.c", text, exportError))
                        g_exportMessage = "Pseudocode exported.";
                    else if (!exportError.empty()) g_exportError = exportError;
                }
                if (!error.empty()) ImGui::TextWrapped("Error: %s", error.c_str());
                if (truncated) ImGui::TextUnformatted("Output is truncated to the display limit.");
                if (!g_exportMessage.empty()) ImGui::TextWrapped("%s", g_exportMessage.c_str());
                if (!g_exportError.empty()) ImGui::TextWrapped("Error: %s", g_exportError.c_str());
                if (!diagnostics.empty() && ImGui::CollapsingHeader("Diagnostics")) {
                    ImGui::BeginChild("DecompiledDiagnostics", ImVec2(0, 160), true,
                                      ImGuiWindowFlags_HorizontalScrollbar);
                    ImGui::TextUnformatted(diagnostics.c_str());
                    ImGui::EndChild();
                }
                ImGui::Separator();
                size_t decompiledMatches = 0;
                const std::string filteredDecompiled =
                    filterCodeText(text, g_decompiledSearch, decompiledMatches);
                if (g_decompiledSearch[0] != '\0')
                    ImGui::Text("Matching lines: %llu",
                                static_cast<unsigned long long>(decompiledMatches));
                ImGui::BeginChild("DecompiledReport", ImVec2(0, 0), true,
                                  ImGuiWindowFlags_HorizontalScrollbar);
                ImGui::TextUnformatted(filteredDecompiled.c_str());
                if (g_decompiledScrollLine != std::numeric_limits<size_t>::max()) {
                    const float lineHeight = ImGui::GetTextLineHeightWithSpacing();
                    ImGui::SetScrollY(static_cast<float>(g_decompiledScrollLine - 1) * lineHeight);
                    g_decompiledScrollLine = std::numeric_limits<size_t>::max();
                }
                ImGui::EndChild();
            }
            ImGui::EndTabItem();
        }
        ImGui::EndTabBar();
    }
    ImGui::End();

    if (g_settingsOpen) {
        ImGui::SetNextWindowSize(ImVec2(680, 600), ImGuiCond_FirstUseEver);
        if (ImGui::Begin("Settings", &g_settingsOpen)) {
            if (ImGui::Checkbox("Show avatar", &g_showAvatar)) persistPreferences();
            if (ImGui::Checkbox("Light theme", &g_lightTheme)) {
                applyTheme(g_lightTheme);
                persistPreferences();
            }
            ImGui::Separator();
            ImGui::Text("VirusSense 1.0.0");
            ImGui::TextWrapped("Offline static analysis. Samples are never executed.");
            ImGui::TextWrapped("Avatar is embedded in the exe; assets/avatar.jpg is a fallback.");
            ImGui::Separator();
            ImGui::InputText("Ghidra home (optional)", g_ghidraHome, IM_ARRAYSIZE(g_ghidraHome));
            if (ImGui::IsItemDeactivatedAfterEdit()) persistPreferences();
            ImGui::TextWrapped("Leave empty to use VIRUSSENSE_GHIDRA_HOME or tools/ghidra.");
            ImGui::InputText("Custom rules JSON", g_customRulesPathUtf8,
                             IM_ARRAYSIZE(g_customRulesPathUtf8),
                             ImGuiInputTextFlags_CallbackEdit, customRulesPathEditCallback);
            ImGui::SameLine();
            if (ImGui::Button("Select rules...")) selectCustomRulesFile();
            ImGui::TextWrapped("Preferences: %s",
                               wideToUtf8(vs::uiPreferencesStoragePath()).c_str());
            ImGui::Separator();
            ImGui::TextUnformatted("Profiles");
            ImGui::InputText("Profile name", g_profileName, IM_ARRAYSIZE(g_profileName));
            ImGui::SameLine();
            if (ImGui::Button("Save profile")) saveProfile();
            if (ImGui::CollapsingHeader("Saved profiles")) {
                for (size_t i = 0; i < g_profiles.size(); ++i) {
                    ImGui::PushID(static_cast<int>(i));
                    ImGui::TextUnformatted(g_profiles[i].name.c_str());
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Load")) loadProfile(i);
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Delete")) {
                        deleteProfile(i);
                        ImGui::PopID();
                        break;
                    }
                    ImGui::PopID();
                }
            }
            if (ImGui::CollapsingHeader("Recent files")) {
                for (size_t i = 0; i < g_recentFiles.size(); ++i) {
                    ImGui::PushID(static_cast<int>(i));
                    ImGui::TextUnformatted(wideToUtf8(g_recentFiles[i]).c_str());
                    ImGui::SameLine();
                    if (ImGui::SmallButton("Open")) openRecentFile(i);
                    ImGui::PopID();
                }
                if (g_recentFiles.empty()) ImGui::TextUnformatted("No recent files.");
            }
            if (!g_preferencesMessage.empty())
                ImGui::TextWrapped("%s", g_preferencesMessage.c_str());
            if (ImGui::Button("Save preferences")) persistPreferences();
            ImGui::SameLine();
            if (ImGui::Button("Reload preferences")) reloadPreferences();
            ImGui::SameLine();
            if (ImGui::Button("Close")) g_settingsOpen = false;
        }
        ImGui::End();
    }
    renderCommandPalette();
}

static bool createDeviceD3D(HWND window) {
    DXGI_SWAP_CHAIN_DESC description{};
    description.BufferCount = 2;
    description.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    description.BufferDesc.RefreshRate.Numerator = 60;
    description.BufferDesc.RefreshRate.Denominator = 1;
    description.Flags = DXGI_SWAP_CHAIN_FLAG_ALLOW_MODE_SWITCH;
    description.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    description.OutputWindow = window;
    description.SampleDesc.Count = 1;
    description.Windowed = TRUE;
    description.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    const D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0 };
    D3D_FEATURE_LEVEL selectedLevel;
    const HRESULT result = D3D11CreateDeviceAndSwapChain(
        nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, 0, levels, 2, D3D11_SDK_VERSION,
        &description, &g_swapChain, &g_device, &selectedLevel, &g_context);
    if (result != S_OK) return false;
    createRenderTarget();
    return g_renderTarget != nullptr;
}

static void createRenderTarget() {
    cleanupRenderTarget();
    if (!g_swapChain || !g_device) return;
    ID3D11Texture2D* backBuffer = nullptr;
    const HRESULT bufferResult = g_swapChain->GetBuffer(0, IID_PPV_ARGS(&backBuffer));
    if (FAILED(bufferResult) || !backBuffer) {
        cleanupRenderTarget();
        return;
    }
    const HRESULT viewResult = g_device->CreateRenderTargetView(backBuffer, nullptr, &g_renderTarget);
    backBuffer->Release();
    if (FAILED(viewResult) || !g_renderTarget) cleanupRenderTarget();
}

static void cleanupRenderTarget() {
    if (g_renderTarget) {
        g_renderTarget->Release();
        g_renderTarget = nullptr;
    }
}

static void cleanupDeviceD3D() {
    cleanupAvatarTexture();
    cleanupRenderTarget();
    if (g_swapChain) { g_swapChain->Release(); g_swapChain = nullptr; }
    if (g_context) { g_context->Release(); g_context = nullptr; }
    if (g_device) { g_device->Release(); g_device = nullptr; }
}

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND window, UINT message,
                                                               WPARAM wParam, LPARAM lParam);

static LRESULT WINAPI wndProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(window, message, wParam, lParam)) return true;
    switch (message) {
        case WM_KEYDOWN:
            if (wParam == 'K' && (GetKeyState(VK_CONTROL) & 0x8000)) {
                g_commandQuery[0] = '\0';
                g_commandPaletteOpen = true;
                return 0;
            }
            break;
        case WM_SIZE:
            if (wParam == SIZE_MINIMIZED) return 0;
            g_resizeWidth = LOWORD(lParam);
            g_resizeHeight = HIWORD(lParam);
            return 0;
        case WM_SYSCOMMAND:
            if ((wParam & 0xfff0) == SC_KEYMENU) return 0;
            break;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int showCommand) {
    ImGui_ImplWin32_EnableDpiAwareness();
    const float scale = ImGui_ImplWin32_GetDpiScaleForMonitor(
        MonitorFromPoint(POINT{0, 0}, MONITOR_DEFAULTTOPRIMARY));

    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.style = CS_CLASSDC;
    windowClass.lpfnWndProc = wndProc;
    windowClass.hInstance = instance;
    windowClass.lpszClassName = L"VirusSenseImGuiWindow";
    RegisterClassExW(&windowClass);
    HWND window = CreateWindowW(windowClass.lpszClassName, L"VirusSense - ImGui Static Analyzer",
                                WS_OVERLAPPEDWINDOW, 100, 100,
                                static_cast<int>(1280 * scale), static_cast<int>(800 * scale),
                                nullptr, nullptr, instance, nullptr);
    if (!window) return 1;
    if (!createDeviceD3D(window)) {
        cleanupDeviceD3D();
        DestroyWindow(window);
        return 1;
    }
    ShowWindow(window, showCommand);
    UpdateWindow(window);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    applyTheme(g_lightTheme);
    ImGui::GetStyle().ScaleAllSizes(scale);
    ImGui_ImplWin32_Init(window);
    ImGui_ImplDX11_Init(g_device, g_context);
    loadAvatarTexture();

    bool done = false;
    while (!done) {
        MSG message{};
        while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
            TranslateMessage(&message);
            DispatchMessageW(&message);
            if (message.message == WM_QUIT) done = true;
        }
        if (done) break;
        if (g_swapChainOccluded && g_swapChain->Present(0, DXGI_PRESENT_TEST) == DXGI_STATUS_OCCLUDED) {
            Sleep(10);
            continue;
        }
        g_swapChainOccluded = false;
        if (g_resizeWidth != 0 && g_resizeHeight != 0) {
            cleanupRenderTarget();
            g_swapChain->ResizeBuffers(0, g_resizeWidth, g_resizeHeight, DXGI_FORMAT_UNKNOWN, 0);
            g_resizeWidth = g_resizeHeight = 0;
            createRenderTarget();
        }

        ImGui_ImplDX11_NewFrame();
        ImGui_ImplWin32_NewFrame();
        ImGui::NewFrame();
        renderUi();
        ImGui::Render();
        const float clearColor[4] = {0.08f, 0.09f, 0.11f, 1.0f};
        g_context->OMSetRenderTargets(1, &g_renderTarget, nullptr);
        g_context->ClearRenderTargetView(g_renderTarget, clearColor);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
        const HRESULT presentResult = g_swapChain->Present(1, 0);
        g_swapChainOccluded = presentResult == DXGI_STATUS_OCCLUDED;
    }

    ImGui_ImplDX11_Shutdown();
    ImGui_ImplWin32_Shutdown();
    ImGui::DestroyContext();
    shutdownAnalysisAndDiff();
    shutdownDecompile();
    shutdownAllStringXrefs();
    shutdownWorkspace();
    vs::shutdownGhidra();
    cleanupDeviceD3D();
    DestroyWindow(window);
    return 0;
}
