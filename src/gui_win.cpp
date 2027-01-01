#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>

#include <algorithm>
#include <cwchar>
#include <string>
#include <vector>

#include "gui_inspect.hpp"

#ifdef _MSC_VER
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "comctl32.lib")
#endif

namespace {

struct AnalysisView {
    std::wstring summary;
    std::vector<std::wstring> tabs;
};

enum ControlId {
    ID_SELECT_FILE = 1001,
    ID_ANALYZE = 1002,
    ID_PATH_EDIT = 1003,
    ID_RESULT_EDIT = 1004,
};

HWND g_pathEdit = nullptr;
HWND g_resultEdit = nullptr;
HWND g_selectButton = nullptr;
HWND g_analyzeButton = nullptr;
HWND g_tabControl = nullptr;
std::vector<std::wstring> g_tabTexts;

std::wstring utf8ToWide(const std::string& text) {
    if (text.empty()) return {};
    const size_t maxBytes = 4u * 1024u * 1024u;
    const std::string input = text.substr(0, maxBytes);
    const int inputSize = static_cast<int>(input.size());
    UINT codePage = CP_UTF8;
    DWORD flags = MB_ERR_INVALID_CHARS;
    int needed = MultiByteToWideChar(codePage, flags, input.data(), inputSize, nullptr, 0);
    if (needed <= 0) {
        codePage = CP_ACP;
        flags = 0;
        needed = MultiByteToWideChar(codePage, flags, input.data(), inputSize, nullptr, 0);
    }
    if (needed <= 0) return L"Unable to display the analyzer output.";
    std::wstring result(static_cast<size_t>(needed), L'\0');
    MultiByteToWideChar(codePage, flags, input.data(), inputSize, result.data(), needed);
    return result;
}

std::wstring windowsError(DWORD error) {
    LPWSTR buffer = nullptr;
    const DWORD length = FormatMessageW(
        FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM |
            FORMAT_MESSAGE_IGNORE_INSERTS,
        nullptr, error, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr);
    std::wstring message = length && buffer
        ? std::wstring(buffer, length)
        : L"Windows error " + std::to_wstring(error);
    if (buffer) LocalFree(buffer);
    return message;
}

bool readFileText(const std::wstring& path, std::string& output) {
    output.clear();
    HANDLE file = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) return false;
    char buffer[8192];
    for (;;) {
        DWORD received = 0;
        if (!ReadFile(file, buffer, static_cast<DWORD>(sizeof(buffer)), &received, nullptr)) {
            CloseHandle(file);
            return false;
        }
        if (received == 0) break;
        output.append(buffer, received);
    }
    CloseHandle(file);
    return true;
}

bool createTempOutput(const wchar_t* prefix, HANDLE& handle, std::wstring& path) {
    handle = nullptr;
    path.clear();
    wchar_t directory[MAX_PATH + 1];
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (length == 0 || length >= MAX_PATH) return false;
    wchar_t file[MAX_PATH + 1];
    if (!GetTempFileNameW(directory, prefix, 0, file)) return false;
    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE output = CreateFileW(file, GENERIC_WRITE, FILE_SHARE_READ, &security,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (output == INVALID_HANDLE_VALUE) {
        DeleteFileW(file);
        return false;
    }
    handle = output;
    path = file;
    return true;
}

bool createTempPath(const wchar_t* prefix, std::wstring& path) {
    path.clear();
    wchar_t directory[MAX_PATH + 1];
    const DWORD length = GetTempPathW(MAX_PATH, directory);
    if (length == 0 || length >= MAX_PATH) return false;
    wchar_t file[MAX_PATH + 1];
    if (!GetTempFileNameW(directory, prefix, 0, file)) return false;
    path = file;
    return true;
}

AnalysisView makeView(const std::wstring& message) {
    AnalysisView view;
    view.summary = message;
    view.tabs.assign(8, message);
    return view;
}

AnalysisView runAnalysis(const std::wstring& samplePath) {
    wchar_t modulePath[MAX_PATH + 1];
    const DWORD moduleLength = GetModuleFileNameW(nullptr, modulePath, MAX_PATH);
    if (moduleLength == 0 || moduleLength >= MAX_PATH)
        return makeView(L"Unable to locate the GUI module.");
    std::wstring cliPath(modulePath, moduleLength);
    const size_t slash = cliPath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) return makeView(L"Unable to locate virussense.exe.");
    cliPath.replace(slash + 1, std::wstring::npos, L"virussense.exe");
    if (GetFileAttributesW(cliPath.c_str()) == INVALID_FILE_ATTRIBUTES)
        return makeView(L"Error: virussense.exe was not found next to virussense_gui.exe.");

    HANDLE outputHandle = nullptr;
    HANDLE errorHandle = nullptr;
    std::wstring outputPath;
    std::wstring errorPath;
    std::wstring jsonPath;
    if (!createTempOutput(L"vsr", outputHandle, outputPath))
        return makeView(L"Unable to create a temporary output file.");
    if (!createTempOutput(L"vsr", errorHandle, errorPath)) {
        CloseHandle(outputHandle);
        DeleteFileW(outputPath.c_str());
        return makeView(L"Unable to create a temporary error file.");
    }
    if (!createTempPath(L"vsj", jsonPath)) {
        CloseHandle(outputHandle);
        CloseHandle(errorHandle);
        DeleteFileW(outputPath.c_str());
        DeleteFileW(errorPath.c_str());
        return makeView(L"Unable to create a temporary JSON report path.");
    }

    SECURITY_ATTRIBUTES security{};
    security.nLength = sizeof(security);
    security.bInheritHandle = TRUE;
    HANDLE nullInput = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                   &security, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (nullInput == INVALID_HANDLE_VALUE) {
        CloseHandle(outputHandle);
        CloseHandle(errorHandle);
        DeleteFileW(outputPath.c_str());
        DeleteFileW(errorPath.c_str());
        DeleteFileW(jsonPath.c_str());
        return makeView(L"Unable to open the null input device.");
    }

    std::wstring command = L"\"" + cliPath + L"\" \"" + samplePath +
                           L"\" --no-color --verbose --json \"" + jsonPath + L"\"";
    std::vector<wchar_t> commandBuffer(command.begin(), command.end());
    commandBuffer.push_back(L'\0');

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW | STARTF_USESTDHANDLES;
    startup.wShowWindow = SW_HIDE;
    startup.hStdInput = nullInput;
    startup.hStdOutput = outputHandle;
    startup.hStdError = errorHandle;
    PROCESS_INFORMATION process{};
    const BOOL created = CreateProcessW(cliPath.c_str(), commandBuffer.data(), nullptr, nullptr,
                                        TRUE, CREATE_NO_WINDOW, nullptr, nullptr, &startup, &process);
    const DWORD createError = created ? 0 : GetLastError();
    CloseHandle(nullInput);
    CloseHandle(outputHandle);
    CloseHandle(errorHandle);
    if (!created) {
        DeleteFileW(outputPath.c_str());
        DeleteFileW(errorPath.c_str());
        DeleteFileW(jsonPath.c_str());
        return makeView(L"Unable to start virussense.exe: " + windowsError(createError));
    }

    const DWORD waitResult = WaitForSingleObject(process.hProcess, 120000);
    const bool timedOut = waitResult == WAIT_TIMEOUT;
    if (timedOut) {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 5000);
    }
    DWORD exitCode = 0;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);

    std::string outputText;
    std::string errorText;
    std::string jsonText;
    const bool outputRead = readFileText(outputPath, outputText);
    const bool errorRead = readFileText(errorPath, errorText);
    const bool jsonRead = readFileText(jsonPath, jsonText);
    DeleteFileW(outputPath.c_str());
    DeleteFileW(errorPath.c_str());
    DeleteFileW(jsonPath.c_str());

    std::string text;
    if (!errorText.empty()) {
        text = errorText;
        if (!outputText.empty()) {
            text += "\n";
            text += outputText;
        }
    } else {
        text = outputText;
    }
    if (timedOut) text = "Analysis timed out.\n" + text;
    if (text.empty()) {
        text = outputRead && errorRead
            ? "Analysis finished with exit code " + std::to_string(exitCode) + "."
            : "Unable to read the analyzer output.";
    }

    AnalysisView view;
    view.summary = utf8ToWide(text);
    view.tabs.assign(8, view.summary);
    if (jsonRead && !jsonText.empty()) {
        std::string inspectionError;
        const std::vector<std::string> sections = vs::buildInspectionTabs(jsonText, inspectionError);
        if (sections.size() == 7) {
            for (size_t i = 0; i < sections.size(); ++i)
                view.tabs[i + 1] = utf8ToWide(sections[i]);
        } else {
            const std::wstring message = L"Unable to parse JSON report: " +
                (inspectionError.empty() ? std::wstring(L"unknown error") :
                                           utf8ToWide(inspectionError));
            for (size_t i = 1; i < view.tabs.size(); ++i) view.tabs[i] = message;
        }
    } else {
        for (size_t i = 1; i < view.tabs.size(); ++i)
            view.tabs[i] = L"No JSON report was produced.";
    }
    return view;
}

void selectFile(HWND owner) {
    std::wstring file(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = owner;
    dialog.lpstrFile = file.data();
    dialog.nMaxFile = static_cast<DWORD>(file.size());
    dialog.lpstrFilter = L"All files\0*.*\0\0";
    dialog.Flags = OFN_EXPLORER | OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
    if (GetOpenFileNameW(&dialog)) {
        file.resize(std::wcslen(file.c_str()));
        SetWindowTextW(g_pathEdit, file.c_str());
    }
}

void showTab(int index) {
    if (index < 0 || static_cast<size_t>(index) >= g_tabTexts.size()) return;
    const std::wstring& text = g_tabTexts[static_cast<size_t>(index)];
    SetWindowTextW(g_resultEdit, text.empty() ? L"No data for this section." : text.c_str());
}

void analyze(HWND owner) {
    const int length = GetWindowTextLengthW(g_pathEdit);
    std::wstring path(static_cast<size_t>(length) + 1, L'\0');
    if (length > 0) GetWindowTextW(g_pathEdit, path.data(), length + 1);
    path.resize(static_cast<size_t>(length));
    if (path.empty()) {
        MessageBoxW(owner, L"Select a file first.", L"VirusSense", MB_OK | MB_ICONINFORMATION);
        return;
    }
    EnableWindow(g_analyzeButton, FALSE);
    SetWindowTextW(g_resultEdit, L"Analyzing...");
    UpdateWindow(owner);
    AnalysisView view = runAnalysis(path);
    g_tabTexts = view.tabs;
    if (g_tabTexts.empty()) g_tabTexts.push_back(view.summary);
    TabCtrl_SetCurSel(g_tabControl, 0);
    showTab(0);
    EnableWindow(g_analyzeButton, TRUE);
}

void layoutControls(int width, int height) {
    if (width < 360 || height < 260) return;
    MoveWindow(g_pathEdit, 55, 12, width - 235, 26, TRUE);
    MoveWindow(g_selectButton, width - 162, 12, 150, 28, TRUE);
    MoveWindow(g_analyzeButton, 12, 48, 120, 30, TRUE);
    MoveWindow(g_tabControl, 12, 88, width - 24, 30, TRUE);
    MoveWindow(g_resultEdit, 12, 124, width - 24, height - 136, TRUE);
}

LRESULT CALLBACK windowProc(HWND window, UINT message, WPARAM wParam, LPARAM lParam) {
    switch (message) {
        case WM_COMMAND:
            if (LOWORD(wParam) == ID_SELECT_FILE) {
                selectFile(window);
                return 0;
            }
            if (LOWORD(wParam) == ID_ANALYZE) {
                analyze(window);
                return 0;
            }
            break;
        case WM_NOTIFY:
            if (reinterpret_cast<LPNMHDR>(lParam)->code == TCN_SELCHANGE) {
                showTab(TabCtrl_GetCurSel(g_tabControl));
                return 0;
            }
            break;
        case WM_SIZE:
            layoutControls(LOWORD(lParam), HIWORD(lParam));
            return 0;
        case WM_CLOSE:
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(window, message, wParam, lParam);
}

void createControls(HWND window) {
    CreateWindowExW(0, L"STATIC", L"File:", WS_CHILD | WS_VISIBLE,
                    12, 15, 40, 20, window, nullptr, nullptr, nullptr);
    g_pathEdit = CreateWindowExW(0, L"EDIT", L"",
                                 WS_CHILD | WS_VISIBLE | WS_BORDER | ES_LEFT,
                                 55, 12, 500, 26, window,
                                 reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_PATH_EDIT)),
                                 nullptr, nullptr);
    SendMessageW(g_pathEdit, EM_SETLIMITTEXT, 32767, 0);
    g_selectButton = CreateWindowExW(0, L"BUTTON", L"Select file...",
                                     WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                     600, 12, 150, 28, window,
                                     reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_SELECT_FILE)),
                                     nullptr, nullptr);
    g_analyzeButton = CreateWindowExW(0, L"BUTTON", L"Analyze",
                                      WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                                      12, 48, 120, 30, window,
                                      reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_ANALYZE)),
                                      nullptr, nullptr);
    g_tabControl = CreateWindowExW(0, WC_TABCONTROLW, L"",
                                   WS_CHILD | WS_VISIBLE | WS_TABSTOP | TCS_TABS,
                                   12, 88, 760, 30, window, nullptr, nullptr, nullptr);
    const wchar_t* labels[] = {
        L"Summary", L"PE", L"Script", L"Archive",
        L"Strings", L"IOCs", L"Documents", L"Evidence",
    };
    g_tabTexts.assign(8, std::wstring(L"Run analysis to populate this tab."));
    for (size_t i = 0; i < 8; ++i) {
        TCITEMW item{};
        item.mask = TCIF_TEXT;
        item.pszText = const_cast<wchar_t*>(labels[i]);
        TabCtrl_InsertItem(g_tabControl, static_cast<int>(i), &item);
    }
    TabCtrl_SetCurSel(g_tabControl, 0);
    g_resultEdit = CreateWindowExW(0, L"EDIT", L"",
                                   WS_CHILD | WS_VISIBLE | WS_BORDER | ES_MULTILINE |
                                       ES_READONLY | ES_AUTOVSCROLL | WS_VSCROLL,
                                   12, 124, 760, 450, window,
                                   reinterpret_cast<HMENU>(static_cast<INT_PTR>(ID_RESULT_EDIT)),
                                   nullptr, nullptr);
    SendMessageW(g_resultEdit, EM_SETLIMITTEXT, 4 * 1024 * 1024, 0);
    SetWindowTextW(g_resultEdit, L"Select a file and press Analyze.");
    RECT client{};
    GetClientRect(window, &client);
    layoutControls(client.right, client.bottom);
}

} // namespace

int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int showCommand) {
    INITCOMMONCONTROLSEX commonControls{};
    commonControls.dwSize = sizeof(commonControls);
    commonControls.dwICC = ICC_TAB_CLASSES;
    InitCommonControlsEx(&commonControls);

    const wchar_t className[] = L"VirusSenseGuiWindow";
    WNDCLASSEXW windowClass{};
    windowClass.cbSize = sizeof(windowClass);
    windowClass.lpfnWndProc = windowProc;
    windowClass.hInstance = instance;
    windowClass.hCursor = LoadCursor(nullptr, IDC_ARROW);
    windowClass.hbrBackground = reinterpret_cast<HBRUSH>(static_cast<INT_PTR>(COLOR_WINDOW + 1));
    windowClass.lpszClassName = className;
    if (!RegisterClassExW(&windowClass) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
        return 1;

    HWND window = CreateWindowExW(0, className, L"VirusSense - Static File Analyzer",
                                  WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT,
                                  960, 650, nullptr, nullptr, instance, nullptr);
    if (!window) return 1;
    createControls(window);
    ShowWindow(window, showCommand);
    UpdateWindow(window);

    MSG message{};
    while (GetMessageW(&message, nullptr, 0, 0) > 0) {
        TranslateMessage(&message);
        DispatchMessageW(&message);
    }
    return static_cast<int>(message.wParam);
}
