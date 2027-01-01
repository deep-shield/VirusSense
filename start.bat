@echo off
setlocal
cd /d "%~dp0"

if not exist "build" mkdir "build"

where c++ >nul 2>nul
if errorlevel 1 (
    echo Error: c++ was not found. Install MinGW-w64 and add it to PATH.
    pause
    exit /b 1
)

echo Building VirusSense CLI...
c++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Isrc ^
    src\main.cpp ^
    src\core\types.cpp ^
    src\core\buffer.cpp ^
    src\core\entropy.cpp ^
    src\core\hashing.cpp ^
    src\core\file_type.cpp ^
    src\core\strings.cpp ^
    src\core\json.cpp ^
    src\core\scoring.cpp ^
    src\intel\api_db.cpp ^
    src\intel\rule_db.cpp ^
    src\intel\ioc_patterns.cpp ^
    src\parsers\pe_parser.cpp ^
    src\parsers\script_parser.cpp ^
    src\parsers\archive_parser.cpp ^
    src\parsers\cfb.cpp ^
    src\parsers\ovba.cpp ^
    src\parsers\doc_parser.cpp ^
    src\report\console_report.cpp ^
    src\report\json_report.cpp ^
    src\report\markdown_report.cpp ^
    -o "build\virussense.exe"
if errorlevel 1 (
    echo.
    echo CLI build failed.
    pause
    exit /b 1
)

echo Building VirusSense GUI...
c++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Isrc ^
    src\gui_win.cpp ^
    src\gui_json.cpp ^
    src\gui_inspect.cpp ^
    src\core\types.cpp ^
    src\core\buffer.cpp ^
    src\core\entropy.cpp ^
    src\core\hashing.cpp ^
    src\core\file_type.cpp ^
    src\core\strings.cpp ^
    src\core\json.cpp ^
    src\core\scoring.cpp ^
    src\intel\api_db.cpp ^
    src\intel\rule_db.cpp ^
    src\intel\ioc_patterns.cpp ^
    src\parsers\pe_parser.cpp ^
    src\parsers\script_parser.cpp ^
    src\parsers\archive_parser.cpp ^
    src\parsers\cfb.cpp ^
    src\parsers\ovba.cpp ^
    src\parsers\doc_parser.cpp ^
    src\report\console_report.cpp ^
    src\report\json_report.cpp ^
    src\report\markdown_report.cpp ^
    -o "build\virussense_gui.exe" -mwindows -lcomdlg32 -lcomctl32
if errorlevel 1 (
    echo.
    echo GUI build failed.
    pause
    exit /b 1
)

echo Build complete: build\virussense.exe and build\virussense_gui.exe
if "%~1"=="" (
    echo Starting VirusSense GUI...
    start "" "build\virussense_gui.exe"
    pause
    exit /b 0
)

"build\virussense.exe" %*
set "VS_RC=%errorlevel%"
exit /b %VS_RC%
