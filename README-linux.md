# VirusSense Linux CLI

This directory is a separate Linux port of VirusSense. The original Windows source tree is not modified.

## Scope

The Linux target is the offline static-analysis CLI. It reads files as bytes and does not execute samples. Windows GUI, Win32 decompiler integration, DirectX/ImGui, and Windows workspace modules are excluded from non-Windows builds by the existing CMake conditions.

Official Ghidra can be used separately for decompilation when appropriate. It is not bundled or recreated here.

## Prerequisites

- Linux with CMake and CTest;
- a C++17 compiler (`c++`, `g++`, or `clang++`);
- Python 3 for integration tests;
- optional zlib and libarchive development packages for deeper OOXML/PDF and archive scanning.

On Fedora, install the compiler and build tools with the distribution's official packages. On Ubuntu/Debian, use the corresponding official build-essential and CMake packages.

## Build and test

```bash
chmod +x scripts/build-linux.sh
./scripts/build-linux.sh
```

Or run the steps manually:

```bash
cmake -S . -B build-linux -DCMAKE_BUILD_TYPE=Release -DVS_BUILD_TESTS=ON
cmake --build build-linux --parallel
ctest --test-dir build-linux --output-on-failure
```

The resulting CLI is `build-linux/virussense`.

## Usage

```bash
./build-linux/virussense sample.exe --json report.json --no-color
./build-linux/virussense sample.pdf --md report.md --explain
./build-linux/virussense archive.zip --html report.html
```

The integration tests generate synthetic, inert samples. They do not execute those samples. Do not use real malware in tests.

## Verification status

The Linux source copy has been audited and compared with the official cross-platform repository files. A native Linux build has not been run on the current Windows host because no Linux C++ toolchain is available there. The build script has only been syntax-checked.
