#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

for tool in cmake ctest; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'Missing required tool: %s\n' "$tool" >&2
        exit 1
    fi
done

if ! command -v "${CXX:-c++}" >/dev/null 2>&1; then
    printf 'Missing a C++17 compiler. Set CXX to a Linux compiler.\n' >&2
    exit 1
fi

build_dir=${BUILD_DIR:-build-linux}
cmake -S . -B "$build_dir" \
    -DCMAKE_BUILD_TYPE=Release \
    -DVS_BUILD_TESTS=ON
cmake --build "$build_dir" --parallel
ctest --test-dir "$build_dir" --output-on-failure

printf 'Linux build and tests completed in %s\n' "$build_dir"
