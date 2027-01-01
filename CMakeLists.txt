cmake_minimum_required(VERSION 3.16)
project(VirusSense VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(VS_USE_ZLIB       "Use zlib for deflate streams (OOXML/PDF deep scan)" ON)
option(VS_USE_LIBARCHIVE "Use libarchive for 7z/RAR full listing when available" ON)
option(VS_BUILD_TESTS    "Build unit and integration tests" ON)

set(VS_SOURCES
  src/core/types.cpp
  src/core/cancellation.cpp
  src/core/buffer.cpp
  src/core/entropy.cpp
  src/core/hashing.cpp
  src/core/file_type.cpp
  src/core/strings.cpp
  src/core/json.cpp
  src/core/json_reader.cpp
  src/core/scoring.cpp
  src/intel/api_db.cpp
  src/intel/rule_db.cpp
  src/intel/custom_rules.cpp
  src/intel/behavior_map.cpp
  src/intel/understanding.cpp
  src/intel/rule_insights.cpp
  src/intel/ioc_patterns.cpp
  src/parsers/pe_parser.cpp
  src/parsers/pe_deep.cpp
  src/parsers/script_parser.cpp
  src/parsers/archive_parser.cpp
  src/parsers/cfb.cpp
  src/parsers/ovba.cpp
  src/parsers/doc_parser.cpp
  src/diff.cpp
  src/report/console_report.cpp
  src/report/json_report.cpp
  src/report/markdown_report.cpp
  src/report/html_report.cpp
)

add_library(vs_core STATIC ${VS_SOURCES})
target_include_directories(vs_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)

if(MSVC)
  target_compile_options(vs_core PRIVATE /W4 /utf-8)
  target_compile_definitions(vs_core PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
else()
  target_compile_options(vs_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(VS_USE_ZLIB)
  find_package(ZLIB QUIET)
  if(ZLIB_FOUND)
    target_compile_definitions(vs_core PRIVATE VS_HAVE_ZLIB=1)
    target_link_libraries(vs_core PRIVATE ZLIB::ZLIB)
    message(STATUS "VirusSense: zlib found - OOXML/PDF deep scan enabled")
  else()
    message(STATUS "VirusSense: zlib not found - deep scan of compressed streams disabled")
  endif()
endif()

if(VS_USE_LIBARCHIVE)
  find_package(LibArchive QUIET)
  if(LibArchive_FOUND)
    target_compile_definitions(vs_core PRIVATE VS_HAVE_LIBARCHIVE=1)
    target_link_libraries(vs_core PRIVATE LibArchive::LibArchive)
    message(STATUS "VirusSense: libarchive found - full 7z/RAR listing enabled")
  else()
    message(STATUS "VirusSense: libarchive not found - native ZIP/RAR parsers only, 7z probe only")
  endif()
endif()

add_executable(virussense src/main.cpp)
target_link_libraries(virussense PRIVATE vs_core)

if(WIN32)
  add_executable(virussense_gui WIN32
    src/gui_win.cpp
    src/gui_json.cpp
    src/gui_inspect.cpp)
  target_link_libraries(virussense_gui PRIVATE vs_core comdlg32 comctl32)
  if(MSVC)
    target_compile_options(virussense_gui PRIVATE /W4 /utf-8)
    target_compile_definitions(virussense_gui PRIVATE _CRT_SECURE_NO_WARNINGS NOMINMAX)
  else()
    target_compile_options(virussense_gui PRIVATE -Wall -Wextra -Wpedantic)
  endif()
endif()
if(MSVC)
  target_compile_options(virussense PRIVATE /W4 /utf-8)
else()
  target_compile_options(virussense PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(VS_BUILD_TESTS)
  enable_testing()
  add_executable(vs_tests tests/test_unit.cpp)
  target_link_libraries(vs_tests PRIVATE vs_core)
  add_test(NAME unit COMMAND vs_tests)

  add_executable(vs_research_tests tests/research_tests.cpp)
  target_link_libraries(vs_research_tests PRIVATE vs_core)
  if(WIN32)
    target_sources(vs_research_tests PRIVATE src/workspace.cpp)
  endif()
  add_test(NAME research_unit COMMAND vs_research_tests)

  find_package(Python3 QUIET COMPONENTS Interpreter)
  if(Python3_Interpreter_FOUND)
    add_test(NAME integration
      COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/tests/run_integration.py
              $<TARGET_FILE:virussense>
      WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR})
  else()
    message(WARNING "Python3 not found: integration tests will be disabled")
  endif()
endif()

install(TARGETS virussense RUNTIME DESTINATION bin)
