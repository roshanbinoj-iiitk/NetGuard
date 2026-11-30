cmake_minimum_required(VERSION 3.16)
project(netguard VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "Build type" FORCE)
endif()

option(NETGUARD_BUILD_TESTS "Build the GoogleTest suite" ON)
option(NETGUARD_WERROR "Treat compiler warnings as errors" OFF)
option(NETGUARD_SANITIZE "Build with AddressSanitizer + UBSan" OFF)
option(NETGUARD_FUZZ "Build libFuzzer harnesses (clang; implies ASan+UBSan)" OFF)
option(NETGUARD_BENCH "Build Google Benchmark micro-benchmarks" OFF)

if(NETGUARD_FUZZ)
  set(NETGUARD_SANITIZE ON)
  set(NETGUARD_BUILD_TESTS OFF)
  # Instrument the library for coverage feedback; the harnesses add the driver.
  add_compile_options(-fsanitize=fuzzer-no-link)
endif()

# Warning flags shared by every target we own (not by third-party code).
add_library(netguard_warnings INTERFACE)
target_compile_options(netguard_warnings INTERFACE
  -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
  $<$<BOOL:${NETGUARD_WERROR}>:-Werror>)

if(NETGUARD_SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined)
endif()

# Core library: pcap reading, header decoding, formatting. The CLI and the
# tests both link it.
add_library(netguard_core
  src/af_packet_source.cpp
  src/checksum.cpp
  src/decode.cpp
  src/format.cpp
  src/headers.cpp
  src/packet_source.cpp
  src/pcap_reader.cpp)
target_include_directories(netguard_core PUBLIC include)
target_link_libraries(netguard_core PRIVATE netguard_warnings)

add_executable(netguard-cli src/main.cpp)
target_link_libraries(netguard-cli PRIVATE netguard_core netguard_warnings)

if(NETGUARD_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
if(NETGUARD_FUZZ)
  add_subdirectory(fuzz)
endif()
if(NETGUARD_BENCH)
  add_subdirectory(bench)
endif()
