# Google Benchmark micro-benchmarks. Use a Release build without sanitizers:
#   cmake -S . -B build-bench -DCMAKE_BUILD_TYPE=Release -DNETGUARD_BENCH=ON -DNETGUARD_BUILD_TESTS=OFF
#   cmake --build build-bench --target bench_decode
#   scripts/bench.sh build-bench
find_package(benchmark QUIET)
if(NOT benchmark_FOUND)
  include(FetchContent)
  set(BENCHMARK_ENABLE_TESTING OFF CACHE BOOL "" FORCE)
  set(BENCHMARK_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
  set(BENCHMARK_ENABLE_WERROR OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(googlebenchmark
    URL https://github.com/google/benchmark/archive/refs/tags/v1.9.1.tar.gz)
  FetchContent_MakeAvailable(googlebenchmark)
endif()

add_executable(bench_decode bench_decode.cpp)
target_link_libraries(bench_decode PRIVATE netguard_core netguard_warnings benchmark::benchmark)
target_compile_definitions(bench_decode PRIVATE
  NETGUARD_TEST_DATA_DIR="${PROJECT_SOURCE_DIR}/tests/data")
