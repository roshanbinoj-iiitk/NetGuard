# libFuzzer harnesses (clang only). Build with:
#   cmake -S . -B build-fuzz -DCMAKE_CXX_COMPILER=clang++ -DNETGUARD_FUZZ=ON
#   cmake --build build-fuzz --target fuzz_decode fuzz_pcap fuzz_tpacket_block
# Run:  build-fuzz/fuzz/fuzz_decode -max_total_time=60 fuzz/corpus/decode
foreach(h decode pcap tpacket_block)
  add_executable(fuzz_${h} fuzz_${h}.cpp)
  target_link_libraries(fuzz_${h} PRIVATE netguard_core)
  target_compile_options(fuzz_${h} PRIVATE -fsanitize=fuzzer)
  target_link_options(fuzz_${h} PRIVATE -fsanitize=fuzzer)
endforeach()
