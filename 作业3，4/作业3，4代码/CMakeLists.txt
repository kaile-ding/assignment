cmake_minimum_required(VERSION 3.16)
project(crypto_impl LANGUAGES C CXX)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# ── platform detection ────────────────────────────────────────────────
include(cmake/arch_detect.cmake)

# Determine target architecture
if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64|i686|i386")
    set(ARCH_X86 TRUE)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64|armv8")
    set(ARCH_ARM64 TRUE)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "arm")
    set(ARCH_ARM TRUE)
endif()

message(STATUS "Target architecture: ${CMAKE_SYSTEM_PROCESSOR}")

# ── compile options ───────────────────────────────────────────────────
if(MSVC)
    add_compile_options(/W3 /O2)
else()
    add_compile_options(-Wall -Wextra -O3 -fomit-frame-pointer)
endif()

# ── include paths ─────────────────────────────────────────────────────
set(COMMON_INCLUDES ${CMAKE_SOURCE_DIR}/include)

# ═══════════════════════════════════════════════════════════════════════
#  Common library (utilities, CPU features)
# ═══════════════════════════════════════════════════════════════════════
add_library(common STATIC
    src/common/common.c
)

# Select CPU feature detection source
if(ARCH_X86)
    target_sources(common PRIVATE src/common/cpu_features_x86.c)
elseif(ARCH_ARM64 OR ARCH_ARM)
    target_sources(common PRIVATE src/common/cpu_features_arm.c)
else()
    target_sources(common PRIVATE src/common/cpu_features_stub.c)
endif()

target_include_directories(common PUBLIC ${COMMON_INCLUDES})

# ═══════════════════════════════════════════════════════════════════════
#  SM4
# ═══════════════════════════════════════════════════════════════════════
add_library(sm4 STATIC
    src/sm4/sm4_ref.c
    src/sm4/sm4_ttable.c
    src/sm4/sm4_dispatch.c
)
target_include_directories(sm4 PUBLIC ${COMMON_INCLUDES})
target_link_libraries(sm4 PUBLIC common)

if(HAS_AVX2)
    target_sources(sm4 PRIVATE src/sm4/sm4_shuffle.c)
    set_source_files_properties(src/sm4/sm4_shuffle.c
        PROPERTIES COMPILE_FLAGS "-mavx2 -mfma")
endif()

if(HAS_ARM_SM4 OR HAS_ARM_CRYPTO)
    target_sources(sm4 PRIVATE src/sm4/sm4_arm.c)
    if(HAS_ARM_SM4)
        set_source_files_properties(src/sm4/sm4_arm.c
            PROPERTIES COMPILE_FLAGS "-march=armv8.2-a+sm4")
    else()
        set_source_files_properties(src/sm4/sm4_arm.c
            PROPERTIES COMPILE_FLAGS "-march=armv8-a+crypto")
    endif()
endif()

# ═══════════════════════════════════════════════════════════════════════
#  AES
# ═══════════════════════════════════════════════════════════════════════
add_library(aes STATIC
    src/aes/aes_ref.c
    src/aes/aes_ttable.c
    src/aes/aes_dispatch.c
)
target_include_directories(aes PUBLIC ${COMMON_INCLUDES})
target_link_libraries(aes PUBLIC common)

if(HAS_AESNI)
    target_sources(aes PRIVATE src/aes/aes_aesni.c)
    set_source_files_properties(src/aes/aes_aesni.c
        PROPERTIES COMPILE_FLAGS "-maes -mpclmul")
endif()

if(HAS_ARM_CRYPTO)
    target_sources(aes PRIVATE src/aes/aes_arm.c)
    set_source_files_properties(src/aes/aes_arm.c
        PROPERTIES COMPILE_FLAGS "-march=armv8-a+crypto")
endif()

# ═══════════════════════════════════════════════════════════════════════
#  GIFT
# ═══════════════════════════════════════════════════════════════════════
add_library(gift STATIC
    src/gift/gift_ref.c
    src/gift/gift_bitslice.c
    src/gift/gift_dispatch.c
)
target_include_directories(gift PUBLIC ${COMMON_INCLUDES})
target_link_libraries(gift PUBLIC common)

# ═══════════════════════════════════════════════════════════════════════
#  TWINE
# ═══════════════════════════════════════════════════════════════════════
add_library(twine STATIC
    src/twine/twine_ref.c
    src/twine/twine_bitslice.c
    src/twine/twine_dispatch.c
)
target_include_directories(twine PUBLIC ${COMMON_INCLUDES})
target_link_libraries(twine PUBLIC common)

# ═══════════════════════════════════════════════════════════════════════
#  Modes (CTR, GCM, XTS)
# ═══════════════════════════════════════════════════════════════════════
add_library(modes STATIC
    src/modes/ctr.c
    src/modes/gcm.c
    src/modes/ghash.c
    src/modes/xts.c
)
target_include_directories(modes PUBLIC ${COMMON_INCLUDES})
target_link_libraries(modes PUBLIC common)
# modes uses cipher_api.h but does NOT link against any specific cipher
# (caller provides cipher_ctx_t*)

# ═══════════════════════════════════════════════════════════════════════
#  SM3
# ═══════════════════════════════════════════════════════════════════════
add_library(sm3 STATIC
    src/sm3/sm3_ref.c
    src/sm3/sm3_dispatch.c
)
target_include_directories(sm3 PUBLIC ${COMMON_INCLUDES})
target_link_libraries(sm3 PUBLIC common)

if(HAS_AVX2)
    target_sources(sm3 PRIVATE src/sm3/sm3_avx2.c)
    set_source_files_properties(src/sm3/sm3_avx2.c
        PROPERTIES COMPILE_FLAGS "-mavx2 -mfma")
endif()

if(HAS_AVX512)
    target_sources(sm3 PRIVATE src/sm3/sm3_avx512.c)
    set_source_files_properties(src/sm3/sm3_avx512.c
        PROPERTIES COMPILE_FLAGS "-mavx512f -mavx512vl -mavx512bw")
endif()

if(HAS_NEON OR HAS_ARM_CRYPTO)
    target_sources(sm3 PRIVATE src/sm3/sm3_arm.c)
    set_source_files_properties(src/sm3/sm3_arm.c
        PROPERTIES COMPILE_FLAGS "-march=armv8-a+simd")
endif()

# ═══════════════════════════════════════════════════════════════════════
#  Test runner
# ═══════════════════════════════════════════════════════════════════════
add_executable(run_tests
    tests/test_main.c
    tests/test_sm4.c
    tests/test_aes.c
    tests/test_gift.c
    tests/test_twine.c
    tests/test_modes.c
    tests/test_sm3.c
)
target_include_directories(run_tests PRIVATE ${COMMON_INCLUDES})
target_link_libraries(run_tests PRIVATE sm4 aes gift twine modes sm3 common)

# ═══════════════════════════════════════════════════════════════════════
#  Benchmark runner
# ═══════════════════════════════════════════════════════════════════════
add_executable(run_bench
    tests/bench_main.c
)
target_include_directories(run_bench PRIVATE ${COMMON_INCLUDES})
target_link_libraries(run_bench PRIVATE sm4 aes gift twine modes sm3 common)

# ═══════════════════════════════════════════════════════════════════════
#  Install
# ═══════════════════════════════════════════════════════════════════════
install(TARGETS common sm4 aes gift twine modes sm3
    ARCHIVE DESTINATION lib
    LIBRARY DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)
