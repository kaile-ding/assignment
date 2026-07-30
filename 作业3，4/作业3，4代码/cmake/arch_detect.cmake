/**
 * CMake arch-detect module
 *
 * Detects supported instruction-set extensions and sets HAS_* variables.
 */
include(CheckCCompilerFlag)

# ── helper macro ──────────────────────────────────────────────────────
macro(check_isa flag has_var)
    check_c_compiler_flag(${flag} ${has_var})
    if(${has_var})
        message(STATUS "  ${flag} … supported")
    else()
        message(STATUS "  ${flag} … NOT supported")
    endif()
endmacro()

message(STATUS "Detecting x86 ISA extensions …")
check_isa("-mavx2"  HAS_AVX2)
check_isa("-mavx512f -mavx512vl -mavx512bw" HAS_AVX512)
check_isa("-maes"    HAS_AESNI)
check_isa("-mpclmul" HAS_PCLMUL)
check_isa("-msgx"    HAS_SGX)      # optional; both AES-NI + PCLMUL needed for GCM
check_isa("-mgfni"   HAS_GFNI)
check_isa("-msha"    HAS_X86_SHA)
check_isa("-mssse3"  HAS_SSSE3)
check_isa("-msse4.1" HAS_SSE41)
check_isa("-msse2"   HAS_SSE2)

message(STATUS "Detecting ARM ISA extensions …")
check_isa("-march=armv8-a+simd"     HAS_NEON)
check_isa("-march=armv8-a+crypto"   HAS_ARM_CRYPTO)
check_isa("-march=armv8.2-a+sm4"    HAS_ARM_SM4)

# ── exported to parent scope ──────────────────────────────────────────
# So CMakeLists.txt can use if(HAS_AVX2) … endif()
