/*
 * Copyright (c), Mysten Labs, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Compile-time checks for a build of the vendored C. Every entry file
 * (single_level.c, multilevel.c) includes this header as its last line, so the
 * checks see the definitions and the configuration of the translation unit that is
 * actually compiled.
 *
 * It produces no code.
 */

#include <stddef.h>
#include <stdint.h>

/* mldsa_native.c undefines the public header's macros at its end, so the size
 * constants are read again here. Constants only: the prototypes below are compared
 * with the definitions already in this translation unit. */
#define MLD_CONFIG_CONSTANTS_ONLY
#include "mldsa_native.h"

/*
 * ABI checks for the functions declared in `sys.rs`.
 *
 * Rust's `extern "C"` declarations assume the C function signatures are correct.
 * If a future update of mldsa-native changes a function's prototype but keeps the
 * same symbol name, everything still compiles and links, but every call through
 * FFI has undefined behavior.
 *
 * Each bound function is re-declared here with the exact prototype that `sys.rs`
 * expects. In C, a declaration that conflicts with the definition is a compile-time
 * error, so any ABI drift is caught during the build.
 *
 * Keep this file and `sys.rs` in sync. If a re-pin causes these declarations to
 * stop compiling, update both files together after confirming the ABI change is
 * intentional.
 *
 * The constants define the serialized ML-DSA object sizes exposed through the Rust
 * API and must not change without deliberate review. This is critical for Sui.
 */
typedef char mld_assert_seed_len[(MLDSA_SEEDBYTES == 32) ? 1 : -1];
typedef char mld_assert_rnd_len[(MLDSA_RNDBYTES == 32) ? 1 : -1];
typedef char mld_assert_pk_len[(MLDSA65_PUBLICKEYBYTES == 1952) ? 1 : -1];
typedef char mld_assert_sk_len[(MLDSA65_SECRETKEYBYTES == 4032) ? 1 : -1];
typedef char mld_assert_sig_len[(MLDSA65_BYTES == 3309) ? 1 : -1];

int MYSTEN_MLDSA65_keypair_internal(
    uint8_t pk[1952],
    uint8_t sk[4032],
    const uint8_t seed[32]);

int MYSTEN_MLDSA65_signature_internal(
    uint8_t sig[3309],
    const uint8_t *m,
    size_t mlen,
    const uint8_t *pre,
    size_t prelen,
    const uint8_t rnd[32],
    const uint8_t sk[4032],
    int externalmu);

int MYSTEN_MLDSA65_verify(
    const uint8_t sig[3309],
    const uint8_t *m,
    size_t mlen,
    const uint8_t *ctx,
    size_t ctxlen,
    const uint8_t pk[1952]);

/* The optional parameter sets, checked the same way when their feature is on. */
#if defined(MLD_BUILD_LEVEL_44)
typedef char mld_assert_pk_len_44[(MLDSA44_PUBLICKEYBYTES == 1312) ? 1 : -1];
typedef char mld_assert_sk_len_44[(MLDSA44_SECRETKEYBYTES == 2560) ? 1 : -1];
typedef char mld_assert_sig_len_44[(MLDSA44_BYTES == 2420) ? 1 : -1];

int MYSTEN_MLDSA44_keypair_internal(
    uint8_t pk[1312],
    uint8_t sk[2560],
    const uint8_t seed[32]);

int MYSTEN_MLDSA44_signature_internal(
    uint8_t sig[2420],
    const uint8_t *m,
    size_t mlen,
    const uint8_t *pre,
    size_t prelen,
    const uint8_t rnd[32],
    const uint8_t sk[2560],
    int externalmu);

int MYSTEN_MLDSA44_verify(
    const uint8_t sig[2420],
    const uint8_t *m,
    size_t mlen,
    const uint8_t *ctx,
    size_t ctxlen,
    const uint8_t pk[1312]);
#endif /* MLD_BUILD_LEVEL_44 */

#if defined(MLD_BUILD_LEVEL_87)
typedef char mld_assert_pk_len_87[(MLDSA87_PUBLICKEYBYTES == 2592) ? 1 : -1];
typedef char mld_assert_sk_len_87[(MLDSA87_SECRETKEYBYTES == 4896) ? 1 : -1];
typedef char mld_assert_sig_len_87[(MLDSA87_BYTES == 4627) ? 1 : -1];

int MYSTEN_MLDSA87_keypair_internal(
    uint8_t pk[2592],
    uint8_t sk[4896],
    const uint8_t seed[32]);

int MYSTEN_MLDSA87_signature_internal(
    uint8_t sig[4627],
    const uint8_t *m,
    size_t mlen,
    const uint8_t *pre,
    size_t prelen,
    const uint8_t rnd[32],
    const uint8_t sk[4896],
    int externalmu);

int MYSTEN_MLDSA87_verify(
    const uint8_t sig[4627],
    const uint8_t *m,
    size_t mlen,
    const uint8_t *ctx,
    size_t ctxlen,
    const uint8_t pk[2592]);
#endif /* MLD_BUILD_LEVEL_87 */

/*
 * CPU safety checks for the native backends.
 */

/* The assembly backends are only safe behind the runtime probe. Without
 * native_dispatch.h upstream answers the capability question from compile-time
 * flags, and a CPU without the feature dies with SIGILL. This catches a build.rs
 * refactor that enables a backend but drops the dispatch define. */
#if (defined(MLD_CONFIG_USE_NATIVE_BACKEND_ARITH) ||    \
     defined(MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202)) && \
    !defined(MLD_CONFIG_CUSTOM_CAPABILITY_FUNC)
#error "native backend compiled without the runtime capability probe; see build.rs"
#endif

#if defined(MLD_BUILD_X86_64_DISPATCH)
/*
 * The runtime probe can only guard the hand-written kernels. If the compiler is itself
 * allowed to target AVX2, it emits AVX2 into this unguarded C (auto-vectorization, inlined
 * memcpy), and a pre-AVX2 CPU then dies with SIGILL before the probe can say no -- silently
 * voiding the feature's entire safety story. build.rs never passes an arch flag, but
 * environment CFLAGS are appended after its flags and would win, so refuse to build rather
 * than emit a binary that is unsafe on the machines this dispatch exists to protect.
 *
 * If you are deliberately targeting AVX2-only hardware, drop the `native` feature (the
 * portable C is always safe) or build without the arch flag and let the probe do its job.
 */
/* __AVX__ covers AVX2 and also plain -mavx, which puts VEX code in the C the same way.
 * SSE4.2 and POPCNT are not refused: some distributions make x86-64-v2 the default. */
#if defined(__AVX__)
#error "the C must not be compiled with AVX or AVX2 enabled (-mavx/-mavx2/-march=...): it would put ungated vector code in the portable fallback path. See src/build_checks.h"
#endif

/* The Rust probe (src/capability.rs) hard-codes capability 0 as "AVX2" without seeing
 * upstream's mld_sys_cap enum. This pins the enum position: a re-pin that reorders
 * mld_sys_cap fails here at compile time instead of silently misrouting the probe. */
typedef char mld_assert_avx2_cap_is_zero[(MLD_SYS_CAP_X86_64_AVX2 == 0) ? 1 : -1];

/* The whole point of the native feature is that the assembly backend is actually
 * selected. build.rs enables it by defining MLD_SYS_X86_64_AVX2 (the macro upstream's
 * sys.h normally derives from __AVX2__); if a re-pin renames either macro, the build
 * would otherwise fall back to portable C silently and only a benchmark would notice. */
#if !defined(MLD_ARITH_BACKEND_X86_64_DEFAULT)
#error "native feature requested but the x86_64 AVX2 backend was not selected; see build.rs"
#endif
#if !defined(MLD_USE_NATIVE_FIPS202_X4)
#error "native feature requested but the x86_64 Keccak backend was not selected; see build.rs"
#endif
#endif /* MLD_BUILD_X86_64_DISPATCH */

#if defined(MLD_BUILD_AARCH64_DISPATCH)
/*
 * Same idea as the __AVX2__ check above. If CFLAGS enable SHA3 (-march=...+sha3), the
 * compiler may put SHA3-era instructions into the plain C, which the runtime probe
 * cannot protect; a CPU without SHA3 (Graviton2, Cortex-A72) would crash with SIGILL.
 * Refuse to build instead. macOS and Catalyst are exempt because clang defines the
 * macro there by default and every Mac CPU has SHA3. iOS is not: A12 iPhones lack SHA3.
 */
#if defined(__APPLE__)
#include <TargetConditionals.h>
#endif
#if defined(__ARM_FEATURE_SHA3) && \
    !(defined(__APPLE__) && (TARGET_OS_OSX || TARGET_OS_MACCATALYST))
#error "the C must not be compiled with SHA3 enabled (-march=...+sha3): it would put SHA3-era instructions in the portable fallback path. See src/build_checks.h"
#endif

/* The Rust probe (src/capability.rs) hard-codes the capability numbers without seeing
 * upstream's mld_sys_cap enum. These pin the enum positions: a re-pin that reorders
 * mld_sys_cap fails here at compile time instead of silently misrouting the probe --
 * which would be a SIGILL, not a slowdown. */
typedef char mld_assert_aarch64_neon_cap[(MLD_SYS_CAP_AARCH64_NEON == 1) ? 1 : -1];
typedef char mld_assert_aarch64_sha3_cap[(MLD_SYS_CAP_AARCH64_SHA3 == 2) ? 1 : -1];

/* Upstream sets this when its aarch64 arithmetic backend is compiled in; if a re-pin
 * renames the macros build.rs drives, the build would otherwise fall back to portable
 * C silently and only a benchmark would notice. */
#if !defined(MLD_ARITH_BACKEND_AARCH64)
#error "native feature requested but the aarch64 arithmetic backend was not selected; see build.rs"
#endif
#if !defined(MLD_USE_NATIVE_FIPS202_X1) && !defined(MLD_USE_NATIVE_FIPS202_X4)
#error "native feature requested but the aarch64 Keccak backend was not selected; see build.rs"
#endif
#endif /* MLD_BUILD_AARCH64_DISPATCH */
