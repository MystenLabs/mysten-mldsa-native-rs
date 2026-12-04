// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Builds the vendored mldsa-native library (git submodule at `deps/mldsa-native`; see
//! `PROVENANCE.md` for the pinned commit) for the ML-DSA-65 parameter set.
//!
//! There are two implementations:
//!
//! - Portable C: always available and works on every supported target.
//! - Native backend: uses architecture-specific assembly for better performance.
//!   On AArch64 this is the NEON backend. On x86_64 this is the AVX2 backend.
//!
//! The build intentionally mirrors upstream's monolithic build. mldsa-native is designed to
//! be compiled as a single translation unit: `mldsa_native.c` `#include`s every
//! implementation file, so exactly one entry file per build `#include`s it:
//! `src/single_level.c`, or `src/multilevel.c` when an optional level is on. If someone
//! adds upstream implementation files to this build as separate units, every function will
//! be defined twice and the link will fail.
//!
//! Both entry files end by including `src/build_checks.h`, which produces no code. It
//! contains compile-time checks that fail if a future update of mldsa-native changes the
//! ABI we expose through Rust FFI (function signatures or size constants), and the CPU
//! safety checks for the native backends. That catches incompatible upstream changes
//! during the build instead of at runtime.
//!
//! The default build compiles only the portable C implementation, which works on every
//! target. The `native` feature swaps in mldsa-native's formally verified assembly
//! backends where available:
//!
//! - aarch64: NEON is baseline hardware, so the arithmetic backend is selected at compile
//!   time. FEAT_SHA3 (the ARMv8.4-A Keccak kernels) is not baseline, and the compiler pulls
//!   it in whenever it defines `__ARM_FEATURE_SHA3`, Apple's clang does so by default, so
//!   those kernels are gated behind a runtime HWCAP/sysctl probe (src/capability.rs).
//!   Without it, a binary built on an SHA3-capable host SIGILLs on a Neoverse N1 (Graviton2)
//!   or Cortex-A72 class CPU, because upstream's default capability hook assumes the build
//!   host and the run host are the same machine.
//! - x86_64: AVX2 is not baseline, so the backend is compiled in but every kernel call is
//!   gated behind a runtime CPU probe (native_dispatch.h + src/capability.rs); machines
//!   without AVX2 run the portable C. The C is deliberately compiled *without* `-mavx2`:
//!   the AVX2 code must stay confined to the probe-gated hand-written kernels, and an
//!   arch flag would let the compiler emit AVX2 into the unguarded C (auto-vectorization,
//!   memcpy expansion), crashing pre-AVX2 machines. src/build_checks.h refuses to
//!   compile if the compiler targets AVX or AVX2. `cc` also turns `-C target-cpu` and
//!   `-C target-feature` from RUSTFLAGS into compiler flags, so a build that enables AVX
//!   that way must drop the `native` feature. The backend is enabled by defining
//!   `MLD_SYS_X86_64_AVX2` directly instead - the same macro upstream's sys.h derives
//!   from `__AVX2__`. If a re-pin renames either macro, build_checks.h notices
//!   that no backend got selected and fails the compile.
//! - Elsewhere (and under MSVC, which can neither assemble the GAS-syntax asm bundle nor
//!   call the SysV-ABI kernels): the portable C builds with a cargo warning.
//! - wasm32-unknown-unknown: portable C built freestanding because the target has no C library.
//!   A minimal `<string.h>` shim satisfies mldsa-native's header dependency, with the `mem*`
//!   implementations supplied by Rust's `compiler_builtins`.
//!
//! Outputs are identical across backends; the pinned seed->key and fixed-rnd signing
//! tests prove it.
//!
//! `MLD_CONFIG_NO_RANDOMIZED_API` removes mldsa-native's API variants that obtain
//! randomness themselves. This crate always passes randomness (seed / rnd) explicitly
//! across the FFI boundary, so the vendored C never needs to call a random-number
//! generator, and no `randombytes` symbol exists at link time.
//!
//! `MLD_CONFIG_INTERNAL_API_QUALIFIER=static` rides on the single-translation-unit shape:
//! internal helpers become `static`, so only the public API (and, with `native`, the
//! assembly kernels) is exported. `MLD_CONFIG_NAMESPACE_PREFIX` gives those symbols a
//! prefix of our own: `MYSTEN_MLDSA65`, `MYSTEN_MLDSA44` and `MYSTEN_MLDSA87` per level,
//! and `MYSTEN_MLDSA` for code the levels share. They cannot collide with another copy of
//! mldsa-native in the same binary, which would use upstream's default
//! `PQCP_MLDSA_NATIVE_MLDSA65`.
//!
//! The code is compiled as C99 to match upstream's CI. MSVC ignores the C99 flag, which is
//! harmless because upstream keeps the code C90-compatible.
//!
//! The optional `mldsa44` / `mldsa87` features add those parameter sets through
//! `src/multilevel.c`, which follows upstream's multilevel monobuild shape: one translation
//! unit that includes the implementation once per level, with ML-DSA-65 carrying the shared
//! FIPS202 code so the extra levels only add their own. It composes with `native`, since a
//! single assembly unit serves every compiled level.
//!
//! The way this build drives the vendored C follows AWS-LC; configure the C through
//! `MLD_CONFIG_*` defines rather than patching it, replace the capability hook with
//! our own CPU check, and compile the C without arch flags so vector code stays inside the
//! probe-gated assembly.

use std::path::PathBuf;

// Start of the prefix on every exported symbol. A single-level build appends `65` to it.
// A multilevel build passes it bare: upstream's namespacing then appends 44, 65 or 87, and
// code shared between the levels keeps the bare base. Must match the link names in
// src/sys.rs and the prototypes in src/build_checks.h.
const NAMESPACE_BASE: &str = "MYSTEN_MLDSA";

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let src = manifest_dir.join("deps/mldsa-native/mldsa");

    if !src.join("mldsa_native.c").exists() {
        panic!(
            "mldsa-native submodule not found at {}. Run `git submodule update --init` in the repo root.",
            src.display()
        );
    }

    let native = std::env::var_os("CARGO_FEATURE_NATIVE").is_some();
    let level44 = std::env::var_os("CARGO_FEATURE_MLDSA44").is_some();
    let level87 = std::env::var_os("CARGO_FEATURE_MLDSA87").is_some();
    let multilevel = level44 || level87;
    let target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let target_endian = std::env::var("CARGO_CFG_TARGET_ENDIAN").unwrap_or_default();
    let target_vendor = std::env::var("CARGO_CFG_TARGET_VENDOR").unwrap_or_default();
    // The asm bundle is GAS syntax and its x86_64 kernels use the SysV calling convention;
    // MSVC handles neither, so native there falls back to the portable C.
    let gnu_compatible_cc = target_env != "msvc";
    // Upstream's NEON backend is little-endian only (sys.h checks __AARCH64EL__). With
    // this endian check, a big-endian aarch64 build gets portable C plus the warning
    // below; without it, it would fail on build_checks.h's backend-selected #error.
    let native_aarch64 =
        native && target_arch == "aarch64" && target_endian == "little" && gnu_compatible_cc;
    let native_x86_64 = native && target_arch == "x86_64" && gnu_compatible_cc;
    let native_enabled = native_aarch64 || native_x86_64;
    if native && !native_enabled {
        println!(
            "cargo:warning=the `native` feature currently accelerates aarch64 and x86_64 \
             with GNU-compatible toolchains only; building the portable C backend for \
             {target_arch}-{target_env}"
        );
    }

    let namespace_prefix = if multilevel {
        NAMESPACE_BASE.to_string()
    } else {
        format!("{NAMESPACE_BASE}65")
    };

    let mut build = cc::Build::new();
    build
        .include(&src)
        .define("MLD_CONFIG_NO_RANDOMIZED_API", None)
        .define("MLD_CONFIG_INTERNAL_API_QUALIFIER", "static")
        .define("MLD_CONFIG_NAMESPACE_PREFIX", namespace_prefix.as_str())
        .std("c99");

    // Signing keeps about 70 KiB of temporaries in one stack frame. A frame that large can
    // step over a guard page without touching it, so ask for the stack probes that clang
    // on Linux leaves off by default. This is best effort: a compiler that does not know
    // the flag builds without probes. Windows targets probe by default, and so does
    // Apple's clang. Other clangs ignore the flag for Apple targets, so it is not passed.
    if std::env::var_os("CARGO_CFG_UNIX").is_some()
        && target_vendor != "apple"
        && target_arch != "wasm32"
    {
        build.flag_if_supported("-fstack-clash-protection");
    }

    // wasm32-unknown-unknown has no C library. Build the portable backend
    // freestanding and provide the small set of libc declarations it needs
    // through src/wasm32-freestanding. The corresponding mem* symbols are
    // supplied by Rust's compiler_builtins at link time.
    let freestanding_include = manifest_dir.join("src/wasm32-freestanding");
    if target_arch == "wasm32" {
        build
            .flag("-ffreestanding")
            .flag("-isystem")
            .flag(freestanding_include.to_str().unwrap());
    }

    // Exactly one entry file compiles the upstream single-compilation-unit. Both route
    // upstream's capability question to the Rust probe (src/capability.rs) in native
    // builds, and both end with the compile-time checks in src/build_checks.h. Both
    // architectures need the probe, for different reasons: on x86_64 the AVX2 arithmetic
    // backend is not baseline, and on aarch64 NEON is but the ARMv8.4-A FEAT_SHA3 Keccak
    // kernels are not (Apple clang defines __ARM_FEATURE_SHA3 by default, so they get
    // compiled in and would SIGILL on a Neoverse N1 / Cortex-A72 class CPU).
    if multilevel {
        // multilevel.c names the parameter sets itself.
        build.file(manifest_dir.join("src/multilevel.c"));
        if level44 {
            build.define("MLD_BUILD_LEVEL_44", None);
        }
        if level87 {
            build.define("MLD_BUILD_LEVEL_87", None);
        }
        if !level44 {
            // The shared pass compiles the helpers of every level, and one of them
            // (mld_polyw1_pack_88) has ML-DSA-44 as its only caller. It is `static` here,
            // so without that level the compiler drops it and warns that it is unused.
            build.flag_if_supported("-Wno-unused-function");
        }
    } else {
        build
            .file(manifest_dir.join("src/single_level.c"))
            .define("MLD_CONFIG_PARAMETER_SET", "65");
    }

    let mut asm = cc::Build::new();
    if native_enabled {
        build
            .define("MLD_CONFIG_USE_NATIVE_BACKEND_ARITH", None)
            .define("MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202", None);
        if native_aarch64 {
            build.define("MLD_BUILD_AARCH64_DISPATCH", None);
        }
        if native_x86_64 {
            // Enables the AVX2 backend without letting the compiler itself emit AVX2; see
            // the module comment. MLD_BUILD_X86_64_DISPATCH marks builds carrying the
            // dispatch machinery: the entry files gate their native_dispatch.h include
            // on it, and build_checks.h gates the x86_64 checks on it.
            build
                .define("MLD_SYS_X86_64_AVX2", None)
                .define("MLD_BUILD_X86_64_DISPATCH", None);
        }
        // One assembly unit covers every level; for multilevel builds upstream compiles it
        // with MLD_CONFIG_MULTILEVEL_WITH_SHARED (see examples/monolithic_build_multilevel_native).
        asm.file(src.join("mldsa_native_asm.S"))
            .include(&src)
            .define("MLD_CONFIG_USE_NATIVE_BACKEND_ARITH", None)
            .define("MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202", None)
            .define("MLD_CONFIG_NAMESPACE_PREFIX", namespace_prefix.as_str());
        if multilevel {
            // Same as the C: shared asm kernels take the level-free base prefix and the
            // machinery appends the parameter set to level-specific ones.
            asm.define("MLD_CONFIG_MULTILEVEL_WITH_SHARED", None);
        } else {
            asm.define("MLD_CONFIG_PARAMETER_SET", "65");
        }
        if native_x86_64 {
            // Same backend switch as the C side: hand-written mnemonics need no -mavx2,
            // but the kernels' preprocessor guards need the backend to be selected.
            asm.define("MLD_SYS_X86_64_AVX2", None);
        }
    }

    build.compile("mldsa65");
    // After mldsa65, so the assembly library comes later on the link line: GNU ld only
    // takes symbols from a static library that are already needed when it reaches it.
    if native_enabled {
        asm.compile("mldsa_native_asm");
    }

    println!("cargo:rerun-if-changed={}", src.display());
    for f in [
        "src/build_checks.h",
        "src/multilevel.c",
        "src/native_dispatch.h",
        "src/single_level.c",
        "src/wasm32-freestanding/string.h",
    ] {
        println!("cargo:rerun-if-changed={}", manifest_dir.join(f).display());
    }
}
