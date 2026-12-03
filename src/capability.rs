// Copyright (c), Mysten Labs, Inc.
// SPDX-License-Identifier: Apache-2.0

//! Runtime CPU probe for the native backends.
//!
//! The vendored C asks "may I use this CPU feature?" through
//! `mld_sys_check_capability()`; `native_dispatch.h` routes that call to the
//! function below. Detection comes from the `cpufeatures` crate on x86_64 and
//! from `std` on aarch64. Both cache what they detect at run time, so repeated
//! calls are cheap.
//!
//! The capability numbers are positions in upstream's `mld_sys_cap` enum;
//! the single_level_*.c shims verify them at compile time.

use core::ffi::c_int;

// The AVX2 samplers also execute `popcnt`, which has a CPUID bit of its own.
#[cfg(target_arch = "x86_64")]
cpufeatures::new!(cpuid_avx2, "avx2", "popcnt");

/// Called from the vendored C. 1 = supported, 0 = fall back to portable code.
#[cfg(target_arch = "x86_64")]
#[no_mangle]
pub extern "C" fn mysten_mldsa_sys_check_capability(cap: c_int) -> c_int {
    // 0 = MLD_SYS_CAP_X86_64_AVX2. cpufeatures also checks OSXSAVE/XCR0, so
    // "yes" means the OS saves the YMM registers too.
    (cap == 0 && cpuid_avx2::init().get()) as c_int
}

/// Called from the vendored C. 1 = supported, 0 = fall back to portable code.
#[cfg(target_arch = "aarch64")]
#[no_mangle]
pub extern "C" fn mysten_mldsa_sys_check_capability(cap: c_int) -> c_int {
    match cap {
        // 1 = MLD_SYS_CAP_AARCH64_NEON: baseline on aarch64, always yes.
        // Returning 0 would quietly turn the native backend into portable C.
        1 => 1,
        // 2 = MLD_SYS_CAP_AARCH64_SHA3. std answers this and not cpufeatures: on Linux
        // cpufeatures 0.2.17 says yes when only the SHA512 bit is set, and on Apple it
        // panics if the sysctl fails, which aborts the process from an extern "C" fn.
        2 => std::arch::is_aarch64_feature_detected!("sha3") as c_int,
        _ => 0,
    }
}

/// Stub for targets with no native backend; the C never asks here.
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[no_mangle]
pub extern "C" fn mysten_mldsa_sys_check_capability(_cap: c_int) -> c_int {
    0
}

#[cfg(test)]
mod tests {
    // CI sets MYSTEN_MLDSA_EXPECT_PROBE so that a leg cannot quietly test the other mode:
    // "1" where the assembly kernels must run, "0" on the emulated CPU without AVX2.
    // Those legs run this test with --include-ignored. It fails when the variable is
    // missing, so a leg cannot skip the check by losing it.
    #[test]
    #[ignore = "needs MYSTEN_MLDSA_EXPECT_PROBE, which CI sets"]
    fn probe_answers_what_ci_expects() {
        let expected = std::env::var("MYSTEN_MLDSA_EXPECT_PROBE")
            .expect("MYSTEN_MLDSA_EXPECT_PROBE must be set to 0 or 1");
        // The arithmetic backend's capability: AVX2 on x86_64, NEON on aarch64.
        let cap = if cfg!(target_arch = "x86_64") { 0 } else { 1 };
        let answer = super::mysten_mldsa_sys_check_capability(cap);
        assert_eq!(answer.to_string(), expected);
        // NEON is a constant answer, so the line above never reaches the SHA3 probe.
        // Every Mac with this architecture has SHA3; other runners may not. rustc enables
        // `sha3` for this target, so std may answer here without asking the OS.
        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        assert_eq!(
            super::mysten_mldsa_sys_check_capability(2).to_string(),
            expected
        );
    }
}
