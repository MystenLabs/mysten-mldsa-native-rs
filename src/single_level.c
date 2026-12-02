/*
 * Copyright (c), Mysten Labs, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Single-level (ML-DSA-65) entry file, used by every build without the mldsa44 or
 * mldsa87 feature: upstream's single-compilation-unit source, with the parameter set
 * arriving via build.rs defines.
 *
 * Native builds ask this crate's runtime probe about the CPU instead of upstream's
 * default hook, which assumes the machine that built the binary is the machine that
 * runs it. build.rs sets a dispatch define for exactly those builds.
 */
#if defined(MLD_BUILD_X86_64_DISPATCH) || defined(MLD_BUILD_AARCH64_DISPATCH)
#include "native_dispatch.h"
#endif

#include "mldsa_native.c"

#include "build_checks.h"
