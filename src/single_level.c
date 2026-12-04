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

/* Keeps the macros of the level-independent headers defined after the inclusion below.
 * build_checks.h reads them, and without this define they survive only because of the
 * order of upstream's #undef list. multilevel.c defines it for the same reason. */
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS
#include "mldsa_native.c"

#include "build_checks.h"
