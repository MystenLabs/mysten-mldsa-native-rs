/*
 * Copyright (c), Mysten Labs, Inc.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Multi-level single translation unit, following upstream's
 * examples/monolithic_build_multilevel (and AWS-LC's production ml_dsa.c): include the
 * single-compilation-unit source once per enabled parameter set. ML-DSA-65 is this
 * crate's always-on level, so it carries the level-independent code (FIPS202/Keccak,
 * shared helpers); the optional levels exclude it. Level-specific symbols are namespaced
 * per parameter set, so the sections cannot collide.
 *
 * Only compiled when the mldsa44 or mldsa87 cargo feature is on (see build.rs, which
 * translates the features into MLD_BUILD_LEVEL_* defines); the default build compiles
 * single_level.c instead. KEEP_SHARED_HEADERS stays defined throughout: it stops
 * mldsa_native.c from undefining the macros of the level-independent headers at its end, so
 * those headers are processed once, and build_checks.h still sees the capability and
 * backend macros after the last inclusion.
 */

/* build.rs passes the namespace prefix without a parameter set for this file. The
 * namespacing machinery appends 44, 65 or 87 itself, which gives ML-DSA-65 the same
 * MYSTEN_MLDSA65_* symbols as the single-level build and keeps the sys.rs link names valid
 * in both build shapes. */
#if !defined(MLD_CONFIG_NAMESPACE_PREFIX)
#error "multilevel.c compiled without MLD_CONFIG_NAMESPACE_PREFIX; see build.rs"
#endif

/* Native builds ask this crate's runtime probe about the CPU instead of upstream's default
 * hook, which assumes the machine that built the binary is the machine that runs it. One
 * include covers every level below, because the header only redirects a macro and the probe
 * itself lives in Rust (src/capability.rs), shared by all parameter sets. single_level.c
 * does the same thing for the default build. */
#if defined(MLD_BUILD_X86_64_DISPATCH) || defined(MLD_BUILD_AARCH64_DISPATCH)
#include "native_dispatch.h"
#endif

#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_MULTILEVEL_NO_SHARED

#if defined(MLD_BUILD_LEVEL_44)
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#endif /* MLD_BUILD_LEVEL_44 */

#if defined(MLD_BUILD_LEVEL_87)
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#endif /* MLD_BUILD_LEVEL_87 */

#include "build_checks.h"
