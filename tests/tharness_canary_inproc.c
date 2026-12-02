/* SPDX-License-Identifier: GPL-3.0-or-later */
/* The in-process runner's canary (STM_TEST_NOFORK=1), judged by ctest: a
 * failing test and a passing one after it, the cases one process
 * survives. The in-process CI job's verdicts all come through this path. */
#include "tharness.h"

STM_TEST(canary_inproc_a_failed_assertion) { STM_ASSERT_TRUE(false); }

STM_TEST(canary_inproc_a_test_after_it_that_passes) { STM_ASSERT_TRUE(true); }

STM_TEST_MAIN("tharness_canary_inproc")
