/*
 * Copyright (C) 2026 The pgvictoria community
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list
 * of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this
 * list of conditions and the following disclaimer in the documentation and/or other
 * materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its contributors may
 * be used to endorse or promote products derived from this software without specific
 * prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
 * THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 * TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <mctf.h>
#include <tscommon.h>
#include <suggest.h>

#include <stdint.h>
#include <string.h>

MCTF_TEST_SETUP(suggest)
{
   pgvictoria_test_setup();
}

MCTF_TEST_TEARDOWN(suggest)
{
   pgvictoria_test_teardown();
}

/* Sizes must use the unit names PostgreSQL accepts: "kB", "MB" and "GB". */
MCTF_TEST(test_suggest_unit_names)
{
   const char* unit = NULL;

   MCTF_ASSERT(calculations_gb_or_mb_or_kb_unit(2ULL * 1024 * 1024 * 1024, &unit) == 2, cleanup);
   MCTF_ASSERT_STR_EQ(unit, "GB", cleanup);

   MCTF_ASSERT(calculations_gb_or_mb_or_kb_unit(3ULL * 1024 * 1024, &unit) == 3, cleanup);
   MCTF_ASSERT_STR_EQ(unit, "MB", cleanup);

   MCTF_ASSERT(calculations_gb_or_mb_or_kb_unit(4011520ULL * 1024, &unit) == 4011520, cleanup);
   MCTF_ASSERT_STR_EQ(unit, "kB", cleanup);

cleanup:
   MCTF_FINISH();
}
