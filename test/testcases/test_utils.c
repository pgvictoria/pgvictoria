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
 *
 */
#include <pgvictoria.h>
#include <deque.h>
#include <json.h>
#include <mctf.h>
#include <message.h>
#include <utils.h>

#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

MCTF_TEST(test_utils_append_basic)
{
   char* s = NULL;

   s = pgvictoria_append(s, "foo");
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append to NULL should allocate a new buffer");
   MCTF_ASSERT_STR_EQ(s, "foo", cleanup, "expected 'foo'");

   s = pgvictoria_append(s, "bar");
   MCTF_ASSERT_STR_EQ(s, "foobar", cleanup, "expected 'foobar' after second append");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_append_null_source_is_noop)
{
   char* s = NULL;

   s = pgvictoria_append(s, "abc");
   /* Appending a NULL string must return the original buffer unchanged. */
   s = pgvictoria_append(s, NULL);
   MCTF_ASSERT_STR_EQ(s, "abc", cleanup, "appending NULL should be a no-op");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_append_int_and_char)
{
   char* s = NULL;

   s = pgvictoria_append(s, "n=");
   s = pgvictoria_append_int(s, 42);
   s = pgvictoria_append_char(s, '!');
   MCTF_ASSERT_STR_EQ(s, "n=42!", cleanup, "expected 'n=42!'");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_append_int_negative)
{
   char* s = NULL;

   s = pgvictoria_append_int(s, -7);
   MCTF_ASSERT_STR_EQ(s, "-7", cleanup, "expected '-7'");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_compare_string)
{
   MCTF_ASSERT(pgvictoria_compare_string(NULL, NULL), cleanup,
               "two NULLs should compare equal");
   MCTF_ASSERT(!pgvictoria_compare_string("a", NULL), cleanup,
               "non-NULL vs NULL should differ");
   MCTF_ASSERT(!pgvictoria_compare_string(NULL, "a"), cleanup,
               "NULL vs non-NULL should differ");
   MCTF_ASSERT(pgvictoria_compare_string("same", "same"), cleanup,
               "identical strings should compare equal");
   MCTF_ASSERT(!pgvictoria_compare_string("a", "b"), cleanup,
               "different strings should not compare equal");

cleanup:
   MCTF_FINISH();
}

MCTF_TEST(test_utils_append_numbers)
{
   char* s = NULL;

   /* The largest value of each type is the corner case: it needs every digit
      the buffer can hold, so a size argument that is one short truncates it
      silently rather than overflowing. */
   s = pgvictoria_append_int(NULL, INT_MIN);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_int returned NULL");
   MCTF_ASSERT_STR_EQ(s, "-2147483648", cleanup, "append_int truncated INT_MIN");
   free(s);
   s = NULL;

   s = pgvictoria_append_int(NULL, INT_MAX);
   MCTF_ASSERT_STR_EQ(s, "2147483647", cleanup, "append_int wrong for INT_MAX");
   free(s);
   s = NULL;

   s = pgvictoria_append_ulong(NULL, ULONG_MAX);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_ulong returned NULL");
   MCTF_ASSERT_STR_EQ(s, "18446744073709551615", cleanup, "append_ulong truncated ULONG_MAX");
   free(s);
   s = NULL;

   s = pgvictoria_append_ullong(NULL, ULLONG_MAX);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_ullong returned NULL");
   MCTF_ASSERT_STR_EQ(s, "18446744073709551615", cleanup, "append_ullong truncated ULLONG_MAX");
   free(s);
   s = NULL;

   /* Appending onto an existing string must concatenate, not replace */
   s = pgvictoria_append(NULL, "n=");
   s = pgvictoria_append_ulong(s, ULONG_MAX);
   MCTF_ASSERT_STR_EQ(s, "n=18446744073709551615", cleanup, "append_ulong did not concatenate");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_append_double)
{
   char* s = NULL;

   /* %lf writes the whole integer part, so a large double needs far more
      room than a small fixed buffer: 1e19 alone is 20 digits before the
      six decimals. */
   s = pgvictoria_append_double(NULL, 1e19);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_double returned NULL");
   MCTF_ASSERT_STR_EQ(s, "10000000000000000000.000000", cleanup, "append_double truncated 1e19");
   free(s);
   s = NULL;

   s = pgvictoria_append_double(NULL, 0.5);
   MCTF_ASSERT_STR_EQ(s, "0.500000", cleanup, "append_double wrong for 0.5");
   free(s);
   s = NULL;

   s = pgvictoria_append_double_precision(NULL, 1e19, 2);
   MCTF_ASSERT_STR_EQ(s, "10000000000000000000.00", cleanup, "append_double_precision truncated 1e19");
   free(s);
   s = NULL;

   s = pgvictoria_append_double_precision(NULL, 3.14159, 3);
   MCTF_ASSERT_STR_EQ(s, "3.142", cleanup, "append_double_precision wrong for 3.14159");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_get_symlink)
{
   char target[1024];
   char* link_target = NULL;

   pgvictoria_delete_directory("test_get_symlink");
   pgvictoria_mkdir("test_get_symlink");

   MCTF_ASSERT_INT_EQ(symlink("target.txt", "test_get_symlink/short"), 0, cleanup, "could not create symlink");
   link_target = pgvictoria_get_symlink("test_get_symlink/short");
   MCTF_ASSERT_PTR_NONNULL(link_target, cleanup, "get_symlink returned null");
   MCTF_ASSERT_STR_EQ(link_target, "target.txt", cleanup, "short symlink target mismatch");
   free(link_target);
   link_target = NULL;

   /* The longest target a 1024-byte buffer can hold with its terminator */
   memset(target, 'a', sizeof(target) - 1);
   target[sizeof(target) - 1] = '\0';
   MCTF_ASSERT_INT_EQ(symlink(target, "test_get_symlink/long"), 0, cleanup, "could not create symlink");
   link_target = pgvictoria_get_symlink("test_get_symlink/long");
   MCTF_ASSERT_PTR_NONNULL(link_target, cleanup, "get_symlink returned null");
   MCTF_ASSERT_STR_EQ(link_target, target, cleanup, "long symlink target mismatch");

cleanup:
   free(link_target);
   link_target = NULL;
   pgvictoria_delete_directory("test_get_symlink");
   MCTF_FINISH();
}

MCTF_TEST(test_utils_append_double_special_values)
{
   char* s = NULL;

   /* format_and_append sizes its buffer with vsnprintf(NULL, 0, ...) before
      formatting. NAN and INFINITY are the one input class where a naive
      length precomputation could plausibly disagree with the C library
      between the sizing pass and the write pass. */
   s = pgvictoria_append_double(NULL, NAN);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_double returned NULL for NAN");
   MCTF_ASSERT(strstr(s, "nan") != NULL, cleanup, "append_double did not format NAN as nan");
   free(s);
   s = NULL;

   s = pgvictoria_append_double(NULL, INFINITY);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_double returned NULL for INFINITY");
   MCTF_ASSERT(strstr(s, "inf") != NULL, cleanup, "append_double did not format INFINITY as inf");
   free(s);
   s = NULL;

   s = pgvictoria_append_double(NULL, -INFINITY);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_double returned NULL for -INFINITY");
   MCTF_ASSERT(strstr(s, "-inf") != NULL, cleanup, "append_double did not format -INFINITY as -inf");
   free(s);
   s = NULL;

   s = pgvictoria_append_double(NULL, -1e19);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_double returned NULL for -1e19");
   MCTF_ASSERT_STR_EQ(s, "-10000000000000000000.000000", cleanup, "append_double wrong for -1e19");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_append_bool)
{
   char* s = NULL;

   /* pgvictoria_append_bool renders "1"/"0", not "true"/"false" like the
      sibling projects (pgmoneta, pgagroal) -- this pins the actual current
      behavior, it is not asserting that shape is the intended one. */
   s = pgvictoria_append_bool(NULL, false);
   MCTF_ASSERT_PTR_NONNULL(s, cleanup, "append_bool returned NULL for false");
   MCTF_ASSERT_STR_EQ(s, "0", cleanup, "append_bool wrong for false");
   free(s);
   s = NULL;

   s = pgvictoria_append_bool(NULL, true);
   MCTF_ASSERT_STR_EQ(s, "1", cleanup, "append_bool wrong for true");
   free(s);
   s = NULL;

   s = pgvictoria_append_bool(NULL, true);
   s = pgvictoria_append_char(s, ' ');
   s = pgvictoria_append_bool(s, false);
   MCTF_ASSERT_STR_EQ(s, "1 0", cleanup, "append_bool did not concatenate");

cleanup:
   free(s);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_json_reader_init_error_cleanup)
{
   char path[] = "/tmp/pgvictoria_json_reader_XXXXXX";
   struct json_reader* reader = NULL;
   FILE* file = NULL;
   int fd = -1;
   int fd_before = -1;
   int fd_after = -1;

   fd = mkstemp(path);
   MCTF_ASSERT(fd != -1, cleanup, "could not create temporary json file");
   file = fdopen(fd, "w");
   MCTF_ASSERT(file != NULL, cleanup, "could not open temporary json file");
   fd = -1;
   fprintf(file, "[");
   fclose(file);
   file = NULL;

   fd_before = open("/dev/null", O_RDONLY);
   MCTF_ASSERT(fd_before >= 0, cleanup, "failed to open /dev/null before");
   close(fd_before);

   MCTF_ASSERT(pgvictoria_json_reader_init(path, &reader) != 0, cleanup, "truncated array should fail");
   MCTF_ASSERT_PTR_NULL(reader, cleanup, "reader must be NULL on failure");

   fd_after = open("/dev/null", O_RDONLY);
   MCTF_ASSERT(fd_after >= 0, cleanup, "failed to open /dev/null after");
   close(fd_after);
   MCTF_ASSERT_INT_EQ(fd_after, fd_before, cleanup, "file descriptor leaked on error");

   MCTF_ASSERT(pgvictoria_json_reader_init(NULL, &reader) != 0, cleanup, "NULL path should fail");
   MCTF_ASSERT_PTR_NULL(reader, cleanup, "reader must be NULL on NULL path");

cleanup:
   if (file != NULL)
   {
      fclose(file);
   }
   else if (fd != -1)
   {
      close(fd);
   }
   pgvictoria_json_reader_close(reader);
   unlink(path);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_extract_message_from_data_bounds)
{
   /* 1. Valid: 'A' (length 4) followed by 'Z' (length 5, body 'I') */
   unsigned char valid[] = {'A', 0, 0, 0, 4, 'Z', 0, 0, 0, 5, 'I'};
   /* 2. Truncated header: 'A' (length 4) followed by incomplete 2-byte tail */
   unsigned char trunc_hdr[] = {'A', 0, 0, 0, 4, 'Z', 0};
   /* 3. Overlong length: 'Z' claims 100 bytes in a 10-byte buffer */
   unsigned char overlong[] = {'Z', 0, 0, 0, 100, 'x', 'x', 'x', 'x', 'x'};
   /* 4. Negative length (-1) on non-matching type: must not infinite-loop */
   unsigned char neg_len[] = {'A', 0xff, 0xff, 0xff, 0xff, 'Z', 0, 0, 0, 4};
   /* 5. Short length (0..3) on non-matching type: must be rejected */
   unsigned char short_len[] = {'A', 0, 0, 0, 2, 'Z', 0, 0, 0, 4};
   struct message* extracted = NULL;

   MCTF_ASSERT_INT_EQ(pgvictoria_extract_message_from_data('Z', NULL, 0, &extracted), 1, cleanup, "NULL data must fail");
   MCTF_ASSERT_PTR_NULL(extracted, cleanup, "nothing should be extracted from NULL");

   MCTF_ASSERT_INT_EQ(pgvictoria_extract_message_from_data('Z', valid, sizeof(valid), &extracted), 0, cleanup, "valid message should extract");
   MCTF_ASSERT_PTR_NONNULL(extracted, cleanup, "extracted message should be non-NULL");
   MCTF_ASSERT_INT_EQ((int)extracted->length, 6, cleanup, "extracted length should be 6");
   MCTF_ASSERT(((char*)extracted->data)[5] == 'I', cleanup, "extracted payload should match");
   pgvictoria_free_message(extracted);
   extracted = NULL;

   MCTF_ASSERT_INT_EQ(pgvictoria_extract_message_from_data('Z', trunc_hdr, sizeof(trunc_hdr), &extracted), 1, cleanup, "truncated header must be rejected");
   MCTF_ASSERT_PTR_NULL(extracted, cleanup, "nothing should be extracted on truncated header");

   MCTF_ASSERT_INT_EQ(pgvictoria_extract_message_from_data('Z', overlong, sizeof(overlong), &extracted), 1, cleanup, "overlong length must be rejected");
   MCTF_ASSERT_PTR_NULL(extracted, cleanup, "nothing should be extracted on overlong length");

   MCTF_ASSERT_INT_EQ(pgvictoria_extract_message_from_data('Z', neg_len, sizeof(neg_len), &extracted), 1, cleanup, "negative length must be rejected");
   MCTF_ASSERT_PTR_NULL(extracted, cleanup, "nothing should be extracted on negative length");

   MCTF_ASSERT_INT_EQ(pgvictoria_extract_message_from_data('Z', short_len, sizeof(short_len), &extracted), 1, cleanup, "short length (0..3) must be rejected");
   MCTF_ASSERT_PTR_NULL(extracted, cleanup, "nothing should be extracted on short length");

   MCTF_ASSERT(!pgvictoria_has_message('Z', NULL, 0), cleanup, "has_message on NULL must return false");
   MCTF_ASSERT(pgvictoria_has_message('Z', valid, sizeof(valid)), cleanup, "has_message on valid buffer must return true");
   MCTF_ASSERT(!pgvictoria_has_message('Z', trunc_hdr, sizeof(trunc_hdr)), cleanup, "has_message on truncated header must return false");
   MCTF_ASSERT(!pgvictoria_has_message('Z', overlong, sizeof(overlong)), cleanup, "has_message on overlong length must return false");
   MCTF_ASSERT(!pgvictoria_has_message('Z', neg_len, sizeof(neg_len)), cleanup, "has_message on negative length must return false");
   MCTF_ASSERT(!pgvictoria_has_message('Z', short_len, sizeof(short_len)), cleanup, "has_message on short length (0..3) must return false");

cleanup:
   pgvictoria_free_message(extracted);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_deque_poll_peek_tags)
{
   struct deque* dq = NULL;
   char* tag = NULL;

   MCTF_ASSERT(!pgvictoria_deque_create(true, &dq), cleanup, "deque creation failed");

   MCTF_ASSERT(!pgvictoria_deque_add(dq, "tag_head", (uintptr_t)10, ValueInt32), cleanup, "add head failed");
   MCTF_ASSERT(!pgvictoria_deque_add(dq, "tag_mid", (uintptr_t)20, ValueInt32), cleanup, "add mid failed");
   MCTF_ASSERT(!pgvictoria_deque_add(dq, "tag_tail", (uintptr_t)30, ValueInt32), cleanup, "add tail failed");

   MCTF_ASSERT_INT_EQ((int)pgvictoria_deque_peek(dq, &tag), 10, cleanup, "peek value mismatch");
   MCTF_ASSERT_PTR_NONNULL(tag, cleanup, "peek tag is null");
   MCTF_ASSERT_STR_EQ(tag, "tag_head", cleanup, "peek tag mismatch");

   MCTF_ASSERT_INT_EQ((int)pgvictoria_deque_peek_last(dq, &tag), 30, cleanup, "peek_last value mismatch");
   MCTF_ASSERT_PTR_NONNULL(tag, cleanup, "peek_last tag is null");
   MCTF_ASSERT_STR_EQ(tag, "tag_tail", cleanup, "peek_last tag mismatch");

   /* Polling tagged nodes with tag == NULL must free internal tag without leaking */
   MCTF_ASSERT_INT_EQ((int)pgvictoria_deque_poll(dq, NULL), 10, cleanup, "poll with NULL tag failed");
   MCTF_ASSERT_INT_EQ((int)pgvictoria_deque_poll_last(dq, NULL), 30, cleanup, "poll_last with NULL tag failed");

   /* Polling with non-NULL tag transfers ownership to caller */
   tag = NULL;
   MCTF_ASSERT_INT_EQ((int)pgvictoria_deque_poll(dq, &tag), 20, cleanup, "poll with tag failed");
   MCTF_ASSERT_PTR_NONNULL(tag, cleanup, "poll tag is null");
   MCTF_ASSERT_STR_EQ(tag, "tag_mid", cleanup, "poll tag mismatch");
   free(tag);
   tag = NULL;

   MCTF_ASSERT_INT_EQ(dq->size, 0, cleanup, "deque size should be 0");

cleanup:
   pgvictoria_deque_destroy(dq);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_starts_with_and_ends_with)
{
   MCTF_ASSERT(pgvictoria_starts_with("pgvictoria_metric", "pgvictoria"), cleanup, "should start with 'pgvictoria'");
   MCTF_ASSERT(!pgvictoria_starts_with("metric_pgvictoria", "pgvictoria"), cleanup, "should not start with 'pgvictoria'");
   MCTF_ASSERT(pgvictoria_starts_with("abc", ""), cleanup, "every string starts with empty prefix");
   MCTF_ASSERT(pgvictoria_starts_with("abc", "abc"), cleanup, "string starts with itself");
   MCTF_ASSERT(!pgvictoria_starts_with("ab", "abc"), cleanup, "shorter string cannot start with longer prefix");
   MCTF_ASSERT(!pgvictoria_starts_with(NULL, "abc"), cleanup, "NULL string should return false");
   MCTF_ASSERT(!pgvictoria_starts_with("abc", NULL), cleanup, "NULL prefix should return false");
   MCTF_ASSERT(!pgvictoria_starts_with(NULL, NULL), cleanup, "NULL string and prefix should return false");

   MCTF_ASSERT(pgvictoria_ends_with("file.conf", ".conf"), cleanup, "should end with '.conf'");
   MCTF_ASSERT(!pgvictoria_ends_with("file.conf", ".yaml"), cleanup, "should not end with '.yaml'");
   MCTF_ASSERT(pgvictoria_ends_with("abc", ""), cleanup, "every string ends with empty suffix");
   MCTF_ASSERT(pgvictoria_ends_with("abc", "abc"), cleanup, "string ends with itself");
   MCTF_ASSERT(!pgvictoria_ends_with("ab", "abc"), cleanup, "shorter string cannot end with longer suffix");
   MCTF_ASSERT(!pgvictoria_ends_with(NULL, ".conf"), cleanup, "NULL string should return false");
   MCTF_ASSERT(!pgvictoria_ends_with("file.conf", NULL), cleanup, "NULL suffix should return false");
   MCTF_ASSERT(!pgvictoria_ends_with(NULL, NULL), cleanup, "NULL string and suffix should return false");

cleanup:
   MCTF_FINISH();
}

MCTF_TEST(test_utils_contains)
{
   MCTF_ASSERT(pgvictoria_contains("hello world", "world"), cleanup, "should contain 'world'");
   MCTF_ASSERT(!pgvictoria_contains("hello world", "earth"), cleanup, "should not contain 'earth'");
   MCTF_ASSERT(pgvictoria_contains("hello", ""), cleanup, "should contain empty string");
   MCTF_ASSERT(!pgvictoria_contains(NULL, "hello"), cleanup, "NULL string should return false");
   MCTF_ASSERT(!pgvictoria_contains("hello", NULL), cleanup, "NULL search string should return false");
   MCTF_ASSERT(!pgvictoria_contains(NULL, NULL), cleanup, "NULL inputs should return false");

cleanup:
   MCTF_FINISH();
}

MCTF_TEST(test_utils_remove_prefix_and_suffix)
{
   char* res = NULL;

   MCTF_ASSERT_PTR_NULL(pgvictoria_remove_prefix(NULL, "http://"), cleanup, "NULL input should return NULL");
   MCTF_ASSERT_PTR_NULL(pgvictoria_remove_suffix(NULL, ".conf"), cleanup, "NULL input should return NULL");

   res = pgvictoria_remove_prefix("https://example.com", NULL);
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "NULL prefix should return copy");
   MCTF_ASSERT_STR_EQ(res, "https://example.com", cleanup, "NULL prefix mismatch");
   free(res);
   res = NULL;

   res = pgvictoria_remove_prefix("https://example.com", "https://");
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "matching prefix should return suffix");
   MCTF_ASSERT_STR_EQ(res, "example.com", cleanup, "prefix removal mismatch");
   free(res);
   res = NULL;

   res = pgvictoria_remove_prefix("https://", "https://");
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "exact prefix match should return empty string");
   MCTF_ASSERT_STR_EQ(res, "", cleanup, "exact prefix match mismatch");
   free(res);
   res = NULL;

   /* Verify non-matching prefix does not enter an infinite loop */
   res = pgvictoria_remove_prefix("example.com", "https://");
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "non-matching prefix should return copy");
   MCTF_ASSERT_STR_EQ(res, "example.com", cleanup, "non-matching prefix mismatch");
   free(res);
   res = NULL;

   /* Verify partial prefix match does not improperly truncate */
   res = pgvictoria_remove_prefix("hero", "hello");
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "partial non-matching prefix should return copy");
   MCTF_ASSERT_STR_EQ(res, "hero", cleanup, "partial non-matching prefix mismatch");
   free(res);
   res = NULL;

   res = pgvictoria_remove_suffix("file.conf", NULL);
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "NULL suffix should return copy");
   MCTF_ASSERT_STR_EQ(res, "file.conf", cleanup, "NULL suffix mismatch");
   free(res);
   res = NULL;

   res = pgvictoria_remove_suffix("file.conf", ".conf");
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "matching suffix should return prefix");
   MCTF_ASSERT_STR_EQ(res, "file", cleanup, "suffix removal mismatch");
   free(res);
   res = NULL;

cleanup:
   free(res);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_remove_first_and_last)
{
   char* s = NULL;
   char* res = NULL;

   MCTF_ASSERT_PTR_NULL(pgvictoria_remove_first(NULL), cleanup, "NULL remove_first should return NULL");
   MCTF_ASSERT_PTR_NULL(pgvictoria_remove_last(NULL), cleanup, "NULL remove_last should return NULL");

   s = strdup("");
   res = pgvictoria_remove_first(s);
   s = NULL;
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "empty string remove_first should return allocated empty string");
   MCTF_ASSERT_STR_EQ(res, "", cleanup, "empty string mismatch");
   free(res);
   res = NULL;

   s = strdup("");
   res = pgvictoria_remove_last(s);
   s = NULL;
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "empty string remove_last should return allocated empty string");
   MCTF_ASSERT_STR_EQ(res, "", cleanup, "empty string mismatch");
   free(res);
   res = NULL;

   s = strdup("hello");
   res = pgvictoria_remove_first(s);
   s = NULL;
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "remove_first returned NULL");
   MCTF_ASSERT_STR_EQ(res, "ello", cleanup, "remove_first mismatch");
   free(res);
   res = NULL;

   s = strdup("hello");
   res = pgvictoria_remove_last(s);
   s = NULL;
   MCTF_ASSERT_PTR_NONNULL(res, cleanup, "remove_last returned NULL");
   MCTF_ASSERT_STR_EQ(res, "hell", cleanup, "remove_last mismatch");
   free(res);
   res = NULL;

cleanup:
   free(s);
   free(res);
   MCTF_FINISH();
}

MCTF_TEST(test_utils_resolve_path)
{
   char* resolved = NULL;

   setenv("PGVICTORIA_TEST_VAR", "/var/lib/pgvictoria", 1);
   unsetenv("PGVICTORIA_TEST_UNSET_VAR");

   MCTF_ASSERT_INT_EQ(pgvictoria_resolve_path("$PGVICTORIA_TEST_VAR", &resolved), 0, cleanup, "bare env var should resolve");
   MCTF_ASSERT_STR_EQ(resolved, "/var/lib/pgvictoria", cleanup, "bare env var mismatch");
   free(resolved);
   resolved = NULL;

   MCTF_ASSERT_INT_EQ(pgvictoria_resolve_path("/prefix$PGVICTORIA_TEST_VAR", &resolved), 0, cleanup, "trailing env var should resolve");
   MCTF_ASSERT_STR_EQ(resolved, "/prefix/var/lib/pgvictoria", cleanup, "trailing env var mismatch");
   free(resolved);
   resolved = NULL;

   MCTF_ASSERT_INT_EQ(pgvictoria_resolve_path("$PGVICTORIA_TEST_VAR/sub", &resolved), 0, cleanup, "leading env var should resolve");
   MCTF_ASSERT_STR_EQ(resolved, "/var/lib/pgvictoria/sub", cleanup, "leading env var mismatch");
   free(resolved);
   resolved = NULL;

   MCTF_ASSERT_INT_EQ(pgvictoria_resolve_path("/prefix/$PGVICTORIA_TEST_UNSET_VAR", &resolved), 1, cleanup, "unset env var should fail");
   MCTF_ASSERT_PTR_NULL(resolved, cleanup, "resolved should be NULL for an unset env var");

   MCTF_ASSERT_INT_EQ(pgvictoria_resolve_path("/prefix$", &resolved), 1, cleanup, "trailing bare $ should fail");
   MCTF_ASSERT_PTR_NULL(resolved, cleanup, "resolved should be NULL for a trailing bare $");

   MCTF_ASSERT_INT_EQ(pgvictoria_resolve_path("path\\", &resolved), 1, cleanup, "trailing backslash should fail");
   MCTF_ASSERT_PTR_NULL(resolved, cleanup, "resolved should be NULL for a trailing backslash");

   MCTF_ASSERT_INT_EQ(pgvictoria_resolve_path(NULL, &resolved), 1, cleanup, "NULL path should fail");
   MCTF_ASSERT_PTR_NULL(resolved, cleanup, "resolved should be NULL for a NULL path");

cleanup:
   unsetenv("PGVICTORIA_TEST_VAR");
   free(resolved);
   MCTF_FINISH();
}

/* The literals add the final zero of the startup message */
#define STARTUP(parameters) "\0\0\0\0\0\3\0\0" parameters, sizeof("\0\0\0\0\0\3\0\0" parameters)

static int
extract_startup(const char* data, size_t length, char** username, char** database, char** appname)
{
   struct message msg = {0};
   int ret;

   free(*username);
   free(*database);
   free(*appname);

   /* A copy of the exact length */
   msg.data = malloc(length);
   memcpy(msg.data, data, length);
   msg.length = length;

   ret = pgvictoria_extract_username_database(&msg, username, database, appname);

   free(msg.data);

   return ret;
}

MCTF_TEST(test_utils_extract_username_database)
{
   char* username = NULL;
   char* database = NULL;
   char* appname = NULL;

   MCTF_ASSERT_INT_EQ(extract_startup(STARTUP("user\0alice\0database\0mydb\0application_name\0psql\0"), &username, &database, &appname), 0, cleanup, "all parameters");
   MCTF_ASSERT_STR_EQ(username, "alice", cleanup, "username mismatch");
   MCTF_ASSERT_STR_EQ(database, "mydb", cleanup, "database mismatch");
   MCTF_ASSERT_STR_EQ(appname, "psql", cleanup, "appname mismatch");

   MCTF_ASSERT_INT_EQ(extract_startup(STARTUP("user\0alice\0"), &username, &database, &appname), 0, cleanup, "only user");
   MCTF_ASSERT_STR_EQ(username, "alice", cleanup, "username mismatch");
   MCTF_ASSERT_STR_EQ(database, "alice", cleanup, "database should default to the username");
   MCTF_ASSERT(username != database, cleanup, "database should be a copy");
   MCTF_ASSERT_PTR_NULL(appname, cleanup, "appname should be NULL");

   /* A value can have the name of a key */
   MCTF_ASSERT_INT_EQ(extract_startup(STARTUP("database\0user\0user\0database\0application_name\0user\0"), &username, &database, &appname), 0, cleanup, "values named as keys");
   MCTF_ASSERT_STR_EQ(username, "database", cleanup, "username mismatch");
   MCTF_ASSERT_STR_EQ(database, "user", cleanup, "database mismatch");
   MCTF_ASSERT_STR_EQ(appname, "user", cleanup, "appname mismatch");

   /* The last one wins, and an empty value is kept */
   MCTF_ASSERT_INT_EQ(extract_startup(STARTUP("user\0alice\0options\0\0user\0bob\0application_name\0\0"), &username, &database, &appname), 0, cleanup, "repeated user");
   MCTF_ASSERT_STR_EQ(username, "bob", cleanup, "username mismatch");
   MCTF_ASSERT_STR_EQ(database, "bob", cleanup, "database should default to the username");
   MCTF_ASSERT_STR_EQ(appname, "", cleanup, "appname mismatch");

cleanup:
   free(username);
   free(database);
   free(appname);
   MCTF_FINISH();
}

MCTF_TEST_NEGATIVE(test_utils_extract_username_database_invalid)
{
   static const struct
   {
      const char* data;
      size_t length;
      const char* name;
   } invalid[] = {
      {STARTUP("user\0alice\0database\0"), "database without a value"},
      {STARTUP("user\0alice\0application_name\0"), "application_name without a value"},
      {STARTUP("database\0mydb\0user\0"), "user without a value"},
      {STARTUP("database\0mydb\0"), "no user"},
      {STARTUP("application_name\0psql\0"), "no user and no database"},
      {STARTUP("user\0\0"), "empty user"},
      {STARTUP(""), "no parameters"},
      {"\0\0\0\0\0\3\0\0", 8, "no final zero and no parameters"},
      {"\0\0\0\0\0\3\0\0user\0alice", 19, "no final zero"},
      {"\0\0\0\0\0\3\0\0user\0alic", 17, "value cut off"},
      {STARTUP("user\0alice\0\0database\0mydb\0"), "parameters after the end"}};
   char* username = NULL;
   char* database = NULL;
   char* appname = NULL;

   for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
   {
      MCTF_ASSERT_INT_EQ(extract_startup(invalid[i].data, invalid[i].length, &username, &database, &appname), 1, cleanup, "%s should be rejected", invalid[i].name);
      MCTF_ASSERT_PTR_NULL(username, cleanup, "username should be NULL");
      MCTF_ASSERT_PTR_NULL(database, cleanup, "database should be NULL");
      MCTF_ASSERT_PTR_NULL(appname, cleanup, "appname should be NULL");
   }

cleanup:
   free(username);
   free(database);
   free(appname);
   MCTF_FINISH();
}
