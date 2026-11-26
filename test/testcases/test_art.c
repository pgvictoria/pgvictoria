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
#include <art.h>
#include <mctf.h>
#include <utils.h>

#include <stdlib.h>
#include <string.h>

MCTF_TEST(test_art_iterator_remove_collapse)
{
   struct art* t = NULL;
   struct art_iterator* iter = NULL;
   const char* keys[] = {"a", "b1", "b2", "c1", "c2a", "c2b1", "c2b2"};
   int visits[7] = {0};
   int total = 0;

   pgvictoria_art_create(&t);
   MCTF_ASSERT_PTR_NONNULL(t, cleanup, "ART creation failed");

   for (int i = 0; i < 7; i++)
   {
      MCTF_ASSERT(!pgvictoria_art_insert(t, (char*)keys[i], i + 1, ValueInt32), cleanup, "Insert failed");
   }

   MCTF_ASSERT(!pgvictoria_art_iterator_create(t, &iter), cleanup, "Iterator creation failed");

   while (pgvictoria_art_iterator_next(iter))
   {
      total++;
      for (int i = 0; i < 7; i++)
      {
         if (pgvictoria_compare_string(iter->key, (char*)keys[i]))
         {
            visits[i]++;
            break;
         }
      }
      if (pgvictoria_compare_string(iter->key, "a"))
      {
         pgvictoria_art_iterator_remove(iter);
      }
   }

   MCTF_ASSERT_INT_EQ(total, 7, cleanup, "visited count mismatch");
   MCTF_ASSERT_INT_EQ(t->size, 6, cleanup, "size should be 6");
   MCTF_ASSERT(!pgvictoria_art_contains_key(t, "a"), cleanup, "a should be removed");
   for (int i = 0; i < 7; i++)
   {
      MCTF_ASSERT_INT_EQ(visits[i], 1, cleanup, "each key must be visited exactly once");
   }

cleanup:
   pgvictoria_art_iterator_destroy(iter);
   pgvictoria_art_destroy(t);
   MCTF_FINISH();
}
