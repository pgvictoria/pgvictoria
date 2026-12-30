/*
 * Copyright (C) 2026 The pgvictoria community
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this list
 *    of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice, this
 *    list of conditions and the following disclaimer in the documentation and/or other
 *    materials provided with the distribution.
 *
 * 3. Neither the name of the copyright holder nor the names of its contributors may
 *    be used to endorse or promote products derived from this software without specific
 *    prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
 * EXPRESS, OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
 * THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
 * OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
 * TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/* pgvictoria */
#include <postgres.h>
#include <fmgr.h>

#include <pgvictoria_ext.h>
#include <utils/builtins.h>

#include <executor/spi.h>
#include <funcapi.h>
#include <utils/datum.h>
#include <utils/lsyscache.h>

PG_MODULE_MAGIC;

static List *
pgvictoria_spi_rows(const char *query, TupleDesc tupdesc, int natts,
                    const char *function_name, MemoryContext result_context)
{
   List *rows = NIL;
   bool spi_connected = false;

   PG_TRY();
   {
      if (SPI_connect() != SPI_OK_CONNECT)
         ereport(ERROR,
                 (errmsg_internal("%s: SPI_connect failed", function_name)));

      spi_connected = true;

      if (SPI_execute(query, true, 0) != SPI_OK_SELECT)
         ereport(ERROR,
                 (errmsg_internal("%s: SPI_execute failed", function_name)));

      for (uint64 i = 0; i < SPI_processed; i++)
      {
         HeapTuple spi_tuple = SPI_tuptable->vals[i];
         Datum *values;
         bool *nulls;
         HeapTuple tuple;
         MemoryContext oldcontext;

         oldcontext = MemoryContextSwitchTo(result_context);

         values = palloc0(sizeof(Datum) * natts);
         nulls = palloc0(sizeof(bool) * natts);

         for (int j = 0; j < natts; j++)
         {
            bool isnull;
            Datum value = SPI_getbinval(spi_tuple, SPI_tuptable->tupdesc,
                                        j + 1, &isnull);
            Oid type_oid = TupleDescAttr(SPI_tuptable->tupdesc, j)->atttypid;
            int16 typlen;
            bool typbyval;

            nulls[j] = isnull;

            if (!isnull)
            {
               get_typlenbyval(type_oid, &typlen, &typbyval);
               values[j] = datumCopy(value, typbyval, typlen);
            }
         }

         tuple = heap_form_tuple(tupdesc, values, nulls);
         rows = lappend(rows, tuple);

         MemoryContextSwitchTo(oldcontext);
      }

      SPI_finish();
      spi_connected = false;
   }
   PG_CATCH();
   {
      if (spi_connected)
      {
         SPI_finish();
      }

      PG_RE_THROW();
   }
   PG_END_TRY();

   return rows;
}

static List *
pgvictoria_srf_rows(FuncCallContext *funcctx, const char *query,
                    TupleDesc tupdesc, int natts, const char *function_name)
{
   MemoryContext oldcontext;
   List *rows;

   oldcontext = MemoryContextSwitchTo(funcctx->multi_call_memory_ctx);

   funcctx->tuple_desc = BlessTupleDesc(tupdesc);

   rows = pgvictoria_spi_rows(query, funcctx->tuple_desc, natts,
                              function_name,
                              funcctx->multi_call_memory_ctx);

   MemoryContextSwitchTo(oldcontext);

   return rows;
}

static Datum
pgvictoria_srf_next(FunctionCallInfo fcinfo, FuncCallContext *funcctx)
{
   List *rows = (List *)funcctx->user_fctx;
   ListCell *cell = list_head(rows);

   if (cell != NULL)
   {
      HeapTuple tuple = (HeapTuple)lfirst(cell);
      Datum result = HeapTupleGetDatum(tuple);
      List *rest = list_delete_first(rows);

      funcctx->user_fctx = rest;
      SRF_RETURN_NEXT(funcctx, result);
   }

   SRF_RETURN_DONE(funcctx);
}

PG_FUNCTION_INFO_V1(pgvictoria_ext_version);

Datum
pgvictoria_ext_version(PG_FUNCTION_ARGS)
{
   char version[1024];

   memset(version, 0, sizeof(version));
   snprintf(version, sizeof(version), "%s", VERSION);

   PG_RETURN_DATUM(CStringGetTextDatum(version));
}

PG_FUNCTION_INFO_V1(pgvictoria_ext_slowest_queries);

Datum
pgvictoria_ext_slowest_queries(PG_FUNCTION_ARGS)
{
   FuncCallContext *funcctx;

   if (SRF_IS_FIRSTCALL())
   {
      TupleDesc tupdesc;

      funcctx = SRF_FIRSTCALL_INIT();
      tupdesc = CreateTemplateTupleDesc(13);
      TupleDescInitEntry(tupdesc, (AttrNumber)1, "database", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)2, "queryid", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)3, "total_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)4, "min_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)5, "max_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)6, "mean_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)7, "stddev_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)8, "total_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)9, "min_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)10, "max_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)11, "mean_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)12, "stddev_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, (AttrNumber)13, "query", TEXTOID, -1, 0);

      funcctx->user_fctx = pgvictoria_srf_rows(funcctx,
         "SELECT d.datname::text AS database, p.queryid, p.total_plan_time, "
         "p.min_plan_time, p.max_plan_time, p.mean_plan_time, p.stddev_plan_time, "
         "p.total_exec_time, p.min_exec_time, p.max_exec_time, p.mean_exec_time, "
         "p.stddev_exec_time, p.query "
         "FROM pg_stat_statements p JOIN pg_database d ON d.oid = p.dbid "
         "WHERE p.dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) "
         "ORDER BY p.total_exec_time DESC LIMIT 10",
         tupdesc, 13, "pgvictoria_ext_slowest_queries");
   }

   funcctx = SRF_PERCALL_SETUP();
   return pgvictoria_srf_next(fcinfo, funcctx);
}

PG_FUNCTION_INFO_V1(pgvictoria_ext_stat_activity);

Datum
pgvictoria_ext_stat_activity(PG_FUNCTION_ARGS)
{
   FuncCallContext *funcctx;

   if (SRF_IS_FIRSTCALL())
   {
      TupleDesc tupdesc;

      funcctx = SRF_FIRSTCALL_INIT();
      tupdesc = CreateTemplateTupleDesc(14);
      TupleDescInitEntry(tupdesc, 1, "pid", INT4OID, -1, 0);
      TupleDescInitEntry(tupdesc, 2, "leader_pid", INT4OID, -1, 0);
      TupleDescInitEntry(tupdesc, 3, "backend_type", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 4, "usename", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 5, "datname", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 6, "application_name", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 7, "client_addr", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 8, "state", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 9, "query", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 10, "query_id", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 11, "query_duration", INTERVALOID, -1, 0);
      TupleDescInitEntry(tupdesc, 12, "transaction_duration", INTERVALOID, -1, 0);
      TupleDescInitEntry(tupdesc, 13, "wait_event", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 14, "wait_event_type", TEXTOID, -1, 0);

      funcctx->user_fctx = pgvictoria_srf_rows(funcctx,
         "SELECT pid, leader_pid, backend_type, usename::text, datname::text, "
         "application_name, client_addr::text, state, query, query_id, "
         "NOW() - query_start AS query_duration, NOW() - xact_start AS transaction_duration, "
         "wait_event, wait_event_type FROM pg_stat_activity",
         tupdesc, 14, "pgvictoria_ext_stat_activity");
   }

   funcctx = SRF_PERCALL_SETUP();
   return pgvictoria_srf_next(fcinfo, funcctx);
}

PG_FUNCTION_INFO_V1(pgvictoria_ext_most_executed);

Datum
pgvictoria_ext_most_executed(PG_FUNCTION_ARGS)
{
   FuncCallContext *funcctx;

   if (SRF_IS_FIRSTCALL())
   {
      TupleDesc tupdesc;

      funcctx = SRF_FIRSTCALL_INIT();
      tupdesc = CreateTemplateTupleDesc(14);
      TupleDescInitEntry(tupdesc, 1, "database", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 2, "queryid", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 3, "calls", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 4, "total_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 5, "min_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 6, "max_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 7, "mean_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 8, "stddev_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 9, "total_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 10, "min_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 11, "max_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 12, "mean_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 13, "stddev_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 14, "query", TEXTOID, -1, 0);

      funcctx->user_fctx = pgvictoria_srf_rows(funcctx,
         "SELECT d.datname::text AS database, p.queryid, p.calls, p.total_plan_time, "
         "p.min_plan_time, p.max_plan_time, p.mean_plan_time, p.stddev_plan_time, "
         "p.total_exec_time, p.min_exec_time, p.max_exec_time, p.mean_exec_time, "
         "p.stddev_exec_time, p.query "
         "FROM pg_stat_statements p JOIN pg_database d ON d.oid = p.dbid "
         "WHERE p.dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) "
         "ORDER BY p.calls DESC LIMIT 10",
         tupdesc, 14, "pgvictoria_ext_most_executed");
   }

   funcctx = SRF_PERCALL_SETUP();
   return pgvictoria_srf_next(fcinfo, funcctx);
}

PG_FUNCTION_INFO_V1(pgvictoria_ext_most_planned);

Datum
pgvictoria_ext_most_planned(PG_FUNCTION_ARGS)
{
   FuncCallContext *funcctx;

   if (SRF_IS_FIRSTCALL())
   {
      TupleDesc tupdesc;

      funcctx = SRF_FIRSTCALL_INIT();
      tupdesc = CreateTemplateTupleDesc(14);
      TupleDescInitEntry(tupdesc, 1, "database", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 2, "queryid", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 3, "plans", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 4, "total_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 5, "min_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 6, "max_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 7, "mean_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 8, "stddev_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 9, "total_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 10, "min_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 11, "max_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 12, "mean_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 13, "stddev_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 14, "query", TEXTOID, -1, 0);

      funcctx->user_fctx = pgvictoria_srf_rows(funcctx,
         "SELECT d.datname::text AS database, p.queryid, p.plans, p.total_plan_time, "
         "p.min_plan_time, p.max_plan_time, p.mean_plan_time, p.stddev_plan_time, "
         "p.total_exec_time, p.min_exec_time, p.max_exec_time, p.mean_exec_time, "
         "p.stddev_exec_time, p.query "
         "FROM pg_stat_statements p JOIN pg_database d ON d.oid = p.dbid "
         "WHERE p.dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) "
         "ORDER BY p.plans DESC LIMIT 10",
         tupdesc, 14, "pgvictoria_ext_most_planned");
   }

   funcctx = SRF_PERCALL_SETUP();
   return pgvictoria_srf_next(fcinfo, funcctx);
}

PG_FUNCTION_INFO_V1(pgvictoria_ext_highest_wal);

Datum
pgvictoria_ext_highest_wal(PG_FUNCTION_ARGS)
{
   FuncCallContext *funcctx;

   if (SRF_IS_FIRSTCALL())
   {
      TupleDesc tupdesc;

      funcctx = SRF_FIRSTCALL_INIT();
      tupdesc = CreateTemplateTupleDesc(14);
      TupleDescInitEntry(tupdesc, 1, "database", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 2, "queryid", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 3, "wal_bytes", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 4, "total_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 5, "min_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 6, "max_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 7, "mean_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 8, "stddev_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 9, "total_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 10, "min_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 11, "max_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 12, "mean_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 13, "stddev_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 14, "query", TEXTOID, -1, 0);

      funcctx->user_fctx = pgvictoria_srf_rows(funcctx,
         "SELECT d.datname::text AS database, p.queryid, p.wal_bytes::bigint, "
         "p.total_plan_time, p.min_plan_time, p.max_plan_time, p.mean_plan_time, "
         "p.stddev_plan_time, p.total_exec_time, p.min_exec_time, p.max_exec_time, "
         "p.mean_exec_time, p.stddev_exec_time, p.query "
         "FROM pg_stat_statements p JOIN pg_database d ON d.oid = p.dbid "
         "WHERE p.dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) "
         "ORDER BY p.wal_bytes DESC LIMIT 10",
         tupdesc, 14, "pgvictoria_ext_highest_wal");
   }

   funcctx = SRF_PERCALL_SETUP();
   return pgvictoria_srf_next(fcinfo, funcctx);
}

PG_FUNCTION_INFO_V1(pgvictoria_ext_io_stats);

Datum
pgvictoria_ext_io_stats(PG_FUNCTION_ARGS)
{
   FuncCallContext *funcctx;

   if (SRF_IS_FIRSTCALL())
   {
      TupleDesc tupdesc;

      funcctx = SRF_FIRSTCALL_INIT();
      tupdesc = CreateTemplateTupleDesc(20);
      TupleDescInitEntry(tupdesc, 1, "database", TEXTOID, -1, 0);
      TupleDescInitEntry(tupdesc, 2, "queryid", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 3, "shared_blks_hit", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 4, "shared_blks_read", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 5, "shared_blks_written", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 6, "local_blks_read", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 7, "local_blks_written", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 8, "temp_blks_read", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 9, "temp_blks_written", INT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 10, "total_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 11, "min_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 12, "max_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 13, "mean_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 14, "stddev_plan_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 15, "total_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 16, "min_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 17, "max_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 18, "mean_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 19, "stddev_exec_time", FLOAT8OID, -1, 0);
      TupleDescInitEntry(tupdesc, 20, "query", TEXTOID, -1, 0);

      funcctx->user_fctx = pgvictoria_srf_rows(funcctx,
         "SELECT d.datname::text AS database, p.queryid, p.shared_blks_hit, p.shared_blks_read, "
         "p.shared_blks_written, p.local_blks_read, p.local_blks_written, "
         "p.temp_blks_read, p.temp_blks_written, p.total_plan_time, p.min_plan_time, "
         "p.max_plan_time, p.mean_plan_time, p.stddev_plan_time, p.total_exec_time, "
         "p.min_exec_time, p.max_exec_time, p.mean_exec_time, p.stddev_exec_time, p.query "
         "FROM pg_stat_statements p JOIN pg_database d ON d.oid = p.dbid "
         "WHERE p.dbid = (SELECT oid FROM pg_database WHERE datname = current_database()) "
         "AND p.shared_blks_read + p.local_blks_read + p.temp_blks_read > 0 "
         "ORDER BY (p.shared_blks_read + p.local_blks_read + p.temp_blks_read) DESC LIMIT 10",
         tupdesc, 20, "pgvictoria_ext_io_stats");
   }

   funcctx = SRF_PERCALL_SETUP();
   return pgvictoria_srf_next(fcinfo, funcctx);
}
