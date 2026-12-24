--
-- Copyright (C) 2026 The pgvictoria community
--
-- Redistribution and use in source and binary forms, with or without modification,
-- are permitted provided that the following conditions are met:
--
-- 1. Redistributions of source code must retain the above copyright notice, this list
--    of conditions and the following disclaimer.
--
-- 2. Redistributions in binary form must reproduce the above copyright notice, this
--    list of conditions and the following disclaimer in the documentation and/or other
--    materials provided with the distribution.
--
-- 3. Neither the name of the copyright holder nor the names of its contributors may
--    be used to endorse or promote products derived from this software without
--    specific prior written permission.
--
-- THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY
-- EXPRESS, OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
-- OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL
-- THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
-- SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT
-- OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
-- HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR
-- TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
-- SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
--
-- pgvictoria
--

-- Minimal integration test for pgvictoria_ext.

\set ON_ERROR_STOP on

-- Install the required extensions.
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS pgvictoria_ext;

-- Verify the extension version.
SELECT pgvictoria_ext_version();

-- Generate some SQL activity for pg_stat_statements.
SELECT 100 + 200;
SELECT 100 + 200;
SELECT 300 + 400;
SELECT COUNT(*) FROM pg_class;
SELECT COUNT(*) FROM pg_database;

-- Generate actual WAL activity.
DROP TABLE IF EXISTS pgvictoria_ext_wal_test;

CREATE TABLE pgvictoria_ext_wal_test (
    id INTEGER PRIMARY KEY,
    value TEXT
);

INSERT INTO pgvictoria_ext_wal_test
SELECT generate_series(1, 1000),
       'test_value_' || generate_series(1, 1000);

-- Exercise the statistics functions.
SELECT * FROM pgvictoria_ext_slowest_queries();
SELECT * FROM pgvictoria_ext_most_executed();
SELECT * FROM pgvictoria_ext_most_planned();
SELECT * FROM pgvictoria_ext_highest_wal();
SELECT * FROM pgvictoria_ext_io_stats();

-- Verify that the public result schemas expose query IDs and timing metrics.
SELECT database, queryid, total_plan_time, min_plan_time, max_plan_time,
       mean_plan_time, stddev_plan_time, total_exec_time, min_exec_time,
       max_exec_time, mean_exec_time, stddev_exec_time, query
FROM pgvictoria_ext_slowest_queries()
LIMIT 0;
SELECT database, queryid, calls, total_plan_time, min_plan_time,
       max_plan_time, mean_plan_time, stddev_plan_time, total_exec_time,
       min_exec_time, max_exec_time, mean_exec_time, stddev_exec_time, query
FROM pgvictoria_ext_most_executed()
LIMIT 0;
SELECT database, queryid, plans, total_plan_time, min_plan_time,
       max_plan_time, mean_plan_time, stddev_plan_time, total_exec_time,
       min_exec_time, max_exec_time, mean_exec_time, stddev_exec_time, query
FROM pgvictoria_ext_most_planned()
LIMIT 0;
SELECT database, queryid, wal_bytes, total_plan_time, min_plan_time,
       max_plan_time, mean_plan_time, stddev_plan_time, total_exec_time,
       min_exec_time, max_exec_time, mean_exec_time, stddev_exec_time, query
FROM pgvictoria_ext_highest_wal()
LIMIT 0;
SELECT database, queryid, shared_blks_hit, shared_blks_read,
       shared_blks_written, local_blks_read, local_blks_written,
       temp_blks_read, temp_blks_written, total_plan_time, min_plan_time,
       max_plan_time, mean_plan_time, stddev_plan_time, total_exec_time,
       min_exec_time, max_exec_time, mean_exec_time, stddev_exec_time, query
FROM pgvictoria_ext_io_stats()
LIMIT 0;

-- Exercise the activity function.
SELECT * FROM pgvictoria_ext_stat_activity();

-- Verify that pg_stat_statements functions only return rows for the
-- current database, even though pg_stat_statements is cluster-wide.
DROP DATABASE IF EXISTS pgvictoria_ext_filter_test WITH (FORCE);
CREATE DATABASE pgvictoria_ext_filter_test;

\connect pgvictoria_ext_filter_test
SELECT 987654321 AS pgvictoria_ext_filter_marker;
SELECT 987654321 AS pgvictoria_ext_filter_marker;
\connect postgres

DO $$
DECLARE
    row record;
BEGIN
    FOR row IN SELECT * FROM pgvictoria_ext_slowest_queries()
    LOOP
        IF row.database <> current_database() THEN
            RAISE EXCEPTION 'slowest queries returned database %', row.database;
        END IF;
    END LOOP;

    FOR row IN SELECT * FROM pgvictoria_ext_most_executed()
    LOOP
        IF row.database <> current_database() THEN
            RAISE EXCEPTION 'most executed returned database %', row.database;
        END IF;
    END LOOP;

    FOR row IN SELECT * FROM pgvictoria_ext_most_planned()
    LOOP
        IF row.database <> current_database() THEN
            RAISE EXCEPTION 'most planned returned database %', row.database;
        END IF;
    END LOOP;

    FOR row IN SELECT * FROM pgvictoria_ext_highest_wal()
    LOOP
        IF row.database <> current_database() THEN
            RAISE EXCEPTION 'highest WAL returned database %', row.database;
        END IF;
    END LOOP;

    FOR row IN SELECT * FROM pgvictoria_ext_io_stats()
    LOOP
        IF row.database <> current_database() THEN
            RAISE EXCEPTION 'I/O stats returned database %', row.database;
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1
        FROM (
            SELECT database, query FROM pgvictoria_ext_slowest_queries()
            UNION ALL SELECT database, query FROM pgvictoria_ext_most_executed()
            UNION ALL SELECT database, query FROM pgvictoria_ext_most_planned()
            UNION ALL SELECT database, query FROM pgvictoria_ext_highest_wal()
            UNION ALL SELECT database, query FROM pgvictoria_ext_io_stats()
        ) queries
        WHERE database <> current_database()
          AND query LIKE '%pgvictoria_ext_filter_marker%'
    ) THEN
        RAISE EXCEPTION 'other-database pg_stat_statements row leaked';
    END IF;

    IF EXISTS (
        SELECT queryid
        FROM pgvictoria_ext_slowest_queries()
        WHERE queryid IS NULL
        UNION ALL
        SELECT queryid
        FROM pgvictoria_ext_most_executed()
        WHERE queryid IS NULL
        UNION ALL
        SELECT queryid
        FROM pgvictoria_ext_most_planned()
        WHERE queryid IS NULL
        UNION ALL
        SELECT queryid
        FROM pgvictoria_ext_highest_wal()
        WHERE queryid IS NULL
        UNION ALL
        SELECT queryid
        FROM pgvictoria_ext_io_stats()
        WHERE queryid IS NULL
    ) THEN
        RAISE EXCEPTION 'pg_stat_statements function returned a NULL queryid';
    END IF;
END;
$$;

-- Compare highest_wal results with pg_stat_statements.
DO $$
BEGIN
    -- Ensure that the function returns WAL statistics.
    IF NOT EXISTS (
        SELECT 1
        FROM pgvictoria_ext_highest_wal()
        WHERE wal_bytes > 0
    ) THEN
        RAISE EXCEPTION
            'highest_wal returned no rows with positive wal_bytes';
    END IF;

    -- Verify that every returned row matches pg_stat_statements.
    IF EXISTS (
        SELECT 1
        FROM pgvictoria_ext_highest_wal() AS ext
        WHERE NOT EXISTS (
            SELECT 1
            FROM pg_stat_statements AS stats
            JOIN pg_database AS db
                ON db.oid = stats.dbid
            WHERE db.datname = ext.database
              AND stats.wal_bytes = ext.wal_bytes
              AND stats.query = ext.query
        )
    ) THEN
        RAISE EXCEPTION
            'highest_wal results do not match pg_stat_statements';
    END IF;

    RAISE NOTICE
        'highest_wal: wal_bytes and database match pg_stat_statements';
END;
$$;

-- Clean up.
DROP TABLE pgvictoria_ext_wal_test;
DROP DATABASE IF EXISTS pgvictoria_ext_filter_test WITH (FORCE);

\echo 'pgvictoria_ext integration tests passed'