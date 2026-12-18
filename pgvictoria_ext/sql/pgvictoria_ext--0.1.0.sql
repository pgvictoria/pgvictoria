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
CREATE FUNCTION pgvictoria_ext_version()
RETURNS text
AS 'MODULE_PATHNAME'
LANGUAGE C STRICT;

CREATE FUNCTION pgvictoria_ext_slowest_queries()
RETURNS TABLE (
    database text,
    total_exec_time double precision,
    query text
)
AS 'MODULE_PATHNAME',
   'pgvictoria_ext_slowest_queries'
LANGUAGE C;

CREATE FUNCTION pgvictoria_ext_stat_activity()
RETURNS TABLE (
    pid integer,
    leader_pid integer,
    backend_type text,
    userid bigint,
    datname text,
    application_name text,
    client_addr text,
    state text,
    query text,
    query_id bigint,
    query_duration interval,
    transaction_duration interval,
    wait_event text,
    wait_event_type text
)
AS 'MODULE_PATHNAME',
   'pgvictoria_ext_stat_activity'
LANGUAGE C;

CREATE FUNCTION pgvictoria_ext_most_executed()
RETURNS TABLE (
    database text,
    calls bigint,
    query text
)
AS 'MODULE_PATHNAME', 'pgvictoria_ext_most_executed'
LANGUAGE C;

CREATE FUNCTION pgvictoria_ext_most_planned()
RETURNS TABLE (
    database text,
    plans bigint,
    query text
)
AS 'MODULE_PATHNAME', 'pgvictoria_ext_most_planned'
LANGUAGE C;

CREATE FUNCTION pgvictoria_ext_highest_wal()
RETURNS TABLE (
    database TEXT,
    wal_bytes BIGINT,
    query TEXT
)
AS 'MODULE_PATHNAME', 'pgvictoria_ext_highest_wal'
LANGUAGE C STRICT;

CREATE FUNCTION pgvictoria_ext_io_stats()
RETURNS TABLE (
    database TEXT,
    queryid BIGINT,
    shared_blks_hit BIGINT,
    shared_blks_read BIGINT,
    shared_blks_written BIGINT,
    local_blks_read BIGINT,
    local_blks_written BIGINT,
    temp_blks_read BIGINT,
    temp_blks_written BIGINT,
    query TEXT
)
AS 'MODULE_PATHNAME', 'pgvictoria_ext_io_stats'
LANGUAGE C STRICT;
