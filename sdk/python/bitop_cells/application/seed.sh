#!/bin/bash
set -euo pipefail
if [[ $(id -u) == 0 ]]; then
    exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs bash -s -- "$@" <"$0"
fi
export PATH=/work/sample-pg/bin:/usr/bin:/bin TZ=UTC
export LC_ALL=C PGHOST=/work/sample-db PGUSER=seed PGPORT=5432 PGCONNECT_TIMEOUT=2
if [[ ${1:-} == read ]]; then
    exec psql -XwqAt -v ON_ERROR_STOP=1 -d app -c 'SELECT value FROM public.sample WHERE id=1'
fi
# A process receipt precedes readiness. Poll only the readiness probe,
# leaving time for one seed within the guest command limit.
timeout -k 1 6 bash -c 'until pg_isready -q -t 1 -d postgres; do sleep 0.1; done'
# Never repeat this step on a lost response. The sample comes from this
# database so a response from a different deployment cannot verify it.
exec psql -XwqAt -v ON_ERROR_STOP=1 -d postgres <<'SQL'
CREATE ROLE app_read LOGIN;
CREATE DATABASE app;
\connect app
BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE TEMPORARY ON DATABASE app FROM PUBLIC;
CREATE TABLE public.sample (id int PRIMARY KEY, value text NOT NULL);
INSERT INTO public.sample VALUES (1, replace(gen_random_uuid()::text, '-', ''));
GRANT SELECT ON public.sample TO app_read;
COMMIT;
SELECT value FROM public.sample WHERE id=1;
SQL
