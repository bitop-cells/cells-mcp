#!/bin/bash
# Bootstrap only a new, isolated, short-lived sample database.
set -euo pipefail
umask 077
export LC_ALL=C TZ=UTC PATH=/work/sample-pg/bin:/usr/bin:/bin
unset PGHOST PGPORT PGUSER PGPASSWORD PGSERVICE PGOPTIONS
root=/work/sample-db
if [[ $(id -u) == 0 ]]; then
    mkdir -m 700 "$root"
    chown 65534:65534 "$root"
    # Ubuntu Base has nobody and nogroup. Make the privilege drop before
    # initialization, with no need to make the uploaded script public.
    exec setpriv --reuid=65534 --regid=65534 --clear-groups --no-new-privs bash -s <"$0"
fi
if [[ ! -d "$root" ]]; then mkdir -m 700 "$root"; fi
cd "$root"
initdb -U seed -D data --no-locale --encoding=UTF8 --auth-host=reject --auth-local=trust >/dev/null
# Only the local socket may initialize the cluster. A forwarded TCP
# stream gets the sample role and no access to the bootstrap role.
cat >data/pg_hba.conf <<'HBA'
local all seed trust
host app app_read 127.0.0.1/32 trust
HBA
exec postgres -D data -k "$root" -h 127.0.0.1 -p 5432 \
    -c shared_buffers=16MB -c max_connections=12 -c jit=off
