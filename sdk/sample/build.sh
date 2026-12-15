#!/bin/sh
# Build inside the pinned, offline AMD64 container. Only the output is shared.
set -eu
umask 022
export LC_ALL=C TZ=UTC SOURCE_DATE_EPOCH=1735689600
cd /tmp
echo '9d5cd8633043b75740d5d59749c6b7365e6aeb53c47098b1a5e80bb18f87881a  /source.tar.bz2' | sha256sum -c -
tar -xjf /source.tar.bz2 --no-same-owner
cd postgresql-16.16
./configure --quiet --prefix=/work/sample-pg --without-icu --without-zlib --without-readline \
    --without-gssapi --without-ldap --without-llvm --disable-nls CFLAGS="-Os -march=x86-64"
make -s -j4
make -s -j4 DESTDIR=/tmp/install install
for part in api db; do
    root=/tmp/$part/sample-pg
    mkdir -p "$root/bin" "$root/lib"
    base=/tmp/install/work/sample-pg
    cp COPYRIGHT "$root/"
    cp "$base/bin/psql" "$root/bin/"
    cp -L "$base/lib/libpq.so.5" "$root/lib/"
    if [ "$part" = db ]; then
        cp "$base/bin/initdb" "$base/bin/postgres" "$base/bin/pg_isready" "$root/bin/"
        # initdb installs language, text search and encoding support.
        mkdir "$root/lib/postgresql"
        cp "$base"/lib/postgresql/*.so "$root/lib/postgresql/"
        cp -R "$base/share" "$root/"
        strip "$root"/lib/postgresql/*.so
    fi
    strip "$root"/bin/* "$root/lib/libpq.so.5"
    LD_LIBRARY_PATH="$root/lib" "$root/bin/psql" --version
    tar -C "/tmp/$part" --format=ustar --sort=name --owner=0 --group=0 \
        --numeric-owner --mtime=@0 -cf "$part.tar" sample-pg
    gzip -n9c "$part.tar" > "/output/$part.tgz"
    sha256sum "/output/$part.tgz"
    wc -c "/output/$part.tgz"
done
