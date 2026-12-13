#!/bin/sh
# Run only in a fresh project directory with a disposable parent.
set -eu
test ! -e ../checks.txt
printf 'abc' > sample
sha256sum sample > digest
read -r checksum file < digest
test "$file" = sample
test "$checksum" = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
gzip -c sample > sample.gz
gzip -dc sample.gz > restored
cmp sample restored
printf 'SHA-256 and gzip round-trip passed.\n' > ../checks.txt
