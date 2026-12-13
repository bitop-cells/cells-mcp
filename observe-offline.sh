#!/bin/sh
# Run only as the first step of a fresh disposable offline project.
set -eu
mkdir observation-started
printf 'Observation started\n'
sleep 12
printf 'Observation complete\n'
