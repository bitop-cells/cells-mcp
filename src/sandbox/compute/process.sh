# Run inside the Ubuntu guest under setsid. This supervisor owns its process
# group for the whole run. Never take a PID or a signal from a client.
set -eu
umask 077
d=$1
mode=$2
test "$(awk '{print $5}' "/proc/$$/stat")" = "$$"
mkdir "$d"
: >"$d/out"
: >"$d/err"
# Discard excess stream bytes without limiting the application's own files.
mkfifo "$d/stdout" "$d/stderr"
capture() {
    dd bs=4096 count=4194304 iflag=count_bytes status=none >"$1"
    cat >/dev/null
}
capture "$d/out" <"$d/stdout" &
out_pid=$!
capture "$d/err" <"$d/stderr" &
err_pid=$!
if [ "$mode" = shell ]; then
    mkfifo "$d/in"
    exec 3<>"$d/in"
fi
(
    if [ "$mode" = shell ]; then
        exec bash --noprofile --norc <&3 3>&-
    else
        exec bash --noprofile --norc -c "$(printf '%s' "$3" | base64 -d)"
    fi
) >"$d/stdout" 2>"$d/stderr" &
child=$!
trap '' TERM
awk '{print $1,$22}' "/proc/$$/stat" >"$d/session"
: >"$d/ready"
requested=0
killed=0
while kill -0 "$child" 2>/dev/null; do
    if [ -e "$d/stop" ]; then
        requested=1
        kill -TERM -- "-$$" || :
        for n in {1..20}; do
            kill -0 "$child" 2>/dev/null || break
            sleep 0.05
        done
        if kill -0 "$child" 2>/dev/null; then
            killed=1
            kill -KILL "$child" 2>/dev/null || :
        fi
        break
    fi
    sleep 0.2
done
# Close down any children in this group before publishing final cursors.
# The supervisor itself ignores TERM. A process that detaches is outside
# this contract and may prevent graceful shutdown.
if [ "$requested" = 1 ]; then
    if [ "$killed" = 1 ]; then
        printf 'killed 137 SIGKILL\n' >"$d/exit_info"
    else
        code=0
        wait "$child" || code=$?
        printf 'terminated %s\n' "$code" >"$d/exit_info"
    fi
    result=stopped
else
    result=0
    wait "$child" || result=$?
    # A forked descendant may keep an output descriptor open.
    for n in {1..10}; do
        kill -0 "$out_pid" "$err_pid" 2>/dev/null || break
        sleep 0.05
    done
fi
kill -TERM -- "-$$" || :
printf '%s\n' "$result" >"$d/result.tmp"
mv "$d/result.tmp" "$d/result"
kill -KILL -- "-$$"
