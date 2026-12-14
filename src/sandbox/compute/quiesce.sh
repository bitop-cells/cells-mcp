# cells-quiesce-v1. Refuse a guest halt while the Ubuntu chroot is busy.
set -eu
[[ -d /proc/$$ && /proc/$$/root -ef / ]]
for d in /work/.cells-"$1"-*; do
    if [[ -f "$d/ready" && ! -e "$d/result" ]]; then
        touch "$d/stop"
    fi
done
for i in {1..35}; do
    busy=0
    for r in /proc/[0-9]*/root; do
        if [[ $r != /proc/$$/root && $r -ef / ]]; then
            busy=1
            break
        fi
    done
    if (( ! busy )); then echo quiet; exit 0; fi
    sleep 0.1
done
exit 1
