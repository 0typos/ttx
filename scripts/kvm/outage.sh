# The guest's dedicated store can fill without affecting its shell or
# any other filesystem. A held program starts while the disk is full.
set -euo pipefail
: "${data:?requires the guest prelude}"
mkdir -p /etc/ttx "$data"
mount -t tmpfs -o size=24m,mode=0700 tmpfs "$data"
cat /bin/cat >/bin/watched
chmod 755 /bin/watched
cat >/etc/ttx/ttxd.toml <<'CONFIG'
[[rules]]
on = "terminal"
program = ["/bin/watched"]
not_searchable = true
CONFIG
chmod 644 /etc/ttx/ttxd.toml
options=(--config /etc/ttx/ttxd.toml --data-dir "$data" --level ptys)
start "${options[@]}" --no-indexer
mkfifo /tmp/a.in /tmp/gate
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'echo OUTAGE-READY'
kept OUTAGE-READY

notice() {
    for _ in {1..100}; do
        if grep -qF "$1" /tmp/daemon.err; then return; fi
        settle 0.05
    done
    cat /tmp/daemon.err
    fail "no $1 notice"
}

if head -c 30000000 /dev/zero >"$data/fill" 2>/tmp/fill.err; then fail 'guest store did not fill'; fi
a 'head -c 65536 /dev/zero | tr "\0" Z'
notice storage-failing
a '/bin/watched /tmp/gate'
exec 8>/tmp/gate
rm "$data/fill"
notice storage-recovered
echo TTXRECOVEREDHIDDEN >&8
exec 8>&-
settle 0.4
ttx status --json >/tmp/status
lost=$(jq '[.capture.losses[] | select(.cause == "storage")][0].bytes // 0' /tmp/status)
# What reads back: the frame the disk cut off does not.
held=0
for seg in "$data"/terminals/*/*.seg; do
    for n in $(ttx debug dump "$seg" 2>/dev/null | sed -n 's/.* tr\[[0-9]*\] fd 1 \([0-9]*\) bytes .*/\1/p'); do held=$((held + n)); done
done
echo "TTX-BENCH outage written=65536 held=$held lost=$lost"
# All that was written since the disk last had everything counts as lost, though some of it got
# there: the prompts and echoes of that time too.
((held > 0 && held + lost >= 65536 && lost < 65536 + 4096)) || { cat /tmp/status; fail 'status does not count what the full disk took'; }
echo TTXRECOVEREDVISIBLE >/tmp/plain
a 'cat /tmp/plain'
a 'exit'
settle 0.5
stop
kept TTXRECOVEREDHIDDEN
kept TTXRECOVEREDVISIBLE
start "${options[@]}"
for _ in {1..100}; do
    if [[ -e $data/index/index.sqlite ]] &&
        ttx search --db "$data/index/index.sqlite" TTXRECOVEREDVISIBLE 2>/dev/null | grep -qF TTXRECOVEREDVISIBLE; then break; fi
    settle 0.05
done
exposed=()
for mode in store db; do
    search=(ttx search --store)
    if [[ $mode == db ]]; then search=(ttx search --db "$data/index/index.sqlite"); fi
    "${search[@]}" TTXRECOVEREDVISIBLE >/tmp/hits
    grep -qF TTXRECOVEREDVISIBLE /tmp/hits || fail "$mode lost output after the program exited"
    "${search[@]}" TTXRECOVEREDHIDDEN >/tmp/hits
    if grep -qF TTXRECOVEREDHIDDEN /tmp/hits; then exposed+=("$mode"); fi
done
stop
(( ${#exposed[@]} == 0 )) || fail "${exposed[*]} exposed held output after recovery"
echo TTX-CONTROL-OK
