# The watched program exits while the old daemon is away. Its last
# output and the next command are queued together in the pinned rings.
set -euo pipefail
: "${data:?requires the guest prelude}"
mkdir -p /etc/ttx
cat /bin/cat >/bin/watched
chmod 755 /bin/watched
cat >/etc/ttx/ttxd.toml <<'CONFIG'
[[rules]]
on = "terminal"
program = ["/bin/watched"]
not_searchable = true
CONFIG
chmod 644 /etc/ttx/ttxd.toml
options=(--config /etc/ttx/ttxd.toml --data-dir "$data" --level ptys --pin-dir /sys/fs/bpf/ttx)
start "${options[@]}" --no-indexer

# No keyboard input or prompt. The first held exec precedes the first
# recording. A later exit has to close a marker on a quiet terminal.
mkfifo /tmp/keyboard
for phase in first quiet clean replace crash; do
    mkfifo "/tmp/$phase.in" "/tmp/$phase.ack"
    echo "TTXORDINARY$phase" >"/tmp/$phase.out"
done
cat >/tmp/phases.sh <<'PHASES'
set -euo pipefail
for phase in first quiet clean replace crash; do
    /bin/watched "/tmp/$phase.in"
    cat "/tmp/$phase.out"
    cat "/tmp/$phase.ack"
done
PHASES
script -qfc 'bash /tmp/phases.sh' /dev/null </tmp/keyboard >/tmp/display 2>&1 &
launcher=$!
exec 7>/tmp/keyboard

recorded() {
    for _ in {1..100}; do
        if grep -raqF "$1" "$data/terminals" 2>/dev/null; then return; fi
        settle 0.05
    done
    fail "not recorded: $1"
}

hidden=()
visible=()
for phase in first quiet clean replace crash; do
    exec 8>"/tmp/$phase.in"
    if [[ $phase == first ]]; then
        # Kill only after the recorder has taken the exec off the ring.
        for _ in {1..100}; do
            receipts=(/run/ttx/pins-*.exclusions/*)
            if [[ -f ${receipts[0]} ]]; then break; fi
            settle 0.05
        done
        [[ -f ${receipts[0]} ]] || fail "no held exec receipt before the first write"
    else
        echo "TTXPROTECTEDPRE$phase" >&8
        hidden+=("TTXPROTECTEDPRE$phase")
        recorded "TTXPROTECTEDPRE$phase"
    fi
    if [[ $phase == crash ]]; then
        receipts=(/run/ttx/pins-*.exclusions/*)
        [[ -f ${receipts[0]} ]] || fail "no held exec receipt after replacement"
        generation=${receipts[0]##*/}
        generation=${generation%%.*}
    fi
    if [[ $phase == first || $phase == crash ]]; then
        kill -KILL "${daemon:?guest daemon}"
        wait "$daemon" || true
    else
        stop
    fi
    if [[ $phase == replace ]]; then
        echo 1 >"$data/pinned-object-id"
        : >/run/ttx/hold-replacement
        (
            for _ in {1..400}; do
                if grep -qF TTX-GUEST-REPLACEMENT /tmp/daemon.err; then break; fi
                settle 0.01
            done
            grep -qF TTX-GUEST-REPLACEMENT /tmp/daemon.err || exit 1
            echo "TTXPROTECTEDGAP$phase" >&8
            exec 8>&-
            # The shell has reaped the program when the next command runs.
            for _ in {1..100}; do
                if grep -qF "TTXORDINARY$phase" /tmp/display; then break; fi
                settle 0.01
            done
            grep -qF "TTXORDINARY$phase" /tmp/display || exit 1
            rm /run/ttx/hold-replacement
        ) &
        writer=$!
        exec 8>&-
        LD_PRELOAD=/lib64/libttx-stall.so TTX_GATE_REPLACEMENT=1 start "${options[@]}" --no-indexer
        wait "$writer" || fail "missed the hook replacement"
        said 'draining and replacing'
        exec 9>"/tmp/$phase.ack"
    else
        if [[ $phase != quiet ]]; then echo "TTXPROTECTEDGAP$phase" >&8; fi
        exec 8>&-
        # Opening the writer confirms the held program exited and ordinary
        # output reached the terminal before the new daemon started.
        exec 9>"/tmp/$phase.ack"
        start "${options[@]}" --no-indexer 9>&-
    fi
    if [[ $phase != quiet ]]; then hidden+=("TTXPROTECTEDGAP$phase"); fi
    recorded "TTXORDINARY$phase"
    echo "TTXRESUMED$phase" >&9
    exec 9>&-
    recorded "TTXRESUMED$phase"
    visible+=("TTXORDINARY$phase" "TTXRESUMED$phase")
done
wait "$launcher"
stop

# A held exec at shells produces no metadata. Allow it to exit between
# restoring the saved level on a takeover and the first drain. Reading
# the checkpoint FIFO blocks startup at exactly that point.
start "${options[@]}" --no-indexer
ttx capture level shells
stop
mkfifo /tmp/held.in /tmp/held.ack
echo TTXORDINARYstartup >/tmp/ordinary
cat >/tmp/held.sh <<'HELD'
echo "$$" >/tmp/held.pid
exec /bin/watched /tmp/held.in
HELD
script -qfc 'bash /tmp/held.sh; cat /tmp/ordinary; cat /tmp/held.ack' /dev/null </tmp/keyboard >/tmp/display 2>&1 &
launcher=$!
exec 8>/tmp/held.in

# Simulate a stale receipt for the same PID on another PTY while
# shells was active. No need to wait for the guest's PIDs to wrap.
dirs=(/run/ttx/pins-*.exclusions)
: >"${dirs[0]}/${generation:?}.$(cat /tmp/held.pid).1.17"
printf 'level ptys\ninput off\n' >"$data/settings"
if [[ -e $data/drop-checkpoint ]]; then mv "$data/drop-checkpoint" /tmp/previous; fi
mkfifo "$data/drop-checkpoint"
start "${options[@]}" --no-indexer 8>&-
exec 9>"$data/drop-checkpoint"
echo TTXPROTECTEDstartup >&8
exec 8>&-
exec 6>/tmp/held.ack
mv "$data/drop-checkpoint" /tmp/checkpoint-fifo
exec 9>&-
echo TTXRESUMEDstartup >&6
exec 6>&-
wait "$launcher"
recorded TTXRESUMEDstartup
stop
hidden+=(TTXPROTECTEDstartup)
visible+=(TTXORDINARYstartup TTXRESUMEDstartup)

for phrase in "${hidden[@]}"; do kept "$phrase"; done
for path in /run/ttx/pins-*.exclusions/*; do
    [[ ! -e $path ]] || fail "held exec receipt outlived its exit"
done
start "${options[@]}"
for _ in {1..100}; do
    if [[ -e $data/index/index.sqlite ]] &&
        ttx search --db "$data/index/index.sqlite" TTXRESUMEDstartup 2>/dev/null | grep -qF TTXRESUMEDstartup; then break; fi
    settle 0.05
done
for mode in store db; do
    search=(ttx search --store)
    if [[ $mode == db ]]; then search=(ttx search --db "$data/index/index.sqlite"); fi
    for phrase in "${visible[@]}"; do
        "${search[@]}" "$phrase" >/tmp/hits
        grep -qF "$phrase" /tmp/hits || fail "$mode hid $phrase"
    done
    for phrase in "${hidden[@]}"; do
        "${search[@]}" "$phrase" >/tmp/hits
        if grep -qF "$phrase" /tmp/hits; then fail "$mode exposed $phrase"; fi
    done
done
stop
echo TTX-CONTROL-OK
