#!/usr/bin/env bash
# A held foreground process can start while terminal capture is suspended.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
mkdir -p /etc/ttx
chmod 755 /etc/ttx
cat /bin/bash >/bin/watched
chmod 755 /bin/watched
cat >/etc/ttx/ttxd.toml <<'CONFIG'
[[rules]]
on = "terminal"
program = ["/bin/watched"]
not_searchable = true
CONFIG
chmod 644 /etc/ttx/ttxd.toml
echo TTXORDINARYRESULT >/tmp/plain
echo TTXEXCLUDEDRESULT >/tmp/private
pins=/sys/fs/bpf/ttx
busy_hook() {
    local lower=$1 i
    # An extra pin keeps the second hook busy after the level change. The
    # failed raise must leave new commands disabled and retire the first link.
    mv "$pins/link-on_do_writev_ret" "$pins/parked"
    ttx capture level "$lower"
    if ttx capture level pipes >/tmp/err 2>&1; then fail 'enabled with a busy hook'; fi
    grep -q 'on_do_writev_ret.*os error 16' /tmp/err || fail 'wrong hook error'
    ttx capture level >/tmp/state
    grep -qF "level $lower" /tmp/state || fail 'wrong level after failed raise'
    if [[ $lower == shells ]]; then
        grep -qF 'recording hooks detached' /tmp/state || fail 'reported active hooks'
        [[ ! -e $pins/link-on_pty_write && ! -e $pins/link-on_pty_output && ! -e $pins/link-on_do_writev ]] || fail 'terminal hooks stayed attached'
    fi
    for ((i=0; i<100; i++)); do
        [[ -e $pins/link-on_ksys_write_ret ]] || break
        sleep 0.05
    done
    [[ ! -e $pins/link-on_ksys_write_ret ]] || fail 'partial hook never released'
    mv "$pins/parked" "$pins/link-on_do_writev_ret"
    ttx capture level pipes
}
options=(--config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes)
start "${options[@]}"
busy_hook shells
mkfifo /tmp/a.in /tmp/gate
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'cat /tmp/plain'
ttx capture level shells
mkfifo /tmp/held.ready
exec 8<>/tmp/held.ready
cat >/tmp/held-script <<'SCRIPT'
set -euo pipefail
printf 'held)\377p' >/proc/self/comm
printf '%s\n' "$$" >/tmp/held.ready
IFS= read -r line </tmp/gate
printf '%s\n' "$line"
SCRIPT
echo '/bin/watched /tmp/held-script' >&7
IFS= read -r -t 5 held <&8 || fail 'held process did not start'
exec 8>&-
[[ $(<"/proc/$held/comm") == $'held)\377p' ]] || fail 'fixture process name'
ttx capture level pipes
settle 0.5
cat /tmp/private >/tmp/gate
a 'echo end'
a 'exit'
settle 2
stop
start "${options[@]}"
settle 3
kept TTXORDINARYRESULT
kept TTXEXCLUDEDRESULT
for mode in store db; do
    search=(ttx search --store)
    if [[ $mode == db ]]; then search=(ttx search --db "$data/index/index.sqlite"); fi
    "${search[@]}" TTXORDINARYRESULT >/tmp/hits
    grep -q TTXORDINARYRESULT /tmp/hits || fail "$mode lost ordinary result"
    "${search[@]}" TTXEXCLUDEDRESULT >/tmp/hits
    if grep -q TTXEXCLUDEDRESULT /tmp/hits; then fail "$mode revealed held output"; fi
done
# The successor must manage both return hooks, including an active writer.
exec 8<>/tmp/held.ready
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bash -c 'echo ready >&8; IFS= read -r _ </tmp/gate' >/tmp/followed 2>&1
) &
follower=$!
IFS= read -r -t 5 ready <&8 || fail 'followed command did not start'
exec 8>&-
[[ $ready == ready ]] || fail 'missing follower signal'
ttx capture level ptys
for hook in on_ksys_write_ret on_do_writev_ret; do
    [[ -e $pins/link-$hook ]] || fail "detached $hook while following a command"
done
kill "$follower"
wait "$follower" || true
for ((i=0; i<100; i++)); do
    [[ -e $pins/link-on_ksys_write_ret ]] || break
    sleep 0.1
done
for hook in on_ksys_write_ret on_do_writev_ret; do
    [[ ! -e $pins/link-$hook ]] || fail "$hook remained after draining"
done
ttx capture level pipes
for hook in on_ksys_write_ret on_do_writev_ret; do
    [[ -e $pins/link-$hook ]] || fail "missing $hook after takeover"
done

busy_hook ptys
echo TTXRESTOREDAFTERERROR >/tmp/resumed
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid cat /tmp/resumed 2>/dev/null
) | cat >/dev/null
stop
grep -raqF --include='*.out' TTXRESTOREDAFTERERROR "$data/runs" || fail 'no output after repair'
echo TTX-CONTROL-OK
