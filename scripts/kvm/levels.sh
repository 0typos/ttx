#!/usr/bin/env bash
# A held foreground process can start while terminal capture is suspended.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
mkdir -p /etc/ttx
chmod 755 /etc/ttx
cat /bin/cat >/bin/watched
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
options=(--config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes)
start "${options[@]}"
mkfifo /tmp/a.in /tmp/gate
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'cat /tmp/plain'
ttx capture level shells
a '/bin/watched /tmp/gate' 0.5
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
pins=/sys/fs/bpf/ttx
( printf '%s\n' "$BASHPID" >"$session/cgroup.procs"; exec setsid sleep 60 >/tmp/followed 2>&1 ) &
follower=$!
settle 0.5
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
stop
echo TTX-CONTROL-OK
