#!/bin/bash
# Only in the disposable guest. Exercise partially restored links and a
# recorder with permission to use its pins but no global BTF ID lookup.
set -euo pipefail
: "${data:?guest store}" "${session:?guest cgroup}"
pins=/sys/fs/bpf/ttx
options=(--data-dir "$data" --pin-dir "$pins" --level pipes --no-indexer)
first=$pins/link-on_ksys_write_ret
second=$pins/link-on_do_writev_ret

expect_lower() {
    if ttx capture level pipes >/tmp/error 2>&1; then fail "raised with $1"; fi
    ttx capture level >/tmp/state
    grep -qF "level $2" /tmp/state || fail "wrong level after $1"
}

idle() {
    ttx capture level ptys
    for _ in {1..100}; do
        [[ -e $first || -e $second ]] || return 0
        settle 0.05
    done
    fail 'idle writes still attached'
}

swap_programs() {
    mv "$pins/prog-on_ksys_write_ret" "$pins/parked"
    mv "$pins/prog-on_do_writev_ret" "$pins/prog-on_ksys_write_ret"
    mv "$pins/parked" "$pins/prog-on_do_writev_ret"
}

start "${options[@]}"
ttx capture level shells
mkdir "$pins/link-on_pty_write"
expect_lower 'a blocked terminal link' shells
[[ ! -e $pins/link-on_pty_output && ! -e $pins/link-on_do_writev ]] || fail 'terminal link survived rollback'
[[ -d $pins/link-on_pty_write ]] || fail 'rollback removed the obstruction'
rmdir "$pins/link-on_pty_write"
ttx capture level pipes
idle
stop

# No link exists to compare with its program, so check the target itself.
swap_programs
cat >/bin/restricted <<'SCRIPT'
#!/bin/bash
set -euo pipefail
exec setpriv --bounding-set=-sys_admin ttxd "$@"
SCRIPT
chmod 755 /bin/restricted
guest_ttxd=/bin/restricted start "${options[@]}"
expect_lower 'swapped programs' ptys
swap_programs
ttx capture level pipes
stop

# A saved pipes setting cannot attest to the links the successor found.
mv "$second" "$pins/parked"
mkdir "$second"
guest_ttxd=/bin/restricted start "${options[@]}"
ttx capture level >/tmp/state
grep -qF 'level ptys' /tmp/state || fail 'reported pipes despite a conflicting pin'
expect_lower 'a directory instead of a link' ptys
for _ in {1..100}; do
    [[ -e $first ]] || break
    settle 0.05
done
[[ -d $second && ! -e $first ]] || fail 'incorrect cleanup of a partial link pair'
rmdir "$second"
mv "$pins/parked" "$second"
ttx capture level pipes

# Make cleanup fail when the last writer exits. The recorder must still
# flush its output, warn once, and release both pins after recovery.
mkfifo /tmp/end
exec 7<>/tmp/end
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bash -c 'echo TTXAFTERRECONNECT; read -r _ <&7; echo TTXLAST' >/tmp/writes 2>&1
) &
writer=$!
for _ in {1..100}; do
    grep -raqF --include='*.out' TTXAFTERRECONNECT "$data/runs" 2>/dev/null && break
    settle 0.02
done
grep -raqF --include='*.out' TTXAFTERRECONNECT "$data/runs" || fail 'no output after recovery'
ttx capture level ptys
[[ -e $first && -e $second ]] || fail 'lost the active writer'
mount -o remount,ro /sys/fs/bpf
echo end >&7
wait "$writer"
settle 2.5
ttx capture level
[[ -e $first ]] || fail 'fixture allowed unlink'
[[ $(grep -cF 'ttxd: retire idle write hooks' /tmp/daemon.err) == 1 ]] || fail 'expected one warning'
grep -raqF --include='*.out' TTXLAST "$data/runs" || fail 'lost final output'
mount -o remount,rw /sys/fs/bpf
for _ in {1..100}; do
    [[ -e $first || -e $second ]] || break
    settle 0.05
done
[[ ! -e $first && ! -e $second ]] || fail 'did not retry cleanup'
stop
count write-hook-cleanup 1
echo TTX-CONTROL-OK
