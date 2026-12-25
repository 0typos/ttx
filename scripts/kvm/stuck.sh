# A process can make a look at its program or its environment wait for as long as it likes. What
# others do is recorded all the same.
set -euo pipefail
if [[ -r /fuse.ko ]]; then stuck load /fuse.ko; fi
mkdir -p /mnt/fuse /etc/ttx
cat /bin/kin >/bin/ruled
chmod +x /bin/ruled
cat >/etc/ttx/ttxd.toml <<'TOML'
[[rules]]
on = "run"
program = ["/bin/ruled"]
no_output = true
TOML
chmod 644 /etc/ttx/ttxd.toml
start --config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes

run() { ( echo "$BASHPID" >"$session/cgroup.procs"; exec setsid -w "$@" ) | wc -c >/dev/null; }
within() {
    local i
    for ((i = 0; i < $3 * 10; i++)); do
        if grep -raqF -- "$1" "$data/$2" 2>/dev/null; then return 0; fi
        sleep 0.1
    done
    return 1
}

# A program from a filesystem that has stopped answering, while another program is muted.
stuck serve /mnt/fuse /bin/sleep &
server=$!
for ((i = 0; i < 50; i++)); do [[ ! -x /mnt/fuse/program ]] || break; sleep 0.1; done
/mnt/fuse/program 600 &
settle 1
kill -USR1 "$server"
settle 0.2
[[ $(tr '\0' ' ' </proc/$!/cmdline) == "/mnt/fuse/program 600 " ]] || fail 'the program does not run: nothing was tried'
{ [[ -s /proc/$!/exe ]]; : >/tmp/answered; } &
settle 1
[[ ! -e /tmp/answered ]] || fail 'the filesystem still answers: nothing was tried'
# The file of a program that a rule names is replaced: who still runs the old one is asked.
cat /bin/kin >/bin/ruled.new
chmod +x /bin/ruled.new
mv /bin/ruled.new /bin/ruled
settle 2
run bash -c 'echo AFTER-THE-UPDATE'
within AFTER-THE-UPDATE runs 5 || fail 'capture waits for the filesystem of a program when a ruled one is replaced'
ttx capture mute --program /bin/mkfifo >/tmp/mute.txt 2>&1 &
muting=$!
settle 1
run bash -c 'echo AFTER-THE-MUTE'
within AFTER-THE-MUTE runs 5 || fail 'capture waits for the filesystem of a program that runs'
wait "$muting" || { cat /tmp/mute.txt; fail 'the mute failed'; }

# A terminal whose shell has its memory locked, as another filesystem of that kind can make it.
mkdir -p /mnt/other
stuck serve /mnt/other /bin/sleep &
for ((i = 0; i < 50; i++)); do [[ ! -e /mnt/other/kept ]] || break; sleep 0.1; done
cat /bin/stuck >/tmp/bash
chmod +x /tmp/bash
script -qc 'exec /tmp/bash locked STUCK-ENVIRONMENT /mnt/other/kept' /dev/null </dev/null >/tmp/stuck.txt 2>&1 &
for ((i = 0; i < 50; i++)); do ! grep -qF STUCK-ENVIRONMENT /tmp/stuck.txt || break; sleep 0.1; done
grep -qF STUCK-ENVIRONMENT /tmp/stuck.txt || { cat /tmp/stuck.txt; fail 'the shell did not start: nothing was tried'; }
shell=$(grep -lxF bash /proc/[0-9]*/comm | while read -r comm; do
    if [[ $(ls "${comm%comm}task" | wc -l) == 2 ]]; then echo "${comm%/comm}"; fi
done)
[[ -n $shell ]] || fail 'the shell has no second thread: nothing was tried'
{ cat "$shell/environ" >/dev/null; : >/tmp/read; } &
settle 0.5
[[ ! -e /tmp/read ]] || fail 'the environment can be read: nothing was tried'
script -qc 'echo AFTER-THE-ENVIRONMENT; sleep 1' /dev/null </dev/null >/dev/null 2>&1 &
within AFTER-THE-ENVIRONMENT terminals 5 || fail 'capture waits for the environment of a shell'
within STUCK-ENVIRONMENT terminals 5 || fail 'the terminal of that shell is not recorded'
said "the environment of a terminal's shell took too long to look at"
stop
echo TTX-CONTROL-OK
