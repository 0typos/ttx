# What a command writes to a file is read back at its end where the kernel missed some of it. The
# file is the user's own, who can make opening it wait: nothing else that is recorded waits.
set -euo pipefail
mkdir -p /mnt
mount -t tmpfs -o mode=0777 tmpfs /mnt
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes

# A command of its own in a login user's session, whose output is followed to a file of theirs.
run() {
    local to=$1; shift
    setpriv --reuid 1000 --clear-groups bash -c ': >"$1"' _ "$to"
    ( echo "$BASHPID" >"$session/cgroup.procs"; exec setsid -w "$@" >"$to" )
}
outputs() { grep -raoE "$1" "$data/runs" --include='*.out' 2>/dev/null || true; }
within() {
    local i
    for ((i = 0; i < $2 * 10; i++)); do [[ -z $(outputs "$1") ]] || return 0; sleep 0.1; done
    return 1
}
# How much of the command that wrote $1 is kept, in KiB.
kept() { grep -ahoE '[.]{1024}' "$(grep -rlaE "$1[.]" "$data/runs" --include='*.out')" | grep -c .; }
filled() {
    local word=$1 whole; shift
    run "/mnt/$word" "$@" lease "$word" 0
    within "$word" 5 || fail "the command that wrote $word is not kept: nothing was tried"
    settle 2
    whole=$(kept "$word")
    ((whole > 500)) || fail "what the kernel missed of $word was not read back from the file: $whole KiB of 512"
}
filled FILLED-IN
# With mounts of its own, and the file on one that is not among them.
filled FILLED-IN-A-BOX unshare --mount bash -c '"$@"; :' _
run /mnt/before kin say BEFORE-THE-LEASE
within BEFORE-THE-LEASE 5 || fail 'a command with its output in a file is not kept: nothing was tried'
run /mnt/leased lease HELD-BY-A-LEASE 60
within HELD-BY-A-LEASE 5 || fail 'the leased command is not kept: nothing was tried'
settle 2
run /mnt/after kin say AFTER-THE-LEASE
within AFTER-THE-LEASE 3 || fail 'a command waits for another that holds a lease on its own output'
part=$(kept HELD-BY-A-LEASE)
((part < 500)) || fail "the kernel missed nothing of the leased file: nothing was tried ($part KiB)"
stop
echo TTX-CONTROL-OK
