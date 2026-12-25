# A user's own recording directory can be on a filesystem that does not answer. Other users'
# recordings are copied into the store all the same, deletions go on, and nothing makes the
# daemon start again in place, which it could not do.
set -euo pipefail
if [[ -r /fuse.ko ]]; then stuck load /fuse.ko; fi
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes

# A `ttx shell` of the user $1 that says $2, keeps its recording in a directory and stays.
session_of() {
    mkdir -p "/tmp/of-$1/$2"
    chmod 777 "/tmp/of-$1" "/tmp/of-$1/$2"
    HOME=/tmp/home TTX_SPOOL=/tmp/of-$1/$2 setpriv --reuid "$1" --regid "$1" --clear-groups \
        script -qfc "ttx shell bash --norc --noprofile -c 'echo $2; sleep $3'" /dev/null \
        </dev/null >"/tmp/$2.txt" 2>&1 &
}
copied() {
    local i
    for ((i = 0; i < $2 * 10; i++)); do
        if grep -raqF -- "$1" "$data/owned" 2>/dev/null; then return 0; fi
        sleep 0.1
    done
    return 1
}

session_of 1000 STUCK-SESSION 600
session_of 1001 ENDED-SESSION 14
copied STUCK-SESSION 25 || { cat /tmp/STUCK-SESSION.txt /tmp/daemon.err; fail 'nothing is copied: nothing was tried'; }
copied ENDED-SESSION 25 || fail 'the other user is not copied: nothing was tried'
settle 6
ended=$(grep -ralF ENDED-SESSION "$data/owned/1001")
ended=${ended%/*}

stuck serve /tmp/of-1000/STUCK-SESSION /bin/sleep &
server=$!
for ((i = 0; i < 50; i++)); do [[ ! -e /tmp/of-1000/STUCK-SESSION/kept ]] || break; sleep 0.1; done
kill -USR1 "$server"
settle 0.2
{ ls -l /tmp/of-1000/STUCK-SESSION/ >/dev/null 2>&1; : >/tmp/answered; } &
settle 12
[[ ! -e /tmp/answered ]] || fail 'the filesystem still answers: nothing was tried'

{ ttx store delete "${ended##*/}" >/tmp/delete.txt 2>&1 && : >/tmp/deleted; } &
for ((i = 0; i < 50; i++)); do [[ ! -e /tmp/deleted ]] || break; sleep 0.1; done
[[ -e /tmp/deleted ]] || { cat /tmp/delete.txt; fail 'a deletion waits for the directory of another user'; }
session_of 1001 AFTER-IT-STUCK 60
copied AFTER-IT-STUCK 25 || fail "another user's recording waits for that directory"
[[ $(grep -cF "owned spool of uid 1000: " /tmp/daemon.err) == 1 ]] || { cat /tmp/daemon.err; fail 'it is not said once whose directory is slow'; }
rebuild() { echo 'rebuild the index' | ttx store rebuild-index; }
if rebuild >/tmp/rebuild.txt 2>&1; then fail 'the daemon was made to start again in place'; fi
grep -qF 'the recording directory of uid 1000 does not answer' /tmp/rebuild.txt || { cat /tmp/rebuild.txt; fail 'refused for another reason'; }
run_after() { script -qc "echo $1; sleep 1" /dev/null </dev/null >/dev/null 2>&1; }
run_after AFTER-THE-REFUSAL
settle 1
kept AFTER-THE-REFUSAL
kill -KILL "$server"
for ((i = 0; i < 30; i++)); do
    if rebuild >/tmp/rebuild.txt 2>&1; then break; fi
    settle 1
done
((i < 30)) || { cat /tmp/rebuild.txt; fail 'the daemon still cannot start again once the directory answers'; }
settle 5
run_after AFTER-THE-REBUILD
settle 1
kept AFTER-THE-REBUILD
echo TTX-CONTROL-OK
