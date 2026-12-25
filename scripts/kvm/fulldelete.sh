# A deletion needs room for its note. On a store with no byte free it fails and leaves the
# recording as it was, and asked again once there is room it takes all it would have taken:
# a managed recording's copy as its terminal showed it too.
set -euo pipefail
mkdir -p "$data"
mount -t tmpfs -o size=24m,mode=0700 tmpfs "$data"
start --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes

mkdir -p /tmp/spool
chmod 777 /tmp/spool
# Said in two parts: the command line that `script` records is not what it shows.
HOME=/tmp/home TTX_SPOOL=/tmp/spool setpriv --reuid 1000 --regid 1000 --clear-groups \
    ttx shell bash --norc --noprofile -c 'echo MANAGED-"ONE"; sleep 3' </dev/null >/tmp/shell.txt 2>&1
script -qfc 'echo OBSERVED-"ONE"; sleep 1' /dev/null </dev/null >/dev/null
settle 6
# The one recording under $2 that holds $1.
recording_of() {
    local found
    found=$(grep -rlaF --include='*.seg' -- "$1" "$data/$2" | head -1)
    [[ -n $found ]] || { cat /tmp/shell.txt /tmp/daemon.err; fail "no recording of $1 in $2: nothing was tried"; }
    found=${found%/*}
    echo "${found##*/}"
}
managed=$(recording_of MANAGED-ONE owned)
recording_of MANAGED-ONE terminals >/dev/null
observed=$(recording_of OBSERVED-ONE terminals)

if head -c 30000000 /dev/zero >"$data/fill" 2>/tmp/fill.err; then fail 'guest store did not fill'; fi
for id in "$observed" "$managed"; do
    if ttx store delete "$id" >/tmp/delete.txt 2>&1; then cat /tmp/delete.txt; fail 'deleted with no byte free: nothing was tried'; fi
    grep -qF 'No space left on device' /tmp/delete.txt || { cat /tmp/delete.txt; fail 'refused for another reason'; }
done
[[ ! -e $data/owned/1000/$managed/TOMBSTONE ]] || fail 'a deletion that failed reads as done'
kept OBSERVED-ONE
rm "$data/fill"
for id in "$observed" "$managed"; do
    ttx store delete "$id" >/tmp/delete.txt 2>&1 || { cat /tmp/delete.txt; fail 'not deleted once there is room'; }
done
if grep -raqF OBSERVED-ONE "$data/terminals"; then fail 'said to be deleted and still there'; fi
if grep -raqF MANAGED-ONE "$data/owned" "$data/terminals"; then fail 'a session said to be deleted is still there as its terminal showed it'; fi
grep -qF proxy "$data/owned/1000/$managed/TOMBSTONE" || fail 'the tombstone does not name the proxy'
echo TTX-CONTROL-OK
