#!/usr/bin/env bash
# The storage rework (POSITIONS P11 to P21, steps 1 to 6) against a scratch ttxd: its own
# socket and store under /tmp, no pinned hooks; a running ttxd is left alone. Run from a
# terminal (sudo is asked once), in the worktree whose target/release holds the build.
# Prints PASS/FAIL lines and exits unsuccessfully if any check fails. About four minutes.
set -euo pipefail

bin="${1:-$PWD/target/release}"
[ -x "$bin/ttxd" ] && [ -x "$bin/ttx" ] || { echo "no ttx and ttxd in $bin" >&2; exit 2; }
run="$(mktemp -d /tmp/ttx-storage-smoke.XXXXXX)"
sudo chgrp root "$run"
chmod 0710 "$run"
export TTX_SOCKET="$run/ttxd.sock"
unset TTX_SPOOL TTX_TOKEN
uid="$(id -u)"
store="$run/store"
sudo install -d -m 0755 -o root -g root "$run/etc"
sudo sh -c ': > "$1"' sh "$run/etc/ttxd.toml"

daemon=""
start() {
    sudo rm -f "$TTX_SOCKET"
    sudo sh -c 'echo "$$" > "$1"; shift; exec "$@"' sh "$run/ttxd.pid" \
        env TTX_SOCKET="$TTX_SOCKET" "$bin/ttxd" --config "$run/etc/ttxd.toml" --data-dir "$store" \
        --no-pin --level pipes --raw-cap 64M >>"$run/ttxd.log" 2>&1 &
    daemon=$!
    for _ in $(seq 150); do [ -S "$TTX_SOCKET" ] && break; sleep 0.2; done
}
stop() { sudo kill -TERM "$daemon" 2>/dev/null || true; wait "$daemon" 2>/dev/null || true; }
trap 'stop; echo "log: $run/ttxd.log"' EXIT
root() { sudo env TTX_SOCKET="$TTX_SOCKET" "$bin/ttx" "$@"; }

failed=0
check() { if eval "$2" >/dev/null 2>&1; then echo "PASS $1"; else echo "FAIL $1"; failed=1; fi; }

start
check "daemon up" "[ -S '$TTX_SOCKET' ]"

# Step 2: the machine id, in the store and beside the socket.
check "the store has a machine id" "sudo test -s '$store/machine-id'"
check "it is published beside the socket, for anyone to read" \
    "[ \"\$(cat '$run/machine-id')\" = \"\$(sudo cat '$store/machine-id')\" ]"

# Step 4: a tombstone directory as an older daemon kept it, for the sweep to take.
legacy="$(uuidgen --time-v7 2>/dev/null || uuidgen)"
sudo install -d -m 0700 "$store/terminals/$legacy"
sudo sh -c 'printf "deleted by uid 0 at 1\n" > "$1"' sh "$store/terminals/$legacy/TOMBSTONE"

# Steps 1 and 6: two commands without a terminal, one that writes and one that does not.
# Output and error to one pipe, so that how much each wrote can be told.
# The words written are in no argument: the command line is kept when its output goes.
setsid sh -c 'printf "SMOKE-%s-42\n" OUT; true SMOKE-WROTE' </dev/null 2>&1 | cat >/dev/null
setsid sh -c 'true SMOKE-SILENT' </dev/null 2>&1 | cat >/dev/null
sleep 14
runs="$store/runs/$uid"
out="$(sudo grep -rlaF --include='*.out' SMOKE-OUT-42 "$runs" | head -1 || true)"
dir="${out%/*}"
id="${dir##*/}"
key="runs/$uid/$id"
check "what a command wrote is kept in a file" "[ -n '$out' ]"
check "a command that wrote nothing left a line in its run's ends" "sudo test -s '$dir/ends'"
check "and no file of its own: no output file holds only an end" \
    "[ -z \"\$(sudo find '$runs' -name '*.out' -size -25c)\" ]"
check "the run's first frame says the machine, host and user" \
    "sudo sh -c '\"\$1\" debug dump \"\$2\"/*.seg' sh '$bin/ttx' '$dir' | grep -E \"machine [0-9a-f-]{36} host \$(hostname) user \$(id -un)\""

echo "waiting 75 s for an index pass and a retention tick"
sleep 75
root index commands --store --recording "$key" --json >"$run/commands.json" 2>"$run/commands.err" || true
wrote="$(jq -r '.[] | select((.input // "") | contains("SMOKE-WROTE")) | .id' "$run/commands.json" | head -1)"
check "the run's commands are listed" "[ -n '$wrote' ]"
check "the silent command is known to have written nothing (0 bytes, not unknown)" \
    "jq -e '.[] | select((.input // \"\") | contains(\"SMOKE-SILENT\")) | .metadata.output_bytes == 0' '$run/commands.json'"
check "store search finds what the command wrote" "root search --store SMOKE-OUT-42 | grep SMOKE"
check "the sweep took the older daemon's tombstone directory" "! sudo test -e '$store/terminals/$legacy'"
check "and noted it in the ledger first" "sudo grep -qaF '$legacy' '$store/terminals/removals'"
check "which still reads as deleted" "! root store delete '$legacy' 2>&1 | grep -qi 'no recording'"

# Step 5: marks are listed and remove nothing.
check "a run is marked to remove" "root store mark '$key' remove --level output"
check "the mark is listed" "root store marks | grep -F '$key' | grep 'remove output'"
check "a command is marked to keep" "root store mark '$key' keep --command '$wrote'"
check "a marked run is still there and still found" \
    "sudo test -d '$dir' && root search --store SMOKE-OUT-42 | grep SMOKE"
check "a mark is cleared" "root store mark '$key' clear && ! root store marks | grep -F '$key  remove'"

# Step 6: what one command wrote is removed, and nothing else of it.
check "what the command wrote is removed" "root store remove '$key' --command '$wrote'"
check "its output file is gone" "! sudo test -e '$out'"
check "what it wrote is nowhere in the store's recordings or text" "! sudo grep -rqaF SMOKE-OUT-42 '$store/runs' '$store/text'"
check "and its command line is still in the run" "sudo grep -rqaF SMOKE-WROTE '$dir'"
check "search no longer gives it, before any index pass" "! root search --store SMOKE-OUT-42 | grep SMOKE"
check "the ledger notes the removal" "sudo grep -qaF '$id' '$runs/removals'"
check "asking again is refused or finishes, and never errors on the ledger" \
    "root store remove '$key' --command '$wrote' 2>&1 | grep -qvi 'damaged'"
echo "waiting 75 s for an index pass"
sleep 75
root index commands --store --recording "$key" --json >"$run/after.json" 2>>"$run/commands.err" || true
check "the command itself is still listed" \
    "jq -e '.[] | select((.input // \"\") | contains(\"SMOKE-WROTE\"))' '$run/after.json'"
check "and its output is in neither the index nor the text log" \
    "! root search --store SMOKE-OUT-42 | grep SMOKE && ! sudo grep -rqaF SMOKE-OUT-42 '$store/text'"

# Steps 3 and 4: a deleted run keeps no directory, and stays deleted across a restart.
check "the run is deleted" "root store delete '$id'"
check "it keeps no directory" "! sudo test -e '$dir'"
check "deleting it again is no error" "root store delete '$id'"
check "its marks went with it" "! root store marks | grep -F '$key'"
stop
t0="$(date +%s.%N)"
start
check "the daemon starts again over the ledgers" "[ -S '$TTX_SOCKET' ]"
echo "INFO restart to socket: $(echo "$(date +%s.%N) - $t0" | bc) s (a scratch store)"
check "the deleted run is still deleted" "root store delete '$id' && ! sudo test -e '$dir'"
check "no daemon errors" "! grep -qi 'error\|panicked' '$run/ttxd.log'"
grep -i 'notice' "$run/ttxd.log" | head -5 || true
exit "$failed"
