# Root's rules on this kernel: programs held by the file they run, never by name. A run rule
# keeps a held command's output (and a held program's inside another command) and marks it
# unsearchable; a renamed held program is still held, and a program named like one is not.
# A terminal rule marks a span in the observed recording, whose bytes are still kept.
mkdir -p /etc/ttx
chmod 755 /etc/ttx
for name in held shown quiet; do
    cat /bin/cat >/bin/$name
    chmod 755 /bin/$name
done
# A shell of its own file, to hold what a held program starts.
cat /bin/bash >/bin/heldsh
chmod 755 /bin/heldsh
cat /bin/cat >/bin/watched
chmod 755 /bin/watched
cat >/etc/ttx/ttxd.toml <<'EOF'
[[rules]]
on = "run"
program = ["/bin/held", "/bin/heldsh", "/bin/missing"]
no_output = true
not_searchable = true

[[rules]]
on = "run"
program = ["/bin/quiet"]
not_searchable = true

[[rules]]
on = "terminal"
program = ["/bin/watched"]
not_searchable = true
EOF
chmod 644 /etc/ttx/ttxd.toml
for n in ONE TWO THREE NINE TEN; do echo "TTX-HELD-$n" >/tmp/secret-$n; done
echo TTX-SHOWN-FOUR >/tmp/plain-FOUR
echo TTX-SHOWN-TWO >/tmp/plain-TWO
for n in SIX SEVEN EIGHT; do echo "TTX-PLAIN-$n" >/tmp/plain-$n; done
echo TTX-WATCHED-FIVE >/tmp/secret-FIVE
start --config /etc/ttx/ttxd.toml --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
said 'rule program /bin/missing'
ask 0 'on run: /bin/held, /bin/heldsh, /bin/missing (output not kept, not searchable, with what it starts)' ttx rule list
ask 0 '/bin/missing: not matched now' ttx rule list
# A command of its own (it leads its session), one inside another, one renamed, one named like it.
run() {
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setsid "$@" | cat >/dev/null
    )
}
run /bin/held /tmp/secret-ONE
run bash -c '/bin/held /tmp/secret-TWO; /bin/shown /tmp/plain-TWO'
run bash -c 'exec -a innocent /bin/held /tmp/secret-THREE'
run bash -c 'exec -a held /bin/shown /tmp/plain-FOUR'
# What a held program starts, inside it and as a command of its own.
run /bin/heldsh -c '/bin/shown /tmp/plain-SIX; setsid /bin/shown /tmp/plain-SEVEN; /bin/shown /tmp/plain-SIX'
# Recorded with its output, and noted unsearchable.
run /bin/quiet /tmp/plain-EIGHT
# Into a file on a local filesystem (tmpfs), which is read back at a command's end: not what
# a held program wrote there.
# The file is the user's own: a root daemon reads back only a file of the run's user.
mkdir -p /tmp/files
mount -t tmpfs tmpfs /tmp/files
chmod 1777 /tmp/files
to_file() {
    (
        printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
        setpriv --reuid 1000 --regid 1000 --clear-groups \
            bash -c 'exec setsid "$@" >"$0"' "/tmp/files/out-$RANDOM" "$@"
    )
}
to_file bash -c '/bin/held /tmp/secret-NINE; echo TTX-SHOWN-NINE'
to_file bash -c 'echo TTX-SHOWN-TEN; exec /bin/held /tmp/secret-TEN' 
# Another file with the held program's inode number, on another filesystem: not held.
held_ino=$(ls -i /bin/held | { read -r n _; echo "$n"; })
mkdir -p /tmp/ino
mount -t tmpfs tmpfs /tmp/ino
: >/tmp/ino/first
first_ino=$(ls -i /tmp/ino/first | { read -r n _; echo "$n"; })
(( held_ino > first_ino )) || fail "cannot make a file numbered $held_ino on a fresh tmpfs (from $first_ino)"
for ((n = first_ino + 1; n <= held_ino; n++)); do : >/tmp/ino/f$n; done
twin=/tmp/ino/f$held_ino
[[ $(ls -i $twin | { read -r n _; echo "$n"; }) == "$held_ino" ]] || fail "no twin of inode $held_ino: $(ls -i $twin)"
cat /bin/cat >$twin
chmod 755 $twin
echo TTX-TWIN-SHOWN >/tmp/plain-TWIN
run $twin /tmp/plain-TWIN
# Replaced (another file at the path), and run at once: held again without the minute's wait.
cat /bin/cat >/bin/held.new
chmod 755 /bin/held.new
mv /bin/held.new /bin/held
settle 0.3
echo TTX-HELD-ELEVEN >/tmp/secret-ELEVEN
run /bin/held /tmp/secret-ELEVEN
settle 1
grep -raqF 'TTX-TWIN-SHOWN' $data/runs --include='*.out' || fail "a file elsewhere with a held program's inode number was held"
! grep -raqF 'TTX-HELD-ELEVEN' $data/runs || fail "a program replaced at its path was not held at once"
grep -raqF '/tmp/secret-ONE' $data/runs || fail "a held command's arguments are not recorded"
grep -raqF 'innocent' $data/runs || fail "a renamed command's arguments are not recorded"
for n in ONE TWO THREE NINE TEN; do
    ! grep -raqF "TTX-HELD-$n" $data/runs || fail "a held program's output was kept: $n"
done
grep -raqF 'TTX-SHOWN-NINE' $data/runs --include='*.out' || fail "the shell's own output to a file was not kept"
# Held at an exec in place: the command it was is held too, its earlier output with it.
! grep -raqF 'TTX-SHOWN-TEN' $data/runs --include='*.out' || fail "the output of a command a held program replaced was kept"
grep -raqF 'TTX-SHOWN-TWO' $data/runs --include='*.out' || fail "the shell's own output was not kept"
grep -raqF 'TTX-SHOWN-FOUR' $data/runs --include='*.out' || fail "a program named like a held one was held"
for n in SIX SEVEN; do
    ! grep -raqF "TTX-PLAIN-$n" $data/runs || fail "what a held program started was kept: $n"
done
grep -raqF '/tmp/plain-SEVEN' $data/runs || fail "a held program's own command was not recorded"
grep -raqF 'TTX-PLAIN-EIGHT' $data/runs --include='*.out' || fail "a not_searchable command's output was not kept"
[[ $(cat $data/runs/*/*/unsearchable 2>/dev/null | grep -c '^command ') -ge 4 ]] \
    || fail "held commands are not noted unsearchable: $(cat $data/runs/*/*/unsearchable 2>&1)"

###### An observed terminal: what shows while a held program runs is kept, and marked.
mkfifo /tmp/a.in
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'echo TTX-BEFORE'
a '/bin/watched /tmp/secret-FIVE'
a 'echo TTX-AFTER'
settle 0.5
kept 'TTX-WATCHED-FIVE'
spans=$(cat $data/terminals/*/unsearchable 2>/dev/null)
[[ "$spans" == *"open "* && "$spans" == *"close "* ]] || fail "no span noted: $spans"
for seg in $data/terminals/*/*.seg; do ttx debug dump "$seg"; done >/tmp/terminal.txt 2>&1
grep -qF 'unsearchable' /tmp/terminal.txt || { head -40 /tmp/terminal.txt; fail "no span marker"; }
# Held across a restart: the new daemon opens its span again, from the kernel's word, and
# closes it at the exit it sees.
echo TTX-WATCHED-SIX >/tmp/secret-SIX
mkfifo /tmp/w.in
a '/bin/watched /tmp/w.in'
settle 0.5
stop
start --config /etc/ttx/ttxd.toml --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
said 'taking over pinned programs'
cat /tmp/secret-SIX >/tmp/w.in
a 'echo TTX-AFTER-SIX'
settle 0.5
kept 'TTX-WATCHED-SIX'
[[ $(grep -h '^open ' $data/terminals/*/unsearchable | wc -l) -ge 3 ]] \
    || fail "no span opened again after a restart: $(cat $data/terminals/*/unsearchable)"
[[ $(grep -h '^close ' $data/terminals/*/unsearchable | wc -l) -ge 2 ]] \
    || fail "the span held across a restart did not close: $(cat $data/terminals/*/unsearchable)"
stop

# A torn launcher policy must pause new non-terminal commands without
# interrupting the terminal or overwriting the damaged policy.
set -euo pipefail
[[ $stopped == 0 ]] || fail 'unclean stop before policy recovery'
printf 'program\n' >"$data/muted"
start --config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
ttx status --json | jq -e 'any(.notices.past_hour[]; .kind=="mutes-unavailable")' >/dev/null ||
    fail 'no notice for damaged mutes'
if ttx capture mute --list >/tmp/mutes 2>&1; then fail 'listed a broken policy as empty'; fi
if ttx capture mute --program /bin/cat >/tmp/mutes 2>&1; then fail 'saved over a broken policy'; fi
[[ $(cat "$data/muted") == program ]] || fail 'damaged policy overwritten'
run bash -c 'echo TTX-SKIPPED-RUN'
a 'echo TTX-CONTINUING-PTY'
kept TTX-CONTINUING-PTY
! grep -raqF TTX-SKIPPED-RUN "$data/runs" || fail 'admitted a new command'
stop
: >"$data/muted"
start --config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
ttx capture mute --list >/dev/null
run bash -c 'echo TTX-RESTORED-RUN'
settle 0.5
grep -raqF --include='*.out' TTX-RESTORED-RUN "$data/runs" || fail 'no command after repair'
stop

# Pinned hooks can queue two images of the same command while the
# daemon is down. Its original muted launcher exits between the two.
mkfifo /tmp/parent /tmp/replace
exec 4<>/tmp/parent 5<>/tmp/replace
read -r boot </proc/sys/kernel/random/boot_id
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    read -ra fields <"/proc/$BASHPID/stat"
    printf 'process %s %s %s fixture\n' "$boot" "$BASHPID" "${fields[21]}" >"$data/muted"
    setsid bash -c '
        : TTX-ORIGINAL-IMAGE
        echo "$PPID" >&4
        read -r -t 6 go <&5 || exit 1
        exec /bin/bash -c "echo TTX-REPLACED-IMAGE; echo \$PPID >&4"
    ' >/tmp/replaced &
    read -r -t 6 original <&4 || fail 'child did not start'
    [[ "$original" == "$BASHPID" ]] || fail 'wrong initial parent'
)
echo go >&5
read -r -t 6 adoptive <&4 || fail 'child did not exec'
exec 4>&- 5>&-
[[ "$adoptive" == 1 ]] || fail 'command was not reparented'
grep -qF TTX-REPLACED-IMAGE /tmp/replaced || fail 'command did not exec'
run bash -c 'echo TTX-QUEUED-CONTROL'
start --config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes
said 'taking over pinned programs'
stop
grep -raqF --include='*.seg' TTX-QUEUED-CONTROL "$data/runs" || fail 'queued command missing'
! grep -raqF TTX-ORIGINAL-IMAGE "$data/runs" || fail 'launcher mute missed'
! grep -raqF TTX-REPLACED-IMAGE "$data/runs" || fail 'mute lost after reparenting'

# Keep the pinned table, but hide the inode generation field in a guest
# copy of BTF. Existing function IDs stay usable for write-hook recovery.
LC_ALL=C sed 's/i_generation/x_generation/g' /sys/kernel/btf/vmlinux >/tmp/layout
mount --bind /tmp/layout /sys/kernel/btf/vmlinux
options=(--config /etc/ttx/ttxd.toml --data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes)
: >/etc/ttx/ttxd.toml
start "${options[@]}"
said 'taking over pinned programs'
said 'cannot verify pinned file rules'
echo TTX-EXPLICITLY-CLEARED >/tmp/cleared
run /bin/held /tmp/cleared
settle
stop
grep -raqF --include='*.out' TTX-EXPLICITLY-CLEARED "$data/runs" || fail 'stale rule survived removal'

# An unresolved path also produces an empty file list. This policy still
# requires working field bindings and must latch the privacy stop.
cat >/etc/ttx/ttxd.toml <<'CONFIG'
[[rules]]
on = "run"
program = ["/bin/missing"]
no_output = true
CONFIG
start "${options[@]}"
said 'taking over pinned programs'
said "root's rules cannot be given to the kernel"
ttx store status --json | jq -e '.level == "shells"' >/dev/null || fail 'missing privacy stop'
stop

echo TTX-CONTROL-OK
exit 0
