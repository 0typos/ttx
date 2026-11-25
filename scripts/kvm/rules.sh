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
settle 1
grep -raqF '/tmp/secret-ONE' $data/runs || fail "a held command's arguments are not recorded"
grep -raqF 'innocent' $data/runs || fail "a renamed command's arguments are not recorded"
for n in ONE TWO THREE NINE TEN; do
    ! grep -raqF "TTX-HELD-$n" $data/runs || fail "a held program's output was kept: $n"
done
grep -raqF 'TTX-SHOWN-NINE' $data/runs --include='*.out' || fail "the shell's own output to a file was not kept"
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
stop
echo TTX-CONTROL-OK
exit 0
