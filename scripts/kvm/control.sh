# The control plane, end to end: flags and the storage report, tracking, timed pauses,
# typed keys, levels, another user's terminal, and clean, killed and replaced restarts.
###### First start: flags, defaults and the storage report.
start --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes --allow-input --relay-commands tmux,,screen
storage=$(ttx store status --json | tr -d ' \n')
for field in '"data_dir":"/var/lib/ttx"' '"raw_cap_bytes":21474836480' '"text_cap_bytes":85899345920' \
    '"output_max_bytes":5242880' '"output_cap_bytes":10737418240' '"pin_dir":"/sys/fs/bpf/ttx"' \
    '"indexer":null' '"relay_commands":["tmux","screen"]' '"level":"pipes"' '"input":true'; do
    [[ "$storage" == *"$field"* ]] || fail "storage lacks $field: $storage"
done
said 'capturing into /var/lib/ttx'; said 'recording level pipes'; said '0 terminals to resume'
unsaid 'user.slice'; unsaid 'taking over'; unsaid 'typing into terminals needs'
limits=($(grep 'Max open files' /proc/$daemon/limits))
[[ "${limits[3]}" == "${limits[4]}" ]] || fail "descriptor limit not raised: ${limits[*]}"
ask 1 'another ttxd is using the pin directory' ttxd --data-dir /tmp/other --pin-dir /sys/fs/bpf/ttx --no-indexer
ask 2 "invalid value '1' for '--output-max" ttxd --output-max 1
ask 2 "unexpected argument '--bogus'" ttxd --output-max 2 --bogus

###### A root terminal, tracked, untracked, paused and typed into.
mkfifo /tmp/a.in
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/tmp/a.out 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'echo LIT-ONE'; kept 'LIT-ONE'
[[ $(ls $data/terminals | wc -l) == 1 ]] || fail "one recording expected"
ask 1 'no single terminal pts9' ttx capture untrack pts9
ask 0 'pts0 untracked' ttx capture untrack pts0 because
[[ "$(ttx list)" == *untracked* ]] || fail "list does not show the untracked terminal"
a 'echo DARK-ONE'; dark 'DARK-ONE'
count 'marker   untracked pts0' 1
ask 1 'already dark' ttx capture pause --for 1s pts0
ask 0 'pts0 tracked again' ttx capture track pts0 again
[[ "$(ttx list)" != *untracked* ]] || fail "list still shows the terminal untracked"
a 'echo LIT-TWO'; kept 'LIT-TWO'
ask 0 'pts0 tracked again' ttx capture track pts0 twice
count 'marker   tracked pts0' 1
# A timed pause ends by itself.
ask 0 'pts0 paused' ttx capture pause --for 1s pts0 brb
a 'echo DARK-TWO'; dark 'DARK-TWO'
settle 1.3
a 'echo LIT-THREE'; kept 'LIT-THREE'
count 'marker   paused pts0' 1
count 'the timed pause ended' 1
# The newest word holds: a resume and an untrack end the timer.
ask 0 'pts0 paused' ttx capture pause --for 1s pts0
ask 0 'pts0 resumed' ttx capture resume pts0 back
ask 0 'pts0 untracked' ttx capture untrack pts0 lunch
settle 1.4
a 'echo DARK-THREE'; dark 'DARK-THREE'
count 'the timed pause ended' 1
count 'marker   resumed pts0' 2
# Typing: refused while dark, at a hidden prompt, and when switched off.
ask 1 'capture is paused' ttx send --keys pts0 'echo NOPE-ONE\r'
ask 0 'pts0 tracked again' ttx capture track pts0
# A pause without a time holds until it is ended.
ask 0 'pts0 paused' ttx capture pause pts0 hold
a 'echo DARK-HOLD' 0.5; dark 'DARK-HOLD'
count 'input-refused' 1
count 'the timed pause ended' 1
ask 0 'pts0 resumed' ttx capture resume pts0
ask 0 'handed 15 bytes' ttx send --keys pts0 'echo TYPED-ONE\r'
settle; kept 'TYPED-ONE'
count 'marker   input pts0' 1
host; grep -qF '15 of 15 bytes from root' /tmp/host.txt || fail "typed input is not noted with its sender"
a 'read -s hidden'
ask 1 'without echo' ttx send --keys pts0 'secret\r'
a 'x'
count 'input-refused' 2
ask 0 'typing into terminals that are not a ttx shell: off' ttx capture level --input off
ask 1 'typing into terminals that are not a ttx shell is off' ttx send --keys pts0 'echo NOPE-TWO\r'
ask 0 'typing into terminals that are not a ttx shell: on' ttx capture level --input on
dark 'NOPE-ONE'; dark 'NOPE-TWO'; dark 'secret'

###### Levels.
[[ ! -e $data/runs ]] || [[ -z "$(ls $data/runs 2>/dev/null)" ]] || true
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    setsid /bin/mix pipe | cat >/dev/null
)
settle 0.5
grep -raqF 'TTX-MIX-PIPE' $data/runs || fail "a command without a terminal is not recorded at pipes"
ask 0 'level shells: only ttx shell sessions (kernel recording hooks detached)' ttx capture level shells
a 'echo SHELLS-ONE'; dark 'SHELLS-ONE'
[[ "$(tr -d ' \n' <$data/settings)" == *shells* ]] || fail "settings: $(cat $data/settings)"
ask 0 'level ptys: every terminal' ttx capture level ptys
a 'echo LIT-FOUR'; kept 'LIT-FOUR'
count 'recording level shells' 1
count 'recording level ptys' 1
runs_before=$(grep -ral 'TTX-MIX-PIPE' $data/runs | wc -l)
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    setsid /bin/mix pipe | cat >/dev/null
)
settle 0.5
[[ $(grep -ral 'TTX-MIX-PIPE' $data/runs | wc -l) == "$runs_before" ]] || fail "commands are recorded at ptys"

###### Another user's terminal: only its own, from its foreground.
mkfifo /tmp/b.in; chmod 666 /tmp/b.in
HOME=/tmp/home setpriv --reuid 1000 --regid 1000 --clear-groups script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/b.in >/tmp/b.out 2>&1 &
exec 8>/tmp/b.in
settle 0.5
b 'echo USER-ONE'; kept 'USER-ONE'
list_as() {
    HOME=/tmp/home setpriv --reuid "$1" --regid "$1" --clear-groups ttx list --json
}
list_as 1000 | jq -e '[.items[].tty] == ["pts1"] and .items[0].owner_uid == 1000 and
    .items[0].session_leader != null and .items[0].recording != null' >/dev/null ||
    fail "terminal owner cannot see their own session in isolation"
list_as 1001 | jq -e '.items == []' >/dev/null || fail "another user can see a terminal"
b 'ttx capture untrack pts0 >/tmp/home/other 2>&1'
grep -qF 'only the terminal you run in can be changed' /tmp/home/other || fail "another terminal: $(cat /tmp/home/other)"
b 'ttx capture untrack >/tmp/home/bg 2>&1 & wait'
grep -qF 'run it in the foreground of pts1' /tmp/home/bg || fail "background: $(cat /tmp/home/bg)"
b 'ttx capture untrack mine >/tmp/home/own 2>&1'
grep -qF 'pts1 untracked' /tmp/home/own || fail "own terminal: $(cat /tmp/home/own)"
b 'echo USER-DARK'; dark 'USER-DARK'
for uid in 0 1000; do
    list_as "$uid" | jq -e 'any(.items[]; .tty == "pts1" and .untracked and .pause_reason == "untracked" and .processes == [] and
        .session_leader == null and .foreground == null and .relayed_by == null)' >/dev/null ||
        fail "paused process details visible to uid $uid"
done
list_as 1001 | jq -e '.items == []' >/dev/null || fail "another user can see a paused terminal"
b 'ttx status --json >/tmp/home/status'
jq -e '.terminal | .untracked and .pause_reason == "untracked" and .pause_remaining_secs == null' /tmp/home/status >/dev/null ||
    fail "status does not explain an untrack to its owner"
count 'marker   untracked pts1 ' 1
host; grep -F 'marker   untracked pts1' /tmp/host.txt | grep -qF 'by uid 1000 mine' || fail "the marker does not name its user"
b 'ttx capture track >/tmp/home/track 2>&1'
grep -qF 'pts1 tracked again' /tmp/home/track || fail "own track: $(cat /tmp/home/track)"
b 'echo USER-TWO'; kept 'USER-TWO'
list_as 1000 | jq -e 'any(.items[]; .tty == "pts1" and (.untracked | not) and
    .session_leader != null)' >/dev/null || fail "owner cannot see the resumed session"
# Timed pauses end for the user who asked and for root on another's terminal.
b 'ttx capture pause --for 1s >/tmp/home/pause 2>&1'
grep -qF 'pts1 paused' /tmp/home/pause || fail "own pause: $(cat /tmp/home/pause)"
settle 1.4
b 'echo USER-THREE'; kept 'USER-THREE'
count 'the timed pause ended' 2
ask 0 'pts1 paused' ttx capture pause --for 1s pts1
settle 1.4
b 'echo USER-FOUR'; kept 'USER-FOUR'
count 'the timed pause ended' 3
# Another terminal's end leaves this one's timer running.
ask 0 'pts0 paused' ttx capture pause --for 2s pts0
# Left untracked, its end is still recorded and the listing forgets it.
b 'ttx capture untrack >/dev/null 2>&1'
b 'exit' 0.6
exec 8>&-
[[ "$(ttx list)" != *pts1* ]] || fail "the ended terminal is still listed"
host
grep -qF 'release  pts1' /tmp/host.txt || fail "the release is not recorded"
grep -F 'owner ' /tmp/host.txt | grep -qF 'uids [1000] by exec' || fail "no owner record: $(grep -F 'owner ' /tmp/host.txt)"
settle 1.5
a 'echo LIT-TIMER'; kept 'LIT-TIMER'
count 'the timed pause ended' 4
# An open recording cannot be deleted; an ended one can.
open_one=$(ttx list --tree | sed -n 's/^pts0  recording //p')
[[ -n "$open_one" ]] || fail "no recording for pts0: $(ttx list --tree)"
ask 1 'is still open' ttx store delete "$open_one"
for ended in $(ls $data/terminals); do
    [[ "$ended" == "$open_one" ]] || ask 0 '' ttx store delete "$ended"
done
dark 'USER-ONE'
a 'echo AFTER-DELETE'; kept 'AFTER-DELETE'

###### A clean stop and a takeover.
ask 0 'pts0 untracked' ttx capture untrack pts0 overnight
stop; [[ "$stopped" == 0 ]] || fail "clean stop exited $stopped"
said 'ttxd: stopped;'
[[ "$(cat $data/clean-stop)" == '0 0 0' ]] || fail "clean-stop: $(cat $data/clean-stop)"
recordings=$(ls $data/terminals | wc -l)
a 'echo DOWN-DARK' 0.1
start --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer --level shells
said 'taking over pinned programs'; said 'recording level ptys'; said '1 terminals to resume'
[[ ! -e $data/clean-stop ]] || fail "the clean-stop file was not consumed"
[[ "$(ttx store status --json | tr -d ' \n')" == *'"level":"ptys"'*  ]] || fail "the saved level did not outlast the restart"
[[ "$(ttx list)" == *untracked* ]] || fail "the untracked terminal came back tracked"
a 'echo DARK-FOUR'; dark 'DARK-FOUR'; dark 'DOWN-DARK'
ask 0 'pts0 tracked again' ttx capture track pts0
a 'echo LIT-FIVE'; kept 'LIT-FIVE'
# The census has only a pts index. A fresh exec proves the exact terminal.
ask 1 'no process on that terminal' ttx send --keys pts0 'echo NOT-YET\r'
a 'exec bash --norc --noprofile -i'
ask 0 'handed 15 bytes' ttx send --keys pts0 'echo TYPED-TWO\r'
settle; kept 'TYPED-TWO'
[[ $(ls $data/terminals | wc -l) == "$recordings" ]] || fail "the resumed terminal began another recording"
host; grep -qF 'unclean' /tmp/host.txt && fail "a clean stop was recorded as unclean"
count 'recorder-restarted: Stopped at' 1
said 'Pinned hooks stayed attached'

###### A kill, then a start that must not trust what it finds.
stop KILL
a 'echo DOWN-ONE' 0.1
start --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer
said 'taking over pinned programs'; said '0 terminals to resume'
a 'echo LIT-SIX'; kept 'LIT-SIX'; kept 'DOWN-ONE'
[[ $(ls $data/terminals | wc -l) == $((recordings + 1)) ]] || fail "the killed daemon's recording was resumed"
count 'unclean daemon stop' 1
count 'unclean-start: Recorder stopped unexpectedly. Last confirmed at' 1
said 'at most'

###### Programs pinned by another build are drained, then replaced.
stop; [[ "$stopped" == 0 ]] || fail "second clean stop exited $stopped"
a 'echo DOWN-TWO' 0.1
echo 1 >$data/pinned-object-id
start --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer
said 'draining and replacing'; said 'frames from the old rings'; unsaid 'taking over'
kept 'DOWN-TWO'
a 'echo LIT-SEVEN'; kept 'LIT-SEVEN'
[[ "$(cat $data/pinned-object-id)" != 1 ]] || fail "the pinned object id was not rewritten"
stop; [[ "$stopped" == 0 ]] || fail "third clean stop exited $stopped"

###### Without pins or a user slice.
rmdir "$session" /sys/fs/cgroup/user.slice/user-1000.slice /sys/fs/cgroup/user.slice || fail "remove user.slice"
start --data-dir $data --no-pin --indexer /bin/ttx
unsaid 'taking over'; unsaid 'user.slice'; said '0 terminals to resume'; unsaid 'no indexer'
[[ "$(ttx store status --json | tr -d ' \n')" == *'"indexer":"/bin/ttx"'* ]] || fail "storage does not name the indexer"
[[ "$(ttx store status --json | tr -d ' \n')" == *'"pin_dir":null'* ]] || fail "storage reports a pin directory"
a 'echo LIT-EIGHT'; kept 'LIT-EIGHT'
ask 0 'level pipes' ttx capture level pipes
stop; [[ "$stopped" == 0 ]] || fail "last clean stop exited $stopped"
start --data-dir $data --no-pin --no-indexer
said 'recording commands needs the user.slice cgroup'
stop
# A clean-stop marker that cannot be consumed stops the start.
rm -f $data/clean-stop; mkdir $data/clean-stop
ask 1 'remove /var/lib/ttx/clean-stop' ttxd --data-dir $data --no-pin --no-indexer
echo TTX-CONTROL-OK
exit 0
