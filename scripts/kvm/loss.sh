# Kernel ring loss: one gap and one notice per loss, and none again after a restart.
###### Loss: the daemon is held while a terminal overflows the byte and metadata rings.
start --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer --level ptys
mkfifo /tmp/a.in
script -qfc 'bash --norc --noprofile -i' /dev/null </tmp/a.in >/dev/null 2>&1 &
exec 7>/tmp/a.in
settle 0.5
a 'echo LIT-ONE'; kept 'LIT-ONE'
first=$(ttx list --tree | sed -n 's/^pts0  recording //p')
ttx attach --observed "$first" >/tmp/viewer.out 2>/tmp/viewer.err &
viewer=$!
settle 0.3
kill -STOP "$daemon"
a 'head -c 80000000 /dev/zero | tr "\0" x; echo; echo FLOOD-DONE >/tmp/flood' 0.1
for ((i=0; i<300; i++)); do [[ -e /tmp/flood ]] && break; sleep 0.1; done
[[ -e /tmp/flood ]] || fail "the flood did not finish"
a '/bin/handoffs 60000; echo done >/tmp/handoffs' 0.1
for ((i=0; i<300; i++)); do [[ -e /tmp/handoffs ]] && break; sleep 0.1; done
[[ -e /tmp/handoffs ]] || fail "the handoffs did not finish"
kill -CONT "$daemon"
settle 3
a 'echo LIT-AFTER' 0.5; kept 'LIT-AFTER'
wait "$viewer" && fail "the observed viewer outlived the loss"
grep -qF 'lost' /tmp/viewer.err || fail "viewer: $(cat /tmp/viewer.err)"
[[ "$(ttx list --tree | sed -n 's/^pts0  recording //p')" != "$first" ]] || fail "the terminal kept its recording across lost process events"
# One gap and one notice per loss, agreeing on the counts.
losses() {
    host
    meta_gaps=$(grep -c '(process events lost)' /tmp/host.txt)
    byte_gaps=$(grep -c '(kernel capture loss)' /tmp/host.txt)
    meta_notes=$(grep -c 'notice no tty by uid 0 meta-drop' /tmp/host.txt)
    byte_notes=$(grep -c 'notice no tty by uid 0 byte-drop' /tmp/host.txt)
    [[ "$meta_gaps $byte_gaps $meta_notes $byte_notes" == "1 1 1 1" ]] ||
        { grep ' gap \| marker ' /tmp/host.txt; fail "$1: gaps and notices $meta_gaps $byte_gaps $meta_notes $byte_notes"; }
}
losses 'after the loss'
meta_lost=$(sed -n 's/.* gap  *dropped \([0-9]*\) since [0-9]* (process events lost).*/\1/p' /tmp/host.txt)
byte_lost=$(sed -n 's/.* gap  *dropped \([0-9]*\) since [0-9]* (kernel capture loss).*/\1/p' /tmp/host.txt)
output_lost=$(sed -n 's/.*(kernel capture loss) — at least \([0-9]*\) output bytes.*/\1/p' /tmp/host.txt)
[[ "$meta_lost" -gt 0 && "$byte_lost" -gt 0 && "$output_lost" -gt 0 ]] || fail "loss counts: $meta_lost $byte_lost $output_lost"
grep -qF "byte-drop: capture missed part or all of $byte_lost terminal writes" /tmp/host.txt || fail "the byte notice does not say $byte_lost"
grep -qF "meta-drop: $meta_lost process events were lost" /tmp/host.txt || fail "the metadata notice does not say $meta_lost"
grep -qF '(output discarded after process events were lost)' /tmp/host.txt || fail "the uncertain backlog is not reported"

###### The counters outlast a clean stop and a kill without being reported again.
stop; [[ "$stopped" == 0 ]] || fail "clean stop exited $stopped"
[[ "$(cat $data/clean-stop)" == "$byte_lost $meta_lost $output_lost" ]] || fail "clean-stop: $(cat $data/clean-stop), wanted $byte_lost $meta_lost $output_lost"
start --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer
said 'taking over pinned programs'
settle 1.3
a 'echo LIT-TAKEOVER'; kept 'LIT-TAKEOVER'
losses 'after a takeover'
stop KILL
start --data-dir $data --pin-dir /sys/fs/bpf/ttx --no-indexer
said 'taking over pinned programs'
settle 1.3
a 'echo LIT-RECOVERED'; kept 'LIT-RECOVERED'
losses 'after a kill'
count 'unclean daemon stop' 1
stop; [[ "$stopped" == 0 ]] || fail "last clean stop exited $stopped"
[[ "$(cat $data/clean-stop)" == "$byte_lost $meta_lost $output_lost" ]] || fail "clean-stop after recovery: $(cat $data/clean-stop)"
echo TTX-CONTROL-OK
exit 0
