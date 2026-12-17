# shellcheck shell=bash
# Real v2 memberships with synthetic runtime IDs. The launcher remains the
# same for both eligible commands, so the run alone cannot supply a label.
set -euo pipefail
: "${session:?guest session}" "${data:?guest store}"
printf -v a '%064d' 0
b=${a//0/b}
a=${a//0/a}
pod="$session/libpod-$a.scope/container"
docker="/sys/fs/cgroup/system.slice/docker-$b.scope"
mkdir -p "$pod" "$docker"
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level pipes --indexer /bin/ttx)
start "${options[@]}"
mkfifo /tmp/input /tmp/release
exec 7<>/tmp/release
(
    printf '%s\n' "$BASHPID" >"$pod/cgroup.procs"
    exec setsid bash -c 'echo TTXPODLAUNCH; read -r step <&7' >/tmp/inside
) &
inside=$!
(
    printf '%s\n' "$BASHPID" >"$session/cgroup.procs"
    exec setsid bash -c 'echo TTXHOSTLAUNCH; read -r step <&7' >/tmp/outside
) &
outside=$!
(
    printf '%s\n' "$BASHPID" >"$docker/cgroup.procs"
    exec setsid bash -c 'echo TTXOUTOFSCOPE; read -r step <&7' >/tmp/ignored
) &
ignored=$!
cat >/tmp/leader <<'SHELL'
set -euo pipefail
echo "$BASHPID" >/tmp/leader.pid
echo TTXCONTAINERPTY
read -r step
echo TTXAWAKE
read -r step
# Keep a peer on this exact terminal until the listing has checked its leader.
bash -c 'read -r step'
:
SHELL
(
    printf '%s\n' "$BASHPID" >"$docker/cgroup.procs"
    exec script -qfc 'exec bash /tmp/leader' /dev/null
) </tmp/input >/tmp/display 2>&1 &
launcher=$!
exec 8>/tmp/input
for _ in {1..100}; do
    [[ -s /tmp/leader.pid ]] && break
    settle 0.05
done
read -r leader </tmp/leader.pid || fail 'missing leader PID'

check_visible() {
    local expected=$1
    for _ in {1..100}; do
        ttx list --json >/tmp/list
        if jq -e --argjson inside "$inside" --argjson outside "$outside" --argjson ignored "$ignored" \
            --argjson pod "$expected" --arg docker "docker:$b" --argjson leader "$leader" '
            any(.items[]; .recording != null and .session_leader.pid == $leader and .session_leader.container == $docker) and
            any(.runs[]; any(.commands[]; .pid == $inside and .container == $pod) and
                         any(.commands[]; .pid == $outside and .container == null)) and
            all(.runs[].commands[]; .pid != $ignored)' /tmp/list >/dev/null; then return; fi
        settle 0.05
    done
    fail 'live container identity, mixed run or scope'
}
check_visible "\"podman:$a\""
ttx capture untrack pts0
ttx list --json >/tmp/paused
if grep -qF "$b" /tmp/paused; then fail 'untracked terminal revealed container'; fi
ttx capture track pts0

HOME=/tmp/home setpriv --reuid 1001 --regid 1001 --clear-groups ttx list --json >/tmp/other
if grep -Eq "$a|$b" /tmp/other; then
    fail 'unrelated caller saw container'
fi
stop

# A saved display digest does not authorize the process's new membership.
printf '%s\n' "$inside" >"$docker/cgroup.procs"
start "${options[@]}"
echo wake >&8

# A census process and a recording can share a pts number in different
# devpts instances. A display match cannot vouch for a container.
for ((i=0; i<100; i++)); do
    ttx list --json >/tmp/recovered
    if jq -e --argjson leader "$leader" '
        any(.items[]; .recording != null and .session_leader.pid == $leader)
    ' /tmp/recovered >/dev/null; then break; fi
    settle 0.05
done
((i < 100)) || fail 'missing recovered leader'
jq -e --argjson leader "$leader" '
    all(.items[] | select(.recording != null and .session_leader.pid == $leader);
        .session_leader.container == null and all(.processes[]; .container == null))
' /tmp/recovered >/dev/null || fail 'unconfirmed leader supplied a container'
echo peer >&8
check_visible null
printf 'done\ndone\ndone\n' >&7
echo "done" >&8
wait "$inside" "$outside" "$ignored" "$launcher"
stop
if grep -raqF --include='*.seg' TTXOUTOFSCOPE "$data/runs"; then fail 'recording scope widened'; fi
grep -raqF --include='*.seg' "docker:$b" "$data/terminals" || fail 'missing PTY container'
if grep -raqF --include='*.seg' "docker:$b" "$data/host"; then fail 'label survived outside terminal'; fi
start "${options[@]}"
for ((i=0; i<120; i++)); do
    if ttx index commands --store --match TTX --json >/tmp/commands 2>/dev/null &&
        jq -e --arg pod "podman:$a" '
          any(.[]; (.input // "" | contains("TTXPODLAUNCH")) and .metadata.container == $pod) and
          any(.[]; (.input // "" | contains("TTXHOSTLAUNCH")) and .metadata.container == null)' /tmp/commands >/dev/null; then break; fi
    settle 0.08
done
(( i < 120 )) || fail 'index misattributed the mixed run'
stop
echo TTX-CONTROL-OK
