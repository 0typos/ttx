# A program root added to `relay_commands` is a relay to the index as well: what is typed to its
# far side is commands of their own, by the list in force as they were typed, and an index built
# again from the recordings says the same.
set -euo pipefail
cat /bin/cat >/bin/autossh
cat /bin/script >/bin/docker
chmod 755 /bin/autossh /bin/docker
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --level ptys --indexer /bin/ttx)
start "${options[@]}" --relay-commands ssh,autossh,docker
mkfifo /tmp/keys
PS1='$ ' script -qfc 'exec bash --norc --noprofile -i' /dev/null </tmp/keys >/tmp/display 2>&1 &
exec 7>/tmp/keys
settle 1
a 'autossh web1 -' 1
a 'far-uptime' 1
a 'far-second' 1
# Set back to the built-in list: from here on a program like any other.
stop
start "${options[@]}"
a 'plain-text' 1
stop
start "${options[@]}" --relay-commands ssh,autossh,docker
a 'far-again' 1
# A local program that opens a terminal here has what is typed to it on both.
a $'\004' 1
a "docker -qfc 'exec bash --norc --noprofile -i' /dev/null" 1
a 'echo in-container' 1
a 'exit' 1
a 'exit' 1
exec 7>&-

commands() { ttx index commands --db "$1" >"$2" 2>/tmp/commands.err || { cat /tmp/commands.err; return 1; }; }
for _ in {1..100}; do
    if commands "$data/index/index.sqlite" /tmp/live && grep -qF in-container /tmp/live; then break; fi
    settle 0.1
done
settle 2
commands "$data/index/index.sqlite" /tmp/live
stop
cat /tmp/live
for line in far-uptime far-second far-again; do
    grep -qF "$line" /tmp/live || fail "$line, typed to a relay root added, is no command"
done
kept plain-text
! grep -qF plain-text /tmp/live || fail 'a line typed while the program was no relay is a command'
[[ $(grep -c in-container /tmp/live) == 2 ]] || fail 'a line typed to a terminal opened here is not on both'
ttx index build --db /tmp/again.sqlite "$data/terminals" >/dev/null
commands /tmp/again.sqlite /tmp/again
diff /tmp/live /tmp/again || fail 'an index built again differs'
echo TTX-CONTROL-OK
