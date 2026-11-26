#!/usr/bin/env bash
# Root: put the ttx and ttxd in <bin> in place of the running ones, labelled <commit>. The
# daemon comes back with the flags it ran with, plus any in TTXD_EXTRA; a dashboard running as
# a ttx-dashboard-* unit comes back on its own port and origin, plus any flags in DASHBOARD_EXTRA. Either one that does not come
# up is put back as it was. `just deploy` builds and calls this.
set -euo pipefail
bin=$1
commit=$2
[[ $commit =~ ^[a-f0-9]{12}$ ]]
cli=/usr/local/bin/ttx
dest=/usr/local/bin/ttxd
dir=/usr/local/libexec/ttx/$commit-$(date +%Y%m%d%H%M%S)
test ! -e "$dir"

old=$(systemctl show ttxd -p MainPID --value)
test "$old" != 0 || { echo "ttxd is not running" >&2; exit 1; }
mapfile -d '' -t args <"/proc/$old/cmdline"
args=("${args[@]:1}")
read -r -a extra <<<"${TTXD_EXTRA:-}"
for arg in "${extra[@]}"; do
    [[ " ${args[*]} " == *" $arg "* ]] || args+=("$arg")
done
transient=false
[[ $(systemctl show ttxd -p FragmentPath --value) == /run/systemd/transient/* ]] && transient=true
# Caps as numbers: the ttx being replaced may print them as decimal strings (before ttx.store.status/1).
shape='{data_dir, raw_cap_bytes: (.raw_cap_bytes | tonumber), text_cap_bytes: (.text_cap_bytes | tonumber), pin_dir, relay_commands}'
# The installed ttx may predate `store status --json`: before it, `store status` printed
# JSON, and before that `storage`. The one being placed prints JSON only with `--json`.
# Fall back only on a usage error (2): after a timeout or a daemon error, an older
# spelling would print the table to jq, or hide the failure.
status() {
    local rc=0
    timeout "$1" "$cli" store status --json 2>/dev/null || rc=$?
    ((rc == 2)) || return "$rc"
    rc=0
    timeout "$1" "$cli" store status 2>/dev/null || rc=$?
    ((rc == 2)) || return "$rc"
    timeout "$1" "$cli" storage
}
prior=$(status 4 | jq -c "$shape")

install -d -o root -g root -m 0755 "$dir"
install -o root -g root -m 0755 "$cli" "$dir/ttx.before"
install -o root -g root -m 0755 "$dest" "$dir/ttxd.before"
place() {
    install -o root -g root -m 0755 "$1" "$2.new"
    if command -v restorecon >/dev/null; then restorecon "$2.new"; fi
    mv -f "$2.new" "$2"
}
start_daemon() {
    if $transient; then
        systemctl stop ttxd 2>/dev/null || true
        systemctl reset-failed ttxd 2>/dev/null || true
        systemd-run --unit=ttxd --collect --service-type=exec --property=KillMode=mixed "$dest" "$@"
    else
        systemctl restart ttxd
    fi
}
# A first start after an upgrade can migrate the store before it answers (ids: about
# 10 s for 175k entries), so this waits up to two minutes.
up() {
    for ((i = 0; i < 480; i++)); do
        status 1 >/dev/null 2>&1 && return 0
        sleep .25
    done
    return 1
}
back() {
    printf 'deploy failed; putting the previous ttx and ttxd back\n' >&2
    journalctl -u ttxd -n 20 --no-pager >&2 || true
    place "$dir/ttx.before" "$cli"
    place "$dir/ttxd.before" "$dest"
    start_daemon "${args_before[@]}"
    up && printf 'previous daemon restored\n' >&2
}
mapfile -d '' -t args_before <"/proc/$old/cmdline"
args_before=("${args_before[@]:1}")
trap back EXIT

# The daemon runs its indexer from, and trusts shells of, the installed CLI: it goes first.
place "$bin/ttx" "$cli"
place "$bin/ttxd" "$dest"
stopped=$(date +%s.%N)
start_daemon "${args[@]}"
up
started=$(date +%s.%N)
test "$prior" = "$(status 4 | jq -c "$shape")"
new=$(systemctl show ttxd -p MainPID --value)
test "$(readlink "/proc/$new/exe")" = "$dest"
cmp "$bin/ttxd" "$dest"
indexer=""
for ((i = 0; i < 80; i++)); do
    indexer=$(pgrep -P "$new" -f "^$cli __indexd " | head -1 || true)
    [[ -n $indexer ]] && break
    sleep .5
done
test -n "$indexer"
sleep 5
systemctl is-active --quiet ttxd
trap - EXIT
printf 'ttxd %s replaced by %s (%s); capture was down %.1f s\n' "$old" "$new" "${args[*]}" \
    "$(echo "$started - $stopped" | bc)"

# The dashboard: the same port and origin, from this build.
prior_unit=$(systemctl list-units --type=service --state=active --no-legend --plain 'ttx-dashboard-*' \
    | awk '{print $1}' | head -1)
if [[ -z $prior_unit ]]; then
    echo "no ttx-dashboard-* unit running: dashboard left alone"
    exit 0
fi
dash_pid=$(systemctl show "$prior_unit" -p MainPID --value)
dash_old=$(readlink "/proc/$dash_pid/exe")
mapfile -d '' -t dash_args <"/proc/$dash_pid/cmdline"
dash_args=("${dash_args[@]:1}")
port=18792 origin=""
for ((i = 0; i < ${#dash_args[@]}; i++)); do
    [[ ${dash_args[i]} == --port ]] && port=${dash_args[i + 1]}
    [[ ${dash_args[i]} == --origin ]] && origin=${dash_args[i + 1]}
done
# An older ttx served on a bare `ttx dashboard`; this one needs `dashboard serve`.
new_args=("${dash_args[@]}")
[[ ${new_args[0]} == dashboard && ${new_args[1]:-} != serve ]] && new_args=(dashboard serve "${new_args[@]:1}")
read -r -a dash_extra <<<"${DASHBOARD_EXTRA:-}"
for arg in "${dash_extra[@]}"; do
    [[ " ${new_args[*]} " == *" $arg "* ]] || new_args+=("$arg")
done
unit=ttx-dashboard-${dir##*/}
install -o root -g root -m 0755 "$bin/ttx" "$dir/ttx"
if command -v restorecon >/dev/null; then restorecon "$dir/ttx"; fi
systemctl stop "$prior_unit"
dash_back() {
    journalctl -u "$unit" -n 12 --no-pager >&2 || true
    systemctl stop "$unit" 2>/dev/null || true
    systemd-run --unit="$prior_unit" --collect --service-type=exec "$dash_old" "${dash_args[@]}"
}
trap dash_back EXIT
systemd-run --unit="$unit" --collect --service-type=exec "$dir/ttx" "${new_args[@]}"
host=${origin#https://}
ok=""
for ((i = 0; i < 40; i++)); do
    if curl --noproxy '*' --fail --silent --max-time 5 ${host:+-H "Host: $host"} "http://127.0.0.1:$port/" \
        | grep -F 'id="replay-live"' >/dev/null; then
        ok=1
        break
    fi
    sleep .25
done
test -n "$ok"
systemctl is-active --quiet "$unit"
trap - EXIT
printf 'dashboard %s replaced by %s on 127.0.0.1:%s\n' "$prior_unit" "$unit" "$port"
