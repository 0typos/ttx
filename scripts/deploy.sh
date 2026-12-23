#!/usr/bin/env bash
# Root: put the ttx and ttxd in <bin> in place of the running ones, labelled <commit>. The
# temporary daemon keeps its flags (plus TTXD_EXTRA). A temporary dashboard keeps its own
# port and origin, plus any flags in DASHBOARD_EXTRA.
# Installed services always restart with their unit configuration.
# Roll back on service failures. A partial handoff alone returns 3 without a second restart.
# --migrate-index lets the new indexer carry the index one schema forward as it starts:
# the previous ttx cannot read the result, so once it has, nothing is rolled back.
set -euo pipefail
source scripts/deploy-capture.sh
bin=$1
commit=$2
mode=${3:-}
[[ $# -le 3 && ( -z $mode || $mode == --check || $mode == --allow-interruption || $mode == --migrate-index ) ]] || exit 2
[[ $commit =~ ^[a-f0-9]{12}$ ]]
if [[ $mode != --check ]]; then
    # The daemon's own runtime directory disappears during the stop.
    mask=$(umask)
    umask 077
    exec 9>>/run/ttx-deploy.lock
    umask "$mask"
    flock -n 9 || { echo "another ttx deployment is running" >&2; exit 75; }
fi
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
if ! $transient && [[ -n ${TTXD_EXTRA:-} ]]; then
    echo "set recorder flags in the installed service or configuration" >&2
    exit 1
fi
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
running=$(status 4)
prior=$(jq -c "$shape" <<<"$running")

data=$(jq -er .data_dir <<<"$prior")
schema() {
    python3 -I - "$data/index/index.sqlite" <<'PY'
import sqlite3, sys
from pathlib import Path
with sqlite3.connect(Path(sys.argv[1]).resolve().as_uri()+"?mode=ro", uri=True) as db:
    print(db.execute("PRAGMA user_version").fetchone()[0])
PY
}
target=$("$bin/ttx" __indexd --schema-version)
live=$(schema)
[[ $target =~ ^[1-9][0-9]*$ && $live =~ ^[0-9]+$ ]]
if [[ $mode == --migrate-index ]]; then
    ((live + 1 == target)) || { echo "--migrate-index carries index schema $((target - 1)) to $target; this index is $live" >&2; exit 1; }
    # The carry and the rebuild after it each need about the file's size free.
    python3 -I - "$data/index/index.sqlite" <<'PY' || exit 1
import os, sqlite3, sys
from pathlib import Path
path = Path(sys.argv[1]).resolve()
with sqlite3.connect(path.as_uri() + "?mode=ro", uri=True) as db:
    size = db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0]
    # The carry refuses a reference to text that is not there; say so before stopping anything.
    dangling = db.execute("PRAGMA foreign_key_check('chunk_refs')").fetchone() is not None
space = os.statvfs(path.parent)
free = space.f_bavail * space.f_frsize
print(f"index {size} bytes, {free} free; the carry needs {2 * size}", file=sys.stderr)
if dangling:
    print("the index holds references to missing text, which the carry refuses", file=sys.stderr)
sys.exit(0 if free >= 2 * size and not dangling else 1)
PY
elif [[ $live != "$target" ]]; then
    echo "index is schema $live and this build reads $target: deploy with --migrate-index to carry it over" >&2
    exit 1
fi

# A daemon-reload can change the next invocation without changing the running one.
same_recorder() {
    [[ $(systemctl show ttxd -p MainPID --value) == "$old" ]] || { echo "recorder changed during deployment" >&2; return 1; }
    jq -e --argjson pid "$old" '.restart == null or .restart.pid == $pid' <<<"$running" >/dev/null ||
        { echo "storage status belongs to a different recorder" >&2; return 1; }
    if ! $transient; then
        busctl --json=short get-property org.freedesktop.systemd1 /org/freedesktop/systemd1/unit/ttxd_2eservice \
            org.freedesktop.systemd1.Service ExecStart |
            jq -e --arg dest "$dest" --args '(.data | length) == 1 and .data[0][0] == $dest and .data[0][1][1:] == $ARGS.positional' \
            -- "${args[@]}" >/dev/null || { echo "check the installed ttxd unit: next command differs or cannot be verified" >&2; return 1; }
    fi
}
same_recorder
plan=$(capture_plan "$running" "$bin/ttxd" "${args[@]}")
guard_capture "$plan" "$mode"
if [[ $mode == --check ]]; then exit 0; fi

# Verify and install the inactive slot while the recorder can still drain
# the rings. A rejected target leaves the old daemon and binaries alone.
if jq -e '.live_upgrade' <<<"$plan" >/dev/null; then
    "$bin/ttxd" "${args[@]}" --stage-upgrade
fi

prior_unit=$(systemctl list-units --type=service --state=active --no-legend --plain 'ttx-dashboard-*' 'ttx-dashboard@*.service' | awk '{print $1}')
[[ $prior_unit != *$'\n'* ]] || { echo "multiple dashboards active" >&2; exit 1; }
managed=false
if [[ -n $prior_unit && $(systemctl show "$prior_unit" -p FragmentPath --value) != /run/systemd/transient/* ]]; then
    managed=true
    [[ -z ${DASHBOARD_EXTRA:-} ]] || { echo "set flags in the installed dashboard configuration" >&2; exit 1; }
fi
dash_changed=false
install -d -o root -g root -m 0755 "$dir"
install -o root -g root -m 0755 "$cli" "$dir/ttx.before"
install -o root -g root -m 0755 "/proc/$old/exe" "$dir/ttxd.before"
place() {
    install -o root -g root -m 0755 "$1" "$2.new" || return 1
    if command -v restorecon >/dev/null; then restorecon "$2.new" || return 1; fi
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
port=18792 origin=""
if [[ -n $prior_unit ]]; then
    command -v node >/dev/null
    dash_pid=$(systemctl show "$prior_unit" -p MainPID --value)
    original_dash_pid=$dash_pid
    mapfile -d '' -t dash_args <"/proc/$dash_pid/cmdline"
    dash_args=("${dash_args[@]:1}")
    place "/proc/$dash_pid/exe" "$dir/dashboard.before"
    for ((i = 0; i < ${#dash_args[@]}; i++)); do
        [[ ${dash_args[i]} == --port ]] && port=${dash_args[i + 1]}
        [[ ${dash_args[i]} == --origin ]] && origin=${dash_args[i + 1]}
    done
fi
host=${origin#https://}
asset() {
    curl --noproxy '*' --fail --silent --max-time 5 ${host:+-H "Host: $host"} "http://127.0.0.1:$port/$1"
}
dashboard_up() {
    local i
    for ((i = 0; i < 40; i++)); do
        if asset "" | grep -F 'id="search-order"' >/dev/null; then
            return 0
        fi
        sleep .25
    done
    return 1
}
sha256sum "$dir"/*.before >"$dir/before.sha256"
# The socket can answer before the recorder drains events. The restart
# notice in storage health measures the recorder's own interval.
up() {
    for ((i = 0; i < 480; i++)); do
        status 1 >/dev/null 2>&1 && return 0
        sleep .25
    done
    return 1
}
migrated=false started_new=false
back() {
    if [[ $mode == --migrate-index ]] && $started_new && ! $migrated; then
        # The new indexer may have committed the carry since the last look. Once it is
        # stopped the carry has committed or rolled back, and the schema says which.
        systemctl stop ttxd 2>/dev/null || true
        [[ $(schema 2>/dev/null) == "$target" ]] && migrated=true
    fi
    if $migrated; then
        printf 'deploy failed after the index was carried to schema %s, which the previous ttx cannot read: the new binaries stay\n' "$target" >&2
        if ! systemctl is-active --quiet ttxd; then
            systemctl reset-failed ttxd 2>/dev/null || true
            start_daemon "${args[@]}" || echo "daemon start failed" >&2
        fi
        return
    fi
    printf 'deploy failed; putting the previous ttx and ttxd back\n' >&2
    if $dash_changed; then
        systemctl stop "$unit" 2>/dev/null || true
    fi
    # Attempt every restoration even if the first service fails.
    set +e
    place "$dir/ttx.before" "$cli" || echo "CLI restoration failed" >&2
    place "$dir/ttxd.before" "$dest" || echo "daemon binary restoration failed" >&2
    systemctl reset-failed ttxd 2>/dev/null || true
    if start_daemon "${args_before[@]}" && up; then
        echo "previous daemon restored" >&2
    else
        echo "daemon restoration failed" >&2
    fi
    if $managed && { $dash_changed || [[ $(systemctl show "$prior_unit" -p MainPID --value) != "$original_dash_pid" ]]; }; then
        systemctl reset-failed "$prior_unit" 2>/dev/null || true
        if ! systemctl restart "$prior_unit" || ! dashboard_up; then
            echo "dashboard restoration failed" >&2
        fi
    elif $dash_changed && ! systemctl is-active --quiet "$prior_unit"; then
        systemd-run --unit="$prior_unit" --collect --service-type=exec "$dir/dashboard.before" "${dash_args[@]}" || echo "dashboard restoration failed" >&2
    fi
}
mapfile -d '' -t args_before <"/proc/$old/cmdline"
args_before=("${args_before[@]:1}")
running=$(status 4)
same_recorder
staged=$(capture_plan "$running" "$bin/ttxd" "${args[@]}")
if [[ $staged != "$plan" ]]; then guard_capture "$staged" "$mode"; fi
trap back EXIT

# The daemon runs its indexer from, and trusts shells of, the installed CLI: it goes first.
place "$bin/ttx" "$cli"
place "$bin/ttxd" "$dest"
stopped=$(date +%s.%N)
# A writer may have started during staging. Check the actual installed
# binary against the stopped recorder's pins and outstanding handoff before
# it can replace anything. A late deferral restarts the previous binaries.
systemctl stop ttxd
final=$(capture_plan "$running" "$dest" "${args[@]}")
if [[ $final != "$staged" ]]; then guard_capture "$final" "$mode"; fi
started_new=true
start_daemon "${args[@]}"
up
answered=$(date +%s.%N)
test "$prior" = "$(status 4 | jq -c "$shape")"
new=$(systemctl show ttxd -p MainPID --value)
test "$(readlink "/proc/$new/exe")" = "$dest"
cmp "$bin/ttxd" "/proc/$new/exe"
cmp "$bin/ttx" "$cli"
indexer=""
for ((i = 0; i < 80; i++)); do
    indexer=$(pgrep -P "$new" -f "^$cli __indexd " | head -1 || true)
    [[ -n $indexer ]] && break
    sleep .5
done
test -n "$indexer"
sleep 5
systemctl is-active --quiet ttxd
cmp "$cli" "/proc/$indexer/exe"
if [[ $mode == --migrate-index ]]; then
    # The indexer carries the index over as it opens it, in one transaction. This
    # release does not read the old schema: until the carry commits, listings and searches
    # say that it is under way. A refused carry ends that indexer and leaves the old
    # schema, and the previous release is put back.
    for ((i = 0; i < 1800; i++)); do
        [[ $(schema) == "$target" ]] && break
        systemctl is-active --quiet ttxd || break
        kill -0 "$indexer" 2>/dev/null || break
        sleep 1
    done
    if [[ $(schema) == "$target" ]]; then
        migrated=true
        printf 'index carried to schema %s; the indexer now rebuilds the file to hand back its free pages\n' "$target"
    fi
fi
test "$(schema)" = "$target"
# Exercise the sandboxed reader without printing or saving any history.
timeout 20 "$cli" search --store --json "ttxsmoke$commit" | jq -e '.schema == "ttx.search/1" and (.items | type == "array")' >/dev/null
for ((i = 0; i < 30; i++)); do
    after=$(status 4)
    object=$(jq -r '.capture.object // empty' <<<"$after")
    [[ $object =~ ^[0-9a-f]{16}$ ]] && break
    sleep .5
done
[[ $object =~ ^[0-9a-f]{16}$ ]]
printf 'commit=%s\nschema=%s\nebpf=%s\n' "$commit" "$target" "$object" >"$dir/versions"
sha256sum "$cli" "$dest" >"$dir/installed.sha256"
continuity=0
if ! verify_capture "$final" "$after" "$new"; then
    echo "Recorder is running, but capture continuity could not be confirmed. Check storage health." >&2
    continuity=3
fi
printf 'ttxd %s replaced by %s, status API responded after %.1f s\n' "$old" "$new" \
    "$(echo "$answered - $stopped" | bc)"

# The same port and origin, from this build.
if [[ -z $prior_unit ]]; then
    trap - EXIT
    echo "no dashboard unit running: dashboard left alone"
    exit "$continuity"
fi
# An older ttx served on a bare `ttx dashboard`; this one needs `dashboard serve`.
new_args=("${dash_args[@]}")
[[ ${new_args[0]} == dashboard && ${new_args[1]:-} != serve ]] && new_args=(dashboard serve "${new_args[@]:1}")
read -r -a dash_extra <<<"${DASHBOARD_EXTRA:-}"
for arg in "${dash_extra[@]}"; do
    [[ " ${new_args[*]} " == *" $arg "* ]] || new_args+=("$arg")
done
if $managed; then
    unit=$prior_unit
    dash_changed=true
    systemctl restart "$unit"
else
    unit=ttx-dashboard-${dir##*/}
    install -o root -g root -m 0755 "$bin/ttx" "$dir/ttx"
    if command -v restorecon >/dev/null; then restorecon "$dir/ttx"; fi
    dash_changed=true
    systemctl stop "$prior_unit"
    systemd-run --unit="$unit" --collect --service-type=exec "$dir/ttx" "${new_args[@]}"
    sha256sum "$dir/ttx" >>"$dir/installed.sha256"
fi
dashboard_up
systemctl is-active --quiet "$unit"
dash_pid=$(systemctl show "$unit" -p MainPID --value)
cmp "$cli" "/proc/$dash_pid/exe"
for file in filters.js widths.js terminal.js dashboard.js; do
    asset "$file" | cmp - "crates/ttx/src/dashboard/$file"
    asset "$file" | node --check
done
trap - EXIT
printf 'dashboard %s running on 127.0.0.1:%s\n' "$unit" "$port"
if ((continuity)); then exit "$continuity"; fi
