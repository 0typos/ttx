# A cap that takes what is younger than its promised age is told of: in `ttx status` until the promise holds
# again, over a restart, and once a day as a notice.
set -euo pipefail
options=(--data-dir "$data" --pin-dir /sys/fs/bpf/ttx --no-indexer --level pipes)
line() { ttx status | grep -E '^ *kept ' || true; }
# Retention's passes are a minute apart, the first a minute after the start.
passed() {
    for ((i=0; i<90; i++)); do
        [[ -z $(line) ]] || return 0
        sleep 1
    done
    ttx status; fail 'no pass of retention'
}
start "${options[@]}" --promised-age 30d
[[ -z $(line) ]] || fail "said before anything was looked at: $(line)"
write() {
    for i in 1 2 3; do
        ( echo "$BASHPID" >"$session/cgroup.procs"; setsid -w bash -c "head -c 900000 /dev/zero | tr '\\0' $i; :" | cat >/dev/null )
    done
}
write
passed
[[ $(line) == *'no size limit took anything promised for 30d since counting began '*' ago' ]] || fail "within its limits: $(line)"
unsaid 'promised:'
stop
start "${options[@]}" --promised-age 30d --output-cap 1M
passed
# Output has a maximum age of its own, 7 days unless told otherwise, and is promised no more.
said 'minutes of the 7 days promised: retention.output_cap took what is older'
[[ $(line) == *'of 7d: retention.output_cap took what is older' ]] || fail "past its limit: $(line)"
[[ $(ttx status --json | jq -r '.capture | .short_reaches[] | [.what, .promised_secs, .limit] | join(" ")') == 'output 604800 retention.output_cap' ]] || { ttx status --json; fail 'the JSON'; }

# Known over a restart. The limit acts again, on what is younger, and is not told of twice.
since() { ttx status --json | jq -r '.capture.short_reaches[0].since'; }
before=$(since)
stop
start "${options[@]}" --promised-age 30d --output-cap 1M
write
passed
[[ $(since) > $before ]] || fail "the limit did not act again: $before, $(since)"
[[ $(line) == *'of 7d: retention.output_cap took what is older' ]] || fail "after a restart: $(line)"
unsaid 'promised:'
stop

# Less is promised, and that holds.
start "${options[@]}" --promised-age 1s
passed
[[ $(line) == *'as promised' ]] || fail "past what is promised: $(line)"
stop
echo TTX-CONTROL-OK
