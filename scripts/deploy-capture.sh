#!/usr/bin/env bash
# Sourced by deploy.sh and the restart guest. No names or recording contents.
set -euo pipefail

# Compare the candidate's effective settings and pins to the live recorder.
# Older daemons only report the map in their latest capture sample.
capture_plan() {
    local running=$1
    shift
    "$@" --check-deploy | jq -ce --argjson old "$running" '
        ($old.restart.byte_map // $old.capture.byte_map) as $map |
        (.output_max_bytes != (($old.output_max_bytes // -1) | tonumber)) as $limit_changed |
        if .data_dir != $old.data_dir or .pin_dir != $old.pin_dir then
            error("store or pin directory changed; deploy those settings separately")
        elif .byte_map != null and $map != null and .byte_map != $map then
            error("pinned byte ring does not belong to the running recorder")
        elif (has("replacement") and has("active_destinations") and (.handoff_pending | type == "boolean")) | not then
            error("incomplete capture preflight")
        else . end |
        .risk = (.replacement //
            if .mode_deferred then "changing stable hooks waits for idle command capture"
            elif .byte_map == null then "cannot verify pinned byte ring"
            elif .level != "pipes" or $old.level != "pipes" then "command capture disabled at stop or start"
            elif $limit_changed then "output limit changed"
            else null end) |
        .defer = (.mode_deferred == true
            or ((.replacement != null or $limit_changed) and .queued_commands != false)
            or (.risk != null and (.active_destinations != 0 or .handoff_pending)))'
}

# A pending handoff can outlive the writer, even when the kernel count is zero.
guard_capture() {
    local plan=$1 mode=$2
    jq -r '"Capture: " + (if .replacement then "replace hooks (" + .replacement + ")" elif .live_upgrade then "switch programs on pinned hooks" else "reuse pinned hooks" end)
        + ". Active output destinations: " + ((.active_destinations // "unknown") | tostring)
        + (if .handoff_pending then ". Command handoff pending" else "" end)
        + (if .queued_commands then ". Command records queued"
            elif .queued_commands == null and .defer then ". Command queue state unknown"
            else "" end)
        + (if .risk and .risk != .replacement then ". Handoff risk: " + .risk else "" end)' <<<"$plan"
    if [[ $(jq -r .defer <<<"$plan") == true ]]; then
        if [[ $(jq -r .mode_deferred <<<"$plan") == true ]]; then
            echo "The recorder will keep its current hooks until an idle restart." >&2
            [[ $mode == --allow-interruption ]] || return 75
        elif [[ $mode != --allow-interruption ]]; then
            echo "Deployment deferred. Retry when output is idle or use just deploy --allow-interruption to accept partial recordings." >&2
            return 75
        fi
        echo "WARNING: accepting a possible interruption of active recordings." >&2
    fi
}

# Once a restart has happened, rolling it back cannot recover an interrupted
# stream. Report that separately from checks that require binary rollback.
verify_capture() {
    local plan=$1 status=$2 pid=$3
    jq -er --argjson plan "$plan" --argjson pid "$pid" '
        def fail($why): ("Capture verification failed: " + $why + "\n") | halt_error(3);
        .restart as $r |
        if $r == null or $r.pid != $pid then fail("missing restart report from the new recorder") else . end |
        "Capture: " + (if $r.took_over then "reused" else "started fresh" end)
        + " (byte map \($r.byte_map)). "
        + (if $r.offered > 0 then "Resumed \($r.resumed) of \($r.offered) active commands."
            else "No commands offered for handoff." end),
        (if $r.clean_stop != true then fail("previous recorder did not stop cleanly")
         elif $r.byte_map != .capture.byte_map or .capture.object != $plan.object then
            fail("capture evidence does not match the deployed recorder")
         elif $plan.replacement != null and $r.took_over and $r.byte_map == $plan.byte_map then
            fail("planned replacement kept the installed hooks. Check the recorder log and retry when idle")
         elif $r.took_over != ($plan.replacement == null) or ($r.took_over and $r.byte_map != $plan.byte_map) then
            fail("actual pin takeover differed from preflight")
         elif .level != $plan.level or .output_max_bytes != $plan.output_max_bytes then
            fail("effective capture settings differed from preflight")
         elif $plan.handoff_pending and $r.offered == 0 then fail("pending handoff was not read")
         elif $r.resumed != $r.offered then fail("some command recordings may be incomplete")
         elif $r.offered == 0 and $plan.active_destinations != 0 then
            "WARNING: cannot confirm continuity for output active at preflight."
         else empty end)' <<<"$status"
}
