# ttx agent guide

## Lessons

- SHOULD [when: a daemon or dashboard change lands on origin/main] Deploy it to the test host and run the smoke check without asking. (why: I asked for a deploy after nearly every push) UNLESS the change needs a data wipe or migration {src: ttx 2026-12-05}
- SHOULD [when: a storage change is justified by size] Measure the saving as compressed bytes on the target filesystem, not page counts. (why: schema 10 halved the index's pages and saved nothing on btrfs zstd) {src: ttx 2026-12-08}
- MUST [when: a trigger body inserts a row that may already exist] Use `INSERT … SELECT … WHERE NOT EXISTS`, never `INSERT OR IGNORE`. (why: SQLite does not honour `OR IGNORE` in a trigger fired from an upsert's `DO UPDATE`) {src: ttx 2026-12-08}
- SHOULD [when: a dashboard page script changed] Run `just check-dashboard` before publishing. (why: a page-script break reached main without it) {src: ttx 2026-12-08}
- SHOULD [when: about to call a control dead] Check where its handler is shared first. (why: a control was reported dead while its handler was live elsewhere) {src: ttx 2026-12-08}
- SHOULD [when: a change splits one pass into slices] Bench a replay after an idle drop and a restart, not only first ingestion. (why: abb8345's slices made every replay delete and re-insert a terminal's index: 25 s and 586 MB at 320 MB) {src: ttx 2026-12-18}
- SHOULD [when: a deploy decides whether to roll back after a one-way migration] Stop the migrating process before reading the schema. (why: a carry could commit between the last check and the restore of the old release) {src: ttx 2026-12-19}
- SHOULD [when: comparing the running ttxd with the build directory after `just root-smoke`] Rebuild one package at a time (`cargo build --release --locked -p ttx`, then `-p ttxd`) before `cmp`. (why: root-smoke builds both together, merging their features, and replaces the deployed binaries in release/) {src: ttx 2026-12-19}
- SHOULD [when: a retention rule leaves a marker, stamp or directory behind for each expired item] Count what each leftover costs besides bytes (inodes, watches, walk time) before calling it small. (why: expired recordings kept one inotify watch each, 78,698 against a limit of 1,048,576) {src: ttx 2026-12-19}
- SHOULD [when: about to say a fix removes a limit] Count what the fix leaves behind in the same measure first. (why: I said dropping closed-run watches removed the inotify cliff while 27,380 terminal watches remained) {src: ttx 2026-12-19}
- SHOULD [when: a loop is changed to continue past a failed step] List what the step can leave behind when it returns Err, and bound how many such leftovers one pass can make. (why: expire can fail after making its marker or after unlinking the segment, and continuing multiplies either) {src: ttx 2026-12-21}
- MUST [when: a source stamp gains or changes a word so that recordings are read again] List every decision that a changed stamp reopens, and keep the irreversible ones closed. (why: P110's re-read would have re-run the copy check against reused PIDs) {src: ttx 2026-12-22}
- MUST [when: code discards or rewrites data after a reader reports a torn end] Treat it as damage unless the bytes left are too few to hold a frame. (why: a flipped length reads as a torn end with sound frames behind it, and the host log cap would have dropped them) {src: ttx 2026-12-23}
