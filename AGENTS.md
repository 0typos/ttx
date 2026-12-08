# ttx agent guide

## Lessons

- SHOULD [when: a daemon or dashboard change lands on origin/main] Deploy it to the test host and run the smoke check without asking. (why: I asked for a deploy after nearly every push) UNLESS the change needs a data wipe or migration {src: ttx 2026-12-05}
- SHOULD [when: a storage change is justified by size] Measure the saving as compressed bytes on the target filesystem, not page counts. (why: schema 10 halved the index's pages and saved nothing on btrfs zstd) {src: ttx 2026-12-08}
- MUST [when: a trigger body inserts a row that may already exist] Use `INSERT … SELECT … WHERE NOT EXISTS`, never `INSERT OR IGNORE`. (why: SQLite does not honour `OR IGNORE` in a trigger fired from an upsert's `DO UPDATE`) {src: ttx 2026-12-08}
- SHOULD [when: a dashboard page script changed] Run `just check-dashboard` before publishing. (why: a page-script break reached main without it) {src: ttx 2026-12-08}
- SHOULD [when: about to call a control dead] Check where its handler is shared first. (why: a control was reported dead while its handler was live elsewhere) {src: ttx 2026-12-08}
