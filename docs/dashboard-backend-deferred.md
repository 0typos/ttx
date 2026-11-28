# Dashboard: backend work deferred

The dashboard redesign (session cabinet, session metadata, filters, search,
storage and access pages) is frontend work: the browser files and pass-through
routes in the dashboard's own HTTP layer for calls `ttxd` already answers. What
it could not do without changing `ttxd`, the wire protocol or the index is
listed here, with what the dashboard does in the meantime.

| Wanted | Dashboard does meanwhile | Needs |
|---|---|---|
| Tags on sessions, including the marks `ttx_tagged_hide` and `ttx_tagged_highlight` | Keeps them in the browser, with export and import | Stored tags (decision 47, storage step 4), then an upload of what browsers hold |
| Saved filter profiles shared across browsers | Keeps them in the browser, with export and import | A place to store them per user |
| Groups a session is or was in | Shows the groups a running `ttx shell` has joined since it started | The groups a session started in are in its user's registry, not the daemon's list; membership recorded past the session's end |
| Retention rule for one session | Shows the rule for its kind and when it would expire | Per-session retention, which arrives with tags |
| Sessions that never expire | Nothing: keeping a session is the store's decision, not the browser's. Once ttx has it, the session page shows it in the retention line and offers the switch | A hold on a recording that age and storage pressure both respect, set and cleared through `ttxd` |
| `ttx exec` at a terminal told apart from `ttx shell` | Separates only `ttx exec` run without a terminal | Launch context recorded with the recording |
| The cabinet listing sessions by when they started, however old | A `started` filter narrows the newest sessions listed, and narrows Find when there is text to find | The daemon refuses filters on a listing of recordings (`metadata filters require commands`); it would have to take a time window there |
| An output match under the command that printed it, exactly | Looks the command up by its text and the time of the match, and lists what it cannot place under "Output outside a command" | The command's id in a search hit |
| A `ttx exec` run named by what it ran | Lists it by its launcher (`ttx` and a pid) under **ttx exec**, with **Running** and the commands still going while it runs; what it ran is seen on opening it | The run's first command line among a recording's facts, so a listing can show it without a request per run |
| Filtering commands by whether they wrote anything | A session that wrote nothing is found with `output:0`; a run's command says where its output pointed once opened | Whether a command has output, and how much, in a command listing (today it comes only with a single command asked for by id) |
| Filtering sessions by their commands | Session filters see only what a listing says of a session: name, origin, times, counts, size | See "Session filters over commands" below |
| A session's processes after it has ended: pids, parent, command lines | Shows them while it runs, read from `/proc` by the dashboard; ended, the shell's or the launcher's name alone | The session leader's and its parent's pid and command line recorded when a recording opens |
| When a session stopped | Shows its last write as the stop | An end record on the recording |
| The terminal (`ptsN`) an ended session was on | Shown only while it is live | The index kept with the recording's facts |
| Search by environment variable | Filters within one opened session | Environment indexed |
| Storage page: lifetimes per tier, compression saving, scrub damage, why something expired | Shows use, limit and age per kind | Layered retention and the cold format (`docs/storage-design.md`) |
| Key history: past extensions, who made them, every use | Shows the key's facts and its recent uses | An audit record per key |
| An extension from the dashboard on record with the sign-in that made it | The daemon's audit line reads `extended by root`, as `sudo ttx key extend` does | `dashboard_login` and the approver on `ExtendKeyRequest`, as deleting and typing already carry |
| Extending a key only, checked by the daemon | The dashboard looks the key up and refuses an expiry no later than the one it has, then extends: two calls, not one | A later-only flag on `ExtendKeyRequest` |
| A sign-in permission for managing access alone | Extending a key needs the existing manage sign-in | A new scope in sign-in codes and passkeys |
| Filters answered fast by the server | Each filter field says whether the server or the browser evaluates it | Index support per field; only that declaration changes |
| An assistant that builds a search | A profile is plain JSON that can be imported | An interface for it to call (decision 45) |
| The page's own files kept by the browser and sent compressed | Loads the replay player's script and styles only when a session is first replayed, about 240 KB off the first view; the rest, about 300 KB of page, script and styles, comes again uncompressed on every load | `Cache-Control` with a content hash or `ETag`, and gzip or brotli, on the files `dashboard.rs` serves: the dashboard's HTTP layer, outside the frontend |
| The cabinet asking for its listing only when it changed | Asks again at most every 15 s while the drawer is open: on a busy host about 33 times and 3 MB in ten minutes, mostly unchanged | A change marker for recordings in the events report, such as a counter or the newest write, so the page asks when it moves |
| Reports that carry only what changed | Every report carries the whole set of sessions, runs and recent commands, on each change and at least every 10 s; the page rewrites only the rows that changed, but still reads and compares all of it | Reports that leave out an unchanged section, by a version per section, or deltas |
| Playing a running session up to now without fetching it all | Fetches the whole cast again, since it has grown; an ended session's cast is fetched once and kept for the page's life | An export from a position, a byte offset or a time, in `ttxd`, so the page asks only for what was added |
| The cabinet's first listing shown without waiting on other history requests | Asks for the listing as soon as the page is signed in, before the first report; on a reload with sessions open, their requests share the daemon's two history requests per user with it, and once the cabinet took 19.6 s to show (cause not confirmed) | A listing outside the per-user history limit, or ahead of the queue |

## Session filters over commands

Wanted: narrow the cabinet's sessions by what their commands did, such as
"sessions where a command failed", "sessions where every command wrote
nothing", or "sessions with no `cargo` command".

The cabinet filters what a recording listing says of each session, and a
listing says nothing of the commands inside it but their number. The page
could ask for every session's commands and decide for itself, at a history
request a session; the daemon serves a user two of those at a time, so that
is not an answer.

What it would take in the daemon, as a filter on a listing of recordings:

- a quantifier over a session's commands: `any`, `every` or `no` command;
- the command conditions it applies to, which are today's command filters
  (`exit`, `directory`, command patterns, minimum duration, time window)
  plus one new one, whether the command wrote output (none, some, or at
  least so many bytes);
- in the reply, how many of each session's commands matched, so the list can
  say "3 of 40 commands".

A listing of recordings refuses command filters today (`metadata filters
require commands`), so this is new behaviour there, not a parameter passed
through.

In the dashboard's filters it would read as one more kind of condition in
the same list, for example `any-command: exit:>0`, `every-command: output:0`
or `no-command: command:/^cargo/`, merged in order like the rest. Until
then the same command conditions can be applied to the commands of one open
session, or across sessions on the Search page, which lists commands and
names the session each ran in.
