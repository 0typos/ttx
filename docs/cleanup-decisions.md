# Cleanup decisions

This log records decisions made on the cleanup branch and questions deferred during implementation.

| Question | Decision |
|---|---|
| What happens when the saved capture settings cannot be read? | Start in shells-only mode with observed typing off and report a health notice. Only a missing settings file uses startup flags. Keep the unreadable file available for diagnosis. |
| When may host capture resume after a failed privacy mark? | Keep a kernel stop flag alongside the pinned privacy maps. A daemon restart or replacement preserves it. A host restart clears it with the private process lifetimes. |
| Which ring bytes are part of the contract? | Preserve existing record representations and versions. Restrict safe decoding to event types whose fields accept every bit pattern. |
| Should the BTF reader use RawSocketLabs bitsandbytes? | Keep checked native reads. An independent dependency review found that the codec would replace a few fixed reads while leaving section bounds, traversal, and offset diagnostics in ttx. Preserve extended header offsets and reject unknown kinds explicitly. |
| How should old oversized data be handled? | Bound each log frame to 64 MiB on read and write, using the existing rotation budget. Larger legacy frames report an explicit error. Leave the segment format and stored files intact. |
| How much terminal state should the renderer retain? | Limit the grid to 1,048,576 cells. Commit long wrapped lines in UTF-8-safe pieces so at most 64 KiB remains in the uncommitted prefix. Preserve interior whitespace at the split. Raw replay remains independent of the renderer. |
| What should a rollback do with a newer index? | Refuse to write it. Rebuild supported older derived schemas in a transaction, preserving same-version additive repair. |
| How do concurrent writers reserve output offsets? | Use BPF atomic fetch-add for the offset and a nonblocking guard for the rate limiter. Report contended writes as gaps. Use a bounded non-preallocated map to preserve the lifetime of a value already held by a probe. |
| How do older kernels signal thread-group exit? | Read the group's live-thread count after the scheduler exit event has decremented it, then claim one exit witness. Current kernels supply a group-dead flag directly. Reaping always frees any remaining owned budget. |
| Which dependencies are justified? | Use existing lockfile versions of `rustix` for descriptor-relative opens and `getrandom` for fallible recording IDs. Keep the existing ID encoding and binary formats. |
| What can the index retain between passes? | Keep confirmed text reference rows for active, unexpired terminal sessions. Rebuild after expiry, closure, a scrub, another writer, or loss of the in-memory cursor. Recompute command metadata against the existing assertion and journal rules. |
| Which recording owns chunks in a full replacement? | Use the requested recording key for text, commands, and submissions. Keep the live-tail token checks. Rebuilding from raw evidence repairs any earlier misattribution. |
| What happens when one history directory is a symbolic link? | Skip the linked directory and continue checking each remaining recording group independently. |
| Which runs does restart seal? | Seal real run directories. Skip linked children in the restart walk and retain the trusted configured store path assumption. |
| When is a run's stdout path usable? | Use rustix to read the descriptor's type and inode without requesting filesystem synchronization. Keep the path only when both fields were returned and identify the regular file named by the event. |
| What counts toward a recording's size and modification time? | Count regular segment files. Ignore marker files, symbolic links, and directories. |
| What happens when the agent cannot write an issued grant token? | Remove the reserved token file and request revocation of the exact grant, using the same cleanup as normal proxy shutdown. Preserve the original write error. |
| Should agent environment merging use a hash table? | Keep the ordered vector for requests capped at 4 KiB. A synthetic hash-based merge was slower at 16 overrides and faster at 256. Revisit if the request cap or measured workload changes. |
| How should a published hardware-key claim be worded? | Describe the actual backup-eligibility check and browser request for an external authenticator. Preserve approval, access scopes, and existing key enrollment. |
| Which files get the first function-review pass? | Start with production function bodies in Rust files changed on this branch, as the fn-review skill defaults to the diff from trunk when no file scope is named. Exclude tests, generated files, and vendored code. |

## Validation

- Isolated KVM guests running Linux 7.2.13 and 7.3.3 persisted observed PTY output and kept a worker's output after its leader exited. The stored exit used the leader's name and the group status. Injecting the privacy stop flag suppressed publication across pinned restart. Marking-helper fault injection and the compatibility path for tracepoints without a group-dead flag remain unverified.
- An isolated Linux 7.3.3 guest upgraded from `b3f07b0` through a pinned replacement, then rolled back with the privacy latch clear. All three runs persisted their bytes in the same store.
- The pipe-specific replacement probe on Linux 7.3.3 found that the new daemon still read cursor mappings from the old OUT ring. The late worker marker was absent before the reset and was present in its `.out` file after clearing all three cached cursors at replacement.
- In the mixed-load guest, 20 pipe writers ran alongside one managed shell and one observed PTY. A 250 ms daemon pause exercised read contention. Both terminal recordings kept all 160 unique markers, the terminal loss counters stayed at zero, and the stored pipe offsets reported gaps. The managed shell ran through its default daemon-backed spool. A repeat with an active observed-stream subscriber also delivered the late PTY output.
- Terminal bytes are drained and published ahead of pipe payloads. Terminal files and their receipt checkpoint sync ahead of run logs. The pipe pass stays bounded and still processes end records, which preserve exact trailing gaps when received. ARG and OUT producer snapshots preserve argument-before-output order even when an ARG reservation is busy.
- An isolated guest workload timed 8,192 one-byte pipe writes. The p99 was about 1.2 µs with no daemon and 3.8 µs under pipes capture for a followed destination. Terminal input latency and shared-lock contention under mixed load remain unverified.
- Rust 1.89.0 rejected a conditional match guard in the terminal browser. Rewrote that branch with a conditional inside the arm to preserve the declared minimum.
- The installed `bpf-linker` rejected bitcode when it loaded the system LLVM. The workspace checks used the pinned BPF nightly's LLVM through a temporary process-local library path.
- The detached probe crate's native test build rejected the BPF `r0` register. The release BPF build and kernel guest checks exercise that target. Removing two redundant parentheses in the splice probe left its disassembly and relocations identical.
- A scratch KVM mutation runner rebuilt and loaded the actual BPF target. The direct splice case detected 13 of 17 mutations. Targeted nested-overlay and socket-sendfile cases detected three survivors, and scratch-only depth tracing detected the fourth. The linked probe emits only at outer splice depth.
- The index scrub test sets an immediate SQLite busy handler while it holds a conflicting snapshot. The 19-test index suite went from 30.21 s to 0.29 s and still verifies the busy result and successful scrub after release.
- Initial launcher and shell lookups scan regular segment files once. On a warm-cache directory with 10,000 synthetic segments, the release median went from 15.36 ms with sorting to 3.10 ms with a minimum scan.
- History fixtures ran the production worker sandbox inside isolated user, mount, network, and IPC namespaces. They checked the encoded requests, scope and paging enforcement against deliberately faulty replies, and optional recording counts. The rest of the daemon suite ran as the invoking uid to exercise spool ownership as configured.
- Archived command recovery checks expiry only for command-screen chunks. A synthetic release benchmark over 10,000 chunks, including 100 command screens, and 10,000 expiry markers measured a median witness scan of 233 µs before filtering and 13 µs after.
- Agent PATH lookup constructs candidates up to the first executable. With a first-entry hit, a synthetic release benchmark measured 1.79 µs before and 1.24 µs after with eight entries, and 8.09 µs before and 1.22 µs after with 128 entries.
- Run capture reuses the argument frame's stdio metadata. A synthetic release benchmark with two populated destinations measured 29.4 ns to clone and inspect them and 1.5 ns to inspect them by reference.
- A release-build SQLite comparison ran 20 single-chunk updates over 10,000 existing chunks on each path. Median update time was 52.5 ms for the full-replacement path and 0.26 ms for the tail path. Process writes fell from 22.1 MB to 4.8 MB. This measures the index API on synthetic text; end-to-end indexing still includes rendering and command metadata work.
- The offline bnb 0.11.0 pilot decoded every fixed header in the installed kernel's BTF and matched all 160,830 records field for field. One release run measured median scans of 687 µs with checked native reads and 852 µs with bnb. Native reads also keep the decoder dependency-free.

## Deferred questions

- Which kernel versions and architectures must be in the privileged acceptance matrix? Use the installed kernel for development evidence and record each additional target actually tested.
- Should unpinned capture persist failures across a daemon restart? Treat it as an isolated development mode. A restart discards its maps, including privacy state. Production uses pinned capture.
- Which workloads and thresholds should gate release performance? Separate SQLite CPU and write amplification from privileged end-to-end capture latency and loss. Keep the drain and checksum changes behind measured evidence.
- How should source priority and rate caps be exposed? The managed spool is separate and the kernel already budgets each followed pipe destination. Observed PTYs share a ring, and live per-source rate and resource attribution are unavailable. Use a lifecycle-bound source identity, enforce preferences within each class, and verify the selected source against an equally busy peer. Count offered, retained, and dropped bytes separately before choosing a cap.
- How should run metadata handle PID reuse? Freshness bounds the delay before procfs enrichment but does not prove process identity. The event already carries the launcher's start time. Bind auxiliary reads to a verified process lifetime and omit optional metadata when identity cannot be established. Command enrichment needs its own lifetime evidence before revising the ring ABI.
- Can the agent use the standard process launcher? Compare its exec-error handshake with the current errno pipe, which retries interruption and treats other read errors as EOF. Preserve PTY setup, session and process-group ownership, signal masks, and the exact argv and environment.
- Is attested hardware provenance a dashboard requirement? Current enrollment checks credential properties. A policy and migration for existing keys require a separate decision.
- Should indexed search join fragments of overlong terminal lines? The renderer preserves the text consecutive fragments contain, while the index treats each fragment as a separate line. Exact matches spanning a split remain a separate design decision.

## Follow-up sequence

1. Extend kernel acceptance with a privacy-marking failure, a kernel without the group-dead field, and an upgrade with live pipe followers. Check that privacy survives restart and retained recordings keep their identities.
2. Measure writer stalls separately from ring-reader stalls. Record loss by class, terminal write latency, and time spent waiting on the store. Move pipe writes off the terminal drain path if the measured stalls show contention there.
3. Add bounded source accounting before per-source priorities and caps. Test two equally busy peers within each class, then repeat with one favored peer and one capped peer. Check that gaps still account for the dropped bytes and that the processes keep running.
