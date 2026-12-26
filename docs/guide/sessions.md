[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# Managed sessions

Ordinary terminals are recorded from the moment the daemon starts. For a
session recorded byte for byte, start a managed shell:

```sh
ttx shell --name release-night
```

`ttx shell list` shows your running shells, and `ttx shell stop release-night`
ends one from any terminal as closing its own would; `ttx shell stop @ci` ends
every session in group `ci`, once you confirm. A session is named by its name,
its id (UUID text, such as `019ab3c4-d5e6-7a00-8a3c-5d1f0c2e9b41`), or the start or end of
its id (six hex digits or more, dashes optional), in every command.

The session outlives its terminal, one terminal per session as in tmux but without
panes: Ctrl-] d detaches (closing the window does too), the shell keeps running and
recording, and `ttx attach release-night` takes it back from any terminal. `ttx shell
-d --name build make` starts one detached; `ttx shell --fixed` keeps one on its
terminal, ending with it. A second attach takes the keys over and the first only
watches; `--view` only watches. Pausing a session, or a `ttx private` inside it, takes
every attached terminal dark with it. Sessions survive logout only where systemd lets
your processes linger (`loginctl enable-linger`).

For one command, `ttx exec make test` prints its output and leaves with its exit
code: at a terminal on a recorded pty, and from a script or an agent on plain pipes,
recorded as a run at level `pipes`.

More: [detach and attach](../operator.md#detach-and-attach).
