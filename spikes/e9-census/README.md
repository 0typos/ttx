# E9: nested PTY census

Question: can the relay relation (terminal A relays terminal B when the
process holding B's master has A as its controlling terminal) be derived
from what the kernel exposes, for each nesting the design cares about, and
does "innermost only" hide the duplicates?

Pure /proc: controlling tty and session from `/proc/<pid>/stat`, held
masters from `/proc/<pid>/fd` links to `ptmx` plus `tty-index` and `mnt_id`
in the matching `fdinfo`. Unprivileged it sees only your own processes.

```sh
cargo build --release
sudo target/release/e9-census
```

Run it once with each nesting alive in another terminal: `script`, `sudo`
(a shell under sudo, which uses its own pty by default), a tmux pane, a
zellij pane, `ssh localhost`, `podman run -it`.

First findings (unprivileged, 2026-09-11, from the agent's own shell, which
has no controlling terminal):

- tmux and zellij servers are daemons with no controlling terminal, so the
  holder's ctty is `none` and the relay is invisible to this definition.
  The client on the outer terminal talks to the server over a unix socket;
  the relation exists but needs the socket peer, not the ctty.
- A running podman container's `conmon` holds a master with `tty-index` 0
  in the container's devpts, while kitty holds host `pts/0`. Index alone
  collides across devpts instances; the mount id (or the kernel tty object,
  as the BPF side already uses) is part of the identity.
