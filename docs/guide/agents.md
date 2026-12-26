[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# Hand a terminal to an agent

Make it a `ttx shell` (`sudo ttx send --wrap pts7` starts one in a running
terminal), issue a token for it with `ttx token issue --session NAME <name>`
(sudo asks that it is you), and the
holder sets it as `TTX_TOKEN` and types through the shell's own rules with
`ttx send SESSION LINE`. Your own `ttx send` needs no token: sudo asks that
it is you. A token holds `rx` (`r` history, `x` whole
lines) unless `--bits` names others: `l` for output as it arrives, `w` for raw
keystrokes (which is not `x`, and deletes nothing). The shell waits
for the keyboard to fall quiet, refuses while a password is being read, and
records every line with who sent it. There is deliberately no token for typing
straight into an ordinary terminal.

A service that should keep working on your sessions holds an issuer
(`ttx issuer create`, on sudo's prompt). It exchanges the issuer's secret for a token
of at most an hour on one session in the issuer's scope, set in a 0600 file it
reads as `TTX_ISSUER_FILE`. Sessions join groups with `ttx shell --group`. See
[issuers](../operator.md#issuers-and-session-groups).
