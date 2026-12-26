[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# The dashboard

```sh
sudo ttx dashboard serve
```

Then run `ttx dashboard code` in a terminal on the host: it asks `sudo` for a
one-time code, prints it, and opens the dashboard in your browser signed in with
it (`--no-open` only prints; `--qr` adds a QR code for a phone, under `--origin`). Each code gives
only what it names:

| code | the browser may |
|---|---|
| `ttx dashboard code` | read everything, and name sessions |
| `… --manage-retention` | also change retention, the recording level and whether terminals may be typed into, and extend any user's issuer |
| `… --delete` | also delete whole sessions and runs, each deletion on record with the sign-in |
| `… --control pts7` | type into that one terminal for 15 minutes |
| `… --enroll yubikey` | name the passkey it may register for later sign-ins (every code allows one, under `--origin`) |

Behind a TLS reverse proxy, `--origin https://ttx.example.net` serves it under
one name and allows security-key sign-in. See
[the dashboard guide](../operator.md#open-the-local-dashboard).
