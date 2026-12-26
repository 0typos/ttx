[ttx](../../README.md) · Guide: [Sessions](sessions.md) · [Finding things](finding.md) · [Input and processes](input.md) · [What is recorded](capture.md) · [Dashboard](dashboard.md) · [Agents](agents.md) · [Guarantees](guarantees.md) · [Limits](limits.md) · [Roadmap](roadmap.md)

# Find and replay

Find something later, from any managed shell:

```console
$ ttx search --store --pretty 'connection refused'
$ ttx index commands --store --exit 2 --directory /src --json
$ ttx replay "$key" --command "$command_id"
```

`ttx replay` plays a recording, a range of it, or one command in your terminal at its
own pace: space pauses, → skips a pause, q quits. `ttx store export --store` writes the
same asciicast to a file for asciinema or agg. `ttx browse` explores the same store in a terminal UI, and
`sudo ttx attach --observed <recording>` follows a terminal live. Every
selector and output format is in [the CLI guide](../operator.md#inspect-a-recording-from-the-cli).
