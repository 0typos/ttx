# ttx

Terms for recording terminal activity and using the resulting history.

## Language

**Capture coverage**

What is known about capture for a requested interval of terminal or command
activity. Coverage describes the original capture, independently of indexing
lag and whether replay is still retained.

**Covered**

An interval with affirmative evidence that capture covered the requested
activity throughout.

**Known loss**

An interval for which missing capture evidence is confirmed.

**Coverage unknown**

An interval whose capture coverage cannot be established, including activity
before capture began when it is unknown whether output was produced.

**Terminal range**

A continuous interval of one terminal recording, including activity that
cannot be attributed to individual commands.

**Related-command group**

A named collection of related commands from any recording or run in one local
store. A command can belong to more than one such group.
