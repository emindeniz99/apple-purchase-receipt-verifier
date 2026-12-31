# Sources of the spike dependency move

The note is [`../2026-12-09-spike-dependency-move.md`](../2026-12-09-spike-dependency-move.md).

| File | What it is |
|---|---|
| `cases-reconnect.patch` | Makes `rust/server/scripts/cases.py` open a new connection per request, for the emulated arm64 run of 2026-12-31 (the note has the command) |
