# Problems

One directory per problem. The directory name is the problem id.

```
problems/
  two-sum-indices/
    PROBLEM.md      <- the statement the solver sees
    cases.json      <- language, entrypoint, and the public examples
```

`cases.json`:

```json
{
  "language": "python",
  "entrypoint": "two_sum_indices",
  "cases": [
    {"name": "first pair wins", "args": [[2, 7, 11, 15], 9], "kwargs": {}, "expected": [0, 1]}
  ]
}
```

- `language` is `"python"` or `"rust"` — nothing else is accepted on the wire.
- `entrypoint` is the function the solver must define; it must match
  `^[A-Za-z_][A-Za-z0-9_]*$`. Rust problems are whole programs, so their
  entrypoint is `main`.
- `cases` become the request's `public_examples` — the only examples a
  validator ever forwards. `name` is for your report and is stripped before the
  request goes out.
- For a Rust problem, a case's single `arg` is the program's stdin and
  `expected` is its stdout.

There are no hidden tests here. A real validator keeps those on the problem
server and never ships them to a miner; this tool has nothing to hide because
it never grades.

Alternative layouts, both auto-detected:

- `problem.json` / `meta.json` instead of `cases.json`, with the statement
  inline as `statement` or pointed at by `statement_file`.
- A flat `.json` (one problem or an array) or `.jsonl` (one per line) dropped
  straight into this directory — see `examples/problems.sample.jsonl`.

Every problem is validated against the wire contract at startup — statement
length, entrypoint pattern, language, example count — so a mistake here is a
startup error rather than a fleet of HTTP 400s.

## The shipped samples

| Problem | Language | Entrypoint |
|---|---|---|
| `two-sum-indices` | python | `two_sum_indices` |
| `interval-merge-ledger` | python | `merge_ledger` |
| `token-bucket-replay` | rust | `main` |

Every expected value was verified against a reference implementation. Replace
them with your own; nothing depends on these specific problems.
