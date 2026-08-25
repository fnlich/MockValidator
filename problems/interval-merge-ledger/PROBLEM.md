# Interval merge ledger

Implement `merge_ledger(entries)`.

`entries` is a list of `[start, end, delta]` triples describing half-open
integer intervals `[start, end)` each carrying a signed weight `delta`.
Entries may overlap in any way and arrive in any order. An entry with
`start >= end` is empty and contributes nothing.

Return the ledger as a list of `[start, end, value]` triples where:

- the returned intervals are half-open, pairwise disjoint, and sorted by
  `start`;
- their union is exactly the union of the non-empty input intervals;
- `value` is the sum of `delta` over every input entry covering that region --
  including when that sum is `0`;
- adjacent intervals that touch (`previous end == next start`) and carry equal
  `value` are merged into one.

Return `[]` when no entry covers anything.

Constraints:

- `0 <= len(entries) <= 200000`
- all bounds and deltas fit in a signed 64-bit integer

Use only the Python standard library.
