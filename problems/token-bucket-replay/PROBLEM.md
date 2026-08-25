# Token bucket replay

Write one complete Rust program containing `fn main()` that replays a token
bucket.

Input is read from standard input. The first line is:

`C R Q`

where `C` is the bucket capacity, `R` is the refill rate in tokens per unit of
time, and `Q` is the number of queries. Then follow `Q` lines:

`t n`

meaning: at time `t`, a request asks for `n` tokens.

The bucket holds `C` tokens at time `0`. Between two consecutive events the
bucket gains `R` tokens per unit of time, capped at `C` -- it never exceeds
capacity and never drops below zero. Query times are given in nondecreasing
order.

Process the queries in order. For each one, first refill the bucket to
`min(C, tokens + R * (t - t_prev))` where `t_prev` is the time of the previous
query (or `0` for the first). Then:

- if the bucket holds at least `n` tokens, remove `n` and print `OK` followed by
  a space and the remaining token count;
- otherwise remove nothing and print `DENY` followed by a space and the current
  token count.

Print one line per query and nothing else.

Constraints:

- `1 <= C <= 10^18`
- `0 <= R <= 10^9`
- `0 <= Q <= 200000`
- `0 <= t <= 10^18`, nondecreasing
- `0 <= n <= 10^18`

Only the Rust standard library may be used. Output is judged by splitting on
ASCII whitespace and comparing tokens exactly.
