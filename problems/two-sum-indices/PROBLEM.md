# Two-sum indices

Implement `two_sum_indices(nums, target)`.

`nums` is a list of integers and `target` is an integer. Return the pair of
indices `[i, j]` with `i < j` such that `nums[i] + nums[j] == target`.

If more than one pair qualifies, return the one with the smallest `i`; if
several pairs share that `i`, return the one with the smallest `j`. If no pair
sums to `target`, return `None`.

The same element may not be used twice, but two elements with equal values at
different indices are a valid pair.

Constraints:

- `0 <= len(nums) <= 100000`
- values and `target` fit in a signed 64-bit integer

Return a list of two integers, or `None`. Use only the Python standard library.
